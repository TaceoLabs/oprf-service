//! The proof that a party knows the secret behind its constant-term commitment.

use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::commitments::Commitments;
use crate::{PartyId, ciphersuite::Ciphersuite};

const LABEL: &[u8] = b"TACEO-OPRF-TWOHASH-KEYGEN-PROOF-OF-POSSESSION-v1";

/// A Schnorr proof that a party knows the constant term `f(0)` behind its commitment `f(0)·G`, bound to one session and to that party.
///
/// Without it, a party could derive its commitment from the commitments of the other parties and so choose the public key of a key generation.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct ProofOfPossession<C: Ciphersuite> {
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    r: C::Element,
    #[serde(
        serialize_with = "C::serialize_scalar",
        deserialize_with = "C::deserialize_scalar"
    )]
    s: C::Scalar,
}

/// The commitments of a party whose proof of possession was verified, together with its party id.
///
/// Only [`ProofOfPossession::verify`] creates it.
#[derive(Debug, PartialEq, Eq)]
pub struct ProvenCommitments<C: Ciphersuite> {
    pub(super) sender: PartyId,
    pub(super) commitments: Commitments<C>,
}

/// A proof of possession does not verify for the given commitments, session and sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the proof of possession does not verify")]
#[non_exhaustive]
pub struct InvalidProofOfPossession;

/// Bytes are not the encoding of a proof of possession.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the bytes are not the canonical encoding of a proof of possession")]
#[non_exhaustive]
pub struct MalformedProofOfPossession;

impl<C: Ciphersuite> ProofOfPossession<C> {
    /// The length of the encoding of a proof.
    pub const ENCODED_LEN: usize = C::ELEMENT_LEN + C::SCALAR_LEN;

    pub(super) fn prove(
        constant_term: C::Scalar,
        session_context: &[u8; 32],
        sender: PartyId,
        rng: &mut (impl CryptoRng + Rng),
    ) -> Self {
        let nonce = Zeroizing::new(C::random_scalar(rng));
        let r = C::generator() * *nonce;
        let c = challenge::<C>(
            session_context,
            sender,
            &(C::generator() * constant_term),
            &r,
        );
        Self {
            r,
            s: *nonce + c * constant_term,
        }
    }

    /// Verifies the proof for the constant term of `commitments`, in the session with `session_context`, as made by the party `sender`.
    ///
    /// # Errors
    /// If the proof was made for another constant term, session or sender, or is no valid proof at all.
    pub fn verify(
        &self,
        commitments: Commitments<C>,
        session_context: &[u8; 32],
        sender: PartyId,
    ) -> Result<ProvenCommitments<C>, InvalidProofOfPossession> {
        let c = challenge::<C>(session_context, sender, &commitments.constant_term, &self.r);
        if C::generator() * self.s == self.r + commitments.constant_term * c {
            Ok(ProvenCommitments {
                sender,
                commitments,
            })
        } else {
            Err(InvalidProofOfPossession)
        }
    }

    /// Decodes what [`Self::to_bytes`] encodes. A decoded proof is not a verified one: [`Self::verify`] checks it.
    ///
    /// # Errors
    /// If `bytes` is not [`Self::ENCODED_LEN`] long, or does not hold the canonical encodings of a group element and of a scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MalformedProofOfPossession> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(MalformedProofOfPossession);
        }
        let (r, s) = bytes.split_at(C::ELEMENT_LEN);
        Ok(Self {
            r: C::element_from_bytes(r).ok_or(MalformedProofOfPossession)?,
            s: C::scalar_from_bytes(s).ok_or(MalformedProofOfPossession)?,
        })
    }

    /// The encoding [`Self::from_bytes`] decodes: the nonce commitment as [`Ciphersuite::ELEMENT_LEN`] bytes, then the response as [`Ciphersuite::SCALAR_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::ENCODED_LEN);
        bytes.extend_from_slice(C::element_transcript_bytes(&self.r).as_ref());
        bytes.extend_from_slice(C::scalar_to_bytes(&self.s).as_ref());
        bytes
    }
}

fn challenge<C: Ciphersuite>(
    session_context: &[u8; 32],
    sender: PartyId,
    constant_term: &C::Element,
    r: &C::Element,
) -> C::Scalar {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LABEL);
    hasher.update(session_context);
    hasher.update(&sender.into_inner().to_le_bytes());
    hasher.update(C::element_transcript_bytes(constant_term).as_ref());
    hasher.update(C::element_transcript_bytes(r).as_ref());
    C::scalar_from_xof(&mut hasher.finalize_xof())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use super::*;
    use crate::{
        babyjubjub::BabyJubJub,
        twohash::keygen::{SecretPolynomial, party},
    };

    type Polynomial = SecretPolynomial<BabyJubJub>;
    type Proof = ProofOfPossession<BabyJubJub>;

    const SESSION_CONTEXT: [u8; 32] = [7; 32];
    const SENDER: PartyId = party(1);
    const NUM_PARTIES: u16 = 3;

    #[test]
    fn verifies_for_its_session_and_sender() {
        let polynomial = polynomial();

        assert_eq!(
            prove(&polynomial).verify(
                polynomial.commitments(NUM_PARTIES),
                &SESSION_CONTEXT,
                SENDER
            ),
            Ok(ProvenCommitments {
                sender: SENDER,
                commitments: polynomial.commitments(NUM_PARTIES),
            }),
            "a verified proof must hand back the commitments with their sender"
        );
    }

    #[test]
    fn rejects_another_session_context() {
        let polynomial = polynomial();
        let proof = prove(&polynomial);

        for position in [0, 31] {
            let mut other_context = SESSION_CONTEXT;
            other_context[position] ^= 1;

            assert_eq!(
                proof.verify(polynomial.commitments(NUM_PARTIES), &other_context, SENDER),
                Err(InvalidProofOfPossession),
                "a proof must not verify in a session whose context differs in byte {position}"
            );
        }
    }

    #[test]
    fn rejects_another_sender() {
        let polynomial = polynomial();
        let proof = prove(&polynomial);

        // Party ids that differ from the sender in the low byte and in the high byte only.
        for other_sender in [party(2), party(257)] {
            assert_eq!(
                proof.verify(
                    polynomial.commitments(NUM_PARTIES),
                    &SESSION_CONTEXT,
                    other_sender
                ),
                Err(InvalidProofOfPossession),
                "a proof of {SENDER} must not verify for {other_sender}"
            );
        }
    }

    #[test]
    fn rejects_the_commitments_of_another_polynomial() {
        assert_eq!(
            prove(&polynomial()).verify(
                polynomial().commitments(NUM_PARTIES),
                &SESSION_CONTEXT,
                SENDER
            ),
            Err(InvalidProofOfPossession),
            "a proof must not verify for another constant term"
        );
    }

    #[test]
    fn rejects_a_tampered_proof() {
        let polynomial = polynomial();
        let Proof { r, s } = prove(&polynomial);

        let tampered_response = Proof {
            r,
            s: s + BabyJubJub::scalar_from_u64(1),
        };
        let tampered_commitment = Proof {
            r: r + BabyJubJub::generator(),
            s,
        };

        for (tampered, part) in [
            (tampered_response, "response"),
            (tampered_commitment, "nonce commitment"),
        ] {
            assert_eq!(
                tampered.verify(
                    polynomial.commitments(NUM_PARTIES),
                    &SESSION_CONTEXT,
                    SENDER
                ),
                Err(InvalidProofOfPossession),
                "a proof with another {part} must not verify"
            );
        }
    }

    #[test]
    fn cannot_be_shifted_to_another_constant_term() {
        let polynomial = polynomial();
        let commitments = polynomial.commitments(NUM_PARTIES);
        let Proof { r, s } = prove(&polynomial);
        let shift = BabyJubJub::random_scalar(&mut rand::thread_rng());

        // This is a valid proof for the shifted constant term if the challenge does not depend on the constant term.
        let c = challenge::<BabyJubJub>(&SESSION_CONTEXT, SENDER, &commitments.constant_term, &r);
        let shifted_proof = Proof {
            r,
            s: s + c * shift,
        };
        let shifted_commitments = Commitments {
            constant_term: commitments.constant_term + BabyJubJub::generator() * shift,
            shares: commitments.shares,
        };

        assert_eq!(
            shifted_proof.verify(shifted_commitments, &SESSION_CONTEXT, SENDER),
            Err(InvalidProofOfPossession),
            "a proof must not carry over to a constant term at a known distance"
        );
    }

    #[test]
    fn a_response_chosen_before_the_commitment_does_not_verify() {
        let commitments = polynomial().commitments(NUM_PARTIES);
        let s = BabyJubJub::random_scalar(&mut rand::thread_rng());

        // This is a valid proof without knowing the secret if the challenge does not depend on the nonce commitment.
        let c = challenge::<BabyJubJub>(
            &SESSION_CONTEXT,
            SENDER,
            &commitments.constant_term,
            &BabyJubJub::generator(),
        );
        let minus_c = BabyJubJub::scalar_from_u64(0) - c;
        let forged = Proof {
            r: BabyJubJub::generator() * s + commitments.constant_term * minus_c,
            s,
        };

        assert_eq!(
            forged.verify(commitments, &SESSION_CONTEXT, SENDER),
            Err(InvalidProofOfPossession),
            "a nonce commitment computed from the response must not verify"
        );
    }

    #[test]
    fn every_proof_uses_a_fresh_nonce() {
        let polynomial = polynomial();

        assert_ne!(
            prove(&polynomial).r,
            prove(&polynomial).r,
            "a repeated nonce reveals the constant term"
        );
    }

    #[test]
    fn survives_the_wire() {
        let proof = prove(&polynomial());

        let json = serde_json::to_string(&proof).expect("can serialize as JSON");
        let from_json: Proof = serde_json::from_str(&json).expect("can decode JSON");
        let mut cbor = Vec::new();
        ciborium::into_writer(&proof, &mut cbor).expect("can serialize as CBOR");
        let from_cbor: Proof = ciborium::from_reader(cbor.as_slice()).expect("can decode CBOR");

        for decoded in [from_json, from_cbor] {
            assert_eq!(decoded, proof, "a decoded proof must be the encoded one");
        }
    }

    #[test]
    fn survives_its_byte_encoding() {
        let polynomial = polynomial();
        let proof = prove(&polynomial);

        let bytes = proof.to_bytes();

        assert_eq!(bytes.len(), Proof::ENCODED_LEN);
        let decoded = Proof::from_bytes(&bytes).expect("an encoded proof decodes");
        assert_eq!(decoded, proof, "a decoded proof must be the encoded one");
        decoded
            .verify(
                polynomial.commitments(NUM_PARTIES),
                &SESSION_CONTEXT,
                SENDER,
            )
            .expect("a decoded proof verifies like the encoded one");
    }

    #[test]
    fn rejects_bytes_of_another_length() {
        let bytes = prove(&polynomial()).to_bytes();

        for wrong_length in [
            Vec::new(),
            bytes[..Proof::ENCODED_LEN - 1].to_vec(),
            bytes[1..].to_vec(),
            [bytes.as_slice(), &[0]].concat(),
        ] {
            assert_eq!(
                Proof::from_bytes(&wrong_length),
                Err(MalformedProofOfPossession),
                "{} bytes are no proof",
                wrong_length.len()
            );
        }
    }

    #[test]
    fn rejects_a_part_that_is_not_canonically_encoded() {
        let bytes = prove(&polynomial()).to_bytes();
        let (nonce_commitment, response) = bytes.split_at(BabyJubJub::ELEMENT_LEN);
        let no_element = [0xFF; BabyJubJub::ELEMENT_LEN];
        let unreduced = [0xFF; BabyJubJub::SCALAR_LEN];

        for (malformed, part) in [
            ([&no_element, response].concat(), "nonce commitment"),
            ([nonce_commitment, &unreduced].concat(), "response"),
        ] {
            assert_eq!(
                Proof::from_bytes(&malformed),
                Err(MalformedProofOfPossession),
                "a proof whose {part} is not canonically encoded must not decode"
            );
        }
    }

    fn polynomial() -> Polynomial {
        let threshold = NonZeroU16::new(2).expect("is not zero");
        Polynomial::random(&mut rand::thread_rng(), threshold)
    }

    fn prove(polynomial: &Polynomial) -> Proof {
        polynomial.prove_possession(&SESSION_CONTEXT, SENDER, &mut rand::thread_rng())
    }
}
