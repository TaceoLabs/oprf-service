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
    pub(super) session_context: [u8; 32],
    pub(super) sender: PartyId,
    pub(super) commitments: Commitments<C>,
}

/// A proof of possession does not verify for the given commitments, session and sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the proof of possession does not verify")]
#[non_exhaustive]
pub struct InvalidProofOfPossession;

impl<C: Ciphersuite> ProofOfPossession<C> {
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
                session_context: *session_context,
                sender,
                commitments,
            })
        } else {
            Err(InvalidProofOfPossession)
        }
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
    use crate::{babyjubjub::BabyJubJub, twohash::keygen::SecretPolynomial};

    type Polynomial = SecretPolynomial<BabyJubJub>;
    type Proof = ProofOfPossession<BabyJubJub>;

    const SESSION_CONTEXT: [u8; 32] = [7; 32];
    const SENDER: PartyId = PartyId(1);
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
                session_context: SESSION_CONTEXT,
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
        for other_sender in [PartyId(2), PartyId(257)] {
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
            threshold: commitments.threshold,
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

    fn polynomial() -> Polynomial {
        let threshold = NonZeroU16::new(2).expect("is not zero");
        Polynomial::random(&mut rand::thread_rng(), threshold)
    }

    fn prove(polynomial: &Polynomial) -> Proof {
        polynomial.prove_possession(&SESSION_CONTEXT, SENDER, &mut rand::thread_rng())
    }
}
