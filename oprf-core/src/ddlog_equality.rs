//! Distributed `DLogEquality` Proof Commitments for Threshold OPRF
//!
//! This module defines the core types and helpers for constructing distributed (threshold) Chaum-Pedersen
//! discrete log equality proofs. Each participating party generates commitment shares and proof shares that
//! are then aggregated to produce a non-interactive zero-knowledge proof demonstrating that two points share
//! the same discrete logarithm.
//!
//! The types defined here are wrapped by the Shamir variant in the submodule `shamir`.
//!
//! This module provides:
//! - Per-party commitment structures for partial commitment (nonce splits and result share).
//! - Aggregation mechanisms to combine commitments from all parties, forming the input to the proof challenge hash.
//! - Proof share creation and combination into a joint (aggregated) proof.
//! - Deterministic nonce recombination using a domain-separated hash function.
//!
//! Secret randomness is never clonable, and session types deliberately do not implement `Debug` to avoid accidental leakage.
use crate::{
    ciphersuite::{Ciphersuite, DleqTranscript},
    dlog_equality::DLogEqualityProof,
};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

pub mod shamir;

// TODO: merge the types of this module into the wrappers in `shamir`, their only users.

/// Per-party commitments to the distributed `DLogEquality` proof protocol.
///
/// Each party sends these commitments, which consist of a split of the actual response and two nonce splits, for aggregation and creation of the global challenge hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct PartialDLogEqualityCommitments<C: Ciphersuite> {
    /// The share of the actual result C=B*x
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) c: C::Element,
    /// The share of G*d, the first part of the two-nonce commitment to the randomness r1 = (d + e*b)*G
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) d1: C::Element,
    /// The share of B*d, the first part of the two-nonce commitment to the randomness r2 = (d + e*b)*B
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) d2: C::Element,
    /// The share of G*e, the second part of the two-nonce commitment to the randomness r1 = (d + e*b)*G
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) e1: C::Element,
    /// The share of B*e, the second part of the two-nonce commitment to the randomness r2 = (d + e*b)*B
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) e2: C::Element,
}

/// Aggregated commitments for the distributed `DLogEquality` proof protocol.
///
/// This struct aggregates the per-party commitment shares, to be used as the challenge hash input, and to verify against the full proof after all shares are combined.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct DLogEqualityCommitments<C: Ciphersuite> {
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) c: C::Element,
    /// The aggregated G*d.
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) d1: C::Element,
    /// The aggregated B*d.
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) d2: C::Element,
    /// The aggregated G*e.
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) e1: C::Element,
    /// The aggregated B*e.
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    pub(crate) e2: C::Element,
    /// The parties that contributed to this commitment.
    pub(crate) contributing_parties: Vec<u16>,
}

/// Individual party's proof share for the `DLogEquality` protocol.
/// Carries a share of the response `s` of the Chaum-Pedersen protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub(crate) struct DLogEqualityProofShare<C: Ciphersuite>(
    #[serde(
        serialize_with = "C::serialize_scalar",
        deserialize_with = "C::deserialize_scalar"
    )]
    pub(crate) C::Scalar,
);

/// The internal storage of a party in a distributed `DlogEqualityProof` protocol.
///
/// This is not `Clone` because it contains secret randomness that may only be used once. We also don't implement `Debug` so we do don't print it by accident.
#[derive(ZeroizeOnDrop)]
pub struct DLogEqualitySession<C: Ciphersuite> {
    pub(crate) d: C::Scalar,
    pub(crate) e: C::Scalar,
    #[zeroize(skip)]
    pub(crate) blinded_query: C::Element,
}

impl<C: Ciphersuite> DLogEqualitySession<C> {
    /// Computes `C=B·x_share` and commitments to two random values `d_share` and `e_share`, which will be the shares of the randomness used in the `DlogEqualityProof`.
    /// The result is meant to be sent to one accumulating party (e.g., the verifier) who combines all the shares of all parties and creates the challenge hash.
    pub fn partial_commitments(
        b: C::Element,
        x_share: C::Scalar,
        rng: &mut (impl CryptoRng + Rng),
    ) -> (Self, PartialDLogEqualityCommitments<C>) {
        let d_share = C::random_scalar(rng);
        let e_share = C::random_scalar(rng);

        let comm = PartialDLogEqualityCommitments {
            c: b * x_share,
            d1: C::generator() * d_share,
            d2: b * d_share,
            e1: C::generator() * e_share,
            e2: b * e_share,
        };

        let session = DLogEqualitySession {
            d: d_share,
            e: e_share,
            blinded_query: b,
        };

        (session, comm)
    }
}

impl<C: Ciphersuite> DLogEqualityCommitments<C> {
    /// Combine all parties' proof shares into a single Chaum-Pedersen proof object.
    ///
    /// Must use the same order of contributing parties as in aggregation
    pub(crate) fn combine_proofs<'a>(
        self,
        session_id: Uuid,
        proofs: impl Iterator<Item = &'a DLogEqualityProofShare<C>>,
        public_key: C::Element,
        blinded_query: C::Element,
    ) -> DLogEqualityProof<C> {
        let s = proofs.fold(C::scalar_from_u64(0), |s, proof| s + proof.0);
        let (e, _) = self.challenge(session_id, public_key, blinded_query);
        DLogEqualityProof { e, s }
    }

    /// Recombines the two-nonce randomness and computes the challenge of the proof.
    /// Returns the challenge together with the nonce binder `b`, where r1 = d1 + e1*b and r2 = d2 + e2*b.
    pub(crate) fn challenge(
        &self,
        session_id: Uuid,
        public_key: C::Element,
        blinded_query: C::Element,
    ) -> (C::Challenge, C::Scalar) {
        let b = self.nonce_binder(session_id, public_key);
        let e = C::dleq_challenge(&DleqTranscript {
            public_key,
            blinded: blinded_query,
            evaluated: self.c,
            r1: self.d1 + self.e1 * b,
            r2: self.d2 + self.e2 * b,
        });
        (e, b)
    }

    fn nonce_binder(&self, session_id: Uuid, public_key: C::Element) -> C::Scalar {
        let mut hasher = blake3::Hasher::new();
        hasher.update(C::NONCE_COMBINER_LABEL);
        hasher.update(session_id.as_bytes());
        for party in &self.contributing_parties {
            hasher.update(&party.to_le_bytes());
        }
        for element in [public_key, self.c, self.d1, self.d2, self.e1, self.e2] {
            hasher.update(C::element_transcript_bytes(&element).as_ref());
        }
        C::scalar_from_xof(&mut hasher.finalize_xof())
    }
}
