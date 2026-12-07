//! Shamir Secret Sharing variant of distributed `DLogEquality` proof combination.
//!
//! This module implements threshold (Shamir) secret sharing for distributed Chaum-Pedersen
//! discrete log equality proofs, enabling a group of parties to collectively prove knowledge
//! of a shared discrete logarithm without interactive multiplications or additional setup rounds.
//!
//! In this variant, each server samples its nonce independently; the resulting nonce set forms
//! valid Shamir shares. Accumulations and proof aggregation are performed using Lagrange
//! interpolation, avoiding the need for extra round trips or communication to share randomness.
//!
//! This module provides:
//! - Extension types that encapsulate the core `DLogEquality` structs for Shamir sharing.
//! - Methods for combining Shamir-shared commitments and proof shares via Lagrange interpolation.
//! - Drop-in integration with the [`crate::dlog_equality`] primitives for session handling and proof creation.
//!
//! Secret state wrappers purposefully do not implement `Debug` or `Clone` to avoid accidental leakage.
use crate::ciphersuite::Ciphersuite;
use crate::ddlog_equality::{
    DLogEqualityCommitments, DLogEqualityProofShare, DLogEqualitySession,
    PartialDLogEqualityCommitments,
};
use crate::dlog_equality::DLogEqualityProof;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
    Write,
};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

/// Shamir Secret-share of an OPRF nullifier secret.
///
/// Serializable so it can be persisted via a secret manager.
/// Not `Debug`/`Display` to avoid accidental leaks.
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent, bound = "")]
pub struct DLogShareShamir<C: Ciphersuite>(
    #[serde(
        serialize_with = "C::serialize_scalar",
        deserialize_with = "C::deserialize_scalar"
    )]
    C::Scalar,
);

/// Wrapper for the internal `DLogEquality` session state in the Shamir-sharing variant.
///
/// Stores non-clonable, non-debug secret state for a threshold party during the `DLogEquality` protocol.
/// Used to generate the commitment shares and construct the proof share for Shamir secret sharing.
#[derive(ZeroizeOnDrop)]
pub struct DLogSessionShamir<C: Ciphersuite>(DLogEqualitySession<C>);

/// Commitment aggregation object for the Shamir `DLogEquality` protocol.
///
/// This is a transparent wrapper around the core `DLogEqualityCommitments` struct, grouping
/// together the aggregate commitments and participating party identifiers as reconstructed
/// via Shamir Lagrange interpolation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub struct DLogCommitmentsShamir<C: Ciphersuite>(DLogEqualityCommitments<C>);

/// Per-party commitment shares for Shamir `DLogEquality` protocol.
///
/// Wraps and serializes individual party commitments to the distributed `DLogEquality` proof,
/// in the context of Shamir secret sharing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub struct PartialDLogCommitmentsShamir<C: Ciphersuite>(PartialDLogEqualityCommitments<C>);

/// Individual party's proof share for the Shamir `DLogEquality` proof protocol.
///
/// Wraps the share of the challenge response for Shamir secret sharing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub struct DLogProofShareShamir<C: Ciphersuite>(DLogEqualityProofShare<C>);

impl<C: Ciphersuite> DLogShareShamir<C> {
    /// Wraps a Shamir share of the secret.
    #[must_use]
    pub const fn new(share: C::Scalar) -> Self {
        Self(share)
    }

    /// Returns the wrapped share.
    ///
    /// **Note**: use with care! The share is sensitive data.
    #[must_use]
    pub fn into_scalar(self) -> C::Scalar {
        self.0
    }
}

impl<C: Ciphersuite> CanonicalSerialize for DLogShareShamir<C>
where
    C::Scalar: CanonicalSerialize,
{
    fn serialize_with_mode<W: Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.0.serialize_with_mode(writer, compress)
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        self.0.serialized_size(compress)
    }
}

impl<C: Ciphersuite> Valid for DLogShareShamir<C>
where
    C::Scalar: Valid,
{
    fn check(&self) -> Result<(), SerializationError> {
        self.0.check()
    }
}

impl<C: Ciphersuite> CanonicalDeserialize for DLogShareShamir<C>
where
    C::Scalar: CanonicalDeserialize,
{
    fn deserialize_with_mode<R: Read>(
        reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        C::Scalar::deserialize_with_mode(reader, compress, validate).map(Self)
    }
}

impl<C: Ciphersuite> DLogSessionShamir<C> {
    /// Computes `C=B·x_share` and commitments to two random values `d_share` and `e_share`, which will be the shares of the randomness used in the `DlogEqualityProof`.
    /// The result is meant to be sent to one accumulating party (e.g., the verifier) who combines all the shares of all parties and creates the challenge hash.
    pub fn partial_commitments(
        b: C::Element,
        DLogShareShamir(x_share): DLogShareShamir<C>,
        rng: &mut (impl CryptoRng + Rng),
    ) -> (Self, PartialDLogCommitmentsShamir<C>) {
        let (session, comm) = DLogEqualitySession::partial_commitments(b, x_share, rng);
        (Self(session), PartialDLogCommitmentsShamir(comm))
    }

    /// Finalizes a proof share for a given challenge hash and session.
    /// The session and information therein is consumed to prevent reuse of the randomness.
    ///
    /// Each party samples its nonce shares independently: any set of `d + 1` such values is a valid Shamir sharing
    /// of some random nonce, so no extra round to share the nonce is needed.
    ///
    /// Prerequisites:
    /// * The `lagrange_coefficient` is computed from the same set of contributing parties as in the commitments.
    /// * The set of contributing parties in `challenge_input` is checked for duplicates, has the correct number of parties and contains the party corresponding to this session.
    #[must_use]
    pub fn challenge(
        self,
        session_id: Uuid,
        DLogShareShamir(x_share): DLogShareShamir<C>,
        public_key: C::Element,
        DLogCommitmentsShamir(challenge_input): DLogCommitmentsShamir<C>,
        lagrange_coefficient: C::Scalar,
    ) -> DLogProofShareShamir<C> {
        // The challenge is recomputed to ensure it is well-formed.
        let (e, b) = challenge_input.challenge(session_id, public_key, self.0.blinded_query);
        let m = C::challenge_to_scalar(&e);
        DLogProofShareShamir(DLogEqualityProofShare(
            self.0.d + b * self.0.e + lagrange_coefficient * m * x_share,
        ))
    }
}

impl<C: Ciphersuite> DLogCommitmentsShamir<C> {
    /// Create an aggregated commitment object from component group elements and party IDs.
    #[must_use]
    pub const fn new(
        c: C::Element,
        d1: C::Element,
        d2: C::Element,
        e1: C::Element,
        e2: C::Element,
        parties: Vec<u16>,
    ) -> Self {
        let commitments = DLogEqualityCommitments {
            c,
            d1,
            d2,
            e1,
            e2,
            contributing_parties: parties,
        };
        Self(commitments)
    }

    /// Returns the parties that contributed to this commitment.
    #[must_use]
    pub fn get_contributing_parties(&self) -> &[u16] {
        &self.0.contributing_parties
    }

    /// Combine all parties' proof shares into a single Chaum-Pedersen proof object.
    ///
    /// Must use the same order of contributing parties as in aggregation
    #[must_use]
    pub fn combine_proofs(
        self,
        session_id: Uuid,
        proofs: &[DLogProofShareShamir<C>],
        public_key: C::Element,
        blinded_query: C::Element,
    ) -> DLogEqualityProof<C> {
        self.0.combine_proofs(
            session_id,
            proofs.iter().map(|x| &x.0),
            public_key,
            blinded_query,
        )
    }

    /// Returns the combined blinded response C=B*x.
    pub const fn blinded_response(&self) -> C::Element {
        self.0.c
    }

    /// The accumulating party (e.g., the verifier) combines the shares of `d + 1` parties.
    ///
    /// # Panics
    /// Panics if the number of commitments does not match the number of contributing parties,
    /// i.e. `commitments.len() != contributing_parties.len()`.
    /// Additionally, panics if the contributing parties contain duplicate party IDs.
    /// The call site is expected to enforce these checks.
    #[must_use]
    pub fn combine_commitments(
        commitments: &[PartialDLogCommitmentsShamir<C>],
        contributing_parties: Vec<u16>,
    ) -> Self {
        let mut contributing_parties_dedup = contributing_parties.clone();
        contributing_parties_dedup.sort_unstable();
        contributing_parties_dedup.dedup();
        assert_eq!(
            contributing_parties.len(),
            contributing_parties_dedup.len(),
            "Party IDs must be unique"
        );
        assert_eq!(
            contributing_parties.len(),
            commitments.len(),
            "Number of commitments must match number of contributing parties"
        );
        let lagrange = crate::shamir::lagrange_from_coeff::<C>(&contributing_parties);

        let mut combined = DLogEqualityCommitments {
            c: C::identity(),
            d1: C::identity(),
            d2: C::identity(),
            e1: C::identity(),
            e2: C::identity(),
            contributing_parties,
        };
        for (PartialDLogCommitmentsShamir(comm), lagrange) in commitments.iter().zip(lagrange) {
            combined.c = combined.c + comm.c * lagrange;
            combined.d1 = combined.d1 + comm.d1;
            combined.d2 = combined.d2 + comm.d2;
            combined.e1 = combined.e1 + comm.e1;
            combined.e2 = combined.e2 + comm.e2;
        }

        DLogCommitmentsShamir(combined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::babyjubjub::BabyJubJub;
    use crate::shamir::{self, evaluate_poly};
    use rand::seq::IteratorRandom;

    type Scalar = <BabyJubJub as Ciphersuite>::Scalar;

    fn share(
        secret: Scalar,
        num_shares: u16,
        degree: usize,
        rng: &mut (impl CryptoRng + Rng),
    ) -> Vec<DLogShareShamir<BabyJubJub>> {
        let mut coeffs = vec![secret];
        coeffs.extend((0..degree).map(|_| BabyJubJub::random_scalar(rng)));
        (1..=num_shares)
            .map(|i| DLogShareShamir(evaluate_poly(&coeffs, Scalar::from(i))))
            .collect()
    }

    fn test_distributed_dlog_equality(num_parties: u16, degree: usize) {
        let mut rng = rand::thread_rng();

        let x = BabyJubJub::random_scalar(&mut rng);
        let x_shares = share(x, num_parties, degree, &mut rng);
        let public_key = BabyJubJub::generator() * x;

        // Create session and choose the used set of parties
        let session_id = Uuid::new_v4();
        let b = BabyJubJub::generator() * BabyJubJub::random_scalar(&mut rng);
        let used_parties = (1..=num_parties).choose_multiple(&mut rng, degree + 1);

        // 1) Client requests commitments from all servers
        let (mut sessions, commitments): (Vec<_>, Vec<_>) = x_shares
            .iter()
            .map(|x_| {
                let (session, comm) =
                    DLogSessionShamir::partial_commitments(b, x_.clone(), &mut rng);
                (Some(session), comm)
            })
            .unzip();

        // 2) Client accumulates the commitments of the used parties and creates challenge
        let used_commitments = used_parties
            .iter()
            .map(|&i| commitments[usize::from(i) - 1].clone())
            .collect::<Vec<_>>();
        let challenge =
            DLogCommitmentsShamir::combine_commitments(&used_commitments, used_parties.clone());
        let c = challenge.blinded_response();

        // 3) Client challenges used servers
        let used_proofs = used_parties
            .iter()
            .map(|&server_idx| {
                // The option allows moving the session out of the vector, since it is consumed
                let session = sessions[usize::from(server_idx) - 1]
                    .take()
                    .expect("have not used this session before");
                session.challenge(
                    session_id,
                    x_shares[usize::from(server_idx) - 1].clone(),
                    public_key,
                    challenge.clone(),
                    shamir::single_lagrange_from_coeff::<BabyJubJub>(server_idx, &used_parties),
                )
            })
            .collect::<Vec<_>>();

        // 4) Client combines received proof shares
        let proof = challenge.combine_proofs(session_id, &used_proofs, public_key, b);

        assert_eq!(c, b * x, "Result must be correct");
        proof.verify(public_key, b, c).expect("Can verify proof");
    }

    #[test]
    fn test_distributed_dlog_equality_shamir_3_1() {
        test_distributed_dlog_equality(3, 1);
    }

    #[test]
    fn test_distributed_dlog_equality_shamir_31_15() {
        test_distributed_dlog_equality(31, 15);
    }
}
