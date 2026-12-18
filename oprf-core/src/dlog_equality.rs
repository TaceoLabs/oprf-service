//! This module provides types and functionality for creating and verifying Chaum-Pedersen proofs,
//! enabling the demonstration that two group elements are related by the same discrete logarithm
//! (i.e., knowledge of a secret x such that A = x*G and C = x*B for the generator G), without revealing x itself.
//!
//! This is primarily used to prove correctness of OPRF evaluations.

use std::fmt;

use rand::{CryptoRng, Rng};

use crate::ciphersuite::{Ciphersuite, DleqTranscript};

/// A Chaum-Pedersen discrete logarithm equality proof.
///
/// Proves in zero-knowledge that two group elements share the same discrete logarithm (i.e., for the generator G and a known base point B, prover knows x such that A = x·G and C = x·B), without revealing x. Used to ensure correct OPRF evaluations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DLogEqualityProof<C: Ciphersuite> {
    pub(crate) e: C::Challenge,
    pub(crate) s: C::Scalar,
}

/// Error indicating that the DLog-Proof could not be verified.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_structs, reason = "Simple error for a single use")]
pub struct InvalidProof;

impl std::error::Error for InvalidProof {}

impl fmt::Display for InvalidProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid DLogProof")
    }
}

impl<C: Ciphersuite> DLogEqualityProof<C> {
    /// Creates a new `DLogEqualityProof` from existing `e` and `s` values.
    #[must_use]
    pub const fn new(e: C::Challenge, s: C::Scalar) -> Self {
        Self { e, s }
    }

    /// The Fiat-Shamir challenge.
    #[must_use]
    pub const fn e(&self) -> C::Challenge {
        self.e
    }

    /// The proof response.
    #[must_use]
    pub const fn s(&self) -> C::Scalar {
        self.s
    }

    /// Creates a Chaum-Pedersen proof which shows that C=x*B and A=x*G share the same dlog x. This proof can be verified using A, B and C.
    pub fn proof(b: C::Element, x: C::Scalar, rng: &mut (impl CryptoRng + Rng)) -> Self {
        Self::proof_with_nonce(b, x, C::random_scalar(rng))
    }

    /// [`Self::proof`] with the nonce `k`, which must be uniformly random and never reused.
    pub(crate) fn proof_with_nonce(b: C::Element, x: C::Scalar, k: C::Scalar) -> Self {
        let e = C::dleq_challenge(&DleqTranscript {
            public_key: C::generator() * x,
            blinded: b,
            evaluated: b * x,
            r1: C::generator() * k,
            r2: b * k,
        });
        let s = k + C::challenge_to_scalar(&e) * x;
        DLogEqualityProof { e, s }
    }

    /// Verifies that `public_key`=x*G and `evaluated`=x*`blinded` have the same dlog x.
    ///
    /// # Errors
    /// Returns an error if proof verification fails.
    pub fn verify(
        &self,
        public_key: C::Element,
        blinded: C::Element,
        evaluated: C::Element,
    ) -> Result<(), InvalidProof> {
        let identity = C::identity();
        if [public_key, blinded, evaluated].contains(&identity) {
            return Err(InvalidProof);
        }

        let neg_m = C::scalar_from_u64(0) - C::challenge_to_scalar(&self.e);
        let r1 = C::generator() * self.s + public_key * neg_m;
        let r2 = blinded * self.s + evaluated * neg_m;
        if r1 == identity || r2 == identity {
            return Err(InvalidProof);
        }

        let e = C::dleq_challenge(&DleqTranscript {
            public_key,
            blinded,
            evaluated,
            r1,
            r2,
        });
        if e == self.e {
            Ok(())
        } else {
            Err(InvalidProof)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::babyjubjub::BabyJubJub;

    #[test]
    fn test_dlog_equality() {
        let mut rng = rand::thread_rng();
        let x = BabyJubJub::random_scalar(&mut rng);
        let a = BabyJubJub::generator() * x;
        let b = BabyJubJub::generator() * BabyJubJub::random_scalar(&mut rng);
        let c = b * x;

        let proof = DLogEqualityProof::<BabyJubJub>::proof(b, x, &mut rng);
        proof.verify(a, b, c).expect("Can verify proof");
        let b2 = BabyJubJub::generator() * BabyJubJub::random_scalar(&mut rng);
        let invalid_proof = DLogEqualityProof::<BabyJubJub>::proof(b2, x, &mut rng);
        assert!(
            invalid_proof.verify(a, b, c).is_err(),
            "proof for another point must not verify"
        );
    }
}
