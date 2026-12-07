//! This module defines the core functionality of the OPRF protocol.
//!
//! It provides types for representing client queries, blinding factors, and blinded server responses.
//!
//! Blinding is used to ensure the server cannot learn the client’s input. The roundtrip uses a blinding factor to blind queries,
//! and unblinding after server response to recover the OPRF output. This module is shared between both the client and, under the
//! `server` feature, the server implementations.
//!
//! See the `client` module for client-side helpers, and the `server` module (when enabled) for non-threshold server operations.

use rand::{CryptoRng, Rng};

use crate::ciphersuite::Ciphersuite;

pub mod client;
#[cfg(feature = "server")]
pub mod server;

/// A blinded OPRF client request, containing the group element encoding the blinded query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedOprfRequest<C: Ciphersuite>(C::Element);

impl<C: Ciphersuite> BlindedOprfRequest<C> {
    /// Construct a new [`BlindedOprfRequest`] from a group element.
    #[must_use]
    pub const fn new(value: C::Element) -> Self {
        Self(value)
    }

    /// Returns the blinded query.
    #[must_use]
    pub const fn blinded_query(&self) -> C::Element {
        self.0
    }
}

/// The OPRF query blinding factor.
///
/// The blinding factor shall not be zero, otherwise [`BlindingFactor::prepare`] will panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindingFactor<C: Ciphersuite>(C::Scalar);

/// Error indicating an invalid blinding factor (it may not be zero).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[allow(clippy::exhaustive_structs, reason = "Simple error for a single use")]
pub struct InvalidBlindingFactor;

impl std::fmt::Display for InvalidBlindingFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid blinding factor, may not be zero")
    }
}

impl std::error::Error for InvalidBlindingFactor {}

impl<C: Ciphersuite> BlindingFactor<C> {
    /// Generate a new random blinding factor using the provided RNG.
    pub fn rand<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        Self(C::random_scalar(rng))
    }

    /// Construct a new [`BlindingFactor`] from a scalar value.
    ///
    /// Strongly prefer using [`BlindingFactor::rand`] to generate a secure random blinding factor and only use this method
    /// if you have a specific need for constructing a [`BlindingFactor`] directly.
    ///
    /// # Errors
    /// Returns [`InvalidBlindingFactor`] if the provided value is zero.
    pub fn from_scalar(value: C::Scalar) -> Result<Self, InvalidBlindingFactor> {
        if value == C::scalar_from_u64(0) {
            return Err(InvalidBlindingFactor);
        }
        Ok(Self(value))
    }

    /// Prepare the blinding factor for unblinding (by inverting the blinding scalar).
    ///
    /// # Panics
    /// This method panics if the blinding factor is 0.
    #[must_use]
    pub fn prepare(self) -> PreparedBlindingFactor<C> {
        PreparedBlindingFactor(
            C::invert_scalar(self.0).expect("Blinding factor should not be zero"),
        )
    }

    /// Returns the (non-inverted) blinding factor.
    #[must_use]
    pub const fn beta(&self) -> C::Scalar {
        self.0
    }
}

/// Prepared blinding factor, storing the inverse for unblinding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedBlindingFactor<C: Ciphersuite>(C::Scalar);

impl<C: Ciphersuite> PreparedBlindingFactor<C> {
    /// Returns the (inverted) blinding factor.
    #[must_use]
    pub const fn beta_inv(&self) -> C::Scalar {
        self.0
    }
}

/// The blinded OPRF response from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedOprfResponse<C: Ciphersuite>(C::Element);

impl<C: Ciphersuite> BlindedOprfResponse<C> {
    /// Construct a new blinded response from a group element.
    #[must_use]
    pub const fn new(p: C::Element) -> Self {
        Self(p)
    }

    /// Unblind the server response using the prepared blinding factor.
    #[must_use]
    pub fn unblind_response(&self, blinding_factor: &PreparedBlindingFactor<C>) -> C::Element {
        self.0 * blinding_factor.beta_inv()
    }

    /// Returns the group element of the response.
    #[must_use]
    pub const fn response(&self) -> C::Element {
        self.0
    }
}

#[cfg(test)]
#[cfg(feature = "server")]
mod tests {
    use ark_babyjubjub::Fq;
    use ark_ff::PrimeField as _;

    use crate::{
        babyjubjub::BabyJubJub,
        oprf::{
            self,
            server::{OprfKey, OprfServer},
        },
    };

    use super::*;

    #[test]
    fn test_oprf_determinism() {
        let mut rng = rand::thread_rng();
        let key = OprfKey::<BabyJubJub>::random(&mut rng);
        let service = OprfServer::new(key);
        let domain_separator = Fq::from_be_bytes_mod_order(b"OPRF");
        let blinding_factor = BlindingFactor::rand(&mut rng);
        let blinding_factor2 = BlindingFactor::rand(&mut rng);

        let query = Fq::from(42);
        let blinded_request =
            oprf::client::blind_query(&query, blinding_factor).expect("Can blind query");
        let blinded_request2 =
            oprf::client::blind_query(&query, blinding_factor2).expect("Can blind query");
        assert_ne!(blinded_request, blinded_request2);
        let response = service.answer_query(&blinded_request);

        let output = oprf::client::finalize_query(
            &query,
            &response,
            &blinding_factor.prepare(),
            &domain_separator,
        )
        .expect("Can finalize query");
        assert_eq!(output, expected_output(&service, query, domain_separator));

        let response2 = service.answer_query(&blinded_request2);
        let output2 = oprf::client::finalize_query(
            &query,
            &response2,
            &blinding_factor2.prepare(),
            &domain_separator,
        )
        .expect("Can finalize query");
        assert_eq!(output, output2);
    }

    #[test]
    fn test_oprf_with_proof() {
        let mut rng = rand::thread_rng();
        let key = OprfKey::<BabyJubJub>::random(&mut rng);
        let service = OprfServer::new(key);
        let public_key = service.public_key();
        let domain_separator = Fq::from_be_bytes_mod_order(b"OPRF");
        let blinding_factor = BlindingFactor::rand(&mut rng);
        let blinding_factor2 = BlindingFactor::rand(&mut rng);

        let query = Fq::from(42);
        let blinded_request =
            oprf::client::blind_query(&query, blinding_factor).expect("Can blind query");
        let blinded_request2 =
            oprf::client::blind_query(&query, blinding_factor2).expect("Can blind query");
        assert_ne!(blinded_request, blinded_request2);
        let (response, proof) = service.answer_query_with_proof(&blinded_request);

        let output = oprf::client::finalize_query_and_verify_proof(
            public_key,
            &query,
            &response,
            &proof,
            &blinding_factor.prepare(),
            &domain_separator,
        )
        .expect("Can finalize query and verify proof");
        assert_eq!(output, expected_output(&service, query, domain_separator));

        let (response2, proof2) = service.answer_query_with_proof(&blinded_request2);
        let output2 = oprf::client::finalize_query_and_verify_proof(
            public_key,
            &query,
            &response2,
            &proof2,
            &blinding_factor2.prepare(),
            &domain_separator,
        )
        .expect("Can finalize query and verify proof");
        assert_eq!(output, output2);

        let err = oprf::client::finalize_query_and_verify_proof(
            public_key,
            &query,
            &response,
            &proof2,
            &blinding_factor.prepare(),
            &domain_separator,
        )
        .expect_err("Should now fail");
        assert_eq!(err, oprf::client::Error::InvalidProof);
    }

    fn expected_output(service: &OprfServer<BabyJubJub>, query: Fq, domain_separator: Fq) -> Fq {
        let encoded = BabyJubJub::hash_to_group(&query).expect("Can hash to group");
        let [x, y] = (&service.key * encoded).xy();
        poseidon2::bn254::t4::permutation(&[domain_separator, query, x, y])[1]
    }
}
