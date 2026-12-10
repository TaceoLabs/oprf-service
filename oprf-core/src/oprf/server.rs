//! This module provides the server-side components for handling OPRF queries.
//! It is only available with the `server` feature and is intended **only** for non-threshold (single-key) OPRF scenarios.
//! In threshold OPRF protocols, these methods are replaced by secure multiparty computation (MPC) implementations.
//!
//! The server manages an OPRF secret key, responds to client queries (blinded requests), and can optionally produce a zero-knowledge
//! proof of correct evaluation.

use std::ops;

use rand::{CryptoRng, Rng};
use zeroize::ZeroizeOnDrop;

use crate::{
    ciphersuite::Ciphersuite,
    dlog_equality::DLogEqualityProof,
    oprf::{BlindedOprfRequest, BlindedOprfResponse},
};

/// OPRF server secret key (scalar).
///
/// This should be handled as a secret and is zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct OprfKey<C: Ciphersuite>(C::Scalar);

impl<C: Ciphersuite> ops::Mul<C::Element> for &OprfKey<C> {
    type Output = C::Element;

    fn mul(self, rhs: C::Element) -> Self::Output {
        rhs * self.0
    }
}

impl<C: Ciphersuite> OprfKey<C> {
    /// Generate a random OPRF key.
    pub fn random<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        OprfKey(C::random_scalar(rng))
    }

    /// Returns the public key corresponding to this OPRF secret key.
    #[must_use]
    pub fn public_key(&self) -> C::Element {
        C::generator() * self.0
    }
}

/// OPRF server, holding the OPRF key and handling blinded queries.
///
/// Only enabled for the non-threshold variant of the protocol.
pub struct OprfServer<C: Ciphersuite> {
    /// The OPRF key used for this service instance.
    pub(crate) key: OprfKey<C>,
}

impl<C: Ciphersuite> OprfServer<C> {
    /// Create a new OPRF server instance using the given key.
    #[must_use]
    pub const fn new(key: OprfKey<C>) -> Self {
        OprfServer { key }
    }

    /// Returns a reference to the OPRF server's key.
    #[must_use]
    pub const fn key(&self) -> &OprfKey<C> {
        &self.key
    }

    /// Returns the public key corresponding to the server's secret key.
    #[must_use]
    pub fn public_key(&self) -> C::Element {
        self.key.public_key()
    }

    /// Computes the blinded OPRF response for a given blinded query.
    #[must_use]
    pub fn answer_query(&self, query: &BlindedOprfRequest<C>) -> BlindedOprfResponse<C> {
        BlindedOprfResponse(&self.key * query.0)
    }

    /// Computes the blinded OPRF response and produces a zero-knowledge (discrete log equality) proof that the response was computed correctly.
    #[must_use]
    pub fn answer_query_with_proof(
        &self,
        query: &BlindedOprfRequest<C>,
    ) -> (BlindedOprfResponse<C>, DLogEqualityProof<C>) {
        let proof = DLogEqualityProof::proof(query.0, self.key.0, &mut rand::thread_rng());
        (self.answer_query(query), proof)
    }
}
