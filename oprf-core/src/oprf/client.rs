//! This module implements the client side of the OPRF protocol, including query construction, blinding and unblinding,
//! as well as proof verification. It provides methods to blind queries using random factors,
//! finalize (unblind and hash) server responses, and verify server proofs of correctness.

use std::fmt;

use crate::{
    ciphersuite::Ciphersuite,
    dlog_equality::{DLogEqualityProof, InvalidProof},
    oprf::{BlindedOprfRequest, BlindedOprfResponse, BlindingFactor, PreparedBlindingFactor},
};

/// Errors of the client side of the OPRF protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The ciphersuite does not accept the query.
    InvalidInput,
    /// The `DLog` equality proof of the server could not be verified.
    InvalidProof,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("Query is not accepted by the ciphersuite"),
            Self::InvalidProof => InvalidProof.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<InvalidProof> for Error {
    fn from(InvalidProof: InvalidProof) -> Self {
        Self::InvalidProof
    }
}

/// Blinds a query for the OPRF server.
///
/// The query is mapped to a group element, then blinded via scalar multiplication.
///
/// # Errors
/// [`Error::InvalidInput`] if the ciphersuite does not accept `query`.
///
/// # Panics
/// If the provided `blinding_factor` is 0.
pub fn blind_query<C: Ciphersuite>(
    query: &C::Input,
    blinding_factor: BlindingFactor<C>,
) -> Result<BlindedOprfRequest<C>, Error> {
    // The chance of a random blinding factor being zero is negligible, so this panics instead of returning an error.
    assert!(
        blinding_factor.beta() != C::scalar_from_u64(0),
        "blinding_factor must be != zero"
    );
    let encoded_input = C::hash_to_group(query).ok_or(Error::InvalidInput)?;
    Ok(BlindedOprfRequest(encoded_input * blinding_factor.beta()))
}

/// Unblinds an OPRF server response and hashes it to produce the final output for the query.
///
/// Performs the second hash of 2Hash-DH: `H(query, unblinded_point)`.
///
/// # Errors
/// [`Error::InvalidInput`] if the ciphersuite does not accept `query`.
pub fn finalize_query<C: Ciphersuite>(
    query: &C::Input,
    response: &BlindedOprfResponse<C>,
    blinding_factor: &PreparedBlindingFactor<C>,
    domain_separator: &C::DomainSeparator,
) -> Result<C::Output, Error> {
    let unblinded = response.unblind_response(blinding_factor);
    C::finalize(domain_separator, query, &unblinded).ok_or(Error::InvalidInput)
}

/// Verifies the discrete log equality proof, then unblinds the response and produces the final OPRF output. This method is for the non-threshold variant of the OPRF protocol.
///
/// # Errors
/// [`Error::InvalidInput`] if the ciphersuite does not accept `query`, [`Error::InvalidProof`] if the proof cannot be verified.
#[allow(
    clippy::missing_panics_doc,
    reason = "Blinding factor can always be reversed as it cannot be 0"
)]
pub fn finalize_query_and_verify_proof<C: Ciphersuite>(
    public_key: C::Element,
    query: &C::Input,
    response: &BlindedOprfResponse<C>,
    proof: &DLogEqualityProof<C>,
    blinding_factor: &PreparedBlindingFactor<C>,
    domain_separator: &C::DomainSeparator,
) -> Result<C::Output, Error> {
    let beta =
        C::invert_scalar(blinding_factor.beta_inv()).expect("Blinding factor cannot be zero");
    let blinded_query = C::hash_to_group(query).ok_or(Error::InvalidInput)? * beta;
    proof.verify(public_key, blinded_query, response.0)?;

    finalize_query(query, response, blinding_factor, domain_separator)
}
