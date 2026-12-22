//! The [`Ciphersuite`] abstraction: a prime-order group together with the hashing and encoding choices of the protocol.

use std::{
    fmt::Debug,
    ops::{Add, Mul, Sub},
};

use rand::{CryptoRng, Rng};
use serde::{Deserializer, Serializer};
use zeroize::Zeroize;

/// A prime-order group and the hash functions the OPRF protocol is instantiated with.
pub trait Ciphersuite: Copy + Debug + Eq + Send + Sync + 'static {
    /// Label of the two-nonce binder hash.
    const NONCE_COMBINER_LABEL: &'static [u8];
    /// The length of the canonical encoding of an element.
    const ELEMENT_LEN: usize;
    /// The length of the canonical encoding of a scalar.
    const SCALAR_LEN: usize;

    /// An element of the scalar field of the group.
    type Scalar: Copy
        + Eq
        + Debug
        + Zeroize
        + Add<Output = Self::Scalar>
        + Sub<Output = Self::Scalar>
        + Mul<Output = Self::Scalar>;
    /// Always an element of the prime-order group.
    ///
    /// The protocol code performs no membership checks, so a suite over a curve with a cofactor must make it impossible to obtain a value outside the prime-order subgroup.
    type Element: Copy
        + Eq
        + Debug
        + Add<Output = Self::Element>
        + Mul<Self::Scalar, Output = Self::Element>;
    /// What the DLEQ proof stores next to `s`.
    type Challenge: Copy + Eq + Debug;
    /// The OPRF input.
    type Input: ?Sized;
    /// Domain separator of the output hash.
    type DomainSeparator;
    /// The OPRF output.
    type Output;

    /// The generator of the group.
    fn generator() -> Self::Element;
    /// The neutral element of the group.
    fn identity() -> Self::Element;
    /// Samples a uniform scalar.
    fn random_scalar(rng: &mut (impl CryptoRng + Rng)) -> Self::Scalar;
    /// Embeds an integer into the scalar field.
    fn scalar_from_u64(v: u64) -> Self::Scalar;
    /// `None` if `s` is zero.
    fn invert_scalar(s: Self::Scalar) -> Option<Self::Scalar>;

    /// `None` if the input is not acceptable for this suite.
    fn hash_to_group(input: &Self::Input) -> Option<Self::Element>;
    /// `None` if the input is not acceptable for this suite.
    fn finalize(
        ds: &Self::DomainSeparator,
        input: &Self::Input,
        unblinded: &Self::Element,
    ) -> Option<Self::Output>;
    /// The Fiat-Shamir challenge of the DLEQ proof.
    fn dleq_challenge(transcript: &DleqTranscript<Self>) -> Self::Challenge;
    /// The scalar `m` with `s = r + m·k`.
    fn challenge_to_scalar(c: &Self::Challenge) -> Self::Scalar;

    /// Canonical encoding absorbed by the transcript hashes, [`Self::ELEMENT_LEN`] bytes long.
    fn element_transcript_bytes(e: &Self::Element) -> impl AsRef<[u8]>;
    /// Decodes what [`Self::element_transcript_bytes`] encodes.
    ///
    /// `None` for everything else: another length, a point that is not an element of the prime-order group, and any other encoding of an element.
    fn element_from_bytes(bytes: &[u8]) -> Option<Self::Element>;
    /// Canonical encoding of a scalar, [`Self::SCALAR_LEN`] bytes long.
    fn scalar_to_bytes(s: &Self::Scalar) -> impl AsRef<[u8]>;
    /// Decodes what [`Self::scalar_to_bytes`] encodes.
    ///
    /// `None` for everything else: another length, and an encoding that is not reduced.
    fn scalar_from_bytes(bytes: &[u8]) -> Option<Self::Scalar>;
    /// Unbiased scalar from the XOF output of a transcript hash.
    fn scalar_from_xof(xof: &mut blake3::OutputReader) -> Self::Scalar;

    /// Serializes an element.
    ///
    /// # Errors
    /// If the serializer fails.
    fn serialize_element<S: Serializer>(e: &Self::Element, s: S) -> Result<S::Ok, S::Error>;
    /// Deserializes an element, rejecting everything that does not decode to an element of the prime-order group.
    ///
    /// This and [`Self::element_from_bytes`] are the only ways to obtain an element from untrusted data.
    ///
    /// # Errors
    /// If the encoding is invalid.
    fn deserialize_element<'de, D: Deserializer<'de>>(d: D) -> Result<Self::Element, D::Error>;
    /// Serializes a scalar.
    ///
    /// # Errors
    /// If the serializer fails.
    fn serialize_scalar<S: Serializer>(v: &Self::Scalar, s: S) -> Result<S::Ok, S::Error>;
    /// Deserializes a scalar, rejecting unreduced encodings.
    ///
    /// # Errors
    /// If the encoding is invalid.
    fn deserialize_scalar<'de, D: Deserializer<'de>>(d: D) -> Result<Self::Scalar, D::Error>;
}

/// The statement and the nonce commitments the DLEQ challenge is computed over.
#[allow(
    clippy::exhaustive_structs,
    reason = "the fields are the complete Chaum-Pedersen transcript"
)]
pub struct DleqTranscript<C: Ciphersuite> {
    /// `k·G`
    pub public_key: C::Element,
    /// The blinded element `B`.
    pub blinded: C::Element,
    /// `k·B`
    pub evaluated: C::Element,
    /// Nonce commitment on the generator.
    pub r1: C::Element,
    /// Nonce commitment on the blinded element.
    pub r2: C::Element,
}
