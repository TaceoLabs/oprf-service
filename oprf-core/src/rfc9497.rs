//! The RFC 9497 ciphersuites `ristretto255-SHA512` and `P384-SHA384` in VOPRF mode.
//!
//! Hash-to-group, the output hash and the DLEQ challenge follow the RFC.
//! The blinded element, the evaluated element, the aggregated proof `c ‖ s` and the output of a threshold run are therefore accepted by any RFC 9497 VOPRF client.
//! The nonce binder and the serde encodings are specific to this crate.

use std::fmt;

use digest::{Digest, typenum::Unsigned as _};
use rand::{CryptoRng, Rng};
use serde::{Deserializer, Serializer, de};
use voprf::Group;
use zeroize::Zeroizing;

use crate::ciphersuite::{Ciphersuite, DleqTranscript};

use self::sealed::Suite;

/// `"OPRFV1-" ‖ I2OSP(mode, 1) ‖ "-"` for the VOPRF mode. Followed by the suite identifier this is the `contextString` of the RFC.
const CONTEXT_PREFIX: &[u8] = b"OPRFV1-\x01-";

type Scalar<S> = <S as Suite>::Scalar;
type Element<S> = <S as Suite>::Element;
type Sha512 = <voprf::Ristretto255 as voprf::CipherSuite>::Hash;
type Sha384 = <p384::NistP384 as voprf::CipherSuite>::Hash;

/// The `ristretto255-SHA512` ciphersuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ristretto255Sha512;

/// The `P384-SHA384` ciphersuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct P384Sha384;

impl Suite for Ristretto255Sha512 {
    const ID: &'static str = <voprf::Ristretto255 as voprf::CipherSuite>::ID;
    const NONCE_COMBINER_LABEL: &'static [u8] = b"FROST_2_NONCE_COMBINER-ristretto255-SHA512";

    type Group = voprf::Ristretto255;
    type Scalar = <voprf::Ristretto255 as Group>::Scalar;
    type Element = <voprf::Ristretto255 as Group>::Elem;
    type Output = [u8; 64];

    fn hash(parts: &[&[u8]]) -> [u8; 64] {
        hash::<Sha512, 64>(parts)
    }

    fn hash_to_curve(input: &[u8], dst: &[&[u8]]) -> Element<Self> {
        voprf::Ristretto255::hash_to_curve::<Sha512>(&[input], dst)
            .expect("the DST is valid and the output length is fixed")
    }

    fn hash_to_scalar(input: &[&[u8]], dst: &[&[u8]]) -> Scalar<Self> {
        voprf::Ristretto255::hash_to_scalar::<Sha512>(input, dst)
            .expect("the DST is valid and the output length is fixed")
    }
}

impl Suite for P384Sha384 {
    const ID: &'static str = <p384::NistP384 as voprf::CipherSuite>::ID;
    const NONCE_COMBINER_LABEL: &'static [u8] = b"FROST_2_NONCE_COMBINER-P384-SHA384";

    type Group = p384::NistP384;
    type Scalar = <p384::NistP384 as Group>::Scalar;
    type Element = <p384::NistP384 as Group>::Elem;
    type Output = [u8; 48];

    fn hash(parts: &[&[u8]]) -> [u8; 48] {
        hash::<Sha384, 48>(parts)
    }

    fn hash_to_curve(input: &[u8], dst: &[&[u8]]) -> Element<Self> {
        <p384::NistP384 as Group>::hash_to_curve::<Sha384>(&[input], dst)
            .expect("the DST is valid and the output length is fixed")
    }

    fn hash_to_scalar(input: &[&[u8]], dst: &[&[u8]]) -> Scalar<Self> {
        <p384::NistP384 as Group>::hash_to_scalar::<Sha384>(input, dst)
            .expect("the DST is valid and the output length is fixed")
    }
}

impl<S: Suite> Ciphersuite for S {
    const NONCE_COMBINER_LABEL: &'static [u8] = <S as Suite>::NONCE_COMBINER_LABEL;

    type Scalar = Scalar<S>;
    type Element = Element<S>;
    type Challenge = Scalar<S>;
    type Input = [u8];
    type DomainSeparator = ();
    type Output = <S as Suite>::Output;

    fn generator() -> Element<S> {
        S::Group::base_elem()
    }

    fn identity() -> Element<S> {
        S::Group::identity_elem()
    }

    fn random_scalar(rng: &mut (impl CryptoRng + Rng)) -> Scalar<S> {
        S::Group::random_scalar(rng)
    }

    fn scalar_from_u64(v: u64) -> Scalar<S> {
        v.into()
    }

    fn invert_scalar(s: Scalar<S>) -> Option<Scalar<S>> {
        (s != 0.into()).then(|| S::Group::invert_scalar(s))
    }

    fn hash_to_group(input: &[u8]) -> Option<Element<S>> {
        // Finalize encodes the input length in two bytes
        u16::try_from(input.len()).ok()?;
        let element = S::hash_to_curve(input, &dst::<S>(b"HashToGroup-"));
        (element != S::Group::identity_elem()).then_some(element)
    }

    fn finalize((): &(), input: &[u8], unblinded: &Element<S>) -> Option<<S as Suite>::Output> {
        let input_len = u16::try_from(input.len()).ok()?.to_be_bytes();
        let unblinded = S::Group::serialize_elem(*unblinded);
        Some(S::hash(&[
            &input_len,
            input,
            &len_prefix(&unblinded),
            &unblinded,
            b"Finalize",
        ]))
    }

    /// `ComputeComposites` and the challenge of `GenerateProof` for a single element.
    ///
    /// The composite scalar `d` only depends on public values, so the nonce commitment `t3 = r·M` of the RFC is `d·r2`.
    fn dleq_challenge(transcript: &DleqTranscript<Self>) -> Scalar<S> {
        let DleqTranscript {
            public_key,
            blinded,
            evaluated,
            r1,
            r2,
        } = transcript;
        let public_key = S::Group::serialize_elem(*public_key);
        let element_len = len_prefix(&public_key);

        let seed_dst = dst::<S>(b"Seed-").concat();
        let seed = S::hash(&[&element_len, &public_key, &len_prefix(&seed_dst), &seed_dst]);
        let d = hash_to_scalar::<S>(&[
            &len_prefix(seed.as_ref()),
            seed.as_ref(),
            &0_u16.to_be_bytes(),
            &element_len,
            &S::Group::serialize_elem(*blinded),
            &element_len,
            &S::Group::serialize_elem(*evaluated),
            b"Composite",
        ]);

        let [m, z, t2, t3] =
            [*blinded * d, *evaluated * d, *r1, *r2 * d].map(S::Group::serialize_elem);
        hash_to_scalar::<S>(&[
            &element_len,
            &public_key,
            &element_len,
            &m,
            &element_len,
            &z,
            &element_len,
            &t2,
            &element_len,
            &t3,
            b"Challenge",
        ])
    }

    /// The RFC computes `s = r − c·k`.
    fn challenge_to_scalar(c: &Scalar<S>) -> Scalar<S> {
        Scalar::<S>::from(0) - *c
    }

    fn element_transcript_bytes(e: &Element<S>) -> impl AsRef<[u8]> {
        S::Group::serialize_elem(*e)
    }

    fn scalar_from_xof(xof: &mut blake3::OutputReader) -> Scalar<S> {
        let mut uniform = [0; 64];
        xof.fill(&mut uniform);
        S::hash_to_scalar(&[&uniform], &dst::<S>(b"NonceCombiner-"))
    }

    fn serialize_element<Ser: Serializer>(e: &Element<S>, s: Ser) -> Result<Ser::Ok, Ser::Error> {
        s.serialize_bytes(&S::Group::serialize_elem(*e))
    }

    fn deserialize_element<'de, D: Deserializer<'de>>(d: D) -> Result<Element<S>, D::Error> {
        let bytes = d.deserialize_bytes(BytesVisitor)?;
        decode_element::<S>(&bytes).ok_or_else(|| de::Error::custom("invalid group element"))
    }

    fn serialize_scalar<Ser: Serializer>(v: &Scalar<S>, s: Ser) -> Result<Ser::Ok, Ser::Error> {
        s.serialize_bytes(&Zeroizing::new(S::Group::serialize_scalar(*v)))
    }

    fn deserialize_scalar<'de, D: Deserializer<'de>>(d: D) -> Result<Scalar<S>, D::Error> {
        let bytes = Zeroizing::new(d.deserialize_bytes(BytesVisitor)?);
        decode_scalar::<S>(&bytes).ok_or_else(|| de::Error::custom("invalid scalar"))
    }
}

fn hash_to_scalar<S: Suite>(input: &[&[u8]]) -> Scalar<S> {
    S::hash_to_scalar(input, &dst::<S>(b"HashToScalar-"))
}

/// `label ‖ contextString`
const fn dst<S: Suite>(label: &'static [u8]) -> [&'static [u8]; 3] {
    [label, CONTEXT_PREFIX, S::ID.as_bytes()]
}

fn len_prefix(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len())
        .expect("only fixed-size encodings are prefixed")
        .to_be_bytes()
}

fn hash<H: Digest, const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = H::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()[..]
        .try_into()
        .expect("N is the output size of H")
}

/// `DeserializeElement` of the RFC: rejects the identity and everything but the canonical fixed-size encoding.
fn decode_element<S: Suite>(bytes: &[u8]) -> Option<Element<S>> {
    // voprf also accepts uncompressed SEC1 points
    if bytes.len() != <S::Group as Group>::ElemLen::USIZE {
        return None;
    }
    S::Group::deserialize_elem(bytes).ok()
}

/// `DeserializeScalar` of the RFC: rejects unreduced and wrongly sized encodings.
fn decode_scalar<S: Suite>(bytes: &[u8]) -> Option<Scalar<S>> {
    // voprf zero-pads short SEC1 scalars
    if bytes.len() != <S::Group as Group>::ScalarLen::USIZE {
        return None;
    }
    // voprf rejects zero; the comparison does not branch on single bytes, as scalars can be secret
    if bytes.iter().fold(0, |acc, byte| acc | byte) == 0 {
        return Some(0.into());
    }
    S::Group::deserialize_scalar(bytes).ok()
}

/// Accepts a byte string or, for formats without one, a sequence of bytes.
struct BytesVisitor;

impl<'de> de::Visitor<'de> for BytesVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a byte string")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
        let mut bytes = Vec::new();
        while let Some(byte) = seq.next_element()? {
            bytes.push(byte);
        }
        Ok(bytes)
    }
}

mod sealed {
    use std::{
        fmt::Debug,
        ops::{Add, Mul, Sub},
    };

    use zeroize::Zeroize;

    /// What differs between the RFC 9497 suites: the group, the hash function and the labels derived from the suite identifier.
    pub trait Suite: Copy + Debug + Eq + Send + Sync + 'static {
        /// The suite identifier of the RFC.
        const ID: &'static str;
        /// `"FROST_2_NONCE_COMBINER-" ‖ ID`
        const NONCE_COMBINER_LABEL: &'static [u8];

        /// Group operations and encodings.
        type Group: voprf::Group<Scalar = Self::Scalar, Elem = Self::Element>;
        /// The scalar type of [`Self::Group`].
        type Scalar: Copy
            + Eq
            + Debug
            + Zeroize
            + From<u64>
            + Add<Output = Self::Scalar>
            + Sub<Output = Self::Scalar>
            + Mul<Output = Self::Scalar>;
        /// The element type of [`Self::Group`].
        type Element: Copy
            + Eq
            + Debug
            + Add<Output = Self::Element>
            + Mul<Self::Scalar, Output = Self::Element>;
        /// A digest of the suite's hash function.
        type Output: AsRef<[u8]>;

        /// The suite's hash function over the concatenation of `parts`.
        fn hash(parts: &[&[u8]]) -> Self::Output;
        /// `hash_to_curve` or `hash_to_ristretto255` of RFC 9380 with `expand_message_xmd`.
        fn hash_to_curve(input: &[u8], dst: &[&[u8]]) -> Self::Element;
        /// `hash_to_field` of RFC 9380 into the scalar field with `expand_message_xmd`.
        fn hash_to_scalar(input: &[&[u8]], dst: &[&[u8]]) -> Self::Scalar;
    }
}

#[cfg(test)]
mod tests;
