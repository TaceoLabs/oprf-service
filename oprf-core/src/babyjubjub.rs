//! The `BabyJubJub` ciphersuite: Poseidon2 hashing over the BN254 scalar field, so that every hash can be recomputed inside a SNARK.

use std::{fmt, ops};

use ark_babyjubjub::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ec::{AffineRepr as _, CurveGroup as _, PrimeGroup as _};
use ark_ff::{BigInteger as _, Field as _, PrimeField as _, UniformRand as _, Zero as _};
use ark_serialize::{CanonicalDeserialize as _, CanonicalSerialize as _};
use rand::{CryptoRng, Rng};
use serde::{Deserializer, Serializer};

use crate::ciphersuite::{Ciphersuite, DleqTranscript};

pub mod mappings;

const DLOG_DS: &[u8] = b"DLOG Equality Proof";
const COMPRESSED_POINT_SIZE: usize = 32;
const SCALAR_SIZE: usize = 32;

/// The `BabyJubJub` ciphersuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BabyJubJub;

impl Ciphersuite for BabyJubJub {
    const NONCE_COMBINER_LABEL: &'static [u8] = b"FROST_2_NONCE_COMBINER";
    const ELEMENT_LEN: usize = COMPRESSED_POINT_SIZE;
    const SCALAR_LEN: usize = SCALAR_SIZE;

    type Scalar = Fr;
    type Element = Point;
    type Challenge = Fq;
    type Input = Fq;
    type DomainSeparator = Fq;
    type Output = Fq;

    fn generator() -> Point {
        Point(EdwardsProjective::generator())
    }

    fn identity() -> Point {
        Point(EdwardsProjective::zero())
    }

    fn random_scalar(rng: &mut (impl CryptoRng + Rng)) -> Fr {
        Fr::rand(rng)
    }

    fn scalar_from_u64(v: u64) -> Fr {
        Fr::from(v)
    }

    fn invert_scalar(s: Fr) -> Option<Fr> {
        s.inverse()
    }

    fn hash_to_group(input: &Fq) -> Option<Point> {
        // encode_to_curve clears the cofactor
        Some(Point(mappings::encode_to_curve(*input).into()))
    }

    fn finalize(ds: &Fq, input: &Fq, unblinded: &Point) -> Option<Fq> {
        let [x, y] = unblinded.xy();
        Some(poseidon2::bn254::t4::permutation(&[*ds, *input, x, y])[1])
    }

    fn dleq_challenge(transcript: &DleqTranscript<Self>) -> Fq {
        let DleqTranscript {
            public_key,
            blinded,
            evaluated,
            r1,
            r2,
        } = transcript;
        let generator = EdwardsAffine::generator();
        let points =
            EdwardsProjective::normalize_batch(&[public_key.0, blinded.0, evaluated.0, r1.0, r2.0]);
        let [a, b, c, r1, r2] = points[..] else {
            unreachable!("normalize_batch returns one point per input")
        };
        let hash_input = [
            Fq::from_be_bytes_mod_order(DLOG_DS),
            a.x,
            a.y,
            b.x,
            b.y,
            c.x,
            c.y,
            generator.x,
            generator.y,
            r1.x,
            r1.y,
            r2.x,
            r2.y,
            Fq::zero(),
            Fq::zero(),
            Fq::zero(),
        ];
        poseidon2::bn254::t16::permutation(&hash_input)[1]
    }

    /// Reduces the base-field challenge into the scalar field.
    ///
    /// This does not bias the result: with `p` the base-field and `q` the scalar-field modulus, `8q` exceeds `p` by less than `2^126`.
    /// A uniform element of `[0, p)` is therefore within statistical distance `2^-127` of a uniform element of `[0, 8q)`, whose reduction modulo `q` is uniform.
    fn challenge_to_scalar(c: &Fq) -> Fr {
        Fr::from_le_bytes_mod_order(&c.into_bigint().to_bytes_le())
    }

    fn element_transcript_bytes(e: &Point) -> impl AsRef<[u8]> {
        let mut bytes = [0; COMPRESSED_POINT_SIZE];
        EdwardsAffine::from(*e)
            .serialize_compressed(bytes.as_mut_slice())
            .expect("a compressed point fits the buffer");
        bytes
    }

    fn element_from_bytes(bytes: &[u8]) -> Option<Point> {
        let point = EdwardsAffine::deserialize_compressed_unchecked(bytes).ok()?;
        let point = Point::try_from(point).ok()?;
        // Rejects trailing bytes, and the second encoding of a point with x = 0: the bit for the
        // sign of x has no meaning there.
        (Self::element_transcript_bytes(&point).as_ref() == bytes).then_some(point)
    }

    fn scalar_to_bytes(s: &Fr) -> impl AsRef<[u8]> {
        let mut bytes = [0; SCALAR_SIZE];
        s.serialize_compressed(bytes.as_mut_slice())
            .expect("a scalar fits the buffer");
        bytes
    }

    fn scalar_from_bytes(bytes: &[u8]) -> Option<Fr> {
        // Without the length check, trailing bytes would be ignored.
        if bytes.len() != SCALAR_SIZE {
            return None;
        }
        Fr::deserialize_compressed(bytes).ok()
    }

    fn scalar_from_xof(xof: &mut blake3::OutputReader) -> Fr {
        // 64 bytes give enough statistical security against modulo bias
        let mut unreduced = [0; 64];
        xof.fill(&mut unreduced);
        Fr::from_le_bytes_mod_order(&unreduced)
    }

    fn serialize_element<S: Serializer>(e: &Point, s: S) -> Result<S::Ok, S::Error> {
        ark_serde_compat::babyjubjub::serialize_affine(&EdwardsAffine::from(*e), s)
    }

    fn deserialize_element<'de, D: Deserializer<'de>>(d: D) -> Result<Point, D::Error> {
        // deserialize_affine checks that the point is on the curve and in the prime-order subgroup
        ark_serde_compat::babyjubjub::deserialize_affine(d).map(|point| Point(point.into()))
    }

    fn serialize_scalar<S: Serializer>(v: &Fr, s: S) -> Result<S::Ok, S::Error> {
        ark_serde_compat::serialize_f(v, s)
    }

    fn deserialize_scalar<'de, D: Deserializer<'de>>(d: D) -> Result<Fr, D::Error> {
        ark_serde_compat::deserialize_f(d)
    }
}

/// A point in the prime-order subgroup of `BabyJubJub`.
///
/// Proof verification relies on this and does not check it again, so every way to construct a `Point` must guarantee it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Point(EdwardsProjective);

// The projective coordinates depend on the scalars a point was computed from, so only the affine form may be shown.
impl fmt::Debug for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Point")
            .field(&EdwardsAffine::from(*self))
            .finish()
    }
}

impl Point {
    /// The affine coordinates, as used for SNARK public inputs.
    #[must_use]
    pub fn xy(&self) -> [Fq; 2] {
        let affine = EdwardsAffine::from(*self);
        [affine.x, affine.y]
    }
}

impl TryFrom<EdwardsAffine> for Point {
    type Error = InvalidPoint;

    fn try_from(point: EdwardsAffine) -> Result<Self, InvalidPoint> {
        if point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve() {
            Ok(Self(point.into()))
        } else {
            Err(InvalidPoint)
        }
    }
}

impl From<Point> for EdwardsAffine {
    fn from(point: Point) -> Self {
        point.0.into_affine()
    }
}

impl ops::Add for Point {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl ops::Mul<Fr> for Point {
    type Output = Self;

    fn mul(self, rhs: Fr) -> Self {
        Self(self.0 * rhs)
    }
}

/// Error indicating a point that is not on the curve or not in the prime-order subgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidPoint;

impl fmt::Display for InvalidPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Point is not in the prime-order subgroup of BabyJubJub")
    }
}

impl std::error::Error for InvalidPoint {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scalar_survives_its_byte_encoding() {
        for scalar in [
            Fr::zero(),
            Fr::from(1),
            -Fr::from(1),
            Fr::rand(&mut rand::thread_rng()),
        ] {
            let bytes = BabyJubJub::scalar_to_bytes(&scalar);

            assert_eq!(bytes.as_ref().len(), BabyJubJub::SCALAR_LEN);
            assert_eq!(
                BabyJubJub::scalar_from_bytes(bytes.as_ref()),
                Some(scalar),
                "an encoded scalar must decode to itself"
            );
        }
    }

    #[test]
    fn rejects_a_scalar_that_is_not_reduced() {
        let largest = BabyJubJub::scalar_to_bytes(&-Fr::from(1)).as_ref().to_vec();
        let order = Fr::MODULUS.to_bytes_le();
        let mut above_the_order = order.clone();
        above_the_order[0] += 1;
        assert!(
            BabyJubJub::scalar_from_bytes(&largest).is_some(),
            "the largest scalar is reduced"
        );

        for unreduced in [order, above_the_order, vec![0xFF; SCALAR_SIZE]] {
            assert_eq!(
                BabyJubJub::scalar_from_bytes(&unreduced),
                None,
                "a second encoding of a scalar must not decode"
            );
        }
    }

    #[test]
    fn rejects_scalar_bytes_of_another_length() {
        let scalar = BabyJubJub::scalar_to_bytes(&Fr::from(7)).as_ref().to_vec();

        for wrong_length in [
            Vec::new(),
            scalar[..SCALAR_SIZE - 1].to_vec(),
            [scalar.as_slice(), &[0]].concat(),
        ] {
            assert_eq!(
                BabyJubJub::scalar_from_bytes(&wrong_length),
                None,
                "{} bytes are no scalar",
                wrong_length.len()
            );
        }
    }

    #[test]
    fn point_conversion_checks_curve_and_subgroup() {
        let generator = EdwardsAffine::generator();
        let outside_subgroup = EdwardsAffine::new_unchecked(-generator.x, -generator.y);
        let off_curve = EdwardsAffine::new_unchecked(Fq::from(1), Fq::from(1));

        Point::try_from(generator).expect("generator is valid");
        Point::try_from(EdwardsAffine::zero()).expect("identity is valid");
        Point::try_from(outside_subgroup).expect_err("point is outside the subgroup");
        Point::try_from(off_curve).expect_err("point is off the curve");
    }

    #[test]
    fn points_with_a_torsion_component_cannot_be_obtained() {
        #[derive(Debug, serde::Deserialize)]
        struct Decoded(
            #[expect(dead_code, reason = "only decoding is under test")]
            #[serde(deserialize_with = "BabyJubJub::deserialize_element")]
            Point,
        );

        let generator = EdwardsProjective::generator();
        for torsion in torsion_points() {
            for point in [torsion, generator + torsion] {
                let point = point.into_affine();
                Point::try_from(point).expect_err("try_from rejects torsion");

                let json = serde_json::json!([point.x.to_string(), point.y.to_string()]);
                serde_json::from_value::<Decoded>(json).expect_err("JSON rejects torsion");

                let mut compressed = Vec::new();
                point
                    .serialize_compressed(&mut compressed)
                    .expect("can serialize");
                assert_eq!(
                    BabyJubJub::element_from_bytes(&compressed),
                    None,
                    "the canonical encoding rejects torsion"
                );
                let mut cbor = Vec::new();
                ciborium::into_writer(&ciborium::Value::Bytes(compressed), &mut cbor)
                    .expect("can encode as CBOR");
                ciborium::from_reader::<Decoded, _>(cbor.as_slice())
                    .expect_err("CBOR rejects torsion");
            }
        }

        for input in 0..16_u64 {
            let hashed = BabyJubJub::hash_to_group(&Fq::from(input)).expect("every input maps");
            assert!(
                EdwardsAffine::from(hashed).is_in_correct_subgroup_assuming_on_curve(),
                "hash_to_group must clear the cofactor"
            );
        }
    }

    #[test]
    fn decodes_exactly_the_canonical_encoding_of_an_element() {
        let random = BabyJubJub::generator() * BabyJubJub::random_scalar(&mut rand::thread_rng());
        for element in [BabyJubJub::generator(), BabyJubJub::identity(), random] {
            let encoded = BabyJubJub::element_transcript_bytes(&element);
            let encoded = encoded.as_ref();
            assert_eq!(encoded.len(), BabyJubJub::ELEMENT_LEN, "encoded length");
            assert_eq!(
                BabyJubJub::element_from_bytes(encoded),
                Some(element),
                "an element must survive its encoding"
            );

            let too_long = [encoded, &[0]].concat();
            for wrong_length in [&encoded[1..], &too_long] {
                assert_eq!(
                    BabyJubJub::element_from_bytes(wrong_length),
                    None,
                    "an encoding of another length must be rejected"
                );
            }
        }

        // The identity has x = 0, so the bit for the sign of x has no meaning.
        let identity = BabyJubJub::identity();
        let mut second_encoding = BabyJubJub::element_transcript_bytes(&identity)
            .as_ref()
            .to_vec();
        second_encoding[BabyJubJub::ELEMENT_LEN - 1] |= 0x80;
        assert_eq!(
            BabyJubJub::element_from_bytes(&second_encoding),
            None,
            "an element must have one encoding only"
        );
    }

    /// The seven points of order 2, 4 and 8.
    fn torsion_points() -> Vec<EdwardsProjective> {
        let order_eight = (1..1000_u64)
            .filter_map(|y| EdwardsAffine::get_point_from_y_unchecked(Fq::from(y), false))
            .map(|point| point.mul_bigint(Fr::MODULUS))
            .find(|torsion| !torsion.mul_bigint([4_u64]).is_zero())
            .expect("the curve has a point of order 8");
        (1..8_u64).map(|k| order_eight.mul_bigint([k])).collect()
    }

    #[test]
    fn debug_output_is_independent_of_the_representation() {
        let computed = BabyJubJub::generator() * Fr::from(42);
        let decoded = Point::try_from(EdwardsAffine::from(computed)).expect("point is valid");
        assert_ne!(computed.0.z, decoded.0.z, "representations must differ");
        assert_eq!(format!("{computed:?}"), format!("{decoded:?}"));
    }
}
