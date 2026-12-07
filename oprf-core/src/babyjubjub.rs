//! The `BabyJubJub` ciphersuite: Poseidon2 hashing over the BN254 scalar field, so that every hash can be recomputed inside a SNARK.

use std::{fmt, ops};

use ark_babyjubjub::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ec::{AffineRepr as _, CurveGroup as _, PrimeGroup as _};
use ark_ff::{BigInteger as _, Field as _, PrimeField as _, UniformRand as _, Zero as _};
use ark_serialize::CanonicalSerialize as _;
use rand::{CryptoRng, Rng};
use serde::{Deserializer, Serializer};

use crate::ciphersuite::{Ciphersuite, DleqTranscript};

pub mod mappings;

const DLOG_DS: &[u8] = b"DLOG Equality Proof";
const COMPRESSED_POINT_SIZE: usize = 32;

/// The `BabyJubJub` ciphersuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BabyJubJub;

impl Ciphersuite for BabyJubJub {
    const NONCE_COMBINER_LABEL: &'static [u8] = b"FROST_2_NONCE_COMBINER";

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
#[allow(clippy::exhaustive_structs, reason = "Simple error for a single use")]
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
    fn debug_output_is_independent_of_the_representation() {
        let computed = BabyJubJub::generator() * Fr::from(42);
        let decoded = Point::try_from(EdwardsAffine::from(computed)).expect("point is valid");
        assert_ne!(computed.0.z, decoded.0.z, "representations must differ");
        assert_eq!(format!("{computed:?}"), format!("{decoded:?}"));
    }
}
