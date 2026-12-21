//! The public commitments to a party's polynomial, their encoding, and the checks a receiver runs on them.

use std::{iter, num::NonZeroU16, ops::Add};

use super::polynomial::ShareContribution;
use crate::{PartyId, ciphersuite::Ciphersuite, shamir};

/// What a party publishes about its polynomial `f`: `f(0)·G`, and `f(j + 1)·G` for every party `j`.
///
/// The commitments of another party only exist as this type once they passed [`Self::checked_from_bytes`].
#[derive(Debug, PartialEq, Eq)]
pub struct Commitments<C: Ciphersuite> {
    pub(super) constant_term: C::Element,
    pub(super) shares: Vec<C::Element>,
}

/// The reasons the commitments of another party are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidCommitments {
    /// The encoding is not as long as one commitment to the constant term and one per party.
    #[error("expected {expected} bytes of commitments, got {actual}")]
    WrongLength {
        /// The length of the commitments of a run with this number of parties.
        expected: usize,
        /// The length of the encoding.
        actual: usize,
    },

    /// A commitment is not the canonical encoding of a group element.
    #[error("a commitment is not the canonical encoding of a group element")]
    InvalidElement,

    /// A commitment is the identity.
    #[error("a commitment is the identity")]
    Identity,

    /// The commitments do not lie on one polynomial of degree at most `threshold - 1`.
    #[error("the commitments do not lie on one polynomial of degree at most threshold - 1")]
    NotOnOnePolynomial,
}

/// A contribution is not the evaluation its sender committed to for the receiving party.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the contribution does not open the commitment for the party")]
#[non_exhaustive]
pub struct InvalidShare;

impl<C: Ciphersuite> Commitments<C> {
    /// Decodes and checks the commitments another party published for a run with `num_parties` parties and the given `threshold`.
    ///
    /// The length of `bytes` is checked before any commitment is decoded, so a party cannot make the receiver validate more commitments than the run has.
    /// Every commitment must be the canonical encoding of a group element other than the identity, and all commitments must lie on one polynomial of degree at most `threshold - 1`.
    /// A lower degree passes: it cannot be told apart from an honest polynomial, and it only weakens what the sender itself contributes.
    ///
    /// # Errors
    /// If one of these conditions does not hold.
    ///
    /// # Panics
    /// If `threshold` exceeds `num_parties`.
    pub fn checked_from_bytes(
        bytes: &[u8],
        threshold: NonZeroU16,
        num_parties: u16,
    ) -> Result<Self, InvalidCommitments> {
        assert!(
            threshold.get() <= num_parties,
            "the threshold must not exceed the number of parties"
        );
        ensure_length::<C>(bytes, num_parties)?;
        let points = decode_points::<C>(bytes)?;
        ensure_no_identity::<C>(&points)?;
        ensure_one_polynomial::<C>(&points, threshold, num_parties)?;
        Ok(Self {
            constant_term: points[0],
            shares: points[1..].to_vec(),
        })
    }

    /// The encoding [`Self::checked_from_bytes`] decodes: the commitment to the constant term, then the one for party `0`, `1` and so on, each as [`Ciphersuite::ELEMENT_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(encoded_len::<C>(self.shares.len()));
        for point in iter::once(&self.constant_term).chain(&self.shares) {
            bytes.extend_from_slice(C::element_transcript_bytes(point).as_ref());
        }
        bytes
    }

    /// Checks that `contribution` is the evaluation this party committed to for `party`.
    ///
    /// # Errors
    /// If it is not, or if there is no commitment for `party`.
    pub fn verify_share(
        &self,
        party: PartyId,
        contribution: &ShareContribution<C>,
    ) -> Result<(), InvalidShare> {
        let commitment = self
            .shares
            .get(usize::from(party.into_inner()))
            .ok_or(InvalidShare)?;
        if C::generator() * contribution.0 == *commitment {
            Ok(())
        } else {
            Err(InvalidShare)
        }
    }
}

fn ensure_length<C: Ciphersuite>(bytes: &[u8], num_parties: u16) -> Result<(), InvalidCommitments> {
    let expected = encoded_len::<C>(usize::from(num_parties));
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(InvalidCommitments::WrongLength {
            expected,
            actual: bytes.len(),
        })
    }
}

/// The length of the commitment to the constant term and of one commitment per party.
const fn encoded_len<C: Ciphersuite>(num_parties: usize) -> usize {
    (num_parties + 1) * C::ELEMENT_LEN
}

/// Every commitment at the index of its evaluation point: `0` for the constant term, `j + 1` for party `j`.
fn decode_points<C: Ciphersuite>(bytes: &[u8]) -> Result<Vec<C::Element>, InvalidCommitments> {
    bytes
        .chunks_exact(C::ELEMENT_LEN)
        .map(|encoded| C::element_from_bytes(encoded).ok_or(InvalidCommitments::InvalidElement))
        .collect()
}

fn ensure_no_identity<C: Ciphersuite>(points: &[C::Element]) -> Result<(), InvalidCommitments> {
    if points.contains(&C::identity()) {
        Err(InvalidCommitments::Identity)
    } else {
        Ok(())
    }
}

/// Checks on the commitments alone that the committed values lie on one polynomial of degree at most `threshold - 1`.
///
/// Lagrange interpolation is linear in the evaluations: `f(x) = Σ λ_i(x)·f(i)` over `threshold` base points `i`, with coefficients `λ_i(x)` that depend on the evaluation points only.
/// The same combination of the commitments `f(i)·G` therefore gives `f(x)·G`, so the first `threshold` commitments determine every other one.
fn ensure_one_polynomial<C: Ciphersuite>(
    points: &[C::Element],
    threshold: NonZeroU16,
    num_parties: u16,
) -> Result<(), InvalidCommitments> {
    let base: Vec<u16> = (0..threshold.get()).collect();
    let (base_points, other_points) = points.split_at(base.len());
    for (x, &point) in (threshold.get()..=num_parties).zip(other_points) {
        if interpolate::<C>(&base, base_points, x) != point {
            return Err(InvalidCommitments::NotOnOnePolynomial);
        }
    }
    Ok(())
}

fn interpolate<C: Ciphersuite>(base: &[u16], base_points: &[C::Element], x: u16) -> C::Element {
    base.iter()
        .zip(base_points)
        .map(|(&point, &commitment)| {
            commitment * shamir::lagrange_coefficient_at::<C>(point, base, x)
        })
        .fold(C::identity(), Add::add)
}

#[cfg(test)]
mod tests {
    use ark_babyjubjub::EdwardsAffine;
    use ark_ec::AffineRepr as _;
    use ark_serialize::CanonicalSerialize as _;

    use super::*;
    use crate::{
        babyjubjub::BabyJubJub,
        twohash::keygen::{SecretPolynomial, party},
    };

    type Point = <BabyJubJub as Ciphersuite>::Element;

    /// `(threshold, num_parties)`, with the edge cases of a single comparison and of a constant polynomial.
    const SMALL_SETUPS: [(u16, u16); 3] = [(2, 3), (5, 5), (1, 5)];
    const LARGE_SETUP: (u16, u16) = (16, 31);
    const ELEMENT_LEN: usize = BabyJubJub::ELEMENT_LEN;

    #[test]
    fn honest_commitments_survive_the_wire_and_the_check() {
        for (threshold, num_parties) in SMALL_SETUPS.into_iter().chain([LARGE_SETUP]) {
            let commitments = honest(threshold, num_parties);

            let bytes = commitments.to_bytes();

            assert_eq!(
                bytes.len(),
                (usize::from(num_parties) + 1) * ELEMENT_LEN,
                "one commitment to the constant term and one per party"
            );
            assert_eq!(
                decode(&bytes, threshold, num_parties),
                Ok(commitments),
                "honest commitments for {threshold} of {num_parties} must pass unchanged"
            );
        }
    }

    #[test]
    fn rejects_a_wrong_length_before_it_decodes_a_commitment() {
        let honest = honest(2, 3).to_bytes();
        let no_group_element = [0xFF; ELEMENT_LEN];
        let expected = 4 * ELEMENT_LEN;
        assert_eq!(
            decode(&no_group_element.repeat(4), 2, 3),
            Err(InvalidCommitments::InvalidElement),
            "these bytes must not decode when their length is right"
        );

        for wrong_length in [
            Vec::new(),
            honest[1..].to_vec(),
            honest[ELEMENT_LEN..].to_vec(),
            [honest.as_slice(), &[0]].concat(),
            [honest.as_slice(), &honest[..ELEMENT_LEN]].concat(),
            no_group_element.repeat(5),
        ] {
            assert_eq!(
                decode(&wrong_length, 2, 3),
                Err(InvalidCommitments::WrongLength {
                    expected,
                    actual: wrong_length.len(),
                }),
                "{} bytes must not pass for 3 parties",
                wrong_length.len()
            );
        }
    }

    #[test]
    fn rejects_a_point_outside_the_subgroup() {
        let generator = EdwardsAffine::generator();
        // The generator plus the point of order two.
        let outside_subgroup = EdwardsAffine::new_unchecked(-generator.x, -generator.y);
        let mut encoded = [0; ELEMENT_LEN];
        outside_subgroup
            .serialize_compressed(encoded.as_mut_slice())
            .expect("a compressed point fits the buffer");

        for position in [0, 2] {
            let mut bytes = honest(2, 3).to_bytes();
            bytes[position * ELEMENT_LEN..][..ELEMENT_LEN].copy_from_slice(&encoded);

            assert_eq!(
                decode(&bytes, 2, 3),
                Err(InvalidCommitments::InvalidElement),
                "a commitment outside the subgroup at position {position} must not decode"
            );
        }
    }

    #[test]
    fn rejects_the_identity_at_every_position() {
        let slope = BabyJubJub::random_scalar(&mut rand::thread_rng());
        for root in 0..=3 {
            // f(x) = slope · (x - root) has degree 1, so only the identity at `root` is wrong.
            let points: Vec<Point> = (0..=3)
                .map(|x| BabyJubJub::generator() * (slope * (scalar(x) - scalar(root))))
                .collect();

            assert_eq!(
                decode(&encode(&points), 2, 3),
                Err(InvalidCommitments::Identity),
                "the identity at evaluation point {root} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_a_point_off_the_polynomial() {
        for (threshold, num_parties) in SMALL_SETUPS {
            let commitments = honest(threshold, num_parties);
            for position in 0..=usize::from(num_parties) {
                let mut tampered = points(&commitments);
                tampered[position] = tampered[position] + BabyJubJub::generator();

                assert_eq!(
                    decode(&encode(&tampered), threshold, num_parties),
                    Err(InvalidCommitments::NotOnOnePolynomial),
                    "a wrong point at position {position} must be rejected for {threshold} of {num_parties}"
                );
            }
        }
    }

    #[test]
    fn rejects_a_polynomial_of_higher_degree() {
        assert_eq!(
            decode(&honest(4, 5).to_bytes(), 3, 5),
            Err(InvalidCommitments::NotOnOnePolynomial),
            "a polynomial of degree 3 must not pass for threshold 3"
        );
    }

    #[test]
    #[should_panic(expected = "the threshold must not exceed the number of parties")]
    fn panics_when_the_threshold_exceeds_the_parties() {
        let _unreachable = decode(&honest(2, 3).to_bytes(), 4, 3);
    }

    #[test]
    fn accepts_the_contribution_of_each_party() {
        let polynomial = SecretPolynomial::random(&mut rand::thread_rng(), non_zero(2));
        let commitments: Commitments<BabyJubJub> = polynomial.commitments(3);

        for party in PartyId::all(3) {
            assert_eq!(
                commitments.verify_share(party, &polynomial.share_for(party)),
                Ok(()),
                "{party} must be able to verify its own contribution"
            );
        }
    }

    #[test]
    fn rejects_the_contribution_of_another_party() {
        let polynomial = SecretPolynomial::random(&mut rand::thread_rng(), non_zero(2));
        let commitments: Commitments<BabyJubJub> = polynomial.commitments(3);

        assert_eq!(
            commitments.verify_share(party(0), &polynomial.share_for(party(1))),
            Err(InvalidShare),
            "the contribution of party 1 must not verify for party 0"
        );
    }

    #[test]
    fn rejects_a_party_without_a_commitment() {
        let polynomial = SecretPolynomial::random(&mut rand::thread_rng(), non_zero(2));
        let commitments: Commitments<BabyJubJub> = polynomial.commitments(3);

        assert_eq!(
            commitments.verify_share(party(3), &polynomial.share_for(party(3))),
            Err(InvalidShare),
            "there is no commitment for a fourth party"
        );
    }

    fn honest(threshold: u16, num_parties: u16) -> Commitments<BabyJubJub> {
        SecretPolynomial::random(&mut rand::thread_rng(), non_zero(threshold))
            .commitments(num_parties)
    }

    fn decode(
        bytes: &[u8],
        threshold: u16,
        num_parties: u16,
    ) -> Result<Commitments<BabyJubJub>, InvalidCommitments> {
        Commitments::checked_from_bytes(bytes, non_zero(threshold), num_parties)
    }

    /// The encoding of commitments that need not pass the check.
    fn encode(points: &[Point]) -> Vec<u8> {
        points
            .iter()
            .flat_map(|point| {
                BabyJubJub::element_transcript_bytes(point)
                    .as_ref()
                    .to_vec()
            })
            .collect()
    }

    fn points(commitments: &Commitments<BabyJubJub>) -> Vec<Point> {
        iter::once(commitments.constant_term)
            .chain(commitments.shares.iter().copied())
            .collect()
    }

    fn non_zero(threshold: u16) -> NonZeroU16 {
        NonZeroU16::new(threshold).expect("is not zero")
    }

    fn scalar(value: u16) -> <BabyJubJub as Ciphersuite>::Scalar {
        BabyJubJub::scalar_from_u64(value.into())
    }
}
