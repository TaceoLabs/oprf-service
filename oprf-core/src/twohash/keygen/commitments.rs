//! The public commitments to a party's polynomial, and the checks a receiver runs on them.

use std::{iter, num::NonZeroU16, ops::Add};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::polynomial::ShareContribution;
use crate::{PartyId, ciphersuite::Ciphersuite, shamir};

/// What a party publishes about its polynomial `f`: `f(0)·G`, and `f(j + 1)·G` for every party `j`.
///
/// The commitments of another party only exist as this type once they passed [`UncheckedCommitments::check`].
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(bound = "")]
pub struct Commitments<C: Ciphersuite> {
    #[serde(skip)]
    pub(super) threshold: NonZeroU16,
    #[serde(serialize_with = "C::serialize_element")]
    pub(super) constant_term: C::Element,
    #[serde(serialize_with = "serialize_elements::<C, _>")]
    pub(super) shares: Vec<C::Element>,
}

/// The commitments of another party as they were decoded, before any check.
///
/// Decoding validates every share commitment it is given, because only [`Self::check`] knows the number of parties.
/// Limit the size of the encoding before decoding data from another party.
#[derive(Debug, Deserialize)]
#[serde(bound = "")]
pub struct UncheckedCommitments<C: Ciphersuite> {
    #[serde(deserialize_with = "C::deserialize_element")]
    constant_term: C::Element,
    #[serde(deserialize_with = "deserialize_elements::<C, _>")]
    shares: Vec<C::Element>,
}

/// The reasons the commitments of another party are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidCommitments {
    /// There is not exactly one share commitment per party.
    #[error("expected one share commitment for each of the {expected} parties, got {actual}")]
    WrongShareCount {
        /// The number of parties.
        expected: u16,
        /// The number of share commitments.
        actual: usize,
    },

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

#[derive(Serialize, Deserialize)]
#[serde(transparent, bound = "")]
struct EncodedElement<C: Ciphersuite>(
    #[serde(
        serialize_with = "C::serialize_element",
        deserialize_with = "C::deserialize_element"
    )]
    C::Element,
);

impl<C: Ciphersuite> UncheckedCommitments<C> {
    /// Checks the commitments of a party for a run with `num_parties` parties and the given `threshold`.
    ///
    /// There must be one share commitment per party, no commitment may be the identity, and all commitments must lie on one polynomial of degree at most `threshold - 1`.
    /// A lower degree passes: it cannot be told apart from an honest polynomial, and it only weakens what the sender itself contributes.
    ///
    /// # Errors
    /// If one of these conditions does not hold.
    ///
    /// # Panics
    /// If `threshold` exceeds `num_parties`.
    pub fn check(
        self,
        threshold: NonZeroU16,
        num_parties: u16,
    ) -> Result<Commitments<C>, InvalidCommitments> {
        assert!(
            threshold.get() <= num_parties,
            "the threshold must not exceed the number of parties"
        );
        self.ensure_share_count(num_parties)?;
        let points = self.points();
        ensure_no_identity::<C>(&points)?;
        ensure_one_polynomial::<C>(&points, threshold, num_parties)?;
        Ok(Commitments {
            threshold,
            constant_term: self.constant_term,
            shares: self.shares,
        })
    }

    fn ensure_share_count(&self, num_parties: u16) -> Result<(), InvalidCommitments> {
        if self.shares.len() == usize::from(num_parties) {
            Ok(())
        } else {
            Err(InvalidCommitments::WrongShareCount {
                expected: num_parties,
                actual: self.shares.len(),
            })
        }
    }

    /// Every commitment at the index of its evaluation point: `0` for the constant term, `j + 1` for party `j`.
    fn points(&self) -> Vec<C::Element> {
        iter::once(self.constant_term)
            .chain(self.shares.iter().copied())
            .collect()
    }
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

impl<C: Ciphersuite> Commitments<C> {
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

fn serialize_elements<C: Ciphersuite, S: Serializer>(
    elements: &[C::Element],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(elements.iter().copied().map(EncodedElement::<C>))
}

fn deserialize_elements<'de, C: Ciphersuite, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<C::Element>, D::Error> {
    let elements = Vec::<EncodedElement<C>>::deserialize(deserializer)?;
    Ok(elements.into_iter().map(|element| element.0).collect())
}

#[cfg(test)]
mod tests {
    use ark_babyjubjub::EdwardsAffine;
    use ark_ec::AffineRepr as _;
    use serde_json::json;

    use super::*;
    use crate::{babyjubjub::BabyJubJub, twohash::keygen::SecretPolynomial};

    type Unchecked = UncheckedCommitments<BabyJubJub>;
    type Point = <BabyJubJub as Ciphersuite>::Element;

    /// `(threshold, num_parties)`, with the edge cases of a single comparison and of a constant polynomial.
    const SMALL_SETUPS: [(u16, u16); 3] = [(2, 3), (5, 5), (1, 5)];
    const LARGE_SETUP: (u16, u16) = (16, 31);

    #[test]
    fn honest_commitments_survive_the_wire_and_the_check() {
        for (threshold, num_parties) in SMALL_SETUPS.into_iter().chain([LARGE_SETUP]) {
            let commitments = honest(threshold, num_parties);

            let json = serde_json::to_string(&commitments).expect("can serialize as JSON");
            let from_json: Unchecked = serde_json::from_str(&json).expect("can decode JSON");
            let mut cbor = Vec::new();
            ciborium::into_writer(&commitments, &mut cbor).expect("can serialize as CBOR");
            let from_cbor: Unchecked =
                ciborium::from_reader(cbor.as_slice()).expect("can decode CBOR");

            for decoded in [from_json, from_cbor] {
                assert_eq!(
                    decoded.check(non_zero(threshold), num_parties).as_ref(),
                    Ok(&commitments),
                    "honest commitments for {threshold} of {num_parties} must pass unchanged"
                );
            }
        }
    }

    #[test]
    fn decoding_rejects_a_point_outside_the_subgroup() {
        let generator = EdwardsAffine::generator();
        // The generator plus the point of order two.
        let outside_subgroup = json!([(-generator.x).to_string(), (-generator.y).to_string()]);
        let honest = serde_json::to_value(honest(2, 3)).expect("can serialize as JSON");

        let mut constant_term = honest.clone();
        constant_term["constant_term"] = outside_subgroup.clone();
        let mut share = honest;
        share["shares"][1] = outside_subgroup;

        for (encoded, position) in [(constant_term, "constant term"), (share, "share")] {
            serde_json::from_value::<Unchecked>(encoded).expect_err(&format!(
                "a {position} commitment outside the subgroup must not decode"
            ));
        }
    }

    #[test]
    fn rejects_a_wrong_number_of_share_commitments() {
        for actual in [2, 4] {
            assert_eq!(
                unchecked(&honest(2, actual)).check(non_zero(2), 3),
                Err(InvalidCommitments::WrongShareCount {
                    expected: 3,
                    actual: usize::from(actual),
                }),
                "commitments for {actual} parties must not pass for 3 parties"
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
            let commitments = Unchecked {
                constant_term: points[0],
                shares: points[1..].to_vec(),
            };

            assert_eq!(
                commitments.check(non_zero(2), 3),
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
                let mut tampered = unchecked(&commitments);
                let point = match position.checked_sub(1) {
                    None => &mut tampered.constant_term,
                    Some(party) => &mut tampered.shares[party],
                };
                *point = *point + BabyJubJub::generator();

                assert_eq!(
                    tampered.check(non_zero(threshold), num_parties),
                    Err(InvalidCommitments::NotOnOnePolynomial),
                    "a wrong point at position {position} must be rejected for {threshold} of {num_parties}"
                );
            }
        }
    }

    #[test]
    fn rejects_a_polynomial_of_higher_degree() {
        assert_eq!(
            unchecked(&honest(4, 5)).check(non_zero(3), 5),
            Err(InvalidCommitments::NotOnOnePolynomial),
            "a polynomial of degree 3 must not pass for threshold 3"
        );
    }

    #[test]
    #[should_panic(expected = "the threshold must not exceed the number of parties")]
    fn panics_when_the_threshold_exceeds_the_parties() {
        let _unreachable = unchecked(&honest(2, 3)).check(non_zero(4), 3);
    }

    #[test]
    fn accepts_the_contribution_of_each_party() {
        let polynomial = SecretPolynomial::random(&mut rand::thread_rng(), non_zero(2));
        let commitments: Commitments<BabyJubJub> = polynomial.commitments(3);

        for party in (0..3).map(PartyId) {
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
            commitments.verify_share(PartyId(0), &polynomial.share_for(PartyId(1))),
            Err(InvalidShare),
            "the contribution of party 1 must not verify for party 0"
        );
    }

    #[test]
    fn rejects_a_party_without_a_commitment() {
        let polynomial = SecretPolynomial::random(&mut rand::thread_rng(), non_zero(2));
        let commitments: Commitments<BabyJubJub> = polynomial.commitments(3);

        assert_eq!(
            commitments.verify_share(PartyId(3), &polynomial.share_for(PartyId(3))),
            Err(InvalidShare),
            "there is no commitment for a fourth party"
        );
    }

    fn honest(threshold: u16, num_parties: u16) -> Commitments<BabyJubJub> {
        SecretPolynomial::random(&mut rand::thread_rng(), non_zero(threshold))
            .commitments(num_parties)
    }

    fn unchecked(commitments: &Commitments<BabyJubJub>) -> Unchecked {
        UncheckedCommitments {
            constant_term: commitments.constant_term,
            shares: commitments.shares.clone(),
        }
    }

    fn non_zero(threshold: u16) -> NonZeroU16 {
        NonZeroU16::new(threshold).expect("is not zero")
    }

    fn scalar(value: u16) -> <BabyJubJub as Ciphersuite>::Scalar {
        BabyJubJub::scalar_from_u64(value.into())
    }
}
