//! Utilities for Lagrange interpolation and polynomial evaluation over finite fields.
//
//! Provides functions to compute Lagrange coefficients, evaluate polynomials, and reconstruct secrets from shares.

use std::ops::{Add, Mul};

use crate::ciphersuite::Ciphersuite;

/// Computes the Lagrange coefficients (for interpolating at zero) of all provided party identifiers.
///
/// Duplicates in `parties` are not detected and yield wrong coefficients.
#[must_use]
pub fn lagrange_from_coeff<C: Ciphersuite>(parties: &[u16]) -> Vec<C::Scalar> {
    parties
        .iter()
        .map(|&id| single_lagrange_from_coeff::<C>(id, parties))
        .collect()
}

/// Computes the Lagrange coefficient (for interpolating at zero) of `my_id` within `parties`.
///
/// Duplicates in `parties` are not detected and yield a wrong coefficient.
#[must_use]
pub fn single_lagrange_from_coeff<C: Ciphersuite>(my_id: u16, parties: &[u16]) -> C::Scalar {
    lagrange_coefficient_at::<C>(my_id, parties, 0)
}

/// Computes the Lagrange coefficient of `point` within `points` for interpolating at `x`.
///
/// Duplicates in `points` are not detected and yield a wrong coefficient.
pub(crate) fn lagrange_coefficient_at<C: Ciphersuite>(
    point: u16,
    points: &[u16],
    x: u16,
) -> C::Scalar {
    let mut num = C::scalar_from_u64(1);
    let mut den = C::scalar_from_u64(1);
    let x = C::scalar_from_u64(x.into());
    let i = C::scalar_from_u64(point.into());
    for &other in points {
        if other != point {
            let j = C::scalar_from_u64(other.into());
            num = num * (x - j);
            den = den * (i - j);
        }
    }
    num * C::invert_scalar(den).expect("the denominator is a product of non-zero differences")
}

/// Evaluates the polynomial with coefficients `poly` (low to high degree) at `x`.
///
/// # Panics
/// If the provided polynomial is empty.
pub fn evaluate_poly<F: Copy + Add<Output = F> + Mul<Output = F>>(poly: &[F], x: F) -> F {
    let mut iter = poly.iter().rev();
    let mut eval = *iter.next().expect("Poly must not be empty");
    for &coeff in iter {
        eval = eval * x + coeff;
    }
    eval
}

/// Recovers the secret by combining shares with their Lagrange coefficients.
///
/// # Panics
/// If `shares` and `lagrange` differ in length or are empty.
pub fn reconstruct<F: Copy + Add<Output = F> + Mul<Output = F>>(shares: &[F], lagrange: &[F]) -> F {
    assert_eq!(
        shares.len(),
        lagrange.len(),
        "Shares and lagrange coeffs must be same length"
    );
    shares
        .iter()
        .zip(lagrange)
        .map(|(&share, &coeff)| share * coeff)
        .reduce(Add::add)
        .expect("Shares must not be empty")
}

#[cfg(test)]
pub(crate) mod test_utils {
    use ark_babyjubjub::{EdwardsProjective, Fr};
    use rand::{Rng, seq::IteratorRandom as _};

    use crate::{
        babyjubjub::BabyJubJub,
        shamir::{lagrange_from_coeff, reconstruct},
    };

    pub(crate) fn reconstruct_random_shares(
        shares: &[Fr],
        degree: usize,
        rng: &mut impl Rng,
    ) -> Fr {
        let (shares, lagrange) = random_subset(shares, degree, rng);
        reconstruct(&shares, &lagrange)
    }

    pub(crate) fn reconstruct_random_pointshares(
        shares: &[EdwardsProjective],
        degree: usize,
        rng: &mut impl Rng,
    ) -> EdwardsProjective {
        let (shares, lagrange) = random_subset(shares, degree, rng);
        shares.iter().zip(lagrange).map(|(&s, l)| s * l).sum()
    }

    fn random_subset<T: Copy>(
        shares: &[T],
        degree: usize,
        rng: &mut impl Rng,
    ) -> (Vec<T>, Vec<Fr>) {
        let num_parties = u16::try_from(shares.len()).expect("Fits into u16");
        let parties = (1..=num_parties).choose_multiple(rng, degree + 1);
        let shares = parties
            .iter()
            .map(|&i| shares[usize::from(i) - 1])
            .collect();
        (shares, lagrange_from_coeff::<BabyJubJub>(&parties))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::babyjubjub::BabyJubJub;

    #[test]
    fn interpolates_at_an_arbitrary_point() {
        let mut rng = rand::thread_rng();
        let polynomial: Vec<_> = (0..4)
            .map(|_| BabyJubJub::random_scalar(&mut rng))
            .collect();
        let evaluate = |x: u16| evaluate_poly(&polynomial, BabyJubJub::scalar_from_u64(x.into()));
        // An odd number of other points, so that a sign error in the coefficient does not cancel.
        let points = [1, 4, 6, 7];

        for x in [0, 2, 9] {
            let interpolated = points
                .iter()
                .map(|&point| {
                    lagrange_coefficient_at::<BabyJubJub>(point, &points, x) * evaluate(point)
                })
                .reduce(Add::add)
                .expect("there are points");

            assert_eq!(
                interpolated,
                evaluate(x),
                "four points must determine a polynomial of degree three at {x}"
            );
        }
    }
}
