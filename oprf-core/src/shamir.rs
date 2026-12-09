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
#[expect(
    clippy::missing_panics_doc,
    reason = "the denominator is a product of differences of distinct identifiers"
)]
pub fn single_lagrange_from_coeff<C: Ciphersuite>(my_id: u16, parties: &[u16]) -> C::Scalar {
    let mut num = C::scalar_from_u64(1);
    let mut den = C::scalar_from_u64(1);
    let i = C::scalar_from_u64(my_id.into());
    for &id in parties {
        if id != my_id {
            let j = C::scalar_from_u64(id.into());
            num = num * j;
            den = den * (j - i);
        }
    }
    num * C::invert_scalar(den).expect("the denominator is not zero")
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
