//! Distributed key generation and resharing of the `TwoHashDH` OPRF key.
//!
//! A party shares a [`SecretPolynomial`] among all parties: every party gets one [`ShareContribution`], and everyone gets the [`Commitments`].

mod commitments;
mod polynomial;

pub use commitments::Commitments;
pub use polynomial::{SecretPolynomial, ShareContribution};
