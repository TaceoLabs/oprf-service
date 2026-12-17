//! Distributed key generation and resharing of the `TwoHashDH` OPRF key.
//!
//! A party shares a [`SecretPolynomial`] among all parties: every party gets one [`ShareContribution`], and everyone gets the [`Commitments`].
//! A receiver decodes the commitments of another party as [`UncheckedCommitments`], which become [`Commitments`] only through [`UncheckedCommitments::check`], and verifies its contribution with [`Commitments::verify_share`].

mod commitments;
mod polynomial;

pub use commitments::{Commitments, InvalidCommitments, InvalidShare, UncheckedCommitments};
pub use polynomial::{SecretPolynomial, ShareContribution};
