//! The public commitments to a party's polynomial.

use crate::ciphersuite::Ciphersuite;

/// What a party publishes about its polynomial `f`: `f(0)·G`, and `f(j + 1)·G` for every party `j`.
#[derive(Debug, PartialEq, Eq)]
pub struct Commitments<C: Ciphersuite> {
    pub(super) constant_term: C::Element,
    pub(super) shares: Vec<C::Element>,
}
