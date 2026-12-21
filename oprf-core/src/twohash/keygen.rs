//! Distributed key generation and resharing of the `TwoHashDH` OPRF key.
//!
//! A party shares a [`SecretPolynomial`] among all parties: every party gets one [`ShareContribution`], and everyone gets the [`Commitments`].
//! A receiver decodes the commitments of another party as [`UncheckedCommitments`], which become [`Commitments`] only through [`UncheckedCommitments::check`], and verifies its contribution with [`Commitments::verify_share`].
//! In a key generation every party also publishes a [`ProofOfPossession`] for its constant term. Verifying it turns the commitments into [`ProvenCommitments`].
//! A party that holds the commitments of all senders of a run builds the [`Dealings`] from them: they give the public key and the party's own share.

mod commitments;
mod dealings;
mod polynomial;
mod proof_of_possession;

pub use commitments::{Commitments, InvalidCommitments, InvalidShare, UncheckedCommitments};
pub use dealings::{Dealings, InvalidContributions, InvalidDealings, InvalidSenders};
pub use polynomial::{SecretPolynomial, ShareContribution};
pub use proof_of_possession::{InvalidProofOfPossession, ProofOfPossession, ProvenCommitments};

#[cfg(test)]
const fn party(id: u16) -> crate::PartyId {
    crate::PartyId::new(id).expect("no test uses u16::MAX as party id")
}
