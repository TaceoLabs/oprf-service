//! Distributed key generation and resharing of the `TwoHashDH` OPRF key.
//!
//! A party shares a [`SecretPolynomial`] among all parties: every party gets one [`ShareContribution`], and everyone gets the [`Commitments`].
//! A receiver gets the commitments of another party as bytes, which become [`Commitments`] only through the checks of [`Commitments::checked_from_bytes`], and verifies its contribution with [`Commitments::verify_share`].
//! In a key generation every party also publishes a [`ProofOfPossession`] for its constant term. Verifying it turns the commitments into [`ProvenCommitments`].
//! A party that holds the commitments of all senders of a run builds the [`Dealings`] from them: they give the public key and the party's own share.

mod commitments;
mod dealings;
mod polynomial;
mod proof_of_possession;

pub use commitments::{Commitments, InvalidCommitments, InvalidShare};
pub use dealings::{Dealings, InvalidContributions, InvalidDealings, InvalidSenders};
pub use polynomial::{SecretPolynomial, ShareContribution};
pub use proof_of_possession::{
    InvalidProofOfPossession, MalformedProofOfPossession, ProofOfPossession, ProvenCommitments,
};

#[cfg(test)]
const fn party(id: u16) -> crate::PartyId {
    match crate::PartyId::new(id) {
        Ok(party) => party,
        Err(_) => panic!("no test uses u16::MAX as party id"),
    }
}
