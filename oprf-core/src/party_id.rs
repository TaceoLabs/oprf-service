use std::fmt;

use serde::{Deserialize, Serialize};

/// The party id of the OPRF node.
///
/// Every `u16` but `u16::MAX` is a party id: a run counts its parties in a `u16`, so no party has that id, and it would have no [`Self::evaluation_point`].
#[derive(Debug, Clone, Serialize, Deserialize, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(try_from = "u16", into = "u16")]
pub struct PartyId(u16);

/// The number is `u16::MAX`, which is not a party id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{} is not a party id", u16::MAX)]
#[non_exhaustive]
pub struct InvalidPartyId;

impl PartyId {
    /// The party with the given id.
    ///
    /// # Errors
    /// If `id` is `u16::MAX`.
    pub const fn new(id: u16) -> Result<Self, InvalidPartyId> {
        if id == u16::MAX {
            Err(InvalidPartyId)
        } else {
            Ok(Self(id))
        }
    }

    /// The ids of the parties of a run with `num_parties` parties, in ascending order.
    pub fn all(num_parties: u16) -> impl Iterator<Item = Self> {
        // The range ends before `num_parties`, so its largest id is `u16::MAX - 1`.
        (0..num_parties).map(Self)
    }

    /// Converts to a `u16`.
    #[must_use]
    pub const fn into_inner(self) -> u16 {
        self.0
    }

    /// The point at which the polynomials of a run are evaluated for this party: its id plus one, since the point zero holds the secret.
    #[must_use]
    pub const fn evaluation_point(self) -> u16 {
        self.0 + 1
    }
}

impl TryFrom<u16> for PartyId {
    type Error = InvalidPartyId;

    fn try_from(id: u16) -> Result<Self, Self::Error> {
        Self::new(id)
    }
}

impl From<PartyId> for u16 {
    fn from(value: PartyId) -> Self {
        value.0
    }
}

impl fmt::Display for PartyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PartyId({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LARGEST: u16 = u16::MAX - 1;

    #[test]
    fn every_u16_but_the_last_is_a_party_id() {
        assert_eq!(PartyId::new(LARGEST).map(PartyId::into_inner), Ok(LARGEST));
        assert_eq!(PartyId::try_from(LARGEST).map(u16::from), Ok(LARGEST));
        assert_eq!(PartyId::new(u16::MAX), Err(InvalidPartyId));
        assert_eq!(PartyId::try_from(u16::MAX), Err(InvalidPartyId));
    }

    #[test]
    fn the_evaluation_point_is_the_party_id_plus_one() {
        assert_eq!(PartyId(0).evaluation_point(), 1);
        assert_eq!(PartyId(LARGEST).evaluation_point(), u16::MAX);
    }

    #[test]
    fn lists_the_parties_of_a_run() {
        assert_eq!(
            PartyId::all(3).map(PartyId::into_inner).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(PartyId::all(u16::MAX).last(), Some(PartyId(LARGEST)));
        assert_eq!(PartyId::all(0).next(), None);
    }

    #[test]
    fn is_encoded_as_a_plain_number() {
        assert_eq!(
            serde_json::to_string(&PartyId(LARGEST)).expect("can encode"),
            "65534"
        );
        assert_eq!(
            serde_json::from_str::<PartyId>("65534").expect("can decode"),
            PartyId(LARGEST)
        );
    }

    #[test]
    fn the_last_u16_does_not_decode() {
        serde_json::from_str::<PartyId>("65535").expect_err("u16::MAX is not a party id");
    }
}
