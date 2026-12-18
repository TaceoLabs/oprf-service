use std::fmt;

use serde::{Deserialize, Serialize};

/// The party id of the OPRF node.
#[derive(Debug, Clone, Serialize, Deserialize, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(
    clippy::exhaustive_structs,
    reason = "constructed by consumers with the tuple constructor"
)]
pub struct PartyId(pub u16);

impl PartyId {
    /// Converts to a `u16`.
    #[must_use]
    pub const fn into_inner(self) -> u16 {
        self.0
    }

    /// The point at which the polynomials of a run are evaluated for this party: its id plus one, since the point zero holds the secret.
    ///
    /// # Panics
    /// If the party id is `u16::MAX`. A run counts its parties in a `u16`, so no party has it.
    #[must_use]
    pub const fn evaluation_point(self) -> u16 {
        self.0
            .checked_add(1)
            .expect("the party id u16::MAX has no evaluation point")
    }
}

impl fmt::Display for PartyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PartyId({})", self.0)
    }
}

impl From<u16> for PartyId {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<PartyId> for u16 {
    fn from(value: PartyId) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_evaluation_point_is_the_party_id_plus_one() {
        assert_eq!(PartyId(0).evaluation_point(), 1);
        assert_eq!(PartyId(u16::MAX - 1).evaluation_point(), u16::MAX);
    }

    #[test]
    #[should_panic(expected = "the party id u16::MAX has no evaluation point")]
    fn the_last_u16_has_no_evaluation_point() {
        let _unreachable = PartyId(u16::MAX).evaluation_point();
    }
}
