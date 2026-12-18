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
