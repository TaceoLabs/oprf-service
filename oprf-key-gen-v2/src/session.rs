//! The sessions of the `OprfKeyRegistry`: one key generation or reshare run each.

use std::fmt;

use oprf_types::OprfKeyId;

/// The id of a session. The registry counts it up across all keys and never reuses one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SessionId(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Session {
    pub(super) id: SessionId,
    pub(super) oprf_key_id: OprfKeyId,
    pub(super) kind: SessionKind,
    /// Bitmask of the producing party ids, as the registry stores it: bit `i` is set iff party
    /// `i` is a producer. A key generation has the bits of all parties set.
    pub(super) producers: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionKind {
    KeyGen,
    Reshare,
}

/// The outcome of a finished session. The registry decides it, never the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionOutcome {
    Registered,
    Aborted,
}

impl SessionId {
    pub(super) const fn into_inner(self) -> u32 {
        self.0
    }
}

impl From<u32> for SessionId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
