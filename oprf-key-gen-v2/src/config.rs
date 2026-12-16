//! Configuration types for a TACEO:OPRF key-gen instance.

use std::{fmt, num::NonZeroU16};

use alloy::primitives::Address;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer};
use url::Url;

/// The configuration for TACEO:OPRF key-gen functionality.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct OprfKeyGenServiceConfig {
    /// Hex-encoded wallet private key (with or without 0x prefix).
    pub wallet_private_key: SecretString,

    /// The parties of the key generation, ordered by party id. Contains this instance as well.
    ///
    /// Written as one JSON list: `[{"address":"0x…","url":"https://…"}]`.
    #[serde(deserialize_with = "peers_from_json")]
    pub peers: Vec<PinnedPeer>,

    /// The number of parties needed to evaluate the OPRF.
    ///
    /// A configuration value because it fixes the degree of the polynomial this instance shares.
    pub threshold: NonZeroU16,
}

fn peers_from_json<'de, D>(deserializer: D) -> Result<Vec<PinnedPeer>, D::Error>
where
    D: Deserializer<'de>,
{
    let json = String::deserialize(deserializer)?;
    serde_json::from_str(&json).map_err(serde::de::Error::custom)
}

/// A party of the key generation.
///
/// The wallet addresses are the trust root between the key-gen instances. They are pinned in the
/// configuration and must never be read from the RPC.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PinnedPeer {
    /// The wallet address the party signs with.
    pub address: Address,

    /// The base URL of the party's key-gen instance.
    pub url: Url,
}

// The derived `Debug` of `Url` spans a dozen lines, which floods the config printed at startup.
impl fmt::Debug for PinnedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedPeer")
            .field("address", &self.address)
            .field("url", &self.url.as_str())
            .finish()
    }
}
