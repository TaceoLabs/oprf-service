//! Configuration types for a TACEO:OPRF key-gen instance.

use std::{fmt, num::NonZeroU16, str::FromStr, time::Duration};

use alloy::primitives::{Address, ChainId};
use nodes_common::web3::HttpRpcProviderConfig;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer};
use url::Url;

pub use self::storage::{EnvelopeMode, StorageConfig, WriteFormatNotAllowed};

mod storage;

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

    /// The address of the `OprfKeyRegistry` contract.
    pub oprf_key_registry: Address,

    /// The id of the chain the `OprfKeyRegistry` lives on.
    ///
    /// A configuration value because it is part of everything this instance signs. The RPC has
    /// to serve this chain.
    pub chain_id: ChainId,

    /// The blockchain RPC config.
    pub rpc: HttpRpcProviderConfig,

    /// The block the registry is read at: `latest`, `safe`, `finalized` or `latest-<N>`.
    ///
    /// Defaults to `finalized`.
    #[serde(default)]
    pub block_tag: BlockTag,

    /// How often the sessions of the registry are read. Defaults to 5 seconds.
    #[serde(default = "default_session_poll_interval")]
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub session_poll_interval: Duration,
}

/// The block the registry is read at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BlockTag {
    /// The newest block.
    Latest,
    /// The newest block the node considers safe from reorgs.
    Safe,
    /// The newest finalized block.
    #[default]
    Finalized,
    /// The block this many blocks behind the newest one.
    LatestMinus(u64),
}

/// The reasons a string is not a [`BlockTag`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlockTagError {
    /// The string is neither a tag nor `latest-<N>`.
    #[error("unknown block tag {0:?}, expected latest, safe, finalized or latest-<N>")]
    Unknown(String),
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

impl OprfKeyGenServiceConfig {
    /// Creates a configuration that reads the registry at the finalized block, every 5 seconds.
    #[must_use]
    pub fn new(
        wallet_private_key: SecretString,
        peers: Vec<PinnedPeer>,
        threshold: NonZeroU16,
        oprf_key_registry: Address,
        chain_id: ChainId,
        rpc: HttpRpcProviderConfig,
    ) -> Self {
        Self {
            wallet_private_key,
            peers,
            threshold,
            oprf_key_registry,
            chain_id,
            rpc,
            block_tag: BlockTag::default(),
            session_poll_interval: default_session_poll_interval(),
        }
    }
}

const fn default_session_poll_interval() -> Duration {
    Duration::from_secs(5)
}

fn peers_from_json<'de, D>(deserializer: D) -> Result<Vec<PinnedPeer>, D::Error>
where
    D: Deserializer<'de>,
{
    let json = String::deserialize(deserializer)?;
    serde_json::from_str(&json).map_err(serde::de::Error::custom)
}

impl FromStr for BlockTag {
    type Err = BlockTagError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "latest" => Ok(Self::Latest),
            "safe" => Ok(Self::Safe),
            "finalized" => Ok(Self::Finalized),
            _ => s
                .strip_prefix("latest-")
                .filter(|offset| offset.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|offset| offset.parse().ok())
                .map(Self::LatestMinus)
                .ok_or_else(|| BlockTagError::Unknown(s.to_owned())),
        }
    }
}

impl fmt::Display for BlockTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Latest => f.write_str("latest"),
            Self::Safe => f.write_str("safe"),
            Self::Finalized => f.write_str("finalized"),
            Self::LatestMinus(offset) => write!(f, "latest-{offset}"),
        }
    }
}

impl<'de> Deserialize<'de> for BlockTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl PinnedPeer {
    /// Creates a peer from its wallet address and base URL.
    #[must_use]
    pub const fn new(address: Address, url: Url) -> Self {
        Self { address, url }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_tag_round_trips_through_its_string_form() {
        for tag in [
            BlockTag::Latest,
            BlockTag::Safe,
            BlockTag::Finalized,
            BlockTag::LatestMinus(0),
            BlockTag::LatestMinus(12),
        ] {
            assert_eq!(tag.to_string().parse::<BlockTag>(), Ok(tag));
        }
    }

    #[test]
    fn block_tag_accepts_leading_zeros() {
        assert_eq!(
            "latest-00000001".parse::<BlockTag>(),
            Ok(BlockTag::LatestMinus(1))
        );
    }

    #[test]
    fn block_tag_rejects_everything_else() {
        for invalid in [
            "",
            "pending",
            "earliest",
            "Latest",
            "latest-",
            "latest-x",
            "latest--1",
            "latest-+1",
            "latest- 1",
            "latest-1 ",
            "latest-1_000",
            "latest-\u{661}\u{662}",
            "latest+1",
            "latest-1.5",
            "12",
            "0x10",
            "latest-99999999999999999999",
        ] {
            assert_eq!(
                invalid.parse::<BlockTag>(),
                Err(BlockTagError::Unknown(invalid.to_owned())),
                "{invalid:?} must be rejected"
            );
        }
    }
}
