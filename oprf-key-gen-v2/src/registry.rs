//! Checks that the pinned configuration and the `OprfKeyRegistry` describe the same setup.

use std::num::NonZeroU16;

use alloy::{
    eips::{BlockId, BlockNumberOrTag},
    primitives::Address,
    providers::{MulticallError, Provider as _},
    transports::TransportError,
};
use nodes_common::web3::{self, erc165::ERC165};
use oprf_types::chain::v3::{self, IOprfKeyRegistryV3};

use crate::{config::BlockTag, participants::Participants};

/// The reasons the registry cannot be used with the pinned configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// The newest block number could not be fetched.
    #[error("cannot fetch the block number")]
    BlockNumber(#[source] TransportError),

    /// The call that reads the registry failed.
    #[error("registry call failed")]
    Call(#[from] MulticallError),

    /// The contract does not report `IOprfKeyRegistryV3` through ERC165.
    #[error("the registry is not an OprfKeyRegistryV3")]
    NotV3,

    /// The registered peers are not the pinned peers, or not in the same order.
    #[error("the registered peers {registered:?} differ from the pinned peers {pinned:?}")]
    PeersMismatch {
        /// The pinned wallet addresses, ordered by party id.
        pinned: Vec<Address>,
        /// The registered wallet addresses, ordered by party id.
        registered: Vec<Address>,
    },

    /// The registered threshold is not the configured one.
    #[error("the registered threshold {registered} differs from the configured {configured}")]
    ThresholdMismatch {
        /// The configured threshold.
        configured: NonZeroU16,
        /// The registered threshold.
        registered: u16,
    },
}

/// Fails unless the registry at `block_tag` is an `OprfKeyRegistryV3` whose peers and threshold
/// equal the pinned ones.
pub(super) async fn check(
    provider: &web3::HttpRpcProvider,
    oprf_key_registry: Address,
    block_tag: BlockTag,
    participants: &Participants,
) -> Result<(), RegistryError> {
    let block = resolve_block(provider, block_tag).await?;
    let registry = IOprfKeyRegistryV3::new(oprf_key_registry, provider.inner());
    let erc165 = ERC165::new(oprf_key_registry, provider.inner());
    // One `eth_call`, so all values are from the same block even when `block` is a moving tag.
    let (is_v3, registered_peers, registered_threshold) = provider
        .multicall()
        .add(erc165.supportsInterface(v3::INTERFACE_ID))
        .add(registry.getPeerAddresses())
        .add(registry.threshold())
        .block(block)
        .aggregate()
        .await?;
    if !is_v3 {
        return Err(RegistryError::NotV3);
    }
    ensure_same_peers(participants, registered_peers)?;
    ensure_same_threshold(participants, registered_threshold)
}

async fn resolve_block(
    provider: &web3::HttpRpcProvider,
    block_tag: BlockTag,
) -> Result<BlockId, RegistryError> {
    let tag = match block_tag {
        BlockTag::Latest => BlockNumberOrTag::Latest,
        BlockTag::Safe => BlockNumberOrTag::Safe,
        BlockTag::Finalized => BlockNumberOrTag::Finalized,
        BlockTag::LatestMinus(offset) => {
            let latest = provider
                .get_block_number()
                .await
                .map_err(RegistryError::BlockNumber)?;
            BlockNumberOrTag::Number(latest.saturating_sub(offset))
        }
    };
    Ok(BlockId::Number(tag))
}

fn ensure_same_peers(
    participants: &Participants,
    registered: Vec<Address>,
) -> Result<(), RegistryError> {
    let pinned = participants.addresses();
    if pinned == registered {
        Ok(())
    } else {
        Err(RegistryError::PeersMismatch { pinned, registered })
    }
}

const fn ensure_same_threshold(
    participants: &Participants,
    registered: u16,
) -> Result<(), RegistryError> {
    let configured = participants.threshold();
    if configured.get() == registered {
        Ok(())
    } else {
        Err(RegistryError::ThresholdMismatch {
            configured,
            registered,
        })
    }
}
