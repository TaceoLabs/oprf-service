//! This crate provides the OPRF key generation functionality for TACEO:OPRF without on-chain
//! verification (OIP-101).
//!
//! The key-gen instances run the distributed key generation between each other. The
//! `OprfKeyRegistry` only starts a run and registers its result.
//!
//! This crate lives next to `taceo-oprf-key-gen` until it replaces it.

use std::str::FromStr as _;

use alloy::{
    primitives::Address,
    signers::local::{LocalSignerError, PrivateKeySigner},
    transports::TransportError,
};
use nodes_common::web3::HttpRpcProviderBuilder;
use secrecy::ExposeSecret as _;

use crate::{config::OprfKeyGenServiceConfig, participants::Participants};

mod api;
pub mod config;
mod participants;
mod registry;

pub use participants::ParticipantsError;
pub use registry::RegistryError;

/// Checks the configuration against the `OprfKeyRegistry` and returns an `axum::Router` exposing
/// the endpoints of the service.
///
/// # Exposed Routes
/// - `/health` – health endpoint.
/// - `/version` – returns the running service version.
/// - `/wallet` – returns the public Ethereum wallet address of this node.
///
/// # Errors
/// See [`StartError`].
pub async fn start(config: OprfKeyGenServiceConfig) -> Result<axum::Router, StartError> {
    tracing::info!("init oprf key-gen service..");
    let wallet_address = wallet_address(&config)?;
    tracing::info!("my wallet address: {wallet_address}");
    let participants = Participants::new(config.peers, wallet_address, config.threshold)?;
    tracing::info!(
        "we are {} of {} parties with threshold {}",
        participants.own_party_id(),
        participants.num_parties(),
        participants.threshold()
    );
    let provider = HttpRpcProviderBuilder::with_config(&config.rpc)
        .build()
        .map_err(StartError::RpcProvider)?;
    registry::check(
        &provider,
        config.oprf_key_registry,
        config.block_tag,
        &participants,
    )
    .await?;
    tracing::info!(
        "the registry at {} (read at {}) matches the pinned peers and threshold",
        config.oprf_key_registry,
        config.block_tag
    );
    Ok(api::routes(wallet_address))
}

/// The reasons [`start`] fails.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The configured wallet private key cannot be parsed.
    #[error("invalid wallet private key")]
    InvalidWalletPrivateKey(#[source] LocalSignerError),

    /// The pinned peers cannot be used for the key generation.
    #[error(transparent)]
    Participants(#[from] ParticipantsError),

    /// The RPC provider cannot be built.
    #[error("cannot build the RPC provider")]
    RpcProvider(#[source] TransportError),

    /// The registry cannot be checked or does not match the pinned configuration.
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

fn wallet_address(config: &OprfKeyGenServiceConfig) -> Result<Address, StartError> {
    let private_key = PrivateKeySigner::from_str(config.wallet_private_key.expose_secret())
        .map_err(StartError::InvalidWalletPrivateKey)?;
    Ok(private_key.address())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use nodes_common::web3::HttpRpcProviderConfig;
    use secrecy::SecretString;

    use super::*;
    use crate::config::PinnedPeer;

    // First account of the default anvil mnemonic.
    const WALLET_PRIVATE_KEY: &str =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const WALLET_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    // The wallet private key is rejected before the RPC is contacted.
    fn config(wallet_private_key: &str) -> OprfKeyGenServiceConfig {
        let own_peer = PinnedPeer::new(
            WALLET_ADDRESS.parse().expect("valid address"),
            "https://key-gen.example".parse().expect("valid url"),
        );
        OprfKeyGenServiceConfig::new(
            SecretString::from(wallet_private_key),
            vec![own_peer],
            NonZeroU16::MIN,
            Address::ZERO,
            HttpRpcProviderConfig::with_default_values(["http://localhost:1"]).expect("valid url"),
        )
    }

    #[tokio::test]
    async fn rejects_invalid_wallet_private_key_without_echoing_it() {
        let invalid = WALLET_PRIVATE_KEY.replace('a', "g");
        let err = start(config(&invalid)).await.expect_err("invalid key");
        assert!(
            matches!(err, StartError::InvalidWalletPrivateKey(_)),
            "unexpected error: {err:?}"
        );
        assert!(
            !format!("{err:?}").contains(invalid.trim_start_matches("0x")),
            "the error must not contain the key"
        );
    }
}
