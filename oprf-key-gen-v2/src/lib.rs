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
use nodes_common::{postgres::PostgresConfig, web3::HttpRpcProviderBuilder};
use oprf_types::service::NodeInformation;
use secrecy::ExposeSecret as _;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{OprfKeyGenServiceConfig, StorageConfig},
    participants::Participants,
    reconcile::Reconciler,
    registry::Registry,
    session_driver::SessionDriver,
};

mod api;
pub mod config;
mod database;
pub mod metrics;
mod participants;
mod reconcile;
mod registry;
mod round1;
mod session;
mod session_context;
mod session_driver;
mod session_store;
#[cfg(test)]
mod test_utils;

pub use database::DatabaseError;
pub use participants::ParticipantsError;
pub use registry::RegistryError;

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

    /// The database cannot be prepared.
    #[error(transparent)]
    Database(#[from] DatabaseError),
}

/// Checks the configuration against the `OprfKeyRegistry`, prepares the database and starts to
/// follow the sessions of the registry.
///
/// The database is only touched once the registry confirmed the pinned peers and threshold: the
/// `oprf-service` of this party takes its party id and threshold from there.
///
/// Returns an `axum::Router` exposing the endpoints of the service, and the task that follows the
/// registry. The task ends when `cancellation_token` is cancelled, and cancels the token if it
/// ends for another reason.
///
/// # Exposed Routes
/// - `/health` – health endpoint.
/// - `/version` – returns the running service version.
/// - `/wallet` – returns the public Ethereum wallet address of this node.
///
/// # Errors
/// See [`StartError`].
pub async fn start(
    config: OprfKeyGenServiceConfig,
    postgres_config: &PostgresConfig,
    storage_config: StorageConfig,
    cancellation_token: CancellationToken,
) -> Result<(axum::Router, JoinHandle<()>), StartError> {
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
        .chain_id(config.chain_id)
        .build()
        .map_err(StartError::RpcProvider)?;
    let registry = Registry::new(
        provider,
        config.oprf_key_registry,
        config.chain_id,
        config.block_tag,
    );
    registry.check(&participants).await?;
    tracing::info!(
        "the registry at {} on chain {} (read at {}) matches the pinned peers and threshold",
        config.oprf_key_registry,
        config.chain_id,
        config.block_tag
    );
    let node_information = NodeInformation::new(
        participants.own_party_id(),
        wallet_address.to_string(),
        participants.threshold(),
    );
    let store = database::connect(postgres_config, storage_config, &node_information).await?;
    tracing::info!("the database is migrated and holds the node information");
    let driver = SessionDriver::new(participants, registry.chain_id(), registry.address(), store);
    let reconciler = Reconciler::new(registry, driver);
    let reconcile_task =
        tokio::spawn(reconciler.run(config.session_poll_interval, cancellation_token));
    Ok((api::routes(wallet_address), reconcile_task))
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
            1,
            HttpRpcProviderConfig::with_default_values(["http://localhost:1"]).expect("valid url"),
        )
    }

    // The wallet private key is rejected before the database is contacted.
    fn postgres_config() -> PostgresConfig {
        PostgresConfig::with_default_values(
            SecretString::from("postgres://localhost:1"),
            "key_gen".parse().expect("valid schema"),
        )
    }

    #[tokio::test]
    async fn rejects_invalid_wallet_private_key_without_echoing_it() {
        let invalid = WALLET_PRIVATE_KEY.replace('a', "g");
        let err = start(
            config(&invalid),
            &postgres_config(),
            StorageConfig::Direct,
            CancellationToken::new(),
        )
        .await
        .expect_err("invalid key");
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
