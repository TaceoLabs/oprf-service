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
};
use secrecy::ExposeSecret as _;

use crate::config::OprfKeyGenServiceConfig;

mod api;
pub mod config;

/// Starts the OPRF key generation service and returns an `axum::Router` exposing its endpoints.
///
/// # Exposed Routes
/// - `/health` – health endpoint.
/// - `/version` – returns the running service version.
/// - `/wallet` – returns the public Ethereum wallet address of this node.
///
/// # Errors
/// See [`StartError`].
pub fn start(config: &OprfKeyGenServiceConfig) -> Result<axum::Router, StartError> {
    tracing::info!("init oprf key-gen service..");
    let wallet_address = wallet_address(config)?;
    tracing::info!("my wallet address: {wallet_address}");
    Ok(api::routes(wallet_address))
}

/// The reasons [`start`] fails.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The configured wallet private key cannot be parsed.
    #[error("invalid wallet private key")]
    InvalidWalletPrivateKey(#[source] LocalSignerError),
}

fn wallet_address(config: &OprfKeyGenServiceConfig) -> Result<Address, StartError> {
    let private_key = PrivateKeySigner::from_str(config.wallet_private_key.expose_secret())
        .map_err(StartError::InvalidWalletPrivateKey)?;
    Ok(private_key.address())
}

#[cfg(test)]
mod tests {
    use axum_test::TestServer;
    use secrecy::SecretString;

    use super::*;

    // First account of the default anvil mnemonic.
    const WALLET_PRIVATE_KEY: &str =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const WALLET_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    fn config(wallet_private_key: &str) -> OprfKeyGenServiceConfig {
        OprfKeyGenServiceConfig {
            wallet_private_key: SecretString::from(wallet_private_key),
        }
    }

    #[tokio::test]
    async fn serves_info_routes() {
        let router = start(&config(WALLET_PRIVATE_KEY)).expect("valid config");
        let server = TestServer::new(router);

        server.get("/health").await.assert_text("healthy");
        server.get("/wallet").await.assert_text(WALLET_ADDRESS);
        let version = server.get("/version").await.text();
        assert!(
            version.starts_with("taceo-oprf-key-gen-v2"),
            "unexpected version: {version}"
        );
    }

    #[test]
    fn rejects_invalid_wallet_private_key_without_echoing_it() {
        let invalid = WALLET_PRIVATE_KEY.replace('a', "g");
        let err = start(&config(&invalid)).expect_err("invalid key");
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
