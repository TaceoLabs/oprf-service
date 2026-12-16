//! API module for the OPRF key gen instance.
//!
//! This module defines all HTTP endpoints an OPRF key gen instance serves and organizes them into submodules:
//!
//! - [`info`] – Info about the service (`/wallet`).

use alloy::primitives::Address;
use axum::Router;

mod info;

/// Builds the main API router for the OPRF key gen instance.
///
/// Merges the routes of [`info`] with `/health` and `/version` from `nodes_common`.
pub(super) fn routes(wallet_address: Address) -> Router {
    let version_str = nodes_common::version_info!();
    Router::new()
        .merge(info::routes(wallet_address))
        .merge(nodes_common::api::routes(version_str))
}

#[cfg(test)]
mod tests {
    use axum_test::TestServer;

    use super::*;

    #[tokio::test]
    async fn serves_info_routes() {
        let wallet_address: Address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            .parse()
            .expect("valid address");
        let server = TestServer::new(routes(wallet_address));

        server.get("/health").await.assert_text("healthy");
        let wallet = server.get("/wallet").await;
        wallet.assert_text(wallet_address.to_string());
        wallet.assert_header("cache-control", "no-cache");
        let version = server.get("/version").await.text();
        assert!(
            version.starts_with("taceo-oprf-key-gen-v2"),
            "unexpected version: {version}"
        );
    }
}
