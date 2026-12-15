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
