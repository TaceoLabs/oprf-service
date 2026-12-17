//! A TACEO:OPRF node whose modules authenticate requests with remote authenticators.
//!
//! Every deployment runs this same binary; the use-case specific part lives in the remote
//! authenticators, separate HTTP services the node calls once per OPRF request. See
//! [`oprf_service::remote_authenticator`] and [`config`].

use std::sync::Arc;

use eyre::Context as _;
use oprf_client::Connector;
use oprf_service::{
    OprfServiceBuilder, StartedServices, remote_authenticator::RemoteAuthenticator,
    secret_manager::SecretManagerService,
};
use oprf_types::service::NodeInformation;

use crate::config::OprfNodeConfig;

pub mod config;

/// Builds the router serving one module per configured module. Delegating modules connect to the
/// other nodes with `connector`.
///
/// # Errors
/// Returns an error if a module cannot be built.
pub fn start(
    config: OprfNodeConfig,
    secret_manager: SecretManagerService,
    node_information: &NodeInformation,
    connector: &Connector,
) -> eyre::Result<axum::Router> {
    let mut builder = OprfServiceBuilder::init(
        config.service,
        secret_manager,
        StartedServices::default(),
        node_information,
        nodes_common::version_info!(),
    );
    for (name, module) in config.modules {
        let path = format!("/{name}");
        let delegate = module.delegate;
        let authenticator = Arc::new(
            RemoteAuthenticator::new(&name, module)
                .with_context(|| format!("while building the authenticator of module {name}"))?,
        );
        builder = if delegate {
            let services = oprf_client::to_oprf_uri_many(&config.node_urls, &name)
                .with_context(|| format!("while building the node URIs of module {name}"))?;
            builder.module_with_delegate(&path, authenticator, services, connector.clone())
        } else {
            builder.module(&path, authenticator)
        };
    }
    Ok(builder.build())
}
