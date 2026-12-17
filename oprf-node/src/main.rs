//! The TACEO:OPRF node binary.
//!
//! Loads its configuration from `TACEO_OPRF_NODE__*` environment variables, see
//! [`taceo_oprf_node::config`], and serves the OPRF service until it receives a shutdown signal.

#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use std::{process::ExitCode, sync::Arc};

use eyre::Context as _;
use oprf_client::Connector;
use oprf_service::secret_manager::{SecretManager as _, postgres::PostgresSecretManager};
use taceo_oprf_node::config::{ENV_PREFIX, OprfNodeConfig};

fn main() -> ExitCode {
    // An eyre::Report must not be built yet, as telemetry-batteries installs the eyre hook.
    let config = load_config();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("can install the TLS crypto provider");
    let connector = tls_connector();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("can build the Tokio runtime");

    runtime.block_on(async {
        let _telemetry = telemetry_batteries::init().expect("can initialize telemetry");
        let config = match config {
            Ok(config) => config,
            Err(err) => {
                tracing::error!(%err, "failed to load the config");
                return ExitCode::FAILURE;
            }
        };
        match run(config, connector).await {
            Ok(()) => {
                tracing::info!("good night");
                ExitCode::SUCCESS
            }
            Err(err) => {
                tracing::error!(?err, "node shut down");
                ExitCode::FAILURE
            }
        }
    })
}

/// Loads the config and unsets its variables, so they do not leak to subprocesses.
fn load_config() -> Result<OprfNodeConfig, config::ConfigError> {
    let config = OprfNodeConfig::from_env()?;
    let keys: Vec<String> = std::env::vars()
        .filter_map(|(key, _)| key.starts_with(ENV_PREFIX).then_some(key))
        .collect();
    for key in keys {
        // SAFETY: no other threads are running at this point in the startup sequence.
        unsafe { std::env::remove_var(key) };
    }
    Ok(config)
}

/// The connector for the websockets to the other nodes: TLS with the web PKI roots, which also
/// connects to `ws://` URLs without TLS.
fn tls_connector() -> Connector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Connector::Rustls(Arc::new(config))
}

async fn run(config: OprfNodeConfig, connector: Connector) -> eyre::Result<()> {
    oprf_service::metrics::describe_metrics();
    tracing::info!("{}", nodes_common::version_info!());
    tracing::info!("starting taceo-oprf-node with config: {config:#?}");
    config.validate().context("invalid config")?;

    let secret_manager = Arc::new(
        PostgresSecretManager::init(&config.postgres, &config.storage)
            .await
            .context("while connecting to the key share database")?,
    );
    let node_information = secret_manager
        .load_node_information()
        .await
        .context("while loading node information")?;
    tracing::info!("node information: {node_information:#?}");

    let bind_addr = config.bind_addr;
    let max_wait_time_shutdown = config.max_wait_time_shutdown;
    let router = taceo_oprf_node::start(config, secret_manager, &node_information, &connector)
        .context("while building the router")?;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .context("while binding the HTTP listener")?;

    let (cancellation_token, _) =
        nodes_common::spawn_shutdown_task(nodes_common::default_shutdown_signal());
    let server = tokio::spawn({
        let cancellation_token = cancellation_token.clone();
        async move {
            // cancels the token if the server stops for any reason
            let _drop_guard = cancellation_token.drop_guard_ref();
            tracing::info!("serving on {bind_addr}");
            axum::serve(listener, router)
                .with_graceful_shutdown({
                    let cancellation_token = cancellation_token.clone();
                    async move { cancellation_token.cancelled().await }
                })
                .await
                .context("while serving")
        }
    });

    cancellation_token.cancelled().await;
    tracing::info!("waiting for shutdown (max wait time {max_wait_time_shutdown:?})..");
    match tokio::time::timeout(max_wait_time_shutdown, server).await {
        Ok(result) => result?,
        Err(_) => eyre::bail!("could not finish shutdown in time"),
    }
}
