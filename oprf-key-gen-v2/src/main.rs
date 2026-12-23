//! OPRF Key Gen Binary
//!
//! This is the main entry point for the OPRF key-gen service.
//! It initializes tracing, metrics, and starts the service with configuration
//! from environment variables using the `TACEO_OPRF_KEY_GEN__` prefix.

#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use std::{net::SocketAddr, process::ExitCode, time::Duration};

use config::Config;
use eyre::Context;
use nodes_common::postgres::PostgresConfig;
use serde::Deserialize;
use taceo_oprf_key_gen_v2::config::{OprfKeyGenServiceConfig, StorageConfig};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The top-level configuration for the OPRF key-gen binary.
///
/// Configured via environment variables using the `TACEO_OPRF_KEY_GEN__` prefix and `__` as separator.
#[derive(Clone, Debug, Deserialize)]
struct OprfKeyGenConfig {
    /// The bind addr of the AXUM server
    #[serde(default = "default_bind_addr")]
    bind_addr: SocketAddr,

    /// Max wait time the service waits for its workers during shutdown.
    #[serde(default = "default_max_wait_shutdown")]
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    max_wait_time_shutdown: Duration,

    /// The OPRF key-gen service config
    #[serde(rename = "service")]
    key_gen_config: OprfKeyGenServiceConfig,

    #[serde(rename = "postgres")]
    postgres_config: PostgresConfig,

    /// How secrets are stored in the database; defaults to `direct` only.
    #[serde(default)]
    storage: StorageConfig,
}

fn default_bind_addr() -> SocketAddr {
    "0.0.0.0:4321".parse().expect("valid SocketAddr")
}

const fn default_max_wait_shutdown() -> Duration {
    Duration::from_secs(10)
}

fn main() -> ExitCode {
    // try loading config and unsetting vars before we do any potentially multithreaded work;
    let maybe_config = load_key_gen_config();

    // we panic if we cannot setup tracing + TLS - if that fails we won't see anything anyways on tracing endpoint
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Can install");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Can build Tokio runtime");
    runtime.block_on(async {
        let _guard = telemetry_batteries::init().expect("Can initialize tracing");

        let config = match maybe_config {
            Ok(config) => config,
            Err(err) => {
                tracing::error!(?err, "failed to load config: {err}");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!("starting taceo-oprf-key-gen-v2 with config: {config:#?}");
        match run(config).await {
            Ok(()) => {
                tracing::info!("good night");
                ExitCode::SUCCESS
            }
            Err(err) => {
                tracing::error!(?err, "key-gen did shutdown: {err:#}");
                tracing::error!("good night anyways");
                ExitCode::FAILURE
            }
        }
    })
}

fn load_key_gen_config() -> Result<OprfKeyGenConfig, config::ConfigError> {
    let key_gen_config = Config::builder()
        .add_source(env_source())
        .build()?
        .try_deserialize()?;

    // Unset all env vars with our prefix to prevent leakage to subprocesses.
    let keys_to_remove: Vec<String> = std::env::vars()
        .filter_map(|(k, _)| k.starts_with("TACEO_OPRF_KEY_GEN_").then_some(k))
        .collect();
    for key in keys_to_remove {
        // SAFETY: no other threads are running at this point in the startup sequence.
        unsafe {
            std::env::remove_var(&key);
        }
    }

    Ok(key_gen_config)
}

fn env_source() -> config::Environment {
    config::Environment::with_prefix("TACEO_OPRF_KEY_GEN")
        .separator("__")
        .try_parsing(true)
        .list_separator(",")
        .with_list_parse_key("service.rpc.http_urls")
        .with_list_parse_key("storage.allowed_storage_formats")
}

async fn run(config: OprfKeyGenConfig) -> eyre::Result<()> {
    taceo_oprf_key_gen_v2::metrics::describe_metrics();
    tracing::info!("{}", nodes_common::version_info!());

    let (cancellation_token, _) =
        nodes_common::spawn_shutdown_task(nodes_common::default_shutdown_signal());

    let (key_gen_router, reconcile_task) = taceo_oprf_key_gen_v2::start(
        config.key_gen_config,
        &config.postgres_config,
        config.storage,
        cancellation_token.clone(),
    )
    .await
    .context("while initiating key-gen service")?;

    let server = tokio::spawn(serve(
        config.bind_addr,
        key_gen_router,
        cancellation_token.clone(),
    ));

    tracing::info!("everything started successfully - now waiting for shutdown...");
    cancellation_token.cancelled().await;

    await_shutdown(server, reconcile_task, config.max_wait_time_shutdown).await
}

async fn serve(
    bind_addr: SocketAddr,
    router: axum::Router,
    cancellation_token: CancellationToken,
) -> eyre::Result<()> {
    // we cancel the token if this task closes for some reason
    let _drop_guard = cancellation_token.drop_guard_ref();
    tracing::info!("starting axum server on {bind_addr}");
    let tcp_listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .context("while binding tcp-listener")?;
    let axum_result = axum::serve(tcp_listener, router)
        .with_graceful_shutdown(cancellation_token.clone().cancelled_owned())
        .await
        .context("while running axum");
    tracing::info!("axum server shutdown");
    axum_result
}

async fn await_shutdown(
    server: JoinHandle<eyre::Result<()>>,
    reconcile_task: JoinHandle<()>,
    max_wait_time: Duration,
) -> eyre::Result<()> {
    tracing::info!("waiting for shutdown of services (max wait time {max_wait_time:?})..");
    let (server, reconcile_task) = tokio::time::timeout(max_wait_time, async {
        tokio::join!(server, reconcile_task)
    })
    .await
    .context("could not finish shutdown in time")?;
    server.context("while joining axum server")??;
    reconcile_task.context("while joining the reconcile task")?;
    tracing::info!("successfully finished shutdown in time");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use secrecy::ExposeSecret as _;
    use taceo_oprf_key_gen_v2::config::{BlockTag, EnvelopeMode};

    use super::*;

    const PEERS: &str = r#"[
        {"address":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266","url":"https://key-gen0.example"},
        {"address":"0x70997970C51812dc3A010C7d01b50e0d17dc79C8","url":"https://key-gen1.example"}
    ]"#;

    const REGISTRY: &str = "0x5FbDB2315678afecb367f032d93F642f64180aa3";

    const CONNECTION_STRING: &str = "postgres://key_gen@localhost/oprf";

    fn parse_config(extra_vars: &[(&str, &str)]) -> OprfKeyGenConfig {
        let vars: HashMap<String, String> = [
            ("SERVICE__WALLET_PRIVATE_KEY", "0x01"),
            ("SERVICE__PEERS", PEERS),
            ("SERVICE__THRESHOLD", "2"),
            ("SERVICE__OPRF_KEY_REGISTRY", REGISTRY),
            ("SERVICE__CHAIN_ID", "31337"),
            ("SERVICE__RPC__HTTP_URLS", "http://localhost:8545"),
            ("POSTGRES__CONNECTION_STRING", CONNECTION_STRING),
        ]
        .iter()
        .chain(extra_vars)
        .map(|(key, value)| (format!("TACEO_OPRF_KEY_GEN__{key}"), (*value).to_owned()))
        .collect();
        Config::builder()
            .add_source(env_source().source(Some(vars)))
            .build()
            .expect("can build config")
            .try_deserialize()
            .expect("valid config")
    }

    #[test]
    fn block_tag_is_parsed_from_its_env_var() {
        let config = parse_config(&[("SERVICE__BLOCK_TAG", "latest-12")]);
        assert_eq!(config.key_gen_config.block_tag, BlockTag::LatestMinus(12));
    }

    #[test]
    fn session_poll_interval_is_parsed_from_its_env_var() {
        let config = parse_config(&[("SERVICE__SESSION_POLL_INTERVAL", "250ms")]);
        assert_eq!(
            config.key_gen_config.session_poll_interval,
            Duration::from_millis(250)
        );
    }

    #[test]
    fn postgres_settings_keep_the_env_vars_of_the_contract_assisted_key_gen() {
        let config = parse_config(&[("POSTGRES__SCHEMA", "key_gen")]);
        assert_eq!(
            config.postgres_config.connection_string.expose_secret(),
            CONNECTION_STRING
        );
        assert_eq!(config.postgres_config.schema.to_string(), "key_gen");
    }

    #[test]
    fn storage_settings_keep_the_env_vars_of_the_contract_assisted_key_gen() {
        assert_eq!(parse_config(&[]).storage, StorageConfig::Direct);

        let config = parse_config(&[
            ("STORAGE__ALLOWED_STORAGE_FORMATS", "direct,envelopeV1"),
            ("STORAGE__STORAGE_WRITE_FORMAT", "envelopeV1"),
            (
                "STORAGE__STORAGE_MASTER_KEY",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
        ]);
        assert!(
            matches!(
                config.storage,
                StorageConfig::Envelope {
                    mode: EnvelopeMode::WriteEnvelope,
                    ..
                }
            ),
            "unexpected storage settings: {:?}",
            config.storage
        );
    }

    #[test]
    fn peers_are_parsed_from_one_json_env_var() {
        let config = parse_config(&[]);
        assert_eq!(
            config.key_gen_config.oprf_key_registry.to_string(),
            REGISTRY
        );

        let peers: Vec<_> = config
            .key_gen_config
            .peers
            .iter()
            .map(|peer| (peer.address.to_string(), peer.url.to_string()))
            .collect();
        assert_eq!(
            peers,
            [
                (
                    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".to_owned(),
                    "https://key-gen0.example/".to_owned()
                ),
                (
                    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".to_owned(),
                    "https://key-gen1.example/".to_owned()
                ),
            ]
        );
        assert_eq!(config.key_gen_config.threshold.get(), 2);
    }
}
