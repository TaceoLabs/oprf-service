//! Benchmarks OPRF requests against nodes that hold Shamir shares of one OPRF key.
//!
//! Every party serves one OPRF node. The shares are dealt from `--seed`, so neither key-gen, a
//! chain nor a database is involved. Party 0 also drives the load: at every `--concurrency`
//! level it sends that many OPRF requests at once, `--runs` times, and reports the latency of
//! both request phases and the throughput. The other parties serve until party 0's node is gone.
//!
//! With `--node-cpus` and `--node-memory`, the node runs as a child process in a systemd scope
//! with those limits, like a Fargate task. That needs root.

use std::{
    io::IsTerminal as _,
    num::NonZeroU16,
    process::{Child, Command},
    sync::Arc,
    time::{Duration, Instant},
};

use ark_ff::UniformRand as _;
use clap::Parser;
use eyre::{Context as _, ContextCompat as _, eyre};
use http::Uri;
use rand::SeedableRng as _;
use rand_chacha::ChaCha12Rng;
use taceo_oprf::{
    client::{self, Connector},
    core::oprf::{BlindingFactor, client::blind_query},
    service::{
        Environment, OprfServiceBuilder, StartedServices, VersionReq,
        config::OprfNodeServiceConfig,
        secret_manager::{SecretManager, SecretManagerError},
    },
    types::{
        OprfKeyId, ShareEpoch,
        api::OprfRequest,
        async_trait::async_trait,
        crypto::{OprfKeyMaterial, PartyId},
        service::NodeInformation,
    },
};
use taceo_oprf_test::node_setup::{
    ConfigurableTestAuthenticator, ConfigurableTestRequestAuth, generate_shamir_shares,
};
use tokio::net::TcpStream;
use uuid::Uuid;

const MODULE: &str = "bench";
const OPRF_KEY_ID: u32 = 1;
const STARTUP_TIMEOUT: Duration = Duration::from_mins(10);

#[derive(Debug, Parser)]
struct Cli {
    /// This party's index into `--nodes`.
    #[arg(long)]
    party: usize,
    /// The `host:port` of every party's node, in party order.
    #[arg(long, value_delimiter = ',', required = true)]
    nodes: Vec<String>,
    #[arg(short, long, default_value_t = 0)]
    seed: u64,
    /// Rounds per concurrency level.
    #[arg(short, long, default_value_t = 5)]
    runs: usize,
    /// How many OPRF requests a round sends at once, one level after the other.
    #[arg(long, value_delimiter = ',', default_value = "1,10,50,100,250,500")]
    concurrency: Vec<usize>,
    /// Caps the node to this many CPUs, e.g. `0.5`.
    #[arg(long, requires = "node_memory")]
    node_cpus: Option<f64>,
    /// Caps the node to this much memory, e.g. `1G`.
    #[arg(long, requires = "node_cpus")]
    node_memory: Option<String>,
    /// Only serve this party's node; how `spawn_node` starts the child process.
    #[arg(long, hide = true)]
    serve: bool,
}

fn install_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("benchmark=info,warn"))
        .expect("the fallback tracing filter is valid");
    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_target(false)
                .with_ansi(std::io::stdout().is_terminal()),
        )
        .init();
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    install_tracing();
    let cli = Cli::parse();
    let n = cli.nodes.len();
    eyre::ensure!(cli.party < n, "--party must index --nodes");
    let threshold = n / 2 + 1;

    if cli.serve {
        let (public_key, shares) =
            generate_shamir_shares(threshold, n, &mut ChaCha12Rng::seed_from_u64(cli.seed));
        let share = shares
            .into_iter()
            .nth(cli.party)
            .context("one share per party")?;
        return serve(
            &cli,
            threshold,
            OprfKeyMaterial::new(share, public_key, ShareEpoch::from(0)),
        )
        .await;
    }

    tracing::info!(party = cli.party, "{threshold}-of-{n}");
    let mut node = spawn_node(&cli)?;
    let result = run(&cli, threshold).await;
    if cli.node_cpus.is_some() {
        log_node_usage(cli.party, node.id());
    }
    node.kill().context("while stopping the node")?;
    node.wait().context("while stopping the node")?;
    result
}

/// Waits for every node, then drives the load from party 0, or waits until party 0's node is gone.
async fn run(cli: &Cli, threshold: usize) -> eyre::Result<()> {
    wait_until_up(&cli.nodes[cli.party]).await?;
    if cli.party != 0 {
        wait_until_gone(&cli.nodes[0]).await;
        return Ok(());
    }
    for node in &cli.nodes {
        wait_until_up(node).await?;
    }
    let urls: Vec<_> = cli
        .nodes
        .iter()
        .map(|node| format!("http://{node}"))
        .collect();
    let services = client::to_oprf_uri_many(&urls, MODULE)?;
    for &concurrency in &cli.concurrency {
        load(&services, threshold, concurrency, cli.runs).await?;
    }
    Ok(())
}

/// Sends `concurrency` OPRF requests at once, `runs` times after one warm-up round.
async fn load(
    services: &[Uri],
    threshold: usize,
    concurrency: usize,
    runs: usize,
) -> eyre::Result<()> {
    let mut init = Vec::with_capacity(concurrency * runs);
    let mut finish = Vec::with_capacity(concurrency * runs);
    let mut errors = 0;
    let mut elapsed = Duration::ZERO;
    for run in 0..=runs {
        let started = Instant::now();
        let results =
            futures::future::join_all((0..concurrency).map(|_| oprf_request(services, threshold)))
                .await;
        if run == 0 {
            continue;
        }
        elapsed += started.elapsed();
        for result in results {
            match result {
                Ok((init_time, finish_time)) => {
                    init.push(init_time);
                    finish.push(finish_time);
                }
                Err(err) => {
                    tracing::debug!("{err:#}");
                    errors += 1;
                }
            }
        }
    }
    print_runtimes("init", concurrency, &mut init);
    print_runtimes("finish", concurrency, &mut finish);
    let throughput = f64::from(u32::try_from(init.len())?) / elapsed.as_secs_f64();
    tracing::info!(concurrency, errors, "throughput {throughput:.1} req/s");
    Ok(())
}

/// Runs one OPRF request and returns how long its two phases took.
async fn oprf_request(services: &[Uri], threshold: usize) -> eyre::Result<(Duration, Duration)> {
    let request = {
        let mut rng = rand::thread_rng();
        let blinded = blind_query(
            ark_babyjubjub::Fq::rand(&mut rng),
            BlindingFactor::rand(&mut rng),
        );
        OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: blinded.blinded_query(),
            auth: ConfigurableTestRequestAuth(OprfKeyId::from(OPRF_KEY_ID)),
        }
    };
    let started = Instant::now();
    let sessions = client::init_sessions(
        request.request_id,
        services,
        threshold,
        request,
        Connector::Plain,
    )
    .await
    .map_err(|errors| eyre!("init failed: {errors:?}"))?;
    let init = started.elapsed();
    let challenge = client::generate_challenge_request(&sessions);
    let started = Instant::now();
    client::finish_sessions(sessions, challenge).await?;
    Ok((init, started.elapsed()))
}

/// Starts this party's node as a child process, in a capped systemd scope if asked to.
fn spawn_node(cli: &Cli) -> eyre::Result<Child> {
    let exe = std::env::current_exe()?;
    let mut command = match (cli.node_cpus, &cli.node_memory) {
        (Some(cpus), Some(memory)) => {
            let mut command = Command::new("systemd-run");
            command
                .args([
                    "--scope",
                    "--quiet",
                    &format!("--unit={}", node_unit(cli.party)),
                ])
                .args(["-p", &format!("CPUQuota={}%", cpus * 100.0)])
                .args(["-p", &format!("MemoryMax={memory}")])
                .arg(exe);
            command
        }
        _ => Command::new(exe),
    };
    command.args(std::env::args_os().skip(1)).arg("--serve");
    command.spawn().context("while starting the node")
}

/// Serves the OPRF node of this party until the process is killed.
async fn serve(cli: &Cli, threshold: usize, key_material: OprfKeyMaterial) -> eyre::Result<()> {
    let node_information = NodeInformation::new(
        PartyId::from(u16::try_from(cli.party)?),
        String::new(),
        NonZeroU16::new(u16::try_from(threshold)?).context("the threshold is positive")?,
    );
    let secret_manager = Arc::new(DealtShare {
        node_information: node_information.clone(),
        key_material,
    });
    let router = OprfServiceBuilder::init(
        OprfNodeServiceConfig::with_default_values(Environment::Dev, VersionReq::STAR),
        secret_manager,
        StartedServices::default(),
        &node_information,
        String::from("benchmark"),
    )
    .module(
        &format!("/{MODULE}"),
        Arc::new(ConfigurableTestAuthenticator(vec![OprfKeyId::from(
            OPRF_KEY_ID,
        )])),
    )
    .build();
    let (_, port) = cli.nodes[cli.party]
        .rsplit_once(':')
        .context("--nodes entries are host:port")?;
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    axum::serve(listener, router).await?;
    Ok(())
}

/// Holds the one key share dealt to this party.
struct DealtShare {
    node_information: NodeInformation,
    key_material: OprfKeyMaterial,
}

#[async_trait]
impl SecretManager for DealtShare {
    async fn load_node_information(&self) -> eyre::Result<NodeInformation> {
        Ok(self.node_information.clone())
    }

    async fn get_oprf_key_material(
        &self,
        oprf_key_id: OprfKeyId,
    ) -> Result<OprfKeyMaterial, SecretManagerError> {
        if oprf_key_id == OprfKeyId::from(OPRF_KEY_ID) {
            Ok(self.key_material.clone())
        } else {
            Err(SecretManagerError::UnknownOprfKeyId(oprf_key_id))
        }
    }
}

async fn wait_until_up(node: &str) -> eyre::Result<()> {
    let started = Instant::now();
    while TcpStream::connect(node).await.is_err() {
        eyre::ensure!(
            started.elapsed() < STARTUP_TIMEOUT,
            "{node} did not come up"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

async fn wait_until_gone(node: &str) {
    while TcpStream::connect(node).await.is_ok() {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn node_unit(party: usize) -> String {
    format!("oprf-benchmark-node{party}")
}

/// Logs the CPU time and peak memory of the capped node, read from its cgroup.
fn log_node_usage(party: usize, pid: u32) {
    let Some(cgroup) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|cgroup| {
            Some(format!(
                "/sys/fs/cgroup{}",
                cgroup.trim().strip_prefix("0::")?
            ))
        })
    else {
        tracing::warn!(party, "could not find the node's cgroup");
        return;
    };
    let cpu = std::fs::read_to_string(format!("{cgroup}/cpu.stat"))
        .ok()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("usage_usec "))
                .and_then(|usec| usec.parse().ok())
        })
        .map(Duration::from_micros);
    let peak_memory_mib = std::fs::read_to_string(format!("{cgroup}/memory.peak"))
        .ok()
        .and_then(|bytes| bytes.trim().parse::<u64>().ok())
        .map(|bytes| bytes >> 20);
    tracing::info!(party, cpu = ?cpu, peak_memory_mib = ?peak_memory_mib, "node usage");
}

fn print_runtimes(phase: &str, concurrency: usize, times: &mut [Duration]) {
    if times.is_empty() {
        return;
    }
    times.sort_unstable();
    let total: Duration = times.iter().sum();
    let count = u32::try_from(times.len()).expect("request count fits in u32");
    tracing::info!(
        concurrency,
        requests = times.len(),
        median = ?times[times.len() / 2],
        average = ?(total / count),
        p99 = ?times[times.len() * 99 / 100],
        max = ?times[times.len() - 1],
        "{phase}"
    );
}
