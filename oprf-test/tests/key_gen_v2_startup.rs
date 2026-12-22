//! The startup check of `taceo-oprf-key-gen-v2` against an `OprfKeyRegistryV3` on anvil.

use std::{
    error::Error,
    num::{NonZeroU16, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use alloy::{primitives::Address, providers::ext::AnvilApi as _};
use nodes_common::{
    postgres::PostgresConfig,
    test_utils::{self, SharedPostgres},
    web3::HttpRpcProviderConfig,
};
use oprf_key_gen_v2::{
    DatabaseError, RegistryError, StartError,
    config::{BlockTag, EnvelopeMode, OprfKeyGenServiceConfig, PinnedPeer, StorageConfig},
};
use oprf_store::WrappingKeyConfig;
use oprf_types::{crypto::PartyId, service::NodeInformation};
use secrecy::SecretString;
use sqlx::{Connection as _, PgConnection};
use taceo_oprf::anvil;
use taceo_oprf_test::setup::{DeploySetup, TestSetup};
use tokio_util::sync::CancellationToken;

// Anvil finalizes the block that is two epochs of 32 slots behind the newest one.
const BLOCKS_UNTIL_FINALIZED: u64 = 64;

const STORAGE_MASTER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// A schema of its own in the shared postgres container. The schema is created by the key-gen.
struct Database {
    /// The postgres container that all tests of this binary share. It stops once the last test
    /// drops its handle.
    container: Arc<SharedPostgres>,
    config: PostgresConfig,
}

impl Database {
    async fn new() -> eyre::Result<Self> {
        let container = test_utils::shared_postgres_testcontainer().await?;
        let config = PostgresConfig::with_default_values(
            SecretString::from(container.connection_string.clone()),
            test_utils::next_test_schema(),
        );
        Ok(Self { container, config })
    }

    async fn schema_exists(&self) -> eyre::Result<bool> {
        let mut connection = PgConnection::connect(&self.container.connection_string).await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)",
        )
        .bind(self.config.schema.to_string())
        .fetch_one(&mut connection)
        .await?)
    }

    async fn data_keys(&self) -> eyre::Result<i64> {
        let mut connection =
            test_utils::open_pg_connection(&self.container.connection_string, &self.config.schema)
                .await?;
        Ok(sqlx::query_scalar("SELECT count(*) FROM data_keys")
            .fetch_one(&mut connection)
            .await?)
    }

    /// Every row of `node_information`, read the way the `oprf-service` reads its own.
    async fn node_information(&self) -> eyre::Result<Vec<NodeInformation>> {
        let mut connection =
            test_utils::open_pg_connection(&self.container.connection_string, &self.config.schema)
                .await?;
        Ok(
            sqlx::query_as("SELECT eth_address,party_id,threshold FROM node_information")
                .fetch_all(&mut connection)
                .await?,
        )
    }
}

/// A V3 registry that is finalized, so the default block tag reads it.
async fn v3_setup() -> eyre::Result<TestSetup> {
    let setup = TestSetup::new(DeploySetup::TwoThree).await?;
    anvil::v3::upgrade_oprf_key_registry(setup.provider.clone(), setup.oprf_key_registry).await?;
    finalize_with_multicall3(&setup).await?;
    Ok(setup)
}

async fn finalize_with_multicall3(setup: &TestSetup) -> eyre::Result<()> {
    test_utils::deploy_multicall3(&setup.anvil).await?;
    setup
        .provider
        .anvil_mine(Some(BLOCKS_UNTIL_FINALIZED), None)
        .await?;
    Ok(())
}

/// A configuration of the first peer of `setup`, pinning `peers`.
fn config(setup: &TestSetup, peers: &[Address], threshold: NonZeroU16) -> OprfKeyGenServiceConfig {
    config_of_party(setup, 0, peers, threshold)
}

/// A configuration of the peer of `setup` that is registered as `party`, pinning `peers`.
fn config_of_party(
    setup: &TestSetup,
    party: usize,
    peers: &[Address],
    threshold: NonZeroU16,
) -> OprfKeyGenServiceConfig {
    let peers = peers
        .iter()
        .enumerate()
        .map(|(party, address)| {
            let url = format!("https://key-gen{party}.example");
            PinnedPeer::new(*address, url.parse().expect("valid url"))
        })
        .collect();
    let rpc =
        HttpRpcProviderConfig::with_default_values([setup.anvil.endpoint()]).expect("valid url");
    OprfKeyGenServiceConfig::new(
        SecretString::from(setup.peer_private_keys[party].clone()),
        peers,
        threshold,
        setup.oprf_key_registry,
        setup.anvil.chain_id(),
        rpc,
    )
}

fn registered(setup: &TestSetup) -> Vec<Address> {
    setup.peer_addresses[..setup.setup.num_peers()].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starts_when_the_registry_matches() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let database = Database::new().await?;
    let _started = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stops_following_the_registry_when_cancelled() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let cancellation_token = CancellationToken::new();
    let database = Database::new().await?;
    let (_router, reconcile_task) = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        cancellation_token.clone(),
    )
    .await?;

    cancellation_token.cancel();
    tokio::time::timeout(Duration::from_secs(5), reconcile_task).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_an_rpc_of_another_chain() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let mut config = config(&setup, &registered(&setup), setup.setup.threshold());
    let another_chain = setup.anvil.chain_id() + 1;
    config.chain_id = another_chain;
    let database = Database::new().await?;
    let err = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("the RPC serves another chain");
    assert!(
        matches!(
            err,
            StartError::Registry(RegistryError::ChainIdMismatch { pinned, rpc })
                if pinned == another_chain && rpc == setup.anvil.chain_id()
        ),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_registry_that_is_still_v2() -> eyre::Result<()> {
    let setup = TestSetup::new(DeploySetup::TwoThree).await?;
    finalize_with_multicall3(&setup).await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let database = Database::new().await?;
    let err = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("the registry was not upgraded");
    assert!(
        matches!(err, StartError::Registry(RegistryError::NotV3)),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_peers_with_swapped_party_ids() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let mut peers = registered(&setup);
    peers.swap(1, 2);
    let config = config(&setup, &peers, setup.setup.threshold());
    let database = Database::new().await?;
    let err = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("party ids differ");
    assert!(
        matches!(
            &err,
            StartError::Registry(RegistryError::PeersMismatch { pinned, registered })
                if *pinned == peers && *registered == self::registered(&setup)
        ),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_a_different_threshold() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let threshold = NonZeroU16::new(setup.setup.threshold().get() + 1).expect("non-zero");
    let config = config(&setup, &registered(&setup), threshold);
    let database = Database::new().await?;
    let err = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("threshold differs");
    assert!(
        matches!(
            err,
            StartError::Registry(RegistryError::ThresholdMismatch { configured, registered })
                if configured == threshold && registered == setup.setup.threshold().get()
        ),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_the_registry_at_the_configured_block() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let former_peers = registered(&setup);
    let mut swapped_peers = former_peers.clone();
    swapped_peers.swap(1, 2);
    anvil::register_oprf_nodes(
        setup.provider.clone(),
        setup.oprf_key_registry,
        swapped_peers,
    )
    .await?;
    let database = Database::new().await?;
    let start_behind_newest_block = |offset| {
        let mut config = config(&setup, &former_peers, setup.setup.threshold());
        config.block_tag = BlockTag::LatestMinus(offset);
        oprf_key_gen_v2::start(
            config,
            &database.config,
            StorageConfig::Direct,
            CancellationToken::new(),
        )
    };

    let err = start_behind_newest_block(0)
        .await
        .expect_err("the newest block swapped the peers");
    assert!(
        matches!(
            err,
            StartError::Registry(RegistryError::PeersMismatch { .. })
        ),
        "unexpected error: {err:?}"
    );
    let _started = start_behind_newest_block(1).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stores_the_node_information() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let peers = registered(&setup);
    let config = config_of_party(&setup, 1, &peers, setup.setup.threshold());
    let database = Database::new().await?;

    let _started = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await?;

    assert_eq!(
        database.node_information().await?,
        [NodeInformation::new(
            PartyId::new(1).expect("is a party id"),
            peers[1].to_checksum(None),
            setup.setup.threshold()
        )]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starts_again_on_a_prepared_database() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let database = Database::new().await?;
    let _started = oprf_key_gen_v2::start(
        config.clone(),
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await?;

    let _restarted = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await?;

    assert_eq!(
        database.node_information().await?.len(),
        1,
        "a restart must not add a second row"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creates_the_first_data_key_when_envelope_is_written() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let database = Database::new().await?;
    let envelope = || StorageConfig::Envelope {
        mode: EnvelopeMode::EnvelopeOnly,
        key: WrappingKeyConfig::parse(None, None, Some(STORAGE_MASTER_KEY))
            .expect("valid master key"),
    };

    for _ in 0..2 {
        let _started = oprf_key_gen_v2::start(
            config.clone(),
            &database.config,
            envelope(),
            CancellationToken::new(),
        )
        .await?;
        assert_eq!(
            database.data_keys().await?,
            1,
            "only a start without a data key creates one"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaves_the_database_untouched_when_the_registry_differs() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let threshold = NonZeroU16::new(setup.setup.threshold().get() + 1).expect("non-zero");
    let config = config(&setup, &registered(&setup), threshold);
    let database = Database::new().await?;

    let err = oprf_key_gen_v2::start(
        config,
        &database.config,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("threshold differs");

    assert!(
        matches!(err, StartError::Registry(_)),
        "unexpected error: {err:?}"
    );
    assert!(
        !database.schema_exists().await?,
        "a node that disagrees with the registry must not touch the database"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fails_when_the_database_is_unreachable() -> eyre::Result<()> {
    const PASSWORD: &str = "correct-horse-battery-staple";
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let mut unreachable = PostgresConfig::with_default_values(
        SecretString::from(format!("postgres://key_gen:{PASSWORD}@127.0.0.1:1/oprf")),
        test_utils::next_test_schema(),
    );
    unreachable.max_retries = NonZeroUsize::MIN;
    unreachable.retry_delay = Duration::from_millis(10);
    unreachable.acquire_timeout = Duration::from_secs(1);

    let err = oprf_key_gen_v2::start(
        config,
        &unreachable,
        StorageConfig::Direct,
        CancellationToken::new(),
    )
    .await
    .expect_err("nothing listens on the port");

    assert!(
        matches!(err, StartError::Database(DatabaseError::Connect(_))),
        "unexpected error: {err:?}"
    );
    assert!(
        !error_chain(&err).contains(PASSWORD) && !format!("{err:?}").contains(PASSWORD),
        "the error must not contain the password of the connection string"
    );
    Ok(())
}

/// The messages of `err` and of every error it was caused by.
fn error_chain(err: &dyn Error) -> String {
    let mut chain = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        source = cause.source();
    }
    chain
}
