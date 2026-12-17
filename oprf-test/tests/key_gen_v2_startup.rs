//! The startup check of `taceo-oprf-key-gen-v2` against an `OprfKeyRegistryV3` on anvil.

use std::{num::NonZeroU16, time::Duration};

use alloy::{primitives::Address, providers::ext::AnvilApi as _};
use nodes_common::{test_utils, web3::HttpRpcProviderConfig};
use oprf_key_gen_v2::{
    RegistryError, StartError,
    config::{BlockTag, OprfKeyGenServiceConfig, PinnedPeer},
};
use secrecy::SecretString;
use taceo_oprf::anvil;
use taceo_oprf_test::setup::{DeploySetup, TestSetup};
use tokio_util::sync::CancellationToken;

// Anvil finalizes the block that is two epochs of 32 slots behind the newest one.
const BLOCKS_UNTIL_FINALIZED: u64 = 64;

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
        SecretString::from(setup.peer_private_keys[0].clone()),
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
    let _started = oprf_key_gen_v2::start(config, CancellationToken::new()).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stops_following_the_registry_when_cancelled() -> eyre::Result<()> {
    let setup = v3_setup().await?;
    let config = config(&setup, &registered(&setup), setup.setup.threshold());
    let cancellation_token = CancellationToken::new();
    let (_router, reconcile_task) =
        oprf_key_gen_v2::start(config, cancellation_token.clone()).await?;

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
    let err = oprf_key_gen_v2::start(config, CancellationToken::new())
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
    let err = oprf_key_gen_v2::start(config, CancellationToken::new())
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
    let err = oprf_key_gen_v2::start(config, CancellationToken::new())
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
    let err = oprf_key_gen_v2::start(config, CancellationToken::new())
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
    let start_behind_newest_block = |offset| {
        let mut config = config(&setup, &former_peers, setup.setup.threshold());
        config.block_tag = BlockTag::LatestMinus(offset);
        oprf_key_gen_v2::start(config, CancellationToken::new())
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
