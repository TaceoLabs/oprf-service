#![allow(clippy::large_futures, reason = "doesnt matter for tests")]

use ark_ff::{One as _, UniformRand as _};
use taceo_oprf::client::Connector;
use taceo_oprf::core::oprf::BlindingFactor;
use taceo_oprf::types::{OprfKeyId, api::oprf_error_codes};
use taceo_oprf_test::{
    node_setup::{
        self, ConfigurableTestRequestAuth, INVALID_AUTH_CODE, INVALID_AUTH_MSG, TestNode,
        WireFormat,
    },
    remote_authenticator::TestRemoteAuthenticator,
    setup::DeploySetup,
};
use tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};

const REMOTE_OPRF_PATH: &str = "/api/remote/oprf";

#[tokio::test]
async fn remote_module_happy_path() -> eyre::Result<()> {
    let auth = TestRemoteAuthenticator::start(vec![OprfKeyId::from(node_setup::OPRF_KEY_ID)]);
    let nodes = start_nodes(&auth).await?;
    let base_urls = base_urls(&nodes);
    let services = taceo_oprf::client::to_oprf_uri_many(&base_urls, "remote")?;

    let output = taceo_oprf::client::distributed_oprf(
        &services,
        threshold(),
        ark_babyjubjub::Fq::rand(&mut rand::thread_rng()),
        BlindingFactor::rand(&mut rand::thread_rng()),
        ark_babyjubjub::Fq::one(),
        ConfigurableTestRequestAuth(OprfKeyId::from(node_setup::OPRF_KEY_ID)),
        Connector::Plain,
    )
    .await?;

    assert_eq!(output.oprf_public_key, public_key(&nodes).await?);
    Ok(())
}

#[tokio::test]
async fn remote_module_delegate_happy_path() -> eyre::Result<()> {
    let auth = TestRemoteAuthenticator::start(vec![OprfKeyId::from(node_setup::OPRF_KEY_ID)]);
    let nodes = start_nodes(&auth).await?;
    let delegate_url = nodes[0]
        .server
        .server_url("/api/remote/delegate")
        .expect("server has an address");

    let output = taceo_oprf::client::delegate_distributed_oprf(
        &delegate_url,
        ark_babyjubjub::Fq::rand(&mut rand::thread_rng()),
        BlindingFactor::rand(&mut rand::thread_rng()),
        ark_babyjubjub::Fq::one(),
        ConfigurableTestRequestAuth(OprfKeyId::from(node_setup::OPRF_KEY_ID)),
        &reqwest::Client::new(),
    )
    .await?;

    assert_eq!(output.oprf_public_key, public_key(&nodes).await?);
    Ok(())
}

#[tokio::test]
async fn remote_module_forwards_rejections() -> eyre::Result<()> {
    let auth = TestRemoteAuthenticator::start(vec![OprfKeyId::from(node_setup::OPRF_KEY_ID)]);
    let nodes = start_nodes(&auth).await?;
    let request = node_setup::request_with_id(OprfKeyId::from(123_usize), &mut rand::thread_rng());

    let mut websocket = nodes[0].create_websocket(REMOTE_OPRF_PATH).await;
    node_setup::ws_send(&mut websocket, &request, WireFormat::Json).await;

    node_setup::assert_close_frame(
        websocket.receive_message().await,
        &CloseFrame {
            code: CloseCode::from(INVALID_AUTH_CODE),
            reason: INVALID_AUTH_MSG.into(),
        },
    );
    Ok(())
}

#[tokio::test]
async fn remote_module_rejects_cbor_frames() -> eyre::Result<()> {
    let auth = TestRemoteAuthenticator::start(vec![OprfKeyId::from(node_setup::OPRF_KEY_ID)]);
    let nodes = start_nodes(&auth).await?;
    let request = node_setup::request(&mut rand::thread_rng());

    let mut websocket = nodes[0].create_websocket(REMOTE_OPRF_PATH).await;
    node_setup::ws_send(&mut websocket, &request, WireFormat::Cbor).await;

    let message = websocket.receive_message().await;
    let tungstenite::Message::Close(Some(close_frame)) = message else {
        panic!("expected a close frame, got {message:?}");
    };
    assert_eq!(
        close_frame.code,
        CloseCode::from(oprf_error_codes::CORRUPTED_MESSAGE)
    );
    Ok(())
}

async fn start_nodes(auth: &TestRemoteAuthenticator) -> eyre::Result<Vec<TestNode>> {
    node_setup::start_nodes_for_delegate(
        DeploySetup::TwoThree,
        OprfKeyId::from(node_setup::OPRF_KEY_ID),
        Some(auth.url()),
    )
    .await
}

fn base_urls(nodes: &[TestNode]) -> Vec<String> {
    nodes
        .iter()
        .map(|node| {
            node.server
                .server_address()
                .expect("server has an address")
                .to_string()
        })
        .collect()
}

fn threshold() -> usize {
    usize::from(u16::from(DeploySetup::TwoThree.threshold()))
}

async fn public_key(nodes: &[TestNode]) -> eyre::Result<taceo_oprf::types::crypto::OprfPublicKey> {
    let services = nodes
        .iter()
        .map(|node| node.server.server_address().expect("server has an address"))
        .collect::<Vec<_>>();
    let urls = taceo_oprf::client::to_oprf_pub_key_url_many(&services)?;
    let key = taceo_oprf::client::fetch_oprf_public_key(
        &urls,
        threshold(),
        OprfKeyId::from(node_setup::OPRF_KEY_ID),
        &reqwest::Client::new(),
    )
    .await?
    .expect("setup has the key");
    Ok(key.key)
}
