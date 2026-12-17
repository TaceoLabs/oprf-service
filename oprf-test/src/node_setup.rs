use core::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;
use std::{sync::Arc, time::Duration};

use alloy::primitives::Address;
use ark_ec::{AffineRepr as _, CurveGroup as _};
use ark_ff::UniformRand as _;
use async_trait::async_trait;
use axum_test::{TestServer, TestWebSocket, http};
use http::StatusCode;
use nodes_common::{
    Environment, StartedServices,
    postgres::{CreateSchema, PostgresConfig},
    test_utils::SharedPostgres,
};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::PgPool;
use taceo_oprf::client::Connector;
use taceo_oprf::core::{
    ciphersuite::Ciphersuite as _,
    ddlog_equality::shamir::{DLogCommitmentsShamir, DLogProofShareShamir, DLogShareShamir},
    oprf::BlindingFactor,
};
use taceo_oprf::service::{
    OprfServiceBuilder,
    config::OprfNodeServiceConfig,
    remote_authenticator::{RemoteAuthenticator, RemoteAuthenticatorConfig},
    secret_manager::{
        SecretManager as _,
        postgres::{NodeStorage, PostgresSecretManager, StorageFormat},
    },
};
use taceo_oprf::types::{
    Curve, OprfKeyId, ShareEpoch,
    api::{
        OprfPublicKeyWithEpoch, OprfRequest, OprfRequestAuthenticator,
        OprfRequestAuthenticatorError, OprfResponse,
    },
    async_trait,
    crypto::{OprfPublicKey, PartyId},
    service::NodeInformation,
};
use tungstenite::protocol::CloseFrame;
use url::Url;
use uuid::Uuid;

use crate::TEST_TIMEOUT;
use crate::key_gen_setup::TestKeyGen;
use crate::setup::DeploySetup;

pub const OPRF_KEY_ID: u32 = 42;
pub const INVALID_AUTH_CODE: u16 = 4500;
pub const INVALID_AUTH_MSG: &str = "invalid auth";

/// Placeholder wallet address for nodes started via [`TestNode::start`]. These
/// nodes run standalone without an Anvil chain, so there's no real signing
/// wallet to source an address from.
pub const PLACEHOLDER_WALLET_ADDRESS: Address = Address::ZERO;

#[derive(Clone, Copy, Debug)]
pub enum WireFormat {
    Json,
    Cbor,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ConfigurableTestRequestAuth(pub OprfKeyId);

/// Accepts requests for the contained OPRF key ids.
pub struct ConfigurableTestAuthenticator(pub Vec<OprfKeyId>);

#[async_trait]
impl OprfRequestAuthenticator for ConfigurableTestAuthenticator {
    type RequestAuth = ConfigurableTestRequestAuth;

    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        let ConfigurableTestRequestAuth(oprf_key_id) = &request.auth;
        if self.0.contains(oprf_key_id) {
            Ok(*oprf_key_id)
        } else {
            Err(OprfRequestAuthenticatorError::with_message(
                INVALID_AUTH_CODE,
                taceo_oprf::types::close_frame_message!(INVALID_AUTH_MSG),
            ))
        }
    }
}

pub struct TestNodeConfig {
    pub party_id: usize,
    /// `None` binds a random free port.
    pub bind_port: Option<u16>,
    /// Base URLs of all nodes, for the delegate routes. If `None`, requests to `/delegate` will fail.
    pub node_base_urls: Option<Vec<String>>,
    /// If set, the node also serves the `/remote` module, authenticated by this remote
    /// authenticator.
    pub remote_authenticator_url: Option<Url>,
    pub session_lifetime: Duration,
    pub threshold: NonZeroU16,
    /// OPRF key ids the test authenticator accepts; defaults to [`OPRF_KEY_ID`].
    pub accepted_oprf_key_ids: Vec<OprfKeyId>,
    /// Time-to-live of the node's key material cache; `None` keeps the service default.
    pub store_ttl: Option<Duration>,
    /// The storage formats the node reads; defaults to `direct` only.
    pub allowed_storage_formats: Vec<StorageFormat>,
    /// The party whose master key the node uses for `envelopeV1`; `None` uses its own
    /// party's.
    pub kms_party: Option<usize>,
    /// The database of a key-gen the node reads from; `None` creates a fresh, migrated schema.
    pub database: Option<NodeDatabase>,
}

/// The database of a [`TestKeyGen`], shared with a node of the same party.
pub struct NodeDatabase {
    postgres_config: PostgresConfig,
    pg: Arc<SharedPostgres>,
}

impl Default for TestNodeConfig {
    fn default() -> Self {
        Self {
            party_id: 0,
            bind_port: None,
            node_base_urls: None,
            remote_authenticator_url: None,
            session_lifetime: Duration::from_secs(10),
            threshold: NonZeroU16::new(2).expect("2 is non-zero"),
            accepted_oprf_key_ids: vec![OprfKeyId::from(OPRF_KEY_ID)],
            store_ttl: None,
            allowed_storage_formats: vec![StorageFormat::Direct],
            kms_party: None,
            database: None,
        }
    }
}

impl TestNodeConfig {
    /// A node of `key_gen`'s party that reads the shares `key_gen` writes, from its schema, with
    /// the master key `key_gen` uses.
    #[must_use]
    pub fn for_key_gen(key_gen: &TestKeyGen) -> Self {
        Self {
            party_id: key_gen.party_id,
            kms_party: Some(key_gen.kms_party),
            database: Some(NodeDatabase {
                postgres_config: key_gen.postgres_config.clone(),
                pg: Arc::clone(&key_gen.pg),
            }),
            ..Self::default()
        }
    }

    /// Reads rows stored in `allowed`.
    ///
    /// If `envelopeV1` is allowed, the node gets the master key of its party
    /// ([`crate::party_dek_wrapper`]), or of [`TestNodeConfig::kms_party`]; this needs a database
    /// from [`TestNodeConfig::for_key_gen`].
    #[must_use]
    pub fn with_storage(mut self, allowed: &[StorageFormat]) -> Self {
        self.allowed_storage_formats = allowed.to_vec();
        self
    }
}

pub struct TestNode {
    pub party_id: usize,
    pub secret_manager: Arc<taceo_oprf::service::secret_manager::postgres::PostgresSecretManager>,
    pub server: Arc<TestServer>,
    pub started_services: StartedServices,
    pub pool: PgPool,
    _pg: Arc<SharedPostgres>,
}

impl fmt::Debug for TestNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestNode")
            .field("party_id", &self.party_id)
            .finish_non_exhaustive()
    }
}

impl TestNode {
    pub async fn create_websocket(&self, path: &str) -> TestWebSocket {
        self.server
            .get_websocket(path)
            .add_header(
                taceo_oprf::types::api::OPRF_PROTOCOL_VERSION_HEADER.as_str(),
                taceo_oprf::client::VERSION,
            )
            .await
            .into_websocket()
            .await
    }

    /// Starts a test node with a fresh, migrated schema. No key material is inserted.
    pub async fn start(config: TestNodeConfig) -> eyre::Result<Self> {
        let TestNodeConfig {
            party_id,
            bind_port,
            node_base_urls,
            remote_authenticator_url,
            session_lifetime,
            threshold,
            accepted_oprf_key_ids,
            store_ttl,
            allowed_storage_formats,
            kms_party,
            database,
        } = config;
        assert!(party_id < 5, "can only spawn 5 nodes");
        let kms_party = kms_party.unwrap_or(party_id);

        let storage = if allowed_storage_formats.contains(&StorageFormat::EnvelopeV1) {
            eyre::ensure!(
                database.is_some(),
                "envelopeV1 needs the database of a key-gen (TestNodeConfig::for_key_gen)"
            );
            NodeStorage::Envelope {
                read_direct: allowed_storage_formats.contains(&StorageFormat::Direct),
                wrapper: crate::party_dek_wrapper(kms_party),
            }
        } else {
            NodeStorage::Direct
        };
        let (postgres_config, pg, pool) = match database {
            Some(NodeDatabase {
                postgres_config,
                pg,
            }) => {
                // key-gen created and migrated the schema
                let pool =
                    nodes_common::postgres::pg_pool_with_schema(&postgres_config, CreateSchema::No)
                        .await?;
                (postgres_config, pg, pool)
            }
            None => {
                let (postgres_config, pg) = crate::test_postgres_config().await?;
                // need to create the schema and run migrations here, normally key-gen would do it.
                let pool = nodes_common::postgres::pg_pool_with_schema(
                    &postgres_config,
                    CreateSchema::Yes,
                )
                .await?;
                oprf_store::MIGRATOR.run(&pool).await?;
                (postgres_config, pg, pool)
            }
        };
        let secret_manager =
            Arc::new(PostgresSecretManager::init_with_storage(&postgres_config, storage).await?);
        let bind_port = match bind_port {
            Some(port) => port,
            None => nodes_common::test_utils::random_port()?,
        };

        let mut config = OprfNodeServiceConfig::with_default_values(
            Environment::Dev,
            taceo_oprf::client::VERSION.parse().expect("valid semver"),
        );
        config.session_lifetime = session_lifetime;
        if let Some(store_ttl) = store_ttl {
            config.store_ttl = store_ttl;
        }

        let node_base_urls = node_base_urls.unwrap_or_default();
        let started_services = StartedServices::new();
        let mut builder = OprfServiceBuilder::init(
            config,
            secret_manager.clone(),
            started_services.clone(),
            &NodeInformation::new(
                PartyId(u16::try_from(party_id).expect("party id must be u16")),
                PLACEHOLDER_WALLET_ADDRESS.to_string(),
                threshold,
            ),
            nodes_common::version_info!(),
        )
        .module_with_delegate(
            "/test",
            Arc::new(ConfigurableTestAuthenticator(accepted_oprf_key_ids)),
            taceo_oprf::client::to_oprf_uri_many(&node_base_urls, "test")?,
            Connector::Plain,
        );
        if let Some(url) = remote_authenticator_url {
            builder = builder.module_with_delegate(
                "/remote",
                Arc::new(RemoteAuthenticator::new(
                    "remote",
                    RemoteAuthenticatorConfig::with_default_values(url),
                )?),
                taceo_oprf::client::to_oprf_uri_many(&node_base_urls, "remote")?,
                Connector::Plain,
            );
        }
        let service = builder.build();
        let server = TestServer::builder()
            .http_transport_with_ip_port(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some(bind_port))
            .build(service);
        Ok(TestNode {
            secret_manager,
            started_services,
            server: Arc::new(server),
            party_id,
            pool,
            _pg: pg,
        })
    }

    pub async fn happy_path(&self, format: WireFormat) {
        let mut rng = rand::thread_rng();
        let mut ws = self.send_success_init_request(format, &mut rng).await;
        ws_send(&mut ws, &random_challenge(&mut rng, vec![1, 2]), format).await;
        // Can deserialize
        let _response = ws_recv::<DLogProofShareShamir<Curve>>(&mut ws, format).await;
    }

    pub async fn has_key(
        &self,
        oprf_key_id: OprfKeyId,
        epoch: ShareEpoch,
        should_key: OprfPublicKey,
    ) -> eyre::Result<()> {
        let server = Arc::clone(&self.server);
        let is_key = tokio::time::timeout(TEST_TIMEOUT, async move {
            let url = format!("/oprf_pub/{oprf_key_id}");
            loop {
                let response = server.get(&url).await.text();
                if let Ok(response) = serde_json::from_str::<OprfPublicKeyWithEpoch>(&response)
                    && response.epoch == epoch
                {
                    break response.key;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        assert_eq!(is_key, should_key);
        Ok(())
    }

    pub async fn doesnt_have_key(&self, oprf_key_id: OprfKeyId) -> eyre::Result<()> {
        let server = Arc::clone(&self.server);
        tokio::time::timeout(TEST_TIMEOUT, async move {
            let url = format!("/oprf_pub/{oprf_key_id}");
            loop {
                if server.get(&url).await.status_code() == StatusCode::NOT_FOUND {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        Ok(())
    }

    pub async fn send_success_init_request<R: Rng + CryptoRng>(
        &self,
        format: WireFormat,
        rng: &mut R,
    ) -> TestWebSocket {
        let mut websocket = self.send_request(request(rng), format).await;
        // just deserialize to see that the response was correct
        let resp: OprfResponse = match format {
            WireFormat::Json => websocket.receive_json().await,
            WireFormat::Cbor => ciborium::from_reader(websocket.receive_bytes().await.as_ref())
                .expect("Can deserialize Cbor"),
        };
        assert_eq!(
            resp.party_id.0,
            u16::try_from(self.party_id).expect("Fits into u16")
        );
        let should_oprf_public_key = self
            .secret_manager
            .get_oprf_key_material(OprfKeyId::from(OPRF_KEY_ID))
            .await
            .expect("Is there")
            .public_key_with_epoch();
        assert_eq!(resp.oprf_pub_key_with_epoch, should_oprf_public_key);
        websocket
    }

    pub async fn send_request(
        &self,
        oprf_req: OprfRequest<ConfigurableTestRequestAuth>,
        format: WireFormat,
    ) -> TestWebSocket {
        let mut websocket = self.create_websocket("/api/test/oprf").await;
        ws_send(&mut websocket, &oprf_req, format).await;
        websocket
    }

    pub async fn init_expect_error<T: Serialize>(
        &self,
        oprf_req: T,
        format: WireFormat,
        should_close_frame: &CloseFrame,
    ) {
        let mut websocket = self.create_websocket("/api/test/oprf").await;
        ws_send(&mut websocket, &oprf_req, format).await;
        let is_message = websocket.receive_message().await;
        assert_close_frame(is_message, should_close_frame);
    }

    pub async fn challenge_expect_error<T: Serialize>(
        &self,
        websocket: &mut TestWebSocket,
        oprf_req: T,
        format: WireFormat,
        should_close_frame: &CloseFrame,
    ) {
        ws_send(websocket, &oprf_req, format).await;
        let is_message = websocket.receive_message().await;
        assert_close_frame(is_message, should_close_frame);
    }

    pub async fn add_random_key_material_with_id_epoch<R: Rng + CryptoRng>(
        &self,
        key_id: OprfKeyId,
        epoch: ShareEpoch,
        rng: &mut R,
    ) -> eyre::Result<()> {
        let share = DLogShareShamir::<Curve>::new(ark_babyjubjub::Fr::rand(rng));
        let public_key = OprfPublicKey::new(rng.r#gen());
        self.add_key_material_with_id_epoch_and_share(key_id, epoch, share, public_key)
            .await
    }

    pub async fn add_key_material_with_id_epoch_and_share(
        &self,
        key_id: OprfKeyId,
        epoch: ShareEpoch,
        share: DLogShareShamir<Curve>,
        public_key: OprfPublicKey,
    ) -> eyre::Result<()> {
        crate::setup::insert_key_material(&self.pool, key_id, epoch, share, public_key).await
    }

    pub async fn add_random_key_material_with_id<R: Rng + CryptoRng>(
        &self,
        key_id: OprfKeyId,
        rng: &mut R,
    ) -> eyre::Result<()> {
        self.add_random_key_material_with_id_epoch(key_id, ShareEpoch::default(), rng)
            .await
    }

    pub async fn delete_key_material(&self, key_id: OprfKeyId) -> eyre::Result<()> {
        crate::setup::delete_key_material(&self.pool, key_id).await
    }
}

/// Generates `n` Shamir shares (for party indices `1..=n`, matching [`PartyId`]'s
/// `party_id + 1` coefficient convention) of a single random secret, of degree `threshold - 1`,
/// together with the corresponding OPRF public key. Used to give a cluster of real nodes
/// consistent key material so a genuine threshold protocol run across them succeeds.
fn generate_shamir_shares<R: Rng + CryptoRng>(
    threshold: usize,
    n: usize,
    rng: &mut R,
) -> (OprfPublicKey, Vec<DLogShareShamir<Curve>>) {
    let poly: Vec<ark_babyjubjub::Fr> = (0..threshold)
        .map(|_| ark_babyjubjub::Fr::rand(rng))
        .collect();
    let public_key =
        OprfPublicKey::new((ark_babyjubjub::EdwardsAffine::generator() * poly[0]).into_affine());
    let shares = (1..=n)
        .map(|x| {
            DLogShareShamir::<Curve>::new(taceo_oprf::core::shamir::evaluate_poly(
                &poly,
                ark_babyjubjub::Fr::from(x as u64),
            ))
        })
        .collect();
    (public_key, shares)
}

/// Starts a cluster of `n` real, network-bound nodes (`n` and the threshold taken from
/// `setup.setup`), each holding a consistent Shamir share of the same OPRF key, and each
/// exposing both the normal `/oprf` websocket route and the `/delegate` HTTP route pointed
/// at the whole cluster (including itself). Any of the returned nodes can be used to drive
/// the delegate OPRF flow. With `remote_authenticator_url`, each node also serves the
/// `/remote` module authenticated by that remote authenticator.
pub async fn start_nodes_for_delegate(
    setup: DeploySetup,
    key_id: OprfKeyId,
    remote_authenticator_url: Option<Url>,
) -> eyre::Result<Vec<TestNode>> {
    let n = setup.num_peers();
    let threshold = usize::from(u16::from(setup.threshold()));
    let ports: Vec<u16> = (0..n)
        .map(|_| nodes_common::test_utils::random_port().expect("Can find random port"))
        .collect();
    let base_urls: Vec<String> = ports
        .iter()
        .map(|port| format!("http://127.0.0.1:{port}"))
        .collect();

    let epoch = ShareEpoch::default();
    let (public_key, shares) = generate_shamir_shares(threshold, n, &mut rand::thread_rng());

    let mut nodes = Vec::with_capacity(n);
    for (party_id, port) in ports.into_iter().enumerate() {
        let node = TestNode::start(TestNodeConfig {
            party_id,
            bind_port: Some(port),
            node_base_urls: Some(base_urls.clone()),
            remote_authenticator_url: remote_authenticator_url.clone(),
            threshold: setup.threshold(),
            ..TestNodeConfig::default()
        })
        .await?;
        node.add_key_material_with_id_epoch_and_share(
            key_id,
            epoch,
            shares[party_id].clone(),
            public_key,
        )
        .await?;
        nodes.push(node);
    }
    Ok(nodes)
}

pub fn assert_close_frame(is_message: tungstenite::Message, should_close_frame: &CloseFrame) {
    match is_message {
        tungstenite::Message::Close(Some(is_close_frame)) => {
            assert_eq!(is_close_frame, *should_close_frame);
        }
        _ => panic!("unexpected message - expected CloseFrame"),
    }
}

pub fn request<R: Rng + CryptoRng>(rng: &mut R) -> OprfRequest<ConfigurableTestRequestAuth> {
    request_with_id(OprfKeyId::from(OPRF_KEY_ID), rng)
}

pub fn request_with_id<R: Rng + CryptoRng>(
    oprf_key_id: OprfKeyId,
    rng: &mut R,
) -> OprfRequest<ConfigurableTestRequestAuth> {
    let blinding_factor = BlindingFactor::<Curve>::rand(rng);
    let query = ark_babyjubjub::Fq::rand(rng);
    let blinded_request = taceo_oprf::core::oprf::client::blind_query(&query, blinding_factor)
        .expect("BabyJubJub accepts every query");
    OprfRequest {
        request_id: Uuid::new_v4(),
        blinded_query: blinded_request.blinded_query(),
        auth: ConfigurableTestRequestAuth(oprf_key_id),
    }
}

pub async fn ws_send<T: Serialize>(ws: &mut TestWebSocket, value: &T, format: WireFormat) {
    match format {
        WireFormat::Json => {
            ws.send_json(value).await;
        }
        WireFormat::Cbor => {
            let mut buf = Vec::new();
            ciborium::into_writer(&value, &mut buf).expect("Can serialize response");
            ws.send_message(tungstenite::Message::Binary(buf.into()))
                .await;
        }
    }
}

pub async fn ws_recv<T: DeserializeOwned>(ws: &mut TestWebSocket, format: WireFormat) -> T {
    match format {
        WireFormat::Json => ws.receive_json().await,
        WireFormat::Cbor => {
            ciborium::from_reader(ws.receive_bytes().await.as_ref()).expect("Can deserialize")
        }
    }
}

pub fn random_challenge<R: Rng + CryptoRng>(
    rng: &mut R,
    contributing_parties: Vec<u16>,
) -> DLogCommitmentsShamir<Curve> {
    let mut random_point = || Curve::generator() * ark_babyjubjub::Fr::rand(rng);
    DLogCommitmentsShamir::new(
        random_point(),
        random_point(),
        random_point(),
        random_point(),
        random_point(),
        contributing_parties,
    )
}
