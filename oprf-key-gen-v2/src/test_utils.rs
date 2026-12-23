//! Fixtures shared by the tests of this crate.

use std::{num::NonZeroU16, sync::Arc};

use alloy::primitives::{Address, ChainId, U160, address};
use nodes_common::{
    postgres::PostgresConfig,
    test_utils::{self, SharedPostgres},
};
use oprf_store::WrappingKeyConfig;
use oprf_types::{OprfKeyId, service::NodeInformation};
use secrecy::SecretString;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    config::{EnvelopeMode, PinnedPeer, StorageConfig},
    database,
    participants::Participants,
    session::{Session, SessionId, SessionKind},
    session_context::SessionContext,
    session_store::SessionStore,
};

pub(crate) const CHAIN_ID: ChainId = 31337;
pub(crate) const REGISTRY: Address = address!("0x5FbDB2315678afecb367f032d93F642f64180aa3");
const THRESHOLD: NonZeroU16 = NonZeroU16::new(2).expect("non-zero");
const MASTER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// A schema of its own in the postgres container that all tests of this crate share.
pub(crate) struct Database {
    /// The container stops once the last test drops its handle.
    container: Arc<SharedPostgres>,
    config: PostgresConfig,
}

impl Database {
    pub(crate) async fn new() -> eyre::Result<Self> {
        let container = test_utils::shared_postgres_testcontainer().await?;
        let config = PostgresConfig::with_default_values(
            SecretString::from(container.connection_string.clone()),
            test_utils::next_test_schema(),
        );
        Ok(Self { container, config })
    }

    /// Prepares the database as a node with these `participants` does at its start.
    pub(crate) async fn store(
        &self,
        storage: StorageConfig,
        participants: &Participants,
    ) -> eyre::Result<SessionStore> {
        let node_information = NodeInformation::new(
            participants.own_party_id(),
            participants.addresses()[usize::from(participants.own_party_id().into_inner())]
                .to_string(),
            participants.threshold(),
        );
        Ok(database::connect(&self.config, storage, &node_information).await?)
    }

    pub(crate) async fn connection(&self) -> eyre::Result<PgConnection> {
        test_utils::open_pg_connection(&self.container.connection_string, &self.config.schema).await
    }

    /// The round 1 state of `session` as it is stored, with its storage format and data key.
    pub(crate) async fn stored_round1_state(
        &self,
        session: &Session,
    ) -> eyre::Result<(Vec<u8>, String, Option<Uuid>)> {
        Ok(sqlx::query_as(
            "SELECT round1_state, storage_format, data_key_id FROM key_gen_sessions \
             WHERE session_id = $1",
        )
        .bind(i64::from(session.id.into_inner()))
        .fetch_one(&mut self.connection().await?)
        .await?)
    }

    /// The ids of the sessions that have a stored state, in ascending order.
    pub(crate) async fn stored_sessions(&self) -> eyre::Result<Vec<i64>> {
        Ok(
            sqlx::query_scalar("SELECT session_id FROM key_gen_sessions ORDER BY session_id")
                .fetch_all(&mut self.connection().await?)
                .await?,
        )
    }
}

/// Secrets are sealed with `envelopeV1` under a data key that a local master key wraps.
pub(crate) fn envelope_storage() -> StorageConfig {
    StorageConfig::Envelope {
        mode: EnvelopeMode::EnvelopeOnly,
        key: WrappingKeyConfig::parse(None, None, Some(MASTER_KEY)).expect("valid master key"),
    }
}

/// Three pinned peers with threshold 2, as party 1 sees them.
pub(crate) fn participants() -> Participants {
    let peers: Vec<PinnedPeer> = (1..=3)
        .map(|party| {
            let url = format!("https://key-gen{party}.example");
            PinnedPeer::new(Address::repeat_byte(party), url.parse().expect("valid url"))
        })
        .collect();
    let own_address = peers[1].address;
    Participants::new(peers, own_address, THRESHOLD).expect("valid peers")
}

/// A key generation among the three [`participants`].
pub(crate) fn key_generation(id: u32) -> Session {
    Session {
        id: SessionId::from(id),
        oprf_key_id: OprfKeyId::new(U160::from(id)),
        kind: SessionKind::KeyGen,
        producers: 0b111,
    }
}

pub(crate) fn session_context(participants: &Participants, session: &Session) -> SessionContext {
    SessionContext::new(CHAIN_ID, REGISTRY, participants, session)
}
