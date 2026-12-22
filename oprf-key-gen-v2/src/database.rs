//! The postgres database of the node, shared with the `oprf-service` of the same party.

use nodes_common::postgres::{CreateSchema, PostgresConfig};
use oprf_store::{
    DekWrapper, EnvelopeError, StorageCrypto, WrappingConfigError, WriteTarget,
    aad::AadContext,
    data_keys::{self, DataKeyError},
    format::StorageFormat,
};
use oprf_types::service::NodeInformation;
use sqlx::{PgPool, migrate::MigrateError};
use uuid::Uuid;

use crate::{
    config::{EnvelopeMode, StorageConfig},
    session_store::SessionStore,
};

/// The reasons the database cannot be prepared.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DatabaseError {
    /// The database cannot be reached, or its schema cannot be created.
    #[error("cannot connect to the database")]
    Connect(#[source] sqlx::Error),

    /// A migration cannot be applied.
    #[error("cannot apply the migrations")]
    Migrate(#[source] MigrateError),

    /// The node information cannot be written.
    #[error("cannot store the node information")]
    StoreNodeInformation(#[source] sqlx::Error),

    /// The key that wraps the data keys cannot be used.
    #[error("cannot use the configured wrapping key")]
    WrappingKey(#[source] WrappingConfigError),

    /// A data key cannot be loaded or created.
    #[error("cannot prepare the data keys")]
    DataKeys(#[source] DataKeyError),

    /// The storage formats and the data keys do not fit together.
    #[error("cannot set up the storage of secrets")]
    StoragePolicy(#[source] EnvelopeError),
}

/// Prepares the database and returns the store of the session state.
///
/// Creates the schema if it does not exist, applies the pending migrations, stores
/// `node_information`, from which the `oprf-service` of this party learns who it is, and loads
/// the data keys `storage` needs. If `envelopeV1` is written and there is no data key yet, the
/// first one is created.
pub(super) async fn connect(
    config: &PostgresConfig,
    storage: StorageConfig,
    node_information: &NodeInformation,
) -> Result<SessionStore, DatabaseError> {
    let pool = connect_pool(config).await?;
    migrate(&pool).await?;
    store_node_information(&pool, node_information).await?;
    let crypto = storage_crypto(&pool, storage, node_information).await?;
    Ok(SessionStore::new(pool, crypto))
}

async fn connect_pool(config: &PostgresConfig) -> Result<PgPool, DatabaseError> {
    tracing::info!("connecting to the database with schema {}", config.schema);
    nodes_common::postgres::pg_pool_with_schema(config, CreateSchema::Yes)
        .await
        .map_err(DatabaseError::Connect)
}

async fn migrate(pool: &PgPool) -> Result<(), DatabaseError> {
    oprf_store::MIGRATOR
        .run(pool)
        .await
        .map_err(DatabaseError::Migrate)
}

async fn store_node_information(
    pool: &PgPool,
    node_information: &NodeInformation,
) -> Result<(), DatabaseError> {
    sqlx::query(
        "
        INSERT INTO node_information (id, eth_address, party_id, threshold)
        VALUES (TRUE, $1, $2, $3)
        ON CONFLICT (id)
        DO UPDATE SET
            eth_address = EXCLUDED.eth_address,
            party_id = EXCLUDED.party_id,
            threshold = EXCLUDED.threshold
        ",
    )
    .bind(node_information.address())
    .bind(i32::from(node_information.party_id().into_inner()))
    .bind(i32::from(node_information.threshold().get()))
    .execute(pool)
    .await
    .map_err(DatabaseError::StoreNodeInformation)?;
    Ok(())
}

/// The storage policy of this node: what it reads, what it writes, and the data keys for it.
/// Stored secrets are bound to the party id and the threshold of the node.
async fn storage_crypto(
    pool: &PgPool,
    storage: StorageConfig,
    node_information: &NodeInformation,
) -> Result<StorageCrypto, DatabaseError> {
    let aad_context = AadContext {
        party_id: node_information.party_id(),
        threshold: node_information.threshold(),
    };
    let StorageConfig::Envelope { mode, key } = storage else {
        return StorageCrypto::new(&[StorageFormat::Direct], aad_context, vec![])
            .with_write(WriteTarget::Direct)
            .map_err(DatabaseError::StoragePolicy);
    };
    let wrapper = key.wrapper().await.map_err(DatabaseError::WrappingKey)?;
    tracing::info!(
        wrapping = wrapper.wrapping(),
        key_id = wrapper.key_id(),
        "wrapping data keys"
    );
    let write_target = write_target(pool, mode, wrapper.as_ref()).await?;
    let data_keys = data_keys::load_all(pool, wrapper.as_ref())
        .await
        .map_err(DatabaseError::DataKeys)?;
    tracing::info!(
        data_keys = data_keys.len(),
        ?write_target,
        "loaded data keys"
    );
    StorageCrypto::new(mode.allowed(), aad_context, data_keys)
        .with_write(write_target)
        .map_err(DatabaseError::StoragePolicy)
}

/// Where new secrets are written. Creates the first data key if `envelopeV1` is written and
/// there is none.
async fn write_target(
    pool: &PgPool,
    mode: EnvelopeMode,
    wrapper: &dyn DekWrapper,
) -> Result<WriteTarget, DatabaseError> {
    if mode.write() == StorageFormat::Direct {
        return Ok(WriteTarget::Direct);
    }
    let current = data_keys::current_id(pool)
        .await
        .map_err(DatabaseError::DataKeys)?;
    let data_key_id = if let Some(data_key_id) = current {
        data_key_id
    } else {
        create_first_data_key(pool, wrapper).await?
    };
    Ok(WriteTarget::EnvelopeV1(data_key_id))
}

async fn create_first_data_key(
    pool: &PgPool,
    wrapper: &dyn DekWrapper,
) -> Result<Uuid, DatabaseError> {
    let data_key = data_keys::create(pool, wrapper)
        .await
        .map_err(DatabaseError::DataKeys)?;
    tracing::info!(data_key_id = %data_key.id(), "created the first data key");
    Ok(data_key.id())
}
