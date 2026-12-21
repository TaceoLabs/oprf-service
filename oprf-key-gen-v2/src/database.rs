//! The postgres database of the node, shared with the `oprf-service` of the same party.

use nodes_common::postgres::{CreateSchema, PostgresConfig};
use oprf_types::service::NodeInformation;
use sqlx::{PgPool, migrate::MigrateError};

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
}

/// Creates the schema if it does not exist, applies the pending migrations and stores
/// `node_information`, from which the `oprf-service` of this party learns who it is.
pub(super) async fn prepare(
    config: &PostgresConfig,
    node_information: &NodeInformation,
) -> Result<(), DatabaseError> {
    let pool = connect(config).await?;
    migrate(&pool).await?;
    store_node_information(&pool, node_information).await?;
    pool.close().await;
    Ok(())
}

async fn connect(config: &PostgresConfig) -> Result<PgPool, DatabaseError> {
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
