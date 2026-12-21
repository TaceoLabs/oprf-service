//! The postgres database of the node.

use nodes_common::postgres::{CreateSchema, PostgresConfig};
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
}

/// Creates the schema if it does not exist and applies the pending migrations.
pub(super) async fn prepare(config: &PostgresConfig) -> Result<(), DatabaseError> {
    let pool = connect(config).await?;
    migrate(&pool).await?;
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
