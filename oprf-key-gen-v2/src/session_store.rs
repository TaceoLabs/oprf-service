//! The state of the sessions this node takes part in, as it is kept in `key_gen_sessions`.

use oprf_store::{
    EnvelopeError, StorageCrypto,
    aad::{Kind, RowId},
};
use oprf_types::ShareEpoch;
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    round1::{InvalidStoredState, Round1State},
    session::{Session, SessionId},
    session_context::SessionContext,
};

/// Stores the state of a session sealed, bound to the session context: someone who can write to
/// the database cannot move it to another session.
pub(super) struct SessionStore {
    pool: PgPool,
    crypto: StorageCrypto,
}

/// The reasons the state of a session cannot be stored, read or deleted.
#[derive(Debug, thiserror::Error)]
pub(super) enum SessionStoreError {
    #[error("the database statement failed")]
    Database(#[from] sqlx::Error),

    #[error("cannot seal or open the session state")]
    Envelope(#[from] EnvelopeError),

    #[error(transparent)]
    InvalidState(#[from] InvalidStoredState),

    #[error("session {0} has a stored state, but no round 1 state")]
    NoRound1State(SessionId),
}

impl SessionStore {
    pub(super) const fn new(pool: PgPool, crypto: StorageCrypto) -> Self {
        Self { pool, crypto }
    }

    /// Stores `state` as the round 1 state of `session`, unless the session already has one.
    ///
    /// Returns the stored state, which is the one to use: a restarted node gets back what it
    /// stored before.
    pub(super) async fn store_round1_state(
        &self,
        session: &Session,
        session_context: SessionContext,
        state: Round1State,
    ) -> Result<Round1State, SessionStoreError> {
        let row = round1_row(session, session_context);
        let sealed = self.crypto.seal(&row, &state.encode())?;
        let (stored, storage_format, data_key_id): (Option<Vec<u8>>, String, Option<Uuid>) =
            sqlx::query_as(
                "
                INSERT INTO key_gen_sessions
                    (session_id, oprf_key_id, round1_state, storage_format, data_key_id)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (session_id) DO UPDATE
                SET round1_state = key_gen_sessions.round1_state
                RETURNING round1_state, storage_format, data_key_id
                ",
            )
            .bind(i64::from(session.id.into_inner()))
            .bind(session.oprf_key_id.to_le_bytes())
            .bind(sealed.bytes.as_slice())
            .bind(sealed.format.as_str())
            .bind(sealed.data_key_id)
            .fetch_one(&self.pool)
            .await?;
        let stored = Zeroizing::new(stored.ok_or(SessionStoreError::NoRound1State(session.id))?);
        let state = self
            .crypto
            .open(&storage_format, data_key_id, &row, &stored)?;
        Ok(Round1State::decode(&state)?)
    }

    /// Deletes everything stored for `session`.
    pub(super) async fn delete(&self, session: SessionId) -> Result<(), SessionStoreError> {
        sqlx::query("DELETE FROM key_gen_sessions WHERE session_id = $1")
            .bind(i64::from(session.into_inner()))
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

const fn round1_row(session: &Session, session_context: SessionContext) -> RowId {
    RowId {
        kind: Kind::Round1State {
            session_context: session_context.to_bytes(),
        },
        oprf_key_id: session.oprf_key_id,
        epoch: ShareEpoch::new(session.id.into_inner()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::StorageConfig,
        participants::Participants,
        test_utils::{self, Database},
    };

    fn fresh_state(participants: &Participants, session: &Session) -> Round1State {
        let session_context = test_utils::session_context(participants, session);
        Round1State::key_generation(&mut rand::thread_rng(), participants, session_context)
    }

    #[tokio::test]
    async fn keeps_the_round_1_state_it_stored_first() -> eyre::Result<()> {
        let database = Database::new().await?;
        let participants = test_utils::participants();
        let store = database.store(StorageConfig::Direct, &participants).await?;
        let session = test_utils::key_generation(7);
        let session_context = test_utils::session_context(&participants, &session);
        let (first, second) = (
            fresh_state(&participants, &session),
            fresh_state(&participants, &session),
        );
        let (first_hash, second_hash) = (
            first.message_hash(&participants),
            second.message_hash(&participants),
        );
        assert_ne!(first_hash, second_hash, "fresh states differ");

        let stored_first = store
            .store_round1_state(&session, session_context, first)
            .await?;
        let stored_second = store
            .store_round1_state(&session, session_context, second)
            .await?;

        assert_eq!(stored_first.message_hash(&participants), first_hash);
        assert_eq!(
            stored_second.message_hash(&participants),
            first_hash,
            "a session must never get a second round 1 state"
        );
        assert_eq!(database.stored_sessions().await?, [7]);
        Ok(())
    }

    #[tokio::test]
    async fn seals_the_state_for_its_session_context() -> eyre::Result<()> {
        let database = Database::new().await?;
        let participants = test_utils::participants();
        let store = database
            .store(test_utils::envelope_storage(), &participants)
            .await?;
        let session = test_utils::key_generation(7);
        let session_context = test_utils::session_context(&participants, &session);
        let another_context =
            test_utils::session_context(&participants, &test_utils::key_generation(8));
        let state = fresh_state(&participants, &session);
        let hash = state.message_hash(&participants);
        store
            .store_round1_state(&session, session_context, state)
            .await?;

        let (stored, storage_format, data_key_id) = database.stored_round1_state(&session).await?;
        let open = |context| {
            store.crypto.open(
                &storage_format,
                data_key_id,
                &round1_row(&session, context),
                &stored,
            )
        };

        assert_eq!(storage_format, "envelopeV1");
        let opened = open(session_context).expect("the state opens for its session");
        assert_eq!(
            Round1State::decode(&opened)?.message_hash(&participants),
            hash
        );
        assert!(
            matches!(open(another_context), Err(EnvelopeError::Decrypt)),
            "the state must not open for another session context"
        );
        Ok(())
    }

    #[tokio::test]
    async fn deletes_the_state_of_one_session() -> eyre::Result<()> {
        let database = Database::new().await?;
        let participants = test_utils::participants();
        let store = database.store(StorageConfig::Direct, &participants).await?;
        for session in [test_utils::key_generation(7), test_utils::key_generation(8)] {
            let session_context = test_utils::session_context(&participants, &session);
            let state = fresh_state(&participants, &session);
            store
                .store_round1_state(&session, session_context, state)
                .await?;
        }

        store.delete(SessionId::from(7)).await?;

        assert_eq!(database.stored_sessions().await?, [8]);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_a_stored_session_without_a_round_1_state() -> eyre::Result<()> {
        let database = Database::new().await?;
        let participants = test_utils::participants();
        let store = database.store(StorageConfig::Direct, &participants).await?;
        let session = test_utils::key_generation(7);
        let session_context = test_utils::session_context(&participants, &session);
        sqlx::query(
            "INSERT INTO key_gen_sessions (session_id, oprf_key_id, signed_result, storage_format) \
             VALUES (7, '\\x07'::bytea, '\\x01'::bytea, 'direct')",
        )
        .execute(&mut database.connection().await?)
        .await?;

        let result = store
            .store_round1_state(
                &session,
                session_context,
                fresh_state(&participants, &session),
            )
            .await;

        assert!(
            matches!(result, Err(SessionStoreError::NoRound1State(id)) if id == session.id),
            "a state without a round 1 state must not be completed"
        );
        Ok(())
    }
}
