//! What this node does for the sessions it takes part in.

use alloy::primitives::{Address, ChainId};

use crate::{
    participants::Participants,
    round1::Round1State,
    session::{Session, SessionKind},
    session_context::SessionContext,
    session_store::{SessionStore, SessionStoreError},
};

/// Takes part in sessions: it holds what every session of this node needs.
pub(super) struct SessionDriver {
    participants: Participants,
    chain_id: ChainId,
    registry: Address,
    store: SessionStore,
}

impl SessionDriver {
    pub(super) const fn new(
        participants: Participants,
        chain_id: ChainId,
        registry: Address,
        store: SessionStore,
    ) -> Self {
        Self {
            participants,
            chain_id,
            registry,
            store,
        }
    }

    /// Takes part in `session`. Doing so again, as after a restart, changes nothing.
    pub(super) async fn start(&self, session: &Session) -> Result<(), SessionStoreError> {
        match session.kind {
            SessionKind::KeyGen => self.start_key_generation(session).await,
            SessionKind::Reshare => {
                tracing::info!("started: would take part in it");
                Ok(())
            }
        }
    }

    /// Fixes the round 1 state of this node for the key generation `session`, before anything of
    /// it is visible to a peer.
    async fn start_key_generation(&self, session: &Session) -> Result<(), SessionStoreError> {
        let session_context = self.session_context(session);
        let fresh = Round1State::key_generation(
            &mut rand::thread_rng(),
            &self.participants,
            session_context,
        );
        let stored = self
            .store
            .store_round1_state(session, session_context, fresh)
            .await?;
        tracing::info!(
            %session_context,
            round1_message = %stored.message_hash(&self.participants),
            "started: the round 1 state is stored"
        );
        Ok(())
    }

    /// Ends `session`, whose outcome the registry decided: its state is deleted.
    pub(super) async fn finish(&self, session: &Session) -> Result<(), SessionStoreError> {
        self.store.delete(session.id).await
    }

    fn session_context(&self, session: &Session) -> SessionContext {
        SessionContext::new(self.chain_id, self.registry, &self.participants, session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::StorageConfig,
        test_utils::{self, Database},
    };

    #[tokio::test]
    async fn stores_nothing_for_a_reshare() -> eyre::Result<()> {
        let database = Database::new().await?;
        let participants = test_utils::participants();
        let store = database.store(StorageConfig::Direct, &participants).await?;
        let driver = SessionDriver::new(
            participants,
            test_utils::CHAIN_ID,
            test_utils::REGISTRY,
            store,
        );
        let reshare = Session {
            kind: SessionKind::Reshare,
            producers: 0b011,
            ..test_utils::key_generation(7)
        };

        driver.start(&reshare).await?;

        assert_eq!(database.stored_sessions().await?, [] as [i64; 0]);
        Ok(())
    }
}
