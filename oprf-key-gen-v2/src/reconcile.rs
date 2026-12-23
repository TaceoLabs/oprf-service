//! The reconciliation with the `OprfKeyRegistry`: the node follows the state of the registry and
//! never decides from what it holds locally whether a session started or what its outcome is.

use std::{collections::BTreeMap, time::Duration};

use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::{
    metrics,
    registry::{Registry, RegistryError},
    session::{Session, SessionId, SessionOutcome},
    session_driver::SessionDriver,
    session_store::SessionStoreError,
};

/// Follows the sessions of the registry, one look at a time, and has the driver act on them.
pub(super) struct Reconciler {
    registry: Registry,
    driver: SessionDriver,
    sessions: FollowedSessions,
}

/// The reasons a look at the registry does not finish.
#[derive(Debug, thiserror::Error)]
enum ReconcileError {
    #[error(transparent)]
    Registry(#[from] RegistryError),

    #[error("cannot act on session {session}")]
    Session {
        session: SessionId,
        #[source]
        source: SessionStoreError,
    },
}

/// What the node does for a session after a look at the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionAction {
    /// The session was registered: its state is dropped.
    Confirm(Session),
    /// The session was aborted: its state is dropped.
    Drop(Session),
    /// The node does not follow the session yet: it takes part in it.
    Start(Session),
}

/// The sessions this node takes part in.
#[derive(Debug, Default)]
struct FollowedSessions {
    followed: BTreeMap<SessionId, Session>,
}

impl Reconciler {
    /// Starts without any session: the first look joins every session that is active by then.
    pub(super) fn new(registry: Registry, driver: SessionDriver) -> Self {
        metrics::sessions::reset_followed();
        Self {
            registry,
            driver,
            sessions: FollowedSessions::default(),
        }
    }

    /// Looks at the registry every `poll_interval` until `cancellation_token` is cancelled.
    pub(super) async fn run(
        mut self,
        poll_interval: Duration,
        cancellation_token: CancellationToken,
    ) {
        // the service cannot work without this task, so its end stops the whole service
        let _drop_guard = cancellation_token.drop_guard_ref();
        cancellation_token
            .run_until_cancelled(self.poll(poll_interval))
            .await;
        tracing::info!("stopped following the registry");
    }

    async fn poll(&mut self, poll_interval: Duration) {
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match self.reconcile().await {
                Ok(()) => metrics::reconcile::inc_ok(),
                Err(err) => {
                    metrics::reconcile::inc_failed();
                    // TODO: `reqwest` puts the URL of the RPC, which can hold an API key, into
                    // its errors. The HTTP provider of `nodes-common` should drop it.
                    tracing::warn!(?err, "the reconciliation failed: {err}");
                }
            }
        }
    }

    /// One look at the registry: the node does what is due.
    ///
    /// An action that fails ends the look: it and the ones after it are due again at the next
    /// look, in the same order.
    async fn reconcile(&mut self) -> Result<(), ReconcileError> {
        for action in self.fetch_actions().await? {
            self.apply(action).await?;
            self.sessions.record(action);
        }
        Ok(())
    }

    /// What the node has to do about what the registry shows right now. Everything is read at
    /// one block.
    async fn fetch_actions(&self) -> Result<Vec<SessionAction>, RegistryError> {
        let block = self.registry.block_number().await?;
        let active = self.registry.active_sessions(block).await?;
        let finished = self.sessions.finished(&active);
        let outcomes = self.registry.session_outcomes(block, &finished).await?;
        Ok(self.sessions.plan(&active, &outcomes))
    }

    async fn apply(&self, action: SessionAction) -> Result<(), ReconcileError> {
        let session = action.session();
        let span = tracing::info_span!(
            "session",
            id = %session.id,
            oprf_key_id = %session.oprf_key_id,
            kind = ?session.kind,
            producers = %format_args!("{:#b}", session.producers)
        );
        self.handle(action)
            .instrument(span)
            .await
            .map_err(|source| ReconcileError::Session {
                session: session.id,
                source,
            })
    }

    async fn handle(&self, action: SessionAction) -> Result<(), SessionStoreError> {
        match action {
            SessionAction::Confirm(session) => {
                self.driver.finish(&session).await?;
                metrics::sessions::registered();
                tracing::info!("registered: the session state is dropped");
            }
            SessionAction::Drop(session) => {
                self.driver.finish(&session).await?;
                metrics::sessions::aborted();
                tracing::info!("aborted: the session state is dropped");
            }
            SessionAction::Start(session) => {
                self.driver.start(&session).await?;
                metrics::sessions::started();
            }
        }
        Ok(())
    }
}

impl SessionAction {
    const fn session(self) -> Session {
        let (Self::Confirm(session) | Self::Drop(session) | Self::Start(session)) = self;
        session
    }
}

impl FollowedSessions {
    /// The followed sessions that are not among the `active` ones, so the registry has an
    /// outcome for them.
    fn finished(&self, active: &[Session]) -> Vec<SessionId> {
        self.followed
            .keys()
            .copied()
            .filter(|id| !is_among(*id, active))
            .collect()
    }

    /// What the node has to do for what the registry shows at one block: its `active` sessions
    /// and the `outcomes` of the [`Self::finished`] ones.
    ///
    /// Finished sessions come before new ones. A key generation can be registered and a reshare of
    /// the same key started between two looks, and the share has to be confirmed before it is
    /// used.
    ///
    /// Planning changes nothing: an action counts once it was applied and [`Self::record`]ed, so
    /// one that was not is planned again.
    fn plan(
        &self,
        active: &[Session],
        outcomes: &[(SessionId, SessionOutcome)],
    ) -> Vec<SessionAction> {
        let mut actions = self.finish_sessions(outcomes);
        actions.extend(self.join_sessions(active));
        actions
    }

    fn finish_sessions(&self, outcomes: &[(SessionId, SessionOutcome)]) -> Vec<SessionAction> {
        outcomes
            .iter()
            .filter_map(|&(id, outcome)| {
                let session = *self.followed.get(&id)?;
                Some(match outcome {
                    SessionOutcome::Registered => SessionAction::Confirm(session),
                    SessionOutcome::Aborted => SessionAction::Drop(session),
                })
            })
            .collect()
    }

    fn join_sessions(&self, active: &[Session]) -> Vec<SessionAction> {
        active
            .iter()
            .copied()
            .filter(|session| !self.followed.contains_key(&session.id))
            .map(SessionAction::Start)
            .collect()
    }

    /// Follows the session of an applied `Start` and stops following the session of an applied
    /// `Confirm` or `Drop`.
    fn record(&mut self, action: SessionAction) {
        match action {
            SessionAction::Start(session) => {
                self.followed.insert(session.id, session);
            }
            SessionAction::Confirm(session) | SessionAction::Drop(session) => {
                self.followed.remove(&session.id);
            }
        }
    }
}

fn is_among(id: SessionId, sessions: &[Session]) -> bool {
    sessions.iter().any(|session| session.id == id)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use alloy::{
        network::EthereumWallet,
        node_bindings::{Anvil, AnvilInstance},
        primitives::{Address, B256, U160, U256},
        providers::{DynProvider, Provider as _, ProviderBuilder, ext::AnvilApi as _},
        signers::local::PrivateKeySigner,
    };
    use nodes_common::web3::{HttpRpcProviderBuilder, HttpRpcProviderConfig};
    use oprf_types::{OprfKeyId, chain::v3::IOprfKeyRegistryV3};
    use taceo_oprf::anvil;

    use super::*;
    use crate::{
        config::{BlockTag, PinnedPeer, StorageConfig},
        participants::Participants,
        session::SessionKind,
        test_utils::Database,
    };

    const ALL_OF_THREE_PARTIES: u64 = 0b111;
    const THRESHOLD: NonZeroU16 = NonZeroU16::new(2).expect("non-zero");

    fn key_gen(id: u32) -> Session {
        Session {
            id: SessionId::from(id),
            oprf_key_id: OprfKeyId::new(U160::from(id)),
            kind: SessionKind::KeyGen,
            producers: ALL_OF_THREE_PARTIES,
        }
    }

    fn reshare(id: u32, oprf_key_id: OprfKeyId) -> Session {
        Session {
            id: SessionId::from(id),
            oprf_key_id,
            kind: SessionKind::Reshare,
            producers: 0b011,
        }
    }

    fn outcome(session: Session, outcome: SessionOutcome) -> [(SessionId, SessionOutcome); 1] {
        [(session.id, outcome)]
    }

    /// The ids of `sessions` as the database stores them.
    fn stored(sessions: &[Session]) -> Vec<i64> {
        sessions
            .iter()
            .map(|session| i64::from(session.id.into_inner()))
            .collect()
    }

    /// The sessions a node follows once it started `sessions`.
    fn following(sessions: &[Session]) -> FollowedSessions {
        let mut followed = FollowedSessions::default();
        for session in sessions {
            followed.record(SessionAction::Start(*session));
        }
        followed
    }

    #[test]
    fn starts_a_new_session_once() {
        let mut sessions = FollowedSessions::default();
        let session = key_gen(11);
        let start = SessionAction::Start(session);
        assert_eq!(sessions.plan(&[session], &[]), [start]);

        sessions.record(start);
        assert_eq!(sessions.plan(&[session], &[]), []);
    }

    #[test]
    fn plans_an_action_again_until_it_is_recorded() {
        let session = key_gen(11);
        let mut sessions = FollowedSessions::default();
        let start = SessionAction::Start(session);
        for _ in 0..2 {
            assert_eq!(sessions.plan(&[session], &[]), [start]);
        }

        sessions.record(start);
        let aborted = outcome(session, SessionOutcome::Aborted);
        for _ in 0..2 {
            assert_eq!(sessions.plan(&[], &aborted), [SessionAction::Drop(session)]);
        }
    }

    #[test]
    fn asks_for_the_outcome_of_a_finished_session() {
        let (finished, running) = (key_gen(11), key_gen(12));
        let sessions = following(&[running, finished]);
        assert_eq!(sessions.finished(&[running]), [finished.id]);
    }

    #[test]
    fn confirms_a_registered_session() {
        let session = key_gen(11);
        let mut sessions = following(&[session]);
        let confirm = SessionAction::Confirm(session);
        assert_eq!(
            sessions.plan(&[], &outcome(session, SessionOutcome::Registered)),
            [confirm]
        );

        sessions.record(confirm);
        assert_eq!(sessions.finished(&[]), []);
    }

    #[test]
    fn drops_an_aborted_session() {
        let session = key_gen(11);
        let mut sessions = following(&[session]);
        let drop = SessionAction::Drop(session);
        assert_eq!(
            sessions.plan(&[], &outcome(session, SessionOutcome::Aborted)),
            [drop]
        );

        sessions.record(drop);
        assert_eq!(sessions.finished(&[]), []);
    }

    #[test]
    fn handles_a_finished_session_before_a_new_one() {
        let registered = key_gen(11);
        let reshare_of_the_same_key = reshare(12, registered.oprf_key_id);
        let sessions = following(&[registered]);
        assert_eq!(
            sessions.plan(
                &[reshare_of_the_same_key],
                &outcome(registered, SessionOutcome::Registered)
            ),
            [
                SessionAction::Confirm(registered),
                SessionAction::Start(reshare_of_the_same_key)
            ]
        );
    }

    /// An `OprfKeyRegistryV3` on anvil. Party ids 0 to 2 are the anvil accounts 1 to 3.
    struct Chain {
        anvil: AnvilInstance,
        admin: DynProvider,
        registry: Address,
        database: Database,
    }

    impl Chain {
        async fn start() -> eyre::Result<Self> {
            let anvil = Anvil::new().spawn();
            let admin_address = anvil.addresses()[0];
            let admin_signer = PrivateKeySigner::from(anvil.keys()[0].clone());
            let admin = ProviderBuilder::new()
                .wallet(EthereumWallet::from(admin_signer))
                .connect_http(anvil.endpoint_url())
                .erased();
            let registry = anvil::deploy_oprf_key_registry_13(admin.clone(), admin_address).await?;
            let peers = anvil.addresses()[1..=3].to_vec();
            anvil::register_oprf_nodes(admin.clone(), registry, peers).await?;
            anvil::v3::upgrade_oprf_key_registry(admin.clone(), registry).await?;
            nodes_common::test_utils::deploy_multicall3(&anvil).await?;
            Ok(Self {
                anvil,
                admin,
                registry,
                database: Database::new().await?,
            })
        }

        /// The reconciler of party 0, which keeps its session state in the database of the chain.
        async fn reconciler(&self, block_tag: BlockTag) -> eyre::Result<Reconciler> {
            let rpc = HttpRpcProviderConfig::with_default_values([self.anvil.endpoint()])?;
            let provider = HttpRpcProviderBuilder::with_config(&rpc).build()?;
            let registry = Registry::new(provider, self.registry, self.anvil.chain_id(), block_tag);
            let participants = self.participants()?;
            let store = self
                .database
                .store(StorageConfig::Direct, &participants)
                .await?;
            let driver =
                SessionDriver::new(participants, registry.chain_id(), registry.address(), store);
            Ok(Reconciler::new(registry, driver))
        }

        fn participants(&self) -> eyre::Result<Participants> {
            let addresses = &self.anvil.addresses()[1..=3];
            let peers = addresses
                .iter()
                .map(|address| PinnedPeer::new(*address, self.anvil.endpoint_url()))
                .collect();
            Ok(Participants::new(peers, addresses[0], THRESHOLD)?)
        }

        async fn init_key_gen(&self, oprf_key_id: u32) -> eyre::Result<Session> {
            let oprf_key_id = OprfKeyId::new(U160::from(oprf_key_id));
            let id =
                anvil::v3::init_key_gen(self.admin.clone(), self.registry, oprf_key_id).await?;
            Ok(Session {
                id: SessionId::from(id),
                oprf_key_id,
                kind: SessionKind::KeyGen,
                producers: ALL_OF_THREE_PARTIES,
            })
        }

        async fn abort(&self, session: Session) -> eyre::Result<()> {
            anvil::v3::abort(self.admin.clone(), self.registry, session.id.into_inner()).await
        }

        /// Registers `session` with a result that all three peers signed.
        async fn finalize(&self, session: Session) -> eyre::Result<()> {
            let result = IOprfKeyRegistryV3::Result {
                sessionId: session.id.into_inner(),
                oprfKeyId: session.oprf_key_id.into_inner(),
                oprfPublicKey: IOprfKeyRegistryV3::Affine {
                    x: U256::from(1),
                    y: U256::from(2),
                },
                transcriptHash: B256::ZERO,
            };
            let peers: Vec<_> = self.anvil.keys()[1..=3]
                .iter()
                .cloned()
                .map(PrivateKeySigner::from)
                .collect();
            anvil::v3::finalize(self.admin.clone(), self.registry, result, &peers).await
        }
    }

    /// One look of `reconciler` at the registry. Returns the actions that were due, which a
    /// look that succeeds has applied.
    async fn look(reconciler: &mut Reconciler) -> Result<Vec<SessionAction>, ReconcileError> {
        let due = reconciler.fetch_actions().await?;
        reconciler.reconcile().await?;
        Ok(due)
    }

    #[tokio::test]
    async fn starts_a_session_that_was_active_before_the_start() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let active_before_start = chain.init_key_gen(1).await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;

        assert_eq!(
            look(&mut reconciler).await?,
            [SessionAction::Start(active_before_start)]
        );
        assert_eq!(look(&mut reconciler).await?, []);
        assert_eq!(
            chain.database.stored_sessions().await?,
            stored(&[active_before_start])
        );
        Ok(())
    }

    #[tokio::test]
    async fn keeps_its_round_1_state_over_a_restart() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let session = chain.init_key_gen(1).await?;
        chain
            .reconciler(BlockTag::Latest)
            .await?
            .reconcile()
            .await?;
        let before_the_restart = chain.database.stored_round1_state(&session).await?;

        let mut restarted = chain.reconciler(BlockTag::Latest).await?;
        assert_eq!(look(&mut restarted).await?, [SessionAction::Start(session)]);

        assert_eq!(
            chain.database.stored_round1_state(&session).await?,
            before_the_restart,
            "a restarted node must not make a second round 1 state"
        );
        Ok(())
    }

    #[tokio::test]
    async fn starts_a_session_again_after_its_start_failed() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        let session = chain.init_key_gen(1).await?;
        let mut connection = chain.database.connection().await?;
        sqlx::query("ALTER TABLE key_gen_sessions RENAME TO key_gen_sessions_away")
            .execute(&mut connection)
            .await?;

        let err = reconciler
            .reconcile()
            .await
            .expect_err("the state cannot be stored");
        assert!(
            matches!(err, ReconcileError::Session { session: id, .. } if id == session.id),
            "unexpected error: {err:?}"
        );
        assert_eq!(reconciler.sessions.finished(&[]), []);

        sqlx::query("ALTER TABLE key_gen_sessions_away RENAME TO key_gen_sessions")
            .execute(&mut connection)
            .await?;
        assert_eq!(
            look(&mut reconciler).await?,
            [SessionAction::Start(session)]
        );
        assert_eq!(chain.database.stored_sessions().await?, stored(&[session]));
        Ok(())
    }

    #[tokio::test]
    async fn ends_a_look_at_the_action_that_fails() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        let applied = chain.init_key_gen(1).await?;
        let failing = chain.init_key_gen(2).await?;
        let not_reached = chain.init_key_gen(3).await?;
        // a stored session without a round 1 state cannot be started
        sqlx::query(
            "INSERT INTO key_gen_sessions (session_id, oprf_key_id, signed_result, storage_format) \
             VALUES ($1, '\\x02'::bytea, '\\x01'::bytea, 'direct')",
        )
        .bind(i64::from(failing.id.into_inner()))
        .execute(&mut chain.database.connection().await?)
        .await?;

        let err = reconciler
            .reconcile()
            .await
            .expect_err("the second session cannot be started");
        assert!(
            matches!(err, ReconcileError::Session { session: id, .. } if id == failing.id),
            "unexpected error: {err:?}"
        );

        assert_eq!(
            reconciler.fetch_actions().await?,
            [
                SessionAction::Start(failing),
                SessionAction::Start(not_reached)
            ],
            "what was applied before the failure is not due again"
        );
        assert_eq!(
            chain.database.stored_sessions().await?,
            stored(&[applied, failing]),
            "nothing is applied after the failure"
        );
        Ok(())
    }

    #[tokio::test]
    async fn starts_a_session_of_the_registry_once() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        assert_eq!(look(&mut reconciler).await?, []);

        let session = chain.init_key_gen(1).await?;
        assert_eq!(
            look(&mut reconciler).await?,
            [SessionAction::Start(session)]
        );
        assert_eq!(look(&mut reconciler).await?, []);
        Ok(())
    }

    #[tokio::test]
    async fn drops_a_session_that_the_admin_aborted() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        let aborted = chain.init_key_gen(1).await?;
        let running = chain.init_key_gen(2).await?;
        reconciler.reconcile().await?;

        chain.abort(aborted).await?;
        assert_eq!(look(&mut reconciler).await?, [SessionAction::Drop(aborted)]);
        assert_eq!(look(&mut reconciler).await?, []);
        assert_eq!(reconciler.sessions.finished(&[]), [running.id]);
        assert_eq!(chain.database.stored_sessions().await?, stored(&[running]));
        Ok(())
    }

    #[tokio::test]
    async fn confirms_a_session_that_all_peers_signed() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        let session = chain.init_key_gen(1).await?;
        reconciler.reconcile().await?;

        chain.finalize(session).await?;
        assert_eq!(
            look(&mut reconciler).await?,
            [SessionAction::Confirm(session)]
        );
        assert_eq!(look(&mut reconciler).await?, []);
        assert_eq!(chain.database.stored_sessions().await?, stored(&[]));
        Ok(())
    }

    #[tokio::test]
    async fn reads_the_sessions_at_the_configured_block() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        // one block behind the newest one, the registry has to be V3 already
        chain.admin.anvil_mine(Some(1), None).await?;
        let mut reconciler = chain.reconciler(BlockTag::LatestMinus(1)).await?;

        let in_the_newest_block = chain.init_key_gen(1).await?;
        assert_eq!(look(&mut reconciler).await?, []);
        chain.admin.anvil_mine(Some(1), None).await?;
        assert_eq!(
            look(&mut reconciler).await?,
            [SessionAction::Start(in_the_newest_block)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn keeps_a_session_that_a_reorg_removed() -> eyre::Result<()> {
        let chain = Chain::start().await?;
        let mut reconciler = chain.reconciler(BlockTag::Latest).await?;
        let before_the_session: U256 = chain.admin.anvil_snapshot().await?;
        let session = chain.init_key_gen(1).await?;
        reconciler.reconcile().await?;

        chain.admin.anvil_revert(before_the_session).await?;
        for _ in 0..2 {
            let err = reconciler
                .reconcile()
                .await
                .expect_err("the session is gone");
            assert!(
                matches!(err, ReconcileError::Registry(RegistryError::SessionVanished(id)) if id == session.id.into_inner()),
                "unexpected error: {err:?}"
            );
        }
        Ok(())
    }
}
