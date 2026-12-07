//! This module provides [`OprfKeyMaterialStore`], which securely holds `OPRF DLog` shares.
//!
//! Shares are loaded on demand from the secret manager and cached using a `moka` async cache
//! with configurable capacity, TTL, and TTI eviction policies.
//! Each OPRF key material is represented by [`OprfKeyMaterial`].

use moka::future::Cache;
use oprf_core::{
    babyjubjub::Point,
    ddlog_equality::shamir::{
        DLogCommitmentsShamir, DLogProofShareShamir, DLogSessionShamir,
        PartialDLogCommitmentsShamir,
    },
    shamir,
};
use oprf_types::{
    Curve, OprfKeyId,
    api::OprfPublicKeyWithEpoch,
    crypto::{OprfKeyMaterial, PartyId},
};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

use crate::{
    metrics,
    secret_manager::{SecretManagerError, SecretManagerService},
};

/// Storage for [`OprfKeyMaterial`]s.
#[derive(Clone)]
pub struct OprfKeyMaterialStore {
    store: Cache<OprfKeyId, CachedKeyMaterial>,
    secret_manager: SecretManagerService,
}

/// An [`OprfKeyMaterial`] together with its validated public key.
#[derive(Clone)]
struct CachedKeyMaterial {
    key_material: OprfKeyMaterial,
    public_key: Point,
}

/// The session obtained after calling `partial_commit`. Doesn't implement `Debug/Clone` to not accidentally leak private data and prevent reusing the same session.
pub(crate) struct OprfSession {
    oprf_key_id: OprfKeyId,
    dlog_session: DLogSessionShamir<Curve>,
    key_material: OprfKeyMaterial,
    public_key: Point,
}

impl OprfSession {
    /// Returns the public part of the [`OprfSession`], the [`OprfPublicKeyWithEpoch`].
    pub(crate) const fn public_key_with_epoch(&self) -> OprfPublicKeyWithEpoch {
        self.key_material.public_key_with_epoch()
    }

    /// Returns the [`OprfKeyId`] associated with this session.
    pub(crate) const fn key_id(&self) -> OprfKeyId {
        self.oprf_key_id
    }
}

impl OprfKeyMaterialStore {
    /// Creates a new storage instance with the provided initial shares.
    #[must_use]
    pub fn new(
        secret_manager: SecretManagerService,
        max_capacity: u64,
        time_to_live: Duration,
        time_to_idle: Duration,
    ) -> Self {
        let store = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(time_to_live)
            .time_to_idle(time_to_idle)
            .eviction_listener(move |k, _, cause| {
                tracing::trace!("removing OprfKeyId {k} because: {cause:?}");
            })
            .build();

        Self {
            store,
            secret_manager,
        }
    }

    /// Computes `C = B * x_share` and commitments to a random value `k_share`, where `x_share` is identified by [`OprfKeyId`].
    ///
    /// This generates the node's partial contribution used in the `DLogEqualityProof` and returns an [`OprfSession`] and a [`PartialDLogCommitmentsShamir`].
    ///
    /// # Errors
    ///
    /// Returns an error if the OPRF key is unknown.
    pub(crate) async fn partial_commit(
        &self,
        point_b: Point,
        oprf_key_id: OprfKeyId,
    ) -> Result<(OprfSession, PartialDLogCommitmentsShamir<Curve>), Arc<SecretManagerError>> {
        tracing::trace!("computing partial commitment");
        let CachedKeyMaterial {
            key_material,
            public_key,
        } = self.try_get(oprf_key_id).await?;
        let (dlog_session, commitment) = DLogSessionShamir::partial_commitments(
            point_b,
            key_material.share(),
            &mut rand::thread_rng(),
        );
        tracing::trace!("created session with epoch {}", key_material.epoch());
        let session = OprfSession {
            oprf_key_id,
            dlog_session,
            key_material,
            public_key,
        };
        Ok((session, commitment))
    }

    /// Finalizes a proof share for a [`DLogCommitmentsShamir`] and an [`OprfSession`].
    ///
    /// Consumes the session to prevent reuse of the randomness.
    /// The provided [`OprfKeyId`] identifies the used OPRF key.
    pub(crate) fn challenge(
        session_id: Uuid,
        my_party_id: PartyId,
        session: OprfSession,
        challenge: DLogCommitmentsShamir<Curve>,
    ) -> DLogProofShareShamir<Curve> {
        tracing::trace!("finalizing proof share");
        let OprfSession {
            oprf_key_id: _,
            dlog_session,
            key_material,
            public_key,
        } = session;
        let lagrange_coefficient = shamir::single_lagrange_from_coeff::<Curve>(
            my_party_id.into_inner() + 1,
            challenge.get_contributing_parties(),
        );
        dlog_session.challenge(
            session_id,
            key_material.share(),
            public_key,
            challenge,
            lagrange_coefficient,
        )
    }

    /// Returns the [`OprfPublicKeyWithEpoch`], fetching from the secret manager on cache miss.
    pub(crate) async fn oprf_public_key_with_epoch(
        &self,
        oprf_key_id: OprfKeyId,
    ) -> Result<OprfPublicKeyWithEpoch, Arc<SecretManagerError>> {
        Ok(self
            .try_get(oprf_key_id)
            .await?
            .key_material
            .public_key_with_epoch())
    }

    async fn try_get(
        &self,
        oprf_key_id: OprfKeyId,
    ) -> Result<CachedKeyMaterial, Arc<SecretManagerError>> {
        let key_material = self
            .store
            .entry(oprf_key_id)
            .or_try_insert_with(self.load(oprf_key_id))
            .await?;
        if key_material.is_fresh() {
            self.store.run_pending_tasks().await;
            metrics::secrets::set(self.store.entry_count());
            metrics::secrets::miss();
        } else {
            metrics::secrets::hit();
        }
        Ok(key_material.into_value())
    }

    async fn load(&self, oprf_key_id: OprfKeyId) -> Result<CachedKeyMaterial, SecretManagerError> {
        let key_material = self
            .secret_manager
            .get_oprf_key_material(oprf_key_id)
            .await?;
        let public_key = Point::try_from(key_material.public_key().inner())
            .map_err(|err| eyre::eyre!("stored public key of OPRF key-id {oprf_key_id}: {err}"))?;
        Ok(CachedKeyMaterial {
            key_material,
            public_key,
        })
    }
}
