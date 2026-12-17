//! Reads the `OprfKeyRegistry` and turns what it returns into the types of this crate.

use std::num::NonZeroU16;

use alloy::{
    eips::{BlockId, BlockNumberOrTag},
    primitives::{Address, ChainId},
    providers::{DynProvider, MulticallError, Provider as _},
    transports::TransportError,
};
use nodes_common::web3::{self, erc165::ERC165};
use oprf_types::{
    OprfKeyId,
    chain::v3::{self, IOprfKeyRegistryV3},
};

use crate::{
    config::BlockTag,
    participants::Participants,
    session::{Session, SessionId, SessionKind, SessionOutcome},
};

/// The reasons the registry cannot be read or cannot be used with the pinned configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// The chain id of the RPC could not be fetched.
    #[error("cannot fetch the chain id")]
    ChainId(#[source] TransportError),

    /// The RPC serves another chain than the pinned one.
    #[error("the RPC serves chain {rpc}, but chain {pinned} is pinned")]
    ChainIdMismatch {
        /// The pinned chain id.
        pinned: ChainId,
        /// The chain id the RPC reports.
        rpc: ChainId,
    },

    /// The number of the block to read at could not be fetched.
    #[error("cannot fetch the block number")]
    BlockNumber(#[source] TransportError),

    /// The RPC does not know the block of the configured tag.
    #[error("the RPC has no {0} block")]
    BlockMissing(BlockTag),

    /// A call to the registry failed.
    #[error("registry call failed")]
    Call(#[from] alloy::contract::Error),

    /// Several calls to the registry, batched through Multicall3, failed.
    #[error("registry multicall failed")]
    Multicall(#[from] MulticallError),

    /// The contract does not report `IOprfKeyRegistryV3` through ERC165.
    #[error("the registry is not an OprfKeyRegistryV3")]
    NotV3,

    /// The registered peers are not the pinned peers, or not in the same order.
    #[error("the registered peers {registered:?} differ from the pinned peers {pinned:?}")]
    PeersMismatch {
        /// The pinned wallet addresses, ordered by party id.
        pinned: Vec<Address>,
        /// The registered wallet addresses, ordered by party id.
        registered: Vec<Address>,
    },

    /// The registered threshold is not the configured one.
    #[error("the registered threshold {registered} differs from the configured {configured}")]
    ThresholdMismatch {
        /// The configured threshold.
        configured: NonZeroU16,
        /// The registered threshold.
        registered: u16,
    },

    /// A session has a kind or a status outside of `IOprfKeyRegistryV3`.
    #[error("session {0} has a kind or status that this version does not know")]
    UnknownSessionVariant(u32),

    /// A session this instance takes part in does not exist at the block that was read, for
    /// example after a reorg.
    #[error("the registry has no session {0}, which this instance takes part in")]
    SessionVanished(u32),

    /// A session has the status active, but is not among the active sessions of the same block.
    #[error("session {0} is active, but the registry does not list it as active")]
    SessionNotListed(u32),
}

pub(super) struct Registry {
    provider: web3::HttpRpcProvider,
    contract: IOprfKeyRegistryV3::IOprfKeyRegistryV3Instance<DynProvider>,
    chain_id: ChainId,
    block_tag: BlockTag,
}

impl Registry {
    /// The registry at `address` on the pinned chain `chain_id`, read at `block_tag`.
    pub(super) fn new(
        provider: web3::HttpRpcProvider,
        address: Address,
        chain_id: ChainId,
        block_tag: BlockTag,
    ) -> Self {
        let contract = IOprfKeyRegistryV3::new(address, provider.inner());
        Self {
            provider,
            contract,
            chain_id,
            block_tag,
        }
    }

    pub(super) const fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub(super) const fn address(&self) -> Address {
        *self.contract.address()
    }

    /// Fails unless the RPC serves the pinned chain and the registry is an `OprfKeyRegistryV3`
    /// whose peers and threshold equal the pinned ones.
    pub(super) async fn check(&self, participants: &Participants) -> Result<(), RegistryError> {
        self.ensure_pinned_chain().await?;
        self.ensure_pinned_setup(participants).await
    }

    async fn ensure_pinned_chain(&self) -> Result<(), RegistryError> {
        let rpc = self
            .provider
            .get_chain_id()
            .await
            .map_err(RegistryError::ChainId)?;
        if rpc == self.chain_id {
            Ok(())
        } else {
            Err(RegistryError::ChainIdMismatch {
                pinned: self.chain_id,
                rpc,
            })
        }
    }

    async fn ensure_pinned_setup(&self, participants: &Participants) -> Result<(), RegistryError> {
        let block = self.block_number().await?;
        let erc165 = ERC165::new(self.address(), self.provider.inner());
        let (is_v3, registered_peers, registered_threshold) = self
            .provider
            .multicall()
            .add(erc165.supportsInterface(v3::INTERFACE_ID))
            .add(self.contract.getPeerAddresses())
            .add(self.contract.threshold())
            .block(BlockId::number(block))
            .aggregate()
            .await?;
        if !is_v3 {
            return Err(RegistryError::NotV3);
        }
        ensure_same_peers(participants, registered_peers)?;
        ensure_same_threshold(participants, registered_threshold)
    }

    /// The number of the block that the configured tag names right now.
    ///
    /// Reads that belong together take this number, so that they see the same block even when
    /// the tag moves on between them.
    pub(super) async fn block_number(&self) -> Result<u64, RegistryError> {
        match self.block_tag {
            BlockTag::Latest => self.latest_block_number().await,
            BlockTag::LatestMinus(offset) => {
                Ok(self.latest_block_number().await?.saturating_sub(offset))
            }
            BlockTag::Safe => self.tagged_block_number(BlockNumberOrTag::Safe).await,
            BlockTag::Finalized => self.tagged_block_number(BlockNumberOrTag::Finalized).await,
        }
    }

    pub(super) async fn active_sessions(&self, block: u64) -> Result<Vec<Session>, RegistryError> {
        let active = self
            .contract
            .getActiveSessions()
            .block(BlockId::number(block))
            .call()
            .await?;
        active
            .sessionIds
            .into_iter()
            .zip(&active.sessions)
            .map(|(id, session)| parse_session(id, session))
            .collect()
    }

    /// The outcomes of the finished sessions `session_ids`. Fails if one of them has no outcome.
    pub(super) async fn session_outcomes(
        &self,
        block: u64,
        session_ids: &[SessionId],
    ) -> Result<Vec<(SessionId, SessionOutcome)>, RegistryError> {
        if session_ids.is_empty() {
            return Ok(Vec::new());
        }
        let get_sessions = session_ids
            .iter()
            .map(|id| self.contract.getSession(id.into_inner()));
        let sessions = self
            .provider
            .multicall()
            .dynamic()
            .extend(get_sessions)
            .block(BlockId::number(block))
            .aggregate()
            .await?;
        session_ids
            .iter()
            .zip(&sessions)
            .map(|(id, session)| Ok((*id, parse_session_outcome(*id, session.status)?)))
            .collect()
    }

    async fn latest_block_number(&self) -> Result<u64, RegistryError> {
        self.provider
            .get_block_number()
            .await
            .map_err(RegistryError::BlockNumber)
    }

    async fn tagged_block_number(&self, tag: BlockNumberOrTag) -> Result<u64, RegistryError> {
        let block = self
            .provider
            .get_block_by_number(tag)
            .await
            .map_err(RegistryError::BlockNumber)?
            .ok_or(RegistryError::BlockMissing(self.block_tag))?;
        Ok(block.header.number)
    }
}

fn ensure_same_peers(
    participants: &Participants,
    registered: Vec<Address>,
) -> Result<(), RegistryError> {
    let pinned = participants.addresses();
    if pinned == registered {
        Ok(())
    } else {
        Err(RegistryError::PeersMismatch { pinned, registered })
    }
}

const fn ensure_same_threshold(
    participants: &Participants,
    registered: u16,
) -> Result<(), RegistryError> {
    let configured = participants.threshold();
    if configured.get() == registered {
        Ok(())
    } else {
        Err(RegistryError::ThresholdMismatch {
            configured,
            registered,
        })
    }
}

fn parse_session(id: u32, session: &IOprfKeyRegistryV3::Session) -> Result<Session, RegistryError> {
    let kind = match session.kind {
        IOprfKeyRegistryV3::SessionKind::KEY_GEN => SessionKind::KeyGen,
        IOprfKeyRegistryV3::SessionKind::RESHARE => SessionKind::Reshare,
        IOprfKeyRegistryV3::SessionKind::__Invalid => {
            return Err(RegistryError::UnknownSessionVariant(id));
        }
    };
    Ok(Session {
        id: SessionId::from(id),
        oprf_key_id: OprfKeyId::new(session.oprfKeyId),
        kind,
        producers: session.producers,
    })
}

const fn parse_session_outcome(
    id: SessionId,
    status: IOprfKeyRegistryV3::SessionStatus,
) -> Result<SessionOutcome, RegistryError> {
    match status {
        IOprfKeyRegistryV3::SessionStatus::REGISTERED => Ok(SessionOutcome::Registered),
        IOprfKeyRegistryV3::SessionStatus::ABORTED => Ok(SessionOutcome::Aborted),
        IOprfKeyRegistryV3::SessionStatus::NONE => {
            Err(RegistryError::SessionVanished(id.into_inner()))
        }
        IOprfKeyRegistryV3::SessionStatus::ACTIVE => {
            Err(RegistryError::SessionNotListed(id.into_inner()))
        }
        IOprfKeyRegistryV3::SessionStatus::__Invalid => {
            Err(RegistryError::UnknownSessionVariant(id.into_inner()))
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::U160;

    use super::*;

    const SESSION_ID: u32 = 7;

    fn registry_session(
        kind: IOprfKeyRegistryV3::SessionKind,
        producers: u64,
    ) -> IOprfKeyRegistryV3::Session {
        IOprfKeyRegistryV3::Session {
            oprfKeyId: U160::from(42),
            producers,
            kind,
            status: IOprfKeyRegistryV3::SessionStatus::ACTIVE,
        }
    }

    #[test]
    fn parses_a_key_generation() {
        let session = registry_session(IOprfKeyRegistryV3::SessionKind::KEY_GEN, 0b111);
        let parsed = parse_session(SESSION_ID, &session).expect("valid session");
        assert_eq!(
            parsed,
            Session {
                id: SessionId::from(SESSION_ID),
                oprf_key_id: OprfKeyId::new(U160::from(42)),
                kind: SessionKind::KeyGen,
                producers: 0b111,
            }
        );
    }

    #[test]
    fn parses_a_reshare_with_its_producers() {
        let session = registry_session(IOprfKeyRegistryV3::SessionKind::RESHARE, 0b101);
        let parsed = parse_session(SESSION_ID, &session).expect("valid session");
        assert_eq!(parsed.kind, SessionKind::Reshare);
        assert_eq!(parsed.producers, 0b101);
    }

    #[test]
    fn rejects_a_session_kind_it_does_not_know() {
        let session = registry_session(IOprfKeyRegistryV3::SessionKind::__Invalid, 0);
        let err = parse_session(SESSION_ID, &session).expect_err("unknown kind");
        assert!(
            matches!(err, RegistryError::UnknownSessionVariant(SESSION_ID)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parses_the_outcome_of_a_session() {
        use IOprfKeyRegistryV3::SessionStatus;

        let id = SessionId::from(SESSION_ID);
        let outcome = |status| parse_session_outcome(id, status);
        assert!(matches!(
            outcome(SessionStatus::REGISTERED),
            Ok(SessionOutcome::Registered)
        ));
        assert!(matches!(
            outcome(SessionStatus::ABORTED),
            Ok(SessionOutcome::Aborted)
        ));
        assert!(matches!(
            outcome(SessionStatus::NONE),
            Err(RegistryError::SessionVanished(SESSION_ID))
        ));
        assert!(matches!(
            outcome(SessionStatus::ACTIVE),
            Err(RegistryError::SessionNotListed(SESSION_ID))
        ));
        assert!(matches!(
            outcome(SessionStatus::__Invalid),
            Err(RegistryError::UnknownSessionVariant(SESSION_ID))
        ));
    }
}
