//! The session context, which ties everything an instance produces to one session.

use std::fmt;

use alloy::{
    primitives::{Address, B256, ChainId, U256},
    sol_types::SolValue as _,
};

use crate::{participants::Participants, session::Session};

alloy::sol! {
    /// The values a session context is the hash of.
    ///
    /// A `sol!` struct, because the hash is taken over the Solidity ABI encoding of these values,
    /// `abi.encode(chainId, ..)`. The struct fixes their order and their Solidity types in one
    /// place, and alloy derives the encoding from it.
    struct SessionContextPreimage {
        uint256 chainId;
        address registry;
        uint32 sessionId;
        uint160 oprfKeyId;
        uint16 threshold;
        bytes32 participantsHash;
        uint64 producers;
    }
}

/// `keccak256(abi.encode(chainId, registry, sessionId, oprfKeyId, threshold, participantsHash, producers))`.
///
/// The context goes into everything an instance produces for a session. A message of one session
/// is therefore invalid in every other session, on every other registry and for every other set
/// of participants. Instances whose pinned configuration differs derive different contexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SessionContext(B256);

impl SessionContext {
    pub(super) fn new(
        chain_id: ChainId,
        registry: Address,
        participants: &Participants,
        session: &Session,
    ) -> Self {
        let preimage = SessionContextPreimage {
            chainId: U256::from(chain_id),
            registry,
            sessionId: session.id.into_inner(),
            oprfKeyId: session.oprf_key_id.into_inner(),
            threshold: participants.threshold().get(),
            participantsHash: participants.hash(),
            producers: session.producers,
        };
        Self(alloy::primitives::keccak256(preimage.abi_encode()))
    }

    pub(super) const fn to_bytes(self) -> [u8; 32] {
        self.0.0
    }
}

impl fmt::Display for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use alloy::primitives::{U160, address, b256};
    use oprf_types::OprfKeyId;

    use super::*;
    use crate::{
        config::PinnedPeer,
        session::{SessionId, SessionKind},
    };

    #[derive(Clone)]
    struct Input {
        chain_id: ChainId,
        registry: Address,
        peers: Vec<Address>,
        threshold: u16,
        session_id: u32,
        oprf_key_id: u64,
        producers: u64,
    }

    impl Input {
        fn session_context(&self) -> SessionContext {
            let peers = self.peers.iter().map(|address| pinned(*address)).collect();
            let threshold = NonZeroU16::new(self.threshold).expect("non-zero");
            let participants =
                Participants::new(peers, self.peers[0], threshold).expect("valid peers");
            let session = Session {
                id: SessionId::from(self.session_id),
                oprf_key_id: OprfKeyId::new(U160::from(self.oprf_key_id)),
                kind: SessionKind::KeyGen,
                producers: self.producers,
            };
            SessionContext::new(self.chain_id, self.registry, &participants, &session)
        }
    }

    fn pinned(address: Address) -> PinnedPeer {
        PinnedPeer::new(
            address,
            "https://key-gen.example".parse().expect("valid url"),
        )
    }

    fn peer(party: u8) -> Address {
        Address::repeat_byte(party)
    }

    fn input() -> Input {
        Input {
            chain_id: 31337,
            registry: address!("0x5FbDB2315678afecb367f032d93F642f64180aa3"),
            peers: vec![peer(1), peer(2), peer(3)],
            threshold: 2,
            session_id: 7,
            oprf_key_id: 42,
            producers: 0b111,
        }
    }

    // The expected value is computed with foundry, independently of this crate:
    //
    //   participants=$(cast keccak $(cast abi-encode "f(address[])" \
    //     "[0x0101010101010101010101010101010101010101,0x0202020202020202020202020202020202020202,0x0303030303030303030303030303030303030303]"))
    //   cast keccak $(cast abi-encode "f(uint256,address,uint32,uint160,uint16,bytes32,uint64)" \
    //     31337 0x5FbDB2315678afecb367f032d93F642f64180aa3 7 42 2 $participants 7)
    #[test]
    fn matches_the_solidity_encoding() {
        let expected = b256!("0x811182ad975bcde7c39fafd9a32780f12f2653989a988733e1516b8a0cecfd53");
        assert_eq!(input().session_context(), SessionContext(expected));
    }

    #[test]
    fn changes_with_every_input() {
        let base = input();
        let changed = [
            (
                "chain id",
                Input {
                    chain_id: 1,
                    ..base.clone()
                },
            ),
            (
                "registry",
                Input {
                    registry: peer(9),
                    ..base.clone()
                },
            ),
            (
                "session id",
                Input {
                    session_id: 8,
                    ..base.clone()
                },
            ),
            (
                "key id",
                Input {
                    oprf_key_id: 43,
                    ..base.clone()
                },
            ),
            (
                "threshold",
                Input {
                    threshold: 3,
                    ..base.clone()
                },
            ),
            (
                "producers",
                Input {
                    producers: 0b011,
                    ..base.clone()
                },
            ),
            (
                "one more peer",
                Input {
                    peers: vec![peer(1), peer(2), peer(3), peer(4)],
                    ..base.clone()
                },
            ),
            (
                "two peers swapped",
                Input {
                    peers: vec![peer(1), peer(3), peer(2)],
                    ..base.clone()
                },
            ),
        ];
        for (what, input) in changed {
            assert_ne!(
                input.session_context(),
                base.session_context(),
                "same context for another {what}"
            );
        }
    }
}
