//! The parties of the key generation, as pinned in the configuration.

use std::{collections::HashSet, num::NonZeroU16};

use alloy::primitives::Address;
use oprf_types::crypto::PartyId;

use crate::config::PinnedPeer;

/// The pinned peers together with the position of this node among them.
///
/// The party id of a peer is its position in the pinned list.
#[derive(Debug)]
pub(super) struct Participants {
    peers: Vec<PinnedPeer>,
    own_party_id: PartyId,
    threshold: NonZeroU16,
}

/// The reasons the pinned peers cannot be used for the key generation.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParticipantsError {
    /// The wallet of this instance is not one of the pinned peers.
    #[error("the wallet address {0} is not among the pinned peers")]
    OwnWalletNotPinned(Address),

    /// Two pinned peers have the same wallet address.
    #[error("the wallet address {0} is pinned more than once")]
    DuplicateAddress(Address),

    /// There are fewer pinned peers than the threshold.
    #[error("the threshold {threshold} exceeds the {num_parties} pinned peers")]
    ThresholdExceedsParties {
        /// The configured threshold.
        threshold: NonZeroU16,
        /// The number of pinned peers.
        num_parties: u16,
    },

    /// There are more pinned peers than party ids.
    #[error("{0} pinned peers are more than a party id can address")]
    TooManyPeers(usize),
}

impl Participants {
    /// Validates the pinned `peers` and locates this instance among them by `own_address`.
    ///
    /// Checks that
    /// - every peer can be addressed by a party id,
    /// - there are at least `threshold` many peers,
    /// - no wallet address is pinned twice,
    /// - `own_address` is one of the pinned addresses.
    pub(super) fn new(
        peers: Vec<PinnedPeer>,
        own_address: Address,
        threshold: NonZeroU16,
    ) -> Result<Self, ParticipantsError> {
        let num_parties =
            u16::try_from(peers.len()).map_err(|_| ParticipantsError::TooManyPeers(peers.len()))?;
        if threshold.get() > num_parties {
            return Err(ParticipantsError::ThresholdExceedsParties {
                threshold,
                num_parties,
            });
        }
        ensure_distinct_addresses(&peers)?;
        let own_party_id = (0..num_parties)
            .zip(&peers)
            .find(|(_, peer)| peer.address == own_address)
            .map(|(party_id, _)| PartyId::from(party_id))
            .ok_or(ParticipantsError::OwnWalletNotPinned(own_address))?;
        Ok(Self {
            peers,
            own_party_id,
            threshold,
        })
    }

    pub(super) const fn own_party_id(&self) -> PartyId {
        self.own_party_id
    }

    pub(super) const fn num_parties(&self) -> usize {
        self.peers.len()
    }

    pub(super) const fn threshold(&self) -> NonZeroU16 {
        self.threshold
    }
}

fn ensure_distinct_addresses(peers: &[PinnedPeer]) -> Result<(), ParticipantsError> {
    let mut seen = HashSet::new();
    match peers.iter().find(|peer| !seen.insert(peer.address)) {
        Some(duplicate) => Err(ParticipantsError::DuplicateAddress(duplicate.address)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THRESHOLD: NonZeroU16 = NonZeroU16::new(2).expect("non-zero");

    fn address(party: u8) -> Address {
        Address::repeat_byte(party)
    }

    fn peer(party: u8) -> PinnedPeer {
        PinnedPeer {
            address: address(party),
            url: format!("https://peer{party}.example")
                .parse()
                .expect("valid url"),
        }
    }

    fn peers(parties: &[u8]) -> Vec<PinnedPeer> {
        parties.iter().copied().map(peer).collect()
    }

    #[test]
    fn own_party_id_is_the_position_of_the_own_wallet() {
        let participants =
            Participants::new(peers(&[7, 8, 9]), address(8), THRESHOLD).expect("valid peers");
        assert_eq!(participants.own_party_id(), PartyId(1));
        assert_eq!(participants.num_parties(), 3);
        assert_eq!(participants.threshold(), THRESHOLD);
    }

    #[test]
    fn accepts_a_threshold_equal_to_the_number_of_peers() {
        let participants =
            Participants::new(peers(&[7, 8]), address(7), THRESHOLD).expect("2 of 2 is valid");
        assert_eq!(participants.own_party_id(), PartyId(0));
    }

    #[test]
    fn rejects_a_wallet_that_is_not_pinned() {
        let err = Participants::new(peers(&[7, 8, 9]), address(1), THRESHOLD)
            .expect_err("own wallet is missing");
        assert_eq!(err, ParticipantsError::OwnWalletNotPinned(address(1)));
    }

    #[test]
    fn rejects_an_address_that_is_pinned_twice() {
        let err = Participants::new(peers(&[7, 8, 7]), address(8), THRESHOLD)
            .expect_err("address 7 is pinned twice");
        assert_eq!(err, ParticipantsError::DuplicateAddress(address(7)));
    }

    #[test]
    fn rejects_a_threshold_above_the_number_of_peers() {
        let err = Participants::new(peers(&[7]), address(7), THRESHOLD)
            .expect_err("one peer cannot reach threshold 2");
        assert_eq!(
            err,
            ParticipantsError::ThresholdExceedsParties {
                threshold: THRESHOLD,
                num_parties: 1
            }
        );
    }

    #[test]
    fn rejects_an_empty_peer_list() {
        let err = Participants::new(Vec::new(), address(7), NonZeroU16::MIN)
            .expect_err("no peers cannot reach any threshold");
        assert_eq!(
            err,
            ParticipantsError::ThresholdExceedsParties {
                threshold: NonZeroU16::MIN,
                num_parties: 0
            }
        );
    }

    #[test]
    fn rejects_more_peers_than_party_ids() {
        let one_too_many = usize::from(u16::MAX) + 1;
        let err = Participants::new(vec![peer(7); one_too_many], address(7), THRESHOLD)
            .expect_err("party ids are u16");
        assert_eq!(err, ParticipantsError::TooManyPeers(one_too_many));
    }
}
