//! Round 1 of a session: what a party publishes about its polynomial, and what it has to keep
//! to publish the same again.

use alloy::primitives::B256;
use oprf_core::{
    babyjubjub::BabyJubJub,
    twohash::keygen::{ProofOfPossession, SecretPolynomial},
};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{participants::Participants, session_context::SessionContext};

type Polynomial = SecretPolynomial<BabyJubJub>;
type Proof = ProofOfPossession<BabyJubJub>;

/// What a party fixes for a session before it serves its round 1 message.
///
/// A party must never publish a second round 1 message for a session: its peers would hold
/// different messages and the run would fail. So the state is stored before the message is
/// served, and a party that finds a stored state uses it.
pub(super) struct Round1State {
    polynomial: Polynomial,
    /// Made with a random nonce: a second proof for the same polynomial is another message.
    proof_of_possession: Proof,
}

/// The stored state does not decode.
///
/// Deliberately carries no detail: a decoding error can quote what it read, and the state holds
/// the polynomial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stored round 1 state does not decode")]
pub(super) struct InvalidStoredState;

/// How a [`Round1State`] is stored. A run has to survive an upgrade of the key-gen, so a new
/// form of the state is a new variant and the old ones stay readable.
#[derive(Serialize, Deserialize)]
enum StoredRound1State {
    V1 {
        polynomial: Polynomial,
        proof_of_possession: Proof,
    },
}

impl Round1State {
    /// Samples the polynomial of this party for a key generation and proves that the party knows
    /// its constant term.
    pub(super) fn key_generation(
        rng: &mut (impl CryptoRng + Rng),
        participants: &Participants,
        session_context: SessionContext,
    ) -> Self {
        let polynomial = Polynomial::random(rng, participants.threshold());
        let proof_of_possession = polynomial.prove_possession(
            &session_context.to_bytes(),
            participants.own_party_id(),
            rng,
        );
        Self {
            polynomial,
            proof_of_possession,
        }
    }

    /// The hash of the round 1 message, as it goes into the transcript.
    pub(super) fn message_hash(&self, participants: &Participants) -> B256 {
        alloy::primitives::keccak256(self.message(participants))
    }

    /// The round 1 message of a key generation: the commitments to the polynomial, then the proof
    /// of possession, each in its fixed-length encoding.
    ///
    /// Both lengths follow from the number of parties, so a message has exactly one encoding. A
    /// receiver decodes the two parts with `Commitments::checked_from_bytes` and
    /// `ProofOfPossession::from_bytes`.
    fn message(&self, participants: &Participants) -> Vec<u8> {
        let commitments = self.polynomial.commitments(participants.num_parties());
        [commitments.to_bytes(), self.proof_of_possession.to_bytes()].concat()
    }

    /// The form in which the state is stored: a [`StoredRound1State`] as CBOR. It holds the
    /// polynomial, so the session store seals it.
    pub(super) fn encode(self) -> Zeroizing<Vec<u8>> {
        let stored = StoredRound1State::V1 {
            polynomial: self.polynomial,
            proof_of_possession: self.proof_of_possession,
        };
        let mut encoded = Zeroizing::new(Vec::new());
        ciborium::into_writer(&stored, &mut *encoded).expect("writing to a Vec cannot fail");
        encoded
    }

    /// Reads back what [`Self::encode`] wrote, in every form a state was ever stored in.
    pub(super) fn decode(stored: &[u8]) -> Result<Self, InvalidStoredState> {
        let StoredRound1State::V1 {
            polynomial,
            proof_of_possession,
        } = ciborium::from_reader(stored).map_err(|_| InvalidStoredState)?;
        Ok(Self {
            polynomial,
            proof_of_possession,
        })
    }
}

#[cfg(test)]
mod tests {
    use oprf_core::{PartyId, twohash::keygen::Commitments};
    use rand::SeedableRng as _;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::test_utils;

    const GOLDEN_MESSAGE: &str = "a32163a7b5c670441b9e8925377e8f4aa38e46325796666029fa0c7210c6f50351a26f1ad33bd2bcf766d5771efdb35f04d8b1333b1226356fab9bbf694a0599326d6931cdaeb4e3e92cff8b010a0503e6e16c1008d550dcc0894412364cde940fd906b82919125cde5d2498d2c80589886ebd7dc1ba77d51800ba5d0f327d11378eae1c0ccc27441811d9dec4a707bc95037ce83478b5a5c946ed325380212d149e19124be319f99692c18a355bc7a20d7be0b899f3b47087fdd771f4d6c304";
    const GOLDEN_STORED_STATE: &str = "a1625631a26a706f6c796e6f6d69616c825820342881638aecb28787b2dec96e014b84f7c47fa9c6b341e4e91fae4c2978bc035820dc6fcaa22e0ef3d0cd1d71eabb53e5a324addd9026abe015703b2222a3aab5007370726f6f665f6f665f706f7373657373696f6ea261725820378eae1c0ccc27441811d9dec4a707bc95037ce83478b5a5c946ed325380212d61735820149e19124be319f99692c18a355bc7a20d7be0b899f3b47087fdd771f4d6c304";

    fn seeded_state() -> Round1State {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let participants = test_utils::participants();
        let session_context =
            test_utils::session_context(&participants, &test_utils::key_generation(7));
        Round1State::key_generation(&mut rng, &participants, session_context)
    }

    #[test]
    fn the_message_of_a_key_generation_is_checked_commitments_then_their_proof() {
        let participants = test_utils::participants();
        let session_context =
            test_utils::session_context(&participants, &test_utils::key_generation(7));
        let state =
            Round1State::key_generation(&mut rand::thread_rng(), &participants, session_context);

        let message = state.message(&participants);

        assert_eq!(
            message.len(),
            4 * 32 + 64,
            "the commitments to the constant term and for three parties, then the proof"
        );
        let (commitments, proof) = message.split_at(4 * 32);
        let commitments = || {
            Commitments::<BabyJubJub>::checked_from_bytes(
                commitments,
                participants.threshold(),
                participants.num_parties(),
            )
            .expect("the commitments pass the check")
        };
        let proof = Proof::from_bytes(proof).expect("the proof decodes");
        let verify =
            |party: PartyId| proof.verify(commitments(), &session_context.to_bytes(), party);

        verify(participants.own_party_id()).expect("the proof verifies for this party");
        let another_party = PartyId::new(2).expect("is a party id");
        verify(another_party).expect_err("the proof is bound to the party that made it");
    }

    #[test]
    fn the_message_and_the_stored_state_match_golden() {
        let state = seeded_state();
        let participants = test_utils::participants();
        let golden_message = hex::decode(GOLDEN_MESSAGE).expect("golden bytes are hex");
        assert_eq!(
            state.message(&participants),
            golden_message,
            "every party hashes these bytes into the transcript"
        );
        assert_eq!(
            state.message_hash(&participants),
            alloy::primitives::keccak256(&golden_message),
            "the hash is taken over the whole message"
        );
        assert_eq!(
            hex::encode(&*state.encode()),
            GOLDEN_STORED_STATE,
            "a run has to survive an upgrade"
        );
    }

    #[test]
    fn a_stored_state_decodes_to_the_same_state() {
        let stored = hex::decode(GOLDEN_STORED_STATE).expect("golden bytes are hex");

        let state = Round1State::decode(&stored).expect("the golden state decodes");

        assert_eq!(
            hex::encode(state.message(&test_utils::participants())),
            GOLDEN_MESSAGE
        );
        assert_eq!(hex::encode(&*state.encode()), GOLDEN_STORED_STATE);
    }

    #[test]
    fn a_state_that_does_not_decode_is_rejected() {
        let mut stored = hex::decode(GOLDEN_STORED_STATE).expect("golden bytes are hex");
        stored.truncate(stored.len() - 1);

        assert_eq!(Round1State::decode(&stored).err(), Some(InvalidStoredState));
    }
}
