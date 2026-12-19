//! The checked commitments of all senders of one run, and what follows from them.

use std::ops::Add;

use itertools::Itertools as _;
use zeroize::Zeroizing;

use super::{
    commitments::{Commitments, InvalidShare},
    polynomial::ShareContribution,
    proof_of_possession::ProvenCommitments,
};
use crate::{PartyId, ciphersuite::Ciphersuite, ddlog_equality::shamir::DLogShareShamir, shamir};

/// The checked commitments of every sender of one key generation or reshare.
///
/// They determine the public key, and a party combines the contributions it received into its share with them.
/// In a key generation every party is a sender. In a reshare the producers are the senders.
#[derive(Debug)]
pub struct Dealings<C: Ciphersuite> {
    senders: Vec<Sender<C>>,
    public_key: C::Element,
}

#[derive(Debug)]
struct Sender<C: Ciphersuite> {
    party: PartyId,
    /// What the commitments and the contributions of this sender are multiplied with before they are added up: `1` in a key generation, the Lagrange coefficient of the producer in a reshare.
    weight: C::Scalar,
    commitments: Commitments<C>,
}

/// The reasons the senders of a run are rejected as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidDealings {
    /// A proof was verified for another session.
    #[error("A proof was verified for another session")]
    SessionMismatch,

    /// The aggregate polynomial has degree below threshold minus one.
    #[error("The aggregate polynomial has degree below threshold minus one")]
    InsufficientDegree,

    /// The aggregate share for {0} is the identity.
    #[error("The aggregate share for {0} is the identity")]
    IdentityShare(PartyId),

    /// The aggregate public key is the identity.
    #[error("The aggregate public key is the identity")]
    IdentityPublicKey,

    /// The producer count must equal the threshold.
    #[error("The producer count must equal the threshold")]
    WrongProducerCount,

    /// The commitments have different thresholds.
    #[error("The commitments have different thresholds")]
    ThresholdMismatch,

    /// Two parties committed to the same constant term.
    #[error("{first} and {second} committed to the same constant term")]
    DuplicateConstantTerm {
        /// The sender that comes first.
        first: PartyId,
        /// The sender that comes second.
        second: PartyId,
    },

    /// The constant terms of the producers do not combine to the registered public key.
    #[error("the producers do not share the registered public key")]
    PublicKeyMismatch,
}

/// A contribution is not the evaluation its sender committed to for the receiving party.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the contribution of {sender} does not open its commitment")]
#[non_exhaustive]
pub struct InvalidContribution {
    /// The sender of the contribution.
    pub sender: PartyId,
}

impl<C: Ciphersuite> Dealings<C> {
    /// Combines the commitments of the parties of a key generation, whose proofs of possession were verified.
    ///
    /// # Errors
    /// If any proof was verified for another session.
    /// If the aggregate degree is below threshold minus one.
    /// If the aggregate key or any aggregate share is the identity.
    /// If thresholds differ or two parties committed to the same constant term.
    ///
    /// # Panics
    /// If there is no sender, or if the senders are not exactly the parties the commitments are for.
    pub fn key_generation(
        commitments: Vec<ProvenCommitments<C>>,
        session_context: &[u8; 32],
    ) -> Result<Self, InvalidDealings> {
        let (num_parties, _threshold) =
            parameters(commitments.iter().map(|proven| &proven.commitments))?;
        assert!(
            commitments.len() == num_parties,
            "a key generation needs one sender per party"
        );
        if commitments
            .iter()
            .any(|c| &c.session_context != session_context)
        {
            return Err(InvalidDealings::SessionMismatch);
        }
        let parties: Vec<PartyId> = commitments.iter().map(|proven| proven.sender).collect();
        assert_distinct_parties(&parties, num_parties);
        let senders = commitments
            .into_iter()
            .map(|proven| Sender {
                party: proven.sender,
                weight: C::scalar_from_u64(1),
                commitments: proven.commitments,
            })
            .collect();
        Self::checked(senders)
    }

    /// Combines what the producers of a reshare published: one entry per producer, with its party id.
    ///
    /// A single producer that does not share its current share makes the reshare fail, because the producers then no longer share `registered_public_key`.
    /// Producers whose wrong shares cancel each other out pass, and the parties end up with the shares they would have got from the right ones.
    ///
    /// # Errors
    /// If the aggregate degree is below threshold minus one.
    /// If the aggregate key or any aggregate share is the identity.
    /// If thresholds differ or the producer count differs from the threshold, or two producers committed to the same constant term, or if the producers do not share `registered_public_key`.
    ///
    /// # Panics
    /// If there is no producer, if the producers are not distinct parties, or if the commitments are for differing numbers of parties.
    pub fn reshare(
        commitments: Vec<(PartyId, Commitments<C>)>,
        registered_public_key: C::Element,
    ) -> Result<Self, InvalidDealings> {
        let (num_parties, threshold) =
            parameters(commitments.iter().map(|(_, commitments)| commitments))?;
        if commitments.len() != usize::from(threshold.get()) {
            return Err(InvalidDealings::WrongProducerCount);
        }
        let producers: Vec<PartyId> = commitments.iter().map(|(producer, _)| *producer).collect();
        assert_distinct_parties(&producers, num_parties);
        let weights = lagrange_coefficients::<C>(&producers);
        let senders = commitments
            .into_iter()
            .zip(weights)
            .map(|((party, commitments), weight)| Sender {
                party,
                weight,
                commitments,
            })
            .collect();
        let dealings = Self::checked(senders)?;
        if dealings.public_key() != registered_public_key {
            return Err(InvalidDealings::PublicKeyMismatch);
        }
        Ok(dealings)
    }

    /// The public key the senders share.
    #[must_use]
    pub const fn public_key(&self) -> C::Element {
        self.public_key
    }
    fn checked(senders: Vec<Sender<C>>) -> Result<Self, InvalidDealings> {
        let public_key = senders
            .iter()
            .map(|sender| sender.commitments.constant_term * sender.weight)
            .fold(C::identity(), Add::add);
        let dealings = Self {
            senders,
            public_key,
        };
        dealings.ensure_distinct_constant_terms()?;
        if public_key == C::identity() {
            return Err(InvalidDealings::IdentityPublicKey);
        }

        let mut points = vec![public_key];
        for index in 0..dealings.num_parties() {
            let share = dealings
                .senders
                .iter()
                .map(|sender| sender.commitments.shares[index] * sender.weight)
                .fold(C::identity(), Add::add);
            if share == C::identity() {
                return Err(InvalidDealings::IdentityShare(PartyId(
                    u16::try_from(index).expect("party index fits"),
                )));
            }
            points.push(share);
        }
        let degree = dealings.senders[0].commitments.threshold.get() - 1;
        if degree > 0 {
            let base: Vec<_> = (0..degree).collect();
            let (prefix, rest) = points.split_at(usize::from(degree));
            if super::commitments::interpolate::<C>(&base, prefix, degree) == rest[0] {
                return Err(InvalidDealings::InsufficientDegree);
            }
        }
        Ok(dealings)
    }

    /// Combines the contributions that `party` got from the senders, in the order of the senders, into its share of the key.
    ///
    /// # Errors
    /// If a contribution is not the one its sender committed to for `party`.
    ///
    /// # Panics
    /// If there is not one contribution per sender, or if `party` is not one of the parties of the run.
    pub fn combine_shares(
        &self,
        party: PartyId,
        contributions: &[ShareContribution<C>],
    ) -> Result<DLogShareShamir<C>, InvalidContribution> {
        assert!(
            contributions.len() == self.senders.len(),
            "there must be one contribution per sender"
        );
        assert!(
            usize::from(party.into_inner()) < self.num_parties(),
            "the party must be one of the parties of the run"
        );
        let mut share = Zeroizing::new(C::scalar_from_u64(0));
        for (sender, contribution) in self.senders.iter().zip(contributions) {
            sender
                .commitments
                .verify_share(party, contribution)
                .map_err(|InvalidShare| InvalidContribution {
                    sender: sender.party,
                })?;
            *share = *share + sender.weight * contribution.scalar();
        }
        Ok(DLogShareShamir::new(*share))
    }

    fn ensure_distinct_constant_terms(&self) -> Result<(), InvalidDealings> {
        let repeated = self
            .senders
            .iter()
            .array_combinations()
            .find(|[first, second]| {
                first.commitments.constant_term == second.commitments.constant_term
            });
        match repeated {
            Some([first, second]) => Err(InvalidDealings::DuplicateConstantTerm {
                first: first.party,
                second: second.party,
            }),
            None => Ok(()),
        }
    }

    fn num_parties(&self) -> usize {
        self.senders[0].commitments.shares.len()
    }
}

/// The number of parties that all of `commitments` are for.
fn parameters<'a, C: Ciphersuite>(
    mut commitments: impl Iterator<Item = &'a Commitments<C>>,
) -> Result<(usize, std::num::NonZeroU16), InvalidDealings> {
    let first = commitments
        .next()
        .expect("there must be at least one sender");
    for other in commitments {
        assert!(
            first.shares.len() == other.shares.len(),
            "all commitments must be for the same parties"
        );
        if first.threshold != other.threshold {
            return Err(InvalidDealings::ThresholdMismatch);
        }
    }
    Ok((first.shares.len(), first.threshold))
}

fn assert_distinct_parties(parties: &[PartyId], num_parties: usize) {
    assert!(
        parties.iter().all_unique()
            && parties
                .iter()
                .all(|party| usize::from(party.into_inner()) < num_parties),
        "the senders must be distinct parties"
    );
}

/// The Lagrange coefficients of the producers, at the evaluation points of their party ids.
fn lagrange_coefficients<C: Ciphersuite>(producers: &[PartyId]) -> Vec<C::Scalar> {
    let evaluation_points: Vec<u16> = producers
        .iter()
        .copied()
        .map(PartyId::evaluation_point)
        .collect();
    shamir::lagrange_from_coeff::<C>(&evaluation_points)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use super::*;
    use crate::{babyjubjub::BabyJubJub, twohash::keygen::SecretPolynomial};

    type Polynomial = SecretPolynomial<BabyJubJub>;
    type Scalar = <BabyJubJub as Ciphersuite>::Scalar;
    type Point = <BabyJubJub as Ciphersuite>::Element;

    const SESSION_CONTEXT: [u8; 32] = [7; 32];
    const THRESHOLD: u16 = 2;
    const NUM_PARTIES: u16 = 3;
    /// Unsorted and not a prefix of the parties.
    const PRODUCERS: [PartyId; 2] = [PartyId(2), PartyId(0)];

    /// A finished key generation: what it registered and what every party holds.
    struct KeyGeneration {
        public_key: Point,
        shares: Vec<Scalar>,
    }

    #[test]
    fn rejects_mixed_thresholds() {
        let mut polys = polynomials(2, 3);
        polys[0] = Polynomial::random(&mut rand::thread_rng(), non_zero(3));
        assert_eq!(
            Dealings::key_generation(published(&polys, 3), &SESSION_CONTEXT).err(),
            Some(InvalidDealings::ThresholdMismatch)
        );
        let mut inputs = producer_commitments(&PRODUCERS, &polys, 3);
        let wire = serde_json::to_value(&inputs[0].1).expect("valid test data");
        inputs[0].1 = serde_json::from_value::<
            crate::twohash::keygen::UncheckedCommitments<BabyJubJub>,
        >(wire)
        .expect("valid test data")
        .check(non_zero(3), 3)
        .expect("valid test data");
        assert_eq!(
            Dealings::reshare(inputs, BabyJubJub::generator()).err(),
            Some(InvalidDealings::ThresholdMismatch)
        );
    }
    #[test]
    fn rejects_identity_aggregates() {
        for (second, error) in [
            (linear(2, 1), InvalidDealings::IdentityPublicKey),
            (linear(3, 1), InvalidDealings::IdentityShare(PartyId(0))),
        ] {
            let inputs =
                producer_commitments(&[PartyId(0), PartyId(1)], &[linear(1, 1), second], 2);
            assert_eq!(
                Dealings::reshare(inputs, BabyJubJub::identity()).err(),
                Some(error)
            );
        }
        for (a, b, error) in [
            (1_u64, 2, InvalidDealings::IdentityPublicKey),
            (3, 1, InvalidDealings::IdentityShare(PartyId(0))),
        ] {
            let second = serde_json::from_value(serde_json::json!([
                (-Scalar::from(a)).to_string(),
                b.to_string()
            ]))
            .expect("valid polynomial");
            assert_eq!(
                Dealings::key_generation(published(&[linear(1, 1), second], 2), &SESSION_CONTEXT)
                    .err(),
                Some(error)
            );
        }
    }
    #[test]
    fn rejects_degree_collapse() {
        let inputs =
            producer_commitments(&[PartyId(0), PartyId(1)], &[linear(8, 1), linear(9, 2)], 3);
        assert_eq!(
            Dealings::reshare(inputs, BabyJubJub::generator() * Scalar::from(7_u64)).err(),
            Some(InvalidDealings::InsufficientDegree)
        );
        let polys = [1_u64, 2, 3].map(|a| {
            let high = if a == 3 {
                -Scalar::from(2_u64)
            } else {
                Scalar::from(1_u64)
            };
            serde_json::from_value(serde_json::json!([a.to_string(), "1", high.to_string()]))
                .expect("valid polynomial")
        });
        assert_eq!(
            Dealings::key_generation(published(&polys, 3), &SESSION_CONTEXT).err(),
            Some(InvalidDealings::InsufficientDegree)
        );
    }
    #[test]
    fn rejects_other_sessions() {
        let polys = polynomials(2, 3);
        let other = [8; 32];
        assert_eq!(
            Dealings::key_generation(published(&polys, 3), &other).err(),
            Some(InvalidDealings::SessionMismatch)
        );
        let mut inputs = published(&polys, 3);
        inputs[0] = polys[0]
            .prove_possession(&other, PartyId(0), &mut rand::thread_rng())
            .verify(polys[0].commitments(3), &other, PartyId(0))
            .expect("valid other session");
        assert_eq!(
            Dealings::key_generation(inputs, &SESSION_CONTEXT).err(),
            Some(InvalidDealings::SessionMismatch)
        );
    }
    #[test]
    fn key_generation_shares_the_sum_of_the_constant_terms() {
        for (threshold, num_parties) in [(THRESHOLD, NUM_PARTIES), (16, 31)] {
            let polynomials = polynomials(threshold, num_parties);
            let published = published(&polynomials, num_parties);
            let sum_of_constant_terms = published
                .iter()
                .map(|proven| proven.commitments.constant_term)
                .fold(BabyJubJub::identity(), Add::add);

            let dealings = Dealings::key_generation(published, &SESSION_CONTEXT)
                .expect("an honest key generation combines");

            assert_eq!(
                dealings.public_key(),
                sum_of_constant_terms,
                "the public key must be the sum of the constant-term commitments"
            );
            assert_eq!(
                BabyJubJub::generator()
                    * reconstruct(&shares_of(&dealings, &polynomials, num_parties), threshold),
                sum_of_constant_terms,
                "threshold many combined shares must reconstruct the secret of the public key"
            );
        }
    }

    #[test]
    fn key_generation_accepts_the_senders_in_any_order() {
        let mut polynomials = polynomials(THRESHOLD, NUM_PARTIES);
        let mut published = published(&polynomials, NUM_PARTIES);
        polynomials.reverse();
        published.reverse();

        let dealings = Dealings::key_generation(published, &SESSION_CONTEXT)
            .expect("an honest key generation combines");

        assert_eq!(
            BabyJubJub::generator()
                * reconstruct(&shares_of(&dealings, &polynomials, NUM_PARTIES), THRESHOLD),
            dealings.public_key(),
            "the order of the senders must not change what the parties share"
        );
    }

    #[test]
    fn rejects_a_repeated_constant_term() {
        let mut rng = rand::thread_rng();
        let secret = BabyJubJub::random_scalar(&mut rng);
        let polynomials = [
            Polynomial::reshare(&mut rng, DLogShareShamir::new(secret), non_zero(THRESHOLD)),
            Polynomial::random(&mut rng, non_zero(THRESHOLD)),
            Polynomial::reshare(&mut rng, DLogShareShamir::new(secret), non_zero(THRESHOLD)),
        ];
        let mut published = published(&polynomials, NUM_PARTIES);
        // Not in the order of the party ids, so the ids in the error must come from the senders.
        published.reverse();

        assert_eq!(
            Dealings::key_generation(published, &SESSION_CONTEXT).err(),
            Some(InvalidDealings::DuplicateConstantTerm {
                first: PartyId(2),
                second: PartyId(0)
            }),
            "two parties must not commit to the same constant term"
        );
    }

    #[test]
    fn reshare_keeps_the_key_and_replaces_the_shares() {
        let wrapping_producers: Vec<PartyId> =
            (20..36).map(|producer| PartyId(producer % 31)).collect();
        for (threshold, num_parties, producers) in [
            (THRESHOLD, NUM_PARTIES, PRODUCERS.to_vec()),
            (16, 31, wrapping_producers),
        ] {
            let before = key_generation(threshold, num_parties);
            let polynomials = reshare_polynomials(&before.shares, &producers, threshold);

            let dealings = Dealings::reshare(
                producer_commitments(&producers, &polynomials, num_parties),
                before.public_key,
            )
            .expect("an honest reshare combines");
            let new_shares = shares_of(&dealings, &polynomials, num_parties);

            assert_eq!(
                BabyJubJub::generator() * reconstruct(&new_shares, threshold),
                before.public_key,
                "the new shares must reconstruct the secret of the registered key"
            );
            for (party, (new, old)) in new_shares.iter().zip(&before.shares).enumerate() {
                assert_ne!(new, old, "party {party} must get a new share");
            }
        }
    }

    #[test]
    fn rejects_producers_that_do_not_share_the_registered_key() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let mut shares = before.shares.clone();
        shares[usize::from(PRODUCERS[0].into_inner())] =
            BabyJubJub::random_scalar(&mut rand::thread_rng());
        let polynomials = reshare_polynomials(&shares, &PRODUCERS, THRESHOLD);

        assert_eq!(
            Dealings::reshare(
                producer_commitments(&PRODUCERS, &polynomials, NUM_PARTIES),
                before.public_key
            )
            .err(),
            Some(InvalidDealings::PublicKeyMismatch),
            "a producer that shares something else than its share must make the reshare fail"
        );
    }

    #[test]
    fn wrong_shares_that_cancel_still_reshare_the_key() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let offset = BabyJubJub::scalar_from_u64(5);
        let [first, second] = shamir::lagrange_from_coeff::<BabyJubJub>(&[3, 1])
            .try_into()
            .expect("there are two producers");
        let invert = |scalar| BabyJubJub::invert_scalar(scalar).expect("is not zero");
        let mut shares = before.shares.clone();
        shares[2] += offset * invert(first);
        shares[0] -= offset * invert(second);
        let polynomials = reshare_polynomials(&shares, &PRODUCERS, THRESHOLD);

        let dealings = Dealings::reshare(
            producer_commitments(&PRODUCERS, &polynomials, NUM_PARTIES),
            before.public_key,
        )
        .expect("the shifted shares still combine to the registered key");

        assert_eq!(
            BabyJubJub::generator()
                * reconstruct(&shares_of(&dealings, &polynomials, NUM_PARTIES), THRESHOLD),
            before.public_key,
            "producers whose wrong shares cancel must not change what the parties end up sharing"
        );
    }

    #[test]
    fn rejects_a_repeated_constant_term_in_a_reshare() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let same_share = vec![before.shares[0]; usize::from(NUM_PARTIES)];
        let polynomials = reshare_polynomials(&same_share, &PRODUCERS, THRESHOLD);

        assert_eq!(
            Dealings::reshare(
                producer_commitments(&PRODUCERS, &polynomials, NUM_PARTIES),
                before.public_key
            )
            .err(),
            Some(InvalidDealings::DuplicateConstantTerm {
                first: PartyId(2),
                second: PartyId(0)
            }),
            "two producers must not commit to the same constant term"
        );
    }

    #[test]
    fn rejects_wrong_producer_count_even_when_the_key_matches() {
        for constants in [&[7_u64][..], &[8, 9, 10]] {
            let inputs = constants
                .iter()
                .copied()
                .zip(0..)
                .map(|(value, id)| (PartyId(id), linear(value, 1).commitments(3)))
                .collect();
            assert_eq!(
                Dealings::reshare(inputs, BabyJubJub::generator() * Scalar::from(7_u64)).err(),
                Some(InvalidDealings::WrongProducerCount)
            );
        }
    }
    fn linear(a: u64, b: u64) -> Polynomial {
        serde_json::from_value(serde_json::json!([a.to_string(), b.to_string()]))
            .expect("valid polynomial")
    }
    #[test]
    fn works_at_the_threshold_extremes() {
        // One producer whose Lagrange coefficient is 1, and every party as producer.
        for (threshold, producers) in [
            (1, vec![PartyId(1)]),
            (NUM_PARTIES, vec![PartyId(2), PartyId(0), PartyId(1)]),
        ] {
            let before = key_generation(threshold, NUM_PARTIES);
            let polynomials = reshare_polynomials(&before.shares, &producers, threshold);

            let dealings = Dealings::reshare(
                producer_commitments(&producers, &polynomials, NUM_PARTIES),
                before.public_key,
            )
            .expect("an honest reshare combines");

            assert_eq!(
                BabyJubJub::generator() * reconstruct(&before.shares, threshold),
                before.public_key,
                "a key generation with threshold {threshold} must share the secret of its public key"
            );
            assert_eq!(
                BabyJubJub::generator()
                    * reconstruct(&shares_of(&dealings, &polynomials, NUM_PARTIES), threshold),
                before.public_key,
                "a reshare with threshold {threshold} must keep the key"
            );
        }
    }

    #[test]
    fn names_the_sender_of_a_wrong_contribution() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);
        let dealings = Dealings::reshare(
            producer_commitments(&PRODUCERS, &polynomials, NUM_PARTIES),
            before.public_key,
        )
        .expect("an honest reshare combines");

        let contributions = [
            polynomials[0].share_for(PartyId(0)),
            polynomials[1].share_for(PartyId(1)),
        ];

        assert_eq!(
            dealings.combine_shares(PartyId(1), &contributions).err(),
            Some(InvalidContribution { sender: PartyId(2) }),
            "the contribution of producer 2 is the one for party 0, not for party 1"
        );
    }

    #[test]
    #[should_panic(expected = "there must be at least one sender")]
    fn panics_without_senders() {
        let _unreachable = Dealings::<BabyJubJub>::key_generation(Vec::new(), &SESSION_CONTEXT);
    }

    #[test]
    #[should_panic(expected = "a key generation needs one sender per party")]
    fn panics_when_a_sender_is_missing() {
        let mut published = published(&polynomials(THRESHOLD, NUM_PARTIES), NUM_PARTIES);
        published.pop();

        let _unreachable = Dealings::key_generation(published, &SESSION_CONTEXT);
    }

    #[test]
    #[should_panic(expected = "the senders must be distinct parties")]
    fn panics_on_a_repeated_sender() {
        let mut published = published(&polynomials(THRESHOLD, NUM_PARTIES), NUM_PARTIES);
        published[2].sender = PartyId(0);

        let _unreachable = Dealings::key_generation(published, &SESSION_CONTEXT);
    }

    #[test]
    #[should_panic(expected = "all commitments must be for the same parties")]
    fn panics_on_commitments_for_differing_party_counts() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);
        let commitments = vec![
            (PartyId(2), polynomials[0].commitments(NUM_PARTIES)),
            (PartyId(0), polynomials[1].commitments(NUM_PARTIES + 1)),
        ];

        let _unreachable = Dealings::reshare(commitments, before.public_key);
    }

    #[test]
    #[should_panic(expected = "the senders must be distinct parties")]
    fn panics_on_a_repeated_producer() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);

        let _unreachable = Dealings::reshare(
            producer_commitments(&[PartyId(2), PartyId(2)], &polynomials, NUM_PARTIES),
            before.public_key,
        );
    }

    #[test]
    #[should_panic(expected = "the senders must be distinct parties")]
    fn panics_on_a_producer_that_is_no_party() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);

        let _unreachable = Dealings::reshare(
            producer_commitments(
                &[PartyId(NUM_PARTIES), PartyId(0)],
                &polynomials,
                NUM_PARTIES,
            ),
            before.public_key,
        );
    }

    #[test]
    #[should_panic(expected = "there must be one contribution per sender")]
    fn panics_on_a_wrong_number_of_contributions() {
        let polynomials = polynomials(THRESHOLD, NUM_PARTIES);
        let dealings =
            Dealings::key_generation(published(&polynomials, NUM_PARTIES), &SESSION_CONTEXT)
                .expect("an honest key generation combines");

        let contributions = [
            polynomials[0].share_for(PartyId(0)),
            polynomials[1].share_for(PartyId(0)),
        ];

        let _unreachable = dealings.combine_shares(PartyId(0), &contributions);
    }

    #[test]
    #[should_panic(expected = "the party must be one of the parties of the run")]
    fn panics_on_a_party_outside_the_run() {
        let polynomials = polynomials(THRESHOLD, NUM_PARTIES);
        let dealings =
            Dealings::key_generation(published(&polynomials, NUM_PARTIES), &SESSION_CONTEXT)
                .expect("an honest key generation combines");

        let contributions: Vec<_> = polynomials
            .iter()
            .map(|polynomial| polynomial.share_for(PartyId(NUM_PARTIES)))
            .collect();

        let _unreachable = dealings.combine_shares(PartyId(NUM_PARTIES), &contributions);
    }

    fn key_generation(threshold: u16, num_parties: u16) -> KeyGeneration {
        let polynomials = polynomials(threshold, num_parties);
        let dealings =
            Dealings::key_generation(published(&polynomials, num_parties), &SESSION_CONTEXT)
                .expect("an honest key generation combines");
        KeyGeneration {
            public_key: dealings.public_key(),
            shares: shares_of(&dealings, &polynomials, num_parties),
        }
    }

    fn polynomials(threshold: u16, num_parties: u16) -> Vec<Polynomial> {
        (0..num_parties)
            .map(|_| Polynomial::random(&mut rand::thread_rng(), non_zero(threshold)))
            .collect()
    }

    /// The commitments of every party of a key generation after their proofs of possession were verified, in the order of the party ids.
    fn published(
        polynomials: &[Polynomial],
        num_parties: u16,
    ) -> Vec<ProvenCommitments<BabyJubJub>> {
        (0..)
            .map(PartyId)
            .zip(polynomials)
            .map(|(sender, polynomial)| {
                polynomial
                    .prove_possession(&SESSION_CONTEXT, sender, &mut rand::thread_rng())
                    .verify(
                        polynomial.commitments(num_parties),
                        &SESSION_CONTEXT,
                        sender,
                    )
                    .expect("an honest proof verifies")
            })
            .collect()
    }

    /// The polynomials with which the `producers` reshare their entries of `shares`.
    fn reshare_polynomials(
        shares: &[Scalar],
        producers: &[PartyId],
        threshold: u16,
    ) -> Vec<Polynomial> {
        producers
            .iter()
            .map(|&producer| {
                let share = DLogShareShamir::new(shares[usize::from(producer.into_inner())]);
                Polynomial::reshare(&mut rand::thread_rng(), share, non_zero(threshold))
            })
            .collect()
    }

    fn producer_commitments(
        producers: &[PartyId],
        polynomials: &[Polynomial],
        num_parties: u16,
    ) -> Vec<(PartyId, Commitments<BabyJubJub>)> {
        producers
            .iter()
            .zip(polynomials)
            .map(|(&producer, polynomial)| (producer, polynomial.commitments(num_parties)))
            .collect()
    }

    /// The share every party combines from the contributions of all senders.
    fn shares_of(
        dealings: &Dealings<BabyJubJub>,
        polynomials: &[Polynomial],
        num_parties: u16,
    ) -> Vec<Scalar> {
        (0..num_parties)
            .map(PartyId)
            .map(|party| {
                let contributions: Vec<_> = polynomials
                    .iter()
                    .map(|polynomial| polynomial.share_for(party))
                    .collect();
                dealings
                    .combine_shares(party, &contributions)
                    .expect("honest contributions combine")
                    .into_scalar()
            })
            .collect()
    }

    fn reconstruct(shares: &[Scalar], threshold: u16) -> Scalar {
        shamir::test_utils::reconstruct_random_shares(
            shares,
            usize::from(threshold) - 1,
            &mut rand::thread_rng(),
        )
    }

    fn non_zero(threshold: u16) -> NonZeroU16 {
        NonZeroU16::new(threshold).expect("is not zero")
    }
}
