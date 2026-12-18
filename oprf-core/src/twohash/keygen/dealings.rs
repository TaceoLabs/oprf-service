//! The checked commitments of all senders of one run, and what follows from them.

use std::{num::NonZeroU16, ops::Add};

use itertools::{AllEqualValueError, Itertools as _};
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
///
/// With independently sampled honest polynomials, the probability that the
/// aggregate polynomial has lower degree than intended, the public key is the
/// identity, or a share is zero is negligible. These cases are not checked.
#[derive(Debug)]
pub struct Dealings<C: Ciphersuite> {
    senders: Vec<Sender<C>>,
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
    /// The senders are not the ones the run needs.
    #[error(transparent)]
    Senders(#[from] InvalidSenders),

    /// Two senders committed to the same constant term, as when one replays what the other published.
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

/// The reasons a set of senders is not the one a run needs.
///
/// They describe the set that was collected, not what a sender published: none of them shows which party misbehaved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidSenders {
    /// There is no sender.
    #[error("there is no sender")]
    NoSender,

    /// A key generation does not have one sender per party, or a reshare does not have threshold many producers.
    #[error("expected {expected} senders, got {actual}")]
    WrongCount {
        /// The number of senders the run needs.
        expected: usize,
        /// The number of senders.
        actual: usize,
    },

    /// A sender is not one of the parties the commitments are for.
    #[error("{sender} is not a party of the run")]
    NotAParty {
        /// The sender outside the run.
        sender: PartyId,
    },

    /// A party is a sender more than once.
    #[error("{sender} is a sender more than once")]
    Repeated {
        /// The repeated sender.
        sender: PartyId,
    },
}

/// The reasons the contributions a party got from the senders are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidContributions {
    /// There is not one contribution per sender. This does not show which party misbehaved.
    #[error("expected one contribution for each of the {expected} senders, got {actual}")]
    WrongCount {
        /// The number of senders.
        expected: usize,
        /// The number of contributions.
        actual: usize,
    },

    /// A contribution is not the evaluation its sender committed to for the receiving party.
    #[error("the contribution of {sender} does not open its commitment")]
    DoesNotOpenCommitment {
        /// The sender of the contribution.
        sender: PartyId,
    },
}

impl<C: Ciphersuite> Dealings<C> {
    /// Combines the commitments of the parties of a key generation, whose proofs of possession were verified.
    ///
    /// The caller must verify every proof against the same session context.
    ///
    /// # Errors
    /// If the senders are not exactly the parties the commitments are for, or if two parties committed to the same constant term.
    ///
    /// # Panics
    /// If the commitments are for differing numbers of parties.
    pub fn key_generation(commitments: Vec<ProvenCommitments<C>>) -> Result<Self, InvalidDealings> {
        let num_parties = num_parties(commitments.iter().map(|proven| &proven.commitments))?;
        let parties: Vec<PartyId> = commitments.iter().map(|proven| proven.sender).collect();
        ensure_senders(&parties, num_parties, num_parties)?;
        let senders = commitments
            .into_iter()
            .map(|proven| Sender {
                party: proven.sender,
                weight: C::scalar_from_u64(1),
                commitments: proven.commitments,
            })
            .collect();
        let dealings = Self { senders };
        dealings.ensure_distinct_constant_terms()?;
        Ok(dealings)
    }

    /// Combines what the `threshold` many producers of a reshare published: one entry per producer, with its party id.
    ///
    /// A single producer that does not share its current share makes the reshare fail, because the producers then no longer share `registered_public_key`.
    /// Producers whose wrong shares cancel each other out pass, and the parties end up with the shares they would have got from the right ones.
    ///
    /// # Errors
    /// If the producers are not `threshold` many distinct parties, if two producers committed to the same constant term, or if the producers do not share `registered_public_key`.
    ///
    /// # Panics
    /// If the commitments are for differing numbers of parties.
    pub fn reshare(
        commitments: Vec<(PartyId, Commitments<C>)>,
        threshold: NonZeroU16,
        registered_public_key: C::Element,
    ) -> Result<Self, InvalidDealings> {
        let num_parties = num_parties(commitments.iter().map(|(_, commitments)| commitments))?;
        let producers: Vec<PartyId> = commitments.iter().map(|(producer, _)| *producer).collect();
        ensure_senders(&producers, usize::from(threshold.get()), num_parties)?;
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
        let dealings = Self { senders };
        dealings.ensure_distinct_constant_terms()?;
        if dealings.public_key() != registered_public_key {
            return Err(InvalidDealings::PublicKeyMismatch);
        }
        Ok(dealings)
    }

    /// The public key the senders share.
    #[must_use]
    pub fn public_key(&self) -> C::Element {
        self.senders
            .iter()
            .map(|sender| sender.commitments.constant_term * sender.weight)
            .fold(C::identity(), Add::add)
    }

    /// Combines the contributions that `party` got from the senders, in the order of the senders, into its share of the key.
    ///
    /// # Errors
    /// If there is not one contribution per sender, or if a contribution is not the one its sender committed to for `party`.
    ///
    /// # Panics
    /// If `party` is not one of the parties of the run.
    pub fn combine_shares(
        &self,
        party: PartyId,
        contributions: &[ShareContribution<C>],
    ) -> Result<DLogShareShamir<C>, InvalidContributions> {
        assert!(
            usize::from(party.into_inner()) < self.num_parties(),
            "the party must be one of the parties of the run"
        );
        if contributions.len() != self.senders.len() {
            return Err(InvalidContributions::WrongCount {
                expected: self.senders.len(),
                actual: contributions.len(),
            });
        }
        let mut share = Zeroizing::new(C::scalar_from_u64(0));
        for (sender, contribution) in self.senders.iter().zip(contributions) {
            sender
                .commitments
                .verify_share(party, contribution)
                .map_err(|InvalidShare| InvalidContributions::DoesNotOpenCommitment {
                    sender: sender.party,
                })?;
            *share = *share + sender.weight * contribution.0;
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
fn num_parties<'a, C: Ciphersuite>(
    commitments: impl Iterator<Item = &'a Commitments<C>>,
) -> Result<usize, InvalidSenders> {
    let num_parties = commitments
        .map(|commitments| commitments.shares.len())
        .all_equal_value();
    match num_parties {
        Ok(num_parties) => Ok(num_parties),
        Err(AllEqualValueError(None)) => Err(InvalidSenders::NoSender),
        Err(AllEqualValueError(Some(_))) => panic!("all commitments must be for the same parties"),
    }
}

/// Checks that the `senders` are `expected_count` distinct parties of a run with `num_parties` parties.
fn ensure_senders(
    senders: &[PartyId],
    expected_count: usize,
    num_parties: usize,
) -> Result<(), InvalidSenders> {
    if senders.len() != expected_count {
        return Err(InvalidSenders::WrongCount {
            expected: expected_count,
            actual: senders.len(),
        });
    }
    let outside_the_run = |sender: &&PartyId| usize::from(sender.into_inner()) >= num_parties;
    if let Some(&sender) = senders.iter().find(outside_the_run) {
        return Err(InvalidSenders::NotAParty { sender });
    }
    if let Some(&sender) = senders.iter().duplicates().next() {
        return Err(InvalidSenders::Repeated { sender });
    }
    Ok(())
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
    fn key_generation_shares_the_sum_of_the_constant_terms() {
        for (threshold, num_parties) in [(THRESHOLD, NUM_PARTIES), (16, 31)] {
            let polynomials = polynomials(threshold, num_parties);
            let published = published(&polynomials, num_parties);
            let sum_of_constant_terms = published
                .iter()
                .map(|proven| proven.commitments.constant_term)
                .fold(BabyJubJub::identity(), Add::add);

            let dealings =
                Dealings::key_generation(published).expect("an honest key generation combines");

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

        let dealings =
            Dealings::key_generation(published).expect("an honest key generation combines");

        assert_eq!(
            BabyJubJub::generator()
                * reconstruct(&shares_of(&dealings, &polynomials, NUM_PARTIES), THRESHOLD),
            dealings.public_key(),
            "the order of the senders must not change what the parties share"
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
                non_zero(threshold),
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
                non_zero(THRESHOLD),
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
            non_zero(THRESHOLD),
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
                non_zero(threshold),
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
            Dealings::key_generation(published).err(),
            Some(InvalidDealings::DuplicateConstantTerm {
                first: PartyId(2),
                second: PartyId(0)
            }),
            "two parties must not commit to the same constant term"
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
                non_zero(THRESHOLD),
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
    fn names_the_sender_of_a_wrong_contribution() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);
        let dealings = Dealings::reshare(
            producer_commitments(&PRODUCERS, &polynomials, NUM_PARTIES),
            non_zero(THRESHOLD),
            before.public_key,
        )
        .expect("an honest reshare combines");

        let contributions = [
            polynomials[0].share_for(PartyId(0)),
            polynomials[1].share_for(PartyId(1)),
        ];

        assert_eq!(
            dealings.combine_shares(PartyId(1), &contributions).err(),
            Some(InvalidContributions::DoesNotOpenCommitment { sender: PartyId(2) }),
            "the contribution of producer 2 is the one for party 0, not for party 1"
        );
    }

    #[test]
    fn rejects_a_wrong_number_of_contributions() {
        let polynomials = polynomials(THRESHOLD, NUM_PARTIES);
        let dealings = Dealings::key_generation(published(&polynomials, NUM_PARTIES))
            .expect("an honest key generation combines");

        let contributions = [
            polynomials[0].share_for(PartyId(0)),
            polynomials[1].share_for(PartyId(0)),
        ];

        assert_eq!(
            dealings.combine_shares(PartyId(0), &contributions).err(),
            Some(InvalidContributions::WrongCount {
                expected: 3,
                actual: 2
            }),
            "a party must not combine a share while the contribution of a sender is missing"
        );
    }

    #[test]
    fn rejects_a_key_generation_without_senders() {
        assert_eq!(
            Dealings::<BabyJubJub>::key_generation(Vec::new()).err(),
            Some(InvalidSenders::NoSender.into()),
            "no senders share no key"
        );
    }

    #[test]
    fn rejects_a_key_generation_with_a_missing_sender() {
        let mut published = published(&polynomials(THRESHOLD, NUM_PARTIES), NUM_PARTIES);
        published.pop();

        assert_eq!(
            Dealings::key_generation(published).err(),
            Some(
                InvalidSenders::WrongCount {
                    expected: 3,
                    actual: 2
                }
                .into()
            ),
            "every party must be a sender of a key generation"
        );
    }

    #[test]
    fn rejects_a_repeated_sender() {
        let mut published = published(&polynomials(THRESHOLD, NUM_PARTIES), NUM_PARTIES);
        published[2].sender = PartyId(0);

        assert_eq!(
            Dealings::key_generation(published).err(),
            Some(InvalidSenders::Repeated { sender: PartyId(0) }.into()),
            "a party must not be a sender twice"
        );
    }

    #[test]
    fn rejects_a_reshare_without_exactly_threshold_many_producers() {
        for producers in [vec![PartyId(2)], vec![PartyId(2), PartyId(0), PartyId(1)]] {
            assert_eq!(
                reshare_with_producers(&producers).err(),
                Some(
                    InvalidSenders::WrongCount {
                        expected: usize::from(THRESHOLD),
                        actual: producers.len()
                    }
                    .into()
                ),
                "{} producers must not reshare a key with threshold {THRESHOLD}",
                producers.len()
            );
        }
    }

    #[test]
    fn rejects_a_repeated_producer() {
        assert_eq!(
            reshare_with_producers(&[PartyId(2), PartyId(2)]).err(),
            Some(InvalidSenders::Repeated { sender: PartyId(2) }.into()),
            "a party must not be a producer twice"
        );
    }

    #[test]
    fn rejects_a_producer_that_is_no_party() {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, &PRODUCERS, THRESHOLD);

        assert_eq!(
            Dealings::reshare(
                producer_commitments(
                    &[PartyId(NUM_PARTIES), PartyId(0)],
                    &polynomials,
                    NUM_PARTIES,
                ),
                non_zero(THRESHOLD),
                before.public_key,
            )
            .err(),
            Some(
                InvalidSenders::NotAParty {
                    sender: PartyId(NUM_PARTIES)
                }
                .into()
            ),
            "a producer must be one of the parties the commitments are for"
        );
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

        let _unreachable = Dealings::reshare(commitments, non_zero(THRESHOLD), before.public_key);
    }

    #[test]
    #[should_panic(expected = "the party must be one of the parties of the run")]
    fn panics_on_a_party_outside_the_run() {
        let polynomials = polynomials(THRESHOLD, NUM_PARTIES);
        let dealings = Dealings::key_generation(published(&polynomials, NUM_PARTIES))
            .expect("an honest key generation combines");

        let contributions: Vec<_> = polynomials
            .iter()
            .map(|polynomial| polynomial.share_for(PartyId(NUM_PARTIES)))
            .collect();

        let _unreachable = dealings.combine_shares(PartyId(NUM_PARTIES), &contributions);
    }

    fn key_generation(threshold: u16, num_parties: u16) -> KeyGeneration {
        let polynomials = polynomials(threshold, num_parties);
        let dealings = Dealings::key_generation(published(&polynomials, num_parties))
            .expect("an honest key generation combines");
        KeyGeneration {
            public_key: dealings.public_key(),
            shares: shares_of(&dealings, &polynomials, num_parties),
        }
    }

    /// A reshare of a fresh key in which the `producers` honestly share their shares.
    fn reshare_with_producers(
        producers: &[PartyId],
    ) -> Result<Dealings<BabyJubJub>, InvalidDealings> {
        let before = key_generation(THRESHOLD, NUM_PARTIES);
        let polynomials = reshare_polynomials(&before.shares, producers, THRESHOLD);
        Dealings::reshare(
            producer_commitments(producers, &polynomials, NUM_PARTIES),
            non_zero(THRESHOLD),
            before.public_key,
        )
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
