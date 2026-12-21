//! The secret polynomial a party shares, and the evaluations it hands to the other parties.

use std::{iter, num::NonZeroU16};

use rand::{CryptoRng, Rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use zeroize::ZeroizeOnDrop;

use super::{commitments::Commitments, proof_of_possession::ProofOfPossession};
use crate::{PartyId, ciphersuite::Ciphersuite, ddlog_equality::shamir::DLogShareShamir, shamir};

/// The polynomial `f` of degree `threshold - 1` that a party shares among all parties.
///
/// Party `j` gets `f(j + 1)`, the evaluation at its [`PartyId::evaluation_point`]. Any `threshold` parties can recover the constant term `f(0)` from what they got, fewer learn nothing about it.
///
/// A polynomial is for one session only. Sharing it again with other parameters reveals the constant term.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent, bound = "")]
pub struct SecretPolynomial<C: Ciphersuite> {
    #[serde(
        serialize_with = "serialize_coefficients::<C, _>",
        deserialize_with = "deserialize_coefficients::<C, _>"
    )]
    coefficients: Vec<C::Scalar>,
}

/// The evaluation `f(j + 1)` of a party's polynomial, which only party `j` may learn.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent, bound = "")]
pub struct ShareContribution<C: Ciphersuite>(
    #[serde(
        serialize_with = "C::serialize_scalar",
        deserialize_with = "C::deserialize_scalar"
    )]
    pub(super) C::Scalar,
);

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent, bound = "")]
struct Coefficient<C: Ciphersuite>(
    #[serde(
        serialize_with = "C::serialize_scalar",
        deserialize_with = "C::deserialize_scalar"
    )]
    C::Scalar,
);

impl<C: Ciphersuite> SecretPolynomial<C> {
    /// Samples the polynomial of a key generation, with a random constant term.
    pub fn random(rng: &mut (impl CryptoRng + Rng), threshold: NonZeroU16) -> Self {
        let constant_term = C::random_scalar(rng);
        Self::with_constant_term(rng, constant_term, threshold)
    }

    /// Samples the polynomial of a reshare, with the party's current share of the key as constant term.
    pub fn reshare(
        rng: &mut (impl CryptoRng + Rng),
        share: DLogShareShamir<C>,
        threshold: NonZeroU16,
    ) -> Self {
        Self::with_constant_term(rng, share.into_scalar(), threshold)
    }

    /// Commits to the constant term and to the contribution of each of the `num_parties` parties.
    ///
    /// # Panics
    /// If the threshold of the polynomial exceeds `num_parties`.
    #[must_use]
    pub fn commitments(&self, num_parties: u16) -> Commitments<C> {
        assert!(
            self.coefficients.len() <= usize::from(num_parties),
            "the threshold must not exceed the number of parties"
        );
        Commitments {
            constant_term: C::generator() * self.coefficients[0],
            shares: (0..num_parties)
                .map(PartyId)
                .map(|party| C::generator() * self.evaluate_for(party))
                .collect(),
        }
    }

    /// The contribution that goes to `party` and to nobody else.
    #[must_use]
    pub fn share_for(&self, party: PartyId) -> ShareContribution<C> {
        ShareContribution(self.evaluate_for(party))
    }

    /// Proves knowledge of the constant term, bound to the session with `session_context` and to this party as `sender`.
    ///
    /// Only a key generation needs the proof: in a reshare the public key is fixed.
    pub fn prove_possession(
        &self,
        session_context: &[u8; 32],
        sender: PartyId,
        rng: &mut (impl CryptoRng + Rng),
    ) -> ProofOfPossession<C> {
        ProofOfPossession::prove(self.coefficients[0], session_context, sender, rng)
    }

    fn with_constant_term(
        rng: &mut (impl CryptoRng + Rng),
        constant_term: C::Scalar,
        threshold: NonZeroU16,
    ) -> Self {
        let degree = usize::from(threshold.get()) - 1;
        let coefficients = iter::once(constant_term)
            .chain(iter::repeat_with(|| C::random_scalar(rng)).take(degree))
            .collect();
        Self { coefficients }
    }

    fn evaluate_for(&self, party: PartyId) -> C::Scalar {
        let evaluation_point = C::scalar_from_u64(u64::from(party.evaluation_point()));
        shamir::evaluate_poly(&self.coefficients, evaluation_point)
    }
}

fn serialize_coefficients<C: Ciphersuite, S: Serializer>(
    coefficients: &[C::Scalar],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(coefficients.iter().copied().map(Coefficient::<C>))
}

fn deserialize_coefficients<'de, C: Ciphersuite, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<C::Scalar>, D::Error> {
    let coefficients = Vec::<Coefficient<C>>::deserialize(deserializer)?;
    if coefficients.is_empty() {
        return Err(de::Error::invalid_length(0, &"at least one coefficient"));
    } else if coefficients.len() > usize::from(u16::MAX) {
        return Err(de::Error::invalid_length(0, &"at most 65535 coefficients"));
    }
    Ok(coefficients
        .iter()
        .map(|coefficient| coefficient.0)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::babyjubjub::BabyJubJub;

    type Polynomial = SecretPolynomial<BabyJubJub>;
    type Scalar = <BabyJubJub as Ciphersuite>::Scalar;

    const NUM_PARTIES: u16 = 5;
    const THRESHOLD: NonZeroU16 = NonZeroU16::new(3).expect("is not zero");

    #[test]
    fn threshold_contributions_recover_the_constant_term() {
        let polynomial = Polynomial::random(&mut rand::thread_rng(), THRESHOLD);

        assert_eq!(
            BabyJubJub::generator()
                * interpolate_constant_term(&polynomial, &[0, 2, 4].map(PartyId)),
            polynomial.commitments(NUM_PARTIES).constant_term,
            "threshold many contributions must interpolate to the committed constant term"
        );
    }

    #[test]
    fn fewer_contributions_do_not_recover_the_constant_term() {
        let polynomial = Polynomial::random(&mut rand::thread_rng(), THRESHOLD);

        assert_ne!(
            BabyJubJub::generator() * interpolate_constant_term(&polynomial, &[0, 2].map(PartyId)),
            polynomial.commitments(NUM_PARTIES).constant_term,
            "the polynomial must have degree threshold - 1"
        );
    }

    #[test]
    fn commits_to_the_contribution_of_every_party() {
        let polynomial = Polynomial::random(&mut rand::thread_rng(), THRESHOLD);

        let contributions: Vec<_> = (0..NUM_PARTIES)
            .map(|party| BabyJubJub::generator() * polynomial.share_for(PartyId(party)).0)
            .collect();

        assert_eq!(
            polynomial.commitments(NUM_PARTIES).shares,
            contributions,
            "there must be one commitment per party, to that party's contribution"
        );
    }

    #[test]
    fn reshare_shares_the_current_share() {
        let mut rng = rand::thread_rng();
        let share = BabyJubJub::random_scalar(&mut rng);

        let polynomial = Polynomial::reshare(&mut rng, DLogShareShamir::new(share), THRESHOLD);

        assert_eq!(
            interpolate_constant_term(&polynomial, &[1, 3, 4].map(PartyId)),
            share,
            "the contributions must be a sharing of the current share"
        );
        assert_eq!(
            polynomial.commitments(NUM_PARTIES).constant_term,
            BabyJubJub::generator() * share,
            "the constant-term commitment must commit to the current share"
        );
    }

    #[test]
    fn key_generations_share_fresh_constant_terms() {
        let mut rng = rand::thread_rng();

        let first = Polynomial::random(&mut rng, THRESHOLD).commitments(NUM_PARTIES);
        let second = Polynomial::random(&mut rng, THRESHOLD).commitments(NUM_PARTIES);

        assert_ne!(
            first.constant_term, second.constant_term,
            "every key generation polynomial must have its own random constant term"
        );
    }

    #[test]
    fn reshares_of_one_share_hand_out_fresh_contributions() {
        let mut rng = rand::thread_rng();
        let share = BabyJubJub::random_scalar(&mut rng);

        let first = Polynomial::reshare(&mut rng, DLogShareShamir::new(share), THRESHOLD)
            .commitments(NUM_PARTIES);
        let second = Polynomial::reshare(&mut rng, DLogShareShamir::new(share), THRESHOLD)
            .commitments(NUM_PARTIES);

        for (party, (first, second)) in first.shares.iter().zip(&second.shares).enumerate() {
            assert_ne!(
                first, second,
                "party {party} must get a fresh contribution in every reshare"
            );
        }
    }

    #[test]
    fn threshold_one_hands_the_constant_term_to_every_party() {
        let threshold = NonZeroU16::new(1).expect("is not zero");
        let polynomial = Polynomial::random(&mut rand::thread_rng(), threshold);

        let commitments = polynomial.commitments(NUM_PARTIES);

        assert_eq!(
            commitments.shares,
            vec![commitments.constant_term; usize::from(NUM_PARTIES)],
            "a constant polynomial evaluates to its constant term everywhere"
        );
    }

    #[test]
    fn survives_a_serde_round_trip() {
        let polynomial = Polynomial::random(&mut rand::thread_rng(), THRESHOLD);

        let encoded = serde_json::to_string(&polynomial).expect("can serialize");
        let decoded: Polynomial = serde_json::from_str(&encoded).expect("can deserialize");

        assert_eq!(
            decoded.commitments(NUM_PARTIES),
            polynomial.commitments(NUM_PARTIES),
            "the decoded polynomial must be the encoded one"
        );
    }

    #[test]
    fn rejects_an_encoding_without_coefficients() {
        serde_json::from_str::<Polynomial>("[]")
            .err()
            .expect("a polynomial without coefficients must be rejected");
    }

    #[test]
    fn rejects_an_encoding_with_more_coefficients_than_a_threshold_can_be() {
        let max_len = usize::from(u16::MAX);

        let at_limit = encode_with_coefficients(max_len);
        serde_json::from_str::<Polynomial>(&at_limit)
            .expect("the largest possible threshold must be accepted");

        let over_limit = encode_with_coefficients(max_len + 1);
        serde_json::from_str::<Polynomial>(&over_limit)
            .err()
            .expect("more coefficients than the largest threshold must be rejected");
    }

    fn encode_with_coefficients(len: usize) -> String {
        let one_coefficient = Polynomial::random(&mut rand::thread_rng(), NonZeroU16::MIN);
        let encoded = serde_json::to_value(&one_coefficient).expect("can serialize");
        let coefficient = encoded[0].clone();
        serde_json::to_string(&vec![coefficient; len]).expect("can serialize")
    }

    fn interpolate_constant_term(polynomial: &Polynomial, parties: &[PartyId]) -> Scalar {
        let evaluation_points: Vec<u16> = parties
            .iter()
            .copied()
            .map(PartyId::evaluation_point)
            .collect();
        let contributions: Vec<Scalar> = parties
            .iter()
            .map(|&party| polynomial.share_for(party).0)
            .collect();
        shamir::reconstruct(
            &contributions,
            &shamir::lagrange_from_coeff::<BabyJubJub>(&evaluation_points),
        )
    }
}
