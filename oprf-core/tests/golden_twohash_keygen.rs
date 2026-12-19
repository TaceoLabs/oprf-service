//! Pins the transcript, wire and storage bytes of the `TwoHashDH` key generation for `BabyJubJub` against `golden/twohash_keygen.json`.
//!
//! Nodes exchange and persist these bytes, so a golden value must never change.
#![cfg(feature = "server")]

use std::{fmt::Debug, num::NonZeroU16, str::FromStr};

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::AffineRepr as _;
use ark_ff::PrimeField as _;
use ark_serialize::CanonicalSerialize as _;
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use taceo_oprf_core::{
    PartyId,
    babyjubjub::{BabyJubJub, Point},
    ddlog_equality::shamir::DLogShareShamir,
    twohash::keygen::{
        Dealings, ProofOfPossession, SecretPolynomial, ShareContribution, UncheckedCommitments,
    },
};

const KEY_GENERATION_SEED: u64 = 42;
const RESHARE_SEED: u64 = 43;
const THRESHOLD: NonZeroU16 = NonZeroU16::new(2).expect("is not zero");
const NUM_PARTIES: u16 = 3;
/// Unsorted and not a prefix of the parties.
const PRODUCERS: [PartyId; 2] = [PartyId(2), PartyId(0)];
/// No byte repeats, so a reordered or truncated context gives another challenge.
const SESSION_CONTEXT: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PROOF_OF_POSSESSION_LABEL: &[u8] = b"TACEO-OPRF-TWOHASH-KEYGEN-PROOF-OF-POSSESSION-v1";

type Polynomial = SecretPolynomial<BabyJubJub>;
type Proof = ProofOfPossession<BabyJubJub>;
type Contribution = ShareContribution<BabyJubJub>;
type Unchecked = UncheckedCommitments<BabyJubJub>;
type Share = DLogShareShamir<BabyJubJub>;

#[test]
fn key_generation_matches_golden() {
    assert_eq!(
        key_generation_run(),
        golden()["key_generation"],
        "the seeded key generation must reproduce the golden values"
    );
}

#[test]
fn reshare_matches_golden() {
    let golden = golden();
    let (key_generation, reshare) = (&golden["key_generation"], &golden["reshare"]);

    assert_eq!(
        &reshare_run(key_generation),
        reshare,
        "the seeded reshare of the golden key must reproduce the golden values"
    );
    assert_eq!(
        reshare["public_key"], key_generation["public_key"],
        "a reshare must keep the public key"
    );
}

#[test]
fn encodings_match_golden() {
    let golden = golden();
    let (party, cbor) = (&golden["key_generation"]["parties"][0], &golden["cbor"]);

    assert_wire_encoding::<Polynomial, _>(
        |v| v.expose_for_serialization(),
        &party["polynomial"],
        &cbor["polynomial"],
    );
    assert_wire_encoding::<Proof, _>(
        |v| v,
        &party["proof_of_possession"],
        &cbor["proof_of_possession"],
    );
    assert_wire_encoding::<Contribution, _>(
        |v| v.expose_for_serialization(),
        &party["contributions"][0],
        &cbor["contribution"],
    );
    assert_commitments_encoding(&party["commitments"], &cbor["commitments"]);
}

#[test]
fn golden_proofs_verify() {
    let golden = golden();

    for (sender, party) in parties().zip(golden_parties(&golden)) {
        let proof: Proof = from_json(&party["proof_of_possession"]);
        let commitments = from_json::<Unchecked>(&party["commitments"])
            .check(THRESHOLD, NUM_PARTIES)
            .expect("the golden commitments pass the check");

        proof
            .verify(commitments, &SESSION_CONTEXT, sender)
            .expect("a golden proof must verify for its session and sender");
    }
}

/// Checks the golden proofs without the code that made them, so the transcript is spelled out here.
#[test]
fn golden_proofs_follow_the_transcript() {
    let golden = golden();

    for (sender, party) in parties().zip(golden_parties(&golden)) {
        let constant_term = point(&party["commitments"]["constant_term"]);
        let r = point(&party["proof_of_possession"]["r"]);
        let s: Fr = field_element(&party["proof_of_possession"]["s"]);

        let c = challenge(sender, constant_term, r);

        assert_eq!(
            EdwardsAffine::generator() * s,
            r + constant_term * c,
            "the golden proof of {sender} must be a Schnorr proof for the pinned transcript"
        );
    }
}

/// Runs a key generation among all parties and returns everything it produced.
fn key_generation_run() -> Value {
    let mut rng = ChaCha20Rng::seed_from_u64(KEY_GENERATION_SEED);
    let polynomials: Vec<Polynomial> = parties()
        .map(|_| Polynomial::random(&mut rng, THRESHOLD))
        .collect();
    let proofs: Vec<Proof> = parties()
        .zip(&polynomials)
        .map(|(sender, polynomial)| polynomial.prove_possession(&SESSION_CONTEXT, sender, &mut rng))
        .collect();

    let proven = parties()
        .zip(&polynomials)
        .zip(&proofs)
        .map(|((sender, polynomial), proof)| {
            proof
                .verify(
                    polynomial.commitments(NUM_PARTIES),
                    &SESSION_CONTEXT,
                    sender,
                )
                .expect("an honest proof verifies")
        })
        .collect();
    let dealings = Dealings::key_generation(proven, &SESSION_CONTEXT)
        .expect("an honest key generation combines");

    let parties: Vec<Value> = polynomials
        .iter()
        .zip(&proofs)
        .map(|(polynomial, proof)| {
            json!({
                "polynomial": polynomial.expose_for_serialization(),
                "commitments": polynomial.commitments(NUM_PARTIES),
                "proof_of_possession": proof,
                "contributions": contributions(polynomial),
            })
        })
        .collect();
    json!({
        "session_context": to_hex(&SESSION_CONTEXT),
        "parties": parties,
        "public_key": point_json(dealings.public_key()),
        "shares": combined_shares(&dealings, &polynomials),
    })
}

/// Reshares the key of `key_generation` from the shares of `PRODUCERS` and returns everything that produced.
fn reshare_run(key_generation: &Value) -> Value {
    let mut rng = ChaCha20Rng::seed_from_u64(RESHARE_SEED);
    let polynomials: Vec<Polynomial> = PRODUCERS
        .iter()
        .map(|producer| {
            let share = &key_generation["shares"][usize::from(producer.into_inner())];
            Polynomial::reshare(&mut rng, from_json::<Share>(share), THRESHOLD)
        })
        .collect();

    let commitments = PRODUCERS
        .into_iter()
        .zip(&polynomials)
        .map(|(producer, polynomial)| (producer, polynomial.commitments(NUM_PARTIES)))
        .collect();
    let registered_public_key = Point::try_from(point(&key_generation["public_key"]))
        .expect("the golden public key is in the subgroup");
    let dealings =
        Dealings::reshare(commitments, registered_public_key).expect("an honest reshare combines");

    let senders: Vec<Value> = polynomials
        .iter()
        .map(|polynomial| {
            json!({
                "polynomial": polynomial.expose_for_serialization(),
                "commitments": polynomial.commitments(NUM_PARTIES),
                "contributions": contributions(polynomial),
            })
        })
        .collect();
    json!({
        "producers": PRODUCERS,
        "senders": senders,
        "public_key": point_json(dealings.public_key()),
        "shares": combined_shares(&dealings, &polynomials),
    })
}

/// What `polynomial` hands to each party, in the order of the party ids.
fn contributions(polynomial: &Polynomial) -> Vec<Value> {
    parties()
        .map(|party| json!(polynomial.share_for(party).expose_for_serialization()))
        .collect()
}

/// The share every party combines from the contributions of all senders.
fn combined_shares(dealings: &Dealings<BabyJubJub>, polynomials: &[Polynomial]) -> Vec<Share> {
    parties()
        .map(|party| {
            let contributions: Vec<Contribution> = polynomials
                .iter()
                .map(|polynomial| polynomial.share_for(party))
                .collect();
            dealings
                .combine_shares(party, &contributions)
                .expect("honest contributions combine")
        })
        .collect()
}

fn parties() -> impl Iterator<Item = PartyId> {
    (0..NUM_PARTIES).map(PartyId)
}

fn golden_parties(golden: &Value) -> &[Value] {
    golden["key_generation"]["parties"]
        .as_array()
        .expect("the golden parties are a list")
}

/// Checks that `json` and `cbor_hex` decode to the same value and that this value encodes back to both.
fn assert_wire_encoding<T: DeserializeOwned, S: Serialize>(
    encode: impl Fn(&T) -> &S,
    json: &Value,
    cbor_hex: &Value,
) {
    let from_cbor: T =
        ciborium::from_reader(from_hex(cbor_hex).as_slice()).expect("can decode golden CBOR");

    for decoded in [from_json::<T>(json), from_cbor] {
        assert_encodes_as(encode(&decoded), json, cbor_hex);
    }
}

/// The same check for the commitments, which decode unchecked and only encode once they are checked.
fn assert_commitments_encoding(json: &Value, cbor_hex: &Value) {
    let from_cbor: Unchecked =
        ciborium::from_reader(from_hex(cbor_hex).as_slice()).expect("can decode golden CBOR");

    for decoded in [from_json::<Unchecked>(json), from_cbor] {
        let commitments = decoded
            .check(THRESHOLD, NUM_PARTIES)
            .expect("the golden commitments pass the check");
        assert_encodes_as(&commitments, json, cbor_hex);
    }
}

fn assert_encodes_as(value: &impl Serialize, json: &Value, cbor_hex: &Value) {
    assert_eq!(
        &serde_json::to_value(value).expect("can encode as JSON"),
        json,
        "JSON encoding must match golden"
    );

    let mut cbor = Vec::new();
    ciborium::into_writer(value, &mut cbor).expect("can encode as CBOR");
    assert_eq!(&to_hex(&cbor), cbor_hex, "CBOR encoding must match golden");
}

/// `BLAKE3(label ‖ session context ‖ sender as u16 LE ‖ compressed(A) ‖ compressed(R))`, read as XOF into a scalar.
fn challenge(sender: PartyId, constant_term: EdwardsAffine, r: EdwardsAffine) -> Fr {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PROOF_OF_POSSESSION_LABEL);
    hasher.update(&SESSION_CONTEXT);
    hasher.update(&sender.into_inner().to_le_bytes());
    hasher.update(&compressed(constant_term));
    hasher.update(&compressed(r));
    let mut bytes = [0; 64];
    hasher.finalize_xof().fill(&mut bytes);
    Fr::from_le_bytes_mod_order(&bytes)
}

fn compressed(point: EdwardsAffine) -> Vec<u8> {
    let mut bytes = Vec::new();
    point
        .serialize_compressed(&mut bytes)
        .expect("can serialize");
    bytes
}

fn golden() -> Value {
    serde_json::from_str(include_str!("golden/twohash_keygen.json")).expect("golden file is JSON")
}

fn from_json<T: DeserializeOwned>(json: &Value) -> T {
    serde_json::from_str(&json.to_string()).expect("can decode golden JSON")
}

fn point_json(point: Point) -> Value {
    let point = EdwardsAffine::from(point);
    json!([point.x.to_string(), point.y.to_string()])
}

fn point(json: &Value) -> EdwardsAffine {
    let [x, y] = [0, 1].map(|i| field_element::<Fq>(&json[i]));
    EdwardsAffine::new_unchecked(x, y)
}

fn field_element<F: FromStr<Err: Debug>>(decimal: &Value) -> F {
    decimal
        .as_str()
        .expect("a field element is a string")
        .parse()
        .expect("the string is a field element")
}

fn to_hex(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn from_hex(hex: &Value) -> Vec<u8> {
    hex::decode(hex.as_str().expect("golden bytes are a string")).expect("golden bytes are hex")
}
