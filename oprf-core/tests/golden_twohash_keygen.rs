//! Pins the transcript, wire and storage bytes of the `TwoHashDH` key generation for `BabyJubJub` against `golden/twohash_keygen.json`.
//!
//! Nodes exchange and persist these bytes, so a golden value must never change.
#![cfg(feature = "server")]

use std::{fmt::Debug, num::NonZeroU16, str::FromStr};

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::AffineRepr as _;
use ark_ff::PrimeField as _;
use ark_serialize::{CanonicalDeserialize as _, CanonicalSerialize as _};
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use taceo_oprf_core::{
    PartyId,
    babyjubjub::{BabyJubJub, Point},
    ddlog_equality::shamir::DLogShareShamir,
    twohash::keygen::{
        Commitments, Dealings, ProofOfPossession, SecretPolynomial, ShareContribution,
    },
};

const KEY_GENERATION_SEED: u64 = 42;
const RESHARE_SEED: u64 = 43;
const THRESHOLD: NonZeroU16 = NonZeroU16::new(2).expect("is not zero");
const NUM_PARTIES: u16 = 3;
/// Unsorted and not a prefix of the parties.
const PRODUCERS: [PartyId; 2] = [party(2), party(0)];
/// No byte repeats, so a reordered or truncated context gives another challenge.
const SESSION_CONTEXT: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PROOF_OF_POSSESSION_LABEL: &[u8] = b"TACEO-OPRF-TWOHASH-KEYGEN-PROOF-OF-POSSESSION-v1";
const COMPRESSED_POINT_SIZE: usize = 32;

type Polynomial = SecretPolynomial<BabyJubJub>;
type Proof = ProofOfPossession<BabyJubJub>;
type Contribution = ShareContribution<BabyJubJub>;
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

    assert_wire_encoding::<Polynomial>(&party["polynomial"], &cbor["polynomial"]);
    assert_wire_encoding::<Proof>(&party["proof_of_possession"], &cbor["proof_of_possession"]);
    assert_wire_encoding::<Contribution>(&party["contributions"][0], &cbor["contribution"]);
    assert_commitments_encoding(&party["commitments"], &golden["commitments_bytes"]);
    assert_proof_encoding(
        &party["proof_of_possession"],
        &golden["proof_of_possession_bytes"],
    );
}

#[test]
fn golden_proofs_verify() {
    let golden = golden();

    for (sender, party) in parties().zip(golden_parties(&golden)) {
        let proof: Proof = from_json(&party["proof_of_possession"]);
        let commitments = commitments_from_json(&party["commitments"]);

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
    let dealings = Dealings::key_generation(proven).expect("an honest key generation combines");

    let parties: Vec<Value> = polynomials
        .iter()
        .zip(&proofs)
        .map(|(polynomial, proof)| {
            json!({
                "polynomial": polynomial,
                "commitments": commitments_json(&polynomial.commitments(NUM_PARTIES)),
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
    let dealings = Dealings::reshare(commitments, THRESHOLD, registered_public_key)
        .expect("an honest reshare combines");

    let senders: Vec<Value> = polynomials
        .iter()
        .map(|polynomial| {
            json!({
                "polynomial": polynomial,
                "commitments": commitments_json(&polynomial.commitments(NUM_PARTIES)),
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
fn contributions(polynomial: &Polynomial) -> Vec<Contribution> {
    parties().map(|party| polynomial.share_for(party)).collect()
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
    PartyId::all(NUM_PARTIES)
}

const fn party(id: u16) -> PartyId {
    match PartyId::new(id) {
        Ok(party) => party,
        Err(_) => panic!("no test uses u16::MAX as party id"),
    }
}

fn golden_parties(golden: &Value) -> &[Value] {
    golden["key_generation"]["parties"]
        .as_array()
        .expect("the golden parties are a list")
}

/// Checks that `json` and `cbor_hex` decode to the same value and that this value encodes back to both.
fn assert_wire_encoding<T: Serialize + DeserializeOwned>(json: &Value, cbor_hex: &Value) {
    let from_cbor: T =
        ciborium::from_reader(from_hex(cbor_hex).as_slice()).expect("can decode golden CBOR");

    for decoded in [from_json::<T>(json), from_cbor] {
        assert_encodes_as(&decoded, json, cbor_hex);
    }
}

/// Checks that `bytes_hex` decodes to the commitments to the points of `json` and that they encode back to it.
fn assert_commitments_encoding(json: &Value, bytes_hex: &Value) {
    let commitments = Commitments::checked_from_bytes(&from_hex(bytes_hex), THRESHOLD, NUM_PARTIES)
        .expect("the golden commitments pass the check");

    assert_eq!(
        &to_hex(&commitments.to_bytes()),
        bytes_hex,
        "the encoding of the commitments must match golden"
    );
    assert_eq!(
        &commitments_json(&commitments),
        json,
        "the golden bytes must encode the golden points"
    );
}

fn assert_proof_encoding(json: &Value, bytes_hex: &Value) {
    let proof = Proof::from_bytes(&from_hex(bytes_hex)).expect("the golden proof decodes");
    let mut response = Vec::new();
    field_element::<Fr>(&json["s"])
        .serialize_compressed(&mut response)
        .expect("writing to a Vec cannot fail");

    assert_eq!(
        &to_hex(&proof.to_bytes()),
        bytes_hex,
        "the encoding of the proof must match golden"
    );
    assert_eq!(
        proof,
        from_json::<Proof>(json),
        "the golden bytes must encode the golden proof"
    );
    assert_eq!(
        from_hex(bytes_hex),
        [compressed(point(&json["r"])), response].concat(),
        "a proof is its nonce commitment, then its response"
    );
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

/// The points of `commitments`, read from their encoding with arkworks alone.
fn commitments_json(commitments: &Commitments<BabyJubJub>) -> Value {
    let points: Vec<Value> = commitments
        .to_bytes()
        .chunks(COMPRESSED_POINT_SIZE)
        .map(|encoded| {
            let point = EdwardsAffine::deserialize_compressed(encoded)
                .expect("a commitment is a compressed point");
            json!([point.x.to_string(), point.y.to_string()])
        })
        .collect();
    json!({ "constant_term": points[0], "shares": points[1..] })
}

/// The commitments to the points of `json`, which pass the check.
fn commitments_from_json(json: &Value) -> Commitments<BabyJubJub> {
    let shares = json["shares"].as_array().expect("the shares are a list");
    let bytes: Vec<u8> = std::iter::once(&json["constant_term"])
        .chain(shares)
        .flat_map(|json| compressed(point(json)))
        .collect();
    Commitments::checked_from_bytes(&bytes, THRESHOLD, NUM_PARTIES)
        .expect("the golden commitments pass the check")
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
