//! Pins the `BabyJubJub` transcript, wire and storage bytes against `golden/babyjubjub.json`.
//!
//! Deployed clients, nodes and databases depend on these bytes, so a golden value must never change.

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::{AffineRepr as _, CurveGroup as _};
use ark_ff::{BigInteger as _, PrimeField as _, UniformRand as _};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use taceo_oprf_core::{
    babyjubjub::BabyJubJub,
    ciphersuite::Ciphersuite as _,
    ddlog_equality::shamir::{self as ddlog, DLogSessionShamir},
    keygen::{self, KeyGenPoly},
    oprf::{self, BlindedOprfResponse, BlindingFactor},
    shamir,
};
use uuid::Uuid;

const SEED: u64 = 42;
const NUM_PARTIES: u16 = 5;
const DEGREE: usize = 2;
const USED_PARTIES: [u16; DEGREE + 1] = [1, 3, 5];
const SESSION_ID: Uuid = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);

type DLogShareShamir = ddlog::DLogShareShamir<BabyJubJub>;
type PartialDLogCommitmentsShamir = ddlog::PartialDLogCommitmentsShamir<BabyJubJub>;
type DLogCommitmentsShamir = ddlog::DLogCommitmentsShamir<BabyJubJub>;
type DLogProofShareShamir = ddlog::DLogProofShareShamir<BabyJubJub>;

#[test]
fn threshold_run_matches_golden() {
    assert_eq!(
        threshold_run(),
        golden()["run"],
        "the seeded threshold run must reproduce the golden transcript"
    );
}

#[test]
fn wire_encoding_matches_golden() {
    let golden = golden();
    let (run, cbor) = (&golden["run"], &golden["cbor"]);
    assert_wire_encoding::<DLogShareShamir>(&run["shares"][0], &cbor["share"]);
    assert_wire_encoding::<PartialDLogCommitmentsShamir>(
        &run["partial_commitments"][0],
        &cbor["partial_commitments"],
    );
    assert_wire_encoding::<DLogCommitmentsShamir>(&run["commitments"], &cbor["commitments"]);
    assert_wire_encoding::<DLogProofShareShamir>(&run["proof_shares"][0], &cbor["proof_share"]);
}

#[test]
fn identity_point_is_decoded() {
    let golden = golden();
    let identity = &golden["identity"];
    assert_wire_encoding::<PartialDLogCommitmentsShamir>(
        &identity["partial_commitments"]["json"],
        &identity["partial_commitments"]["cbor"],
    );
    assert_wire_encoding::<DLogCommitmentsShamir>(
        &identity["commitments"]["json"],
        &identity["commitments"]["cbor"],
    );

    let from_json: DLogCommitmentsShamir =
        serde_json::from_value(identity["commitments"]["json"].clone())
            .expect("can decode identity from JSON");
    assert_eq!(
        from_json.blinded_response(),
        BabyJubJub::identity(),
        "JSON identity must decode to the identity"
    );
    let from_cbor: DLogCommitmentsShamir =
        ciborium::from_reader(from_hex(&identity["commitments"]["cbor"]).as_slice())
            .expect("can decode identity from CBOR");
    assert_eq!(
        from_cbor.blinded_response(),
        BabyJubJub::identity(),
        "CBOR identity must decode to the identity"
    );
}

#[test]
fn invalid_encodings_are_rejected() {
    let golden = golden();
    let commitments = &golden["run"]["commitments"];
    let [x, y] = [0, 1].map(|i| -coordinate(&commitments["c"][i]));

    for (c, reason) in [
        (
            json!([x.to_string(), y.to_string()]),
            "outside the subgroup",
        ),
        (json!(["1", "1"]), "off the curve"),
    ] {
        let mut json = commitments.clone();
        json["c"] = c;
        assert!(
            serde_json::from_str::<DLogCommitmentsShamir>(&json.to_string()).is_err(),
            "JSON point {reason} must be rejected"
        );
    }

    let mut outside_subgroup = Vec::new();
    EdwardsAffine::new_unchecked(x, y)
        .serialize_compressed(&mut outside_subgroup)
        .expect("can serialize");
    let mut cbor: ciborium::Value =
        ciborium::from_reader(from_hex(&golden["cbor"]["commitments"]).as_slice())
            .expect("golden CBOR is valid");
    cbor.as_map_mut()
        .expect("commitments are a map")
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("c"))
        .expect("commitments have a c field")
        .1 = ciborium::Value::Bytes(outside_subgroup);
    assert!(
        from_cbor_value::<DLogCommitmentsShamir>(&cbor).is_err(),
        "CBOR point outside the subgroup must be rejected"
    );

    assert!(
        serde_json::from_str::<DLogShareShamir>(&json!(Fr::MODULUS.to_string()).to_string())
            .is_err(),
        "JSON scalar must be reduced"
    );
    assert!(
        from_cbor_value::<DLogShareShamir>(&ciborium::Value::Bytes(Fr::MODULUS.to_bytes_le()))
            .is_err(),
        "CBOR scalar must be reduced"
    );
}

#[test]
fn canonical_serialization_matches_golden() {
    let golden = golden();
    let canonical = &golden["canonical"];

    let share: DLogShareShamir =
        serde_json::from_value(golden["run"]["shares"][0].clone()).expect("can decode share");
    assert_canonical_encoding(&share, &canonical["share"]);

    let poly = KeyGenPoly::new(&mut ChaCha20Rng::seed_from_u64(SEED), DEGREE);
    assert_canonical_encoding(&poly, &canonical["key_gen_poly"]);
}

#[test]
fn share_encryption_matches_golden() {
    let mut rng = ChaCha20Rng::seed_from_u64(SEED);
    let poly = KeyGenPoly::new(&mut rng, DEGREE);
    let [sender_secret, recipient_secret] = [(); 2].map(|()| Fr::rand(&mut rng));
    let [sender_public, recipient_public] =
        [sender_secret, recipient_secret].map(|sk| (EdwardsAffine::generator() * sk).into_affine());

    let encrypted = poly.gen_share(0, &sender_secret, recipient_public, &mut rng);
    let share = shamir::evaluate_poly(poly.coeffs(), Fr::from(1));
    assert_eq!(
        json!({
            "sender_pk": point_json(sender_public),
            "recipient_sk": recipient_secret.to_string(),
            "commitment": point_json(encrypted.commitment),
            "ciphertext": encrypted.ciphertext.to_string(),
            "nonce": encrypted.nonce.to_string(),
            "share": share.to_string(),
        }),
        golden()["share_encryption"],
        "the seeded share encryption must reproduce the golden values"
    );
    assert_eq!(
        keygen::decrypt_share(
            &recipient_secret,
            sender_public,
            encrypted.ciphertext,
            encrypted.nonce
        ),
        Some(share),
        "the golden ciphertext must decrypt to the golden share"
    );
}

/// Runs the two-round protocol with `USED_PARTIES` out of `NUM_PARTIES` and returns everything it produced.
fn threshold_run() -> Value {
    let mut rng = ChaCha20Rng::seed_from_u64(SEED);
    let poly = (0..=DEGREE).map(|_| Fr::rand(&mut rng)).collect::<Vec<_>>();
    let shares = (1..=NUM_PARTIES)
        .map(|id| DLogShareShamir::new(shamir::evaluate_poly(&poly, Fr::from(id))))
        .collect::<Vec<_>>();
    let public_key = BabyJubJub::generator() * poly[0];

    let query = Fq::from(42);
    let domain_separator = Fq::from_be_bytes_mod_order(b"OPRF");
    let blinding_factor = BlindingFactor::rand(&mut rng);
    let blinded_query = oprf::client::blind_query(&query, blinding_factor)
        .expect("can blind query")
        .blinded_query();

    let (sessions, partial_commitments): (Vec<_>, Vec<_>) = shares
        .iter()
        .map(|share| DLogSessionShamir::partial_commitments(blinded_query, share.clone(), &mut rng))
        .unzip();

    let commitments = DLogCommitmentsShamir::combine_commitments(
        &USED_PARTIES.map(|id| partial_commitments[usize::from(id) - 1].clone()),
        USED_PARTIES.to_vec(),
    );

    let proof_shares = (1..=NUM_PARTIES)
        .zip(sessions)
        .zip(&shares)
        .filter(|((id, _), _)| USED_PARTIES.contains(id))
        .map(|((id, session), share)| {
            session.challenge(
                SESSION_ID,
                share.clone(),
                public_key,
                commitments.clone(),
                shamir::single_lagrange_from_coeff::<BabyJubJub>(id, &USED_PARTIES),
            )
        })
        .collect::<Vec<_>>();

    let blinded_response = commitments.blinded_response();
    let proof =
        commitments
            .clone()
            .combine_proofs(SESSION_ID, &proof_shares, public_key, blinded_query);
    proof
        .verify(public_key, blinded_query, blinded_response)
        .expect("aggregated proof verifies");

    let output = oprf::client::finalize_query(
        &query,
        &BlindedOprfResponse::<BabyJubJub>::new(blinded_response),
        &blinding_factor.prepare(),
        &domain_separator,
    )
    .expect("can finalize query");

    json!({
        "public_key": point_json(public_key),
        "blinded_query": point_json(blinded_query),
        "shares": shares,
        "partial_commitments": partial_commitments,
        "commitments": commitments,
        "proof_shares": proof_shares,
        "proof": { "e": proof.e().to_string(), "s": proof.s().to_string() },
        "output": output.to_string(),
    })
}

/// Checks that `json` and `cbor_hex` decode to the same value and that this value encodes back to both.
fn assert_wire_encoding<T: Serialize + DeserializeOwned>(json: &Value, cbor_hex: &Value) {
    let from_json: T = serde_json::from_str(&json.to_string()).expect("can decode golden JSON");
    assert_eq!(
        &serde_json::to_value(&from_json).expect("can encode as JSON"),
        json,
        "JSON encoding must match golden"
    );

    let mut cbor = Vec::new();
    ciborium::into_writer(&from_json, &mut cbor).expect("can encode as CBOR");
    assert_eq!(&to_hex(&cbor), cbor_hex, "CBOR encoding must match golden");

    let from_cbor: T =
        ciborium::from_reader(from_hex(cbor_hex).as_slice()).expect("can decode golden CBOR");
    assert_eq!(
        &serde_json::to_value(&from_cbor).expect("can encode as JSON"),
        json,
        "CBOR must decode to the JSON golden"
    );
}

/// Checks the uncompressed `ark-serialize` encoding, which is what the store persists.
fn assert_canonical_encoding<T: CanonicalSerialize + CanonicalDeserialize>(
    value: &T,
    golden_hex: &Value,
) {
    let mut bytes = Vec::new();
    value
        .serialize_uncompressed(&mut bytes)
        .expect("can serialize");
    assert_eq!(
        &to_hex(&bytes),
        golden_hex,
        "canonical encoding must match golden"
    );

    let decoded =
        T::deserialize_uncompressed(from_hex(golden_hex).as_slice()).expect("can decode golden");
    let mut reencoded = Vec::new();
    decoded
        .serialize_uncompressed(&mut reencoded)
        .expect("can serialize");
    assert_eq!(bytes, reencoded, "golden must decode to the same value");
}

fn from_cbor_value<T: DeserializeOwned>(
    value: &ciborium::Value,
) -> Result<T, impl std::fmt::Debug> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("can encode as CBOR");
    ciborium::from_reader::<T, _>(bytes.as_slice())
}

fn point_json(point: impl Into<EdwardsAffine>) -> Value {
    let point = point.into();
    json!([point.x.to_string(), point.y.to_string()])
}

fn coordinate(decimal: &Value) -> Fq {
    decimal
        .as_str()
        .expect("coordinate is a string")
        .parse()
        .expect("coordinate is a field element")
}

fn golden() -> Value {
    serde_json::from_str(include_str!("golden/babyjubjub.json")).expect("golden file is JSON")
}

fn to_hex(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn from_hex(hex: &Value) -> Vec<u8> {
    hex::decode(hex.as_str().expect("golden bytes are a string")).expect("golden bytes are hex")
}
