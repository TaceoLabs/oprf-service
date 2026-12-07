//! Pins the JSON and CBOR encoding of the node API messages against `golden/api.json`.
//!
//! Deployed clients and nodes depend on these bytes, so a golden value must never change.

use ark_babyjubjub::{EdwardsAffine, Fq};
use ark_serialize::{CanonicalDeserialize as _, CanonicalSerialize as _};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use taceo_oprf_types::{
    api::{DelegateOprfResponse, OprfRequest, OprfResponse},
    crypto::OprfPublicKey,
};

#[test]
fn api_messages_match_golden() {
    let golden = golden();
    assert_wire_encoding::<OprfRequest<String>>(&golden["oprf_request"]);
    assert_wire_encoding::<OprfResponse>(&golden["oprf_response"]);
    assert_wire_encoding::<DelegateOprfResponse>(&golden["delegate_oprf_response"]);
}

#[test]
fn blinded_query_is_decoded_and_validated() {
    let golden = golden();
    let json = &golden["oprf_request"]["json"];
    let [x, y] = [0, 1].map(|i| coordinate(&json["blinded_query"][i]));

    let request: OprfRequest<String> =
        serde_json::from_str(&json.to_string()).expect("can decode golden JSON");
    assert_eq!(
        EdwardsAffine::from(request.blinded_query),
        EdwardsAffine::new_unchecked(x, y)
    );

    let identity: OprfRequest<String> = assert_wire_encoding(&golden["oprf_request_identity"]);
    assert_eq!(
        EdwardsAffine::from(identity.blinded_query),
        EdwardsAffine::new_unchecked(Fq::from(0), Fq::from(1)),
        "identity must be decoded, the node rejects it later"
    );

    let mut outside_subgroup = json.clone();
    outside_subgroup["blinded_query"] = serde_json::json!([(-x).to_string(), (-y).to_string()]);
    assert!(
        serde_json::from_str::<OprfRequest<String>>(&outside_subgroup.to_string()).is_err(),
        "JSON point outside the subgroup must be rejected"
    );

    let mut compressed = Vec::new();
    EdwardsAffine::new_unchecked(-x, -y)
        .serialize_compressed(&mut compressed)
        .expect("can serialize");
    let mut cbor: ciborium::Value =
        ciborium::from_reader(from_hex(&golden["oprf_request"]["cbor"]).as_slice())
            .expect("golden CBOR is valid");
    cbor.as_map_mut()
        .expect("request is a map")
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("blinded_query"))
        .expect("request has a blinded_query field")
        .1 = ciborium::Value::Bytes(compressed);
    let mut bytes = Vec::new();
    ciborium::into_writer(&cbor, &mut bytes).expect("can encode as CBOR");
    assert!(
        ciborium::from_reader::<OprfRequest<String>, _>(bytes.as_slice()).is_err(),
        "CBOR point outside the subgroup must be rejected"
    );
}

#[test]
fn public_key_storage_encoding_matches_golden() {
    let golden = golden();
    let golden = &golden["oprf_public_key"];
    let public_key: OprfPublicKey =
        serde_json::from_str(&golden["json"].to_string()).expect("can decode golden JSON");

    let mut bytes = Vec::new();
    public_key
        .serialize_uncompressed(&mut bytes)
        .expect("can serialize");
    assert_eq!(to_hex(&bytes), golden["canonical"]);
    assert_eq!(
        OprfPublicKey::deserialize_uncompressed(bytes.as_slice()).expect("can decode"),
        public_key
    );
}

/// Checks that the `json` and `cbor` goldens decode to the same value and that this value encodes back to both.
fn assert_wire_encoding<T: Serialize + DeserializeOwned>(golden: &Value) -> T {
    let (json, cbor_hex) = (&golden["json"], &golden["cbor"]);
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
    from_cbor
}

fn coordinate(decimal: &Value) -> Fq {
    decimal
        .as_str()
        .expect("coordinate is a string")
        .parse()
        .expect("coordinate is a field element")
}

fn golden() -> Value {
    serde_json::from_str(include_str!("golden/api.json")).expect("golden file is JSON")
}

fn to_hex(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn from_hex(hex: &Value) -> Vec<u8> {
    hex::decode(hex.as_str().expect("golden bytes are a string")).expect("golden bytes are hex")
}
