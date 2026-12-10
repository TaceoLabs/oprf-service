use digest::{
    OutputSizeUser,
    core_api::BlockSizeUser,
    typenum::{IsLess, IsLessOrEqual, U256},
};
use rand::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use uuid::Uuid;
use voprf::{EvaluationElement, Proof, VoprfClient, VoprfServer};

use super::*;
use crate::{
    ddlog_equality::shamir::{
        DLogCommitmentsShamir, DLogProofShareShamir, DLogSessionShamir, DLogShareShamir,
    },
    dlog_equality::DLogEqualityProof,
    oprf::{self, BlindedOprfResponse, BlindingFactor},
    shamir,
};

/// A VOPRF test vector of RFC 9497, Appendix A.
struct Vector {
    input: &'static str,
    blind: &'static str,
    blinded_element: &'static str,
    evaluation_element: &'static str,
    proof: &'static str,
    proof_random_scalar: &'static str,
    output: &'static str,
}

#[test]
fn ristretto255_matches_rfc_vectors() {
    // RFC 9497, A.1.2, A.1.2.1 and A.1.2.2
    assert_rfc_vectors::<Ristretto255Sha512>(
        "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
        "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
        &[
            Vector {
                input: "00",
                blind: "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                blinded_element: "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
                evaluation_element: "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
                proof: "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
                proof_random_scalar: "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                output: "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
            },
            Vector {
                input: "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                blind: "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                blinded_element: "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
                evaluation_element: "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
                proof: "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
                proof_random_scalar: "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                output: "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
            },
        ],
    );
}

#[test]
fn p384_matches_rfc_vectors() {
    // RFC 9497, A.4.2, A.4.2.1 and A.4.2.2
    assert_rfc_vectors::<P384Sha384>(
        "051646b9e6e7a71ae27c1e1d0b87b4381db6d3595eeeb1adb41579adbf992f4278f9016eafc944edaa2b43183581779d",
        "031d689686c611991b55f1a1d8f4305ccd6cb719446f660a30db61b7aa87b46acf59b7c0d4a9077b3da21c25dd482229a0",
        &[
            Vector {
                input: "00",
                blind: "504650f53df8f16f6861633388936ea23338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
                blinded_element: "02d338c05cbecb82de13d6700f09cb61190543a7b7e2c6cd4fca56887e564ea82653b27fdad383995ea6d02cf26d0e24d9",
                evaluation_element: "02a7bba589b3e8672aa19e8fd258de2e6aae20101c8d761246de97a6b5ee9cf105febce4327a326255a3c604f63f600ef6",
                proof: "bfc6cf3859127f5fe25548859856d6b7fa1c7459f0ba5712a806fc091a3000c42d8ba34ff45f32a52e40533efd2a03bc87f3bf4f9f58028297ccb9ccb18ae7182bcd1ef239df77e3be65ef147f3acf8bc9cbfc5524b702263414f043e3b7ca2e",
                proof_random_scalar: "803d955f0e073a04aa5d92b3fb739f56f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
                output: "3333230886b562ffb8329a8be08fea8025755372817ec969d114d1203d026b4a622beab60220bf19078bca35a529b35c",
            },
            Vector {
                input: "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                blind: "504650f53df8f16f6861633388936ea23338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364",
                blinded_element: "02f27469e059886f221be5f2cca03d2bdc61e55221721c3b3e56fc012e36d31ae5f8dc058109591556a6dbd3a8c69c433b",
                evaluation_element: "03f16f903947035400e96b7f531a38d4a07ac89a80f89d86a1bf089c525a92c7f4733729ca30c56ce78b1ab4f7d92db8b4",
                proof: "d005d6daaad7571414c1e0c75f7e57f2113ca9f4604e84bc90f9be52da896fff3bee496dcde2a578ae9df315032585f801fb21c6080ac05672b291e575a40295b306d967717b28e08fcc8ad1cab47845d16af73b3e643ddcc191208e71c64630",
                proof_random_scalar: "803d955f0e073a04aa5d92b3fb739f56f9db001266677f62c095021db018cd8cbb55941d4073698ce45c405d1348b7b1",
                output: "b91c70ea3d4d62ba922eb8a7d03809a441e1c3c7af915cbc2226f485213e895942cd0f8580e6d99f82221e66c40d274f",
            },
        ],
    );
}

#[test]
fn ristretto255_threshold_run_is_accepted_by_voprf() {
    assert_threshold_run_is_accepted_by_voprf::<Ristretto255Sha512, voprf::Ristretto255>(
        "0ad0a174be9ef7778400ee72b0d87635d63143dc5b9e7d4cffe8de6df1d58402514d9f7843356cc81573baadce520463984768872c72a946d2453c0d5c46320d",
    );
}

#[test]
fn p384_threshold_run_is_accepted_by_voprf() {
    assert_threshold_run_is_accepted_by_voprf::<P384Sha384, p384::NistP384>(
        "3185454cc828a43be034f459219fcc13177a5f5a161bf6ae63be2a9e4e1734770b67949d23a8612d06cd9a079b72210e3fa3c07e72f7628489d8cbf27eb1ea9b79d9c49abbb131119b08f171727b09237f65c303747baad8cf5600165a7da129",
    );
}

#[test]
fn ristretto255_decoding_is_strict() {
    assert_decoding_is_strict::<Ristretto255Sha512>();
}

#[test]
fn p384_decoding_is_strict() {
    assert_decoding_is_strict::<P384Sha384>();
    assert!(
        decode_scalar::<P384Sha384>(&[1; 47]).is_none(),
        "short scalar must be rejected"
    );
    let uncompressed = {
        use p384::elliptic_curve::sec1::ToEncodedPoint as _;
        P384Sha384::generator().point().to_encoded_point(false)
    };
    let mut compact = P384Sha384::generator().to_bytes().to_vec();
    compact[0] = 0x05;
    assert!(
        <p384::NistP384 as Group>::deserialize_elem(&compact).is_ok(),
        "voprf accepts compact points"
    );
    assert!(
        decode_element::<P384Sha384>(&compact).is_none(),
        "compact element must be rejected"
    );
    assert!(
        <p384::NistP384 as Group>::deserialize_elem(uncompressed.as_bytes()).is_ok(),
        "voprf accepts uncompressed points"
    );
    assert!(
        decode_element::<P384Sha384>(uncompressed.as_bytes()).is_none(),
        "uncompressed element must be rejected"
    );
    assert!(
        decode_element::<P384Sha384>(&[0]).is_none(),
        "SEC1 identity must be rejected"
    );
}

#[test]
fn oversized_input_is_rejected() {
    fn assert_rejected<S: Suite>() {
        let input = vec![0; usize::from(u16::MAX) + 1];
        assert!(
            S::hash_to_group(&input).is_none(),
            "hash_to_group must reject the input"
        );
        assert!(
            S::finalize(&(), &input, &S::generator()).is_none(),
            "finalize must reject the input"
        );
        S::hash_to_group(&input[1..]).expect("the longest input is accepted");
    }
    assert_rejected::<Ristretto255Sha512>();
    assert_rejected::<P384Sha384>();
}

fn assert_rfc_vectors<S: Suite>(secret_key: &str, public_key: &str, vectors: &[Vector]) {
    let key = scalar::<S>(secret_key);
    let pk = S::generator() * key;
    assert_eq!(element_hex::<S>(pk), public_key, "public key must match");

    for vector in vectors {
        let input = hex::decode(vector.input).expect("input is hex");
        let blind =
            BlindingFactor::<S>::from_scalar(scalar::<S>(vector.blind)).expect("blind is not zero");

        let blinded = oprf::client::blind_query(input.as_slice(), blind)
            .expect("can blind input")
            .blinded_query();
        assert_eq!(
            element_hex::<S>(blinded),
            vector.blinded_element,
            "blinded element must match"
        );

        let evaluated = blinded * key;
        assert_eq!(
            element_hex::<S>(evaluated),
            vector.evaluation_element,
            "evaluation element must match"
        );

        let nonce = scalar::<S>(vector.proof_random_scalar);
        let proof = DLogEqualityProof::<S>::proof_with_nonce(blinded, key, nonce);
        assert_eq!(proof_hex(&proof), vector.proof, "proof must match");
        proof
            .verify(pk, blinded, evaluated)
            .expect("RFC proof verifies");

        let output = oprf::client::finalize_query(
            input.as_slice(),
            &BlindedOprfResponse::<S>::new(evaluated),
            &blind.prepare(),
            &(),
        )
        .expect("can finalize");
        assert_eq!(hex::encode(output), vector.output, "output must match");
    }
}

#[test]
fn debug_output_is_independent_of_the_representation() {
    fn assert_independent<S: Suite>() {
        let generator = S::generator();
        let doubled = format!("{:?}", generator + generator);
        assert_eq!(doubled, format!("{:?}", generator * 2.into()));
        assert_eq!(
            doubled,
            format!("Element({})", element_hex(generator + generator))
        );
    }
    assert_independent::<Ristretto255Sha512>();
    assert_independent::<P384Sha384>();
}

#[test]
fn zero_has_no_inverse() {
    assert_eq!(Ristretto255Sha512::invert_scalar(0_u64.into()), None);
    assert_eq!(P384Sha384::invert_scalar(0_u64.into()), None);
}

/// A `voprf` client blinds, a 3-of-5 threshold run of this crate answers, and the `voprf` client verifies and finalizes.
///
/// The run is seeded and its proof pinned, as only that detects a change of the nonce binder.
fn assert_threshold_run_is_accepted_by_voprf<S, V>(expected_proof: &str)
where
    S: Suite,
    V: voprf::CipherSuite<Group = S::Group>,
    <V::Hash as OutputSizeUser>::OutputSize:
        IsLess<U256> + IsLessOrEqual<<V::Hash as BlockSizeUser>::BlockSize>,
{
    const NUM_PARTIES: u16 = 5;
    const DEGREE: usize = 2;
    const USED_PARTIES: [u16; DEGREE + 1] = [2, 3, 5];

    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let input = b"interop";
    let session_id = Uuid::from_u128(42);

    let poly = (0..=DEGREE)
        .map(|_| S::random_scalar(&mut rng))
        .collect::<Vec<_>>();
    let share_of = |id: u16| shamir::evaluate_poly(&poly, S::scalar_from_u64(id.into()));
    let lagrange = shamir::lagrange_from_coeff::<S>(&USED_PARTIES);
    let key = shamir::reconstruct(&USED_PARTIES.map(share_of), &lagrange);
    let public_key = S::generator() * key;

    let client = VoprfClient::<V>::blind(input, &mut rng).expect("voprf can blind");
    let blinded =
        decode_element::<S>(&client.message.serialize()).expect("can decode blinded element");

    let (sessions, partial_commitments): (Vec<_>, Vec<_>) = (1..=NUM_PARTIES)
        .filter(|id| USED_PARTIES.contains(id))
        .map(|id| {
            DLogSessionShamir::<S>::partial_commitments(
                blinded,
                DLogShareShamir::new(share_of(id)),
                &mut rng,
            )
        })
        .unzip();
    let commitments =
        DLogCommitmentsShamir::combine_commitments(&partial_commitments, USED_PARTIES.to_vec());
    let proof_shares = sessions
        .into_iter()
        .zip(USED_PARTIES)
        .zip(lagrange)
        .map(|((session, id), lagrange)| {
            let proof_share = session.challenge(
                session_id,
                DLogShareShamir::new(share_of(id)),
                public_key,
                commitments.clone(),
                lagrange,
            );
            let mut cbor = Vec::new();
            ciborium::into_writer(&proof_share, &mut cbor).expect("can encode as CBOR");
            let from_cbor: DLogProofShareShamir<S> =
                ciborium::from_reader(cbor.as_slice()).expect("can decode CBOR");
            let json = serde_json::to_string(&from_cbor).expect("can encode as JSON");
            serde_json::from_str(&json).expect("can decode JSON")
        })
        .collect::<Vec<_>>();
    let evaluated = commitments.blinded_response();
    let proof = commitments.combine_proofs(session_id, &proof_shares, public_key, blinded);
    assert_eq!(proof_hex(&proof), expected_proof, "proof must match");

    let evaluation = EvaluationElement::<V>::deserialize(&evaluated.to_bytes())
        .expect("voprf can decode evaluated element");
    let proof = Proof::<V>::deserialize(&hex::decode(proof_hex(&proof)).expect("proof is hex"))
        .expect("voprf can decode proof");
    let output = client
        .state
        .finalize(input, &evaluation, &proof, public_key.point())
        .expect("voprf accepts the threshold evaluation and proof");

    let expected = VoprfServer::<V>::new_with_key(&S::Group::serialize_scalar(key))
        .expect("voprf can decode key")
        .evaluate(input)
        .expect("voprf can evaluate");
    assert_eq!(
        output, expected,
        "output must match a single-server evaluation"
    );
}

/// The identity is rejected by the decoder, but encoding and hashing it must not panic: the protocol code can reach both with it.
fn assert_decoding_is_strict<S: Suite>() {
    let identity = S::identity();
    let generator = S::generator();

    let encoded_identity = S::element_transcript_bytes(&identity);
    assert!(
        decode_element::<S>(encoded_identity.as_ref()).is_none(),
        "identity must be rejected"
    );
    S::dleq_challenge(&DleqTranscript {
        public_key: identity,
        blinded: identity,
        evaluated: identity,
        r1: identity,
        r2: identity,
    });

    let with_identity = DLogCommitmentsShamir::<S>::new(
        identity,
        generator,
        generator,
        generator,
        generator,
        vec![1],
    );
    let json = serde_json::to_string(&with_identity).expect("can encode the identity");
    assert!(
        serde_json::from_str::<DLogCommitmentsShamir<S>>(&json).is_err(),
        "encoded identity must be rejected"
    );

    let valid = DLogCommitmentsShamir::<S>::new(
        generator,
        generator,
        generator,
        generator,
        generator,
        vec![1],
    );
    let json = serde_json::to_string(&valid).expect("can encode as JSON");
    let from_json: DLogCommitmentsShamir<S> = serde_json::from_str(&json).expect("can decode JSON");
    let mut cbor = Vec::new();
    ciborium::into_writer(&valid, &mut cbor).expect("can encode as CBOR");
    let from_cbor: DLogCommitmentsShamir<S> =
        ciborium::from_reader(cbor.as_slice()).expect("can decode CBOR");
    for decoded in [from_json, from_cbor] {
        assert_eq!(
            decoded.blinded_response(),
            generator,
            "element must survive the round trip"
        );
    }

    let zero = S::scalar_from_u64(0);
    let encoded_zero = S::Group::serialize_scalar(zero);
    assert_eq!(
        decode_scalar::<S>(&encoded_zero),
        Some(zero),
        "zero is a valid scalar"
    );
    assert!(
        decode_scalar::<S>(&vec![0xff; encoded_zero.len()]).is_none(),
        "unreduced scalar must be rejected"
    );
    assert!(
        decode_element::<S>(&vec![0xff; encoded_identity.as_ref().len()]).is_none(),
        "invalid element must be rejected"
    );
}

fn scalar<S: Suite>(hex: &str) -> Scalar<S> {
    decode_scalar::<S>(&hex::decode(hex).expect("scalar is hex")).expect("scalar is valid")
}

fn element_hex<S: Suite>(element: Element<S>) -> String {
    hex::encode(element.to_bytes())
}

/// The proof encoding of the RFC, `c ‖ s`.
fn proof_hex<S: Suite>(proof: &DLogEqualityProof<S>) -> String {
    [proof.e(), proof.s()]
        .map(|scalar| hex::encode(S::Group::serialize_scalar(scalar)))
        .concat()
}
