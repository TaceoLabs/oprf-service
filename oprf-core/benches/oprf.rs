//! Benchmarks of the OPRF protocol and its proofs.

use ark_bn254::Bn254;
use ark_ff::{AdditiveGroup, UniformRand};
use ark_groth16::{Groth16, Proof};
use ark_serialize::CanonicalDeserialize;
use circom_types::groth16::{Proof as Groth16Proof, PublicInput};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use rand::seq::IteratorRandom;
use taceo_oprf_core::{
    babyjubjub::{BabyJubJub, Point},
    ciphersuite::Ciphersuite as _,
    ddlog_equality::shamir as ddlog,
    oprf::{self, server},
    shamir,
};
use uuid::Uuid;

type DLogShareShamir = ddlog::DLogShareShamir<BabyJubJub>;
type DLogSessionShamir = ddlog::DLogSessionShamir<BabyJubJub>;
type DLogCommitmentsShamir = ddlog::DLogCommitmentsShamir<BabyJubJub>;
type BlindingFactor = oprf::BlindingFactor<BabyJubJub>;
type OprfKey = server::OprfKey<BabyJubJub>;
type OprfServer = server::OprfServer<BabyJubJub>;

const VK_BYTES: &[u8] = include_bytes!("vk.bin");
const PROOF_JSON: &str = include_str!("proof.json");
const PUBLIC_JSON: &str = include_str!("public.json");

fn groth16_proof() -> Groth16Proof<Bn254> {
    serde_json::from_str(PROOF_JSON).expect("works")
}

fn groth16_public() -> Vec<ark_bn254::Fr> {
    serde_json::from_str::<PublicInput<ark_bn254::Fr>>(PUBLIC_JSON)
        .expect("works")
        .0
}

fn vk() -> ark_groth16::PreparedVerifyingKey<Bn254> {
    ark_groth16::PreparedVerifyingKey::<Bn254>::deserialize_compressed(VK_BYTES).expect("works")
}

fn oprf_bench(c: &mut Criterion) {
    c.bench_function("OPRF Client Query", |b| {
        let rng = &mut rand::thread_rng();
        let query = ark_babyjubjub::Fq::rand(rng);
        let blinding_factor = BlindingFactor::rand(rng);

        b.iter(|| oprf::client::blind_query(&query, blinding_factor));
    });

    c.bench_function("OPRF Client Proof Verify", |b| {
        let proof = Proof::<Bn254>::from(groth16_proof());
        let public = groth16_public();
        let vk = vk();

        b.iter(|| std::hint::black_box(Groth16::<Bn254>::verify_proof(&vk, &proof, &public)));
    });

    c.bench_function("OPRF/Server/Response", |b| {
        let rng = &mut rand::thread_rng();
        let key = OprfKey::random(rng);
        let server = OprfServer::new(key);

        b.iter_batched(
            || {
                let blinding_factor = BlindingFactor::rand(rng);
                let q = ark_babyjubjub::Fq::rand(rng);
                oprf::client::blind_query(&q, blinding_factor).expect("can blind query")
            },
            |query| server.answer_query(&query),
            BatchSize::SmallInput,
        );
    });

    c.bench_function("OPRF/Server/ResponseWithProof", |b| {
        let rng = &mut rand::thread_rng();
        let key = OprfKey::random(rng);
        let server = OprfServer::new(key);
        let blinding_factor = BlindingFactor::rand(rng);
        let q = ark_babyjubjub::Fq::rand(rng);
        let query = oprf::client::blind_query(&q, blinding_factor).expect("can blind query");

        b.iter(|| server.answer_query_with_proof(&query));
    });

    c.bench_function("OPRF/Client/Finalize", |b| {
        let rng = &mut rand::thread_rng();
        let key = OprfKey::random(rng);
        let server = OprfServer::new(key);

        b.iter_batched(
            || {
                let blinding_factor = BlindingFactor::rand(rng);
                let q = ark_babyjubjub::Fq::rand(rng);
                let query =
                    oprf::client::blind_query(&q, blinding_factor).expect("can blind query");
                let blinding = blinding_factor.prepare();
                let response = server.answer_query(&query);
                (q, response, blinding)
            },
            |(q, response, blinding)| {
                oprf::client::finalize_query(&q, &response, &blinding, &ark_babyjubjub::Fq::ZERO)
            },
            BatchSize::SmallInput,
        );
    });
    c.bench_function("OPRF/Client/FinalizeWithProofVerify", |b| {
        let rng = &mut rand::thread_rng();
        let key = OprfKey::random(rng);
        let pk = key.public_key();
        let server = OprfServer::new(key);

        b.iter_batched(
            || {
                let blinding_factor = BlindingFactor::rand(rng);
                let q = ark_babyjubjub::Fq::rand(rng);
                let query =
                    oprf::client::blind_query(&q, blinding_factor).expect("can blind query");
                let blinding = blinding_factor.prepare();
                let (response, proof) = server.answer_query_with_proof(&query);
                (q, response, proof, blinding)
            },
            |(q, response, proof, blinding)| {
                oprf::client::finalize_query_and_verify_proof(
                    pk,
                    &q,
                    &response,
                    &proof,
                    &blinding,
                    &ark_babyjubjub::Fq::ZERO,
                )
            },
            BatchSize::SmallInput,
        );
    });
}
fn ddlog_bench(c: &mut Criterion) {
    c.bench_function("DDLOG/Server/Phase1", |b| {
        let rng = &mut rand::thread_rng();
        let x = ark_babyjubjub::Fr::rand(rng);
        let point = random_point(rng);

        b.iter(|| DLogSessionShamir::partial_commitments(point, DLogShareShamir::new(x), rng));
    });
    c.bench_function("DDLOG/Server/Phase2Shamir", |b| {
        let rng = &mut rand::thread_rng();
        let x = ark_babyjubjub::Fr::rand(rng);
        let point = random_point(rng);
        let pk = BabyJubJub::generator() * x;

        let session_id = Uuid::new_v4();
        let participating_parties = vec![1, 2, 3];

        b.iter_batched(
            || {
                let (session, comm) =
                    DLogSessionShamir::partial_commitments(point, DLogShareShamir::new(x), rng);
                let challenge = DLogCommitmentsShamir::combine_commitments(
                    &[comm.clone(), comm.clone(), comm],
                    vec![1, 2, 3],
                );
                (session, challenge)
            },
            |(session, challenge)| {
                let lagrange =
                    shamir::single_lagrange_from_coeff::<BabyJubJub>(1, &participating_parties);
                session.challenge(session_id, DLogShareShamir::new(x), pk, challenge, lagrange)
            },
            BatchSize::SmallInput,
        );
    });
    for set_size in [3, 5, 7, 10, 20, 30] {
        c.bench_function(&format!("DDLOG/Client/Phase1Shamir (t={set_size})"), |b| {
            let rng = &mut rand::thread_rng();
            let x = ark_babyjubjub::Fr::rand(rng);
            let point = random_point(rng);

            b.iter_batched(
                || {
                    let (_session, comm) =
                        DLogSessionShamir::partial_commitments(point, DLogShareShamir::new(x), rng);
                    let party_count =
                        u16::try_from(set_size * 2).expect("benchmark set fits in u16");
                    let used_parties = (1..=party_count).choose_multiple(rng, set_size);
                    (vec![comm; set_size], used_parties)
                },
                |(commitments, used_parties)| {
                    DLogCommitmentsShamir::combine_commitments(&commitments, used_parties)
                },
                BatchSize::SmallInput,
            );
        });
    }
}

fn random_point(rng: &mut impl rand::Rng) -> Point {
    BabyJubJub::generator() * ark_babyjubjub::Fr::rand(rng)
}

criterion_group!(benches, oprf_bench, ddlog_bench);

criterion_main!(benches);
