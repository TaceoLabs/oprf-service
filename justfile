[private]
default:
    @just --justfile {{ justfile() }} --list --list-heading $'Project commands:\n'

[private]
[working-directory('logs/setup')]
load-key-registry:
    grep -oP 'OprfKeyRegistry proxy deployed to: \K0x[a-fA-F0-9]+' deploy_oprf_key_registry.log

[group('build')]
[working-directory('contracts')]
export-contract-abi:
    forge build --silent
    # keep only what `sol!` and the anvil deploy helpers need; drops metadata with machine-local remapping paths
    jq '{abi, bytecode, deployedBytecode}' out/VerifierKeyGen13.sol/Verifier.json > ../oprf/contracts/Verifier.13.json
    jq '{abi, bytecode, deployedBytecode}' out/VerifierKeyGen25.sol/Verifier.json > ../oprf/contracts/Verifier.25.json
    jq '{abi, bytecode, deployedBytecode}' out/BabyJubJub.sol/BabyJubJub.json > ../oprf/contracts/BabyJubJub.json
    jq '{abi, bytecode, deployedBytecode}' out/OprfKeyRegistryV2.sol/OprfKeyRegistryV2.json > ../oprf/contracts/OprfKeyRegistryV2.json
    jq '{abi, bytecode, deployedBytecode}' out/ERC1967Proxy.sol/ERC1967Proxy.json > ../oprf/contracts/ERC1967Proxy.json
    jq -r '.bytecode.object' out/UnreleasedOprfKeyRegistryV3.sol/UnreleasedOprfKeyRegistryV3.json > ../oprf/contracts/OprfKeyRegistryV3.hex

[group('test')]
rust-tests:
    cargo test --release --workspace --all-features

[group('test')]
contract-tests:
    cd contracts && forge test

[group('test')]
e2e-test:
    @bash scripts/run-setup.sh e2e-test || { echo -e "\033[1;41m===== TEST FAILED =====\033[0m" ; exit 1; }

[group('test')]
backfill-monkey-test:
    @bash scripts/run-backfill-monkey-test.sh || { echo -e "\033[1;41m===== BACKFILL MONKEY TEST FAILED =====\033[0m" ; exit 1; }

[group('test')]
storage-upgrade-test:
    @bash scripts/run-storage-upgrade-test.sh || { echo -e "\033[1;41m===== STORAGE UPGRADE TEST FAILED =====\033[0m" ; exit 1; }

[group('test')]
all-tests: rust-tests contract-tests e2e-test backfill-monkey-test storage-upgrade-test

[group('test')]
generate-contract-kats:
    cargo run --bin generate-test-transcript --features="generate-test-transcript" -- --key-gen-zkey-path artifacts/OPRFKeyGen.13.arks.zkey --key-gen-witness-graph-path artifacts/OPRFKeyGenGraph.13.bin --output contracts/test/Contributions.t.sol
    cd contracts && forge fmt

[group('local-setup')]
run-setup:
    @bash scripts/run-setup.sh sleep

[group('local-setup')]
run-setup-dd:
    @DATADOG_ENABLE=1 bash scripts/run-setup.sh sleep

[group('local-setup')]
backfill-monkey-test-dd:
    @DATADOG_ENABLE=1 bash scripts/run-backfill-monkey-test.sh

[group('ci')]
check-pr: lint cargo-deny all-tests

[group('ci')]
cargo-deny:
    cargo deny check

[group('ci')]
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --tests --examples --benches --bins -q -- -D warnings
    cargo clippy -p taceo-oprf-client --target wasm32-unknown-unknown -q -- -D warnings
    cargo clippy --workspace --tests --examples --benches --bins -q --all-features -- -D warnings
    RUSTDOCFLAGS='-D warnings' cargo doc --workspace -q --no-deps --document-private-items --all-features
    cd contracts && forge fmt
    just lint-subcrate oprf
    just lint-subcrate oprf-client
    just lint-subcrate oprf-core
    just lint-subcrate oprf-dev-client
    just lint-subcrate oprf-key-gen
    just lint-subcrate oprf-key-gen-v2
    just lint-subcrate oprf-service
    just lint-subcrate oprf-test
    just lint-subcrate oprf-types

[group('ci')]
lint-subcrate SUBCRATE:
    cd {{ SUBCRATE }} && cargo clippy --tests --examples --benches --bins -q --all-features -- -D warnings

[group('dev-client')]
run-dev-client *args:
    RUST_LOG="taceo=trace,dev_client_example=trace,warn" OPRF_DEV_CLIENT_OPRF_KEY_REGISTRY_CONTRACT=$(just load-key-registry) cargo run --release --example dev-client-example {{ args }}
