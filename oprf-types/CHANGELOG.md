# Changelog

## [Unreleased]

## [0.17.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.16.4...taceo-oprf-types-v0.17.0)

### ⛰️ Features


- *(types)* Add the EIP-712 domain of OprfKeyRegistryV3 - ([7f87741](https://github.com/TaceoLabs/oprf-service/commit/7f8774119513e3f6b5065f9d981e1048022c7fd4))
- *(types)* Add the sessions to IOprfKeyRegistryV3 - ([6b63c84](https://github.com/TaceoLabs/oprf-service/commit/6b63c84595089db55dcdff3760b126d27fbb7abc))
- *(types)* Derive the ERC165 id of IOprfKeyRegistryV3 - ([7b7b9d9](https://github.com/TaceoLabs/oprf-service/commit/7b7b9d96e1cda2956fabdc5304a0d319be35f517))
- *(types)* Add the peers and the threshold to IOprfKeyRegistryV3 - ([87bdbe7](https://github.com/TaceoLabs/oprf-service/commit/87bdbe76cc69948b503da6709214f8b62d3f6d25))
- *(types)* Add the OprfKeyRegistryV3 interface - ([23cccfc](https://github.com/TaceoLabs/oprf-service/commit/23cccfc8b09f5aecda50fb1758bbf23c4bdd8be3))
- *(types)* [**breaking**] Instantiate the core types with the Curve alias - ([44de433](https://github.com/TaceoLabs/oprf-service/commit/44de43390065fc861616698813cab61d026bc06f))

### 🚜 Refactor


- *(core,types)* Move PartyId into oprf-core - ([871bdc9](https://github.com/TaceoLabs/oprf-service/commit/871bdc9ad3803ee1a2a874622cac2fb93b645867))
- *(types,service)* [**breaking**] Let OprfKeyMaterial hold the validated public key - ([f80a8da](https://github.com/TaceoLabs/oprf-service/commit/f80a8dae7b15bb38b3937cab9d319610175f0604))
- Move type declarations above impls - ([c559d59](https://github.com/TaceoLabs/oprf-service/commit/c559d593048052dc58b78b5b89abf85a1b0192d2))
- Deny missing_docs through the workspace lints - ([f4a49f8](https://github.com/TaceoLabs/oprf-service/commit/f4a49f82df293e1f853206184e4821da0e22e777))

### 🏗️ Build


- Pin min requiered version for PartyId move - ([1a13e54](https://github.com/TaceoLabs/oprf-service/commit/1a13e546cf78de2f0f44983d2f44cd8bf8a208c7))

### 📚 Documentation


- Mention the ciphersuite abstraction - ([edf3c85](https://github.com/TaceoLabs/oprf-service/commit/edf3c85be6ba80beb2c460b8b2b1ce0ad5b07301))

### 🧪 Testing


- *(types)* Take the API golden values from the core run - ([f7fb5ff](https://github.com/TaceoLabs/oprf-service/commit/f7fb5ffbb27291e5076c7f6475842e3ab38811fd))
- *(types)* Pin JSON and CBOR encoding of the node API messages - ([860f05d](https://github.com/TaceoLabs/oprf-service/commit/860f05d44667eb3738d8a9fe4c50a08849ac877b))

### ⚙️ Miscellaneous Tasks


- *(key-gen-v2)* Wire the crate into lint, release-plz and README - ([0b4834f](https://github.com/TaceoLabs/oprf-service/commit/0b4834f9dea84dc8f013f41fb57585b4860daa7c))
- Install the contract dependencies with soldeer - ([7ebd096](https://github.com/TaceoLabs/oprf-service/commit/7ebd0966034ca1973a16de92f88d20c46513fb75))


## [0.16.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.16.3...taceo-oprf-types-v0.16.4)

### 🚜 Refactor


- Deny clippy::missing_const_for_fn - ([dfec2b8](https://github.com/TaceoLabs/oprf-service/commit/dfec2b891a07e0a5ce6203179504596aafb7a890))


## [0.16.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.16.2...taceo-oprf-types-v0.16.3)

### 🐛 Bug Fixes


- *(types)* Fully qualify SecretGenCiphertext in sol! library struct - ([16646e4](https://github.com/TaceoLabs/oprf-service/commit/16646e4e5d11e60110141c97965a049ebdec38e5))


## [0.16.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.16.1...taceo-oprf-types-v0.16.2)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.16.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.16.0...taceo-oprf-types-v0.16.1)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.16.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.15.1...taceo-oprf-types-v0.16.0)

### 🚜 Refactor


- *(types)* [**breaking**] Use inline sol macro over .json file - ([d4fcb1f](https://github.com/TaceoLabs/oprf-service/commit/d4fcb1f4db02c21276805350aaf9f8e3589e2e8a))


## [0.15.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.15.0...taceo-oprf-types-v0.15.1)

### ⛰️ Features


- *(types)* Add delegate response type - ([0940ec2](https://github.com/TaceoLabs/oprf-service/commit/0940ec224ac399432a5deb5211d1c00999a35736))

### 🧪 Testing


- Cleanup tests in test-crate - ([e41831b](https://github.com/TaceoLabs/oprf-service/commit/e41831b3a511344dfbf715a5b14be145c747995c))

### ⚙️ Miscellaneous Tasks


- *(clippy)* Moved clippy lints to Cargo.toml ([#704](https://github.com/TaceoLabs/oprf-service/pull/704)) - ([f72f802](https://github.com/TaceoLabs/oprf-service/commit/f72f802bfa5948d58050b553d422aa7aadbdbb27))
- *(types)* Update contract abi - ([25d3681](https://github.com/TaceoLabs/oprf-service/commit/25d3681c076d889bf2f8cb58e6a71cc14ad49454))


## [0.15.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.14.0...taceo-oprf-types-v0.15.0)

### 🚜 Refactor


- *(types)* [**breaking**] Drop alloy and use address as String - ([e17f822](https://github.com/TaceoLabs/oprf-service/commit/e17f8227835176fabb3e37b00174d3ba85d44bad))

### 🏗️ Build


- *(deps)* Add transitve deps for umbrella - ([92b4e4f](https://github.com/TaceoLabs/oprf-service/commit/92b4e4fe00ed25b08d34c8c855d42b7fcacf8ec4))


## [0.14.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.13.1...taceo-oprf-types-v0.14.0)

### ⛰️ Features


- *(types)* Added node information to types - ([49cf68f](https://github.com/TaceoLabs/oprf-service/commit/49cf68f1ddcd0c2c1a36f43d7425dc0553c01634))

### 🚜 Refactor


- *(node)* [**breaking**] Remove key-event-watcher and on-chain completly - ([c065386](https://github.com/TaceoLabs/oprf-service/commit/c0653869d669906cf8f8e233ccd55c70c3be58f1))
- *(service)* [**breaking**] Cleanup imports and re-exports - ([58f7eff](https://github.com/TaceoLabs/oprf-service/commit/58f7effdd3f13459aebb53297366782b8c09098a))


## [0.13.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.13.0...taceo-oprf-types-v0.13.1)

### 🏗️ Build


- Remove unneeded feature from dependency ([#576](https://github.com/TaceoLabs/oprf-service/pull/576)) - ([64e30f0](https://github.com/TaceoLabs/oprf-service/commit/64e30f0e0ccd41f83bdee7448b28d5cdd5b617a2))

### 📚 Documentation


- Fix Readme badge ([#591](https://github.com/TaceoLabs/oprf-service/pull/591)) - ([e99d785](https://github.com/TaceoLabs/oprf-service/commit/e99d785277891c5f3cefe0aeead4b2a9c465d9e8))
- Update Readme with oprf-circom repo - ([bb0ac61](https://github.com/TaceoLabs/oprf-service/commit/bb0ac617afcce24da989a8cd8bfebe4a8d6515e0))

### 🧪 Testing


- Add backfill test script ([#587](https://github.com/TaceoLabs/oprf-service/pull/587)) - ([28534f9](https://github.com/TaceoLabs/oprf-service/commit/28534f9571cc62693ed3a2a04887a65c3281290f))

### ⚙️ Miscellaneous Tasks


- Remove Circom source tree and CI workflow - ([7ee673a](https://github.com/TaceoLabs/oprf-service/commit/7ee673a1542199b2ed30c4bc6494e5fd5d3a2b19))
- Remove Noir circuits and CI workflow ([#577](https://github.com/TaceoLabs/oprf-service/pull/577)) - ([5c1b255](https://github.com/TaceoLabs/oprf-service/commit/5c1b2558847fadf1e00e522e39ee2b086fec1adf))


## [0.13.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.12.1...taceo-oprf-types-v0.13.0)

### 🚜 Refactor


- *(oprf-types)* Introduce 'chain' feature, mark alloy/circom-types/groth16-sol optional - ([ca8d253](https://github.com/TaceoLabs/oprf-service/commit/ca8d2533ef80761d0b41ff29dcd3dfb907b4ecb8))
- *(oprf-types)* Use ruint::aliases instead of alloy::primitives for U160/U256 - ([05feef5](https://github.com/TaceoLabs/oprf-service/commit/05feef50e8a105f8eaaaf673763f33e1308366e5))
- *(types)* [**breaking**] Removed dead structs - ([81a5728](https://github.com/TaceoLabs/oprf-service/commit/81a572815db6650a3cbf751356ba96d11f0eeb5f))


## [0.12.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.12.0...taceo-oprf-types-v0.12.1)

### 🚜 Refactor


- *(core,types)* Bump ark-serde-compat ([#550](https://github.com/TaceoLabs/oprf-service/pull/550)) - ([5a8d417](https://github.com/TaceoLabs/oprf-service/commit/5a8d417af178803a5f6eaec556afb485dd5f3c74))

### ⚙️ Miscellaneous Tasks


- Updated readme - ([e79b000](https://github.com/TaceoLabs/oprf-service/commit/e79b000f72a5beb2b6393e88e24414a3f1ea16dd))


## [0.12.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.11.0...taceo-oprf-types-v0.12.0)

### 🚜 Refactor


- *(types)* [**breaking**] CloseFrameMessage now supports owned Strings as well - ([f5e7fa2](https://github.com/TaceoLabs/oprf-service/commit/f5e7fa2c72530fa56dd8371b2785779c49524332))

### ⚙️ Miscellaneous Tasks


- Cleanup Cargo.toml, Readme, update setup script and cargo deny - ([e7f47cb](https://github.com/TaceoLabs/oprf-service/commit/e7f47cb17d3e2171e119d3fe0913a75890e344e8))


## [0.11.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.10.1...taceo-oprf-types-v0.11.0)

### ⛰️ Features


- Feat(service,types)! added more fine-grained error codes - ([a8b95dd](https://github.com/TaceoLabs/oprf-service/commit/a8b95ddd3ea3b6df67f5b1e8f182a73a699f18ed))


## [0.10.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.10.0...taceo-oprf-types-v0.10.1)

### 🐛 Bug Fixes


- Uses correct header name again ([#518](https://github.com/TaceoLabs/oprf-service/pull/518)) - ([4a2fd52](https://github.com/TaceoLabs/oprf-service/commit/4a2fd525d55c325456045edc1f0a86bccdb33dd1))


## [0.10.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.9.2...taceo-oprf-types-v0.10.0)

### 🚜 Refactor


- *(types)* [**breaking**] Enabled prod level clippy lints for types - ([7f97b0b](https://github.com/TaceoLabs/oprf-service/commit/7f97b0b53a4949bc36b022dadba6680abe9b3426))
- [**breaking**] Move from clap to config [TAC-475] ([#506](https://github.com/TaceoLabs/oprf-service/pull/506)) - ([d33a65b](https://github.com/TaceoLabs/oprf-service/commit/d33a65bdce4d3dcc7c2f4067be52313b8f470447))


## [0.9.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.9.1...taceo-oprf-types-v0.9.2)

### ⛰️ Features


- *(oprf-client)* Add WASM WebSocket support via gloo-net ([#488](https://github.com/TaceoLabs/oprf-service/pull/488)) - ([7fa5961](https://github.com/TaceoLabs/oprf-service/commit/7fa59613fca491f1ea96b2d2b0836772a1ccde31))


## [0.9.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.9.0...taceo-oprf-types-v0.9.1)

### 📚 Documentation


- Update Readme to reflect state of repository. ([#494](https://github.com/TaceoLabs/oprf-service/pull/494)) - ([4cb63b0](https://github.com/TaceoLabs/oprf-service/commit/4cb63b02f4615bdb1c3a7cf90d61828b5daf439e))


## [0.9.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.8.1...taceo-oprf-types-v0.9.0)

### ⚙️ Miscellaneous Tasks


- Update to zkeys from trusted setup ceremony ([#480](https://github.com/TaceoLabs/oprf-service/pull/480)) - ([c63bf1c](https://github.com/TaceoLabs/oprf-service/commit/c63bf1c1e3afe6ea8770073e4a72966549fee483))


## [0.8.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.8.0...taceo-oprf-types-v0.8.1)

### 🧪 Testing


- Add exhaustive tests for node ([#456](https://github.com/TaceoLabs/oprf-service/pull/456)) - ([cb42ef9](https://github.com/TaceoLabs/oprf-service/commit/cb42ef99722da5a56944ced275fde42ae508776e))


## [0.8.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.7.1...taceo-oprf-types-v0.8.0)

### 🐛 Bug Fixes


- Handle revert reasons during key-gen more gracefully ([#451](https://github.com/TaceoLabs/oprf-service/pull/451)) - ([d16321c](https://github.com/TaceoLabs/oprf-service/commit/d16321c98fde0aa1ed30aa380f0700baf6e91c1c))


## [0.7.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.7.0...taceo-oprf-types-v0.7.1)

### ⚙️ Miscellaneous Tasks


- Removed unused deps - ([a33e71f](https://github.com/TaceoLabs/oprf-service/commit/a33e71f2e83523fe93410eb5ddb5dafdd524ada7))


## [0.7.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.6.0...taceo-oprf-types-v0.7.0)

### 🚜 Refactor


- [**breaking**] Auth-module trait now returns the OPRF key id and removed from req ([#433](https://github.com/TaceoLabs/oprf-service/pull/433)) - ([1428e3d](https://github.com/TaceoLabs/oprf-service/commit/1428e3daf88b779838610e1e7b380b48293b006b))


## [0.6.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.5.0...taceo-oprf-types-v0.6.0)

### ⛰️ Features


- Add postgres secret-manager in service - ([3f920bd](https://github.com/TaceoLabs/oprf-service/commit/3f920bd890aea3b0307587d7851cdeaa5d82b4b7))
- Added CanonicalSerialize/Deserialize for DB storage - ([efcde52](https://github.com/TaceoLabs/oprf-service/commit/efcde524532fe4575ded5f87f3eb3777feec66fd))

### 🚜 Refactor


- [**breaking**] Reworked get_previous_share to get_share_by_epoch and updated callsite - ([8a2c100](https://github.com/TaceoLabs/oprf-service/commit/8a2c10005eaef9a37e4a0243981a77e75eda0d03))
- [**breaking**] Only store a single share in DB and in RAM - ([6af8d9c](https://github.com/TaceoLabs/oprf-service/commit/6af8d9c3cd34e455dda44ab42f02ce80af081a4a))

### 📚 Documentation


- Add Secret Management section to README - ([04dd050](https://github.com/TaceoLabs/oprf-service/commit/04dd050c65b69d31e61c12a3e07a18011844c076))

### ⚙️ Miscellaneous Tasks


- Fixed stale docs - ([9807da1](https://github.com/TaceoLabs/oprf-service/commit/9807da1e14e7bfff6e9766eb75ab31151d497bdc))


## [0.5.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.4.0...taceo-oprf-types-v0.5.0)

### ⛰️ Features


- Handle revert errors from contract gracefully - ([e41fdf3](https://github.com/TaceoLabs/oprf-service/commit/e41fdf398d9a23f67c1e63fa0d4ddf7294246da7))

### 🚜 Refactor


- [**breaking**] ShareEpoch is a u32 now ([#410](https://github.com/TaceoLabs/oprf-service/pull/410)) - ([2ba29f5](https://github.com/TaceoLabs/oprf-service/commit/2ba29f5b9119e4632dfd1cb195955ace77ebf632))
- Distinguish between revert and rpc errors and always fail again - ([543a472](https://github.com/TaceoLabs/oprf-service/commit/543a4728d670b3aec36c535b2e72f78d9fe46e85))
- [**breaking**] Remove v1 concept - ([2fe5324](https://github.com/TaceoLabs/oprf-service/commit/2fe5324a2a85be97873fca0ff5a698b7d31451d4))
- Cleanup for umbrella crate - ([4f66f3a](https://github.com/TaceoLabs/oprf-service/commit/4f66f3afb0bbef6226cec4fcaece743cc1107db3))
- [**breaking**] Moved Auth trait definition to types-crate - ([d7aa19f](https://github.com/TaceoLabs/oprf-service/commit/d7aa19ffe82b4e175390c8e9afb21bd82878c206))
- [**breaking**] Update contracts to newest version - ([4065bf4](https://github.com/TaceoLabs/oprf-service/commit/4065bf4760ca17c2419603a394aaee33f7851ad2))
- Add filter for KeyGenConfirmation for party ID ([#390](https://github.com/TaceoLabs/oprf-service/pull/390)) - ([773d8b5](https://github.com/TaceoLabs/oprf-service/commit/773d8b5b5ae74333de334cadc07ad31508033928))
- [**breaking**] Split oprf-test into oprf-test-utils and oprf-test, split oprf-dev-client into oprf-dev-client lib and example bin ([#370](https://github.com/TaceoLabs/oprf-service/pull/370)) - ([5ca9019](https://github.com/TaceoLabs/oprf-service/commit/5ca90197fba1f19d0e74f595d383695d111dcbfb))

### 📚 Documentation


- Fix capitalization of TACEO:OPRF - ([181f2cd](https://github.com/TaceoLabs/oprf-service/commit/181f2cd7dc14d3d5383a7a2deaf8c57953c4302a))

### ⚙️ Miscellaneous Tasks


- Prepare crates for publishing - ([3b5a066](https://github.com/TaceoLabs/oprf-service/commit/3b5a066f09041e89a3b8371cddde4c50fad7407a))
- Updated readme - ([279f20e](https://github.com/TaceoLabs/oprf-service/commit/279f20ef722aecebc8a2a9f58a9688c4d2f88c80))


## [0.4.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.3.0...taceo-oprf-types-v0.4.0)

### ⛰️ Features


- [**breaking**] Fix number of share in OprfKeyMaterial to 2 ([#377](https://github.com/TaceoLabs/oprf-service/pull/377)) - ([d5e08b5](https://github.com/TaceoLabs/oprf-service/commit/d5e08b5fe5b7b08494f14269175627c1e9a59532))
- [**breaking**] Receive OprfPublicKey during distributed_oprf ([#366](https://github.com/TaceoLabs/oprf-service/pull/366)) - ([10eeb99](https://github.com/TaceoLabs/oprf-service/commit/10eeb999f2ab48f1ebe612b19745432c8239d73a))

### 🚜 Refactor


- [**breaking**] Update rust contract interface with new changes related to Library improvements - ([0ee6043](https://github.com/TaceoLabs/oprf-service/commit/0ee604395f48307e3bc4d8f7f899da35b64518fc))


## [0.3.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-types-v0.2.0...taceo-oprf-types-v0.3.0)

### ⛰️ Features


- [**breaking**] Client needs to send used protocol version in header ([#361](https://github.com/TaceoLabs/oprf-service/pull/361)) - ([e43bced](https://github.com/TaceoLabs/oprf-service/commit/e43bcedd35fb37752107982cd5c873e80457c21c))
- Adds nonce to TransactionConfirmation and robustness that key-gens don't die when replicated - ([6635eb2](https://github.com/TaceoLabs/oprf-service/commit/6635eb2072be422c39bbd241c4807cb47f682813))
- [**breaking**] Nodes can register as consumers in reshare - ([c9455f9](https://github.com/TaceoLabs/oprf-service/commit/c9455f953577b25addc5157475d030419d9d66d5))
- Replace contracts dir with submodule to oprf-key-registry repo - ([4138da2](https://github.com/TaceoLabs/oprf-service/commit/4138da2ad96597dd842ce9a826856da993892ff2))
- Robustness for key-gen and null responses ([#313](https://github.com/TaceoLabs/oprf-service/pull/313)) - ([7267f96](https://github.com/TaceoLabs/oprf-service/commit/7267f966049521abecc46c7a5513c1968df76958))

### 🐛 Bug Fixes


- Generate contract abi - ([3085e54](https://github.com/TaceoLabs/oprf-service/commit/3085e54a68cb662d12362141890b319641f635a0))

### 🚜 Refactor


- Reverts nonce confirmation again - ([adb4245](https://github.com/TaceoLabs/oprf-service/commit/adb4245249403254d5d3a063039ac9173eb24e7d))

### ⚙️ Miscellaneous Tasks


- Resolved error from merge - ([046330e](https://github.com/TaceoLabs/oprf-service/commit/046330ee9708cef4b67da5c3eac31c4db0a04d06))
- Rename submodule to contracts - ([e58e29a](https://github.com/TaceoLabs/oprf-service/commit/e58e29a3eba67e68ab69de2093c689060a7bb881))

