# Changelog

## [Unreleased]

## [0.23.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.22.0...taceo-oprf-v0.23.0)

### ⛰️ Features


- *(oprf)* Finalize a V3 session on anvil - ([831dcf1](https://github.com/TaceoLabs/oprf-service/commit/831dcf1216fb4720dd141ddafb31d2c581b31176))
- *(oprf)* Start and abort V3 sessions on anvil - ([1bf768c](https://github.com/TaceoLabs/oprf-service/commit/1bf768c0c709f8ea0ecf6902bd33eef2b59cb76c))
- *(oprf)* Upgrade a registry to V3 on anvil - ([dc126ba](https://github.com/TaceoLabs/oprf-service/commit/dc126ba0c644912ea09bb7b678bfae24892d26de))

### 🚜 Refactor


- Deny missing_docs through the workspace lints - ([f4a49f8](https://github.com/TaceoLabs/oprf-service/commit/f4a49f82df293e1f853206184e4821da0e22e777))

### 🏗️ Build


- *(contracts)* Export the creation bytecode of OprfKeyRegistryV3 - ([c93cab6](https://github.com/TaceoLabs/oprf-service/commit/c93cab629d848cd52c9f7511f46b4dd5545553d9))
- *(contracts)* [**breaking**] Refresh the exported ABIs after the registry bump - ([e9b2f73](https://github.com/TaceoLabs/oprf-service/commit/e9b2f733e6269c09e27bde7b6c2cc2adb3d8b397))

### 📚 Documentation


- Mention the ciphersuite abstraction - ([edf3c85](https://github.com/TaceoLabs/oprf-service/commit/edf3c85be6ba80beb2c460b8b2b1ce0ad5b07301))

### ⚙️ Miscellaneous Tasks


- *(key-gen-v2)* Wire the crate into lint, release-plz and README - ([0b4834f](https://github.com/TaceoLabs/oprf-service/commit/0b4834f9dea84dc8f013f41fb57585b4860daa7c))
- Install the contract dependencies with soldeer - ([7ebd096](https://github.com/TaceoLabs/oprf-service/commit/7ebd0966034ca1973a16de92f88d20c46513fb75))


## [0.22.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.21.0...taceo-oprf-v0.22.0)

### ⛰️ Features


- *(service)* [**breaking**] Read shares through the storage envelope - ([1c8b6db](https://github.com/TaceoLabs/oprf-service/commit/1c8b6dba41280463ed994f5862f25bc60fe348a8))


## [0.21.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.20.0...taceo-oprf-v0.21.0)

### 🚜 Refactor


- [**breaking**] Re-export nodes-common under the submodule ([#821](https://github.com/TaceoLabs/oprf-service/pull/821)) - ([bf288c4](https://github.com/TaceoLabs/oprf-service/commit/bf288c48471d416ad9f46cbc0877539e12b86b6d))


## [0.20.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.19.0...taceo-oprf-v0.20.0)

### ⛰️ Features


- *(oprf)* Add nodes-common to umbrella crate - ([a92f069](https://github.com/TaceoLabs/oprf-service/commit/a92f069a8fc877ed039ccbb3a22f7f42b6fa6e84))

### 🏗️ Build


- Also enable nodes-common-web3 if nodes-common-web3 asserter is enabled - ([865ef3f](https://github.com/TaceoLabs/oprf-service/commit/865ef3f7b004d980909c282ee8539d3290a71c27))

### ⚙️ Miscellaneous Tasks


- Regenerate contract JSON ABI files - ([1a6c4ee](https://github.com/TaceoLabs/oprf-service/commit/1a6c4ee2ba4356d7c930990f35826f9f9e5dd66c))


## [0.19.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.18.3...taceo-oprf-v0.19.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.18.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.18.2...taceo-oprf-v0.18.3)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.18.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.18.1...taceo-oprf-v0.18.2)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-core, taceo-oprf-types, taceo-oprf-client, taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.18.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.18.0...taceo-oprf-v0.18.1)

### 🐛 Bug Fixes


- *(oprf)* Embedd OprfKeyRegistry.json in oprf - ([4679c85](https://github.com/TaceoLabs/oprf-service/commit/4679c85a345160a1939f7bfb2f3a9e1748fdbd25))


## [0.18.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.17.2...taceo-oprf-v0.18.0)

### ⛰️ Features


- *(oprf)* [**breaking**] Add anvil feature to umbrella crate for testing + remove default features - ([f130e66](https://github.com/TaceoLabs/oprf-service/commit/f130e66cd1c0a2c8f2beada8ac229c839cb915b6))

### 🧪 Testing


- Cleanup tests in test-crate - ([e41831b](https://github.com/TaceoLabs/oprf-service/commit/e41831b3a511344dfbf715a5b14be145c747995c))

### ⚙️ Miscellaneous Tasks


- *(clippy)* Moved clippy lints to Cargo.toml ([#704](https://github.com/TaceoLabs/oprf-service/pull/704)) - ([f72f802](https://github.com/TaceoLabs/oprf-service/commit/f72f802bfa5948d58050b553d422aa7aadbdbb27))


## [0.17.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.17.1...taceo-oprf-v0.17.2)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-client, taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.17.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.17.0...taceo-oprf-v0.17.1)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.17.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.16.0...taceo-oprf-v0.17.0)

### 🏗️ Build


- *(deps)* Add transitve deps for umbrella - ([92b4e4f](https://github.com/TaceoLabs/oprf-service/commit/92b4e4fe00ed25b08d34c8c855d42b7fcacf8ec4))

### ⚙️ Miscellaneous Tasks


- Removed some comments - ([52104ad](https://github.com/TaceoLabs/oprf-service/commit/52104ad5a656463ec8bba046aae5eb45baad51f2))


## [0.16.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.15.2...taceo-oprf-v0.16.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.15.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.15.1...taceo-oprf-v0.15.2)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.15.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.15.0...taceo-oprf-v0.15.1)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.15.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.14.0...taceo-oprf-v0.15.0)

### 🚜 Refactor


- *(service)* [**breaking**] Cleanup imports and re-exports - ([58f7eff](https://github.com/TaceoLabs/oprf-service/commit/58f7effdd3f13459aebb53297366782b8c09098a))

### ⚙️ Miscellaneous Tasks


- Set publish true again for umbrella + service ([#617](https://github.com/TaceoLabs/oprf-service/pull/617)) - ([587ef12](https://github.com/TaceoLabs/oprf-service/commit/587ef128404ef60e9b871643e0b85cc136595e33))
- Publish false to fix release - ([51f4cbb](https://github.com/TaceoLabs/oprf-service/commit/51f4cbb689ff13537c3d24b1074ee651f3f524f5))


## [0.14.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.13.0...taceo-oprf-v0.14.0)

### 📚 Documentation


- Fix Readme badge ([#591](https://github.com/TaceoLabs/oprf-service/pull/591)) - ([e99d785](https://github.com/TaceoLabs/oprf-service/commit/e99d785277891c5f3cefe0aeead4b2a9c465d9e8))
- Update Readme with oprf-circom repo - ([bb0ac61](https://github.com/TaceoLabs/oprf-service/commit/bb0ac617afcce24da989a8cd8bfebe4a8d6515e0))

### 🧪 Testing


- Add backfill test script ([#587](https://github.com/TaceoLabs/oprf-service/pull/587)) - ([28534f9](https://github.com/TaceoLabs/oprf-service/commit/28534f9571cc62693ed3a2a04887a65c3281290f))

### ⚙️ Miscellaneous Tasks


- Remove Circom source tree and CI workflow - ([7ee673a](https://github.com/TaceoLabs/oprf-service/commit/7ee673a1542199b2ed30c4bc6494e5fd5d3a2b19))
- Remove Noir circuits and CI workflow ([#577](https://github.com/TaceoLabs/oprf-service/pull/577)) - ([5c1b255](https://github.com/TaceoLabs/oprf-service/commit/5c1b2558847fadf1e00e522e39ee2b086fec1adf))


## [0.13.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.12.1...taceo-oprf-v0.13.0)

### 🏗️ Build


- *(oprf)* Pin concrete min versions for umbrella ([#559](https://github.com/TaceoLabs/oprf-service/pull/559)) - ([16c8cbc](https://github.com/TaceoLabs/oprf-service/commit/16c8cbc623d3bf6a4d475708923b0cc9602adb69))


## [0.12.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.12.0...taceo-oprf-v0.12.1)

### ⚙️ Miscellaneous Tasks


- Updated readme - ([e79b000](https://github.com/TaceoLabs/oprf-service/commit/e79b000f72a5beb2b6393e88e24414a3f1ea16dd))


## [0.12.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.11.0...taceo-oprf-v0.12.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.11.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.10.0...taceo-oprf-v0.11.0)

### ⚙️ Miscellaneous Tasks


- Cleanup Cargo.toml, Readme, update setup script and cargo deny - ([e7f47cb](https://github.com/TaceoLabs/oprf-service/commit/e7f47cb17d3e2171e119d3fe0913a75890e344e8))


## [0.10.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.9.0...taceo-oprf-v0.10.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-dev-client - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.9.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.8.0...taceo-oprf-v0.9.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.8.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.7.1...taceo-oprf-v0.8.0)

### 🚜 Refactor


- *(core)* [**breaking**] Enabled prod level clippy lints for core - ([52996dc](https://github.com/TaceoLabs/oprf-service/commit/52996dceac894ca3bdf7582d7e61806065790bfc))
- *(types)* [**breaking**] Enabled prod level clippy lints for types - ([7f97b0b](https://github.com/TaceoLabs/oprf-service/commit/7f97b0b53a4949bc36b022dadba6680abe9b3426))
- [**breaking**] Move from clap to config [TAC-475] ([#506](https://github.com/TaceoLabs/oprf-service/pull/506)) - ([d33a65b](https://github.com/TaceoLabs/oprf-service/commit/d33a65bdce4d3dcc7c2f4067be52313b8f470447))

### 📚 Documentation


- *(oprf)* Added docs for umbrealla crate - ([58fbc75](https://github.com/TaceoLabs/oprf-service/commit/58fbc7557f37b68f8489be9d1addd59dc8225d0f))


## [0.7.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.7.0...taceo-oprf-v0.7.1)

### 📚 Documentation


- Update Readme to reflect state of repository. ([#494](https://github.com/TaceoLabs/oprf-service/pull/494)) - ([4cb63b0](https://github.com/TaceoLabs/oprf-service/commit/4cb63b02f4615bdb1c3a7cf90d61828b5daf439e))


## [0.7.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.6.0...taceo-oprf-v0.7.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types, taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.6.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.5.0...taceo-oprf-v0.6.0)

### 🚜 Refactor


- [**breaking**] Feature gate oprf-core and oprf-types in parent crate ([#462](https://github.com/TaceoLabs/oprf-service/pull/462)) - ([c72cf75](https://github.com/TaceoLabs/oprf-service/commit/c72cf7523cabfdd1b97ca3520680f311da01cf6d))


## [0.5.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.4.0...taceo-oprf-v0.5.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.4.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.3.0...taceo-oprf-v0.4.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.3.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.2.0...taceo-oprf-v0.3.0)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types, taceo-oprf-client, taceo-oprf-dev-client, taceo-oprf-service - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.2.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-v0.1.0...taceo-oprf-v0.2.0)

### 📚 Documentation


- Add Secret Management section to README - ([04dd050](https://github.com/TaceoLabs/oprf-service/commit/04dd050c65b69d31e61c12a3e07a18011844c076))

### ⚙️ Miscellaneous Tasks


- Update child crates to most recent versions.

## [0.1.0]

### ⛰️ Features


- Added umbrella taceo-oprf crate - ([add864d](https://github.com/TaceoLabs/oprf-service/commit/add864d1684d5014352d7ff179d7b024b90f041a))
- Replace contracts dir with submodule to oprf-key-registry repo - ([4138da2](https://github.com/TaceoLabs/oprf-service/commit/4138da2ad96597dd842ce9a826856da993892ff2))
- [**breaking**] Split into oprf-key-gen and oprf-service ([#291](https://github.com/TaceoLabs/oprf-service/pull/291)) - ([294b8bc](https://github.com/TaceoLabs/oprf-service/commit/294b8bc94ae59135fed205957086adce4e99d4e1))
- Add back updated README ([#282](https://github.com/TaceoLabs/oprf-service/pull/282)) - ([f5bf211](https://github.com/TaceoLabs/oprf-service/commit/f5bf2115ab962d0725307fab8ad2fae16da65b27))

### 🚜 Refactor


- Cleanup for umbrella crate - ([4f66f3a](https://github.com/TaceoLabs/oprf-service/commit/4f66f3afb0bbef6226cec4fcaece743cc1107db3))
- [**breaking**] Moved Auth trait definition to types-crate - ([d7aa19f](https://github.com/TaceoLabs/oprf-service/commit/d7aa19ffe82b4e175390c8e9afb21bd82878c206))
- [**breaking**] Split oprf-test into oprf-test-utils and oprf-test, split oprf-dev-client into oprf-dev-client lib and example bin ([#370](https://github.com/TaceoLabs/oprf-service/pull/370)) - ([5ca9019](https://github.com/TaceoLabs/oprf-service/commit/5ca90197fba1f19d0e74f595d383695d111dcbfb))

### ⚙️ Miscellaneous Tasks


- Updated readme - ([279f20e](https://github.com/TaceoLabs/oprf-service/commit/279f20ef722aecebc8a2a9f58a9688c4d2f88c80))
- Rename submodule to contracts - ([e58e29a](https://github.com/TaceoLabs/oprf-service/commit/e58e29a3eba67e68ab69de2093c689060a7bb881))
