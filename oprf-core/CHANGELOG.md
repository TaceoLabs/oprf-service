# Changelog

## [Unreleased]

## [0.7.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.5...taceo-oprf-core-v0.7.0)

### ⛰️ Features


- *(core)* Give PartyId its evaluation point - ([b9dbfef](https://github.com/TaceoLabs/oprf-service/commit/b9dbfefefc1f33dcdda674f320ecf67306e6ce81))
- *(core)* Combine key-gen contributions - ([509fba8](https://github.com/TaceoLabs/oprf-service/commit/509fba898561c523835be2753ff5dd8643ef9759))
- *(core)* Let a verified proof of possession yield proven commitments - ([b89116d](https://github.com/TaceoLabs/oprf-service/commit/b89116d15e0998c24d826c6a32ec6417c60006ea))
- *(core)* Add the key-gen proof of possession - ([5c3602e](https://github.com/TaceoLabs/oprf-service/commit/5c3602e6091f181e816235036ba8259df8af23c1))
- *(core)* Check received key-gen commitments - ([882e24b](https://github.com/TaceoLabs/oprf-service/commit/882e24b757b8b68327e77fa749215423702d1624))
- *(core)* Add the TwoHashDH key-gen polynomial and commitments - ([d2a2520](https://github.com/TaceoLabs/oprf-service/commit/d2a25208281fcc0c2dc90012ce547e637c31d714))
- *(core)* [**breaking**] Remove the additive sharing variant - ([209a994](https://github.com/TaceoLabs/oprf-service/commit/209a9948468655561ae5d29600be062f5741a969))
- *(core)* [**breaking**] Make the distributed DLog equality proof generic over the ciphersuite - ([81296e5](https://github.com/TaceoLabs/oprf-service/commit/81296e593c5504437bc22e81bcf8a56d09992d17))
- *(core)* [**breaking**] Make the DLog equality proof generic over the ciphersuite - ([120b287](https://github.com/TaceoLabs/oprf-service/commit/120b287faa5d2481f57aa4bf6bb0ab3a059b7baf))
- *(core)* [**breaking**] Make the OPRF client and server generic over the ciphersuite - ([5b4e182](https://github.com/TaceoLabs/oprf-service/commit/5b4e18209867c5a7cbc19bbd3dc814805ed0f7d3))
- *(core)* [**breaking**] Add the BabyJubJub ciphersuite - ([edfaa13](https://github.com/TaceoLabs/oprf-service/commit/edfaa136e2b9e7b8632ffeb37fce9acd5c222e1f))
- *(core)* Add the Ciphersuite trait - ([b8c7236](https://github.com/TaceoLabs/oprf-service/commit/b8c72369734ce1e29c1e7ef47892ae31cb2b91af))

### 🐛 Bug Fixes


- *(core)* Reject secret polynomials with more coefficients than a threshold allows - ([b817fc5](https://github.com/TaceoLabs/oprf-service/commit/b817fc55d2f750549be8f59af876a6983f048cb6))
- *(core)* Return errors for a wrong set of senders - ([bdededc](https://github.com/TaceoLabs/oprf-service/commit/bdededc8412d1040cf5d4b07837fd2e96f0233df))
- *(core)* Require exactly threshold reshare producers - ([6eb533c](https://github.com/TaceoLabs/oprf-service/commit/6eb533cc122a1d26a351a1fff6c534b27f311acb))
- *(core)* Refuse to commit for fewer parties than the threshold - ([de3b0ab](https://github.com/TaceoLabs/oprf-service/commit/de3b0abb440a2a0a2400880e20a787e1091ec20c))
- *(core)* Show Point in affine form in Debug output - ([d5eb113](https://github.com/TaceoLabs/oprf-service/commit/d5eb113436358a851e7955287926a03e61f0e7a5))

### 🚜 Refactor


- *(core)* Take party ids as PartyId in the key-gen - ([51dd511](https://github.com/TaceoLabs/oprf-service/commit/51dd511593b3d3ae3679d8cc3c83af3c18c71b51))
- *(core)* Compute Lagrange coefficients at an arbitrary point - ([7e76584](https://github.com/TaceoLabs/oprf-service/commit/7e765843d38dc93df9b7ac18bc9aab5e2b201ba2))
- *(core)* Mark InvalidPoint non-exhaustive instead of allowing the lint - ([2df1284](https://github.com/TaceoLabs/oprf-service/commit/2df12848e1ecac7c9add86d8b9d3f8c7925a88f0))
- *(core)* Keep Eq on the generic OPRF and proof types - ([0b5aec8](https://github.com/TaceoLabs/oprf-service/commit/0b5aec8ca41715ea6065036e495b2becbf0918b0))
- *(core)* Keep keygen on the concrete BabyJubJub types - ([8a161c4](https://github.com/TaceoLabs/oprf-service/commit/8a161c49505ac01e685a3d0c2825aba8108bb2c0))
- *(core)* [**breaking**] Bind the Lagrange helpers on the ciphersuite - ([089781c](https://github.com/TaceoLabs/oprf-service/commit/089781cabcb53668479b012c6af077c4ac1990ba))
- *(core,types)* Move PartyId into oprf-core - ([871bdc9](https://github.com/TaceoLabs/oprf-service/commit/871bdc9ad3803ee1a2a874622cac2fb93b645867))
- Deny missing_docs through the workspace lints - ([f4a49f8](https://github.com/TaceoLabs/oprf-service/commit/f4a49f82df293e1f853206184e4821da0e22e777))

### 📚 Documentation


- *(core)* State what the dealings leave unchecked - ([dea30f3](https://github.com/TaceoLabs/oprf-service/commit/dea30f36c374578671535c9a07def5ee272b3a75))
- *(core)* Describe the transcript helpers of the ciphersuite generally - ([a4e282b](https://github.com/TaceoLabs/oprf-service/commit/a4e282b5ec87324778fae42544a81a7e112c15f0))
- *(core)* Correct the panic docs of the Lagrange helpers - ([391c8a6](https://github.com/TaceoLabs/oprf-service/commit/391c8a60f8cc02e695d7ef67be056a7ad3f0bed5))
- *(core)* Name the Shamir wrappers as the only users of the base DLog types - ([e3088ba](https://github.com/TaceoLabs/oprf-service/commit/e3088bac8d428988c9a21fdcc00991475de8d44c))
- Add reminder to validate length deser from other parties commitments - ([03a453d](https://github.com/TaceoLabs/oprf-service/commit/03a453d1e3047d00ea4e661f9ae27029f2279ba9))
- Mention the ciphersuite abstraction - ([edf3c85](https://github.com/TaceoLabs/oprf-service/commit/edf3c85be6ba80beb2c460b8b2b1ce0ad5b07301))

### 🧪 Testing


- *(core)* Independently derive the golden proof challenge - ([bf2347e](https://github.com/TaceoLabs/oprf-service/commit/bf2347eee35e2962c0ba0b4f727782c1b344a712))
- *(core)* Pin the key-gen transcript, wire and storage bytes - ([4cb3ac8](https://github.com/TaceoLabs/oprf-service/commit/4cb3ac879960fa4e863808fd16f6ac4ce1a1c22d))
- *(core)* Check that no Point constructor yields a torsion component - ([9f911eb](https://github.com/TaceoLabs/oprf-service/commit/9f911ebb64ad2cc014c5deed85a26d44a37260fc))
- *(core)* Check that the Point conversion rejects invalid points - ([7a3468f](https://github.com/TaceoLabs/oprf-service/commit/7a3468f5ef807d9247d1f7eb7a5bbf7715db9371))
- *(core)* Pin share encryption and name the run's public values - ([483d48f](https://github.com/TaceoLabs/oprf-service/commit/483d48f56ce722dca6f7c586687da078bb8439f7))
- *(core)* Pin BabyJubJub transcript, wire and storage bytes - ([2b80a7f](https://github.com/TaceoLabs/oprf-service/commit/2b80a7f84c6cb3f30a2c1784d964199eabb6e186))

### ⚙️ Miscellaneous Tasks


- *(core)* Mark the contract-assisted keygen module for removal - ([811350b](https://github.com/TaceoLabs/oprf-service/commit/811350bb8637e9c7e6458a7ebb71d87cfc5852a0))
- *(key-gen-v2)* Wire the crate into lint, release-plz and README - ([0b4834f](https://github.com/TaceoLabs/oprf-service/commit/0b4834f9dea84dc8f013f41fb57585b4860daa7c))
- Install the contract dependencies with soldeer - ([7ebd096](https://github.com/TaceoLabs/oprf-service/commit/7ebd0966034ca1973a16de92f88d20c46513fb75))


## [0.6.5](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.4...taceo-oprf-core-v0.6.5)

### 🚜 Refactor


- Deny clippy::missing_const_for_fn - ([dfec2b8](https://github.com/TaceoLabs/oprf-service/commit/dfec2b891a07e0a5ce6203179504596aafb7a890))


## [0.6.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.3...taceo-oprf-core-v0.6.4)

### ⛰️ Features


- Expose hash_to_curve for BJJ ([#805](https://github.com/TaceoLabs/oprf-service/pull/805)) - ([53597a7](https://github.com/TaceoLabs/oprf-service/commit/53597a76b8c24ee9227087e58e1b0d4b0f4ffdd6))


## [0.6.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.2...taceo-oprf-core-v0.6.3)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.6.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.1...taceo-oprf-core-v0.6.2)

### ⛰️ Features


- *(node)* Add delegate route, builder method and tests - ([8ee67a8](https://github.com/TaceoLabs/oprf-service/commit/8ee67a888b50bc2adff78a045b383d3244e4c82f))

### 🧪 Testing


- Cleanup tests in test-crate - ([e41831b](https://github.com/TaceoLabs/oprf-service/commit/e41831b3a511344dfbf715a5b14be145c747995c))

### ⚙️ Miscellaneous Tasks


- *(clippy)* Moved clippy lints to Cargo.toml ([#704](https://github.com/TaceoLabs/oprf-service/pull/704)) - ([f72f802](https://github.com/TaceoLabs/oprf-service/commit/f72f802bfa5948d58050b553d422aa7aadbdbb27))
- Delete unlinked file - ([ee7c8de](https://github.com/TaceoLabs/oprf-service/commit/ee7c8dec3e6bf088c64446b0f111b73e94e6a4fd))


## [0.6.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.6.0...taceo-oprf-core-v0.6.1)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.6.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.5.4...taceo-oprf-core-v0.6.0)

### 🚜 Refactor


- *(service)* [**breaking**] Cleanup imports and re-exports - ([58f7eff](https://github.com/TaceoLabs/oprf-service/commit/58f7effdd3f13459aebb53297366782b8c09098a))


## [0.5.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.5.3...taceo-oprf-core-v0.5.4)

### 📚 Documentation


- Fix Readme badge ([#591](https://github.com/TaceoLabs/oprf-service/pull/591)) - ([e99d785](https://github.com/TaceoLabs/oprf-service/commit/e99d785277891c5f3cefe0aeead4b2a9c465d9e8))
- Update Readme with oprf-circom repo - ([bb0ac61](https://github.com/TaceoLabs/oprf-service/commit/bb0ac617afcce24da989a8cd8bfebe4a8d6515e0))

### 🧪 Testing


- Add backfill test script ([#587](https://github.com/TaceoLabs/oprf-service/pull/587)) - ([28534f9](https://github.com/TaceoLabs/oprf-service/commit/28534f9571cc62693ed3a2a04887a65c3281290f))

### ⚙️ Miscellaneous Tasks


- Remove Circom source tree and CI workflow - ([7ee673a](https://github.com/TaceoLabs/oprf-service/commit/7ee673a1542199b2ed30c4bc6494e5fd5d3a2b19))
- Remove Noir circuits and CI workflow ([#577](https://github.com/TaceoLabs/oprf-service/pull/577)) - ([5c1b255](https://github.com/TaceoLabs/oprf-service/commit/5c1b2558847fadf1e00e522e39ee2b086fec1adf))


## [0.5.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.5.2...taceo-oprf-core-v0.5.3)

### 🚜 Refactor


- Make one type serializable - ([43a8a32](https://github.com/TaceoLabs/oprf-service/commit/43a8a322d4ca1ff7f28ad7dfe40674bacb580807))


## [0.5.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.5.1...taceo-oprf-core-v0.5.2)

### 🚜 Refactor


- *(core,types)* Bump ark-serde-compat ([#550](https://github.com/TaceoLabs/oprf-service/pull/550)) - ([5a8d417](https://github.com/TaceoLabs/oprf-service/commit/5a8d417af178803a5f6eaec556afb485dd5f3c74))

### ⚙️ Miscellaneous Tasks


- Updated readme - ([e79b000](https://github.com/TaceoLabs/oprf-service/commit/e79b000f72a5beb2b6393e88e24414a3f1ea16dd))


## [0.5.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.5.0...taceo-oprf-core-v0.5.1)

### ⚙️ Miscellaneous Tasks


- Cleanup Cargo.toml, Readme, update setup script and cargo deny - ([e7f47cb](https://github.com/TaceoLabs/oprf-service/commit/e7f47cb17d3e2171e119d3fe0913a75890e344e8))


## [0.5.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.4.3...taceo-oprf-core-v0.5.0)

### ⛰️ Features


- Add e and s method for DLogEqualityProof - ([da0c059](https://github.com/TaceoLabs/oprf-service/commit/da0c059434d11e033c89f3b375958afa2e01dae8))

### 🚜 Refactor


- *(core)* [**breaking**] Enabled prod level clippy lints for core - ([52996dc](https://github.com/TaceoLabs/oprf-service/commit/52996dceac894ca3bdf7582d7e61806065790bfc))
- [**breaking**] Move from clap to config [TAC-475] ([#506](https://github.com/TaceoLabs/oprf-service/pull/506)) - ([d33a65b](https://github.com/TaceoLabs/oprf-service/commit/d33a65bdce4d3dcc7c2f4067be52313b8f470447))

### 📚 Documentation


- Add performance benchmark section ([#489](https://github.com/TaceoLabs/oprf-service/pull/489)) - ([1269558](https://github.com/TaceoLabs/oprf-service/commit/12695583c783b0d373055e6147f48d06d4ad9ae3))

### ⚙️ Miscellaneous Tasks


- Small fixes to allow compat for downstream ([#514](https://github.com/TaceoLabs/oprf-service/pull/514)) - ([a39850d](https://github.com/TaceoLabs/oprf-service/commit/a39850de605376c0493507d958c2ae605b62e269))


## [0.4.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.4.2...taceo-oprf-core-v0.4.3)

### 📚 Documentation


- Update Readme to reflect state of repository. ([#494](https://github.com/TaceoLabs/oprf-service/pull/494)) - ([4cb63b0](https://github.com/TaceoLabs/oprf-service/commit/4cb63b02f4615bdb1c3a7cf90d61828b5daf439e))


## [0.4.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.4.1...taceo-oprf-core-v0.4.2)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.4.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.4.0...taceo-oprf-core-v0.4.1)

### ⛰️ Features


- Added CanonicalSerialize/Deserialize for DB storage - ([efcde52](https://github.com/TaceoLabs/oprf-service/commit/efcde524532fe4575ded5f87f3eb3777feec66fd))

### 📚 Documentation


- Add Secret Management section to README - ([04dd050](https://github.com/TaceoLabs/oprf-service/commit/04dd050c65b69d31e61c12a3e07a18011844c076))


## [0.4.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.3.0...taceo-oprf-core-v0.4.0)

### ⛰️ Features


- Add a way to construct a BlindingFactor directly ([#408](https://github.com/TaceoLabs/oprf-service/pull/408)) - ([8d405ca](https://github.com/TaceoLabs/oprf-service/commit/8d405cab265ff21c595c9d8810d878e14144e4e5))

### 🚜 Refactor


- [**breaking**] Split oprf-test into oprf-test-utils and oprf-test, split oprf-dev-client into oprf-dev-client lib and example bin ([#370](https://github.com/TaceoLabs/oprf-service/pull/370)) - ([5ca9019](https://github.com/TaceoLabs/oprf-service/commit/5ca90197fba1f19d0e74f595d383695d111dcbfb))

### 📚 Documentation


- Fix invalid return value in Rustdoc - ([c179645](https://github.com/TaceoLabs/oprf-service/commit/c1796450837bbd49c36fc9410d32d0ef6c1c7bc6))

### 🧪 Testing


- Fix broken benchmark file - ([1e07a8e](https://github.com/TaceoLabs/oprf-service/commit/1e07a8e50c61739bc59ba5f0f5e20426aade9bdc))

### ⚙️ Miscellaneous Tasks


- Prepare crates for publishing - ([3b5a066](https://github.com/TaceoLabs/oprf-service/commit/3b5a066f09041e89a3b8371cddde4c50fad7407a))
- Updated readme - ([279f20e](https://github.com/TaceoLabs/oprf-service/commit/279f20ef722aecebc8a2a9f58a9688c4d2f88c80))


## [0.3.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-core-v0.2.0...taceo-oprf-core-v0.3.0)

### ⛰️ Features


- Replace contracts dir with submodule to oprf-key-registry repo - ([4138da2](https://github.com/TaceoLabs/oprf-service/commit/4138da2ad96597dd842ce9a826856da993892ff2))
- Add checks to ensure contributing parties are sorted and unique. - ([5dd4905](https://github.com/TaceoLabs/oprf-service/commit/5dd490517f774458ce11894174c45bcffc9dabdb))

### 🐛 Bug Fixes


- Nonce can be reused during share generation - ([deec381](https://github.com/TaceoLabs/oprf-service/commit/deec38102142f6504b485704a9fa237b78f75d80))
- Combine_proofs asks for contributing_parties - ([ea0354c](https://github.com/TaceoLabs/oprf-service/commit/ea0354c9577dcbccf4365c45ca3fdc9842bbf664))
- Their_pk is not validated during share generation - ([46372e7](https://github.com/TaceoLabs/oprf-service/commit/46372e7b85edce17f1953a5505bc8a3ba955515a))
- Lack of uniqueness check of party ID’s when computing lagrange - ([e98d9e3](https://github.com/TaceoLabs/oprf-service/commit/e98d9e35e6c06e999a7d90b4e75030c0929f8d13))

### ⚙️ Miscellaneous Tasks


- Rename submodule to contracts - ([e58e29a](https://github.com/TaceoLabs/oprf-service/commit/e58e29a3eba67e68ab69de2093c689060a7bb881))

