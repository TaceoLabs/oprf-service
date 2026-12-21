# Changelog

## [Unreleased]

## [0.11.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.9...taceo-oprf-client-v0.11.0)

### 🐛 Bug Fixes


- *(client)* Skip a node whose party id has no share index - ([29fd237](https://github.com/TaceoLabs/oprf-service/commit/29fd2370210b14be8ba6bc95d851e3ed7261bd0b))

### 🚜 Refactor


- *(client)* [**breaking**] Return a struct from distributed_oprf_core - ([1eb8004](https://github.com/TaceoLabs/oprf-service/commit/1eb8004ca57aa7fe0cf36cf00f223f70bdc0790f))
- *(client)* [**breaking**] Use the ciphersuite for the output hash and the proof verification - ([42e3fd9](https://github.com/TaceoLabs/oprf-service/commit/42e3fd935b01aea1321b7cdc5e0e957233216e14))
- *(core)* [**breaking**] Bind the Lagrange helpers on the ciphersuite - ([089781c](https://github.com/TaceoLabs/oprf-service/commit/089781cabcb53668479b012c6af077c4ac1990ba))
- *(service,client)* Take the evaluation point from PartyId - ([ddb6e9f](https://github.com/TaceoLabs/oprf-service/commit/ddb6e9f1b90ddeccc657038e7dd623be3b42cd54))
- Deny missing_docs through the workspace lints - ([f4a49f8](https://github.com/TaceoLabs/oprf-service/commit/f4a49f82df293e1f853206184e4821da0e22e777))

### 🏗️ Build


- Pin min requiered version for PartyId move - ([1a13e54](https://github.com/TaceoLabs/oprf-service/commit/1a13e546cf78de2f0f44983d2f44cd8bf8a208c7))

### 📚 Documentation


- Mention the ciphersuite abstraction - ([edf3c85](https://github.com/TaceoLabs/oprf-service/commit/edf3c85be6ba80beb2c460b8b2b1ce0ad5b07301))

### 🧪 Testing


- *(client)* Check the output hash against core's finalize_query - ([efeab76](https://github.com/TaceoLabs/oprf-service/commit/efeab76778710f536499b5aca75d9025aace1f0c))

### ⚙️ Miscellaneous Tasks


- *(key-gen-v2)* Wire the crate into lint, release-plz and README - ([0b4834f](https://github.com/TaceoLabs/oprf-service/commit/0b4834f9dea84dc8f013f41fb57585b4860daa7c))
- Install the contract dependencies with soldeer - ([7ebd096](https://github.com/TaceoLabs/oprf-service/commit/7ebd0966034ca1973a16de92f88d20c46513fb75))


## [0.10.9](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.8...taceo-oprf-client-v0.10.9)

### 🚜 Refactor


- Deny clippy::missing_const_for_fn - ([dfec2b8](https://github.com/TaceoLabs/oprf-service/commit/dfec2b891a07e0a5ce6203179504596aafb7a890))


## [0.10.8](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.7...taceo-oprf-client-v0.10.8)

### 🏗️ Build


- *(deps)* Bump alloy to 2.5 + tungstenite to 0.29. Also removes axum binding to 0.8.8 ([#754](https://github.com/TaceoLabs/oprf-service/pull/754)) - ([a582c36](https://github.com/TaceoLabs/oprf-service/commit/a582c36cb686f10bdde5e8481e3d561c9f99949b))


## [0.10.7](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.6...taceo-oprf-client-v0.10.7)

### 🐛 Bug Fixes


- Allow clippy lint - ([f7f962f](https://github.com/TaceoLabs/oprf-service/commit/f7f962fbe61863b84bd2913b188cce7234ebee97))


## [0.10.6](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.5...taceo-oprf-client-v0.10.6)

### 🐛 Bug Fixes


- *(client)* Send user-agent from native web-socket session ([#722](https://github.com/TaceoLabs/oprf-service/pull/722)) - ([ed651af](https://github.com/TaceoLabs/oprf-service/commit/ed651afa3d89f5b9cc6464a66ab76d8692f0500b))


## [0.10.5](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.4...taceo-oprf-client-v0.10.5)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.10.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.3...taceo-oprf-client-v0.10.4)

### ⛰️ Features


- *(client)* Extract distributed_oprf_core, add delegate_distributed_oprf and fetch_oprf_public_key - ([1e4431e](https://github.com/TaceoLabs/oprf-service/commit/1e4431ea7be7548efcff5e5420e231977a905480))

### 📚 Documentation


- *(client)* Highlight security conisderations for delegate - ([49a2cab](https://github.com/TaceoLabs/oprf-service/commit/49a2caba7424cfeac63047f78f4da1a945cee47f))

### 🧪 Testing


- Cleanup tests in test-crate - ([e41831b](https://github.com/TaceoLabs/oprf-service/commit/e41831b3a511344dfbf715a5b14be145c747995c))

### ⚙️ Miscellaneous Tasks


- *(clippy)* Moved clippy lints to Cargo.toml ([#704](https://github.com/TaceoLabs/oprf-service/pull/704)) - ([f72f802](https://github.com/TaceoLabs/oprf-service/commit/f72f802bfa5948d58050b553d422aa7aadbdbb27))


## [0.10.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.2...taceo-oprf-client-v0.10.3)

### 🚜 Refactor


- *(client)* Native impl for graceful shutdown web-socket - ([2ac385a](https://github.com/TaceoLabs/oprf-service/commit/2ac385afb0d3f75fd7c02e5ac08d03032f93476e))


## [0.10.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.1...taceo-oprf-client-v0.10.2)

### 🐛 Bug Fixes


- *(client)* Send close frame everytime server sends error - ([92f8869](https://github.com/TaceoLabs/oprf-service/commit/92f88699c7ce7a9f75e7e16c0704775e2bc9773c))


## [0.10.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.10.0...taceo-oprf-client-v0.10.1)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.10.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.5...taceo-oprf-client-v0.10.0)

### ⛰️ Features


- *(client)* Add request id as query parameter - ([d24c435](https://github.com/TaceoLabs/oprf-service/commit/d24c435e7623f96f4d61e7cf05defdd0404a6c41))

### 🚜 Refactor


- *(client)* Use query param over header for client version reporting - ([37b70c6](https://github.com/TaceoLabs/oprf-service/commit/37b70c6742b66948076d32d453af33936f739074))
- *(service)* [**breaking**] Cleanup imports and re-exports - ([58f7eff](https://github.com/TaceoLabs/oprf-service/commit/58f7effdd3f13459aebb53297366782b8c09098a))
- Swapped client version predecence + unify error logs in repo - ([47c9a06](https://github.com/TaceoLabs/oprf-service/commit/47c9a062bc063e577ea28f8253601b062537ae4d))

### 🏗️ Build


- *(deps)* Downgrade gloo-net to 0.6 again because of world dep - ([a1bcaf9](https://github.com/TaceoLabs/oprf-service/commit/a1bcaf97b5024a047fcc9b9f7562dbaf1f3f3dbb))


## [0.9.5](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.4...taceo-oprf-client-v0.9.5)

### 📚 Documentation


- Fix Readme badge ([#591](https://github.com/TaceoLabs/oprf-service/pull/591)) - ([e99d785](https://github.com/TaceoLabs/oprf-service/commit/e99d785277891c5f3cefe0aeead4b2a9c465d9e8))
- Update Readme with oprf-circom repo - ([bb0ac61](https://github.com/TaceoLabs/oprf-service/commit/bb0ac617afcce24da989a8cd8bfebe4a8d6515e0))

### 🧪 Testing


- Add backfill test script ([#587](https://github.com/TaceoLabs/oprf-service/pull/587)) - ([28534f9](https://github.com/TaceoLabs/oprf-service/commit/28534f9571cc62693ed3a2a04887a65c3281290f))

### ⚙️ Miscellaneous Tasks


- Remove Circom source tree and CI workflow - ([7ee673a](https://github.com/TaceoLabs/oprf-service/commit/7ee673a1542199b2ed30c4bc6494e5fd5d3a2b19))
- Remove Noir circuits and CI workflow ([#577](https://github.com/TaceoLabs/oprf-service/pull/577)) - ([5c1b255](https://github.com/TaceoLabs/oprf-service/commit/5c1b2558847fadf1e00e522e39ee2b086fec1adf))


## [0.9.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.3...taceo-oprf-client-v0.9.4)

### 🐛 Bug Fixes


- *(client)* Add a dedicated ShareEpoch mismatch error [TAC-511] ([#556](https://github.com/TaceoLabs/oprf-service/pull/556)) - ([efcec8c](https://github.com/TaceoLabs/oprf-service/commit/efcec8c9bc758d2e164c34bcaac9de346c08f307))

### 🚜 Refactor


- *(oprf-client)* Disable default features on oprf-types - ([4655d04](https://github.com/TaceoLabs/oprf-service/commit/4655d04aeee2e715eb0dc6d26e03dd439a724efc))

### ⚙️ Miscellaneous Tasks


- *(client)* Remove unnecessary silent close on CloseFrame - ([d6180a4](https://github.com/TaceoLabs/oprf-service/commit/d6180a4c0c5cbfcad31dec2640ff3ab9e83b3a50))


## [0.9.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.2...taceo-oprf-client-v0.9.3)

### 🚜 Refactor


- *(client)* Send best effort closes and mirror errors from native - ([97771ce](https://github.com/TaceoLabs/oprf-service/commit/97771ce90d4194cdce4c61786ee424f8182608ae))
- *(client)* Changed error type for certain EOF events - ([2156b0a](https://github.com/TaceoLabs/oprf-service/commit/2156b0a472beb1e4a56de711e5dbcee55b6bb007))

### ⚙️ Miscellaneous Tasks


- *(client)* Send no CloseFrame on unexpected Close from server - ([f8de2c3](https://github.com/TaceoLabs/oprf-service/commit/f8de2c3f655e75012e048da56d53cac066b9bf5a))
- *(client)* Add best effort close when receiving invalid binary - ([9592439](https://github.com/TaceoLabs/oprf-service/commit/959243947cd0fbfae47d08fbb29518f1fd468643))
- Updated readme - ([e79b000](https://github.com/TaceoLabs/oprf-service/commit/e79b000f72a5beb2b6393e88e24414a3f1ea16dd))


## [0.9.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.1...taceo-oprf-client-v0.9.2)

### 🐛 Bug Fixes


- *(client)* Add a check for threshold/num_peers in distributed_oprf - ([e2db7a3](https://github.com/TaceoLabs/oprf-service/commit/e2db7a3516c0150bac2e7911738f226f13a027cc))

### 📚 Documentation


- *(client)* Added docs about timeout for distributed_oprf - ([aaa1983](https://github.com/TaceoLabs/oprf-service/commit/aaa198376f684a5461f2c7a44b0d440b2c895767))

### ⚙️ Miscellaneous Tasks


- *(client)* Update missing word in error log - ([43235cb](https://github.com/TaceoLabs/oprf-service/commit/43235cbcf028f00ac31d1dd6e6c1df389e9bb47b))
- *(client,key-gen)* Fixed some typos - ([0277787](https://github.com/TaceoLabs/oprf-service/commit/0277787c6ed63905c034ec8a085a8ebb1b327033))
- Cleanup Cargo.toml, Readme, update setup script and cargo deny - ([e7f47cb](https://github.com/TaceoLabs/oprf-service/commit/e7f47cb17d3e2171e119d3fe0913a75890e344e8))


## [0.9.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.9.0...taceo-oprf-client-v0.9.1)

### ⛰️ Features


- *(client)* Updated client to digest new closecodes - ([9c33cd6](https://github.com/TaceoLabs/oprf-service/commit/9c33cd640276f61836cb66db2cd1d00b4a70018e))


## [0.9.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.8.1...taceo-oprf-client-v0.9.0)

### 🚜 Refactor


- *(core)* [**breaking**] Enabled prod level clippy lints for core - ([52996dc](https://github.com/TaceoLabs/oprf-service/commit/52996dceac894ca3bdf7582d7e61806065790bfc))
- [**breaking**] Move from clap to config [TAC-475] ([#506](https://github.com/TaceoLabs/oprf-service/pull/506)) - ([d33a65b](https://github.com/TaceoLabs/oprf-service/commit/d33a65bdce4d3dcc7c2f4067be52313b8f470447))


## [0.8.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.8.0...taceo-oprf-client-v0.8.1)

### ⛰️ Features


- *(oprf-client)* Add WASM WebSocket support via gloo-net ([#488](https://github.com/TaceoLabs/oprf-service/pull/488)) - ([7fa5961](https://github.com/TaceoLabs/oprf-service/commit/7fa59613fca491f1ea96b2d2b0836772a1ccde31))


## [0.8.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.7.2...taceo-oprf-client-v0.8.0)

### 🚜 Refactor


- Added deny clippy::pedantic and some other lints ([#496](https://github.com/TaceoLabs/oprf-service/pull/496)) - ([f71433e](https://github.com/TaceoLabs/oprf-service/commit/f71433ec4b3b90b2018495e035fc925710e5d66c))
- [**breaking**] Rewrite error handling for oprf-client ([#495](https://github.com/TaceoLabs/oprf-service/pull/495)) - ([008c619](https://github.com/TaceoLabs/oprf-service/commit/008c6194031a00d0aa9a5410f3a23b38067ee835))

### 📚 Documentation


- Update Readme to reflect state of repository. ([#494](https://github.com/TaceoLabs/oprf-service/pull/494)) - ([4cb63b0](https://github.com/TaceoLabs/oprf-service/commit/4cb63b02f4615bdb1c3a7cf90d61828b5daf439e))


## [0.7.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.7.1...taceo-oprf-client-v0.7.2)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.7.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.7.0...taceo-oprf-client-v0.7.1)

### 🐛 Bug Fixes


- Only replace http once in client when building ws - ([7f73745](https://github.com/TaceoLabs/oprf-service/commit/7f73745bfd14ba1845d87db4f371023b321ac613))

### 🧪 Testing


- Add test-setup in oprf-client + dupl party id check - ([d15e566](https://github.com/TaceoLabs/oprf-service/commit/d15e5660bbcfe3a65e35e1f68054bac18832172f))


## [0.7.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.6.1...taceo-oprf-client-v0.7.0)

### ⛰️ Features


- [**breaking**] Add additional Error information to the case where not enough servers respond ([#464](https://github.com/TaceoLabs/oprf-service/pull/464)) - ([831928b](https://github.com/TaceoLabs/oprf-service/commit/831928bbce1e8b6356a56830d5aae3dde6e3cf4d))


## [0.6.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.6.0...taceo-oprf-client-v0.6.1)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.6.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.5.0...taceo-oprf-client-v0.6.0)

### 🚜 Refactor


- [**breaking**] Auth-module trait now returns the OPRF key id and removed from req ([#433](https://github.com/TaceoLabs/oprf-service/pull/433)) - ([1428e3d](https://github.com/TaceoLabs/oprf-service/commit/1428e3daf88b779838610e1e7b380b48293b006b))


## [0.5.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.4.0...taceo-oprf-client-v0.5.0)

### ⛰️ Features


- [**breaking**] Client filters retrieved sessions and continues with threshold many from same - ([0f3e783](https://github.com/TaceoLabs/oprf-service/commit/0f3e7831b6c077378ce43db1ea13f277d7fb549e))

### 🚜 Refactor


- Client now doesn't gracefully close the ws connections anymore - ([cc11858](https://github.com/TaceoLabs/oprf-service/commit/cc11858c071fc6cd2b4eda162570f888be209112))
- [**breaking**] Only store a single share in DB and in RAM - ([6af8d9c](https://github.com/TaceoLabs/oprf-service/commit/6af8d9c3cd34e455dda44ab42f02ce80af081a4a))

### 📚 Documentation


- Add Secret Management section to README - ([04dd050](https://github.com/TaceoLabs/oprf-service/commit/04dd050c65b69d31e61c12a3e07a18011844c076))

### ⚙️ Miscellaneous Tasks


- Typo in log message - ([0d7902f](https://github.com/TaceoLabs/oprf-service/commit/0d7902f245dd65cc4364360209436575acc111c7))


## [0.4.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.3.0...taceo-oprf-client-v0.4.0)

### ⛰️ Features


- [**breaking**] Add support for multiple OPRF modules per OPRF service ([#401](https://github.com/TaceoLabs/oprf-service/pull/401)) - ([eea5a1e](https://github.com/TaceoLabs/oprf-service/commit/eea5a1ef330cbe34beb50d6bc16f8526bf5399f7))

### 🚜 Refactor


- [**breaking**] Remove v1 concept - ([2fe5324](https://github.com/TaceoLabs/oprf-service/commit/2fe5324a2a85be97873fca0ff5a698b7d31451d4))
- [**breaking**] Split oprf-test into oprf-test-utils and oprf-test, split oprf-dev-client into oprf-dev-client lib and example bin ([#370](https://github.com/TaceoLabs/oprf-service/pull/370)) - ([5ca9019](https://github.com/TaceoLabs/oprf-service/commit/5ca90197fba1f19d0e74f595d383695d111dcbfb))

### ⚙️ Miscellaneous Tasks


- Prepare crates for publishing - ([3b5a066](https://github.com/TaceoLabs/oprf-service/commit/3b5a066f09041e89a3b8371cddde4c50fad7407a))
- Updated readme - ([279f20e](https://github.com/TaceoLabs/oprf-service/commit/279f20ef722aecebc8a2a9f58a9688c4d2f88c80))
- Fixed docs - ([eff3fa3](https://github.com/TaceoLabs/oprf-service/commit/eff3fa39658a3e2f85061270bdfe834f2762d9e4))
- Removed blinding_factor re-export from client - ([32035b8](https://github.com/TaceoLabs/oprf-service/commit/32035b861caa8da2c9c7fe983ac951a6902cf6b0))


## [0.3.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.2.0...taceo-oprf-client-v0.3.0)

### ⛰️ Features


- [**breaking**] Receive OprfPublicKey during distributed_oprf ([#366](https://github.com/TaceoLabs/oprf-service/pull/366)) - ([10eeb99](https://github.com/TaceoLabs/oprf-service/commit/10eeb999f2ab48f1ebe612b19745432c8239d73a))


## [0.2.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-client-v0.1.0...taceo-oprf-client-v0.2.0)

### ⛰️ Features


- [**breaking**] Client needs to send used protocol version in header ([#361](https://github.com/TaceoLabs/oprf-service/pull/361)) - ([e43bced](https://github.com/TaceoLabs/oprf-service/commit/e43bcedd35fb37752107982cd5c873e80457c21c))
- Replace contracts dir with submodule to oprf-key-registry repo - ([4138da2](https://github.com/TaceoLabs/oprf-service/commit/4138da2ad96597dd842ce9a826856da993892ff2))
- Add checks to ensure contributing parties are sorted and unique. - ([5dd4905](https://github.com/TaceoLabs/oprf-service/commit/5dd490517f774458ce11894174c45bcffc9dabdb))

### 🐛 Bug Fixes


- Better error message in ws read - ([23abab5](https://github.com/TaceoLabs/oprf-service/commit/23abab5ddcbe9d234996c730f780bff4b70f139e))
- Combine_proofs asks for contributing_parties - ([ea0354c](https://github.com/TaceoLabs/oprf-service/commit/ea0354c9577dcbccf4365c45ca3fdc9842bbf664))
- Lack of uniqueness check of party ID’s when computing lagrange - ([e98d9e3](https://github.com/TaceoLabs/oprf-service/commit/e98d9e35e6c06e999a7d90b4e75030c0929f8d13))

### ⚙️ Miscellaneous Tasks


- Rename submodule to contracts - ([e58e29a](https://github.com/TaceoLabs/oprf-service/commit/e58e29a3eba67e68ab69de2093c689060a7bb881))

