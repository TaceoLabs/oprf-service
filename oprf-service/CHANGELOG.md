# Changelog

## [Unreleased]

## [0.21.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.20.0...taceo-oprf-service-v0.21.0)

### 🚜 Refactor


- *(client)* [**breaking**] Return a struct from distributed_oprf_core - ([1eb8004](https://github.com/TaceoLabs/oprf-service/commit/1eb8004ca57aa7fe0cf36cf00f223f70bdc0790f))
- *(core)* [**breaking**] Bind the Lagrange helpers on the ciphersuite - ([089781c](https://github.com/TaceoLabs/oprf-service/commit/089781cabcb53668479b012c6af077c4ac1990ba))
- *(service,client)* Take the evaluation point from PartyId - ([ddb6e9f](https://github.com/TaceoLabs/oprf-service/commit/ddb6e9f1b90ddeccc657038e7dd623be3b42cd54))
- *(service,store,key-gen)* [**breaking**] Adapt to the generic core - ([9eafb07](https://github.com/TaceoLabs/oprf-service/commit/9eafb078e42682ec87fdf4cc66065f5684c3838c))
- *(types,service)* [**breaking**] Let OprfKeyMaterial hold the validated public key - ([f80a8da](https://github.com/TaceoLabs/oprf-service/commit/f80a8dae7b15bb38b3937cab9d319610175f0604))
- Deny missing_docs through the workspace lints - ([f4a49f8](https://github.com/TaceoLabs/oprf-service/commit/f4a49f82df293e1f853206184e4821da0e22e777))

### 🏗️ Build


- Pin min requiered version for PartyId move - ([1a13e54](https://github.com/TaceoLabs/oprf-service/commit/1a13e546cf78de2f0f44983d2f44cd8bf8a208c7))

### 📚 Documentation


- Mention the ciphersuite abstraction - ([edf3c85](https://github.com/TaceoLabs/oprf-service/commit/edf3c85be6ba80beb2c460b8b2b1ce0ad5b07301))

### ⚙️ Miscellaneous Tasks


- *(key-gen-v2)* Wire the crate into lint, release-plz and README - ([0b4834f](https://github.com/TaceoLabs/oprf-service/commit/0b4834f9dea84dc8f013f41fb57585b4860daa7c))
- Install the contract dependencies with soldeer - ([7ebd096](https://github.com/TaceoLabs/oprf-service/commit/7ebd0966034ca1973a16de92f88d20c46513fb75))


## [0.20.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.5...taceo-oprf-service-v0.20.0)

### ⛰️ Features


- *(service)* [**breaking**] Read shares through the storage envelope - ([1c8b6db](https://github.com/TaceoLabs/oprf-service/commit/1c8b6dba41280463ed994f5862f25bc60fe348a8))
- *(store)* [**breaking**] Wrap data keys under a local master key without AWS KMS - ([9860309](https://github.com/TaceoLabs/oprf-service/commit/98603098f7e0ee2c29ec4ca1e148c983961e464b))

### 🚜 Refactor


- *(store)* [**breaking**] Share the storage read config between node and key-gen - ([d8b2613](https://github.com/TaceoLabs/oprf-service/commit/d8b2613f78011bb485ce1ba474d65e25bc0763aa))
- Simplify kms retries in service - ([fe4b85c](https://github.com/TaceoLabs/oprf-service/commit/fe4b85c01f13384dd35ea0bd7cb51d64b8878102))
- [**breaking**] Parse storage configs and prepare key-gen storage at init - ([e543b1b](https://github.com/TaceoLabs/oprf-service/commit/e543b1b207283d4ca56019eda0b37d621f80ae51))
- [**breaking**] Drop chain id and registry from the storage AAD - ([ed3627e](https://github.com/TaceoLabs/oprf-service/commit/ed3627e60a6f3e952997aba812c2e6fce69d0e8f))

### 🧪 Testing


- Cover the storage upgrade end to end with the real binaries - ([1ba461c](https://github.com/TaceoLabs/oprf-service/commit/1ba461c3581f1193d2aa1f33687088562d96b64b))


## [0.19.5](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.4...taceo-oprf-service-v0.19.5)

### ⛰️ Features


- *(service)* Derive shared trace id from request id [TAC-1736] ([#813](https://github.com/TaceoLabs/oprf-service/pull/813)) - ([b5cae70](https://github.com/TaceoLabs/oprf-service/commit/b5cae70be83fa24b454e7c118954e08329554813))
- *(store)* Add storage format column and data_keys table ([#808](https://github.com/TaceoLabs/oprf-service/pull/808)) - ([a100b06](https://github.com/TaceoLabs/oprf-service/commit/a100b061cc87afe55cb150ac995336f773beae52))

### 🚜 Refactor


- Use jiff over humantime - ([766c68c](https://github.com/TaceoLabs/oprf-service/commit/766c68c7b4936604c1d7d6f19dba0229792f1733))
- Share the database retry helper between key-gen and the node - ([c77af48](https://github.com/TaceoLabs/oprf-service/commit/c77af4801f20180d6eaef23a09ff6b7081ceec7b))
- Read shares through oprf-store - ([780972e](https://github.com/TaceoLabs/oprf-service/commit/780972ec9433c6f69c92a273dc87a0f5416501e9))
- Move migrations, codec and retry helpers into oprf-store - ([65838d2](https://github.com/TaceoLabs/oprf-service/commit/65838d268f1edeb56cdf01c3d335c0f6439c7297))

### 🏗️ Build


- *(service)* Drop unused dependencies - ([a182800](https://github.com/TaceoLabs/oprf-service/commit/a182800a8738e8d9bec26b3dca32e8e237e12068))

### 📚 Documentation


- Highlight that jiff doesn't support formats larger than hour - ([4aecff0](https://github.com/TaceoLabs/oprf-service/commit/4aecff098d69678ee2f4971051c3ea8a20c0c735))

### ⚙️ Miscellaneous Tasks


- Remove cargo-machete info in Cargo.toml - ([ea1d4bb](https://github.com/TaceoLabs/oprf-service/commit/ea1d4bba50e8a1f78102685edcf54473c1fc3f3e))


## [0.19.4](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.3...taceo-oprf-service-v0.19.4)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.19.3](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.2...taceo-oprf-service-v0.19.3)

### 🧪 Testing


- Restructure tests after nodes-common bump - ([e603eee](https://github.com/TaceoLabs/oprf-service/commit/e603eee8500ab872360dc75d9afe8d025a23f893))


## [0.19.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.1...taceo-oprf-service-v0.19.2)

### 🚜 Refactor


- *(key-gen,node)* Update metric keys and exposes macro for downstream - ([dc68418](https://github.com/TaceoLabs/oprf-service/commit/dc68418f5bddf82591cb50e41d7c475ed7352b01))

### 🏗️ Build


- *(deps)* Bump to arkworks 0.6.0 - ([cf6612d](https://github.com/TaceoLabs/oprf-service/commit/cf6612dda62afa7a78ee481697eb345f9dad896c))


## [0.19.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.19.0...taceo-oprf-service-v0.19.1)

### ⚙️ Miscellaneous Tasks


- Updated the following local packages: taceo-oprf-types - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.19.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.18.2...taceo-oprf-service-v0.19.0)

### ⛰️ Features


- *(node)* Add delegate route, builder method and tests - ([8ee67a8](https://github.com/TaceoLabs/oprf-service/commit/8ee67a888b50bc2adff78a045b383d3244e4c82f))
- *(service)* [**breaking**] Pass version_str to builder to get downstream version instead of service ([#681](https://github.com/TaceoLabs/oprf-service/pull/681)) - ([f964b82](https://github.com/TaceoLabs/oprf-service/commit/f964b82c5132e99901ffb946f7ef2f180c1f5f6e))

### 🚜 Refactor


- *(service)* [**breaking**] Remove dead i am alive config - ([6d8ee7e](https://github.com/TaceoLabs/oprf-service/commit/6d8ee7e5a9c0de74bcc04b72de9b7338789a8fc6))

### 🧪 Testing


- *(service)* Move integration tests - ([52e5989](https://github.com/TaceoLabs/oprf-service/commit/52e5989e4c59f09174c683e22796c80020736aea))
- Cleanup tests in test-crate - ([e41831b](https://github.com/TaceoLabs/oprf-service/commit/e41831b3a511344dfbf715a5b14be145c747995c))

### ⚙️ Miscellaneous Tasks


- *(clippy)* Moved clippy lints to Cargo.toml ([#704](https://github.com/TaceoLabs/oprf-service/pull/704)) - ([f72f802](https://github.com/TaceoLabs/oprf-service/commit/f72f802bfa5948d58050b553d422aa7aadbdbb27))
- Clippy fmt - ([5512810](https://github.com/TaceoLabs/oprf-service/commit/55128108202a564e9f7fa38b0a1fde110e3c305d))


## [0.18.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.18.1...taceo-oprf-service-v0.18.2)

### 🚜 Refactor


- *(node)* Graceful shutdown fix for web-sockets - ([a5692a8](https://github.com/TaceoLabs/oprf-service/commit/a5692a87784f07a7d561f3d90fa85a53dfdec9eb))


## [0.18.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.18.0...taceo-oprf-service-v0.18.1)

### 🐛 Bug Fixes


- *(service)* Wait for close frame after sending one - ([5b74637](https://github.com/TaceoLabs/oprf-service/commit/5b74637309aa6d9490d1abd84a97801329c37516))


## [0.18.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.17.0...taceo-oprf-service-v0.18.0)

### 🚜 Refactor


- *(node)* [**breaking**] Remove i_am_alive task - ([c5b0de7](https://github.com/TaceoLabs/oprf-service/commit/c5b0de7a2c307c012a5dc6efdedbef6cde8feebe))
- *(node)* [**breaking**] Drop unused deps and use string for address - ([348a13e](https://github.com/TaceoLabs/oprf-service/commit/348a13eb9cb1463159fe0ba617ace1b1dbbc0150))
- *(node)* [**breaking**] Builder for oprf-service not fallible anymore ([#650](https://github.com/TaceoLabs/oprf-service/pull/650)) - ([878d3c7](https://github.com/TaceoLabs/oprf-service/commit/878d3c7afcf1a53357eee1d79f2cd3f00b1e795c))

### 🏗️ Build


- *(deps)* Add transitve deps for umbrella - ([92b4e4f](https://github.com/TaceoLabs/oprf-service/commit/92b4e4fe00ed25b08d34c8c855d42b7fcacf8ec4))

### 🧪 Testing


- Removed dead test - ([64c555c](https://github.com/TaceoLabs/oprf-service/commit/64c555c886f307fa876934428e20941446005fac))


## [0.17.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.16.2...taceo-oprf-service-v0.17.0)

### 🚜 Refactor


- *(node)* Update metrics for OPRF key cache ([#636](https://github.com/TaceoLabs/oprf-service/pull/636)) - ([49c3b9b](https://github.com/TaceoLabs/oprf-service/commit/49c3b9bdd4112c34abd1a1bb4d3e3568ddc57ba1))
- [**breaking**] Remove test secret manager from integration tests and use postgres testcontainer ([#633](https://github.com/TaceoLabs/oprf-service/pull/633)) - ([3b027da](https://github.com/TaceoLabs/oprf-service/commit/3b027dabd2226b26bbe2916018f50e1791dd889b))

### ⚙️ Miscellaneous Tasks


- *(node)* Session timeout put to trace ([#638](https://github.com/TaceoLabs/oprf-service/pull/638)) - ([26c3c15](https://github.com/TaceoLabs/oprf-service/commit/26c3c157f2dabb69f8f42d948297ca5c2eb17c05))
- *(taceo-oprf-test-utils)* Release v0.14.0 ([#646](https://github.com/TaceoLabs/oprf-service/pull/646)) - ([857b8c6](https://github.com/TaceoLabs/oprf-service/commit/857b8c6eb1d989a72d82d41526ba691030a65bd6))
- Set service publish to true again ([#647](https://github.com/TaceoLabs/oprf-service/pull/647)) - ([63b28b4](https://github.com/TaceoLabs/oprf-service/commit/63b28b44d301c9cb80687f24fdb78f4f79e22a6a))
- Prepare test-utils release ([#645](https://github.com/TaceoLabs/oprf-service/pull/645)) - ([f9e6ece](https://github.com/TaceoLabs/oprf-service/commit/f9e6ece5df0207b248e97ee8c7c873f6d3259948))


## [0.16.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.16.1...taceo-oprf-service-v0.16.2)

### ⛰️ Features


- *(node)* Add CORS layer for health and info routes - ([26e258e](https://github.com/TaceoLabs/oprf-service/commit/26e258e410d4ce9c3f4f1452aa16306bf541b510))


## [0.16.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.16.0...taceo-oprf-service-v0.16.1)

### ⚙️ Miscellaneous Tasks


- Update Cargo.toml dependencies - ([0000000](https://github.com/TaceoLabs/oprf-service/commit/0000000))


## [0.16.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.15.0...taceo-oprf-service-v0.16.0)

### 🚜 Refactor


- *(node)* [**breaking**] Remove key-event-watcher and on-chain completly - ([c065386](https://github.com/TaceoLabs/oprf-service/commit/c0653869d669906cf8f8e233ccd55c70c3be58f1))
- *(service)* [**breaking**] Cleanup imports and re-exports - ([58f7eff](https://github.com/TaceoLabs/oprf-service/commit/58f7effdd3f13459aebb53297366782b8c09098a))
- Swapped client version predecence + unify error logs in repo - ([47c9a06](https://github.com/TaceoLabs/oprf-service/commit/47c9a062bc063e577ea28f8253601b062537ae4d))

### 🧪 Testing


- Add local dd setup - ([0979703](https://github.com/TaceoLabs/oprf-service/commit/0979703af3174d5b010fc795077cc6c0e90bef30))

### ⚙️ Miscellaneous Tasks


- *(node)* Add new metric and set success message to trace - ([0165f93](https://github.com/TaceoLabs/oprf-service/commit/0165f93626747e81e94f8fa8d3afe0041036ad60))
- Set publish true again for umbrella + service ([#617](https://github.com/TaceoLabs/oprf-service/pull/617)) - ([587ef12](https://github.com/TaceoLabs/oprf-service/commit/587ef128404ef60e9b871643e0b85cc136595e33))
- Publish false to fix release - ([51f4cbb](https://github.com/TaceoLabs/oprf-service/commit/51f4cbb689ff13537c3d24b1074ee651f3f524f5))
- Remarks bugbot - ([ef2f4df](https://github.com/TaceoLabs/oprf-service/commit/ef2f4df172817f40e3855bcaa289fb8d0055b7f0))


## [0.15.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.14.0...taceo-oprf-service-v0.15.0)

### 🚜 Refactor


- *(key-gen)* [**breaking**] Add backfill logic and restructure DB ([#586](https://github.com/TaceoLabs/oprf-service/pull/586)) - ([bba1ce7](https://github.com/TaceoLabs/oprf-service/commit/bba1ce7843a1da82280293db5d720084a9eb9d5a))
- Replace nodes-observability with telemetry-batteries ([#590](https://github.com/TaceoLabs/oprf-service/pull/590)) - ([5eae3b1](https://github.com/TaceoLabs/oprf-service/commit/5eae3b152129e4795b326504c54ef829368f7816))

### 📚 Documentation


- Fix Readme badge ([#591](https://github.com/TaceoLabs/oprf-service/pull/591)) - ([e99d785](https://github.com/TaceoLabs/oprf-service/commit/e99d785277891c5f3cefe0aeead4b2a9c465d9e8))
- Update Readme with oprf-circom repo - ([bb0ac61](https://github.com/TaceoLabs/oprf-service/commit/bb0ac617afcce24da989a8cd8bfebe4a8d6515e0))

### 🧪 Testing


- Add backfill test script ([#587](https://github.com/TaceoLabs/oprf-service/pull/587)) - ([28534f9](https://github.com/TaceoLabs/oprf-service/commit/28534f9571cc62693ed3a2a04887a65c3281290f))

### ⚙️ Miscellaneous Tasks


- Remove Circom source tree and CI workflow - ([7ee673a](https://github.com/TaceoLabs/oprf-service/commit/7ee673a1542199b2ed30c4bc6494e5fd5d3a2b19))
- Remove Noir circuits and CI workflow ([#577](https://github.com/TaceoLabs/oprf-service/pull/577)) - ([5c1b255](https://github.com/TaceoLabs/oprf-service/commit/5c1b2558847fadf1e00e522e39ee2b086fec1adf))


## [0.14.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.13.1...taceo-oprf-service-v0.14.0)

### 🚜 Refactor


- *(key-gen)* [**breaking**] Persist intermediates in secret-manager - ([43a8a32](https://github.com/TaceoLabs/oprf-service/commit/43a8a322d4ca1ff7f28ad7dfe40674bacb580807))

### 🏗️ Build


- *(deps)* Reduce alloy deps to minimal needed feature sets ([#567](https://github.com/TaceoLabs/oprf-service/pull/567)) - ([ce56cff](https://github.com/TaceoLabs/oprf-service/commit/ce56cffe9e1a4143f6c5a8e2c4e6bbaa57e5867e))
- *(key-gen,service)* Add rustls feature for alloy - ([94e48cb](https://github.com/TaceoLabs/oprf-service/commit/94e48cb6e8c634ab290e7f917960cbfed60f5a2a))
- *(key-gen,service)* [**breaking**] Bump to alloy version 2.0.0 and nodes-common 0.5 - ([4388bd9](https://github.com/TaceoLabs/oprf-service/commit/4388bd9e87b132faed0e2e1fbbefc31e2a60bae2))

### 🧪 Testing


- *(service)* Cleanup tests move integration -> unit - ([dce68f4](https://github.com/TaceoLabs/oprf-service/commit/dce68f40610f9904bd30c24ee394c95f8233ac05))

### ⚙️ Miscellaneous Tasks


- *(client)* Remove unnecessary silent close on CloseFrame - ([d6180a4](https://github.com/TaceoLabs/oprf-service/commit/d6180a4c0c5cbfcad31dec2640ff3ab9e83b3a50))
- *(key-gen,service)* Use from_mins over from_secs - ([5fc6ebe](https://github.com/TaceoLabs/oprf-service/commit/5fc6ebeb313d2ee1a0194f7417ce3a02375471c7))


## [0.13.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.13.0...taceo-oprf-service-v0.13.1)

### ⛰️ Features


- *(node)* Add http level request timeout - ([fbaa405](https://github.com/TaceoLabs/oprf-service/commit/fbaa405b8c4b547a5293fa5e93ff045a2749eb4b))

### ⚙️ Miscellaneous Tasks


- Updated readme - ([e79b000](https://github.com/TaceoLabs/oprf-service/commit/e79b000f72a5beb2b6393e88e24414a3f1ea16dd))


## [0.13.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.12.0...taceo-oprf-service-v0.13.0)

### 🚜 Refactor


- *(dev-client)* [**breaking**] Remove test-utils dep - ([bb5f8bf](https://github.com/TaceoLabs/oprf-service/commit/bb5f8bfe9f09cafd89158304bb08c67a212c8975))
- Refactor!(test-utils): remvoe test-secert-manager macros - ([590b83a](https://github.com/TaceoLabs/oprf-service/commit/590b83a33dbe5d1aa7f8a994fc3eb9cac0326c14))


## [0.12.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.11.0...taceo-oprf-service-v0.12.0)

### 🐛 Bug Fixes


- *(oprf)* Add a check that user doesn't switch encoding between round 1 and 2 - ([1932a64](https://github.com/TaceoLabs/oprf-service/commit/1932a64148ff05fa4f52cc16e269033a7148f781))

### 🚜 Refactor


- *(service)* [**breaking**] Removed the refresh-tasks - ([d2a8935](https://github.com/TaceoLabs/oprf-service/commit/d2a8935e0dd5999581b0571e5becced75527523e))
- [**breaking**] Remove AWS secretmanager backend and `aws-*` crates - ([011bf1f](https://github.com/TaceoLabs/oprf-service/commit/011bf1fc6bbfab086d5028020e63859a9105dfba))
- Refactor!(service): also use nodes-common web3 provider in service ([#532](https://github.com/TaceoLabs/oprf-service/pull/532)) - ([77176a3](https://github.com/TaceoLabs/oprf-service/commit/77176a3f6a1ecc44e2e336a903bc5e8317aa2e27))

### ⚙️ Miscellaneous Tasks


- *(key-gen, service)* Updated tracing for postgres secret-manager - ([c9ca5ba](https://github.com/TaceoLabs/oprf-service/commit/c9ca5ba3f3f7313c9461092db9107a93a57d4b2b))
- *(service)* Update close_frame_message macro in service - ([698e211](https://github.com/TaceoLabs/oprf-service/commit/698e2118008c684ae1b119281ecea05f241f4025))
- Cleanup Cargo.toml, Readme, update setup script and cargo deny - ([e7f47cb](https://github.com/TaceoLabs/oprf-service/commit/e7f47cb17d3e2171e119d3fe0913a75890e344e8))


## [0.11.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.10.1...taceo-oprf-service-v0.11.0)

### ⛰️ Features


- Feat(service,types)! added more fine-grained error codes - ([a8b95dd](https://github.com/TaceoLabs/oprf-service/commit/a8b95ddd3ea3b6df67f5b1e8f182a73a699f18ed))

### 🚜 Refactor


- *(node)* Updated log events - ([353d90c](https://github.com/TaceoLabs/oprf-service/commit/353d90c8b06d23ef7a3e71a9992b103623659ed7))

### ⚙️ Miscellaneous Tasks


- *(service)* Removed tracing element that was never recorded - ([0f21e62](https://github.com/TaceoLabs/oprf-service/commit/0f21e624bfce2ddc05d5e888d691a68889cecc3b))
- Pin old localstack version ([#527](https://github.com/TaceoLabs/oprf-service/pull/527)) - ([fed00a3](https://github.com/TaceoLabs/oprf-service/commit/fed00a3b083f125ea5e657f065ecbe047ee9ec71))
- Fixed a typo - ([5c21f6c](https://github.com/TaceoLabs/oprf-service/commit/5c21f6c83f1e39bbbd1a974e86cd400d59a071b7))
- Renamed example - ([82f2a6d](https://github.com/TaceoLabs/oprf-service/commit/82f2a6dd03e7ffe6f16668b09b7b2732aac0922f))


## [0.10.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.10.0...taceo-oprf-service-v0.10.1)

### 🐛 Bug Fixes


- Uses correct header name again ([#518](https://github.com/TaceoLabs/oprf-service/pull/518)) - ([4a2fd52](https://github.com/TaceoLabs/oprf-service/commit/4a2fd525d55c325456045edc1f0a86bccdb33dd1))


## [0.10.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.9.2...taceo-oprf-service-v0.10.0)

### 🚜 Refactor


- *(core)* [**breaking**] Enabled prod level clippy lints for core - ([52996dc](https://github.com/TaceoLabs/oprf-service/commit/52996dceac894ca3bdf7582d7e61806065790bfc))
- *(node)* [**breaking**] Removed error type from secret-manager for retry - ([f361b04](https://github.com/TaceoLabs/oprf-service/commit/f361b045543b195468849a483ccda3d5a8c42c88))
- *(node)* [**breaking**] Enabled prod level clippy lints for service - ([3f835a2](https://github.com/TaceoLabs/oprf-service/commit/3f835a24298aab9db54d8621cdfd9253df6cd2b0))
- *(test-utils)* [**breaking**] Refactor service_test_secret_manager macro - ([6bd6e27](https://github.com/TaceoLabs/oprf-service/commit/6bd6e2735191746061a199759f50f0f1e166c479))
- *(types)* [**breaking**] Enabled prod level clippy lints for types - ([7f97b0b](https://github.com/TaceoLabs/oprf-service/commit/7f97b0b53a4949bc36b022dadba6680abe9b3426))
- Removed health/info routes and uses nodes-common - ([ac1d534](https://github.com/TaceoLabs/oprf-service/commit/ac1d534258c0675e2bd0ee4fcfbe5becdb7e21c7))
- [**breaking**] Move from clap to config [TAC-475] ([#506](https://github.com/TaceoLabs/oprf-service/pull/506)) - ([d33a65b](https://github.com/TaceoLabs/oprf-service/commit/d33a65bdce4d3dcc7c2f4067be52313b8f470447))

### 🧪 Testing


- Updated runtime for tokio::test - ([7383204](https://github.com/TaceoLabs/oprf-service/commit/7383204fb460acdc13709c1b4fdec31077192888))

### ⚙️ Miscellaneous Tasks


- Small fixes to allow compat for downstream ([#514](https://github.com/TaceoLabs/oprf-service/pull/514)) - ([a39850d](https://github.com/TaceoLabs/oprf-service/commit/a39850de605376c0493507d958c2ae605b62e269))


## [0.9.2](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.9.1...taceo-oprf-service-v0.9.2)

### ⛰️ Features


- *(oprf-client)* Add WASM WebSocket support via gloo-net ([#488](https://github.com/TaceoLabs/oprf-service/pull/488)) - ([7fa5961](https://github.com/TaceoLabs/oprf-service/commit/7fa59613fca491f1ea96b2d2b0836772a1ccde31))


## [0.9.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.9.0...taceo-oprf-service-v0.9.1)

### ⛰️ Features


- Added possibility to send client version as query param ([#490](https://github.com/TaceoLabs/oprf-service/pull/490)) - ([7f807f2](https://github.com/TaceoLabs/oprf-service/commit/7f807f20c55a25afad167d58c332e1b1b05fd7e3))

### 📚 Documentation


- Update Readme to reflect state of repository. ([#494](https://github.com/TaceoLabs/oprf-service/pull/494)) - ([4cb63b0](https://github.com/TaceoLabs/oprf-service/commit/4cb63b02f4615bdb1c3a7cf90d61828b5daf439e))

### ⚙️ Miscellaneous Tasks


- Removed three postgres instances from e2e-test ([#486](https://github.com/TaceoLabs/oprf-service/pull/486)) - ([ffd8f81](https://github.com/TaceoLabs/oprf-service/commit/ffd8f8133a03ee288f039566490e6bca21681395))


## [0.9.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.8.0...taceo-oprf-service-v0.9.0)

### ⛰️ Features


- Emit I-am-alive metrics for key-gen and service ([#476](https://github.com/TaceoLabs/oprf-service/pull/476)) - ([382c923](https://github.com/TaceoLabs/oprf-service/commit/382c92394feeef30ca926c54d003913239f11c78))


## [0.8.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.7.1...taceo-oprf-service-v0.8.0)

### 🚜 Refactor


- [**breaking**] Removed region from config + endpoint - ([f3bb057](https://github.com/TaceoLabs/oprf-service/commit/f3bb057784d415baf575c8991be295e4f5176924))
- Some more tracing cleanup in key_event_watchers - ([84a73ce](https://github.com/TaceoLabs/oprf-service/commit/84a73ce89d11586c44a06c39964e7860b4b9ae22))
- Tracing clarity restructure - ([22c4c68](https://github.com/TaceoLabs/oprf-service/commit/22c4c68c183db344bc590bb7f0be6fe2bdcfc6eb))

### 🧪 Testing


- Add exhaustive tests for node ([#456](https://github.com/TaceoLabs/oprf-service/pull/456)) - ([cb42ef9](https://github.com/TaceoLabs/oprf-service/commit/cb42ef99722da5a56944ced275fde42ae508776e))

### ⚙️ Miscellaneous Tasks


- Added auth counter metric from other repo - ([0c8def2](https://github.com/TaceoLabs/oprf-service/commit/0c8def2a0815f5634251b420b3b31edc18997447))
- Created span for refresh task - ([1d69f80](https://github.com/TaceoLabs/oprf-service/commit/1d69f8020667638f5b1e5eeba3fd2a73f3462014))


## [0.7.1](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.7.0...taceo-oprf-service-v0.7.1)

### 🚜 Refactor


- Removed ready check + log close reason for key-event-watcher - ([31cc24f](https://github.com/TaceoLabs/oprf-service/commit/31cc24fcb757d7e743b7e51875a8a2a5cb2c95ca))


## [0.7.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.6.0...taceo-oprf-service-v0.7.0)

### ⛰️ Features


- [**breaking**] Add task that periodically refreshes shares for nodes - ([68a0344](https://github.com/TaceoLabs/oprf-service/commit/68a034422c75bfab4b21641a4e3acc76803e8cd9))

### 🐛 Bug Fixes


- Key-material-store refuses to roll back when older share ([#445](https://github.com/TaceoLabs/oprf-service/pull/445)) - ([11ff80f](https://github.com/TaceoLabs/oprf-service/commit/11ff80fbcbe2af56b819c84c3afc2dd3becb8297))

### 🚜 Refactor


- Uses soft delete over hard delete of shares now - ([319fc77](https://github.com/TaceoLabs/oprf-service/commit/319fc77b5a17dd4c8b1de2235d378d9b2d99db96))
- [**breaking**] Cleanup (remarks DK) - ([ec2a3de](https://github.com/TaceoLabs/oprf-service/commit/ec2a3defa6bc5e01bafd595628d2add281885e35))
- [**breaking**] Uses constant backoff for DB queries in service/key-gen - ([cf919d0](https://github.com/TaceoLabs/oprf-service/commit/cf919d0e49222c363b5cb9a18b2c45fd3358a415))
- [**breaking**] Make max_db_connections + acquire timeout configureable - ([db4167a](https://github.com/TaceoLabs/oprf-service/commit/db4167a08b1b4e5d3e05b92c0b154027aa95c040))
- Make poll interval configurable from oprf-node to secret-manager - ([381126e](https://github.com/TaceoLabs/oprf-service/commit/381126e6578359f963f5d7f650c37a72ffd76ff1))

### 🧪 Testing


- Added unit tests for delete in oprf-service - ([a4606c6](https://github.com/TaceoLabs/oprf-service/commit/a4606c62a96e5a44f3e7c3663d06f4d2529a4dde))

### ⚙️ Miscellaneous Tasks


- Renamed paramater name in reload - ([4496d05](https://github.com/TaceoLabs/oprf-service/commit/4496d05fc80f8a6c798f898f566ab9c4924c093b))


## [0.6.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.5.0...taceo-oprf-service-v0.6.0)

### 🐛 Bug Fixes


- Prevents empty schema name for postgres secret-manager ([#423](https://github.com/TaceoLabs/oprf-service/pull/423)) - ([b71d25a](https://github.com/TaceoLabs/oprf-service/commit/b71d25a88f58728f0548d12bd27e04d9c4c2528d))

### 🚜 Refactor


- [**breaking**] Auth-module trait now returns the OPRF key id and removed from req ([#433](https://github.com/TaceoLabs/oprf-service/pull/433)) - ([1428e3d](https://github.com/TaceoLabs/oprf-service/commit/1428e3daf88b779838610e1e7b380b48293b006b))
- [**breaking**] Removed StartedServices and moved to nodes-common ([#431](https://github.com/TaceoLabs/oprf-service/pull/431)) - ([c3d065e](https://github.com/TaceoLabs/oprf-service/commit/c3d065e7dd17ee6ddde756c18498d12e50d66cc0))

### 🧪 Testing


- More tests for key-gen event watcher - ([78727c5](https://github.com/TaceoLabs/oprf-service/commit/78727c5dc9be57ebcf814694b6752efaee28ba4b))


## [0.5.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.4.0...taceo-oprf-service-v0.5.0)

### ⛰️ Features


- Make namespace configurable for postgres secret-manager - ([44474ab](https://github.com/TaceoLabs/oprf-service/commit/44474aba5efe8c159ed334aff72bbf0d4edae6e6))
- Add postgres secret-manager in service - ([3f920bd](https://github.com/TaceoLabs/oprf-service/commit/3f920bd890aea3b0307587d7851cdeaa5d82b4b7))

### 🐛 Bug Fixes


- Fixes an endless loop bug in an async task - ([5092e31](https://github.com/TaceoLabs/oprf-service/commit/5092e317a0de9a65dfa1d86a40d0adc12394117d))

### 🚜 Refactor


- Moved migrations to key-gen folder - ([7b040cb](https://github.com/TaceoLabs/oprf-service/commit/7b040cba208a15985a71d69e13f2ffbe470f9ad1))
- Move some configs to inner config - ([a1d436d](https://github.com/TaceoLabs/oprf-service/commit/a1d436dda4f4f69da704ddbc04f45d2dd6616f9e))
- Client now doesn't gracefully close the ws connections anymore - ([cc11858](https://github.com/TaceoLabs/oprf-service/commit/cc11858c071fc6cd2b4eda162570f888be209112))
- [**breaking**] Only store a single share in DB and in RAM - ([6af8d9c](https://github.com/TaceoLabs/oprf-service/commit/6af8d9c3cd34e455dda44ab42f02ce80af081a4a))
- Add zeroise on drop for ShareRow - ([c4b4588](https://github.com/TaceoLabs/oprf-service/commit/c4b45880f97f468d55c6c9c1170b72cdb497603b))
- [**breaking**] Switched secret-manager impl in key-gen/example-service - ([7706dfb](https://github.com/TaceoLabs/oprf-service/commit/7706dfb14278839b1f4c677711e9bf761c88f056))
- [**breaking**] Load address from secret-manager over config - ([7838777](https://github.com/TaceoLabs/oprf-service/commit/78387771c268c5f18b7331f825cb2fc1a16438fc))
- Added some public methods for key-material store - ([f768dbf](https://github.com/TaceoLabs/oprf-service/commit/f768dbf004fd66af43d933b34d40b6f26a309703))
- [**breaking**] Updated secret-manager trait for service - ([c134442](https://github.com/TaceoLabs/oprf-service/commit/c1344427327b0bd5176491839ec4c7c42d2b547d))

### 📚 Documentation


- Add Secret Management section to README - ([04dd050](https://github.com/TaceoLabs/oprf-service/commit/04dd050c65b69d31e61c12a3e07a18011844c076))

### 🧪 Testing


- Fixes the test for schema integrations - ([6c43f15](https://github.com/TaceoLabs/oprf-service/commit/6c43f151c0278d7bb5712eec3f1511d94191f113))
- Moved secret-manager to unit tests again - ([873bc72](https://github.com/TaceoLabs/oprf-service/commit/873bc725db46e29c3dfc5a7131bac535229ea06f))
- Add test for load_address for postgres secret-manager - ([c39a316](https://github.com/TaceoLabs/oprf-service/commit/c39a3164cbc507cd50fc70a850df1dd4a79da67f))
- Add tests for postgres secret-manager in service - ([15c47f5](https://github.com/TaceoLabs/oprf-service/commit/15c47f591a5fefc05a9b72becb90d4140d1587f4))

### ⚙️ Miscellaneous Tasks


- Fixed a log message - ([2b8b3d6](https://github.com/TaceoLabs/oprf-service/commit/2b8b3d60dfdfbe359dd389f58c424973b2a8fdbf))
- Update docs and typos - ([7031b3c](https://github.com/TaceoLabs/oprf-service/commit/7031b3cb846a6799aa5fe0aea07719b21d7c85d1))

### Build


- *(deps)* Use tls-rustls-aws-lc-rs feature for sqlx - ([3723c12](https://github.com/TaceoLabs/oprf-service/commit/3723c12cf9853a35d35b971ed2aa4e50e6f60f36))


## [0.4.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.3.0...taceo-oprf-service-v0.4.0)

### ⛰️ Features


- Move TestSecretManager trait impls to oprf-test-utils again ([#407](https://github.com/TaceoLabs/oprf-service/pull/407)) - ([76ad208](https://github.com/TaceoLabs/oprf-service/commit/76ad208206bd6594b4361e956e2835740595334c))
- [**breaking**] Add support for multiple OPRF modules per OPRF service ([#401](https://github.com/TaceoLabs/oprf-service/pull/401)) - ([eea5a1e](https://github.com/TaceoLabs/oprf-service/commit/eea5a1ef330cbe34beb50d6bc16f8526bf5399f7))
- Add metric for OprfRequestAuth verify time ([#389](https://github.com/TaceoLabs/oprf-service/pull/389)) - ([45c48fa](https://github.com/TaceoLabs/oprf-service/commit/45c48fa80ec842c660421be71ef480535c0c1cf2))

### 🚜 Refactor


- Removed example crates - ([23479d8](https://github.com/TaceoLabs/oprf-service/commit/23479d88042d8239381a258d86db441235c3e554))
- Added example oprf-service/dev-client - ([0398347](https://github.com/TaceoLabs/oprf-service/commit/0398347e0bfefaf67d4d88d169cfe094a78545a8))
- [**breaking**] Remove v1 concept - ([2fe5324](https://github.com/TaceoLabs/oprf-service/commit/2fe5324a2a85be97873fca0ff5a698b7d31451d4))
- [**breaking**] Moved Auth trait definition to types-crate - ([d7aa19f](https://github.com/TaceoLabs/oprf-service/commit/d7aa19ffe82b4e175390c8e9afb21bd82878c206))
- [**breaking**] Split oprf-test into oprf-test-utils and oprf-test, split oprf-dev-client into oprf-dev-client lib and example bin ([#370](https://github.com/TaceoLabs/oprf-service/pull/370)) - ([5ca9019](https://github.com/TaceoLabs/oprf-service/commit/5ca90197fba1f19d0e74f595d383695d111dcbfb))

### 📚 Documentation


- Fix capitalization of TACEO:OPRF - ([181f2cd](https://github.com/TaceoLabs/oprf-service/commit/181f2cd7dc14d3d5383a7a2deaf8c57953c4302a))
- Updated docs after moving the auth service - ([5a071d1](https://github.com/TaceoLabs/oprf-service/commit/5a071d1a16f373333c1eaae27f77cd6ce8fde53e))
- Fixed two typos ([#402](https://github.com/TaceoLabs/oprf-service/pull/402)) - ([5bcee05](https://github.com/TaceoLabs/oprf-service/commit/5bcee0536320eb92c7e189531c200259b5ad46ec))

### 🧪 Testing


- Removed deps from test-utils to key-gen/service - ([4e349c9](https://github.com/TaceoLabs/oprf-service/commit/4e349c9b46e3d405cd4400fe127ba0df154525f0))
- [**breaking**] Added test setup and integration test-suites for key-gen + service - ([57b10fa](https://github.com/TaceoLabs/oprf-service/commit/57b10fa47eb3dc81cff6b96988fbbe7e99275080))

### ⚙️ Miscellaneous Tasks


- Prepare crates for publishing - ([3b5a066](https://github.com/TaceoLabs/oprf-service/commit/3b5a066f09041e89a3b8371cddde4c50fad7407a))
- Updated readme - ([279f20e](https://github.com/TaceoLabs/oprf-service/commit/279f20ef722aecebc8a2a9f58a9688c4d2f88c80))


## [0.3.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.2.0...taceo-oprf-service-v0.3.0)

### ⛰️ Features


- Improve oprf-service WS error responses [TAC-112] ([#380](https://github.com/TaceoLabs/oprf-service/pull/380)) - ([abfd9d6](https://github.com/TaceoLabs/oprf-service/commit/abfd9d6c14673efdfc641b75c6e59b1341044f57))
- Emit METRICS_ID_NODE_OPRF_SECRETS metric ([#384](https://github.com/TaceoLabs/oprf-service/pull/384)) - ([31f7720](https://github.com/TaceoLabs/oprf-service/commit/31f77206b7ccd8089d19d7b7d9bff4091a126a7d))
- [**breaking**] Fix number of share in OprfKeyMaterial to 2 ([#377](https://github.com/TaceoLabs/oprf-service/pull/377)) - ([d5e08b5](https://github.com/TaceoLabs/oprf-service/commit/d5e08b5fe5b7b08494f14269175627c1e9a59532))
- Added region route to oprf_nodes ([#379](https://github.com/TaceoLabs/oprf-service/pull/379)) - ([dc88acc](https://github.com/TaceoLabs/oprf-service/commit/dc88acc980423678f809df3211a24c17a44c380a))
- [**breaking**] Receive OprfPublicKey during distributed_oprf ([#366](https://github.com/TaceoLabs/oprf-service/pull/366)) - ([10eeb99](https://github.com/TaceoLabs/oprf-service/commit/10eeb999f2ab48f1ebe612b19745432c8239d73a))

### 🚜 Refactor


- [**breaking**] Update rust contract interface with new changes related to Library improvements - ([0ee6043](https://github.com/TaceoLabs/oprf-service/commit/0ee604395f48307e3bc4d8f7f899da35b64518fc))


## [0.2.0](https://github.com/TaceoLabs/oprf-service/compare/taceo-oprf-service-v0.1.0...taceo-oprf-service-v0.2.0)

### ⛰️ Features


- [**breaking**] Client needs to send used protocol version in header ([#361](https://github.com/TaceoLabs/oprf-service/pull/361)) - ([e43bced](https://github.com/TaceoLabs/oprf-service/commit/e43bcedd35fb37752107982cd5c873e80457c21c))
- Emit and add more metrics for oprf-node and oprf-key-gen ([#350](https://github.com/TaceoLabs/oprf-service/pull/350)) - ([d36e2d4](https://github.com/TaceoLabs/oprf-service/commit/d36e2d4c86f7d36d7837e708bf290815c61272a1))
- Replace contracts dir with submodule to oprf-key-registry repo - ([4138da2](https://github.com/TaceoLabs/oprf-service/commit/4138da2ad96597dd842ce9a826856da993892ff2))
- Add checks to ensure contributing parties are sorted and unique. - ([5dd4905](https://github.com/TaceoLabs/oprf-service/commit/5dd490517f774458ce11894174c45bcffc9dabdb))

### 🐛 Bug Fixes


- Started services now waits until event watcher started before sending 200 in key-gen - ([68dfe04](https://github.com/TaceoLabs/oprf-service/commit/68dfe0444a54a69a5ce67afce3f07a9ff62d0712))
- Started services now waits until all services started before sending 200 - ([7d2cd1e](https://github.com/TaceoLabs/oprf-service/commit/7d2cd1e4924cf2400ea811b35bffa920eadcd4e0))

### ⚙️ Miscellaneous Tasks


- Rename submodule to contracts - ([e58e29a](https://github.com/TaceoLabs/oprf-service/commit/e58e29a3eba67e68ab69de2093c689060a7bb881))

### Build


- *(deps)* Update alloy to 1.4.0 ([#356](https://github.com/TaceoLabs/oprf-service/pull/356)) - ([fcdfaf4](https://github.com/TaceoLabs/oprf-service/commit/fcdfaf4395a55b081f2b50132cb5cb6081036659))

