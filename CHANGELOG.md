# Changelog

## [0.9.5](https://github.com/matzegebbe/dex-token-broker/compare/v0.9.4...v0.9.5) (2026-12-15)


### Bug Fixes

* **security:** require Go 1.27.5 for source builds ([#76](https://github.com/matzegebbe/dex-token-broker/issues/76)) ([aac38cf](https://github.com/matzegebbe/dex-token-broker/commit/aac38cf045bae3464f79de3f987aeb69f9541f06))

## [0.9.4](https://github.com/matzegebbe/dex-token-broker/compare/v0.9.3...v0.9.4) (2026-11-19)


### Bug Fixes

* **ci:** sync Go toolchains with Docker updates ([#71](https://github.com/matzegebbe/dex-token-broker/issues/71)) ([e1dcdf3](https://github.com/matzegebbe/dex-token-broker/commit/e1dcdf3845a2d8c2fe5cb379dfcaeacfeafb8364))

## [0.9.3](https://github.com/matzegebbe/dex-token-broker/compare/v0.9.2...v0.9.3) (2026-10-20)


### Bug Fixes

* **deps:** update Go and security tooling ([#66](https://github.com/matzegebbe/dex-token-broker/issues/66)) ([d4faa5a](https://github.com/matzegebbe/dex-token-broker/commit/d4faa5a0866364a81c29f5d08bb53236c06ad248))

## [0.9.2](https://github.com/matzegebbe/dex-token-broker/compare/v0.9.1...v0.9.2) (2026-09-14)


### Bug Fixes

* repair release pipeline and harden CI security ([#60](https://github.com/matzegebbe/dex-token-broker/issues/60)) ([d3f5143](https://github.com/matzegebbe/dex-token-broker/commit/d3f51436d2c0dc7e16e6052b7f6508662b5bc355))

## [0.9.1](https://github.com/matzegebbe/dex-token-broker/compare/v0.9.0...v0.9.1) (2026-07-21)


### Bug Fixes

* **jwks:** retry after network errors ([#44](https://github.com/matzegebbe/dex-token-broker/issues/44)) ([490b410](https://github.com/matzegebbe/dex-token-broker/commit/490b41047154540c3f5d78984b193d122b191938))

## [0.9.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.8.2...v0.9.0) (2026-07-02)


### Features

* allow multi jwks ([#39](https://github.com/matzegebbe/dex-token-broker/issues/39)) ([1445da8](https://github.com/matzegebbe/dex-token-broker/commit/1445da8f455cb09ede9f088b6a73af98ba06cdd3))

## [0.8.2](https://github.com/matzegebbe/dex-token-broker/compare/v0.8.1...v0.8.2) (2026-06-25)


### Bug Fixes

* reject duplicate JWKS key IDs ([#37](https://github.com/matzegebbe/dex-token-broker/issues/37)) ([0c373bf](https://github.com/matzegebbe/dex-token-broker/commit/0c373bf500f6c0777d4c3b7bfabe8f015237c534))

## [0.8.1](https://github.com/matzegebbe/dex-token-broker/compare/v0.8.0...v0.8.1) (2026-06-25)


### Bug Fixes

* update Go toolchain for vuln fixes ([#35](https://github.com/matzegebbe/dex-token-broker/issues/35)) ([40e7199](https://github.com/matzegebbe/dex-token-broker/commit/40e719900fac8c3e318e743836418945c139d0cc))

## [0.8.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.7.0...v0.8.0) (2026-05-13)


### Features

* **docker:** bump golang from 1.26.2 to 1.26.3 ([#29](https://github.com/matzegebbe/dex-token-broker/issues/29)) ([208c182](https://github.com/matzegebbe/dex-token-broker/commit/208c18253644ef4534834f06c84e2b1ccac56232))

## [0.7.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.6.0...v0.7.0) (2026-04-27)


### Features

* **ci:** bump aquasecurity/trivy-action from 0.35.0 to 0.36.0 ([#26](https://github.com/matzegebbe/dex-token-broker/issues/26)) ([8042675](https://github.com/matzegebbe/dex-token-broker/commit/8042675c6f9bdfeb27c2fb4016dfe0cf6568d906))
* **ci:** bump googleapis/release-please-action from 4 to 5 ([#27](https://github.com/matzegebbe/dex-token-broker/issues/27)) ([a3b3830](https://github.com/matzegebbe/dex-token-broker/commit/a3b3830d222d3ca05047c1d3387895ccbc6ebe5d))

## [0.6.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.5.0...v0.6.0) (2026-04-09)


### Features

* allow setting static credentials independently ([#24](https://github.com/matzegebbe/dex-token-broker/issues/24)) ([c2cc7f7](https://github.com/matzegebbe/dex-token-broker/commit/c2cc7f7e4479da3b4c36af210b8d4183fd1b92cf))

## [0.5.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.4.1...v0.5.0) (2026-04-07)


### Features

* add debug logging for incoming and outgoing HTTP requests ([#22](https://github.com/matzegebbe/dex-token-broker/issues/22)) ([5e97edc](https://github.com/matzegebbe/dex-token-broker/commit/5e97edc7ee6eb4166e69e49925a1252e2c6a18c8))

## [0.4.1](https://github.com/matzegebbe/dex-token-broker/compare/v0.4.0...v0.4.1) (2026-04-03)


### Bug Fixes

* disable HTTP redirect following on token requests ([#20](https://github.com/matzegebbe/dex-token-broker/issues/20)) ([94f3d0d](https://github.com/matzegebbe/dex-token-broker/commit/94f3d0df5634abd5295167978f6cec68caaec474))

## [0.4.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.3.0...v0.4.0) (2026-04-02)


### Features

* register /check/ subtree route for ext auth subpath matching ([#18](https://github.com/matzegebbe/dex-token-broker/issues/18)) ([fee5027](https://github.com/matzegebbe/dex-token-broker/commit/fee50278afe0dbfb8b06f88dcf927f00f13e3ad8))

## [0.3.0](https://github.com/matzegebbe/dex-token-broker/compare/v0.2.2...v0.3.0) (2026-04-02)


### Features

* add JWKS validation gate and token header mapping ([#16](https://github.com/matzegebbe/dex-token-broker/issues/16)) ([9cf5874](https://github.com/matzegebbe/dex-token-broker/commit/9cf587427a3cd28b89af8cfc2148aa531cf432cb))

## [0.2.2](https://github.com/matzegebbe/dex-token-broker/compare/v0.2.1...v0.2.2) (2026-03-17)


### Bug Fixes

* correct GitHub username, Dockerfile label scoping, and README paths ([#10](https://github.com/matzegebbe/dex-token-broker/issues/10)) ([3cc6e90](https://github.com/matzegebbe/dex-token-broker/commit/3cc6e90a7c2c2bfcabcb3dbff80c4faf61b22a0e))

## [0.2.1](https://github.com/matzegebbe/DexTokenBroker/compare/v0.2.0...v0.2.1) (2026-03-16)


### Bug Fixes

* **ci:** keep v prefix for container image tags ([5a5abe0](https://github.com/matzegebbe/DexTokenBroker/commit/5a5abe0ddcc8185ed78603a1e4a26616f477ab5f))

## [0.2.0](https://github.com/matzegebbe/DexTokenBroker/compare/v0.1.0...v0.2.0) (2026-03-16)


### Features

* add configurable runtime envs and deployment examples ([b174d43](https://github.com/matzegebbe/DexTokenBroker/commit/b174d43378558619dc57f0a845785ad996263b30))
* initial commit ([dbe5e23](https://github.com/matzegebbe/DexTokenBroker/commit/dbe5e2360f388ab0974707cf78b37dea2c224e27))


### Bug Fixes

* **ci:** update Go toolchain and workflow actions ([bbb2e83](https://github.com/matzegebbe/DexTokenBroker/commit/bbb2e837986afc41af944b133d0492af1f7436f7))

## Changelog

All notable changes to this project will be documented in this file.
