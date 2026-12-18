# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to `ibitus-os` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- **6-Cotis Dogfood MVP (`pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `oquenad`, `ipisd`, `ibctl`)**: Implemented all five remaining System Cotes (`#![forbid(unsafe_code)]`) with static-pie `musl` builds, `/var/lib/ibitus` `ext4` persistence (`ipisd --state-device`) + controlled PID 1 reboot/poweroff, `/dev/tpmrm0` CRB & `0600` ES256 Factotum JWT signing (`arond`), pure-Rust `NETLINK_ROUTE` (`pisand`), Tier 1 namespace/`NoNewPrivs`/cgroup v2 execution (`ocad` + `ibitus-cotis-probe`) & bounded-TTL Debug Cotes, `/proc`/`/dev/kmsg`/LSM JSONL/`ustar` bundles (`maiand` — including linear-time cursor fix in `redact_bearer_tokens`), full 7-service gateway routing in `oquenad`, expanded 7-group `ibctl`, `82.80%` workspace coverage, and `0` missed mutants across `489` tested core mutants.
- **Phase 1 Core (`tecus`, `ipisd`, `oquenad`, `ibctl`)**: Transactional saga engine with durable schema-versioned `SagaEvent` JSONL WAL (`sync_data()`), reverse-order compensation, and crash recovery; minimalist synchronous PID 1 supervisor (`rustix`, zero async runtime, `init.scope` leaf manager, `io_uring_disabled=2`); TLS 1.3 PQ-mTLS gRPC gateway (`aws-lc-rs`, atomic `ReloadableCertResolver`, default-deny Cedar PEP); remote `ibctl` CLI (`table`/`json`); and isolated [`ebpf/raicus`](./ebpf/raicus) boundary for Phases 2–3.
- **Multi-Agent Harness & Zero-Drift Sync (`AGENTS.md`, `crates/AGENTS.md`, `.agents/`, `scripts/sync-agents.sh`)**: Skills (`pid1-and-cgroupv2-hardening`, `mtls-cedar-and-saga-patterns`, `tech-writer-docs`, `oss-governance-and-release`, `verify-and-release-gates`, `sync-agent-harness`), subagents (`pid1-and-isolation-reviewer`, `tech-writer`, `release-governance-steward`, `verification-mutant-hunter`, `systems-perf-and-ebpf-steward`), and automated multi-IDE adapter projection.
- **Diátaxis Portal & Zero-CDN Static Site (`docs/`, `site/`, `scripts/build-site.sh`, `.github/workflows/docs.yml`)**: Added `PRODUCT.md`, `DESIGN.md`, `.impeccable/surfaces/site-index-html.md`, unified `mdBook` Diátaxis documentation with SVG telemetry charts, and zero-CDN landing portal.
- **OSS Governance, Quality & Release Parity Gates (`scripts/verify.sh`, `scripts/release-check.sh`, `.github/workflows/`)**: Enforced `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)`, staged `.sumex/pipeline.ts`, [`uirapia.toml`](./uirapia.toml), [`fuzz/`](./fuzz) targets, `cargo deny`, `cargo mutants`, SHA-pinned DCO/CodeQL/Scorecard/SLSA release workflows, and dry-run GitHub bootstrap (`scripts/bootstrap-github-repos.sh`).

### Fixed

- **Wave A Control-Plane & Kernel-Boundary Hardening (`#2`–`#12`, `#40`, `#41`)**: Added `ibitus-cotis-rt` `SO_PEERCRED` UDS layer, hardened `tecus` WAL locking/durability, mounted read-only `efivarfs` in `ipisd` (`mount_efivarfs_readonly`) while skipping absent optional `kernel.sysrq` when `CONFIG_MAGIC_SYSRQ=n`, enforced TPM/kernel-`adjtimex(2)` checks in `arond` with opt-in `--allow-unsynced-rtc` for pre-`ntpd-rs` VM harnesses, hardened `ocad` Tier-1 `pivot_root`/seccomp/cgroup v2 trampoline (including `llvm-cov` compatibility), hardened `oquenad`/`pisand`/`pisasud`/`maiand`/`ibctl`, validated the 24-page zero-CDN portal (`0` broken links), and verified `82.80%` workspace coverage with Uirapia v0.3.0 (`0` findings, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0).
