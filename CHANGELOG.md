# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to `ibitus-os` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2027-01-02

### Added

- **`IBTPMv3` `PolicyAuthorize` A/B OTA Continuity (`#191`)**: Added `TPM2_PolicyAuthorize` sealing over ECDH-salted AES-128-CFB sessions (`pcr-policy.json`, RFC 6979) so LUKS2 auto-unlock survives signed A/B OTA PCR 11 transitions.
- **Day-0 Maintenance Mode & Unattended Bare-Metal Installer (`#194`)**: Added TPM-EK-attested Day-0 Maintenance Mode and unattended bare-metal installer support.
- **Offline-Expired X.509-SVID Re-Enrollment (`#193`)**: Added offline-expired X.509-SVID re-enrollment in `arond` via UDS or PQ-TLS 1.3 + TPM-AK `TPM2_Quote`.
- **Datacenter Bonding, Bridge, VRF & Typed `sysctl` Allowlist (`#190`)**: Added `NETLINK_ROUTE` LACP `802.3ad` bonding, VLAN trunking, bridges, VRF with rollback, and a typed `sysctl` allowlist in `pisand`.
- **PID 1 `epoll`/`pidfd`, Default-Deny `seccomp-BPF` & Landlock LSM W^X (`#188`, `#189`)**: Migrated `ipisd` PID 1 to event-driven `epoll`/`pidfd`/`signalfd`/`timerfd`, mounted `/sys/fs/bpf` and CNI paths, and enforced Tier-1 default-deny `seccomp-BPF` allowlists and Landlock LSM W^X confinement across `ipisd` and `ocad`.
- **OCI `overlayfs`, CRI Streaming/Stats, `ImageGC`, `RemoveImage` & Hardware Inventory (`#195`, `#214`)**: Implemented OCI `overlayfs`, CRI v1 streaming/stats/`ImageGC`, `RemoveImage`, and NUMA/PCIe/GPU/SR-IOV hardware inventory/topology across `ocad`, `pisasud`, `oquenad`, and `pisand`.
- **Hierarchical Nested Cotes (`#196`)**: Added `sandbox.scope` cgroup v2 delegation in `ocad` so multi-container pods share `net`/`ipc` with bottom-up teardown.
- **Soak Harness, Fuzzing, Compatibility & DR Verification (`#197`, `#198`, `#200`)**: Added `poc1-gate.toml` PQ-mTLS RPC/restart/TLS-rotation soak harness, 11 new parser fuzz targets, mutation gap closure (`tecus`, contexts, escrow), `v0.2.0 <-> v0.3.0` skew tests, `tecus` rollback migration tests, and `IBESC1\0` LUKS2 DR runbooks.
- **Topological Release Orchestrator & Shared Script Parity (`#199`, `#205`, `#206`, `#220`)**: Added `scripts/cut-release.sh`, unified shared scripts across all 4 repositories, and scheduled fuzz/mutation gates.

### Fixed

- **Wave 8 Deep-Audit Hardening (`#214`, `#215`, `#216`, `#217`, `#218`, `#219`)**:
  - **Foundations (`#214`)**: Added TPM 2.0 transient retries, streaming PCR 11 hashing, `tecus` WAL `sync_data`/ENOSPC safety, HTTP/1.1 framing caps, and `RemoveImage`.
  - **`ipisd` (`#215`)**: Deferred hardware watchdog arming until after LUKS2/TPM2 mount with retry backoff, tightened Landlock W^X/DAC confinement, added LUKS2 secondary header handling, and encrypted `seal_pcr_bound_v2`.
  - **`ocad` (`#216`)**: Enforced fail-closed `ExecCotis`, `openat2` `ustar` extraction, W^X confinement, trust parity, and hardened CRI streaming.
  - **`pisasud` (`#217`)**: Hardened rollback snapshot restoration, fail-closed `ImageGC`, digest migrations, OTA validation, and `sysext` guards.
  - **`oquenad`, `arond`, `pisand`, `maiand` (`#218`)**: Hardened control-plane, identity, network, and telemetry edge cases across all 4 daemons.
  - **`ibctl`, Portal & CI (`#219`)**: Fixed `ibitus-cryptsetup` stdin guard (preventing PTY hangs), completed CLI parity (`-o wide`, `-ojson` errors, completion aliases), and hardened `site/` accessibility and CLS.
- **Pre-Wave Hardening & Performance Fixes (`#183`–`#187`, `#201`–`#204`)**: Hardened `maiand` bounded streaming/dirfd confinement, `ibctl` UX/attestation pinning, `ipisd`/`ocad` cgroup delegation/NTS paths/read-only `adjtimex`, `oquenad` `TCP_NODELAY`/FD draining/`efivars` caching, `pisasud` `next_boot_slot` fallback reconciliation, and `tecus` WAL recovery hygiene.

### Changed

- **Pinned `quatiara v0.3.0` & Dependency Refresh (`#192`)**: Pinned `quatiara` to `tag = "v0.3.0"` in `Cargo.toml` and `fuzz/Cargo.toml` and refreshed root and fuzz lockfiles.
- **Unified Documentation & GitHub Pages Portal (`#221`)**: Refreshed `README.md`, `docs/`, and `site/` for `v0.3.0` with unified narrative and zero broken links.

## [0.2.0] - 2026-12-27

### Added

- **Signed Day-0 Bootstrap, `ntpd-rs` NTS Clock Gate & Hardware Watchdog (`#75`)**: Added Ed25519-verified Day-0 seed ingestion, `ntpd-rs` NTS clock verification gating, and `/dev/watchdog0` feeding with fail-closed enforcement.
- **LUKS2 TPM 2.0 Unseal, Recovery Escrow & Remote Wipe (`#76`, `#77`)**: Added encrypted TPM 2.0 LUKS2 unsealing, recovery keyslot enrollment/escrow (`ibctl`), and remote cryptographic wipe (`ResetNode`) with factory reset handling.
- **TPM 2.0 Remote Attestation Quotes & Offline Verifier (`#73`)**: Added `AronService/GetAttestationQuote` with chunked PCR selection, persistent AK custody, and offline verifier support in `ibctl aron quote`.
- **Bidirectional State Migrations & Rollback Snapshots (`#72`)**: Added versioned bidirectional schema migrations and rollback snapshots across `tecus` and `pisasud`.
- **Signed A/B OTA, OCI v2 Cosign Pull & Detached-Verity `sysext` (`#78`, `#103`, `#104`, `#128`, `#130`)**: Added streaming HTTP OTA downloads (`get_url_to_hashed_file`, split connect/idle/total timeouts, `spawn_blocking`), OCI v2 Cosign keyless pull with Fulcio/Rekor verification, and signed EROFS + detached `dm-verity` v1 `sysext` mounting/management.
- **Live WireGuard Netlink, DHCPv4/SLAAC/DNS & Auto SVID Rotation (`#80`)**: Implemented live WireGuard Generic Netlink configuration, DHCPv4/SLAAC/DNS clients in `pisand`, and automatic X.509-SVID rotation in `arond`.
- **Hardware Telemetry, `WatchEvents` & OpenMetrics/OTLP Export (`#81`)**: Added `pstore` crash collection, NVMe/EDAC/thermal telemetry, structured `WatchEvents` streaming, and OpenMetrics/OTLP export in `maiand`/`oquenad`/`ibctl`.
- **Declarative `NodeConfig`, Policy Bundles, Break-Glass & Interactive Debug (`#82`)**: Added declarative `NodeConfig`, `SignedPolicyBundle`, M-of-N `BreakGlassOverride`, `ibctl` contexts/`doctor`/completions, and interactive `Debug Cotis` PTY sessions.
- **Sumex CI Cutover, Offline Release Packaging & Docs Refresh (`#68`, `#69`, `#70`, `#101`, `#105`, `#106`, `#125`, `#132`)**: Promoted `.sumex/pipeline.ts` to primary CI, retired redundant `ci.yml`/`docs.yml`, added offline release packaging and `gh-pages` publishing, updated `ADR-0007`, aligned `deny.toml` (`Review deadline: 2027-03-31`), and ported `sync-agents.sh` fixes.

### Fixed

- **`arond` Encrypted `TPM2_Unseal` & Non-Blocking `/dev/tpmrm0` Reads (`#100`, `#126`, `#129`, `#133`)**: Encrypted `TPM2_Unseal` sessions with HMAC, hardened `FileTransport`, called `wait_readable()?` before initial reads on Linux `6.12.121` `O_NONBLOCK` `/dev/tpmrm0` (plus `PollFd::revents` `ERR|HUP|NVAL` fail-closed check), verified SVID CA chains and atomic rotation rollback, centralized Factotum key paths, and shredded real keys on `ResetNode`.
- **`ipisd` Day-0, LUKS2, Watchdog & Power-Request Authorization (`#99`, `#130`)**: Hardened Day-0 expiry/replay handling, encrypted TPM LUKS2 unsealing, watchdog magic-close, and added `--pisasud-uid` authorization for `/run/ibitus/power.request`.
- **`pisasud` Streaming OTA, Cosign Bypass Fix & `sysext` Loop Detach (`#103`, `#104`, `#124`, `#128`, `#130`)**: Blocked Cosign keyless bypass via caller static public keys, enforced Fulcio CA chain and Rekor SET verification, sealed detached `sysext` verity trees with guaranteed loop detach, and wired 13 production CLI flags.
- **`ocad` `quatiara 0.2.0` Pin, Trust Attestations & Debug `pivot_root` (`#109`, `#131`)**: Pinned `quatiara 0.2.0` (`292d5ce`), verified Ed25519 `CotisTrustAttestationVerifier` envelopes with shared validation parity, applied env denylists, hardened trampoline privilege drop, and isolated debug sessions with `--rootfs-dir` `pivot_root`.
- **Control-Plane & CLI Hardening (`#98`, `#102`, `#107`, `#108`, `#109`, `#127`)**: Hardened `oquenad`, `pisand` (`-EBADR` WireGuard mutex, RFC 4861 SLAAC), `maiand` (redaction, `pstore` durability, `WatchEvents` bounds, OpenMetrics Cedar/timeouts), and `ibctl` (`escrow-key` table mode fail-closed, capture payload preservation, context precedence); verified `82.71%` workspace line coverage, `0` Uirapia findings, and live QEMU/KVM + OVMF Secure Boot + `swtpm` PoC-1 (`5.723 s` / `1.28 MiB`) and 6-Cotis Dogfood E2E (`5.475 s` / `1.39 MiB`).

## [0.1.0] - 2026-12-18

### Added

- **6-Cotis Dogfood MVP (`pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `oquenad`, `ipisd`, `ibctl`)**: Implemented all five remaining System Cotes (`#![forbid(unsafe_code)]`) with static-pie `musl` builds, `/var/lib/ibitus` `ext4` persistence (`ipisd --state-device`) + controlled PID 1 reboot/poweroff, `/dev/tpmrm0` CRB & `0600` ES256 Factotum JWT signing (`arond`), pure-Rust `NETLINK_ROUTE` (`pisand`), Tier 1 namespace/`NoNewPrivs`/cgroup v2 execution (`ocad` + `ibitus-cotis-probe`) & bounded-TTL Debug Cotes, `/proc`/`/dev/kmsg`/LSM JSONL/`ustar` bundles (`maiand` — including linear-time cursor fix in `redact_bearer_tokens`), full 7-service gateway routing in `oquenad`, expanded 7-group `ibctl`, `82.80%` workspace coverage, and `0` missed mutants across `489` tested core mutants.
- **Phase 1 Core (`tecus`, `ipisd`, `oquenad`, `ibctl`)**: Transactional saga engine with durable schema-versioned `SagaEvent` JSONL WAL (`sync_data()`), reverse-order compensation, and crash recovery; minimalist synchronous PID 1 supervisor (`rustix`, zero async runtime, `init.scope` leaf manager, `io_uring_disabled=2`); TLS 1.3 PQ-mTLS gRPC gateway (`aws-lc-rs`, atomic `ReloadableCertResolver`, default-deny Cedar PEP); remote `ibctl` CLI (`table`/`json`); and isolated [`ebpf/raicus`](./ebpf/raicus) boundary for Phases 2–3.
- **Multi-Agent Harness & Zero-Drift Sync (`AGENTS.md`, `crates/AGENTS.md`, `.agents/`, `scripts/sync-agents.sh`)**: Skills (`pid1-and-cgroupv2-hardening`, `mtls-cedar-and-saga-patterns`, `tech-writer-docs`, `oss-governance-and-release`, `verify-and-release-gates`, `sync-agent-harness`), subagents (`pid1-and-isolation-reviewer`, `tech-writer`, `release-governance-steward`, `verification-mutant-hunter`, `systems-perf-and-ebpf-steward`), and automated multi-IDE adapter projection.
- **Diátaxis Portal & Zero-CDN Static Site (`docs/`, `site/`, `scripts/build-site.sh`, `.github/workflows/docs.yml`)**: Added `PRODUCT.md`, `DESIGN.md`, `.impeccable/surfaces/site-index-html.md`, unified `mdBook` Diátaxis documentation with SVG telemetry charts, and zero-CDN landing portal.
- **OSS Governance, Quality & Release Parity Gates (`scripts/verify.sh`, `scripts/release-check.sh`, `.github/workflows/`)**: Enforced `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)`, staged `.sumex/pipeline.ts`, [`uirapia.toml`](./uirapia.toml), [`fuzz/`](./fuzz) targets, `cargo deny`, `cargo mutants`, SHA-pinned DCO/CodeQL/Scorecard/SLSA release workflows, and dry-run GitHub bootstrap (`scripts/bootstrap-github-repos.sh`).

### Fixed

- **Wave A Control-Plane & Kernel-Boundary Hardening (`#2`–`#12`, `#40`, `#41`)**: Added `ibitus-cotis-rt` `SO_PEERCRED` UDS layer, hardened `tecus` WAL locking/durability, mounted read-only `efivarfs` in `ipisd` (`mount_efivarfs_readonly`) while skipping absent optional `kernel.sysrq` when `CONFIG_MAGIC_SYSRQ=n`, enforced TPM/kernel-`adjtimex(2)` checks in `arond` with opt-in `--allow-unsynced-rtc` for pre-`ntpd-rs` VM harnesses, hardened `ocad` Tier-1 `pivot_root`/seccomp/cgroup v2 trampoline (including `llvm-cov` compatibility), hardened `oquenad`/`pisand`/`pisasud`/`maiand`/`ibctl`, validated the 24-page zero-CDN portal (`0` broken links), and verified `82.80%` workspace coverage with Uirapia v0.3.0 (`0` findings, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0).
