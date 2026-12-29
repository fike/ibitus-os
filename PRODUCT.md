# Product

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Static HTML/CSS/JS landing page at root (`site/`) + zero-duplication custom-themed `mdBook` at `/docs/` (`site/mdbook/book.toml` reading `docs/`), assembled via `./scripts/build-site.sh` and deployed to GitHub Pages (`gh-pages` branch).

## Users

1. **Distributed systems & kernel engineers** evaluating IbitusOS's immutable Horizon 1 substrate (Linux `6.12+` LTS KSPP + EROFS + `dm-verity` + signed UKI) and future Horizon 2 Framekernel transition path (`quatiara` contracts).
2. **Infrastructure & security operators** replacing host SSH/root shells with remote TLS 1.3 post-quantum mTLS `ibctl` administration, Cedar default-deny policies, and TPM 2.0 CRB / ES256 Factotum attestation (`arond` local `v0.2.0` active; dual-SPIRE HA server clusters Planned Phase 2).
3. **Orchestrator & platform builders** connecting external control planes (Kubernetes CRI, Nomad) strictly via node-sovereign `quatiara` contracts and fail-closed `boasaba` tier mapping without inheriting control-plane lock-in.

## Product Purpose

Deliver an immutable, API-first, zero-root distributed server operating system synthesizing **Aurae** (Rust control plane outside PID 1, `quatiara` `.proto`/WIT contracts, SPIFFE mTLS, *Principle of Least Awareness*) with **Plan 9** primitives (private namespaces per **Cotis**, isolated credential custody, root elimination without 9P lockstep overhead), and present both a verifiable landing portal (`/`) and full Diátaxis documentation (`/docs/`).

## Positioning

- **Minimalist Synchronous PID 1 (`1.28–1.39 MiB` RSS):** `ipisd` runs without `tokio`, TLS, or Protobuf, isolating all 6 compartmentalized System Cotes under cgroup v2 (`init.scope` leaf enforcement) and mounting `/var/lib/ibitus` (`ext4`) cleanly so control-plane failures never panic PID 1 (Talos `#12822` class eliminated).
- **Verified Zero-Shell Boot (`5.723 s` PoC-1 / `5.475 s` 6-Cotis Dogfood E2E):** `monangar` packs hardened Linux `6.12.121` + static-pie `musl` daemons into deterministic EROFS + `dm-verity` (`/dev/dm-0` read-only root without initramfs) and a signed UEFI UKI booting cleanly in QEMU/KVM + OVMF + `swtpm`, persisting state across live `ibctl node reboot`.
- **Mandatory Post-Quantum TLS 1.3 mTLS + Cedar PEP:** `oquenad` extracts single `spiffe://` SAN URIs via `x509-parser`, evaluates `quatiara` Cedar default-deny policies across all 7 `ibitus.v0` services, supports 100+ consecutive atomic TLS rotations, and commits lifecycle/boot health via `tecus` durable JSONL WAL sagas.
- **Compiler- & Mutant-Verified Rust 2024:** `#![forbid(unsafe_code)]` across all 10 `ibitus-os` workspace crates plus `quatiara` and `boasaba`, verified `v0.2.0` `cargo-mutants` scores (`ocad/src/policy.rs`: `86/86`, `quatiara`: `161/172`, `boasaba`: `181/221`, `tecus`: `123/179`), and `0` Uirapia findings.

## Operating Context

- **Implemented Binaries & Crates (`v0.2.0`):** `ipisd`, `ibitus-cotis-rt`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad` (+ `ibitus-cotis-probe`), `maiand`, `ibctl`, `tecus` (`ibitus-os`); `quatiara` (`.proto`, WIT, Cedar, SPIFFE parser, `transport`, `validation`); `monangar` (KSPP kernel, `ntpd-rs 1.9.0`, `build-erofs-verity.sh`, `build-uki-disk.sh`, `build-sysext.sh`, `run-poc1-functional.sh`, `run-dogfood-e2e.sh`, `run-v020-substrate-e2e.sh`, `run-sysext-e2e.sh`); `boasaba` (`TierMapper`, `DefaultCriTranslator`, and TLS 1.3 mTLS `BoasabaClient`).
- **Planned Control/Data-Plane Capabilities (Phases 2–4):** Full dual-SPIRE HA server clusters (`arond`), kernel `raicus` (`aya` eBPF `sockmap`/KRSI programs), `asoium` (L4 mTLS proxy), hardware hypervisor MicroVMs (`Firecracker`, `Cloud Hypervisor`) and `Wasmtime` WASI 0.3 inside `ocad`, full remote TUF repository metadata orchestration (`pisasud`), and Horizon 2 Asterinas/OSTD evaluation.
- **Language & Constraints:** English (`en`) across website and documentation; strict `Apache-2.0` SPDX headers; zero `.innerHTML`/`.outerHTML`/`eval()`/`new Function()` or external CDN URLs; 40-char SHA-pinned GitHub Actions.

## Evidence on Hand

- Real QEMU/KVM + OVMF + `swtpm` PoC-1 (`5.723 s` boot, `1.28 MiB` RSS; idle rerun `5.488 s` / `1.38 MiB`) and 6-Cotis Dogfood E2E (`5.475 s` boot, `1.39 MiB` RSS; idle rerun `5.555 s` / `1.38 MiB`, `6/6` running System Cotes, Tier 1 `ibitus-cotis-probe`, `/dev/vda6` `ext4` persistence across live `ibctl node reboot`, Cedar denial logging, offline `debugfs` TPM custody check, and `ustar` support bundle) runs.
- Post-release `v0.2.0` phase-separated boot telemetry (`ipisd` → 6 System Cotes in `0.18 s`, idle warm reboot `~2.3 s`, unquantized cold boot `5.593–5.803 s` light load / `7.238 s` busy CI / `9.147 s` heavy burst vs. `+5 s` `hostfwd` client retry step), 3-fail UEFI rollback verified across **`21.448–28.662 s`**, `run-sysext-e2e.sh --require-qemu` PASS (`14 s`), and **10/10 live Day-2 `ibctl` smoke checks** (including offline-verified `swtpm` TPM 2.0 `aron quote` and `4/7` expected Dogfood `doctor` posture).
- Workspace test/mutation/coverage runs for `v0.2.0` (`ibitus-os` `82.71%` statement coverage; `boasaba` `93.43%`; `quatiara` `96.16%`; `cargo-mutants`: `ocad/src/policy.rs` `86/86`, `quatiara` `161/172`, `boasaba` `181/221`, `tecus` `123/179`; and `0` `uirapia` findings).
- **Explicit Absences (Do Not Fabricate):** No commercial pricing tiers, no hosted cloud control plane, no GA production SLA claims; Firecracker / Cloud Hypervisor MicroVMs, Wasmtime WASI 0.3 runtime, `raicus` kernel eBPF programs, `asoium` L4 mTLS proxy, dual-SPIRE HA server clusters, and full remote TUF metadata orchestration remain Planned (Phases 2–4) and must never be presented as already shipped production engines.
