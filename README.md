# IbitusOS (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** *(from Old Tupi **ybytu** — **"wind"**)* is an **immutable, zero-SSH, zero-root Linux server operating system** written in **Rust 2024** under **Apache-2.0**. There is no `/bin/sh`, `sshd`, `sudo`, or mutable package manager—every node boots a signed read-only image and is managed remotely via `ibctl` over encrypted gRPC (synthesizing **Aurae**'s control plane and SPIFFE mTLS with **Plan 9** private namespaces called **Cotes**).

- **Website:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **Docs Portal:** [https://fike.github.io/ibitus-os/docs/](https://fike.github.io/ibitus-os/docs/)
- **New here?** Start with [IbitusOS in 5 Minutes](./docs/tutorials/ibitusos-in-5-minutes.md) (plain-English overview, comparison vs. Talos/Bottlerocket/Debian, and Old Tupi name cheat sheet), then try [Quickstart: PoC-1 in QEMU/KVM](./docs/tutorials/quickstart-poc1.md) or [Day-2 Node Operations](./docs/how-to/day2-node-operations.md).

---

## Why IbitusOS

- **Minimalist Synchronous PID 1 (`1.28–1.39 MiB` RSS):** `ipisd` (PID 1 supervisor) runs synchronously on `rustix` (`#![forbid(unsafe_code)]`) with zero async runtimes, TLS libraries, or Protobuf parsers—isolating compartmentalized System Cotes under cgroup v2 (`init.scope`) so control-plane failures cannot panic PID 1.
- **Zero Host Shells, Zero SSH, Zero Global `root`:** Immutable `zstd` EROFS + `dm-verity` (`/dev/dm-0` read-only root without initramfs), `systemd-boot` 3-fail A/B rollback, and signed Unified Kernel Images (`monangar`, the OS image factory) remove `/bin/sh`, `sshd`, `sudo`, SUID binaries, and desktop/sound drivers at build time.
- **Mandatory Post-Quantum TLS 1.3 mTLS + Cedar PEP (`oquenad` + `tecus`):** `oquenad` (API gateway) enforces PQ-TLS 1.3 (`aws_lc_rs`), extracts single `spiffe://` SAN URIs, evaluates Cedar *default-deny* policies plus pinned `immutable-forbid.cedar` rules from `quatiara` (contracts & policy), supports hot `SignedPolicyBundle` swaps and `100` consecutive cert rotations, and commits sagas via `tecus` (crash-safe WAL + bidirectional migrations).
- **Two-Horizon Substrate Strategy:** Anchors production immediately on hardened Linux `6.12+` LTS (Horizon 1) while maintaining strict ABI/RPC boundaries in `quatiara` toward a future memory-safe Rust Framekernel (`Asterinas`/`OSTD`, Horizon 2).

---

## Architecture Overview

![IbitusOS Compartmentalized Control Plane and Two-Horizon Substrate](./docs/assets/architecture-control-plane.svg)

---

## Empirical PoC-1 & Dogfood E2E Telemetry

![IbitusOS Empirical Validation Telemetry vs Go/No-Go Gates](./docs/assets/poc1-empirical-gates.svg)

- **Cold Boot to PQ-mTLS RPC (`monangar/scripts/run-poc1-functional.sh` & `run-dogfood-e2e.sh`):** **`5.723 s`** (PoC-1) and **`5.475 s`** (6-Cotis Dogfood E2E, gate `< 10.0 s`) in QEMU/KVM + OVMF UEFI + `swtpm` TPM 2.0 on hardened Linux `6.12.121` (`x86_64`, `dm_verity_enforced = true`, `tpm_ready = true`).
- **PID 1 Memory Footprint (`ipisd`):** **`1.28 MiB`** (PoC-1) / **`1.39 MiB`** (6-Cotis Dogfood `VmRSS`, gate `< 8.00 MiB`), surviving `1,000` forced `oquenad` restarts in bounded ring-buffer tests (`256` events) with zero peer disruption.
- **Cross-Reboot Persistence & Tier 1 Isolation (`run-dogfood-e2e.sh`):** `6/6` compartmentalized System Cotes live, `/dev/vda6` (`ext4`) persistent volume `dogfood-vol` + `boot_confirmed = true` verified across a live `ibctl node reboot`, Tier 1 `ibitus-cotis-probe` execution, and redacted POSIX `ustar` forensic support bundle download.
- **Verification Floor (`v0.2.0`):** **`82.71%`** `ibitus-os` statement line coverage (`93.43%` on `boasaba`), **`cargo-mutants`** scores (`ocad/src/policy.rs`: `86/86`, `quatiara`: `161/172`, `boasaba`: `181/221`, `tecus`: `123/179`), plus **`0` findings** in `uirapia scan .`. See [PoC Gates & Status](./docs/reference/poc-gates-and-status.md).

---

## Workspace Crates & Architectural Scope

| Component | Purpose | Safety Boundary | Status |
| :--- | :--- | :--- | :--- |
| [`tecus`](./crates/tecus) | Transactional saga engine: WAL v1, bidirectional migrations & CRC32C rollback snapshots | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** |
| [`ibitus-cotis-rt`](./crates/ibitus-cotis-rt) | Shared hardened UDS (`0600`/`0660`), kernel `SO_PEERCRED` UID/cgroup policy, `SIGTERM`/`SIGINT` & 4 MiB rotating `flock(2)` JSONL logging | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** |
| [`ipisd`](./crates/ipisd) | Synchronous PID 1 supervisor (Day-0 Ed25519 seed, TPM2 LUKS2 unseal, `/dev/watchdog`, `--cotis-exec` 12-cap drop, `--pisasud-uid`) | `#![forbid(unsafe_code)]`, zero async runtime | **Shipped (`v0.2.0`)** |
| [`oquenad`](./crates/oquenad) | API Gateway & Cedar PEP (PQ-TLS 1.3, `NodeConfig`, `SignedPolicyBundle`, M-of-N break-glass, `ResetNode`, 7-service routing) | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** |
| [`pisasud`](./crates/pisasud) | Streaming HTTP OTA, OCI v2 Cosign keyless pull, detached-verity `sysext`, 3-fail UEFI A/B rollback & LUKS2 recovery escrow | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** *(remote TUF repo Ph. 2)* |
| [`arond`](./crates/arond) | `/dev/tpmrm0` CRB, encrypted HMAC `TPM2_Unseal`, `GetAttestationQuote`, `ntpd-rs` NTS clock gate, ES256 Factotum & auto SVID rotation | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** *(dual-SPIRE HA Ph. 2)* |
| [`pisand`](./crates/pisand) | `NETLINK_ROUTE`, live WireGuard Generic Netlink, DHCPv4 / RFC 4861 SLAAC / DNS | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** *(eBPF loader Ph. 2)* |
| [`ocad`](./crates/ocad) | `CotisSpec` policy, Ed25519 trust attestation, 2-stage Tier 1 trampoline (6 NS, `pivot_root`, 51-syscall seccomp-BPF) & interactive Debug PTY | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** *(Firecracker/CH/WASI Ph. 3)* |
| [`maiand`](./crates/maiand) | Zero-SSH `/proc`/cgroup/`/dev/kmsg`/`pstore`/NVMe/EDAC/thermal telemetry, `WatchEvents`, OpenMetrics/OTLP & redacted `ustar` bundles | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** *(KRSI/USDT eBPF Ph. 3)* |
| [`ibctl`](./crates/ibctl) | Remote operator CLI (contexts, `--nodes` fleet fan-out, `doctor`, `apply`/`diff`, `completions`, `aron quote`, `escrow-key`, `sysext`) | `#![forbid(unsafe_code)]` | **Shipped (`v0.2.0`)** |
| [`ebpf/raicus`](./ebpf/raicus), `asoium` | Nightly `aya` eBPF (`sockmap`, KRSI) & transparent L4 mTLS proxy | Excluded from default workspace members | **Planned (Phases 2–3)** |

---

## Quick Start

`cargo test --workspace --locked` builds standalone (`quatiara` is pinned by git `rev` in `Cargo.toml`) and needs only `protoc` + `cmake`; live QEMU/KVM image tests require a sibling `../monangar` checkout:

```bash
# Run workspace unit + integration + Cedar/mTLS tests and security scan
cargo test --workspace --locked
uirapia scan .

# Build static documentation portal (HTML/CSS/JS + mdBook -> .site-dist/)
./scripts/build-site.sh

# Build hardened Linux 6.12.121 kernel, UKI+EROFS+dm-verity disk & run live QEMU PoC-1 test
cd ../monangar && ./scripts/run-poc1-functional.sh
```

All CI/CD DAG steps live in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) with AppSec scanning configured in [`uirapia.toml`](./uirapia.toml).

---

## Documentation (Diátaxis) & Governance

| Quadrant | Guides |
| :--- | :--- |
| **Tutorial** | [Start Here: IbitusOS in 5 Minutes](./docs/tutorials/ibitusos-in-5-minutes.md) · [Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM](./docs/tutorials/quickstart-poc1.md) |
| **How-To Guides** | [Day-2 Node Operations (`v0.2.0`)](./docs/how-to/day2-node-operations.md) · [PQ-mTLS & Cedar Authorization](./docs/how-to/cedar-spiffe-authorization.md) · [Reproducible UKI, EROFS & `dm-verity` Images](./docs/how-to/reproducible-uki-erofs-images.md) · [Mutation Testing, Fuzzing & Quality Gates](./docs/how-to/verification-mutation-and-fuzzing.md) · [External Orchestrators via Boasaba](./docs/how-to/external-orchestrators-boasaba.md) · [OSS Governance & Public Repo Launch](./docs/how-to/open-source-release-and-governance.md) |
| **Reference** | [CLI, PID 1 & All 6 System Cotes](./docs/reference/cli-and-daemons.md) · [Quatiara Contracts, WIT, Cedar & Tecus WAL](./docs/reference/contracts-quatiara.md) · [Taxonomy & Four Repositories](./docs/reference/taxonomy-and-repositories.md) · [PoC Gates & Measured Status](./docs/reference/poc-gates-and-status.md) |
| **Explanation** | [Core Concepts & Glossary](./docs/explanation/concepts-and-glossary.md) · [Component Architecture](./docs/explanation/components-deep-dive.md) · [Architecture & Two-Horizon Strategy](./docs/explanation/architecture-and-two-horizons.md) · [Horizon 2 Framekernel](./docs/explanation/horizon-2-framekernel.md) · [Empirical Precedents & Benchmark Protocol](./docs/explanation/benchmarks-and-precedents.md) · [Phased Roadmap (Phases 0–4)](./docs/explanation/roadmap.md) · [ADRs (`0001–0008`)](./docs/adr/README.md) |
| **Security & Governance** | [Assurance Case](./docs/security/assurance-case.md) · [STRIDE Threat Model](./docs/security/threat-model.md) · [Security Policy](./SECURITY.md) · [Product Context](./PRODUCT.md) · [Design System](./DESIGN.md) · [Governance](./GOVERNANCE.md) · [Contributing](./CONTRIBUTING.md) · [Agents Harness](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE).
