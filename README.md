# IbitusOS (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** *(from Old Tupi **ybytu** — **"wind"**)* is an immutable, API-first, zero-root distributed server operating system written in **Rust 2024** under **Apache-2.0**, synthesizing **Aurae**'s Rust control plane and SPIFFE mTLS security with **Plan 9** private namespaces and compartmentalized execution (**Cotes**).

- **Website:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **Docs Portal:** [https://fike.github.io/ibitus-os/docs/](https://fike.github.io/ibitus-os/docs/)
- **New to Cotes, Bottom Turtle SPIFFE, or Two-Horizon Framekernels?** Start with [Core Concepts & Glossary](./docs/explanation/concepts-and-glossary.md).

---

## Why IbitusOS

- **Minimalist Synchronous PID 1 (`0.79 MiB` RSS):** `ipisd` runs synchronously on `rustix` (`#![deny(unsafe_code)]`) with zero async runtimes, zero TLS libraries, and zero Protobuf parsers—isolating compartmentalized System Cotes under cgroup v2 (`init.scope` leaf enforcement with kernel-thread exemption) so control-plane failures cannot panic PID 1.
- **Zero Host Shells, Zero SSH, Zero Global `root`:** Immutable `zstd` EROFS + `dm-verity` (`/dev/dm-0` read-only root without initramfs) and signed Unified Kernel Images (`monangar`) remove `/bin/sh`, `sshd`, `sudo`, SUID binaries, and desktop/sound drivers at image build time.
- **Mandatory Post-Quantum TLS 1.3 mTLS + Cedar PEP (`oquenad` + `tecus`):** Enforces PQ-TLS 1.3 via `aws_lc_rs`, extracts single `spiffe://` SAN URIs (`x509-parser`), evaluates Cedar *default-deny* RBAC policies from `quatiara`, supports `100` consecutive hot certificate rotations cleanly, and records lifecycle/boot confirmations via crash-safe `tecus` WAL sagas (`#![forbid(unsafe_code)]`).
- **Two-Horizon Substrate Strategy:** Anchors production immediately on hardened Linux `6.12+` LTS (Horizon 1) while maintaining strict ABI/RPC boundaries in `quatiara` toward a future memory-safe Rust Framekernel (`Asterinas`/`OSTD`, Horizon 2).

---

## Architecture Overview

![IbitusOS Compartmentalized Control Plane and Two-Horizon Substrate](./docs/assets/architecture-control-plane.svg)

---

## Empirical PoC-1 & Dogfood E2E Telemetry

![IbitusOS Empirical Validation Telemetry vs Go/No-Go Gates](./docs/assets/poc1-empirical-gates.svg)

- **Cold Boot to PQ-mTLS RPC (`monangar/scripts/run-poc1-functional.sh` & `run-dogfood-e2e.sh`):** **`6.211 s`** (PoC-1) and **`6.163 s`** (6-Cotis Dogfood E2E, gate `< 10.0 s`) in QEMU/KVM + OVMF UEFI + `swtpm` TPM 2.0 on hardened Linux `6.12.121` (`x86_64`, `dm_verity_enforced = true`, `tpm_ready = true`).
- **PID 1 Memory Footprint (`ipisd`):** **`0.75 MiB`** (PoC-1) / **`0.79 MiB`** (6-Cotis Dogfood `VmRSS`, gate `< 8.00 MiB`), surviving `1,000` forced `oquenad` restarts in bounded ring-buffer tests (`256` events) with zero peer disruption.
- **Cross-Reboot Persistence & Tier 1 Isolation (`run-dogfood-e2e.sh`):** `6/6` compartmentalized System Cotes live, `/dev/vda6` (`ext4`) persistent volume `dogfood-vol` + `boot_confirmed = true` verified across a live `ibctl node reboot`, Tier 1 `ibitus-cotis-probe` execution, and redacted POSIX `ustar` forensic support bundle download.
- **Verification Floor:** **`83.29%`** workspace statement line coverage (`7,335` lines), **`0` missed mutants** across `489` tested `ibitus-os` core mutants (`tecus` 58, `ipisd` 50, `oquenad/service` 108, `pisasud/state` 68, `ocad/policy` 49, `pisand/sysfs` 31, `arond` `{clock,jwt,tpm}` 80, `maiand/bundle` 45), plus **`0` findings** in `uirapia scan .`. See [PoC Gates & Status](./docs/reference/poc-gates-and-status.md).

---

## Workspace Crates & Architectural Scope

| Component | Purpose | Safety Boundary | Status |
| :--- | :--- | :--- | :--- |
| [`tecus`](./crates/tecus) | Transactional saga engine with durable schema-v1 JSONL WAL | `#![forbid(unsafe_code)]` | **PoC-1 & Dogfood Verified** |
| [`ipisd`](./crates/ipisd) | Minimalist synchronous PID 1 supervisor (`rustix`, `init.scope`, `ext4` mount, poweroff/reboot) | `#![deny(unsafe_code)]`, zero async runtime | **PoC-1 & Dogfood Verified** |
| [`oquenad`](./crates/oquenad) | API Gateway System Cotis (PQ-TLS 1.3 mTLS over UDS/TCP + Cedar PEP + 7-service routing) | `#![forbid(unsafe_code)]` | **PoC-1 & Dogfood Verified** |
| [`pisasud`](./crates/pisasud) | Durable A/B slot state machine, `tecus` WAL sagas, `statvfs` volumes & image registry | `#![forbid(unsafe_code)]` | **Dogfood MVP Verified** *(TUF/UEFI 3-fail Phase 1–2)* |
| [`arond`](./crates/arond) | Pure-Rust `/dev/tpmrm0` CRB client, fail-closed clock gate, `0600` ES256 Factotum JWT signer | `#![forbid(unsafe_code)]` | **Dogfood MVP Verified** *(dual-SPIRE HA Phase 2)* |
| [`pisand`](./crates/pisand) | Pure-Rust `NETLINK_ROUTE` (`rustix::net`), sysfs/`/proc/net/dev` & WireGuard peer persistence | `#![forbid(unsafe_code)]` | **Dogfood MVP Verified** *(eBPF loader Phase 2)* |
| [`ocad`](./crates/ocad) | Fail-closed `CotisSpec` policy, Tier 1 namespace/`NoNewPrivs`/cgroup v2 trampoline & Debug TTL | `#![forbid(unsafe_code)]` | **Dogfood MVP Verified** *(Firecracker/CH/WASI Phase 3)* |
| [`maiand`](./crates/maiand) | Zero-SSH `/proc`/cgroup/`/dev/kmsg`/LSM JSONL telemetry & redacted POSIX `ustar` support bundles | `#![forbid(unsafe_code)]` | **Dogfood MVP Verified** *(KRSI/USDT eBPF Phase 3)* |
| [`ibctl`](./crates/ibctl) | Remote operator CLI across all 7 service groups over `unix://` and `https://` mTLS endpoints | `#![forbid(unsafe_code)]` | **PoC-1 & Dogfood Verified** |
| [`ebpf/raicus`](./ebpf/raicus), `asoium` | Nightly `aya` eBPF (`sockmap`, KRSI) & transparent L4 mTLS proxy | Excluded from default workspace members | **Planned (Phases 2–3)** |

---

## Quick Start

Requires sibling checkouts (`../quatiara`, `../monangar`) and `protoc`:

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
| **Tutorial** | [Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM](./docs/tutorials/quickstart-poc1.md) |
| **How-To Guides** | [PQ-mTLS & Cedar Authorization](./docs/how-to/cedar-spiffe-authorization.md) · [Reproducible UKI, EROFS & `dm-verity` Images](./docs/how-to/reproducible-uki-erofs-images.md) · [Mutation Testing, Fuzzing & Quality Gates](./docs/how-to/verification-mutation-and-fuzzing.md) · [External Orchestrators via Boasaba](./docs/how-to/external-orchestrators-boasaba.md) · [OSS Governance & Public Repo Launch](./docs/how-to/open-source-release-and-governance.md) |
| **Reference** | [CLI & Daemons (`ibctl`, `oquenad`, `ipisd`)](./docs/reference/cli-and-daemons.md) · [Quatiara Contracts, WIT, Cedar & Tecus WAL](./docs/reference/contracts-quatiara.md) · [Taxonomy & Four Repositories](./docs/reference/taxonomy-and-repositories.md) · [PoC Gates & Measured Status](./docs/reference/poc-gates-and-status.md) |
| **Explanation** | [Core Concepts & Glossary](./docs/explanation/concepts-and-glossary.md) · [Architecture & Two-Horizon Strategy](./docs/explanation/architecture-and-two-horizons.md) · [Empirical Precedents & Benchmark Protocol](./docs/explanation/benchmarks-and-precedents.md) · [Phased Roadmap (Phases 0–4)](./docs/explanation/roadmap.md) · [ADRs (`0001–0007`)](./docs/adr/README.md) |
| **Security & Governance** | [Assurance Case](./docs/security/assurance-case.md) · [STRIDE Threat Model](./docs/security/threat-model.md) · [Security Policy](./SECURITY.md) · [Product Context](./PRODUCT.md) · [Design System](./DESIGN.md) · [Governance](./GOVERNANCE.md) · [Contributing](./CONTRIBUTING.md) · [Agents Harness](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE).
