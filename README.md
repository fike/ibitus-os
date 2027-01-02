# IbitusOS (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** *(from Old Tupi **ybytu** — **"wind"**)* is an **immutable, zero-SSH, zero-root Linux server operating system** written in **Rust 2024** under **Apache-2.0**. There is no `/bin/sh`, `sshd`, `sudo`, or mutable package manager—every node boots a signed read-only image and is managed remotely via `ibctl` over encrypted gRPC (synthesizing **Aurae**'s control plane and SPIFFE mTLS with **Plan 9** private namespaces called **Cotes**).

- **Website:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **Docs Portal:** [https://fike.github.io/ibitus-os/docs/](https://fike.github.io/ibitus-os/docs/)
- **New here?** Start with [IbitusOS in 5 Minutes](./docs/tutorials/ibitusos-in-5-minutes.md) (plain-English overview, comparison vs. Talos/Bottlerocket/Debian, and Old Tupi name cheat sheet), then try [Quickstart: PoC-1 in QEMU/KVM](./docs/tutorials/quickstart-poc1.md) or [Day-2 Node Operations](./docs/how-to/day2-node-operations.md).

---

## Why IbitusOS

- **Event-Driven Minimalist PID 1 (`2.00–2.83 MiB` RSS):** `ipisd` (PID 1 supervisor) runs on a native `epoll` + `pidfd` + `signalfd` + `timerfd` loop (`rustix`, `#![forbid(unsafe_code)]`) with zero async runtimes, TLS libraries, or Protobuf parsers—isolating **7 System Cotes** (including `ntp-daemon`) under cgroup v2 (`init.scope`) with a readiness DAG (`after` / `ready_path`) and deferred `/dev/watchdog` arming so control-plane failures cannot panic PID 1 or trigger false resets during LUKS2 unlock.
- **Zero Host Shells, Zero SSH, Zero Global `root` & W^X Confinement:** Immutable `zstd` EROFS + `dm-verity`, `systemd-boot` 3-fail A/B rollback, custom non-snakeoil UEFI Secure Boot (`monangar`), **default-deny seccomp-BPF allowlist**, **Landlock LSM W^X** (no `Execute`/`MakeChar`/`MakeBlock` on writable paths), `MS_NOEXEC` bind mounts, and `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` OCI extraction eliminate `/bin/sh`, `sshd`, `sudo`, SUID binaries, and symlink escapes.
- **Hardware Root of Trust (`IBTPMv3`) & PQ-mTLS + Cedar PEP:** `/var/lib/ibitus` is encrypted with LUKS2 sealed via `TPM2_PolicyAuthorize` over ECDH-encrypted TPM sessions (surviving PCR 11 transitions across signed A/B OTAs), paired with **offline `IBESC1\0` recovery escrow**, unattended bare-metal **ISO/UKI/iPXE** installation, and Day-0 Maintenance Mode. `oquenad` enforces PQ-TLS 1.3 (`aws_lc_rs`, `TCP_NODELAY`), single `spiffe://` SAN URIs, Cedar *default-deny* + `immutable-forbid.cedar` (**5 roles** incl. `orchestrator`), hot `SignedPolicyBundle` swaps, and `tecus` crash-safe WAL v1 sagas with pre-upgrade rollback snapshots.
- **Two-Horizon Substrate & Kubernetes Alpha (`boasaba-cri`):** Anchors production immediately on hardened Linux `6.12.121` LTS (Horizon 1, `/sys/fs/bpf`, LACP/VLAN/bridge/VRF, Nested Cotes) and ships the standalone `boasaba-cri` CRI v1 daemon outside `ibitus-os` (ADR-0001), while keeping `quatiara` boundaries ready for Horizon 2 (`Asterinas`/`OSTD`).

---

## Architecture Overview

![IbitusOS Compartmentalized Control Plane and Two-Horizon Substrate](./docs/assets/architecture-control-plane.svg)

---

## Empirical PoC-1 & Dogfood E2E Telemetry

![IbitusOS Empirical Validation Telemetry vs Go/No-Go Gates](./docs/assets/poc1-empirical-gates.svg)

| Metric | Gate | Measured (`v0.3.0` ready on `main`, pre-tag) | Evidence |
| :--- | :--- | :--- | :--- |
| **Strict prod cold boot** | `< 10.0 s` | **`3.042 s`** (strict prod) · **`7.644 s`** (7-Cotis Dogfood) · **`7.969 s`** (PoC-1) | Bare-metal QEMU/KVM + custom non-snakeoil OVMF + `swtpm` + `IBTPMv3` LUKS2 + live RFC 8915 NTS |
| **PID 1 RSS (`ipisd`)** | `< 8.00 MiB` | **`2.83 MiB`** (strict prod) · **`2.48 MiB`** (Dogfood) · **`2.00 MiB`** (PoC-1) | Survives **`1,000`** forced `SIGKILL` restarts (`0` fail) |
| **Production doctor & soak** | `7/7`, `100k` RPCs | **`ibctl doctor --profile prod 7/7 PASS (0 WAIVED)`** · **`60,320 rps` (`p99=459 µs`)** · **`17,280` TLS rotations** | All **10/10** QEMU/KVM E2Es + Release ISO Boot 1/2 + `4/4` `live_swtpm` PASS *(literal 24h burn-in deferred to `v0.4.0`)* |
| **Coverage, mutants & AppSec** | `>= 80%` | **`80.75%`** (`ibitus-os`) · **`87.59%`** (`boasaba`) · **`95.71%`** (`quatiara`) | `quatiara` `policy` `12/0` & `validation` `155/155`; `boasaba` `31/0`; `30/30` CDP (`maxCLS=0.0001`); `0` `uirapia` findings |

**About the Wave 8J boot numbers:** Under the strict default `< 10.0 s` gate on bare-metal KVM, `run-prod-profile-e2e.sh` boots custom non-snakeoil Secure Boot, `IBTPMv3` LUKS2 TPM unseal, deferred `/dev/watchdog`, `ntp-daemon` NTS sync, and all **7 System Cotes** in **`3.042 s`**, passing **`ibctl doctor --profile prod 7/7 PASS (0 WAIVED)`**. Enabling `TCP_NODELAY` (`quatiara#50`, `ibitus-os#204`) and caching boot-immutable `efivars` (`ibitus-os#203`) cut `100k` RPC soak time from `>14 min` / `260.7 s` down to **`~1.6 s` (`>60,000 rps`, `p99 < 0.5 ms`)**.

See [PoC Gates & Status](./docs/reference/poc-gates-and-status.md).

---

## Workspace Crates (`11`) & Architectural Scope

| Component | Purpose | Safety Boundary | Status |
| :--- | :--- | :--- | :--- |
| [`tecus`](./crates/tecus) | Transactional saga engine: CRC32C WAL v1 (`sync_data`/ENOSPC safe), bidirectional migrations & rollback snapshots | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** |
| [`ibitus-cotis-rt`](./crates/ibitus-cotis-rt) | Shared hardened UDS (`0600`/`0660`), kernel `SO_PEERCRED` UID/cgroup policy, bounded HTTP/1.1 & 4 MiB rotating `flock(2)` JSONL logging | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** |
| [`ibitus-tpm2-wire`](./crates/ibitus-tpm2-wire) | Synchronous TPM 2.0 wire codec, ECDH-salted AES-128-CFB sessions, `IBTPMv3` `PolicyAuthorize`, streaming PCR 11 hash & transient retry | `#![forbid(unsafe_code)]`, zero async runtime | **Verified (`v0.3.0` pre-tag)** |
| [`ipisd`](./crates/ipisd) | Event-driven PID 1 (`epoll`/`pidfd`/`signalfd`/`timerfd`), readiness DAG (7 Cotes), Day-0 Maintenance Mode, `IBTPMv3` LUKS2 (secondary header), deferred watchdog & Landlock W^X `--cotis-exec` | `#![forbid(unsafe_code)]`, zero async runtime | **Verified (`v0.3.0` pre-tag)** |
| [`oquenad`](./crates/oquenad) | API Gateway & Cedar PEP (PQ-TLS 1.3 `TCP_NODELAY`, `efivars` cache, `NodeConfig`, `SignedPolicyBundle`, M-of-N break-glass, `ResetNode`, hardware inventory/topology, bidi streaming proxy) | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** |
| [`pisasud`](./crates/pisasud) | Atomic streaming OTA, rollback snapshot restore (`v0.3.0 -> v0.2.0`), fail-closed `ImageGC`, `RemoveImage`, Cosign pull, locked `sysext` & `IBESC1\0` LUKS2 escrow | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** *(remote TUF Ph. 2)* |
| [`arond`](./crates/arond) | `/dev/tpmrm0` CRB, ECDH-encrypted `TPM2_Create`/unseal, `GetAttestationQuote`, `ntp-ctl` status producer (`--require-nts`), ES256 Factotum, auto SVID rotation & offline-expired re-enrollment | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** *(dual-SPIRE HA `v0.4.0`)* |
| [`pisand`](./crates/pisand) | `NETLINK_ROUTE` (LACP `802.3ad` bonding, VLAN trunking, bridges, VRF with rollback), WireGuard Generic Netlink, DHCPv4 / SLAAC / DNS | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** *(eBPF loader `v0.4.0`)* |
| [`ocad`](./crates/ocad) | Default-deny seccomp allowlist, Landlock W^X, `openat2` `ustar`, `overlayfs`, **Nested Cotes**, hardened `ExecCotis`/CRI streaming & Debug PTY | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** *(VMMs/WASI `v0.4.0`)* |
| [`maiand`](./crates/maiand) | Zero-SSH telemetry (`/proc`, cgroup, `/dev/kmsg`, bounded `pstore`, NVMe/EDAC/thermal), Ed25519 `policy-bundle.json` check, `WatchEvents`, OpenMetrics/OTLP & redacted `ustar` bundles | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** *(KRSI/USDT `v0.4.0`)* |
| [`ibctl`](./crates/ibctl) | Remote operator CLI (contexts, `--nodes`, `doctor --profile prod`, `-o wide`, `-ojson` errors, completion aliases, `inventory`/`topology`, `storage usage`/`remove-image`, `cotis stats/logs/exec/attach/port-forward`) | `#![forbid(unsafe_code)]` | **Verified (`v0.3.0` pre-tag)** |
| [`ebpf/raicus`](./ebpf/raicus), `asoium` | Nightly `aya` eBPF (`sockmap`, KRSI) & transparent L4 mTLS proxy | Excluded from default workspace members | **Planned (`v0.4.0+`)** |

---

## Quick Start

**Prerequisites:** Rust MSRV **`1.98`** (Edition `2024`), `protoc`, and `cmake` (`quatiara` is pinned by git `rev` in `Cargo.toml`). Optional tools: **`uirapia >= 0.3.0`** (AppSec scan), **`mdbook 0.5.x`** (building the docs portal), and sibling `../monangar` (for live QEMU/KVM VM tests).

```bash
# Run workspace unit + integration + Cedar/mTLS tests (and optional security scan)
cargo test --workspace --locked
uirapia scan . # optional (install separately: uirapia >= 0.3.0)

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
| **How-To Guides** | [Day-2 Node Operations (`v0.3.0`)](./docs/how-to/day2-node-operations.md) · [Day-0, A/B Rollback, LUKS2 DR & ResetNode Runbooks](./docs/how-to/day0-dr-and-reset-runbooks.md) · [Production PKI Bootstrap & Offline SVID Recovery](./docs/how-to/pki-bootstrap-and-svid-recovery.md) · [PQ-mTLS & Cedar Authorization](./docs/how-to/cedar-spiffe-authorization.md) · [Reproducible UKI, EROFS & `dm-verity` Images](./docs/how-to/reproducible-uki-erofs-images.md) · [Mutation Testing, Fuzzing & Quality Gates](./docs/how-to/verification-mutation-and-fuzzing.md) · [External Orchestrators via Boasaba](./docs/how-to/external-orchestrators-boasaba.md) · [OSS Governance & Public Repo Launch](./docs/how-to/open-source-release-and-governance.md) |
| **Reference** | [CLI, PID 1 & All 7 System Cotes](./docs/reference/cli-and-daemons.md) · [Quatiara Contracts, WIT, Cedar & Tecus WAL](./docs/reference/contracts-quatiara.md) · [Taxonomy & Four Repositories](./docs/reference/taxonomy-and-repositories.md) · [PoC Gates & Measured Status](./docs/reference/poc-gates-and-status.md) |
| **Explanation** | [Core Concepts & Glossary](./docs/explanation/concepts-and-glossary.md) · [Component Architecture](./docs/explanation/components-deep-dive.md) · [Architecture & Two-Horizon Strategy](./docs/explanation/architecture-and-two-horizons.md) · [Horizon 2 Framekernel](./docs/explanation/horizon-2-framekernel.md) · [Empirical Precedents & Benchmark Protocol](./docs/explanation/benchmarks-and-precedents.md) · [Phased Roadmap (Phases 0–4)](./docs/explanation/roadmap.md) · [ADRs (`0001–0008`)](./docs/adr/README.md) |
| **Security & Governance** | [Assurance Case](./docs/security/assurance-case.md) · [STRIDE Threat Model](./docs/security/threat-model.md) · [Security Policy](./SECURITY.md) · [Product Context](./PRODUCT.md) · [Design System](./DESIGN.md) · [Governance](./GOVERNANCE.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · [Contributing](./CONTRIBUTING.md) · [Roadmap](./ROADMAP.md) · [Changelog](./CHANGELOG.md) · [Agents Harness](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE).
