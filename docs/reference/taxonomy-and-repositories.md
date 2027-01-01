# Repository Topology & Old Tupi Taxonomy

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Four-Repository Topology (ADR-0001)

![IbitusOS Four-Repository Architecture and Least-Awareness Boundaries](../assets/four-repo-topology.svg)

| Repository | Crate(s) / Artifacts | Responsibility & Dependency Rule | Current Phase Status |
| :--- | :--- | :--- | :--- |
| **`quatiara`** | `quatiara` (`#![forbid(unsafe_code)]`), `proto/`, `wit/`, `policy/cedar/`, `fuzz/` | Contract standard library, SPIFFE parser, shared validators, PQ-mTLS client transport, Cedar PEP, ADRs, Threat Model | **`v0.2.0` Verified (Phase 0–1)** |
| **`ibitus-os`** | `tecus`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `ipisd`, `pisasud`, `arond`, `pisand`, `ocad` (+ `ibitus-cotis-probe`), `maiand`, `oquenad`, `ibctl`, `ebpf/raicus` (isolated), `fuzz/`, `site/`, `docs/` | Host control/data plane (11 workspace crates) sharing one `Cargo.lock`; consumes `quatiara` | **Dogfood MVP Verified** (`ipisd` + `ibitus-cotis-rt` + `ibitus-tpm2-wire` + all 6 System Cotes + `tecus` + `ibctl`); VMM/WASI/eBPF Phases 2–3 |
| **`monangar`** | `kernel/`, `image/`, `toolchain/`, `scripts/`, `benchmarks/` | Reproducible Linux 6.12 KSPP kernel, EROFS + `dm-verity` + signed UKI A/B + `ext4`/LUKS2 pipeline & QEMU harness | **PoC-1 (`5.723 s` / `1.28 MiB`) & Dogfood E2E (`5.475 s` / `1.39 MiB`) Verified** |
| **`boasaba`** | `boasaba` (`#![forbid(unsafe_code)]`), `fuzz/` | Optional external orchestrator bridge (CRI/Nomad) with zero `ibitus-os` dependencies | **Tier Mapper, Fuzz & Live mTLS `BoasabaClient` Verified** (`93.43%` cov, `181/221` mutants) |

## Component Taxonomy (Old Tupi Roots)

Every first-party IbitusOS component carries a cohesive Latinized Old Tupi name matching its systems role:

| Component | Old Tupi Root | Literal Sense | Technical Role | Status |
| :--- | :--- | :--- | :--- | :--- |
| **IbitusOS** | *ybytu* | Wind | Immutable server distribution (UKI + EROFS + `dm-verity` A/B) | Horizon 1 PoC-1 & Dogfood Verified |
| **Cotis** *(pl. Cotes)* | *koty* | Compartment | Atomic isolation boundary & private namespace (System, Workload, Debug) | 6 System Cotes + Tier 1 OCI Verified |
| **ipisd** | *ypy* | Beginning, first | Minimalist synchronous PID 1 supervisor (`rustix`, `init.scope`, `efivarfs` ro, `ext4` state mount, `--cotis-exec` privilege drop, reboot loop) | **Implemented & Verified** |
| **ibitus-cotis-rt** | *(runtime library)* | Shared UDS & HTTP/1.1 runtime | Hardened `0600`/`0660` UDS binding, kernel `SO_PEERCRED` UID/cgroup v2 `PeerAuthPolicy`, strict bounded HTTP/1.1 framing, `SIGTERM`/`SIGINT` shutdown & 4 MiB rotating `flock(2)` JSONL logging | **Implemented & Verified** |
| **ibitus-tpm2-wire** | *(runtime library)* | Shared sync TPM 2.0 wire codec | Zero-`tokio`, synchronous TPM 2.0 command/response framing, salted ECDH session crypto, `IBTPMv1`/`IBTPMv2` sealed blobs & `/dev/tpmrm0` / `swtpm` transports shared by `ipisd` and `arond` | **Implemented & Verified** |
| **oquenad** | *okena* | Door, gate | TLS 1.3 PQ-mTLS gRPC API gateway (`--require-pq` ML-KEM, `SIGHUP` hot reload, all 7 `quatiara.v0` services + Cedar PEP) | **Implemented & Verified** |
| **tecus** | *teko* | Rule, conduct | Transactional saga engine with durable WAL & reverse undo | **Implemented & Verified** |
| **quatiara** | *kuatiara* | Writings, records | Formal `.proto`, WIT, Cedar contracts & Rust bindings | **Implemented & Verified** |
| **ibctl** | *(IbitusOS)* | Remote CLI | PQ-mTLS operator CLI across all 7 service groups replacing SSH and shells | **Implemented & Verified** |
| **monangar** | *monhangara* | Maker, builder | Reproducible kernel + UKI + EROFS + `dm-verity` + `ext4` image pipeline | **Implemented & Verified** |
| **boasaba** | *boasaba* | Bridge | Fail-closed CRI/Nomad orchestrator adapter + mTLS `BoasabaClient` on `quatiara` | **Implemented & Verified** |
| **pisasud** | *pysasu* | New | Streaming HTTP OTA, Cosign keyless pull, detached-verity `sysext`, 3-fail UEFI A/B rollback, `tecus` migrations, LUKS2 escrow & volumes | **Shipped (`v0.2.0`)**; full remote TUF repo Phase 2 |
| **arond** | *arõ* | Watch, guard | `/dev/tpmrm0` CRB, encrypted HMAC `TPM2_Unseal`, `GetAttestationQuote`, `ntpd-rs` NTS clock gate, ES256 Factotum & auto SVID rotation | **Shipped (`v0.2.0`)**; dual-SPIRE HA server cluster Phase 2 |
| **ocad** | *oka* | House | `CotisSpec` policy, Ed25519 trust attestation, 2-stage Tier 1 trampoline (6 NS, `pivot_root`, 51-syscall seccomp-BPF) & interactive Debug PTY | **Shipped (`v0.2.0`)** (Tier 1); Firecracker/CH/WASI 0.3 Phase 3 |
| **pisand** | *pysã* | Net | `NETLINK_ROUTE`, live WireGuard Generic Netlink, DHCPv4 / RFC 4861 SLAAC / DNS & sysfs telemetry | **Shipped (`v0.2.0`)**; `raicus` eBPF loader Phase 2 |
| **maiand** | *maîána* | Watcher, guard | `/proc`/cgroup/`/dev/kmsg`/`pstore`/NVMe/EDAC/thermal telemetry, `WatchEvents`, OpenMetrics/OTLP & redacted `ustar` bundles | **Shipped (`v0.2.0`)**; live `raicus` KRSI/USDT probes Phase 3 |
| **asoium** | *aso'í* | Cover | Transparent per-node L4 mTLS proxy | Planned (Phase 2) |
| **raicus** | *raíka* | Nerve, vein | Nightly Rust `aya` eBPF suite (`sockmap`, `sk_msg`, `connect*`, LSM) | Skeleton ([`ebpf/raicus/README.md`](https://github.com/fike/ibitus-os/blob/main/ebpf/raicus/README.md)) |

## Next Steps

- [Quatiara Contracts, WIT & Cedar](./contracts-quatiara.md)
- [Component Architecture: What Each Component Does](../explanation/components-deep-dive.md)
- [CLI, PID 1 & All 6 System Cotes](./cli-and-daemons.md)
