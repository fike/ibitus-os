# IbitusOS Engineering Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

This roadmap maps the long-term architectural phases (Phases 0 to 4) onto concrete GitHub release milestones across `quatiara`, `boasaba`, `ibitus-os`, and `monangar`. For the full matrix with exit gates, see [docs/explanation/roadmap.md](./docs/explanation/roadmap.md).

## `v0.2.0` (Shipped): Phase 0 + Phase 1 Immutable Substrate & Day-2 Core
- [x] `quatiara` `v0.2.0`: 7 gRPC services, WIT `ibitus:cotis@0.1.0`, Cedar default-deny + `immutable-forbid.cedar`, `ADR-0001..0008`, shared `quatiara::validation` (`96.16%` cov)
- [x] `tecus`: CRC32C-framed WAL v1, bidirectional `MigrationRegistry`, and `StateSnapshotManifest`
- [x] `ipisd`: synchronous `rustix` PID 1 supervisor, `init.scope`, Day-0 Ed25519 seed, LUKS2 TPM2 unseal, `/dev/watchdog0`, 12-cap allowlist (`cap_last_cap <= 63`)
- [x] `oquenad` + `arond` + `pisasud` + `pisand` + `ocad` + `maiand` + `ibctl`: PQ-TLS 1.3 mTLS, `NodeConfig`, `SignedPolicyBundle`, M-of-N break-glass, `ResetNode`, `ntpd-rs 1.9.0` NTS clock gate, TPM attestation quotes, auto SVID rotation, streaming OTA, Cosign keyless pull, detached-verity `sysext`, live WireGuard Generic Netlink + DHCPv4/SLAAC/DNS, Tier 1 51-syscall `x86_64` seccomp + `pivot_root` Debug PTY, `pstore`/hardware telemetry, `WatchNodeEvents`, OpenMetrics/OTLP, `ibctl` contexts/`--nodes`/`doctor`/completions
- [x] `monangar` & `boasaba`: 8 GiB GPT A/B disk, signed `systemd-boot` 3-fail rollback (`28.662 s`), PoC-1 (`5.723 s` / `1.28 MiB` RSS), 6-Cotis Dogfood (`5.475 s` / `1.39 MiB` RSS), `boasaba` pinned to `quatiara` `292d5ce` (`93.43%` cov)
- [x] Sumex CI cutover & continuous `post_merge` GitHub Pages docs publishing (no tag required)

## `v0.3.0` (Next): Kubernetes Alpha, CRI v1, Bare-Metal & Hardening
- **Kubernetes Alpha & Runtime:** `boasaba-cri` daemon passing `critest` (`boasaba#4`), CRI v1 streaming (`exec`/`logs`/`attach`/`portforward`), pod stats & Image GC (`quatiara#7`), full Tier 1 OCI `youki`/`overlayfs` (`ibitus-os#20`), **Nested Cotes** via cgroup v2 delegation (`ibitus-os#30`), and `/sys/fs/bpf` + Cilium/CSI Kconfig profile (`ibitus-os#21`, `monangar#8`).
- **Bare-Metal & Networking:** Day-0 Maintenance Mode (TPM-EK-attested ephemeral TLS) and unattended ISO/PXE installer to NVMe GPT A/B (`monangar#12`), datacenter networking (LACP 802.3ad bonding, VLAN trunking, bridges, VRF; `ibitus-os#31`), and `NodeService` NUMA/PCIe/GPU/SR-IOV inventory RPCs (`quatiara#9`).
- **Kernel-Boundary & Security Hardening:** Migrate `ipisd` from `50 ms` sleep poll to `pidfd` + `signalfd` + `timerfd` + `epoll` per `ADR-0003` (`ibitus-os#53`), migrate Tier 1 seccomp from denylist to default-deny allowlist + **Landlock LSM** (`ibitus-os#54`), and close `v0.2.0` audit hardening items (`ibitus-os#94..#97`, `#119`).
- **Quality, UX & DevEx:** `ibctl` English aliases, structured exit codes, error hints, `doctor` local preflight, safety guardrails (`ibitus-os#123`), portal/docs polish (`ibitus-os#118`), mutation/coverage/fuzzing (`quatiara#34`, `boasaba#29`, `ibitus-os#121`), modularization + `ibitus-tpm2-wire` (`ibitus-os#120`), and Sumex Pool B speedups + `cut-release.sh` (`ibitus-os#122`, `monangar#35`).

## `v0.4.0`: Kubernetes Beta, Multi-Tier VMM/WASI, Multi-Platform & Fleet
- **Multi-Tier Execution:** Tier 2A Firecracker + Tier 2B Cloud Hypervisor MicroVMs + `ocad-guest` + minimal guest kernel (`ibitus-os#22`, `monangar#10`) and Tier 3 Wasmtime WASI 0.3 (`ibitus-os#23`).
- **HA Identity & eBPF Dataplane:** Dual-SPIRE HA Bottom Turtle, `raicus` Aya eBPF (`sockmap`/KRSI/USDT), `asoium` L4 mTLS proxy (`ibitus-os#24`, `#34`), `arond` `memfd_secret` sign-only IPC (`ibitus-os#32`), and full remote TUF metadata orchestration.
- **Multi-Platform & Fleet:** **Declarative Image Factory** with *Schematic ID* and official variants (`base`, `k8s-cilium`, `microvm-gpu`; `monangar#13`), **`aarch64` (ARM64)** + QCOW2/ISO/iPXE/AMI/GCP/Azure targets (`monangar#9`), Cluster API `boasaba-capi` + 100% Sonobuoy conformance (`boasaba#5`, `#6`), typed Rust/Go/TS SDKs (`quatiara#10`), SR-IOV VF + multi-NVMe Btrfs/LVM-thin/XFS pools (`ibitus-os#33`), and live `ibctl` dashboard TUI (`ibitus-os#34`).

## `v1.0.0`: Production GA & `ibitus.v1` Contract Freeze
- Freeze stable **`ibitus.v1`** protobuf/WIT/Cedar contracts with formal backwards-compatibility & deprecation policy (`quatiara#8`), flip fail-open `proto3` boolean defaults, and replace raw host mount paths with opaque `Volume ID`s (`quatiara#20`).
- Complete 72h chaos/soak validation (incl. 24h+ TLS rotation), LTS kernel security update pipeline, external security audit (`ibitus-os#26`, `monangar#11`), and CI certification across the last 3 Kubernetes minor releases + Cilium/CSI (`boasaba#7`).

## `v1.1.0` & Phase 4 (Additive Horizon 2 Research)
- External **BMC / Redfish** fleet power & firmware bridge (`boasaba#8`).
- **COSI-style reactive reconciliation graph** outside PID 1 (`ibitus-os#36`) and parallel `tecus` DAG saga engine + `ibctl saga inspect` (`ibitus-os#35`).
- **Confidential Computing** remote attestation (AMD SEV-SNP & Intel TDX hardware quotes; `ibitus-os#37`).
- Experimental additive **Horizon 2** validation of `ipisd` + `oquenad` + Tier 1 on an Asterinas/OSTD Rust Framekernel ([docs/explanation/horizon-2-framekernel.md](./docs/explanation/horizon-2-framekernel.md)).
