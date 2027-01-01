# Architecture Synthesis & Two-Horizon Evolution

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** resolves a long-standing systems design tension: **Plan 9** pioneered clean per-process private namespaces and `factotum(4)` credential custody, yet suffered severe metadata/latency penalties from synchronous 9P lockstep transport and lacked statically typed RPC contracts. Conversely, **Aurae** brought Rust safety, SPIFFE/mTLS down to UDS, and Protobuf control contracts, yet left multi-tier microVM/WASI isolation and kernel-free evolution unresolved.

For a component-by-component breakdown of all 11 `ibitus-os` crates and companion repositories, read [Component Architecture: What Each Component Does](./components-deep-dive.md); for definitions and mental models, see [Core Concepts & Systems Glossary](./concepts-and-glossary.md).

![IbitusOS Compartmentalized Control Plane and Two-Horizon Substrate](../assets/architecture-control-plane.svg)

![System Cotes Runtime Topology, Cgroup v2 Hierarchy and SO_PEERCRED UDS Mesh](../assets/system-cotes-ipc-and-cgroup-tree.svg)

## Architectural Lineage: Concepts Borrowed & Reshaped

IbitusOS combines proven ideas from several systems while explicitly rejecting patterns that conflicted with zero-root immutability, latency, or PID 1 resilience:

| Source Project | Borrowed / Adapted | Replaced / Rejected | Realized In |
| :--- | :--- | :--- | :--- |
| **Plan 9** *(Bell Labs)* | Private per-process namespaces (`rfork`, `bind`), `factotum(4)` key custody, no global `root` | Synchronous `9P2000.L` lockstep I/O and untyped `/dev/ctl` files | Linux namespaces + `pivot_root`, `arond`, `quatiara` gRPC, `virtio-fs` DAX, planned `raicus` IPC |
| **Aurae** | Rust control plane, `.proto` contracts, SPIFFE mTLS over UDS, *Least Awareness*, *Cells* → **Cotes** | Monolithic `auraed` PID 1 and embedded Deno JS runtime in host image | Synchronous `ipisd` PID 1 + 6 System Cotes + `ibctl` |
| **Oxide (`Helios` / `Omicron` / `steno`)** | Transactional Sagas with reverse undo, Hardware RoT, structured observability | Proprietary rack hardware (`Gimlet`/`Tofino`) and `illumos` coupling | `tecus` CRC32C WAL v1 sagas & `maiand` |
| **Talos Linux** | Deterministic UKI + A/B boot, API-only zero-SSH operator CLI (`talosctl`) | Kubernetes coupling and monolithic PID 1 (`machined #12822`) | `monangar` + `ibctl` + isolated `ipisd` |
| **AWS Bottlerocket** | `dm-verity` root integrity and verified A/B updates (TUF/Cosign) | `sheltie` root admin container and writable `tmpfs /etc` | `1..=900 s` workload-only Debug Cotis; immutable `/etc` on EROFS |
| **IncusOS** | UEFI Secure Boot, TPM 2.0-sealed LUKS2 state, bare-metal server focus | Heavy `systemd`/Debian userland and single-hypervisor lock-in | `ipisd` + `pisasud` + multi-tier `ocad` |
| **`systemd-boot` & `systemd-sysext`** | UEFI `+3` auto-rollback boot counting and read-only `/usr` extension format | `systemd` as PID 1 init (zero `systemd` daemon runs) | `BOOTX64.EFI` + `pisasud` EROFS/`dm-verity` `sysext` |
| **SPIFFE/SPIRE (*Bottom Turtle*) & AWS Cedar** | Hardware TPM + immutable `a.pem`/`b.pem` root; formal `default-deny` PEP (`forbid` > `permit`) | Static secrets on disk; ad-hoc RBAC or Turing-complete policy scripts | `arond` (+ Ph. 2 dual-SPIRE HA) & `oquenad` + `immutable-forbid.cedar` |
| **Asterinas / `OSTD`** *(USENIX ATC 2025)* | Compile-time Rust Framekernel isolating `unsafe` inside a compact framework crate | "Big bang" rewrite replacing Linux `6.12+` LTS | Additive Phase 4 **Horizon 2** path ([Horizon 2 guide](./horizon-2-framekernel.md)) |

## The Four Synthesis Pillars

1. **"Everything is a File" -> "Everything is a Typed Resource in a Private Namespace":** Retain private per-Cotis mount/network/PID/IPC/cgroup views while separating control paths (gRPC/Protobuf via `quatiara` and `oquenad`), local high-frequency paths (non-forgeable handles / zero-copy IPC), and VM file trees (`virtio-fs` DAX replacing `virtio-9p`).
2. **Identity Without Global `root` (`arond`, `ibitus-cotis-rt` + Cedar):**
   - **Shipped (`v0.2.0`):** Pure-Rust `/dev/tpmrm0` CRB commands (incl. attestation quotes), `tpm2-srk-aead` ES256 Factotum key sealing, auto X.509-SVID renewal, fail-closed `adjtimex(2)` + `ntpd-rs` NTS clock gate, `oquenad` PQ-TLS 1.3 mTLS (`SIGHUP` reload), Cedar default-deny + `immutable-forbid.cedar` + M-of-N break-glass, and `ibitus-cotis-rt` `SO_PEERCRED` UDS checks.
   - **Planned (Phase 2):** Dual-SPIRE HA server clusters and workload `SO_PEERCRED` X.509 bootstrap.
3. **Empirically Tiered POSIX Conciliation (`ocad`):**
   - **Shipped (`v0.2.0`):** Fail-closed `CotisSpec` validation (optional Ed25519 `trust_attestation`), 2-stage unsafe-free Tier 1 trampoline (6 namespaces + optional `CLONE_NEWUSER`, `pivot_root`, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, `51`-syscall `x86_64` `seccompiler` BPF `EPERM` filter + `clone(CLONE_NEW*)` & x32 reject), and `1..=900 s` `pivot_root` Debug PTY.
   - **Planned (Phase 3):** Hardware **Tier 2A Firecracker**, **Tier 2B Cloud Hypervisor**, and **Tier 3 WASI 0.3** runtimes.
4. **Programmatic Control Without Host Interpreters (`ibctl`, SDKs, `tecus`):** Unlike embedding Deno in PID 1 on the node, IbitusOS bans script runtimes from the host EROFS image. Typed CLIs (`ibctl`) and external SDKs drive `oquenad` over PQ-mTLS backed by durable `tecus` compensation sagas.

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](../assets/multi-tier-cotis-isolation.svg)

## Two-Horizon Kernel Strategy (H1)

- **Horizon 1 (Production Foundation — Verified in PoC-1):** Anchored on hardened Linux `6.12+` LTS (KSPP profile, `lockdown=integrity`, `kernel.io_uring_disabled=2`, pure cgroup v2 without v1) because pure microkernels (`seL4`/`LionsOS` static embedded topology, `Zircon`/`Starnix` translation overhead, `Redox` IPC/KVM maturity) do not yet sustain high-density multi-tenant datacenter orchestration.
- **Horizon 2 (Structural Evolution — Phase 4 Research):** Because `quatiara` contracts, `ipisd`, and all System Cotes adhere to standard Linux ABI and strict RPC traits, IbitusOS preserves an additive migration path toward a **Rust Framekernel** (Asterinas/OSTD architecture, USENIX ATC 2025) once bare-metal multi-socket scalability and driver coverage reach datacenter parity.

For the ground-truth `v0.2.0` crate-by-crate Linux coupling audit (`15` OS/HW/authority traits vs. `4` in `v0.1.0`, hard-wired surfaces, and `raicus` eBPF trade-offs), incremental adoption steps (`2.1a` guest kernel -> `2.1b` lab host -> `2.2` PoC-1 parity -> `2.3` hybrid fleet), and falsifiable Go/No-Go gates, read [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md).

## Compartmentalized PID 1 (`ipisd`) Rationale (H2)

Production telemetry from Talos Linux (`machined` issue `#12822`, 2026) showed how placing network clients, reconciliation loops, TLS certificate reloading, and heap allocations directly inside PID 1 turns application leaks into unrecoverable PID 1 heap exhaustion or kernel panics.

- **Why PID 1 matters in Linux:** If PID 1 exits or triggers an OOM kill, the Linux kernel panics the entire host immediately. `ipisd` executes zero async runtimes, TLS stacks, or network listeners — measuring **`1.28–1.39 MiB` RSS** in live QEMU PoC-1/Dogfood runs while isolating all six System Cotes inside restartable cgroup-capped compartments.
- **Why `systemd-boot` and `sysext` appear without `systemd`:** `systemd-boot` is a standalone UEFI bootloader (`BOOTX64.EFI`) implementing `+3` boot-attempt counting, and `sysext` is a read-only `/usr` image-extension format mounted by `pisasud`. Zero `systemd` PID 1 daemon runs on IbitusOS.

## Next Steps

- [Core Concepts & Systems Glossary](./concepts-and-glossary.md)
- [Empirical Precedents & Benchmark Protocol](./benchmarks-and-precedents.md)
- [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md)
