# Horizon 2: Rust Framekernel Evolution

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide explains **why** IbitusOS keeps an additive evolution path beyond hardened Linux (**Hypothesis H1**), **which exact parts** of the `v0.2.0` codebase are already decoupled vs. hard-wired to Linux ABI surfaces, **how** transition proceeds incrementally without a "big bang" rewrite, and **what falsifiable gates** govern promotion.

> **Implementation honesty & non-lock-in commitment:** **Horizon 2 is Planned (Phase 4 Research)**—zero Horizon 2 kernel code exists today. **Horizon 1 (hardened Linux `6.12+` LTS KSPP)** is a permanent, complete, first-class production operating system. Horizon 2 is strictly additive and will only ship for roles where it passes every Go/No-Go gate below. **Asterinas / `OSTD`** serves as the concrete architectural reference for the Framekernel model (USENIX ATC 2025), without locking IbitusOS to a single upstream kernel project.

---

## 1. Why Horizon 2 Exists: The Structural TCB Ceiling of Horizon 1

In **Horizon 1** (`v0.2.0` verified), IbitusOS removes avoidable attack surface at the source: zero shells/SSH/SUID binaries, `#![forbid(unsafe_code)]` across 9 workspace crates (`#![deny(unsafe_code)]` in `ipisd`), `dm-verity` read-only EROFS root (`restart_on_corruption`) + signed `sysext` + TPM2 LUKS2 state, `lockdown=integrity`, `kernel.io_uring_disabled = 2`, cgroup v1 compiled out, `12`-cap System Cotis allowlist (`cap_last_cap <= 63`), `seccomp-BPF` (`51` syscalls blocked on `x86_64` in Tier 1 + conditional `clone(CLONE_NEW*)` & x32 ABI reject), and planned hardware KVM isolation for untrusted workloads (Phase 3).

Yet Horizon 1 hits an irreducible structural ceiling: the kernel Trusted Computing Base (TCB) remains **millions of lines of C** (VFS, networking, scheduler, namespaces, drivers). Hardening and MicroVMs *contain* memory-safety bugs (use-after-free, out-of-bounds access, data races), but cannot eliminate them by construction.

| Kernel Architecture | Isolation Mechanism | Linux ABI & Ecosystem Fit | Datacenter Trade-Off |
| :--- | :--- | :--- | :--- |
| **Hardened Monolithic C** *(Linux `6.12+` LTS — Horizon 1)* | Hardware rings + runtime hardening (`KSPP`, `lockdown`, `seccomp`, KVM) | Native (`100%`) | Proven production foundation; irreducible C memory-safety TCB. |
| **Pure Microkernels** *(`seL4`/`LionsOS`, `Zircon`/`Starnix`, `Redox`)* | Separate address spaces + IPC message passing | Partial or translation-layer cost | Static embedded topology (`seL4`), ABI translation overhead (`Starnix`), or driver/KVM immaturity (`Redox`). |
| **`Rust for Linux`** | Incremental Rust drivers/modules inside the existing C kernel | Native (`100%`) | Improves new leaf drivers, but core MM, VFS, networking, and namespaces remain C for decades. |
| **Unikernels** *(`Unikraft`, etc.)* | Single-address-space appliance per VM | Selective | Complementary inside **Tier 2A** MicroVMs (Phase 3), not a multi-tenant host kernel. |
| **Rust Framekernel** *(`Asterinas` / `OSTD` — Horizon 2)* | Compile-time Rust type-system boundary inside **one address space** | Native ELF / Linux syscall ABI target | Eliminates microkernel IPC tax while confining `unsafe` hardware primitives to a compact framework crate (`OSTD`). |

> **Honest limits of the Framekernel model:**
> - **The `~14%` figure is a VM-scope snapshot, not a constant:** In the USENIX ATC 2025 Asterinas paper (Peng et al.), `OSTD` accounted for ~14% (~15k LOC) of a **VM-targeted** kernel (~210+ syscalls, Virtio drivers). Adding bare-metal NVMe/NIC DMA, IOMMU/VFIO, multi-socket NUMA, ACPI/UEFI, TPM CRB/MMIO, and KVM/VMX hypervisor support will expand the privileged `unsafe` framework.
> - **Memory safety is not total security:** Framekernels target memory-safety bugs in the safe service/driver layer—not logic flaws, authorization bugs, or CPU side channels.
> - **Soundness beats raw `% LOC`:** A single soundness defect in `OSTD`'s safe abstractions breaks memory safety for every Ring-0 caller. Formal/manual soundness auditing of the framework APIs matters more than keeping an arbitrary percentage headline.

---

## 2. Ground-Truth Crate-by-Crate Impact Map

![Two-Horizon Kernel Strategy: Coupling Surface and Ring-0 TCB Cutaway](../assets/two-horizon-framekernel-boundary.svg)

An audit of `ibitus-os` (`v0.2.0`) shows **four distinct coupling buckets**—not a simplistic "everything is already portable" story. Across the workspace there are now **`15` OS/hardware/authority traits** (up from `4` in `v0.1.0`), though several core daemons still read Linux `/proc`, `/sys`, and `cgroup v2` files directly.

| Coupling Bucket | Crates & Modules (`v0.2.0`) | Exact Kernel Dependency / Status |
| :--- | :--- | :--- |
| **1. Kernel-Agnostic / Unchanged** | `quatiara`, `ibctl`, `boasaba`, `tecus` (+ `migration.rs`), `oquenad::{tls,auth,gateway}`, `ocad::policy`, `maiand::bundle`, `pisasud::SlotState` | Pure Rust logic, POSIX files (`sync_data()`), TCP/UDS, PQ-TLS/Cedar. **Subtle `.proto` leak:** `quatiara` wire contracts stay compatible, though fields like `dm_verity_enforced`, `raicus_sockmap_loaded`, `GetCgroupStats`, and `StreamLsmEvents` carry Linux vocabulary—mapped semantically in H2 or generalized additively in a future `v1`. |
| **2. Trait-Abstracted (`15` OS/HW/authority traits; `4` in `v0.1.0`)** | `ipisd` (5: `ProcessDriver`, `TpmWireTransport`, `TpmUnsealBackend`, `LuksActivator`, `WatchdogDevice`), `arond` (3: `ClockProbe`, `TpmBackend`, `SvidAuthority`), `pisand` (4: `NetlinkDriver`, `WireGuardDriver`, `DhcpTransport`, `SlaacTransport`), `pisasud` (2: `RecoveryKeyEnroller`, `SysextMounter`), `maiand` (1: `NvmeProbe`) | Clean swappable seams tested via mocks (`RustixProcessDriver`, `LinuxTpmrmDevice` over `/dev/tpmrm0`, `SystemClockProbe` over `adjtimex(2)` + `ntpd-rs` NTS, `LinuxNetlinkDriver` over `NETLINK_ROUTE`, WireGuard Generic Netlink, hardware watchdog, LUKS2 unseal/escrow, `sysext`, and NVMe telemetry). *(Internal pure-Rust `tecus` traits: `SagaStep`, `SchemaMigrationStep`, `SagaStore`.)* |
| **3. Hard-Wired Linux ABI (No Trait Yet)** | `ipisd` (`bootstrap.rs`, `cgroup.rs`, `cli.rs`), `ibitus-cotis-rt`, `oquenad::service`, `pisasud::state`, `pisand::sysfs`, `maiand` (`kmsg`, `pstore`, `hardware`) | Direct `mount(2)` (`proc hidepid=invisible`, `cgroup2 nsdelegate`, `efivarfs`, `ext4`), `CgroupV2Manager` (`init.scope`, `Kthread: 1`, `memory.max`, `pids.max`, `cgroup.kill`), `--cotis-exec` (`12`-cap allowlist reading `cap_last_cap <= 63`), `SO_PEERCRED` + `/proc/<pid>/cgroup` `0::` parsing, `flock(2)`, `statvfs`, `/sys/block/dm-*`, `/sys/class/net`, `/proc/net/dev`, `/sys/fs/bpf/raicus`, `/sys/fs/pstore`, `/dev/kmsg`, and `SIGHUP`. *Positive note:* `ipisd` uses synchronous `wait(WNOHANG)` + `sleep(50ms)`; only `tokio`-based System Cotes need `epoll`/`eventfd`/`signalfd`. |
| **4. Heavy Datacenter & Isolation Bottlenecks** | `ocad` + `ibitus-cotis-probe`, `monangar`, `raicus` | Deep Linux-specific surfaces: 2-stage Tier 1 & Debug PTY trampoline (6 NS + `CLONE_NEWUSER`, `pivot_root`, `cap_last_cap <= 63` clearing, **`51`-syscall `x86_64` `seccompiler` cBPF filter** + conditional `clone(CLONE_NEW*)` & x32 ABI reject), planned Phase 3 `/dev/kvm`/VFIO, initramfs-free `dm-mod.create` `dm-verity` + EROFS + signed `systemd-boot` 3-fail UKI + `sysext` + LUKS2, and planned `raicus` eBPF (`sockmap`/KRSI/TC/XDP). |

> **Hidden `ipisd` boot-blocking trap & ELF baseline:**
> 1. **`SysctlPlan::default()` fails closed on 6 of 7 KSPP sysctls:** Only `kernel.sysrq` sets `optional_when_absent: true`. Entries such as `kernel.io_uring_disabled = 2` and `kernel.unprivileged_bpf_disabled = 1` are **mandatory** (`optional_when_absent: false`). A Framekernel that intentionally omits `io_uring` and eBPF without exposing compatibility `/proc/sys` files will cause `ipisd` to abort boot until refactored behind explicit kernel-capability awareness.
> 2. **Static-pie `musl` ELF assumption:** Guest binaries built by `monangar` (including static `ntpd-rs`) target `x86_64-unknown-linux-musl` `static-pie` (`ET_DYN` with no `PT_INTERP`, relying on ELF `auxv` self-relocation, `arch_prctl(ARCH_SET_FS)` TLS, `aws-lc-rs` CPU feature probing, and `tokio`). Bring-up must test this exact binary profile empirically rather than assuming "Linux ELF ABI" means zero bugs.
> 3. **Current Framekernel ecosystem gaps (e.g., Asterinas):** Asterinas has strong progress on Linux ELF ABI (`musl`/NixOS), ~210+ syscalls, `ext4`, `overlayfs`, `virtio-fs`, `vsock`, early EROFS, foundational cgroup v2/namespaces, and early VMX/`tpm-core` work—but still lacks initramfs-free `dm-verity`, detached `sysext`, full `NETLINK_ROUTE` + WireGuard Generic Netlink, full `51`-syscall `seccomp-BPF` + capability bounding, full cgroup v2 (`memory.max`/`memory.events`/`io`/`cgroup.freeze`/`cgroup.kill`/`nsdelegate`), `/dev/tpmrm0` multiplexing, `adjtimex(2)`, `/dev/kmsg` + `/sys/fs/pstore` + `efivarfs`, and bare-metal NIC/NVMe/IOMMU/NUMA/`/dev/kvm` host maturity.

### Rethinking `raicus`: Safe-Rust Kernel Hooks vs. Emulating Linux eBPF

Linux relies on eBPF—and its complex bytecode verifier and JIT, a recurring source of Linux LPE vulnerabilities—primarily because a C kernel cannot safely execute arbitrary extensions in Ring 0. In a Rust Framekernel, kernel extensions can be written in memory-safe Rust enforced at compile time, meaning Horizon 2 **does not need to clone Linux's entire eBPF VM** solely to power `PisanService` and `InspectService`.

- **The real trade-off:** Compiled-in safe-Rust hooks give up **ad-hoc runtime bytecode programmability** (attaching novel diagnostic probes without cutting an A/B OS image).
- **Design implication:** To back `StartPacketCapture`, `StreamLsmEvents`, and `AttachDebugCotis` without eBPF, native Framekernel hooks must expose **declarative, parameterized runtime controls** (socket-splice allowlists, packet-filter descriptors, LSM audit ring buffers), and `pisand` must stop assuming `/sys/fs/bpf/raicus` is the sole datapath health probe.

---

## 3. Incremental Adoption Strategy (No "Big Bang")

Horizon 2 avoids risky flag-day rewrites by advancing through four ordered stages:

### Step 2.1a — Tier 2 MicroVM Guest Kernel *(Post-Phase 3)*

The lowest-risk, highest-immediate-value entry point. Because Asterinas already targets cloud VMs (Virtio, `vsock`, `virtio-fs`, TDX guest), running a Framekernel **inside Tier 2 MicroVMs** (`ocad-guest`) on top of Horizon 1 Linux KVM shrinks the *guest* kernel TCB for Confidential Computing (AMD SEV-SNP / Intel TDX) tenants without modifying the host operating system.

### Step 2.1b — Lab QEMU Host & Tier 3 WASI-Only Node *(Post-Phase 3)*

Add an experimental `monangar` QEMU build profile booting `ipisd` + all 6 System Cotes + `Wasmtime` WASI 0.3 on a Framekernel host kernel for specialized nodes that require **zero `/dev/kvm` or VFIO passthrough**—validating `musl` static-pie, `tokio`, mounts, and the hard-wired ABI list above in isolation.

### Step 2.2 — Containment & Full PoC-1 / Dogfood Empirical Parity

Subject the Horizon 2 host node to the complete acceptance suite from [`monangar/benchmarks/poc1-gate.toml`](../reference/poc-gates-and-status.md):

- Cold boot to PQ-mTLS RPC `< 10.0 s` and `ipisd` `VmRSS` `< 8.00 MiB`.
- `100,000` RPC soak with zero FD/heap growth, `1,000` forced `oquenad` restarts, and `24 h` continuous TLS rotation.
- Cryptographic rootfs integrity, persistent state surviving warm `ibctl node reboot`, crash-safe `tecus` WAL recovery, and Tier 1 `ibitus-cotis-probe` isolation checks.

### Step 2.3 — Hybrid Fleet Coexistence, Bare-Metal Parity & Exit Clause

Once bare-metal parity (multi-socket SMP/NUMA, NVMe, 10–100GbE NICs, IOMMU, TPM 2.0, TEEs) matures, a single fleet can mix **Horizon 1 Linux nodes** (KVM/VFIO/heavy eBPF workloads) and **Horizon 2 Framekernel nodes** (Tier 1, Tier 3, or TEE-sensitive workloads) under the same `quatiara` PQ-mTLS API, `ibctl`, and `boasaba`.

- **Capability-discovery caveat:** Transparent scheduling across mixed nodes requires an additive `quatiara` capability advertisement (for example, `supported_tiers`), because `NodeService/GetNodeInfo` currently exposes only `kernel_release: string`.
- **Permanent exit clause:** If Framekernel bare-metal or hypervisor maturity stalls, Horizon 1 continues independently as a complete, supported production OS with zero wasted investment in `quatiara`, `ibctl`, `boasaba`, or System Cotes.

---

## 4. Falsifiable Go / No-Go Gates for Horizon 2 Promotion

| Gate | Required Evidence Before Promoting Beyond Lab |
| :--- | :--- |
| **1. Auditable & Sound `unsafe` Boundary** | `unsafe` confined strictly to the OS framework crate (`OSTD`-equivalent) with documented soundness audits of its safe APIs—not merely a low `% LOC` metric. |
| **2. 100% `quatiara` Contract & `tecus` Durability Parity** | Full `ibctl`, `boasaba`, Cedar default-deny, and `tecus` crash-consistency suites pass without forking `quatiara` wire contracts. |
| **3. Empirical Performance & Footprint Budget** | Cold boot, steady-state saturation, `p50`/`p95`/`p99`/`p99.9`/`max` latency, and RSS measured under all four [`monangar/benchmarks/`](./benchmarks-and-precedents.md) rigor rules against the Horizon 1 Linux baseline. |
| **4. End-to-End Measured Immutable Boot Integrity** | Signed UKI + TPM 2.0 PCR measurements + Merkle-verified immutable rootfs + protected `/var/lib/ibitus` state verified across reboots. |
| **5. Isolation & Bare-Metal Production Readiness** | `ibitus-cotis-probe` isolation parity, `24 h` zero-leak soak, and stable SMP/NUMA/NVMe/NIC/IOMMU behavior for any host role moving beyond guest/lab scope. |

---

## Next Steps

- Return to the Horizon 1/2 executive synthesis in [Architecture Synthesis & Two-Horizon Evolution](./architecture-and-two-horizons.md).
- Review active verification thresholds in [PoC Gates & Measured Status](../reference/poc-gates-and-status.md).
- Track Phase 4 deliverables alongside Phases 0–3 in [Phased Engineering Roadmap](./roadmap.md).
