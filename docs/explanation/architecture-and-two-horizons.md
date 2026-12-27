# Architecture Synthesis & Two-Horizon Evolution

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** resolves a long-standing systems design tension: **Plan 9** pioneered clean per-process private namespaces and `factotum(4)` credential custody, yet suffered severe metadata/latency penalties from synchronous 9P lockstep transport and lacked statically typed RPC contracts. Conversely, **Aurae** brought Rust safety, SPIFFE/mTLS down to UDS, and Protobuf control contracts, yet left multi-tier microVM/WASI isolation and kernel-free evolution unresolved.

For a component-by-component breakdown of all 10 `ibitus-os` crates and companion repositories, read [Component Architecture: What Each Component Does](./components-deep-dive.md); for definitions and mental models, see [Core Concepts & Systems Glossary](./concepts-and-glossary.md).

![IbitusOS Compartmentalized Control Plane and Two-Horizon Substrate](../assets/architecture-control-plane.svg)

![System Cotes Runtime Topology, Cgroup v2 Hierarchy and SO_PEERCRED UDS Mesh](../assets/system-cotes-ipc-and-cgroup-tree.svg)

## The Four Synthesis Pillars

1. **"Everything is a File" -> "Everything is a Typed Resource in a Private Namespace":** Retain private per-Cotis mount/network/PID/IPC/cgroup views while separating control paths (gRPC/Protobuf via `quatiara` and `oquenad`), local high-frequency paths (non-forgeable handles / zero-copy IPC), and VM file trees (`virtio-fs` DAX replacing `virtio-9p`).
2. **Identity Without Global `root` (`arond`, `ibitus-cotis-rt` + Cedar):** Today `arond` speaks directly to `/dev/tpmrm0` via pure-Rust CRB commands (including signed remote attestation quotes), seals its `0600` ES256 Factotum JWT signing key inside a `tpm2-srk-aead` AES-256-GCM envelope, renews X.509-SVID leaf certs automatically, and enforces a fail-closed kernel `adjtimex(2)` + `ntpd-rs` NTS clock gate; full dual-SPIRE HA server clusters and workload `SO_PEERCRED` X.509 bootstrap land in **Phase 2**. Remote and inter-daemon TLS 1.3 mTLS flows through `oquenad` (with hybrid ML-KEM by default and `SIGHUP` hot reload), layering Cedar *default-deny*, `SignedPolicyBundle`, `immutable-forbid.cedar`, and M-of-N break-glass quorum over SPIFFE provenance, while `ibitus-cotis-rt` enforces kernel `SO_PEERCRED` UID and cgroup v2 checks on internal UDS sockets.
3. **Empirically Tiered POSIX Conciliation (`ocad`):** Avoid forcing hostile multi-tenant code into shared kernels or forcing first-party low-CPU workloads into hypervisors. `ocad` enforces fail-closed `CotisSpec` validation (`policy.rs`, including optional Ed25519 `trust_attestation`) and Tier 1 execution via a two-stage unsafe-free trampoline (`trampoline.rs`: 6 namespaces + optional `CLONE_NEWUSER`, `pivot_root`, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, and a **`51`-syscall `x86_64` `seccompiler` BPF `EPERM` deny filter** + conditional `clone(CLONE_NEW*)` & x32 ABI rejection) with isolated `pivot_root` Debug PTY (`1..=900 s`) today alongside `quatiara` and `boasaba::TierMapper`/`BoasabaClient`. Hardware **Tier 2A Firecracker**, **Tier 2B Cloud Hypervisor**, and **Tier 3 WASI 0.3** runtime engines remain **Planned (Phase 3)**.
4. **Programmatic Control Without Host Interpreters (`ibctl`, SDKs, `tecus`):** Unlike embedding Deno in PID 1 on the node, IbitusOS bans script runtimes from the host EROFS image. Typed CLIs (`ibctl`) and external SDKs drive `oquenad` over PQ-mTLS backed by durable `tecus` compensation sagas.

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](../assets/multi-tier-cotis-isolation.svg)

## Two-Horizon Kernel Strategy (H1)

- **Horizon 1 (Production Foundation — Verified in PoC-1):** Anchored on hardened Linux `6.12+` LTS (KSPP profile, `lockdown=integrity`, `kernel.io_uring_disabled=2`, pure cgroup v2 without v1) because pure microkernels (`seL4`/`LionsOS` static embedded topology, `Zircon`/`Starnix` translation overhead, `Redox` IPC/KVM maturity) do not yet sustain high-density multi-tenant datacenter orchestration.
- **Horizon 2 (Structural Evolution — Phase 4 Research):** Because `quatiara` contracts, `ipisd`, and all System Cotes adhere to standard Linux ABI and strict RPC traits, IbitusOS preserves an additive migration path toward a **Rust Framekernel** (Asterinas/OSTD architecture, USENIX ATC 2025) once bare-metal multi-socket scalability and driver coverage reach datacenter parity.

For the ground-truth `v0.2.0` crate-by-crate Linux coupling audit (`15` OS/HW/authority traits vs. `4` in `v0.1.0`, hard-wired surfaces, and `raicus` eBPF trade-offs), incremental adoption steps (`2.1a` guest kernel -> `2.1b` lab host -> `2.2` PoC-1 parity -> `2.3` hybrid fleet), and falsifiable Go/No-Go gates, read [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md).

## Compartmentalized PID 1 (`ipisd`) Rationale (H2)

Production telemetry from Talos Linux (`machined` issue `#12822`, 2026) showed how placing network clients, reconciliation loops, TLS certificate reloading, and heap allocations directly inside PID 1 turns application leaks into unrecoverable PID 1 heap exhaustion or kernel panics. `ipisd` executes zero async runtimes, TLS stacks, or network listeners—measuring **`1.28–1.39 MiB` RSS** in live QEMU PoC-1/Dogfood runs while isolating API, identity, network, observability, and update loops inside restartable cgroup-capped System Cotes.
