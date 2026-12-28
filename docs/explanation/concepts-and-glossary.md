# Core Concepts & Systems Glossary

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide explains the core systems, security, and durability concepts behind **IbitusOS** in plain engineering terms, followed by an alphabetical quick-reference glossary. For what each crate and daemon does operationally, read [Component Architecture: What Each Component Does](./components-deep-dive.md).

---

## 1. Compartmentalization & Execution Concepts

### Cotis *(pl. Cotes)* (`koty` — "compartment")

A **Cotis** is the atomic unit of resource allocation, private namespaces, cgroup v2 limits, and cryptographic identity in IbitusOS. Rather than treating every process equally under a global root user, IbitusOS separates compartments into three distinct kinds:

| Cotis Kind | Supervisor | Cgroup v2 Path | Privilege Level | Lifetime | Current Isolation (`v0.2.0`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **System Cotis** (`oquenad`, `arond`, `pisasud`, `pisand`, `ocad`, `maiand`) | `ipisd` (PID 1) | `/sys/fs/cgroup/system/<name>` | Dropped UID/GID + explicit subset of **12 allowlisted caps** (`cap_last_cap <= 63`) via `--cotis-exec` | Long-lived (restarted with exponential backoff) | Dedicated process, cgroup v2 caps, `PR_SET_NO_NEW_PRIVS`, hardened UDS (`SO_PEERCRED`) |
| **Workload Cotis** (Tiers 1, 2A, 2B, 3) | `ocad` | `/sys/fs/cgroup/workloads/<cotis-id>` | Non-zero UID/GID (`0` rejected in Tier 1); zero ambient host authority | Operator / orchestrator managed | **Tier 1 Active:** 2-stage trampoline (6 NS + `pivot_root` + 51-syscall `x86_64` seccomp-BPF); **Tiers 2–3 Planned (Ph. 3)** |
| **Debug Cotis** (ephemeral diagnostics) | `ocad` | `/sys/fs/cgroup/workloads/<debug-id>` | Strictly scoped to **one** target Workload Cotis | Bounded TTL **`1..=900 s`** (auto-reaped on expiry) | Cedar `forbid` blocks targeting System Cotes, host root, or TTL outside `1..=900 s`; isolated `pivot_root` PTY (`OpenDebugSession`) |

### Zero-Root & Zero-Shell Design

Instead of shipping a general-purpose Linux distribution and trying to harden it afterward, IbitusOS removes the interactive host attack surface at build time:

- `monangar/scripts/build-erofs-verity.sh` refuses to pack any image containing SUID/SGID files (`/6000`) or forbidden binaries (`/bin/sh`, `/bin/bash`, `/usr/sbin/sshd`, `/usr/bin/sudo`, `/etc/passwd`).
- `ipisd::manifest` and `ocad::policy` reject shells, interpreters (`python`, `perl`, `ruby`, `busybox`, `toybox`, `env`), network sniffers (`nc`, `ncat`, `socat`), and privilege-escalation tools (`ssh`, `sudo`, `su`, `doas`) before spawning anything.
- All host administration happens through typed remote RPCs (`ibctl` or `boasaba`) over PQ-TLS 1.3 mTLS.

### Plan 9 Private Namespaces Without 9P

Borrowed from Plan 9 (`rfork`, `bind`), every Cotis sees only the mount points, Unix sockets, network stack, PID tree, and IPC namespace explicitly placed inside its private view. Unlike Plan 9, IbitusOS deliberately avoids synchronous lockstep `9P2000.L` I/O and untyped `/dev/ctl` files:

- **Control plane:** Typed Protobuf/gRPC contracts defined in `quatiara` (`proto/ibitus/v0/`) and WIT capabilities for WASI 0.3 (`ibitus:cotis@0.1.0`).
- **VM file trees (Phase 3):** `virtio-fs` with DAX (read-only only in `boasaba::DefaultCriTranslator`) replaces `virtio-9p` to avoid metadata lockstep penalties.
- **High-frequency local IPC (Planned Phase 2–3):** Zero-copy shared memory and eBPF `sockmap`/`sk_msg` intra-node TCP short-circuiting (`raicus`).

### Multi-Tier POSIX Conciliation

No single isolation boundary optimizes boot latency, host CPU cost, syscall compatibility, and tail latency simultaneously. IbitusOS routes workloads fail-closed across four tiers (`quatiara`, `ocad::policy`, `boasaba::TierMapper`):

- **Tier 1 — OCI Cotis (`ocad` trampoline active; `youki` Ph. 3):** Trusted first-party workloads only; rejects `trusted = false` and `io_uring = true`.
- **Tier 2A — Ephemeral MicroVM (`Firecracker`, Planned Ph. 3):** Hardware KVM isolation for untrusted code, CI runners, and AI sandboxes; enforces `Writeback` or stricter disk cache durability (never `Unsafe`) and post-restore clock resync (ADR-0006).
- **Tier 2B — Stateful MicroVM (`Cloud Hypervisor`, Planned Ph. 3):** Low `p99` tail latency under sustained contention, live vCPU/RAM hotplug, VFIO passthrough, and `virtio-fs` DAX.
- **Tier 3 — Capability Cotis (`Wasmtime` WASI 0.3, Planned Ph. 3):** Zero ambient filesystem authority via typed WIT handles, no `fork`/`exec`, rejects `io_uring`.

### Unsafe-Free Two-Stage Trampoline & Privilege Drop

To avoid both unsafe `pre_exec` Rust hooks and monolithic external container shims, `ocad` isolates Tier 1 workloads using a self-re-exec two-stage trampoline (`#![forbid(unsafe_code)]`), while `ipisd` confines System Cotes using `--cotis-exec` (`#![forbid(unsafe_code)]`):

![Unsafe-Free Isolation: ocad Two-Stage Tier 1 Trampoline and ipisd --cotis-exec](../assets/tier1-trampoline-and-privilege-drop.svg)

---

## 2. Identity, Cryptography & Zero-Trust Concepts

### SPIFFE Identity (`X.509-SVID` & `JWT-SVID`) and Single-SAN Verification

Every operator, orchestrator bridge, and System Cotis identifies itself using a **SPIFFE URI** (`spiffe://<trust_domain>/<path>`).

- `quatiara::spiffe::SpiffeId::parse` rejects trust domains that are empty, uppercase, or `> 255` bytes, as well as userinfo (`@`), query/fragment components, empty or `.`/`..` segments, trailing slashes, and URIs `> 2048` bytes.
- `oquenad::tls::extract_spiffe_id` accepts **only** client certificates carrying **exactly one** `spiffe://` URI SAN—zero or multiple SANs fail closed during admission.
- **X.509-SVIDs** authenticate mutual TLS connections; short-lived **ES256 JWT-SVIDs** (`arond`, default `300 s`, max `3600 s`) authenticate delegated audience-scoped requests.

### Post-Quantum Hybrid TLS 1.3 (`ML-KEM`) & `SIGHUP` Rotation

`oquenad` runs `rustls` backed by `aws-lc-rs` with TLS 1.3 client authentication (`WebPkiClientVerifier`) and zero TLS 1.2 or plaintext fallback. By default (`--require-pq true`), TLS 1.3 key exchange is restricted strictly to hybrid post-quantum ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`); pass `--require-pq false` only for older peers lacking ML-KEM. On `SIGHUP` (or via a 1 s file watcher), `ReloadableCertResolver` swaps the leaf certificate, private key, and CA trust bundle atomically without dropping listeners or restarting `oquenad` (`100` consecutive rotations verified with `0` handshake errors).

### Cedar Default-Deny PEP, `immutable-forbid.cedar` & Break-Glass

Authentication alone grants **zero permissions**. Every RPC entering `oquenad` passes through `quatiara::policy::PolicyEvaluator` running Cedar policies (`policy/cedar/default-deny.cedar` merged unconditionally with compiled-in `immutable-forbid.cedar`):

- Roles are mapped strictly from the SPIFFE URI path (`operator`, `auditor`, `updater`, `debugger`). Unknown paths receive empty roles and are denied everywhere.
- In Cedar, **`forbid` always overrides `permit`**. Dynamic **`SignedPolicyBundle`** updates (`InstallPolicyBundle`) require Ed25519 trust anchors and monotonic revisions, and can never weaken compiled-in `forbid` rules.
- Emergency **`BreakGlassOverride`** requests require M-of-N quorum approval (`>= 2` approvers, `1..=900 s` TTL) and are always audited.

### Factotum Key Custody (`arond`) & TPM 2.0 SRK Sealing (`tpm2-srk-aead`)

Following Plan 9's `factotum(4)`, private keys never cross into workload environments or bind mounts. In `arond`, the ES256 P-256 JWT signing key is encrypted under an AES-256-GCM envelope (`tpm2-srk-aead`) whose Key Encryption Key (KEK) is sealed by the TPM 2.0 Storage Root Key (SRK) over `/dev/tpmrm0` (`0600` file permissions). Only `arond` accesses `/dev/tpmrm0`, performing signing internally upon authorized requests.

### Fail-Closed Clock Gate (`adjtimex(2)` + `ntpd-rs` NTS) & Bottom Turtle SPIFFE HA *(Phase 2)*

Short-lived certificates and JWTs are meaningless if a booting node thinks the year is 1970. `arond::clock` inspects kernel `adjtimex(2)` status (`TIME_ERROR`, `STA_UNSYNC`, `esterror`) and optional **`ntpd-rs`** Network Time Security (NTS) status (`--require-nts`), rejecting SVID issuance whenever wall-clock is before `2024-01-01T00:00:00Z` or offset/error exceeds `500 ms` (`500_000 µs`). Offline VM test harnesses without `ntpd-rs` must pass `--allow-unsynced-rtc` explicitly.

Under the planned **Phase 2 Bottom Turtle SPIFFE HA** design, two independent SPIRE servers (Side A and Side B) sign trust bundles using non-exportable TPM keys verified against immutable `a.pem`/`b.pem` root files baked into EROFS—achieving zero-DB, zero-VIP failover.

### Internal UDS `SO_PEERCRED` Authorization (`ibitus-cotis-rt`)

Inside the node, `oquenad` reaches backend System Cotes over hardened Unix Domain Sockets (`0600`/`0660`, rejecting symlinks and non-socket paths). Rather than relying solely on filesystem permissions, `ibitus-cotis-rt` queries Linux kernel `SO_PEERCRED` credentials (effective UID, GID, PID, and `/proc/<pid>/cgroup` path) and evaluates `PeerAuthPolicy` *before* accepting gRPC frames.

---

## 3. Immutability, Durability & Operations Concepts

### Principle of Least Awareness (ADR-0001)

Each IbitusOS node knows strictly about its own hardware, Cotes, local networking, observability, storage, and A/B slots. Cluster schedulers (Kubernetes, Nomad) never enter `quatiara` or `ibitus-os`; optional external orchestration is isolated in `boasaba`, which depends on `quatiara` plus standard crypto/transport crates with **zero `ibitus-os` dependencies**.

### Measured Immutable Boot: UKI + EROFS + `dm-verity`

A **Unified Kernel Image (UKI)** bundles the hardened Linux `6.12.121` kernel, EFI stub, OS metadata, and immutable `.cmdline` into one Authenticode-signed PE binary (`BOOTX64.EFI`) measured into TPM PCR 11/12. At boot, `dm-mod.create="verity-root,..."` attaches `/dev/dm-0` directly over a fixed-epoch `zstd` **EROFS** partition verified block-by-block against a SHA-256 **`dm-verity`** Merkle tree—eliminating the initramfs and preventing runtime tampering.

### Compartmentalized Synchronous PID 1 (`init.scope` & `Kthread: 1` Exemption)

Placing TLS, HTTP clients, or dynamic allocators inside PID 1 turns any leak into an unrecoverable node panic (Talos `#12822`). `ipisd` runs synchronously on `rustix` (`1.28–1.39 MiB` RSS) with a fixed 256-event ring buffer. Before delegating `+cpu +memory +io +pids` on cgroup v2, Linux requires the root cgroup to hold no regular processes; `ipisd` migrates itself into `init.scope` while explicitly exempting kernel threads marked `Kthread: 1` in `/proc/<pid>/status`.

### Crash-Safe `tecus` Sagas (CRC32C WAL v1) & Bidirectional Migrations

Multi-step state changes (boot confirmation, staging/committing/rolling back A/B updates, node power transitions) execute through **`tecus`**, an append-only **CRC32C-framed** JSON Lines Write-Ahead Log (`SCHEMA_VERSION = 1`) flushed with `File::sync_data()`, `flock(2)`, and `O_NOFOLLOW`. Bidirectional `MigrationRegistry` steps (`N <-> N + 1`) preserve forward-version keys across A/B rollbacks. On reopen after a crash, uncommitted trailing torn lines (missing `\n`) are truncated safely, while mid-file corruption fails closed. If any forward step fails, `tecus` executes registered undo compensations in reverse order (`N..1`).

![End-to-End RPC Request Lifecycle and pisasud A/B Slot State Machine](../assets/ab-slot-update-and-request-lifecycle.svg)

### Zero-SSH Observability, `pstore`, `WatchEvents` & Redacted Forensic Bundles

IbitusOS trades interactive SSH debugging for structured read-only APIs:

- Cedar denials (`oquenad`) and Cotis security events (`ocad`) append to `/run/ibitus/audit-events.jsonl` via `ibitus-cotis-rt`'s `flock(2)`-protected rotating writer (`4 MiB` cap -> `.1`).
- `maiand` streams `/proc` tables, cgroup v2 stats, `/dev/kmsg`, hardware health (NVMe/EDAC/thermal/`pstore`), `WatchEvents`, OpenMetrics/OTLP snapshots, and audit JSONL, and generates in-memory POSIX `ustar` `.tar` support bundles (`32 KiB` chunks, `32 MiB` max) with cursor-safe redaction.
- Interactive troubleshooting runs inside an isolated `pivot_root` ephemeral Debug PTY (`OpenDebugSession`, `1..=900 s` TTL)—never a host shell.

### Two-Horizon Kernel Evolution

- **Horizon 1 (Production Foundation — `v0.2.0` Verified):** Hardened Linux `6.12+` LTS (`KSPP`, `lockdown=integrity`, `kernel.io_uring_disabled = 2`, pure cgroup v2) delivers datacenter driver support, KVM hypervisors, and `dm-verity` today.
- **Horizon 2 (Research Path — Phase 4):** Because `quatiara` contracts and typed RPC boundaries remain decoupled from kernel internals, IbitusOS preserves an additive migration path toward a memory-safe **Rust Framekernel** (referencing `Asterinas` / `OSTD`, isolating `unsafe` hardware primitives inside a compact OS framework crate — ~14% of Asterinas's VM-scope kernel LOC in the USENIX ATC 2025 evaluation). See [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md) for the exact `v0.2.0` crate coupling audit, incremental stages, and Go/No-Go gates.

---

## 4. Quick-Reference Glossary

| Term | Short Definition | Deep Reference |
| :--- | :--- | :--- |
| **`adjtimex(2)` Clock Gate** | Fail-closed check blocking SVID minting on `TIME_ERROR`, `STA_UNSYNC`, pre-2024 epoch, or `> 500 ms` skew. | [`arond` deep-dive](./components-deep-dive.md) |
| **Bottom Turtle SPIFFE HA** | Planned Phase 2 dual-SPIRE architecture using TPM-pinned `a.pem`/`b.pem` roots without shared DBs or VIPs. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Cedar Default-Deny PEP** | Embedded policy engine in `oquenad` denying every RPC unless explicitly permitted and never `forbid`-blocked. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Cotis *(pl. Cotes)*** | Atomic compartment of namespaces, cgroup v2 caps, and identity (`System`, `Workload`, or TTL-bounded `Debug`). | [Component Architecture](./components-deep-dive.md) |
| **`BreakGlassOverride`** | Emergency M-of-N (`>= 2` approvers, `1..=900 s`) Cedar override gated by dedicated trust anchors. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Day-0 Seed** | Signed bootstrap payload (`SMBIOS_OEM`, `EFI_COMPANION`, `NOCLOUD_VERIFIED`) verified by `ipisd` before attestation. | [Day-2 Operations](../how-to/day2-node-operations.md) |
| **`dm-verity`** | Kernel block-layer SHA-256 Merkle integrity check enforcing immutable read-only `/dev/dm-0` EROFS root. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **eBPF `sockmap` (`raicus`)** | Planned Phase 2–3 kernel-space intra-node TCP short-circuiting and LSM/KRSI audit hooks (`aya`). | [Roadmap](./roadmap.md) |
| **EROFS** | Read-only compressed (`zstd`) filesystem packed deterministically with fixed `SOURCE_DATE_EPOCH`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **Factotum Custody** | Plan 9 pattern keeping private keys and TPM access confined inside `arond`; workloads receive only short-lived tokens. | [`arond` deep-dive](./components-deep-dive.md) |
| **Framekernel (`OSTD`)** | Rust kernel design isolating `unsafe` MMU/IOMMU primitives inside a compact framework crate (Horizon 2 research). | [Horizon 2 Guide](./horizon-2-framekernel.md) |
| **`init.scope`** | Cgroup v2 leaf housing `ipisd` (PID 1) so `+cpu +memory +io +pids` can be delegated cleanly to children. | [`ipisd` reference](../reference/cli-and-daemons.md) |
| **Least Awareness** | Design rule ensuring nodes never store cluster-scheduler schemas; external control lives strictly in `boasaba`. | [Taxonomy & Repos](../reference/taxonomy-and-repositories.md) |
| **ML-KEM (`--require-pq`)** | Post-quantum hybrid TLS 1.3 key-exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`) via `aws-lc-rs`. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **`SO_PEERCRED`** | Kernel-verified Unix socket peer UID/GID/PID (+ `/proc/<pid>/cgroup`) enforced by `ibitus-cotis-rt`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **SPIFFE / SVID** | Cryptographic URI identity (`spiffe://<domain>/<path>`) carried in X.509 SANs or short-lived ES256 JWTs. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **`tecus` Saga** | Durable ULID-keyed WAL v1 workflow executing reverse-order compensations upon step failure or crash replay. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **`tpm2-srk-aead`** | `arond` envelope sealing the ES256 Factotum private key with AES-256-GCM under a TPM 2.0 SRK-protected KEK. | [Component Architecture](./components-deep-dive.md) |
| **LUKS2 / `IBESC1\0`** | TPM 2.0-sealed encrypted `/var/lib/ibitus` state partition and EC P-256 wrapped offline recovery key escrow format. | [Day-2 Operations](../how-to/day2-node-operations.md) |
| **`NodeConfig`** | Declarative TOML/JSON node configuration applied via `ibctl diff` and `ibctl apply`. | [Day-2 Operations](../how-to/day2-node-operations.md) |
| **`ntpd-rs` NTS Gate** | Static `musl` Network Time Security daemon feeding `arond`'s fail-closed clock verification (`--require-nts`). | [`arond` deep-dive](./components-deep-dive.md) |
| **`ResetNode`** | Cedar-gated factory reset wiping persistent state, TPM seal, and optionally rebooting to maintenance. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **`SignedPolicyBundle`** | Ed25519-signed dynamic Cedar policy bundle with monotonic revision merged with `immutable-forbid.cedar`. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **`sysext`** | Read-only Ed25519-signed EROFS + detached `dm-verity` v1 system extension mounted by `pisasud`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **Two-Stage Trampoline** | Unsafe-free `ocad` self-re-exec sequence enforcing cgroup join, 6 NS, `pivot_root`, UID drop, and 51-syscall `x86_64` seccomp. | [Component Architecture](./components-deep-dive.md) |
| **`WatchEvents`** | Typed server stream emitting slot changes, SVID expiry warnings, and clock-skew alerts from `maiand`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **UKI** | Authenticode-signed PE (`BOOTX64.EFI`) combining Linux kernel, EFI stub, and immutable `.cmdline`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **`ustar` Bundle** | Redacted POSIX `.tar` diagnostic archive built in memory by `maiand` and streamed over gRPC without SSH. | [`maiand` deep-dive](./components-deep-dive.md) |
| **WIT (`ibitus:cotis@0.1.0`)** | WASI 0.3 Component Model capability interface for planned Phase 3 Tier 3 zero-ambient-authority workloads. | [Contracts & WAL](../reference/contracts-quatiara.md) |
