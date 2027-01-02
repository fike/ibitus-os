# Core Concepts & Systems Glossary

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide explains the core systems, security, and durability concepts behind **IbitusOS** in plain engineering terms, followed by an alphabetical quick-reference glossary. For what each crate and daemon does operationally, read [Component Architecture: What Each Component Does](./components-deep-dive.md).

---

## 1. Compartmentalization & Execution Concepts

### Cotis *(pl. Cotes)* (`koty` — "compartment")

A **Cotis** is the atomic unit of resource allocation, private namespaces, cgroup v2 limits, and cryptographic identity in IbitusOS (adapting **Aurae**'s *Cells* concept under Old Tupi *koty*, while splitting Aurae's monolithic `auraed` daemon into synchronous PID 1 `ipisd` plus six isolated System Cotes). Rather than treating every process equally under a global root user, IbitusOS separates compartments into three distinct kinds:

| Cotis Kind | Supervisor | Cgroup v2 Path | Privilege Level | Lifetime | Current Isolation (`v0.3.0` pre-tag) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **System Cotis** (`oquenad`, `arond`, `pisasud`, `pisand`, `ocad`, `maiand`, `ntp-daemon`) | `ipisd` (PID 1) | `/sys/fs/cgroup/system/<name>` | Dropped UID/GID + explicit subset of **12 allowlisted caps** (`cap_last_cap <= 63`) via `--cotis-exec` | Long-lived (restarted with exponential backoff) | Dedicated process, cgroup v2 caps, Landlock W^X + seccomp, `PR_SET_NO_NEW_PRIVS`, hardened UDS (`SO_PEERCRED`) |
| **Workload Cotis & Nested Cotes** (Tiers 1, 2A, 2B, 3) | `ocad` | `/sys/fs/cgroup/workloads/<cotis-id>` (`sandbox.scope` for Nested Cotes) | Non-zero UID/GID (`0` rejected in Tier 1); zero ambient host authority | Operator / orchestrator managed | **Tier 1 Active:** 2-stage trampoline (6 NS + `pivot_root` + `overlayfs` + **default-deny seccomp allowlist** + **Landlock W^X** + `openat2` `ustar`); **Tiers 2–3 Planned (`v0.4.0+`)** |
| **Debug Cotis** (ephemeral diagnostics) | `ocad` | `/sys/fs/cgroup/workloads/<debug-id>` | Strictly scoped to **one** target Workload Cotis | Bounded TTL **`1..=900 s`** (auto-reaped on expiry) | Cedar `forbid` blocks targeting System Cotes, host root, or TTL outside `1..=900 s`; isolated `pivot_root` PTY (`OpenDebugSession`) |

### Zero-Root & Zero-Shell Design

Instead of shipping a general-purpose Linux distribution and trying to harden it afterward, IbitusOS removes the interactive host attack surface at build time:

- `monangar/scripts/build-erofs-verity.sh` refuses to pack any image containing SUID/SGID files (`/6000`) or forbidden binaries (`/bin/sh`, `/bin/bash`, `/usr/sbin/sshd`, `/usr/bin/sudo`, `/etc/passwd`).
- `ipisd::manifest` and `ocad::policy` reject shells, interpreters (`python`, `perl`, `ruby`, `busybox`, `toybox`, `env`), network sniffers (`nc`, `ncat`, `socat`), and privilege-escalation tools (`ssh`, `sudo`, `su`, `doas`) before spawning anything.
- All host administration happens through typed remote RPCs (`ibctl` or `boasaba`) over PQ-TLS 1.3 mTLS.

### Plan 9 Private Namespaces Without 9P

Borrowed from Plan 9 (`rfork`/`bind` = per-process private mount and namespace views), every Cotis sees only the mount points, Unix sockets, network stack, PID tree, and IPC namespace explicitly placed inside its private view. Unlike Plan 9, IbitusOS deliberately avoids synchronous lockstep `9P2000.L` (Plan 9's remote filesystem protocol) and untyped `/dev/ctl` text control files:

- **Control plane:** Typed Protobuf/gRPC contracts defined in `quatiara` (`proto/ibitus/v0/`) and WIT capabilities for WASI 0.3 (`ibitus:cotis@0.1.0`).
- **VM file trees (Phase 3):** `virtio-fs` with DAX (read-only only in `boasaba::DefaultCriTranslator`) replaces `virtio-9p` to avoid metadata lockstep penalties.
- **High-frequency local IPC (Planned Phase 2–3):** Zero-copy shared memory and eBPF `sockmap`/`sk_msg` intra-node TCP short-circuiting (`raicus`).

### Multi-Tier POSIX Conciliation

No single isolation boundary optimizes boot latency, host CPU cost, syscall compatibility, and tail latency simultaneously. IbitusOS routes workloads fail-closed across four tiers (`quatiara`, `ocad::policy`, `boasaba::TierMapper`):

| Workload Need | Choose Tier | Status (`v0.2.0`) | Key Rule / Guardrail |
| :--- | :--- | :--- | :--- |
| Attested first-party Linux binary, no `io_uring` | **Tier 1 — OCI Cotis** (`ocad` trampoline; `youki` Ph. 3) | **Active** | Requires `VerifiedTrustProof`; rejects `trusted = false` and `io_uring = true` |
| Untrusted code, CI runner, AI sandbox, or `io_uring` | **Tier 2A — Ephemeral MicroVM** (`Firecracker`) | Planned Ph. 3 | KVM isolation; `Writeback` or stricter disk cache + clock resync (`ADR-0006`) |
| Stateful multi-tenant DB, low `p99`, hotplug, `VFIO`, `virtio-fs` DAX | **Tier 2B — Stateful MicroVM** (`Cloud Hypervisor`) | Planned Ph. 3 | Hardware KVM; read-only `virtio-fs` DAX (no 9P) |
| Zero ambient filesystem authority, plugin/serverless logic | **Tier 3 — Capability Cotis** (`Wasmtime` WASI 0.3) | Planned Ph. 3 | Typed WIT handles (`ibitus:cotis@0.1.0`), no `fork`/`exec`, rejects `io_uring` |

### Key `v0.3.0` (Pre-Tag) Systems & Security Concepts

1. **Nested Cotes (`sandbox.scope` + cgroup v2 delegation):** Multi-container pods share a parent sandbox Cotis's `net`/`ipc` namespaces while inheriting hierarchical cgroup v2 ceilings and `subtree_control` delegation—with strict bottom-up `StopCotis`/`FreeCotis` teardown so no cgroup leaks `EBUSY`/`ENOTEMPTY`.
2. **W^X Confinement in Depth:** Tier 1 moved from seccomp *denylist* to a **default-deny seccomp-BPF allowlist**, stripped `Execute`/`MakeChar`/`MakeBlock` from Landlock `rw_paths` in both `ipisd` and `ocad`, enforced `MS_NOEXEC` on writable bind mounts, migrated OCI `ustar` extraction to `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + streaming SHA-256 verification, and hardened `ExecCotis` fail-closed.
3. **TPM 2.0 `PolicyAuthorize` (`IBTPMv3`) & ECDH-Encrypted TPM Sessions:** Binding LUKS2 directly to PCR 11 breaks auto-unlock on every OS upgrade. `IBTPMv3` seals `/var/lib/ibitus` to an authorized signing policy (`pcr-policy.json`) so signed A/B updates keep unlocking seamlessly, executes `TPM2_Create`/`seal_pcr_bound_v2` over ECDH-salted AES-128-CFB sessions, streams PCR 11 hashing (avoiding GiB allocations inside a 64 MiB cgroup), and retries transient `TPM_RC_RETRY`/`YIELDED`/`TESTING` codes.
4. **Event-Driven PID 1 (`epoll` + `pidfd` + `signalfd` + `timerfd`) + Readiness DAG + Deferred Watchdog:** `ipisd` boots all **7 System Cotes** (including `ntp-daemon`) in dependency order (`after`/`ready_path`) with zero polling loop, and defers opening `/dev/watchdog` until after slow LUKS2/PBKDF2/TPM2 steps finish (with exponential pet backoff and petting during `ResetNode`).
5. **Day-0 Maintenance Mode & Unattended Bare-Metal Installer (ISO/UKI/iPXE):** Blank NVMe hardware boots `ibitus-installer.iso`, writes GPT A/B + LUKS2 `IBTPMv3`, and enters TPM-EK-attested Day-0 Maintenance Mode (`--maintenance-fingerprint`) until signed `NodeConfig` provisioning finishes—with zero SSH or *snakeoil* keys.
6. **Failure-Survival Model (Rollback + DR + Expired SVID):** Three coordinated recovery paths cover every major failure: `tecus` pre-upgrade snapshots restore state cleanly across `v0.3.0 -> v0.2.0` rollbacks; offline **`IBESC1\0`** EC P-256 escrow recovers LUKS2 state after TPM/board replacement; and `arond` offline-expired X.509-SVID re-enrollment recovers identity via UDS or PQ-TLS 1.3 + live TPM-AK `TPM2_Quote`.
7. **Kubernetes CRI v1 (`boasaba-cri`), `orchestrator` Role & Protocol Skew:** `boasaba-cri` runs outside `ibitus-os` (ADR-0001) using least-privilege Cedar role `orchestrator`, enforces mandatory SHA-256 digests in `PullImage`, uses dedicated `StorageService.RemoveImage`, bridges `exec`/`attach`/`port-forward` on loopback, and degrades cleanly against `v0.2.0` peers.
8. **Datacenter Netlink (`pisand`) & Hardened Static-PIE `storage-utils`:** `pisand` configures LACP `802.3ad` bonding, VLAN trunking, bridges, and VRF directly over `NETLINK_ROUTE` with partial rollback on failure, while `monangar`'s 5 static-PIE C11 utilities (`veritysetup`, `ibitus-dm-crypt`, `losetup`, `blkdiscard`, `ibitus-partprobe`) are audited by CodeQL `c-cpp`.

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

`oquenad` runs `rustls` + `aws-lc-rs` with TLS 1.3 client auth (`WebPkiClientVerifier`) and zero TLS 1.2 or plaintext fallback.

- **Default (`--require-pq true`):** Key exchange uses hybrid ML-KEM groups only (`X25519MLKEM768`, `SECP256R1MLKEM768`); pass `--require-pq false` only for legacy peers.
- **Hot reload (`SIGHUP` or 1 s watcher):** `ReloadableCertResolver` swaps leaf certs, keys, and CA bundles atomically (`100` consecutive rotations, `0` errors).

### Cedar Default-Deny PEP, `immutable-forbid.cedar` & Break-Glass

Authentication alone grants **zero permissions**. Every RPC entering `oquenad` passes through `quatiara::policy::PolicyEvaluator` running Cedar policies (`policy/cedar/default-deny.cedar` merged unconditionally with compiled-in `immutable-forbid.cedar`):

- Roles are mapped strictly from the SPIFFE URI path (`operator`, `auditor`, `updater`, `debugger`). Unknown paths receive empty roles and are denied everywhere.
- In Cedar, **`forbid` always overrides `permit`**. Dynamic **`SignedPolicyBundle`** updates (`InstallPolicyBundle`) require Ed25519 trust anchors and monotonic revisions, and can never weaken compiled-in `forbid` rules.
- Emergency **`BreakGlassOverride`** requests require M-of-N quorum approval (`>= 2` approvers, `1..=900 s` TTL) and are always audited.
- **Why AWS Cedar?** Cedar is a formally analyzed, non-Turing-complete policy language validated against `ibitus.cedarschema`, giving bounded fast evaluation and a mathematical guarantee that `forbid` beats `permit` — avoiding ad-hoc RBAC drift and embedded scripting engines inside `oquenad`.

### Factotum Key Custody (`arond`) & TPM 2.0 SRK Sealing (`tpm2-srk-aead`)

Following Plan 9's `factotum(4)`, private keys never cross into workload environments or bind mounts. In `arond`, the ES256 P-256 JWT signing key is encrypted under an AES-256-GCM envelope (`tpm2-srk-aead`) whose Key Encryption Key (KEK) is sealed by the TPM 2.0 Storage Root Key (SRK) over `/dev/tpmrm0` (`0600` file permissions). Only `arond` accesses `/dev/tpmrm0`, performing signing internally upon authorized requests.

### Fail-Closed Clock Gate (`adjtimex(2)` + `ntpd-rs` NTS) & Bottom Turtle SPIFFE HA *(Phase 2)*

Short-lived certificates and JWTs are meaningless if a booting node thinks the year is 1970. `arond::clock` inspects kernel `adjtimex(2)` status (`TIME_ERROR`, `STA_UNSYNC`, `esterror`) and optional **`ntpd-rs`** Network Time Security (NTS) status (`--require-nts`), rejecting SVID issuance whenever wall-clock is before `2024-01-01T00:00:00Z` or offset/error exceeds `500 ms` (`500_000 µs`). Offline VM test harnesses without `ntpd-rs` must pass `--allow-unsynced-rtc` explicitly.

Under the planned **Phase 2 Bottom Turtle SPIFFE HA** design, two independent SPIRE servers (Side A and Side B) sign trust bundles using non-exportable TPM keys verified against immutable `a.pem`/`b.pem` root files baked into EROFS—achieving zero-DB, zero-VIP failover. The *"Bottom Turtle"* metaphor (*"turtles all the way down"*) describes how a booting node breaks the cryptographic chicken-and-egg paradox from hardware TPM 2.0 + immutable roots with zero passwords, SSH keys, or static tokens on disk.

### Internal UDS `SO_PEERCRED` Authorization (`ibitus-cotis-rt`)

Inside the node, `oquenad` reaches backend System Cotes over hardened Unix Domain Sockets (`0600`/`0660`, rejecting symlinks and non-socket paths). Rather than relying solely on filesystem permissions, `ibitus-cotis-rt` queries Linux kernel `SO_PEERCRED` credentials (effective UID, GID, PID, and `/proc/<pid>/cgroup` path) and evaluates `PeerAuthPolicy` *before* accepting gRPC frames.

---

## 3. Immutability, Durability & Operations Concepts

### Principle of Least Awareness (ADR-0001)

Each IbitusOS node knows strictly about its own hardware, Cotes, local networking, observability, storage, and A/B slots. Cluster schedulers (Kubernetes, Nomad) never enter `quatiara` or `ibitus-os`; optional external orchestration is isolated in `boasaba`, which depends on `quatiara` plus standard crypto/transport crates with **zero `ibitus-os` dependencies**.

### Measured Immutable Boot: UKI + EROFS + `dm-verity`

A **Unified Kernel Image (UKI)** bundles the hardened Linux `6.12.121` kernel, EFI stub, OS metadata, and immutable `.cmdline` into one Authenticode-signed PE binary (`BOOTX64.EFI`) measured into TPM PCR 11/12. At boot, `dm-mod.create="verity-root,..."` attaches `/dev/dm-0` directly over a fixed-epoch `zstd` **EROFS** partition verified block-by-block against a SHA-256 **`dm-verity`** Merkle tree—eliminating the initramfs and preventing runtime tampering.

> **No `systemd` PID 1:** IbitusOS reuses **`systemd-boot`** (a standalone UEFI bootloader supporting `+3` auto-rollback tries) and the **`sysext`** read-only `/usr` extension format (mounted by `pisasud`) — **`systemd` itself never runs as PID 1** (`ipisd` owns PID 1).

### Compartmentalized Synchronous PID 1 (`init.scope` & `Kthread: 1` Exemption)

Placing TLS, HTTP clients, or dynamic allocators inside PID 1 turns any leak into an unrecoverable node panic (Talos `#12822`). `ipisd` runs synchronously on `rustix` (`1.28–1.39 MiB` RSS) with a fixed 256-event ring buffer. Before delegating `+cpu +memory +io +pids` on cgroup v2, Linux requires the root cgroup to hold no regular processes; `ipisd` migrates itself into `init.scope` while explicitly exempting kernel threads marked `Kthread: 1` in `/proc/<pid>/status`.

### Crash-Safe `tecus` Sagas (CRC32C WAL v1) & Bidirectional Migrations

Multi-step state changes (boot confirmation, A/B updates, power transitions) run through **`tecus`**, an append-only **CRC32C-framed** JSONL WAL (`SCHEMA_VERSION = 1`) flushed with `File::sync_data()`, `flock(2)`, and `O_NOFOLLOW`. Following the **Saga pattern** (inspired by **Oxide Computer's `steno`**), every forward step pairs with an explicit reverse undo step persisted before returning — so crashes never leave A/B slots or storage half-applied.

- Bidirectional `MigrationRegistry` (`N <-> N + 1`) preserves forward-version keys across A/B rollbacks.
- Trailing torn lines lacking `\n` truncate safely on reopen; mid-file corruption fails closed.
- On step failure, registered undo compensations run in reverse order (`N..1`).

![End-to-End RPC Request Lifecycle and pisasud A/B Slot State Machine](../assets/ab-slot-update-and-request-lifecycle.svg)

### Zero-SSH Observability, `pstore`, `WatchEvents` & Redacted Forensic Bundles

IbitusOS trades interactive SSH debugging for structured read-only APIs:

- Cedar denials (`oquenad`) and Cotis security events (`ocad`) append to `/run/ibitus/audit-events.jsonl` via `ibitus-cotis-rt`'s `flock(2)`-protected rotating writer (`4 MiB` cap -> `.1`).
- `maiand` streams `/proc` tables, cgroup v2 stats, `/dev/kmsg`, hardware health (NVMe/EDAC/thermal/`pstore`), `WatchEvents`, OpenMetrics/OTLP snapshots, and audit JSONL, and generates in-memory POSIX `ustar` `.tar` support bundles (`32 KiB` chunks, `32 MiB` max) with cursor-safe redaction.
- Interactive troubleshooting runs inside an isolated `pivot_root` ephemeral Debug PTY (`OpenDebugSession`, `1..=900 s` TTL)—never a host shell.

### Two-Horizon Kernel Evolution

- **Horizon 1 (Production Foundation — `v0.2.0` Verified):** Hardened Linux `6.12+` LTS (`KSPP`, `lockdown=integrity`, `kernel.io_uring_disabled = 2`, pure cgroup v2) delivers datacenter driver support, KVM hypervisors, and `dm-verity` today.
- **Horizon 2 (Research Path — Phase 4):** Decoupled `quatiara` RPC boundaries keep an additive path open toward a **Rust Framekernel** (`Asterinas` / `OSTD`, isolating `unsafe` inside ~14% of VM-scope kernel LOC in USENIX ATC 2025). See [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md).

---

## 4. Quick-Reference Glossary

Strictly alphabetical glossary expanding acronyms used across IbitusOS documentation (with direct links to deep explanations).

| Term | Plain Definition | Deep Reference |
| :--- | :--- | :--- |
| **`9P` / `9P2000.L`** | Plan 9's synchronous remote filesystem protocol; excluded from IbitusOS hot paths in favor of gRPC (`quatiara`) and `virtio-fs` DAX. | [Lineage & Synthesis](./architecture-and-two-horizons.md#architectural-lineage-concepts-borrowed--reshaped) |
| **`adjtimex(2)` Clock Gate** | Fail-closed Linux clock check blocking SVID minting on `TIME_ERROR`, `STA_UNSYNC`, pre-2024 epoch, or `> 500 ms` skew. | [`#fail-closed-clock-gate`](./concepts-and-glossary.md#fail-closed-clock-gate-adjtimex2--ntpd-rs-nts--bottom-turtle-spiffe-ha-phase-2) |
| **AEAD** | Authenticated Encryption with Associated Data (AES-256-GCM), protecting sealed Factotum key material against tampering. | [`arond` deep-dive](./components-deep-dive.md#arond-arõ--watch-guard--factotum-identity--tpm-20-custody) |
| **Aurae** | Precedent Rust distributed runtime daemon (by Kris Nóva et al.) influencing IbitusOS's typed gRPC node control model. | [Benchmarks & Precedents](./benchmarks-and-precedents.md) |
| **Bottom Turtle SPIFFE HA** | Planned Phase 2 dual-SPIRE architecture using TPM-pinned `a.pem`/`b.pem` roots without shared databases or VIPs. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **`BreakGlassOverride`** | Emergency M-of-N (`>= 2` distinct approvers, `1..=900 s` TTL) Cedar override gated by its own Ed25519 keyring. | [Day-2 Operations](../how-to/day2-node-operations.md#dynamic-policy-bundles--m-of-n-break-glass) |
| **Cedar Default-Deny PEP** | Formal AWS Cedar Policy Enforcement Point in `oquenad` (non-Turing-complete; `forbid` always overrides `permit`). | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Confidential Computing (SEV-SNP / TDX)** | Planned **`v1.1.0`** hardware memory-encrypted VM remote attestation quotes integrated into `arond` and `monangar`. | [Roadmap](./roadmap.md) |
| **COSI Reconciliation** | Planned **`v1.1.0`** reactive resource graph outside PID 1 for declarative node state convergence (`oquenad`/`pisand`). | [Roadmap](./roadmap.md) |
| **Cosign / Fulcio / Rekor** | Sigstore supply-chain stack: Fulcio issues short-lived signing certs, Rekor logs transparency SETs, and Cosign verifies them offline. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **Cotis *(pl. Cotes)*** | Atomic compartment of namespaces, cgroup v2 caps, and identity (`System`, `Workload`, or TTL-bounded `Debug`). | [`#cotis`](./concepts-and-glossary.md#cotis-pl-cotes-koty--compartment) |
| **CRC32C** | Castagnoli cyclic redundancy check (RFC 3720) framing every `tecus` WAL record and snapshot manifest to catch torn writes. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **Day-0 Seed** | Signed bootstrap payload (`SMBIOS_OEM`, `EFI_COMPANION`, `NOCLOUD_VERIFIED`) verified by `ipisd` before attestation. | [Day-2 Operations](../how-to/day2-node-operations.md#day-0-bootstrap-seed-signedday0seedenvelope) |
| **`dm-verity`** | Kernel block-layer SHA-256 Merkle integrity check enforcing immutable read-only `/dev/dm-0` EROFS root and `sysext` mounts. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **eBPF `sockmap` (`raicus`)** | Planned Phase 2–3 kernel-space intra-node TCP short-circuiting and LSM/KRSI audit hooks built with `aya`. | [Roadmap](./roadmap.md) |
| **EDAC** | Error Detection and Correction kernel telemetry reporting corrected/uncorrected RAM ECC faults via `maiand`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **`boasaba-cri`** | Standalone Kubernetes CRI v1 UDS daemon in `boasaba` bridging `RuntimeService`/`ImageService` + loopback streaming to `oquenad` (`v0.3.0` pre-tag). | [External Orchestrators](../how-to/external-orchestrators-boasaba.md) |
| **`Day-0 Maintenance Mode`** | Ephemeral PQ-TLS 1.3 bootstrap state attested by TPM-EK fingerprint before `NodeConfig` provisioning (`v0.3.0` pre-tag). | [Day-0 & DR Runbooks](../how-to/day0-dr-and-reset-runbooks.md) |
| **EK/AK + `IBTPMv3` (`PolicyAuthorize`)** | TPM Endorsement/Attestation Key identity plus signed PCR 11 policy sealing allowing LUKS2 auto-unlock across A/B OTAs (`v0.3.0` pre-tag). | [Lifecycle & Trust Model](./lifecycle-trust-and-operations-model.md) |
| **EROFS** | Enhanced Read-Only File System compressed with `zstd` and packed deterministically using fixed `SOURCE_DATE_EPOCH`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **Factotum Custody** | Plan 9 pattern keeping private keys and TPM access confined inside `arond`; workloads receive only short-lived tokens. | [`arond` deep-dive](./components-deep-dive.md#arond-arõ--watch-guard--factotum-identity--tpm-20-custody) |
| **Framekernel (`OSTD`)** | Rust kernel design isolating `unsafe` MMU/IOMMU primitives inside a compact framework crate (Horizon 2 research). | [Horizon 2 Guide](./horizon-2-framekernel.md) |
| **H1–H5** | Five empirical engineering hypotheses tracked across PoC-1 through PoC-5 (boot speed, PID 1 RSS, latency, isolation). | [PoC Gates](../reference/poc-gates-and-status.md) |
| **`iceoryx2`** | Zero-copy shared-memory IPC library evaluated for planned Phase 2–3 sub-microsecond intra-node data paths (`PoC-4`). | [PoC Gates](../reference/poc-gates-and-status.md) |
| **`init.scope`** | Cgroup v2 leaf housing `ipisd` (PID 1) so `+cpu +memory +io +pids` can be delegated cleanly to child cgroups. | [`ipisd` reference](../reference/cli-and-daemons.md) |
| **`io_uring`** | High-throughput Linux async I/O ring disabled on the host (`kernel.io_uring_disabled=2`) and blocked outside Tier 2 MicroVMs. | [Threat Model](../security/threat-model.md) |
| **JWKS** | JSON Web Key Set serving public ES256 verification keys at optional `arond` endpoint `GET /.well-known/jwks.json`. | [`arond` reference](../reference/cli-and-daemons.md) |
| **KRSI** | Kernel Runtime Security Instrumentation — eBPF hooks attached to Linux LSM points for runtime audit/enforcement (Ph. 3). | [Threat Model](../security/threat-model.md) |
| **KSPP** | Kernel Self Protection Project hardening configuration baseline merged into Linux `6.12.121` by `monangar`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **Landlock LSM** | Unprivileged Linux path/port confinement enforced W^X (no `Execute`/`MakeChar`/`MakeBlock` on `rw_paths`) in `ipisd` and `ocad` (`v0.3.0` pre-tag). | [Component Architecture](./components-deep-dive.md) |
| **Least Awareness** | Rule ensuring nodes never store cluster-scheduler schemas; external orchestration lives strictly in `boasaba`. | [Taxonomy & Repos](../reference/taxonomy-and-repositories.md) |
| **LSM** | Linux Security Module framework enforcing mandatory access control (Landlock, BPF LSM, lockdown). | [Threat Model](../security/threat-model.md) |
| **LUKS2 / `IBESC1\0`** | Linux Unified Key Setup v2 encryption for `/var/lib/ibitus` plus EC P-256 wrapped offline recovery key escrow format. | [Day-2 Operations](../how-to/day2-node-operations.md) |
| **`memfd_secret`** | Planned **`v0.4.0`** Linux kernel-isolated RAM region for `arond` Factotum sign-only IPC keeping keys out of workload memory. | [Roadmap](./roadmap.md) |
| **ML-KEM (`--require-pq`)** | Module-Lattice Key Encapsulation Mechanism — hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, `SECP256R1MLKEM768`). | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Nested Cotes** | Hierarchical `sandbox.scope` cgroup v2 delegation in `ocad` allowing multi-container pods to share `net`/`ipc` with bottom-up teardown (`v0.3.0` pre-tag). | [Component Architecture](./components-deep-dive.md) |
| **`NETLINK_ROUTE`** | Linux kernel socket interface used directly by `pisand` for links, routes, CIDRs, and VLANs without shelling out to `ip`. | [`pisand` reference](../reference/cli-and-daemons.md) |
| **`NodeConfig`** | Declarative node configuration (`schema_version = 1`, 11 allowlisted sysctls) reconciled via `ibctl diff` / `apply`. | [Day-2 Operations](../how-to/day2-node-operations.md#2-apply-declarative-nodeconfig-changes-diff--apply) |
| **`ntpd-rs` NTS Gate** | Static `musl` Network Time Security (authenticated NTP over TLS) daemon feeding `arond`'s clock verification (`--require-nts`). | [`arond` reference](../reference/cli-and-daemons.md) |
| **NVMe** | Non-Volatile Memory Express storage health metrics (SMART, wear, temperature) reported by `maiand::GetHardwareHealth`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **OTLP / OpenMetrics** | Standard telemetry formats exported optionally by `maiand` over PQ-mTLS (`otlp-grpc` push or `/metrics` scrape). | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **OVMF** | Open Virtual Machine Firmware — open-source UEFI firmware image used in QEMU/KVM PoC-1 and Secure Boot tests. | [Quickstart](../tutorials/quickstart-poc1.md) |
| **Oxide `steno` (Saga Pattern)** | Transactional forward-step + reverse-compensation workflow pattern from Oxide `Omicron`/`Helios` that inspired `tecus`. | [Lineage & Synthesis](./architecture-and-two-horizons.md#architectural-lineage-concepts-borrowed--reshaped) |
| **PCR (0–23)** | TPM 2.0 Platform Configuration Registers measuring firmware, Secure Boot (`PCR 7`), and UKI sections (`PCR 11/12`). | [Day-2 Operations](../how-to/day2-node-operations.md#4-verify-remote-attestation-quotes-tpm-20) |
| **PE (Portable Executable)** | Windows/UEFI executable container format used for `BOOTX64.EFI` and Authenticode-signed Unified Kernel Images. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **PEP** | Policy Enforcement Point — the gate (`oquenad` + Cedar) deciding allow/deny on every RPC before forwarding. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **`pivot_root`** | Linux syscall swapping a Cotis's root directory away from host `/` before dropping privileges and entering `seccomp-BPF`. | [Component Architecture](./components-deep-dive.md) |
| **Plan 9** | Bell Labs distributed OS pioneering private namespaces (`rfork`/`bind`), `factotum(4)` key separation, and eliminating global `root`. | [Lineage & Synthesis](./architecture-and-two-horizons.md#architectural-lineage-concepts-borrowed--reshaped) |
| **PoC-1** | First end-to-end empirical Proof of Concept validating QEMU/KVM boot `< 10 s`, `ipisd` RSS `< 8 MiB`, `dm-verity`, and mTLS. | [PoC Gates](../reference/poc-gates-and-status.md) |
| **`pstore` / `ramoops`** | Persistent kernel crash-dump storage surviving reboots, harvested and archived by `maiand` for zero-SSH forensics. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **`ResetNode`** | Cedar-gated factory reset wiping persistent state, TPM seal (`IBESC1\0`/SRK blobs), and optionally rebooting to maintenance. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **`rfork` / `bind`** | Plan 9 syscalls giving each process its own private mount/namespace view; realized via Linux namespaces + `pivot_root`. | [`#plan-9-private-namespaces`](./concepts-and-glossary.md#plan-9-private-namespaces-without-9p) |
| **SAN** | Subject Alternative Name — X.509 certificate extension carrying the peer's single required `spiffe://` URI identity. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **Schematic ID (Image Factory)** | Planned **`v0.4.0`** deterministic hash identifying an immutable image recipe (kernel, `sysext` set, and platform variant). | [Roadmap](./roadmap.md) |
| **Protocol Skew (`v0.2.0 <-> v0.3.0`)** | Graceful `Unimplemented` degradation when `boasaba-cri`/`ibctl` calls newer `v0.3.0` RPCs against a `v0.2.0` `oquenad` peer. | [External Orchestrators](../how-to/external-orchestrators-boasaba.md) |
| **`seccomp-BPF`** | Linux default-deny syscall allowlist filter compiled by `seccompiler` inside `ocad`'s Tier 1 trampoline (`v0.3.0` pre-tag). | [Component Architecture](./components-deep-dive.md) |
| **`SignedPolicyBundle`** | Ed25519-signed Cedar `permit` policy update (`<= 256 KiB`, monotonic `revision`) merged live with `immutable-forbid.cedar`. | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md#authoring-custom-cedar-policies--signedpolicybundles) |
| **SLAAC** | Stateless Address Autoconfiguration (RFC 4861/4862) for IPv6 interface addressing managed directly by `pisand`. | [`pisand` reference](../reference/cli-and-daemons.md) |
| **SLSA** | Supply-chain Levels for Software Artifacts — signed build provenance attached to `v0.2.0` GitHub Releases. | [Release & Governance](../how-to/open-source-release-and-governance.md) |
| **`SO_PEERCRED`** | Kernel-verified Unix socket peer UID/GID/PID (+ `/proc/<pid>/cgroup`) enforced by `ibitus-cotis-rt`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **SPIFFE / SVID** | Secure Production Identity Framework for Everyone (`spiffe://` URI) and its Verifiable Identity Document (X.509 or ES256 JWT). | [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md) |
| **SRK (`0x81008006`)** | TPM 2.0 Storage Root Key (persistent handle used in `arond` sealing tests) protecting the Factotum AES-256-GCM KEK. | [`arond` deep-dive](./components-deep-dive.md#arond-arõ--watch-guard--factotum-identity--tpm-20-custody) |
| **Sumex** | Declarative TypeScript CI/CD DAG runner executing repository pipelines defined in `.sumex/pipeline.ts`. | [Release & Governance](../how-to/open-source-release-and-governance.md) |
| **`swtpm`** | Software TPM 2.0 emulator providing `/dev/tpmrm0` CRB attestation and sealing during QEMU/KVM lab runs. | [Quickstart](../tutorials/quickstart-poc1.md) |
| **`sysext`** | Read-only `/usr` overlay extension packed as EROFS + detached `dm-verity` v1 with an Ed25519 `ibitus-sysext-v1` signature. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md#4-authoring--mounting-a-custom-signed-sysext-extension-v020) |
| **`systemd-boot` (`+3` tries)** | Standalone UEFI bootloader (`BOOTX64.EFI`) providing automatic 3-failure A/B fallback without running `systemd` as PID 1. | [Lineage & Synthesis](./architecture-and-two-horizons.md#architectural-lineage-concepts-borrowed--reshaped) |
| **`tecus` Saga** | Durable ULID-keyed WAL v1 workflow executing reverse-order compensations upon step failure or crash replay. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **`tpm2-srk-aead`** | `arond` envelope sealing the ES256 Factotum private key with AES-256-GCM under a TPM 2.0 SRK-protected KEK. | [`arond` deep-dive](./components-deep-dive.md#arond-arõ--watch-guard--factotum-identity--tpm-20-custody) |
| **TUF** | The Update Framework — planned Phase 2 metadata/role-rotation repo layer complementing `pisasud`'s Cosign checks. | [Roadmap](./roadmap.md) |
| **Two-Stage Trampoline** | Unsafe-free `ocad` self-re-exec enforcing cgroup join, 6 NS, `pivot_root`, `openat2` `ustar`, Landlock W^X, UID drop, and default-deny seccomp allowlist. | [Component Architecture](./components-deep-dive.md) |
| **Uirapia** | Static/SAST/secrets/agentic security scanner configured by `uirapia.toml` across all four IbitusOS repositories. | [Verification Guide](../how-to/verification-mutation-and-fuzzing.md) |
| **UKI** | Unified Kernel Image — Authenticode-signed PE (`BOOTX64.EFI`) bundling Linux kernel, EFI stub, and immutable `.cmdline`. | [UKI & EROFS Guide](../how-to/reproducible-uki-erofs-images.md) |
| **ULID** | Universally Unique Lexicographically Sortable Identifier used for `tecus` saga IDs and audit correlation. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **`ustar` Bundle** | Redacted POSIX `.tar` diagnostic archive built in memory by `maiand` and streamed over gRPC without SSH. | [`maiand` deep-dive](./components-deep-dive.md#maiand-maîána--watcher-guard--zero-ssh-observability--forensics) |
| **VFIO** | Virtual Function I/O passthrough enabling planned Tier 2B Cloud Hypervisor MicroVMs to attach host PCI devices safely. | [Component Architecture](./components-deep-dive.md) |
| **`virtio-fs` / DAX** | Shared host-to-MicroVM filesystem replacing `9P`, with Direct Access (DAX) permitted read-only only in `boasaba`. | [External Orchestrators](../how-to/external-orchestrators-boasaba.md) |
| **WAL** | Write-Ahead Log — append-only CRC32C-framed JSONL file flushed with `File::sync_data()` before acknowledging mutations. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **WASI** | WebAssembly System Interface (0.3) providing zero-ambient-authority capability handles for planned Tier 3 Cotes. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **`WatchEvents`** | Typed server stream emitting slot changes, SVID expiry warnings, and clock-skew alerts from `maiand`. | [CLI & Daemons](../reference/cli-and-daemons.md) |
| **WIT (`ibitus:cotis@0.1.0`)** | WebAssembly Interface Type contract defining `identity`, `telemetry`, and `lifecycle` imports for Tier 3 Cotes. | [Contracts & WAL](../reference/contracts-quatiara.md) |
| **`youki`** | Memory-safe Rust OCI container runtime (`libcontainer`) planned for Phase 3 Tier 1 workloads alongside `ocad`'s trampoline. | [Component Architecture](./components-deep-dive.md) |
