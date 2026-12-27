# Component Architecture: What Each Component Does

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS replaces the traditional monolithic server OS stack (mutable package manager, `systemd`-sized PID 1, SSH daemon, interactive shells, global `root`) with small, single-purpose Rust components backed by strict contracts in [`quatiara`](../reference/contracts-quatiara.md). Every daemon runs inside its own cgroup v2 leaf, communicates over typed gRPC/Protobuf, and drops privileges before serving requests.

> **Implementation honesty (`v0.2.0`):** All **10 `ibitus-os` workspace crates** (`ipisd`, `ibitus-cotis-rt`, `tecus`, `oquenad`, `arond`, `pisasud`, `pisand`, `ocad` + `ibitus-cotis-probe`, `maiand`, `ibctl`), **`quatiara`**, **`monangar`**, and **`boasaba`** (`TierMapper`, `DefaultCriTranslator`, and live mTLS `BoasabaClient`) are implemented and verified in PoC-1 / Dogfood MVP (with LUKS2 TPM 2.0 unseal, streaming OTA, signed detached-verity `sysext`, and 3-fail UEFI A/B rollback shipped in `v0.2.0`). Capabilities marked **Planned (Phases 2–4)**—dual-SPIRE HA server clusters, `raicus` kernel eBPF programs, `asoium` L4 proxy, Tier 2 Firecracker/Cloud Hypervisor VMMs, `ocad-guest`, Tier 3 Wasmtime WASI 0.3, full remote TUF metadata orchestration, and Horizon 2 Asterinas/OSTD—are explicitly labeled throughout.

![System Cotes Runtime Topology, Cgroup v2 Hierarchy and SO_PEERCRED UDS Mesh](../assets/system-cotes-ipc-and-cgroup-tree.svg)

---

## 1. Core Boot, Supervision & Shared Runtime Crates (`ibitus-os`)

### `ipisd` (*ypy* — "beginning, first") · PID 1 Supervisor

- **Location:** `ibitus-os/crates/ipisd/` · **Safety:** `#![deny(unsafe_code)]`, synchronous `rustix` only (zero `tokio`, TLS, or Protobuf)
- **What it does:** Serves as the minimal Linux PID 1 process launched directly by the signed UKI (`init=/usr/libexec/ibitus/ipisd`) without an initramfs. Isolating network, TLS, and reconciliation loops out of PID 1 eliminates the monolithic PID 1 heap-exhaustion failure class (Talos Linux `#12822`).
- **Exact responsibilities:**
  1. Parses and validates `/etc/ibitus/system-cotes.toml` (`schema_version = 1`) **before** mounting writable `tmpfs` over `/etc`, rejecting relative paths, `..`, duplicate names, zero cgroup caps, forbidden shells/interpreters/privilege-escalation binaries, and disallowed Linux capabilities.
  2. Executes the declarative `BootPlan` mounts: `/proc` (`hidepid=invisible`), `/sys`, `/sys/fs/cgroup` (`nsdelegate`), `/run`, `/etc` (`tmpfs`), optional read-only `/sys/firmware/efi/efivars` (`efivarfs` for Secure Boot telemetry), and `/var/lib/ibitus` (`ext4` on `--state-device`, default `/dev/vda6`, `NOSUID|NODEV`, falling back cleanly to `tmpfs` when absent).
  3. Applies **7 KSPP sysctls** (`kernel.io_uring_disabled = 2`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1`, `kernel.unprivileged_bpf_disabled = 1`, `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1`, and `kernel.sysrq = 0`, skipping `kernel.sysrq` cleanly when `CONFIG_MAGIC_SYSRQ` is compiled out).
  4. Migrates PID 1 into `/sys/fs/cgroup/init.scope` (exempting Linux kernel threads reporting `Kthread: 1` in `/proc/<pid>/status`), initializes `/sys/fs/cgroup/workloads`, and delegates `+cpu +memory +io +pids`.
  5. Spawns every System Cotis inside `/sys/fs/cgroup/system/<name>` via `--cotis-exec` privilege dropping (11-capability allowlist, UID/GID/supplementary GID transition, `PR_SET_NO_NEW_PRIVS`).
  6. Supervises children inside a fixed **256-event ring buffer** (`MAX_EVENTS = 256`) with capped exponential backoff (`50 ms * 2^(n-1)`, max `5,000 ms`), reaps orphans, and polls `/run/ibitus/power.request` every `50 ms` to trigger graceful `SIGTERM` shutdown, state unmount, and `reboot(2)`.
- **Measured footprint:** **`1.28 MiB`** (PoC-1) / **`1.39 MiB`** (6-Cotis Dogfood) `VmRSS`, surviving `1,000` forced `oquenad` restarts in unit tests with zero peer disruption.

### `ibitus-cotis-rt` · Shared Hardened System Cotis Runtime

- **Location:** `ibitus-os/crates/ibitus-cotis-rt/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Consolidates security-critical Unix Domain Socket, peer-authentication, lifecycle, and audit-logging primitives shared by `oquenad` and all five backend System Cotes so individual daemons cannot drift on socket or logging hygiene.
- **Exact responsibilities:**
  - **Hardened UDS binding (`bind_secure_uds`):** Accepts only `--socket-mode 0600` (parent dir `0700`) or `0660` (parent dir `0750`), refuses symlinks and non-socket files before unlinking stale sockets, and binds the `UnixListener` cleanly.
  - **Kernel `SO_PEERCRED` enforcement (`PeerAuthPolicy`, `AuthenticatedUnixIncoming`):** Captures peer effective UID, GID, PID, and `/proc/<pid>/cgroup` path on every accepted UDS connection, denying unauthorized callers *before* HTTP/2 or gRPC framing runs.
  - **Graceful server lifecycle (`CotisServerHandle`, `shutdown_signal`):** Coordinates `SIGTERM` (from `ipisd`) and `SIGINT` shutdown while propagating task panics (`JoinError`) and transport errors cleanly.
  - **Bounded rotating JSONL logging (`append_bounded_jsonl`):** Appends single-line records under exclusive `flock(2)`, strips embedded CR/LF characters, refuses symlinks and non-regular files, and rotates to `<path>.1` before exceeding `DEFAULT_AUDIT_LOG_MAX_BYTES = 4 MiB`.

### `tecus` (*teko* — "rule, conduct") · Transactional Saga Engine

- **Location:** `ibitus-os/crates/tecus/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Provides crash-safe, multi-step mutation orchestration (inspired by Oxide Computer's `steno`) so partial failures or abrupt reboots never leave update slots, volumes, or workload allocations wedged.
- **Exact responsibilities:**
  - Assigns sortable ULID `SagaId` identifiers and runs forward steps paired with reverse-order compensation undo actions (`StepFailed` -> `Compensating` undo `N..1` -> `Compensated` / `Failed`).
  - Persists events (`Started`, `StepSucceeded`, `StepFailed`, `CompensateSucceeded`, `CompensateFailed`, `Finished`) to schema-v1 append-only JSON Lines flushed with `File::sync_data()`.
  - On `JsonlSagaStore::open(path)`, automatically truncates uncommitted trailing torn lines (missing `\n`), while **failing closed** on mid-file JSON corruption or unknown `schema_version`.
  - Used actively by **`oquenad`** (`oquenad.jsonl`), **`pisasud`** (`tecus/pisasud.jsonl`), and **`ocad`** (`tecus/ocad.jsonl`).

---

## 2. The Six Compartmentalized System Cotes (`ibitus-os`)

Every System Cotis runs as a separate process under `/sys/fs/cgroup/system/<name>` enforcing `#![forbid(unsafe_code)]`.

### `oquenad` (*okena* — "door, gate") · API Gateway & Cedar PEP

- **UDS / TCP:** `--uds /run/ibitus/oquenad.sock` and/or `--listen <ADDR>` (e.g., `0.0.0.0:7443`)
- **What it does:** Acts as the sole network-facing control-plane gateway. Exposes **zero plaintext endpoints** and gates every RPC in `quatiara.v0` behind mutual TLS 1.3 and Cedar authorization before dispatching locally over `ibitus-cotis-rt` UDS sockets.
- **Exact responsibilities:**
  - Enforces TLS 1.3 mTLS (`rustls` + `aws-lc-rs`, `WebPkiClientVerifier`), with opt-in strict hybrid post-quantum key exchange (`--require-pq` restricting to `X25519MLKEM768` / `SECP256R1MLKEM768`).
  - Hot-reloads server leaf certificates and keys atomically on **`SIGHUP`** via `ReloadableCertResolver` (verified across `100` consecutive rotations with `0` failed handshakes).
  - Extracts exactly one `spiffe://` URI SAN (`x509-parser`), maps roles (`operator`, `auditor`, `updater`, `debugger`), evaluates `quatiara::policy::PolicyEvaluator` default-deny + `forbid` rules, and appends denials to `--audit-log` (4 MiB rotating JSONL consumed by `maiand`).
  - Serves `NodeService` directly from live host telemetry (`/proc/sys/kernel/osrelease`, `/dev/tpmrm0`, read-only EFI `SecureBoot`, `/proc/self/mountinfo` + `/sys/block/dm-*`, `/proc/1/status` `VmRSS`, live `arond` clock check, and System Cotis PIDs under `/sys/fs/cgroup/system/<name>/cgroup.procs`).
  - Triggers controlled host reboot/poweroff by writing `/run/ibitus/power.request` only when `--allow-host-reboot` is enabled and Cedar permits `NodeAdmin`.
  - Routes `PisasuService`/`StorageService` -> `pisasud`, `PisanService` -> `pisand`, `AronService` -> `arond`, `CotisService` -> `ocad`, and `InspectService` -> `maiand` (with local `PisasuService` fallback when `--pisasud-uds` is unset in minimal PoC-1 mode).

### `arond` (*arõ* — "watch, guard") · Factotum Identity & TPM 2.0 Custody

- **UDS:** `/run/ibitus/arond.sock` (optional read-only HTTP `--jwks-listen` serving `GET /.well-known/jwks.json`)
- **What it does:** Implements Plan 9's `factotum(4)` principle so private signing keys and direct TPM 2.0 access stay strictly confined inside one System Cotis—never exposed to workload mounts or environment variables.
- **Exact responsibilities:**
  - **Pure-Rust `/dev/tpmrm0` CRB client (`tpm.rs`):** Speaks TPM 2.0 commands directly (`TPM2_GetCapability(TPM_PT_MANUFACTURER)`, `TPM2_GetRandom`, Storage Root Key `CreatePrimary`, `Create`, `Load`, `Unseal`, `FlushContext`) to prove hardware/swtpm presence and protect secret key material.
  - **TPM-sealed ES256 Factotum JWT signer (`jwt.rs`):** Stores the P-256 signing key inside a `0600` `tpm2-srk-aead` envelope (AES-256-GCM keyed via a TPM SRK-sealed KEK) and mints short-lived ES256 JWT-SVIDs (`DEFAULT_JWT_TTL_SECS = 300`, `MAX_JWT_TTL_SECS = 3600`) for explicit audiences.
  - **Fail-closed clock-skew gate (`clock.rs`):** Uses kernel `adjtimex(2)` (`rtime-clock`) to block SVID minting whenever wall-clock is below `MIN_VALID_UNIX_SECS` (`2024-01-01T00:00:00Z`), `TIME_ERROR` / `STA_UNSYNC` is active, or offset/error exceeds `500 ms` (`500_000 µs`). Offline/pre-`ntpd-rs` VM harnesses may explicitly opt into `--allow-unsynced-rtc` (still enforcing the 2024 epoch floor and skew threshold).
  - **Delegated mint control:** Uses `--gateway-peer-uid` (via `SO_PEERCRED`) to restrict which local UID may invoke delegated `MintJwtSvid` calls forwarded by `oquenad`.
- **Planned (Phase 2):** Dual independent SPIRE HA servers (Side A/B signed against immutable `a.pem`/`b.pem`), `ntpd-rs` host time sync, and workload `SO_PEERCRED` + `pidfd` X.509-SVID bootstrapping.

### `pisasud` (*pysasu* — "new") · Immutable A/B Updates & Persistent Storage

- **UDS:** `/run/ibitus/pisasud.sock` · **WAL:** `/var/lib/ibitus/tecus/pisasud.jsonl`
- **What it does:** Owns both `PisasuService` (A/B slot lifecycle) and `StorageService` (persistent volumes and local OCI image metadata), ensuring state survives warm reboots on `/var/lib/ibitus` (`ext4`).
- **Exact responsibilities:**
  - Atomically persists A/B slot state in `/var/lib/ibitus/pisasu/slots.json` (`active_slot`, `boot_confirmed`, per-slot `bootable`, `os_version`, `verity_root_hash`, `boot_attempts_remaining`).
  - Drives `StageUpdate`, `CommitUpdate`, `ConfirmBootHealth`, `RollbackUpdate`, and `GetSagaStatus` through durable `tecus` sagas.
  - Exposes `statvfs` state-partition health, persistent volume create/delete/list operations, and a SHA-256 verified local image digest registry (`MAX_LOCAL_IMAGE_BYTES = 64 MiB`).
- **Planned (Phases 1–2):** Remote TUF metadata download client and UEFI bootloader 3-failure automatic slot fallback counter (paired with `root-b`/`verity-b` partitions).

### `pisand` (*pysã* — "net") · Networking & Mesh Control

- **UDS:** `/run/ibitus/pisand.sock`
- **What it does:** Owns `PisanService`, configuring Linux network interfaces without shelling out to `ip`, `ifconfig`, or `nmcli`.
- **Exact responsibilities:**
  - Speaks **`NETLINK_ROUTE`** directly over safe `rustix::net` sockets (`RTM_GETADDR`, `RTM_SETLINK`, `RTM_NEWADDR`, `5 s` receive timeout) to dump addresses and update MTU, `IFF_UP`, and IPv4/IPv6 CIDR configuration.
  - Reads interface state and traffic counters from `/sys/class/net` and `/proc/net/dev`.
  - Persists WireGuard peer records under `/var/lib/ibitus`.
- **Planned (Phase 2):** Live WireGuard kernel Netlink programming and `raicus` eBPF program loading/lifecycle management.

### `ocad` (*oka* — "house") + `ibitus-cotis-probe` · Multi-Tier Workload Runtime

- **UDS:** `/run/ibitus/ocad.sock` · **WAL:** `/var/lib/ibitus/tecus/ocad.jsonl` · **Audit:** `/run/ibitus/audit-events.jsonl`
- **What it does:** Owns `CotisService`—validating workload specs fail-closed, enforcing Tier 1 Linux isolation without `unsafe`, managing `/sys/fs/cgroup/workloads/<cotis-id>`, and auto-reaping ephemeral Debug Cotes (`1..=900 s` TTL).
- **Two-stage Tier 1 trampoline (`trampoline.rs`):** Instead of trusting a monolithic OCI runtime or unsafe `pre_exec` hooks, `ocad` re-executes itself in two clean stages (`--cotis-trampoline` -> `--cotis-trampoline-stage2`) receiving a validated JSON `TrampolineConfig` (`<= 64 KiB`) over `stdin` with an empty pre-isolation environment.
- **`ibitus-cotis-probe`:** Minimal companion test binary (`crates/ocad/src/bin/ibitus-cotis-probe.rs`) executed inside Dogfood E2E runs to report its live PID, UID, GID, `NoNewPrivs`, seccomp filter count, effective capabilities, blocked `unshare`, and environment sentinel.
- **Planned (Phase 3):** `youki` / `libcontainer` integration, **Tier 2A Firecracker** ephemeral MicroVMs, **Tier 2B Cloud Hypervisor** stateful MicroVMs (`virtio-fs` DAX, hotplug, VFIO), `ocad-guest` snapshot clock-resync agent, and **Tier 3 Wasmtime WASI 0.3** components.

![Unsafe-Free Isolation: ocad Two-Stage Tier 1 Trampoline and ipisd --cotis-exec](../assets/tier1-trampoline-and-privilege-drop.svg)

### `maiand` (*maîána* — "watcher, guard") · Zero-SSH Observability & Forensics

- **UDS:** `/run/ibitus/maiand.sock`
- **What it does:** Owns `InspectService`, replacing SSH login troubleshooting with typed read-only API streams and redacted offline diagnostic bundles.
- **Exact responsibilities:**
  - Lists running processes and RSS/FD telemetry from `/proc` and reads per-cgroup v2 metrics (`memory`, `pids`, CPU).
  - Streams kernel ring-buffer messages non-blockingly from `/dev/kmsg` and structured Cedar/LSM JSONL denial events from `/run/ibitus/audit-events.jsonl`.
  - Builds standard POSIX **`ustar`** `.tar` forensic support bundles purely in memory (`CHUNK_SIZE_BYTES = 32 KiB` per gRPC chunk, `MAX_ARCHIVE_BYTES = 32 MiB`, `MAX_USTAR_FILE_SIZE = 8 GiB - 1`), applying cursor-safe redaction to strip PEM private keys, JWTs, `Bearer` tokens, and `secret=` key/value pairs before streaming them to `ibctl`.
- **Planned (Phase 3):** `raicus` KRSI/USDT eBPF event probes and live scoped `TC`/`XDP` packet capture.

---

## 3. Operator CLI & Companion Repositories

### `ibctl` · Remote PQ-mTLS Operator CLI (`ibitus-os`)

- **Location:** `ibitus-os/crates/ibctl/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Replaces `ssh`, local shells, and ad-hoc diagnostic scripts for day-to-day administration. Connects strictly over PQ-TLS 1.3 mTLS to `unix:///...` or `https://host:port` endpoints, verifies `spiffe://<trust_domain>/system/oquenad` against `--trust-domain`, enforces a `3600 s` timeout floor for streaming RPCs, and renders either human-readable tables or structured JSON (`-o json`) across all 7 `quatiara.v0` service groups.

### `quatiara` (*kuatiara* — "writings") · Contracts & Policy Standard Library

- **Repository:** `../quatiara` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Single source of truth for the node boundary (**Principle of Least Awareness**, ADR-0001). Owns **8 `.proto` files** defining 7 gRPC services (`NodeService`, `CotisService`, `AronService`, `PisanService`, `InspectService`, `PisasuService`, `StorageService`), the **WASI 0.3** `ibitus:cotis@0.1.0` WIT world, **Cedar** schema & `default-deny.cedar`, strict `SpiffeId::parse`, `PolicyEvaluator`, shared client mTLS transport helpers, ADRs `0001–0007`, and the canonical Threat Model.

### `monangar` (*monhangara* — "maker, builder") · Image Factory & QEMU Harness

- **Repository:** `../monangar`
- **What it does:** Builds the hardened **Linux `6.12.121` KSPP kernel** (PGP/SHA-256 verified against `cdn.kernel.org`, `lockdown=integrity`, zero DRM/SND/BT/WLAN/cgroup v1), enforces zero SUID/SGID binaries and zero shells before packing deterministic `zstd` **EROFS** + SHA-256 **`dm-verity`**, signs the **UKI** (`sbsign`/`sbverify`), assembles a rootless **5 GiB A/B GPT** disk image with optional `ext4` `/dev/vda6` state partition, and executes automated QEMU/KVM + OVMF + `swtpm` PoC-1 (`run-poc1-functional.sh`) and 6-Cotis Dogfood E2E (`run-dogfood-e2e.sh`) suites.

### `boasaba` (*boasaba* — "bridge") · External Orchestrator Adapter

- **Repository:** `../boasaba` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Translates external cluster orchestrator requests (Kubernetes CRI / Nomad) into node-sovereign `quatiara.v0.CotisService` calls while importing **only `quatiara`** (zero coupling to `ibitus-os` internals). Provides fail-closed `TierMapper::map` (rejects unknown `RuntimeClass`, untrusted Tier 1, `io_uring` outside Tier 2, and `Unsafe` MicroVM cache modes), `DefaultCriTranslator` (`virtio_fs_dax` allowed only when `read_only = true`, never 9P), and the live PQ-TLS 1.3 mTLS `BoasabaClient`.

---

## 4. Planned Kernel & Mesh Data Plane (Phases 2–3)

- **`raicus` (*raíka* — "nerve, vein"):** Isolated nightly Rust `aya` eBPF suite excluded from the stable `ibitus-os` workspace (`ebpf/raicus/README.md`). Planned modules: `sockops` + `sk_msg` (`BPF_MAP_TYPE_SOCKHASH` intra-node TCP short-circuit), `cgroup/connect4` & `cgroup/connect6` (transparent redirection to `asoium`), per-Cotis `TC`/`XDP` packet capture, and `LSM`/KRSI security denial telemetry feeding `maiand`.
- **`asoium` (*aso'í* — "cover"):** Planned transparent per-node L4 mTLS proxy encapsulating workload-to-workload traffic with SPIFFE X.509-SVIDs without injecting sidecar proxies into every workload compartment.

---

## 5. How Components Work Together: RPC Lifecycle & A/B Updates

![End-to-End RPC Request Lifecycle and pisasud A/B Slot State Machine](../assets/ab-slot-update-and-request-lifecycle.svg)

1. **Every operator or orchestrator RPC traverses 6 fail-closed hops:** `ibctl` or `boasaba` opens PQ-TLS 1.3 mTLS verifying `spiffe://<trust_domain>/system/oquenad` -> `oquenad` validates the client chain (and ML-KEM group under `--require-pq`) -> extracts a single `spiffe://` URI SAN and evaluates Cedar default-deny + `forbid` rules (logging denials to the rotating JSONL log) -> forwards over an `ibitus-cotis-rt` `0600`/`0660` UDS where the target System Cotis re-checks kernel `SO_PEERCRED` UID and cgroup v2 path -> executes domain logic with `tecus` WAL v1 `sync_data()` durability where stateful -> returns a typed Protobuf response with zero host shells involved.
2. **Every A/B OS update follows a durable `pisasud` state machine:** `StageUpdate` records the inactive slot's URI and `dm-verity` root hash -> `CommitUpdate` schedules next boot (`boot_confirmed = false`, `boot_attempts_remaining`) -> after reboot, `ConfirmBootHealth` executes a `tecus` saga promoting the slot to confirmed active; if unhealthy, `RollbackUpdate` (active today) restores the previous baseline slot cleanly while logging the compensation saga. Automated UEFI 3-failure counter fallback and remote TUF download verification land in Phases 1–2.

---

## Next Steps

- New to these systems terms? Read [Core Concepts & Systems Glossary](./concepts-and-glossary.md).
- Need exact CLI flags, defaults, and `system-cotes.toml` fields? See [CLI, PID 1 & All 6 System Cotes](../reference/cli-and-daemons.md).
- Want the synthesis rationale and Horizon 1 -> Horizon 2 plan? See [Architecture & Two-Horizon Evolution](./architecture-and-two-horizons.md).
