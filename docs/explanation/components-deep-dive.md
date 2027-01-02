# Component Architecture: What Each Component Does

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS replaces the traditional monolithic server OS stack (mutable package manager, `systemd`-sized PID 1, SSH daemon, interactive shells, global `root`) with small, single-purpose Rust components backed by strict contracts in [`quatiara`](../reference/contracts-quatiara.md). Every daemon runs inside its own cgroup v2 leaf, communicates over typed gRPC/Protobuf, and drops privileges before serving requests.

> **Implementation honesty (`v0.3.0` verified on `main`, pre-tag):**
> - **Verified on `main`:** All **11 `ibitus-os` crates** (`ipisd`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `tecus`, `oquenad`, `arond`, `pisasud`, `pisand`, `ocad`, `maiand`, `ibctl`), **7 System Cotes** (incl. `ntp-daemon`), `quatiara` (`71` RPCs, `25` Actions, `5` roles), `monangar` (`10/10` KVM E2Es, `ibctl doctor --profile prod 7/7 PASS`, unattended NVMe ISO/PXE installer, hardened `storage-utils`), and `boasaba` + **`boasaba-cri`** CRI v1 daemon.
> - **Planned (`v0.4.0+` / Phases 2–4):** Dual-SPIRE HA, `raicus` eBPF, `asoium` L4 proxy, Tier 2 Firecracker/Cloud Hypervisor VMMs, `ocad-guest`, Tier 3 Wasmtime WASI 0.3, remote TUF metadata repo orchestration, and Horizon 2 Asterinas/OSTD.

![System Cotes Runtime Topology, Cgroup v2 Hierarchy and SO_PEERCRED UDS Mesh](../assets/system-cotes-ipc-and-cgroup-tree.svg)

---

## 1. Core Boot, Supervision & Shared Runtime Crates (`ibitus-os`)

### `ipisd` (*ypy* — "beginning, first") · PID 1 Supervisor

- **Location:** `ibitus-os/crates/ipisd/` · **Safety:** `#![forbid(unsafe_code)]`, synchronous `rustix` only (zero `tokio`, TLS, or Protobuf)
- **What it does:** Serves as the minimal Linux PID 1 process launched directly by the signed UKI (`init=/usr/libexec/ibitus/ipisd`) without an initramfs. Isolating network, TLS, and reconciliation loops out of PID 1 eliminates the monolithic PID 1 heap-exhaustion failure class (Talos Linux `#12822`).
- **Exact responsibilities:**
  1. Parses and validates `/usr/lib/ibitus/system-cotes.toml` (falling back to `/etc/ibitus/system-cotes.toml`, `schema_version = 1`; `/etc` remains immutable on the read-only rootfs), rejecting relative paths, `..`, duplicate names, zero cgroup caps, forbidden shells/interpreters/privilege-escalation binaries, and disallowed Linux capabilities.
  2. Executes the declarative `BootPlan` mounts: `/proc` (`hidepid=invisible,gid=1010`), `/sys`, `/sys/fs/cgroup` (`nsdelegate`), and `/run` (`mode=0755,size=64m`), plus optional read-only `/sys/firmware/efi/efivars` (`efivarfs` for Secure Boot telemetry), verifies optional signed Day-0 Ed25519 seed, unlocks TPM 2.0-sealed **LUKS2** when `--require-luks2` is enabled, mounts `/var/lib/ibitus` (`ext4` on `--state-device`, default `/dev/vda6`, `NOSUID|NODEV`, falling back to `tmpfs` only with `--allow-ephemeral-state`), and arms `/dev/watchdog`.
  3. Applies **7 KSPP sysctls** (`kernel.io_uring_disabled = 2`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1`, `kernel.unprivileged_bpf_disabled = 1`, `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1`, and `kernel.sysrq = 0`, skipping `kernel.sysrq` cleanly when `CONFIG_MAGIC_SYSRQ` is compiled out).
  4. Migrates PID 1 into `/sys/fs/cgroup/init.scope` (exempting Linux kernel threads reporting `Kthread: 1` in `/proc/<pid>/status`), initializes `/sys/fs/cgroup/workloads`, and delegates `+cpu +memory +io +pids`.
  5. Spawns every System Cotis inside `/sys/fs/cgroup/system/<name>` via `--cotis-exec` privilege dropping (**12-capability allowlist** including `CAP_SYS_TIME` for `ntpd-rs`, reading `/proc/sys/kernel/cap_last_cap` bounded to `63`, UID/GID/supplementary GID transition, `PR_SET_NO_NEW_PRIVS`).
  6. Supervises children via an event-driven **`epoll` + `pidfd` + `signalfd` + `timerfd`** loop (readiness DAG via `after` / `ready_path`, fixed **256-event ring buffer**, capped exponential backoff, deferred `/dev/watchdog` opening after slow LUKS2/TPM2 steps with exponential pet backoff and petting during `ResetNode`, plus `IBTPMv3` secondary header `SKUL\xba\xbe` fallback and Day-0 Maintenance Mode).
- **Measured footprint:** **`2.00 MiB`** (PoC-1) / **`2.48 MiB`** (7-Cotis Dogfood) / **`2.83 MiB`** (strict prod) `VmRSS`, surviving `1,000` forced `SIGKILL` restarts with zero peer disruption.

### `ibitus-cotis-rt` · Shared Hardened System Cotis Runtime

- **Location:** `ibitus-os/crates/ibitus-cotis-rt/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Consolidates security-critical Unix Domain Socket, peer-authentication, lifecycle, and audit-logging primitives shared by `oquenad` and all five backend System Cotes so individual daemons cannot drift on socket or logging hygiene.
- **Exact responsibilities:**
  - **Hardened UDS binding (`bind_secure_uds`):** Accepts only `--socket-mode 0600` (parent dir `0700`) or `0660` (parent dir `0750`), refuses symlinks and non-socket files before unlinking stale sockets, and binds the `UnixListener` cleanly.
  - **Kernel `SO_PEERCRED` enforcement (`PeerAuthPolicy`, `AuthenticatedUnixIncoming`):** Captures peer effective UID, GID, PID, and `/proc/<pid>/cgroup` path on every accepted UDS connection, denying unauthorized callers *before* HTTP/2 or gRPC framing runs.
  - **Graceful server lifecycle (`CotisServerHandle`, `shutdown_signal`):** Coordinates `SIGTERM` (from `ipisd`) and `SIGINT` shutdown while propagating task panics (`JoinError`) and transport errors cleanly.
  - **Bounded rotating JSONL logging (`append_bounded_jsonl`):** Appends single-line records under exclusive `flock(2)`, strips embedded CR/LF characters, refuses symlinks and non-regular files, and rotates to `<path>.1` before exceeding `DEFAULT_AUDIT_LOG_MAX_BYTES = 4 MiB`.
  - **Strict HTTP/1.1 framing (`http1`):** Shared RFC 9112 bounded header/chunked-body parser and streaming/buffered exchange helpers reused by `arond` and `pisasud`.

### `ibitus-tpm2-wire` · Shared Synchronous TPM 2.0 Wire Codec

- **Location:** `ibitus-os/crates/ibitus-tpm2-wire/` · **Safety:** `#![forbid(unsafe_code)]`, zero `tokio` / TLS / Protobuf
- **What it does:** Consolidates synchronous TPM 2.0 wire framing, salted ECDH session cryptography (`KDFA-SHA256`, AES-128-CFB parameter encryption, HMAC verification), **`IBTPMv1`/`IBTPMv2`/`IBTPMv3` (`PolicyAuthorize`)** sealed blob codecs, streaming PCR 11 hashing, transient retry (`TPM_RC_RETRY`/`YIELDED`/`TESTING`/`OBJECT_MEMORY`/`SESSION_MEMORY`), and `/dev/tpmrm0` / `swtpm` MSSIM transports shared between `ipisd` (PID 1) and `arond`.

### `tecus` (*teko* — "rule, conduct") · Transactional Saga Engine

- **Location:** `ibitus-os/crates/tecus/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Provides crash-safe, multi-step mutation orchestration (inspired by Oxide Computer's `steno`) so partial failures or abrupt reboots never leave update slots, volumes, or workload allocations wedged.
- **Exact responsibilities:**
  - Assigns sortable ULID `SagaId` identifiers and runs forward steps paired with reverse-order compensation undo actions (`StepFailed` -> `Compensating` undo `N..1` -> `Compensated` / `Failed`).
  - Persists events (`Started`, `StepSucceeded`, `StepFailed`, `CompensateSucceeded`, `CompensateFailed`, `Finished`) to schema-v1 **CRC32C-framed** (Castagnoli, RFC 3720) append-only JSON Lines flushed with `File::sync_data()`, `flock(2)`, and `O_NOFOLLOW` (`0600` file mode).
  - Provides **`MigrationRegistry`** (`migration.rs`) for bidirectional adjacent (`N <-> N + 1`) forward/backward JSON state migrations preserving unknown fields under `_ibitus_forward_extensions`, plus CRC32C-verified `StateSnapshotManifest` envelopes for safe A/B rollbacks.
  - On `JsonlSagaStore::open(path)`, automatically truncates uncommitted trailing torn lines (missing `\n`), while **failing closed** on mid-file CRC32C/JSON corruption or unknown `schema_version`.
  - Used actively by **`oquenad`** (`oquenad.jsonl`), **`pisasud`** (`tecus/pisasud.jsonl`), and **`ocad`** (`tecus/ocad.jsonl`).

---

## 2. The Seven Compartmentalized System Cotes (`ibitus-os` + `ntp-daemon`)

Every System Cotis runs as a separate process under `/sys/fs/cgroup/system/<name>` enforcing `#![forbid(unsafe_code)]`.

### `oquenad` (*okena* — "door, gate") · API Gateway & Cedar PEP

- **UDS / TCP:** `--uds /run/ibitus/oquenad.sock` and/or `--listen <ADDR>` (e.g., `0.0.0.0:7443`)
- **What it does:** Acts as the sole network-facing control-plane gateway. Exposes **zero plaintext endpoints** and gates every RPC in `quatiara.v0` behind mutual TLS 1.3 and Cedar authorization before dispatching locally over `ibitus-cotis-rt` UDS sockets.
- **Exact responsibilities:**
  - Enforces TLS 1.3 mTLS (`rustls` + `aws-lc-rs`, `WebPkiClientVerifier`), with strict hybrid post-quantum key exchange enabled by default (`--require-pq true`, restricting to `X25519MLKEM768` / `SECP256R1MLKEM768`; pass `--require-pq false` to opt out).
  - Hot-reloads server leaf certificates and keys atomically on **`SIGHUP`** via `ReloadableCertResolver` (verified across `100` consecutive rotations with `0` failed handshakes).
  - Extracts exactly one `spiffe://` URI SAN (`x509-parser`), maps roles (`operator`, `auditor`, `updater`, `debugger`), evaluates `quatiara::policy::PolicyEvaluator` default-deny + compiled-in `immutable-forbid.cedar` rules, supports hot-swapped signed **`SignedPolicyBundle`** updates and **M-of-N `BreakGlassOverride`** quorum tokens (`>= 2` approvers, `1..=900 s`), and appends denials to `--audit-log` (4 MiB rotating JSONL consumed by `maiand`).
  - Serves `NodeService` directly from live host telemetry (`/proc/sys/kernel/osrelease`, `/dev/tpmrm0`, read-only EFI `SecureBoot`, `/proc/self/mountinfo` + `/sys/block/dm-*`, `/proc/1/status` `VmRSS`, live `arond` clock check, Day-0 seed status, and System Cotis PIDs under `/sys/fs/cgroup/system/<name>/cgroup.procs`), plus declarative **`NodeConfig`** (`Apply`/`DiffNodeConfig`) and Cedar-gated **`ResetNode`**.
  - Triggers controlled host reboot/poweroff by writing `/run/ibitus/power.request` only when `--allow-host-reboot` is enabled and Cedar permits `NodeAdmin`.
  - Routes `PisasuService`/`StorageService` -> `pisasud`, `PisanService` -> `pisand`, `AronService` -> `arond`, `CotisService` -> `ocad`, and `InspectService` -> `maiand` (with local `PisasuService` fallback when `--pisasud-uds` is unset in minimal PoC-1 mode).

### `arond` (*arõ* — "watch, guard") · Factotum Identity & TPM 2.0 Custody

- **UDS:** `/run/ibitus/arond.sock` (optional read-only HTTP `--jwks-listen` serving `GET /.well-known/jwks.json`)
- **What it does:** Implements Plan 9's `factotum(4)` principle so private signing keys and direct TPM 2.0 access stay strictly confined inside one System Cotis—never exposed to workload mounts or environment variables.
- **Exact responsibilities:**
  - **Pure-Rust `/dev/tpmrm0` CRB client (`tpm/`):** Speaks TPM 2.0 commands directly (`TPM2_GetCapability(TPM_PT_MANUFACTURER)`, `TPM2_GetRandom`, Storage Root Key `CreatePrimary`, `Create`, `Load`, `Unseal`, `FlushContext`, plus signed **`GetAttestationQuote`**) with safe `wait_readable()` / `PollFd::revents` handling for Linux `6.12.121` `O_NONBLOCK` reads (`v0.2.0`).
  - **TPM-sealed ES256 Factotum JWT signer (`jwt.rs`) & Auto X.509-SVID Renewal:** Stores the P-256 signing key inside a `0600` `tpm2-srk-aead` envelope (AES-256-GCM keyed via a TPM SRK-sealed KEK), mints short-lived ES256 JWT-SVIDs (`DEFAULT_JWT_TTL_SECS = 300`, `MAX_JWT_TTL_SECS = 3600`), and polls `--acme-endpoint` to rotate X.509-SVID leaf certs atomically.
  - **Fail-closed `adjtimex(2)` + `ntpd-rs` NTS clock gate (`clock.rs`):** Blocks SVID minting whenever wall-clock is below `MIN_VALID_UNIX_SECS` (`2024-01-01T00:00:00Z`), `TIME_ERROR` / `STA_UNSYNC` is active, offset/error exceeds `500 ms` (`500_000 µs`), or `--require-nts` is enabled without fresh **`ntpd-rs`** NTS sync. Offline/pre-`ntpd-rs` VM harnesses may explicitly opt into `--allow-unsynced-rtc`.
  - **Delegated mint control:** Uses `--gateway-peer-uid` (via `SO_PEERCRED`) to restrict which local UID may invoke delegated `MintJwtSvid` calls forwarded by `oquenad`.
- **Planned (Phase 2):** Dual independent SPIRE HA servers (Side A/B signed against immutable `a.pem`/`b.pem`) and workload `SO_PEERCRED` + `pidfd` X.509-SVID bootstrapping.

### `pisasud` (*pysasu* — "new") · Immutable A/B Updates & Persistent Storage

- **UDS:** `/run/ibitus/pisasud.sock` · **WAL:** `/var/lib/ibitus/tecus/pisasud.jsonl`
- **What it does:** Owns `PisasuService` (A/B slot lifecycle + `sysext`) and `StorageService` (persistent volumes, Cosign-verified image pulls, `RemoveImage`, fail-closed `ImageGC` with in-flight pull pin, and `IBESC1\0` LUKS2 recovery escrow). Restores pre-upgrade `tecus` snapshots automatically on `v0.3.0 -> v0.2.0` rollbacks, keys migrations by digest, stages OTA atomically with saga compensation, and locks `sysext` mount/unmount per name without leaking `/dev/mapper`/`/dev/loop`.
- **Exact responsibilities:**
  - Atomically persists A/B slot state in `/var/lib/ibitus/pisasu/slots.json` (`active_slot`, `boot_confirmed`, per-slot `bootable`, `os_version`, `verity_root_hash`, `boot_attempts_remaining`), reconciled against live `systemd-boot` 3-fail UEFI rollback (`28.662 s` verified in `monangar/scripts/run-v020-substrate-e2e.sh`).
  - Drives **streaming HTTP/file OTA**, `StageUpdate`, `CommitUpdate`, `ConfirmBootHealth`, `RollbackUpdate`, and `GetSagaStatus` through durable `tecus` sagas.
  - Manages Ed25519-signed read-only EROFS + detached **`dm-verity` `sysext`** extensions (`MountSysext`, `UnmountSysext`, `ListSysexts`).
  - Exposes `statvfs` state-partition health, persistent volume create/delete/list operations, optional **Cosign** keyless/static-key image pull verification (`PullImage`), and EC P-256 wrapped **`IBESC1\0` LUKS2 recovery key escrow** (`EscrowRecoveryKey`).
- **Planned (Phase 2):** Full remote TUF metadata repository download client.

### `pisand` (*pysã* — "net") · Networking & Mesh Control

- **UDS:** `/run/ibitus/pisand.sock`
- **What it does:** Owns `PisanService`, configuring Linux network interfaces, WireGuard tunnels, DHCPv4, SLAAC, and DNS without shelling out to `ip`, `ifconfig`, or `nmcli`.
- **Exact responsibilities:**
  - Speaks **`NETLINK_ROUTE`** and live **WireGuard Generic Netlink** directly over safe `rustix::net` sockets (`5 s` receive timeout) to manage MTU (`576..=9216`), `IFF_UP`, VLAN trunking, **LACP `802.3ad` bonding, bridges, VRF** (with partial rollback on failure), static routes, IPv4/IPv6 CIDRs, and live WireGuard peers.
  - Runs built-in **DHCPv4**, **RFC 4861 IPv6 SLAAC**, and DNS resolver configuration without external shell helpers.
  - Reads interface state and traffic counters from `/sys/class/net` and `/proc/net/dev`, persisting WireGuard peer records under `/var/lib/ibitus`.
- **Planned (Phase 2):** `raicus` eBPF program loading/lifecycle management.

### `ocad` (*oka* — "house") + `ibitus-cotis-probe` · Multi-Tier Workload Runtime

- **UDS:** `/run/ibitus/ocad.sock` · **WAL:** `/var/lib/ibitus/tecus/ocad.jsonl` · **Audit:** `/run/ibitus/audit-events.jsonl`
- **What it does:** Owns `CotisService`—validating workload specs fail-closed (including optional Ed25519 `trust_attestation` verification), enforcing Tier 1 Linux isolation without `unsafe`, managing `/sys/fs/cgroup/workloads/<cotis-id>`, and auto-reaping ephemeral Debug Cotes (`1..=900 s` TTL) with isolated `pivot_root` **interactive Debug PTY** (`OpenDebugSession`).
- **Two-stage Tier 1 trampoline (`trampoline/`):** Self-re-executes (`--cotis-trampoline` -> `--cotis-trampoline-stage2`, plus hardened fail-closed `ExecCotis` and `--debug-exec-trampoline[-stage2]`). Applies 6 Linux namespaces (optional `CLONE_NEWUSER`), `overlayfs`, `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` `ustar` extraction, `pivot_root`, `MS_NOEXEC` bind mounts, **Landlock LSM W^X**, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, and a **default-deny seccomp-BPF allowlist**. Also supports **Nested Cotes** (`sandbox.scope` cgroup v2 delegation with bottom-up teardown) and CRI streaming (`exec`/`logs`/`attach`/`port-forward`).
- **`ibitus-cotis-probe`:** Minimal companion test binary (`crates/ocad/src/bin/ibitus-cotis-probe.rs`) executed strictly in Dogfood E2E runs (excluded from production release rootfs images).
- **Planned (Phase 3):** `youki` / `libcontainer` integration, **Tier 2A Firecracker** ephemeral MicroVMs, **Tier 2B Cloud Hypervisor** stateful MicroVMs (`virtio-fs` DAX, hotplug, VFIO), `ocad-guest` snapshot clock-resync agent, and **Tier 3 Wasmtime WASI 0.3** components.

![Unsafe-Free Isolation: ocad Two-Stage Tier 1 Trampoline and ipisd --cotis-exec](../assets/tier1-trampoline-and-privilege-drop.svg)

### `maiand` (*maîána* — "watcher, guard") · Zero-SSH Observability & Forensics

- **UDS:** `/run/ibitus/maiand.sock`
- **What it does:** Owns `InspectService`, replacing SSH login troubleshooting with typed read-only API streams, structured telemetry export, and redacted offline diagnostic bundles.
- **Exact responsibilities:**
  - Lists running processes and RSS/FD telemetry from `/proc`, reads per-cgroup v2 metrics (`memory`, `pids`, CPU), and inspects **NVMe/EDAC/thermal hardware health** plus durable **`/sys/fs/pstore`** crash-dump archival.
  - Streams kernel ring-buffer messages non-blockingly from `/dev/kmsg`, structured Cedar/LSM JSONL denial events from `/run/ibitus/audit-events.jsonl`, and **`WatchEvents`** (`SlotChange`, `SvidExpiryWarning`, clock skew alerts).
  - Exports **OpenMetrics** (optional PQ-TLS 1.3 mTLS listener) and **OTLP/gRPC** snapshots.
  - Builds standard POSIX **`ustar`** `.tar` forensic support bundles purely in memory (`CHUNK_SIZE_BYTES = 32 KiB` per gRPC chunk, `MAX_ARCHIVE_BYTES = 32 MiB`, `MAX_USTAR_FILE_SIZE = 8 GiB - 1`), applying cursor-safe redaction to strip PEM private keys, JWTs, `Bearer` tokens, and `secret=` key/value pairs before streaming them to `ibctl`.
- **Planned (Phase 3):** `raicus` KRSI/USDT eBPF event probes and live scoped `TC`/`XDP` packet capture.

---

## 3. Operator CLI & Companion Repositories

### `ibctl` · Remote PQ-mTLS Operator CLI (`ibitus-os`)

- **Location:** `ibitus-os/crates/ibctl/` · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Replaces `ssh`, local shells, and ad-hoc diagnostic scripts for day-to-day administration. Supports named **`contexts.toml`** profiles, bounded concurrent **`--nodes` fleet fan-out**, 7-check **`ibctl doctor`** readiness probes, **`ibctl completions`** (`bash`/`zsh`/`fish`), declarative `apply`/`diff`, and table or JSON (`-o json`) output across all 7 `quatiara.v0` service groups. Connects strictly over PQ-TLS 1.3 mTLS verifying `spiffe://<trust_domain>/system/oquenad` with a `3600 s` timeout floor for streaming/debug RPCs.

### `quatiara` (*kuatiara* — "writings") · Contracts & Policy Standard Library

- **Repository:** [`fike/quatiara`](https://github.com/fike/quatiara) · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Single source of truth for the node boundary (**Principle of Least Awareness**, ADR-0001). Owns **8 `.proto` files** defining 7 gRPC services (`NodeService`, `CotisService`, `AronService`, `PisanService`, `InspectService`, `PisasuService`, `StorageService`), the **WASI 0.3** `ibitus:cotis@0.1.0` WIT world, **Cedar** schema + `default-deny.cedar` + `immutable-forbid.cedar`, strict `SpiffeId::parse`, `PolicyEvaluator`, shared client mTLS transport helpers, **ADRs `0001–0008`**, and the canonical Threat Model.

### `monangar` (*monhangara* — "maker, builder") · Image Factory & QEMU Harness

- **Repository:** [`fike/monangar`](https://github.com/fike/monangar)
- **What it does:** Builds the hardened Linux `6.12.121` KSPP kernel (SHA-256 verified, zero DRM/SND/BT/WLAN/cgroup v1) and static `musl` `ntpd-rs 1.9.0`. Packs deterministic `zstd` EROFS + `dm-verity` (and signed `sysext` images), signs `systemd-boot` + Slot A/B UKIs into a rootless **8 GiB A/B GPT** disk, and runs the QEMU/KVM + OVMF + `swtpm` suites (`run-poc1-functional.sh`, `run-dogfood-e2e.sh`, `run-v020-substrate-e2e.sh`, `run-sysext-e2e.sh`).

### `boasaba` (*boasaba* — "bridge") · External Orchestrator Adapter

- **Repository:** [`fike/boasaba`](https://github.com/fike/boasaba) · **Safety:** `#![forbid(unsafe_code)]`
- **What it does:** Translates external cluster orchestrator requests (Kubernetes CRI / Nomad) into node-sovereign Protobuf `ibitus.v0` calls while depending on **`quatiara`** (plus standard crypto/transport crates)—with **zero `ibitus-os` dependencies**. Ships fail-closed `TierMapper::map_verified`, `DefaultCriTranslator`, PQ-TLS 1.3 mTLS `BoasabaClient`, and the standalone **`boasaba-cri` CRI v1 UDS daemon** (`SO_PEERCRED`, loopback streaming bridge, mandatory SHA-256 `PullImage`, `RemoveImage`, `cri-state.json` persistence, hot-reload SVID/CA, and `v0.2.0 <-> v0.3.0` protocol skew handling).

---

## 4. Planned Kernel & Mesh Data Plane (Phases 2–3)

- **`raicus` (*raíka* — "nerve, vein"):** Isolated nightly Rust `aya` eBPF suite excluded from the stable `ibitus-os` workspace ([`ebpf/raicus/README.md`](https://github.com/fike/ibitus-os/blob/main/ebpf/raicus/README.md)). Planned modules: `sockops` + `sk_msg` (`BPF_MAP_TYPE_SOCKHASH` intra-node TCP short-circuit), `cgroup/connect4` & `cgroup/connect6` (transparent redirection to `asoium`), per-Cotis `TC`/`XDP` packet capture, and `LSM`/KRSI security denial telemetry feeding `maiand`.
- **`asoium` (*aso'í* — "cover"):** Planned transparent per-node L4 mTLS proxy encapsulating workload-to-workload traffic with SPIFFE X.509-SVIDs without injecting sidecar proxies into every workload compartment.

---

## 5. How Components Work Together: RPC Lifecycle & A/B Updates

![End-to-End RPC Request Lifecycle and pisasud A/B Slot State Machine](../assets/ab-slot-update-and-request-lifecycle.svg)

### RPC Request Lifecycle (6 Fail-Closed Hops)

1. `ibctl` or `boasaba` opens PQ-TLS 1.3 mTLS verifying `spiffe://<trust_domain>/system/oquenad`.
2. `oquenad` validates the client chain (hybrid ML-KEM under `--require-pq`) and extracts one `spiffe://` URI SAN.
3. Cedar evaluates default-deny + `immutable-forbid.cedar` (denials log to rotating JSONL).
4. `oquenad` forwards over `ibitus-cotis-rt` `0600`/`0660` UDS; the target System Cotis re-checks `SO_PEERCRED` UID and cgroup v2 path.
5. Stateful mutations persist via CRC32C-framed `tecus` WAL v1 `sync_data()`.
6. A typed Protobuf response returns with zero host shells involved.

### A/B OS Update State Machine (`pisasud`)

1. `StageUpdate` records the inactive slot URI and `dm-verity` root hash.
2. `CommitUpdate` schedules next boot (`boot_confirmed = false`, `boot_attempts_remaining = 3`).
3. `ConfirmBootHealth` commits via `tecus` saga — otherwise manual `RollbackUpdate` or **live `systemd-boot` 3-fail rollback (`28.662 s`)** restores the previous slot. Remote TUF metadata repo orchestration lands in **Phase 2**.

---

## Next Steps

- New to these systems terms? Read [Core Concepts & Systems Glossary](./concepts-and-glossary.md).
- Need exact CLI flags, defaults, and `system-cotes.toml` fields? See [CLI, PID 1 & All 7 System Cotes](../reference/cli-and-daemons.md).
- Want the synthesis rationale and Horizon 1 -> Horizon 2 plan? See [Architecture & Two-Horizon Evolution](./architecture-and-two-horizons.md).
