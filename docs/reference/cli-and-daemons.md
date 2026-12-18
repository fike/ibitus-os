# CLI & Daemon Reference (`ibctl`, `ipisd`, and 6 System Cotes)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This reference documents the exact implemented flags, environment variables, output views, and runtime invariants of IbitusOS binaries verified in `ibitus-os/crates/`.

---

## `ibctl` — Remote Operator CLI

Replaces interactive SSH sessions and local shells. Connects exclusively over TLS 1.3 post-quantum mTLS to `unix:///...` or `https://host:port` endpoints.

### Global Flags

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--endpoint <URL>` | `IBITUS_ENDPOINT` | `unix:///run/ibitus/oquenad.sock` | Target `oquenad` endpoint (`unix:///...` or `https://...`) |
| `--ca-cert <PATH>` | `IBITUS_CA_CERT` | *(required)* | PEM-encoded SPIFFE trust bundle CA certificate(s) |
| `--client-cert <PATH>` | `IBITUS_CLIENT_CERT` | *(required)* | PEM-encoded operator X.509-SVID certificate chain |
| `--client-key <PATH>` | `IBITUS_CLIENT_KEY` | *(required)* | PEM-encoded operator private key |
| `--server-name <NAME>` | — | *(endpoint host, or `localhost` for UDS)* | Optional TLS Server Name Indication (SNI) verified against server leaf |
| `--trust-domain <NAME>` | `IBITUS_TRUST_DOMAIN` | `ibitus.internal` | Expected SPIFFE trust domain verifying `spiffe://<trust_domain>/system/oquenad` |
| `-o, --output <FMT>` | — | `table` | Output formatter: `table` or `json` |
| `--timeout-secs <SECS>` | — | `30` | Per-RPC deadline in seconds (floor `3600` for streaming subcommands) |

### Subcommands

| Command | Underlying RPC | Fields Returned |
| :--- | :--- | :--- |
| `ibctl node info` | `NodeService/GetNodeInfo` | `node_id`, `trust_domain`, `architecture`, `kernel_release`, `os_version`, `active_slot`, `secure_boot_enabled`, `tpm_ready` |
| `ibctl node health` | `NodeService/GetHealth` | `state`, `clock_synchronized`, `dm_verity_enforced`, `ipisd_rss_bytes`, `message` |
| `ibctl node system-cotes` | `NodeService/ListSystemCotes` | Per-Cotis `name`, `running`, `pid`, `restart_count` |
| `ibctl node reboot [--reason <STR>] [--force]` | `NodeService/Reboot` | `accepted`, `message` (writes controlled `/run/ibitus/power.request` when `--allow-host-reboot` is enabled) |
| `ibctl node shutdown [--reason <STR>] [--force]` | `NodeService/Shutdown` | `accepted`, `message` (writes controlled poweroff signal) |
| `ibctl pisasu status` | `PisasuService/GetSlotStatus` | `active_slot`, `boot_confirmed`, `slots` |
| `ibctl pisasu confirm-boot [--notes <TEXT>]` | `PisasuService/ConfirmBootHealth` | `confirmed_slot`, `confirmed`, `saga_id` |
| `ibctl pisasu stage --uri <URI> --verity-hash <HEX> [--dry-run]` | `PisasuService/StageUpdate` | `staged_slot`, `saga_id`, `dry_run` |
| `ibctl pisasu commit [--saga-id <ID>] [--reboot]` | `PisasuService/CommitUpdate` | `next_boot_slot`, `reboot_scheduled` |
| `ibctl pisasu rollback [--reason <STR>]` | `PisasuService/RollbackUpdate` | `restored_slot`, `saga_id` |
| `ibctl pisasu saga --id <ULID>` | `PisasuService/GetSagaStatus` | `saga_id`, `state`, `completed_steps` |
| `ibctl storage {status,volumes,create-volume,delete-volume,images,pull-image,prune-images}` | `StorageService/*` | `statvfs`/mountinfo posture, volumes, image digest registry |
| `ibctl pisan {interfaces,configure,wireguard-peer,mesh,stats}` | `PisanService/*` | Sysfs/`NETLINK_ROUTE` interfaces, MTU/CIDR mutations, WireGuard peers (`--peer-endpoint`), `/proc/net/dev` stats |
| `ibctl aron {status,bundle,clock,mint-jwt}` | `AronService/*` | `/dev/tpmrm0` CRB status, trust bundle (`--bundle-trust-domain`), clock skew gate, ES256 Factotum JWT-SVID |
| `ibctl cotis {allocate,start,stop,freeze,thaw,free,get,list,snapshot,restore,hotplug,debug}` | `CotisService/*` | Multi-tier Cotis lifecycle (`oci`, `microvm-*`, `wasi`), snapshots/restore (ADR-0006), hotplug, `<= 900s` Debug Cotes |
| `ibctl inspect {processes,cgroup,kmsg,lsm,capture,bundle}` | `InspectService/*` | `/proc` table, cgroup v2 stats, live `--follow` `/dev/kmsg`, Cedar/LSM JSONL events, packet capture, `0600` redacted `ustar` `.tar` |

---

## `oquenad` — API Gateway System Cotis

Compartmentalized API gateway enforcing mandatory TLS 1.3 PQ-mTLS (`aws-lc-rs`), single `spiffe://` SAN validation, Cedar default-deny PEP, and `tecus` transactional sagas.

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | *(none; at least one of `--uds` or `--listen` required)* | Unix Domain Socket path for local System/Workload Cotis access |
| `--listen <ADDR>` | *(none)* | TCP socket address for remote mTLS administration (e.g. `0.0.0.0:7443`) |
| `--ca-cert <PATH>` | *(required)* | PEM-encoded SPIFFE trust bundle CA certificate(s) |
| `--server-cert <PATH>` | *(required)* | PEM-encoded server X.509-SVID certificate chain |
| `--server-key <PATH>` | *(required)* | PEM-encoded server X.509-SVID private key |
| `--trust-domain <NAME>` | `ibitus.internal` | Sovereign node SPIFFE trust domain |
| `--node-id <ID>` | `ibitus-node-01` | Sovereign node identifier |
| `--wal-path <PATH>` | `/var/lib/ibitus/tecus/oquenad.jsonl` | Durable `tecus` JSONL WAL file path |
| `--pisasud-uds <PATH>` | *(none; local fallback when unset)* | Optional `pisasud` UDS socket routing `PisasuService` & `StorageService` |
| `--pisand-uds <PATH>` | *(none)* | Optional `pisand` UDS socket routing `PisanService` |
| `--arond-uds <PATH>` | *(none)* | Optional `arond` UDS socket routing `AronService` and clock health checks |
| `--ocad-uds <PATH>` | *(none)* | Optional `ocad` UDS socket routing `CotisService` |
| `--maiand-uds <PATH>` | *(none)* | Optional `maiand` UDS socket routing `InspectService` |
| `--audit-log <PATH>` | *(none)* | Optional JSONL audit log recording Cedar denials for `maiand` |
| `--power-request-path <PATH>` | `/run/ibitus/power.request` | Signal file polled by `ipisd` (PID 1) for controlled host reboot/poweroff |
| `--allow-host-reboot` | `false` | Enables `NodeService/Reboot` & `Shutdown` writing `power_request_path` |

### RPC Implementation Matrix

| Service & Method | Status | Notes |
| :--- | :--- | :--- |
| `NodeService`: `GetNodeInfo`, `GetHealth`, `ListSystemCotes`, `Reboot`, `Shutdown` | **Implemented (Dogfood MVP)** | Probes live `/proc/sys/kernel/osrelease`, `/dev/tpmrm0`, EFI `SecureBoot`, `/proc/self/mountinfo` + `/sys/block/dm-*`, `/proc/1/status` (`VmRSS`), live `arond` clock check, and all 6 System Cotes' live `/sys/fs/cgroup/system/<name>/cgroup.procs` PIDs; triggers real reboot/poweroff via `ipisd` when `--allow-host-reboot` is enabled. |
| `PisasuService`: `GetSlotStatus`, `ConfirmBootHealth`, `StageUpdate`, `CommitUpdate`, `RollbackUpdate`, `GetSagaStatus` | **Implemented (Dogfood MVP)** | Routed to `pisasud` (with durable `/var/lib/ibitus/pisasu/slots.json` + `tecus` WAL) when `--pisasud-uds` is configured; falls back locally in PoC-1. Remote TUF metadata download & UEFI 3-boot counter remain Phases 1–2. |
| `StorageService`, `PisanService`, `AronService`, `CotisService`, `InspectService` | **Routed to System Cotes** | Cedar PEP evaluates `quatiara` policies before forwarding to `--pisasud-uds`, `--pisand-uds`, `--arond-uds`, `--ocad-uds`, or `--maiand-uds` (returns `Code::Unavailable` if an optional backend socket is not configured). |

---

## `ipisd` — Minimalist Synchronous PID 1 Supervisor

Runs synchronously on `rustix` (`#![deny(unsafe_code)]`) with **zero async runtimes, TLS libraries, or Protobuf parsers** and a bounded 256-event ring buffer (`MAX_EVENTS = 256`).

### Flags & Bootstrap Behavior

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--manifest <PATH>` | `/etc/ibitus/system-cotes.toml` | TOML `SystemManifest` defining supervised System Cotes |
| `--state-device <DEV>` | `/dev/vda6` | Block device mounted read-write as `ext4` (`NOSUID\|NODEV`) on `/var/lib/ibitus` if directory exists (`tmpfs` fallback) |
| `--dry-run`, `--validate-manifest` | `false` | Validates zero-shell paths and positive cgroup caps, then exits without requiring PID 1 |

---

## Compartmentalized System Cotes (Dogfood MVP)

Each daemon runs in its own `/sys/fs/cgroup/system/<name>` cgroup v2 leaf under `#![forbid(unsafe_code)]`, listening on a UDS consumed by `oquenad`:

![IbitusOS Durable tecus Saga Recovery and Zero-SSH Diagnostics Pipeline](../assets/tecus-saga-and-zero-ssh-debug.svg)

- **`pisasud`**: `--uds /run/ibitus/pisasud.sock`, `--state-dir /var/lib/ibitus`, `--os-version <STR>`, `--verity-root-hash <HEX>` — persists slot state, volumes, and image records across warm reboots.
- **`arond`**: `--uds /run/ibitus/arond.sock`, `--tpmrm /dev/tpmrm0`, `--ca-cert <PEM>`, `--state-dir /var/lib/ibitus`, `--trust-domain ibitus.internal`, `--node-id ibitus-node-01`, `--spire-endpoint <URL>`, `--simulated-skew-micros 0` — executes CRB commands against TPM 2.0 and mints ES256 Factotum JWT-SVIDs using a `0600` private key.
- **`pisand`**: `--uds /run/ibitus/pisand.sock`, `--state-dir /var/lib/ibitus` — speaks `NETLINK_ROUTE` via `rustix::net` for interface inspection/MTU/CIDR updates, parses sysfs/`/proc/net/dev`, and persists WireGuard peer entries.
- **`ocad`** (+ **`ibitus-cotis-probe`**): `--uds /run/ibitus/ocad.sock`, `--state-dir /var/lib/ibitus`, `--cgroup-root /sys/fs/cgroup`, `--audit-log /run/ibitus/audit-events.jsonl`, `--isolate-namespaces` (`true`) — validates `CotisSpec`, spawns Tier 1 containers via `--cotis-trampoline` (`set_no_new_privs(true)`, UTS/IPC/Mount isolation, cgroup v2 limits, and `1..=900s` Debug Cotis auto-reap).
- **`maiand`**: `--uds /run/ibitus/maiand.sock`, `--audit-log /run/ibitus/audit-events.jsonl`, `--kmsg-path /dev/kmsg` — serves `/proc` process lists, cgroup stats, non-blocking kernel logs, LSM/Cedar audit streams, and redacted POSIX `ustar` `.tar` support bundles.

Runtime requirements enforced by `ipisd`:
- Refuses to start normal supervision if `rustix::process::getpid().is_init()` is `false` unless `--dry-run` is passed.
- Rejects relative paths, `..`, duplicate Cotis names, zero `memory_max_bytes` / `pids_max`, and forbidden binaries (`/bin/sh`, `/bin/bash`, `/bin/ash`, `/bin/dash`, `/usr/bin/sh`, `/usr/bin/bash`, `/usr/sbin/sshd`, `/usr/bin/ssh`, `/usr/bin/sudo`, `/usr/bin/su`).
- Mounts `/proc` (`hidepid=invisible`), `/sys`, `/sys/fs/cgroup` (`nsdelegate`), `/run`, and `/etc` (`tmpfs`), applies KSPP sysctls including `kernel.io_uring_disabled = 2`, migrates PID 1 into `init.scope` (exempting kernel threads reporting `Kthread: 1` under `/proc/<pid>/status`), delegates `+cpu +memory +io +pids`, and supervises children with capped exponential backoff (`50 ms * 2^(n-1)`, max `5,000 ms`).
