# CLI, PID 1 & All 7 System Cotes Reference

<!-- SPDX-License-Identifier: Apache-2.0 -->

This reference documents the exact implemented flags, environment variables, manifest fields, shared runtime constants, and runtime invariants verified directly against `ibitus-os/crates/` (`v0.3.0` pre-tag on `main`). For architectural rationale, read [Component Architecture: What Each Component Does](../explanation/components-deep-dive.md).

---

## 1. `ibctl` — Remote Operator CLI

Replaces interactive SSH sessions and local shells. Connects exclusively over TLS 1.3 post-quantum mTLS to `unix:///...` or `https://host:port` endpoints (`#![forbid(unsafe_code)]`).

![ibctl Connection Precedence, Fleet Fan-Out and 7 Doctor Gates](../assets/day2-operator-flows-and-precedence.svg)

### Command Group Cheat Sheet

| Group | What it controls | Common starting command |
| :--- | :--- | :--- |
| `node` / `apply` / `diff` | Host health, Day-0 seed, declarative `NodeConfig`, Cedar bundles & factory reset | `ibctl node health` |
| `doctor` / `context` / `completions` | Local 7-check readiness, saved node profiles, `--nodes` fan-out & shell completion | `ibctl doctor` |
| `pisasu` | Immutable A/B OS slot updates, rollbacks, `tecus` sagas & signed `sysext` | `ibctl pisasu status` |
| `storage` | Persistent volumes, Cosign-verified image pulls & `IBESC1\0` LUKS2 escrow | `ibctl storage status` |
| `pisan` | Interfaces, VLANs, routes, DHCPv4/SLAAC, DNS & WireGuard peers | `ibctl pisan interfaces` |
| `aron` | TPM 2.0 status, remote attestation quotes, NTS clock gate & Factotum JWTs | `ibctl aron status` |
| `cotis` / `inspect` | Workload/Debug Cotes, isolated PTY, `pstore`, `watch`, OpenMetrics/OTLP & `ustar` bundles | `ibctl cotis list` |

### Global Flags

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--endpoint <URL>` | `IBITUS_ENDPOINT` | `unix:///run/ibitus/oquenad.sock` | Target `oquenad` endpoint (`unix:///abs/path` or `https://host:port`; `conflicts_with = "nodes"`); env fallback only when no context/`--nodes` profile is pinned |
| `--context <NAME>` | — | *(active context)* | Named context from `contexts.toml` (`conflicts_with = "nodes"`) |
| `--nodes <CSV>` | — | *(none)* | Comma-separated context names for bounded concurrent fleet fan-out |
| `--contexts-file <PATH>` | — | `$XDG_CONFIG_HOME/ibitus/contexts.toml` | Override path to saved connection profiles |
| `--ca-cert <PATH>` | `IBITUS_CA_CERT` | *(required)* | PEM-encoded SPIFFE trust bundle CA certificate(s) |
| `--client-cert <PATH>` | `IBITUS_CLIENT_CERT` | *(required)* | PEM-encoded operator X.509-SVID certificate chain |
| `--client-key <PATH>` | `IBITUS_CLIENT_KEY` | *(required)* | PEM-encoded operator private key |
| `--server-name <NAME>` | — | *(endpoint host, or `localhost` for UDS)* | Optional TLS SNI override verified against the server leaf |
| `--trust-domain <NAME>` | `IBITUS_TRUST_DOMAIN` | `ibitus.internal` | Expected SPIFFE trust domain verifying `spiffe://<trust_domain>/system/oquenad` |
| `-o, --output <FMT>` | — | `table` | Output formatter: `table`, `wide`, or `json` (human units in `table`/`wide`; raw numeric fields preserved in `json`) |
| `--no-header` | — | `false` | Omit header line in `table` and `wide` output modes |
| `--timeout-secs <SECS>` | — | `30` (`3600` streaming/debug) | Per-RPC deadline in seconds (`0` is rejected at parse time; `>= 1` required; defaults to `3600 s` when omitted for streaming/debug sessions, clamped to `min(timeout, ttl + 5)` for debug PTY) |
| `--confirm-fleet <N>` | — | *(none)* | Required exact node count confirmation for mutating `--nodes` fleet commands |

> **Exit codes:** `0` = success, `1` = runtime/I/O error, `2` = usage/invalid argument/bad endpoint, `3` = auth/TLS/SPIFFE/Cedar denial, `4` = daemon unreachable/deadline exceeded, `5` = `doctor` unhealthy or failed local preflight, `6` = partial `--nodes` fan-out failure. Structured JSON errors are emitted on stderr when `-o json` is set.

### Subcommands

| Command & Key Flags | Underlying RPC | Notes / Output |
| :--- | :--- | :--- |
| `ibctl node info` / `health` / `day0-status` / `system-cotes` / `inventory` / `topology` | `NodeService/*` | Metadata, clock/verity/watchdog health, Day-0 Ed25519 seed verification, supervised System Cotes, SMBIOS/CPU/PCI/NIC/NVMe hardware inventory, and NUMA topology |
| `ibctl node reboot [--reason <STR>] [--force] [--yes\|-y] [--dry-run]` / `shutdown [--reason <STR>] [--force] [--yes\|-y] [--dry-run]` | `NodeService/{Reboot,Shutdown}` | Writes controlled `/run/ibitus/power.request` when `oquenad --allow-host-reboot` is enabled (prompts on TTY, requires `--yes\|-y` non-interactively unless `--dry-run`; default reasons: `operator-reboot`, `operator-shutdown`) |
| `ibctl node reset --confirm-token RESET:<NODE_ID> [--wipe-state [true\|false] \| --no-wipe-state] [--clear-tpm-seal [true\|false] \| --no-clear-tpm-seal] [--reboot-to-maintenance] [--reason <STR>]` / `ibctl reset` | `NodeService/ResetNode` | Cryptographic wipe and factory reset guarded by Cedar `NodeReset` (`--wipe-state` and `--clear-tpm-seal` default `true`; excluded from `--nodes` fan-out; default reason `operator-factory-reset`) |
| `ibctl node install-policy --file <PATH> [--dry-run]` | `NodeService/InstallPolicyBundle` | Verifies and hot-swaps a signed Cedar policy bundle |
| `ibctl apply --file <PATH> [--diff] [--dry-run] [--maintenance-fingerprint <SHA256> [--tpm-ek-fingerprint <SHA256>]]` / `ibctl diff --file <PATH>` | `NodeService/{Apply,Diff}NodeConfig` | Declarative TOML/JSON `NodeConfig` reconciliation and drift preview (`apply --diff` renders `PRE-APPLY DIFF` in `table` mode and emits `pre_diff_drifts` in JSON when distinct from post-apply drifts; `--maintenance-fingerprint` + optional `--tpm-ek-fingerprint` pin the ephemeral Day-0 Maintenance Mode PQ-TLS 1.3 leaf cert and `urn:ibitus:tpm-ek:sha256:` URI SAN; excluded from `--nodes` fan-out) |
| `ibctl doctor [--profile prod\|dogfood]` | *(local preflight + 7 RPC readiness probes)* | Runs local preflight (`contexts.toml` `0600`, PEM validity, endpoint reachability) before RPC 1; exits `5` if preflight or any gate fails (`--profile dogfood` waives lab-only checks `#3`/`#4`/`#5`; prints `HINT` column) |
| `ibctl context {set <NAME> [--endpoint <URL>] [--use],use <NAME>,delete <NAME>,list,show}` / `ibctl completions <bash\|zsh\|fish>` | *(local)* | Manages owner-only `0600` `contexts.toml` profiles inside `0700` dirs (`64 KiB` cap, `dirfd` + `O_NOFOLLOW`; `set` warns on missing cert paths; empty `list` shows onboarding hint; `show` displays cert paths) and escaped shell completions |
| `ibctl pisasu status` *(alias: `ibctl update`)* | `PisasuService/GetSlotStatus` | `active_slot`, `boot_confirmed`, `slots` |
| `ibctl pisasu confirm-boot [--notes <TEXT>]` | `PisasuService/ConfirmBootHealth` | Marks current slot healthy via `tecus` saga |
| `ibctl pisasu stage --uri <URI> --verity-hash <HEX> [--dry-run]` | `PisasuService/StageUpdate` | Stages inactive slot with 64-hex SHA-256 `dm-verity` root hash |
| `ibctl pisasu commit [--saga-id <ID>] [--reboot] [--yes\|-y] [--dry-run]` | `PisasuService/CommitUpdate` | Commits staged slot for next boot; `--reboot` requires confirmation or `--yes\|-y` unless `--dry-run` |
| `ibctl pisasu rollback [--reason <STR>] [--yes\|-y] [--dry-run]` | `PisasuService/RollbackUpdate` | Restores opposite bootable slot (prompts on TTY, requires `--yes\|-y` non-interactively unless `--dry-run`; default reason `manual-rollback`) |
| `ibctl pisasu saga --id <ULID>` | `PisasuService/GetSagaStatus` | Queries `tecus` saga state and completed steps |
| `ibctl pisasu sysext {list,mount --name <ID> --image <PATH> --verity-hash <HEX> --signature <PATH>,unmount --name <ID>}` | `PisasuService/*Sysext*` | Manages signed EROFS + detached `dm-verity` v1 system extensions (`-o wide` shows `VERITY_HASH`) |
| `ibctl storage status` / `usage` | `StorageService/{GetStatePartitionStatus,GetStorageDiskUsage}` | `/var/lib/ibitus` `statvfs` capacity, encryption posture, and content-addressed layer disk usage |
| `ibctl storage volume {list,create --name <ID> --size-bytes <N>,delete --name <ID> [--yes\|-y] [--dry-run]}` / `volumes` / `create-volume` / `delete-volume` | `StorageService/*Volume*` | Persistent volume directories (`[a-z0-9_-]`) under `/var/lib/ibitus/volumes` (delete requires `--yes\|-y` unless `--dry-run`) |
| `ibctl storage image {list,pull,prune [--all] [--yes\|-y] [--dry-run],remove --image-ref <REF> [--yes\|-y] [--dry-run]}` / `images` / `prune-images` / `remove-image` | `StorageService/{List,Prune,Remove}Images` | Lists, removes, or prunes local OCI/WASI image records (`images` shows `VERIFIED`/`SIGNER`; `remove` and `prune --all` require `--yes\|-y` unless `--dry-run`) |
| `ibctl storage pull-image --image-ref <REF> [--digest <DIGEST>] [--cosign-required] [--cosign-pubkey <PATH>] [--cosign-identity <RE>] [--cosign-issuer <URL>] [--cosign-rekor]` | `StorageService/PullImage` | Streams/verifies images (`sha256:<64 hex>` required for remote refs) with optional Cosign policy |
| `ibctl storage escrow-key --wrapping-pubkey <PATH> [--out\|--out-file <PATH>]` | `StorageService/EscrowRecoveryKey` | Exports EC P-256 wrapped `IBESC1\0` LUKS2 recovery key (`0600` when `--out` is set) |
| `ibctl pisan interface {list,configure}` / `interfaces` *(alias: `ibctl network`)* | `PisanService/ListInterfaces` | Sysfs + `NETLINK_ROUTE` interfaces |
| `ibctl pisan configure --name <IF> [--mtu <N>] [--cidr <CIDR>...] [--vlan-id <N>] [--dhcp-v4] [--slaac-v6] [--dns <IP>...] [--route <DST@GW[:METRIC]>...] [--link-kind <K>] [--bond-mode <M>] [--bond-miimon-ms <N>] [--bond-xmit-hash <H>] [--bond-lacp-fast] [--bond-min-links <N>] [--bridge-stp] [--bridge-vlan-filtering] [--vrf-table <N>] [--slave <IF>...] [--master-interface <IF>]` | `PisanService/ConfigureInterface` | MTU `576..=9216` (`0` keeps current), CIDRs, VLAN, bond/bridge/VRF datacenter links, DHCPv4/SLAAC, DNS, and static routes |
| `ibctl pisan wireguard {add-peer,remove-peer [--yes\|-y] [--dry-run]}` *(alias: `wg`)* / `wireguard-peer --iface <IF> --pubkey <B64> --peer-endpoint <H:P> [--allowed-ip <CIDR>...] [--keepalive <SECS>]` / `wireguard-remove --iface <IF> --pubkey <B64> [--yes\|-y] [--dry-run]` | `PisanService/*WireGuardPeer` | Manages WireGuard peers (`--peer-endpoint` alias `--wg-endpoint`; keepalive default `25 s`; removal requires `--yes\|-y` unless `--dry-run`) |
| `ibctl pisan mesh` / `stats` | `PisanService/GetMeshStatus`, `GetDatapathStats` | Mesh readiness and `/proc/net/dev` packet/drop stats |
| `ibctl aron status` / `bundle [--bundle-trust-domain <TD>]` / `clock` / `mint-jwt --audience <AUD>... [--subject-cotis-id\|--cotis-id <ID>] [--raw]` *(alias: `ibctl identity`)* | `AronService/*` | TPM CRB status (`TRUST_DOMAIN`, RFC 3339 `SVID_EXPIRES`), authority DER bundle, `adjtimex(2)`/NTS clock gate, ES256 Factotum JWT-SVID (`--raw` prints compact token only) |
| `ibctl aron quote [--nonce <HEX>] [--pcr-mask <MASK>] [--expected-pcr IDX=HEX]... [--expected-ak <64-HEX>] [--no-verify]` | `AronService/GetAttestationQuote` | Signed TPM 2.0 remote attestation quote verified offline (supports `--expected-ak`, rejects trailing bytes, shows `PCR_DIGEST`) |
| `ibctl cotis allocate --id\|--cotis-id <ID> --tier <TIER> --image <IMG> --cmd <BIN> [--env K=V]... [--mount SRC:DST[:ro\|:rw[:dax]]]... [--disk-cache-mode <M>] [--workload-spiffe-id <URI>] [--parent-cotis-id <ID>] [--trusted] [--io-uring] [--memory-mb <N>] [--cpu-quota-micros <N>] [--cpu-period-micros <N>] [--pids-max <N>] [--io-weight <N>] [-- <ARGS>...]` | `CotisService/AllocateCotis` | Rejects `--cmd` values starting with `-`; tiers: `oci`, `microvm-ephemeral`, `microvm-stateful`, `wasi`; cache modes: `unspecified`, `writeback`, `writethrough`, `direct-sync` |
| `ibctl cotis {start,stop,freeze,thaw,free,get,list,stats [--id <ID>],logs --id <ID> [--follow] [--tail <N>] [--since-unix-ms <MS>],exec --id <ID> --cmd <BIN> [--tty] [--stdin] [--exec-timeout-secs <S>] [--cols <N>] [--rows <N>] [-- <ARGS>...],attach --id <ID> [--tty] [--stdin] [--cols <N>] [--rows <N>],port-forward --id <ID> --port <P> [--listen <LOOPBACK:PORT>]}` | `CotisService/*` | `stop --grace <SECS>` (default `2 s`); `free [--yes\|-y] [--dry-run]` requires confirmation or `--yes\|-y` non-interactively; `--id` accepts alias `--cotis-id`; `stats`, `logs`, `exec`, `attach`, and `port-forward` expose `v0.3.0` observability and interactive streams |
| `ibctl cotis snapshot --id <ID> --snapshot-id <SID>` / `restore --id <ID> --snapshot-id <SID> [--allow-dirty-disk-restore]` | `CotisService/{Snapshot,Restore}Cotis` | Dirty-disk guard defaults `false` per ADR-0006 (Phase 3 runtime) |
| `ibctl cotis hotplug --id <ID> [--memory-mb <N>] [--pids-max <N>] [--cpu-quota-micros <N>] [--cpu-period-micros <N>] [--io-weight <N>]` | `CotisService/HotplugResources` | Updates only provided limits |
| `ibctl cotis debug --target\|--cotis-id <ID> --image <IMG> --ttl <1..=900> [--ebpf-profile <P>...] [--interactive] [--cols <N>] [--rows <N>]` / `debug-session --id\|--cotis-id <ID> --ttl <1..=900> [--cols <N>] [--rows <N>]` | `CotisService/{AttachDebugCotis,OpenDebugSession}` | Prints `debug_cotis_id` to stderr before attach; stream-safe ANSI stripping in `table`/`wide` modes |
| `ibctl inspect processes [--cotis-id <ID>]` / `cgroup --cotis-id <ID>` / `hardware` | `InspectService/*` | `/proc`, cgroup v2 stats, NVMe/EDAC/thermal/`pstore` hardware telemetry (human units in `table`/`wide`) |
| `ibctl inspect kmsg [--tail <N>] [--follow]` / `lsm [--cotis-id <ID>] [--denied-only [true\|false] \| --all]` | `InspectService/*` | Default `--tail 25`, `--denied-only true` |
| `ibctl inspect watch [--kind <K>...] [--cotis-id <ID>] [--tail <N>] [--follow]` / `metrics [--format\|--metrics-format openmetrics\|otlp-grpc] [--raw]` / `telemetry-config` | `InspectService/*` | Default `--tail 25`; `metrics --raw` refuses binary `otlp-grpc` on interactive TTY and is excluded from `--nodes` fan-out |
| `ibctl inspect capture --target\|--cotis-id <ID> [--max-packets <N>] [--snaplen <N>] [--pcap-out\|--out-file <PATH>]` | `InspectService/StartPacketCapture` | Defaults `100` packets, `256` bytes snaplen (`maiand` currently returns `Unimplemented` pending Phase 3 `raicus` eBPF TC/XDP rings) |
| `ibctl inspect bundle --out\|--out-file <PATH> [--cotis-id <ID>] [--no-sanitize]` | `InspectService/GenerateSupportBundle` | Writes `0600` redacted POSIX `ustar` `.tar` locally via `dirfd` atomic rename |

---

## 2. `oquenad` — API Gateway System Cotis

Compartmentalized API gateway enforcing mandatory TLS 1.3 PQ-mTLS (`aws-lc-rs`), single `spiffe://` SAN validation, Cedar default-deny PEP, and `tecus` transactional sagas (`#![forbid(unsafe_code)]`). Hot-reloads TLS server certs, keys, and CA trust bundles atomically on **`SIGHUP`** or via a **1 s automatic file watcher**, and shuts down gracefully on **`SIGTERM`/`SIGINT`**.

### Flags (`crates/oquenad/src/cli.rs`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | *(none; `--uds` or `--listen` required)* | Unix Domain Socket path for local System/Workload Cotis access |
| `--listen <ADDR>` | *(none)* | TCP bind address for remote mTLS administration (e.g. `0.0.0.0:7443`) |
| `--ca-cert <PATH>` | *(required)* | PEM-encoded SPIFFE trust bundle CA certificate(s) |
| `--server-cert <PATH>` | *(required)* | PEM-encoded server X.509-SVID certificate chain |
| `--server-key <PATH>` | *(required)* | PEM-encoded server X.509-SVID private key |
| `--trust-domain <NAME>` | `ibitus.internal` | Sovereign node SPIFFE trust domain |
| `--node-id <ID>` | `ibitus-node-01` | Sovereign node identifier |
| `--wal-path <PATH>` | `/var/lib/ibitus/tecus/oquenad.jsonl` | Persistent `tecus` JSONL WAL file path |
| `--state-dir <PATH>` | `/var/lib/ibitus` | Persistent node state directory root |
| `--policy-trust-anchors <PATH>` | *(none)* | JSON keyring mapping `key_id` -> Ed25519 verifying keys for signed policy bundles |
| `--break-glass-trust-anchors <PATH>` | *(none)* | Dedicated JSON keyring for M-of-N `BreakGlassOverride` approvals |
| `--luks-device <PATH>` / `--tpm-sealed-blob <PATH>` / `--maintenance-marker <PATH>` / `--tpm-device <PATH>` | *(none)* / `/boot/efi/EFI/ibitus/state-luks.sealed` / `/run/ibitus/maintenance.mode` / *(none)* | Resources managed/erased during `ResetNode` |
| `--pisasud-uds <PATH>` | *(none; local fallback when unset)* | Optional `pisasud` UDS routing `PisasuService` & `StorageService` |
| `--pisand-uds <PATH>` | *(none)* | Optional `pisand` UDS routing `PisanService` |
| `--arond-uds <PATH>` | *(none)* | Optional `arond` UDS routing `AronService` & clock readiness checks |
| `--ocad-uds <PATH>` | *(none)* | Optional `ocad` UDS routing `CotisService` |
| `--maiand-uds <PATH>` | *(none)* | Optional `maiand` UDS routing `InspectService` |
| `--audit-log <PATH>` | *(none)* | Optional 4 MiB rotating JSONL audit log recording Cedar denials for `maiand` |
| `--power-request-path <PATH>` | `/run/ibitus/power.request` | Signal file polled by `ipisd` (PID 1) for controlled host reboot/poweroff |
| `--allow-host-reboot` | `false` | Enables `NodeService/Reboot` & `Shutdown` writing `power_request_path` |
| `--allow-maintenance-mode` / `--tpm-ek-path <PATH>` | `false` / `/run/ibitus/tpm-ek.json` | Enters isolated Day-0 Maintenance Mode PQ-TLS 1.3 server when `--maintenance-marker` exists, pinning the public TPM 2.0 EK URI SAN and transitioning to mandatory PQ-mTLS once `ApplyNodeConfig` completes |
| `--require-pq [true\|false]` | `true` | Restricts TLS 1.3 key exchange strictly to hybrid ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`) |
| `--socket-mode <MODE>` | `0600` | Hardened UDS permissions (`0600` -> parent `0700`, or `0660` -> parent `0750`) |

### RPC Routing Matrix

| Service | Status | Notes |
| :--- | :--- | :--- |
| `NodeService` | **Implemented (Dogfood MVP)** | Probes live `/proc/sys/kernel/osrelease`, `/dev/tpmrm0`, EFI `SecureBoot`, `/proc/self/mountinfo` + `/sys/block/dm-*`, `/proc/1/status` (`VmRSS`), live `arond` clock check, and `/sys/fs/cgroup/system/<name>/cgroup.procs` PIDs; writes `power_request_path` when `--allow-host-reboot` is set. |
| `PisasuService` | **Implemented (`v0.2.0`)** | Routes to `--pisasud-uds` when set; falls back locally in minimal PoC-1 mode. Streaming HTTP OTA, Cosign keyless pull, detached-verity `sysext`, and 3-fail UEFI A/B rollback shipped; remote TUF metadata repo orchestration remains Phase 2. |
| `StorageService`, `PisanService`, `AronService`, `CotisService`, `InspectService` | **Routed to System Cotes** | Evaluated by Cedar PEP first, then forwarded over `ibitus-cotis-rt` UDS (returns `Code::Unavailable` if optional socket flag is unset). |

---

## 3. `ipisd` — Minimalist Synchronous PID 1 Supervisor

Runs synchronously on `rustix` (`#![forbid(unsafe_code)]`) with **zero async runtimes, TLS libraries, or Protobuf parsers** and a bounded 256-event ring buffer (`MAX_EVENTS = 256`). Its minimal static flag parser handles `-h`/`--help` and `-V`/`--version` with `EPIPE`-safe stdout output (while keeping `--cotis-exec` forwarded verbatim).

### Flags (`crates/ipisd/src/cli.rs`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--manifest <PATH>` | `/usr/lib/ibitus/system-cotes.toml` (fallback `/etc/ibitus/system-cotes.toml`) | TOML `SystemManifest` defining supervised System Cotes |
| `--esp-device <DEV>` | `/dev/vda1` | EFI System Partition block device |
| `--state-device <DEV>` | `/dev/vda6` | Block device mounted read-write as `ext4` (`NOSUID\|NODEV`) on `/var/lib/ibitus` |
| `--allow-ephemeral-state` | `false` | Allows `tmpfs` fallback at `/var/lib/ibitus` when `--state-device` is absent (lab/VM only) |
| `--day0-seed <PATH>` / `--day0-anchors <PATH>` | `/boot/efi/EFI/ibitus/day0-seed.json` / `/usr/lib/ibitus/certs/day0-signers.json` | Signed Day-0 bootstrap seed and Ed25519 anchor keyring |
| `--watchdog-device <PATH>` / `--require-watchdog` | `/dev/watchdog` / `false` | Hardware watchdog feeder device and fail-closed startup enforcement |
| `--require-luks2` / `--luks-sealed-blob <PATH>` | `false` / `/boot/efi/EFI/ibitus/state-luks.sealed` | Enforces TPM2-sealed LUKS2 unlock before mounting `/var/lib/ibitus` |
| `--pisasud-uid <UID>` *(v0.2.0)* | *(from manifest)* | Authorizes explicit `pisasud` UID for `/run/ibitus/power.request` alongside `0` and manifest `oquenad`/`pisasud` |
| `--maintenance-if-unprovisioned` / `--maintenance-marker <PATH>` | `false` / `/run/ibitus/oquenad/maintenance.mode` | Exports public TPM 2.0 EK fingerprint to `/run/ibitus/tpm-ek.json` (`0644`) and writes the Day-0 Maintenance Mode marker when unprovisioned without a verified Day-0 seed |
| `--dry-run`, `--validate-manifest` | `false` | Validates zero-shell paths, caps, and limits, then exits without requiring PID 1 |
| `-h`, `--help`, `-V`, `--version` | — | Prints static usage or `ipisd <version>` to stdout (`EPIPE`-safe) and exits `0` |
| `--cotis-exec [--cgroup-procs <PATH>] [--uid <N>] [--gid <N>] [--sup-gid <N>]... [--cap <NAME>]... -- <EXEC> [ARGS...]` | *(internal submode)* | Drops bounding/ambient caps against the **12-cap allowlist** (reading `/proc/sys/kernel/cap_last_cap` bounded to `63`), joins cgroup when set, transitions UID/GID/groups with `PR_SET_KEEPCAPS`, sets `PR_SET_NO_NEW_PRIVS`, and `exec`s the System Cotis |

### `system-cotes.toml` Schema (`schema_version = 1`)

Each `[[cotes]]` table in `crates/ipisd/src/manifest.rs` accepts:

| Field | Type | Required / Default | Constraints |
| :--- | :--- | :--- | :--- |
| `name` | `String` | required | Unique non-empty compartment identifier |
| `exec_path` | `String` | required | Absolute path; rejects `..`, forbidden shells (`/bin/sh`, `bash`, `ash`, `dash`, `sshd`, `ssh`, `sudo`, `su`), and forbidden basenames (`zsh`, `ksh`, `csh`, `tcsh`, `fish`, `busybox`, `toybox`, `env`, `doas`, `python`, `python3`, `perl`, `ruby`, `nc`, `ncat`, `socat`) |
| `args` | `Vec<String>` | `[]` | Static command-line arguments |
| `memory_max_bytes` | `u64` | required | Strictly positive cgroup v2 `memory.max` cap |
| `pids_max` | `u32` | required | Strictly positive cgroup v2 `pids.max` cap |
| `restart_on_failure` | `bool` | `true` | Auto-restart with capped exponential backoff (`50 ms * 2^(n-1)`, max `5,000 ms`) |
| `uid`, `gid` | `Option<u32>` | `None` | Optional non-root UID/GID applied via `--cotis-exec` |
| `supplementary_gids` | `Vec<u32>` | `[]` | Optional supplementary GIDs for group-scoped UDS IPC |
| `capabilities` | `Vec<String>` | `[]` | Must be a subset of the **12 allowlisted caps**: `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYSLOG`, `CAP_KILL`, `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_CHOWN`, `CAP_FOWNER`, `CAP_SYS_TIME` (`ntpd-rs`) |

Minimal valid `system-cotes.toml` snippet:

```toml
schema_version = 1

[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
args = ["--listen", "0.0.0.0:7443", "--ca-cert", "/usr/lib/ibitus/certs/ca.pem", "--server-cert", "/usr/lib/ibitus/certs/server.pem", "--server-key", "/var/lib/ibitus/certs/server.key"]
memory_max_bytes = 134217728
pids_max = 128
restart_on_failure = true
uid = 1001
gid = 1001
```

### Early Boot & Supervision Sequence (`crates/ipisd/src/bootstrap.rs`)

1. Refuses normal supervision when `is_pid_one()` is `false` (unless `--dry-run` is passed).
2. Mounts `/proc` (`hidepid=invisible,gid=1010`), `/sys`, `/sys/fs/cgroup` (`nsdelegate`), and `/run` (`mode=0755,size=64m`), plus read-only `/sys/firmware/efi/efivars` (`efivarfs`) when present (**`/etc` remains immutable on the read-only rootfs—no `tmpfs` is mounted over `/etc`**); verifies optional signed Day-0 Ed25519 seed, unlocks TPM2-sealed LUKS2 state when `--require-luks2` is set, mounts `/var/lib/ibitus` (`ext4` on `--state-device` or `tmpfs` fallback with `--allow-ephemeral-state`), and arms `/dev/watchdog`.
3. Applies 7 KSPP sysctls: `kernel.io_uring_disabled = 2`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1`, `kernel.unprivileged_bpf_disabled = 1`, `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1`, and `kernel.sysrq = 0` (`optional_when_absent: true` when `CONFIG_MAGIC_SYSRQ` is compiled out).
4. Moves PID 1 into `/sys/fs/cgroup/init.scope` (exempting kernel threads reporting `Kthread: 1`), initializes `/sys/fs/cgroup/workloads`, and delegates `+cpu +memory +io +pids`.
5. Starts all System Cotes and polls both `/run/ibitus/power/power.request` and `/run/ibitus/power.request` every `50 ms` (authorizing UID `0`, manifest `oquenad`/`pisasud`, and explicit `--pisasud-uid`) for graceful `SIGTERM` shutdown, state unmount, and `reboot(2)`.

---

## 4. Backend System Cotes (`#![forbid(unsafe_code)]`)

All five backend daemons share `ibitus-cotis-rt` hardened UDS binding and `SO_PEERCRED` peer authorization (`--allowed-peer-uid` defaults to the daemon's own effective UID when omitted; `--socket-mode` accepts only `0600` or `0660`).

![IbitusOS Durable tecus Saga Recovery and Zero-SSH Diagnostics Pipeline](../assets/tecus-saga-and-zero-ssh-debug.svg)

### `arond` — Factotum Identity & TPM 2.0 Custody (`crates/arond/src/server.rs`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | `/run/ibitus/arond.sock` | UDS path exposed to `oquenad` |
| `--tpmrm <PATH>` | `/dev/tpmrm0` | Linux TPM 2.0 resource manager device node |
| `--ca-cert <PATH>` | `/usr/lib/ibitus/certs/ca.pem` | PEM-encoded SPIFFE trust bundle CA certificate(s) |
| `--svid-cert <PATH>` / `--svid-key <PATH>` | *(none)* | Optional PEM leaf cert/key rotated atomically via `--acme-endpoint` |
| `--svid-status-path <PATH>` / `--svid-spiffe-id <URI>` / `--svid-renew-before-secs <N>` / `--svid-poll-interval-secs <N>` | `/run/ibitus/arond-svid-status.json` / `spiffe://<trust_domain>/system/oquenad` / `300 s` / `30 s` | Runtime X.509-SVID status JSON and automatic renewal controls |
| `--acme-endpoint <URL>` / `--acme-peer-uid <UID>` | *(none)* / `[]` *(repeatable)* | Optional ACME-mTLS authority endpoint (`https://` or `unix://`) and allowed peer UIDs |
| `--acme-reenroll-endpoint <URL>` / `--acme-reenroll-peer-uid <UID>` | *(none)* / `[]` *(repeatable)* | Optional post-expiration re-enrollment endpoint (`unix://` with `SO_PEERCRED` or `https://` using PQ-TLS 1.3 server-auth + live TPM-AK `TPM2_Quote`) and allowed peer UIDs (falls back to `--acme-peer-uid`) |
| `--state-dir <PATH>` | `/var/lib/ibitus` | Persistent directory storing TPM-sealed Factotum key envelope |
| `--trust-domain <NAME>` | `ibitus.internal` | Node SPIFFE trust domain |
| `--node-id <ID>` | `ibitus-node-01` | Sovereign node identifier |
| `--spire-endpoint <URL>` | `[]` *(repeatable)* | Optional Bottom Turtle SPIRE endpoint(s) (Phase 2) |
| `--ntpd-status-path <PATH>` / `--require-nts` | `/run/ibitus/ntpd-rs/status.json` / `false` | `ntpd-rs` NTS clock verification snapshot and fail-closed enforcement |
| `--allow-unsynced-rtc` | `false` | Opt-in pre-`ntpd-rs` / offline VM flag allowing valid RTC (`>= 2024-01-01`) when `adjtimex(2)` reports `STA_UNSYNC` |
| `--allow-software-key-custody` | `false` | Opt-in unencrypted `0600` PKCS#8 Factotum key custody when TPM 2.0 is absent |
| `--simulated-skew-micros <I64>` *(feature `test-hooks`)* | `0` | Simulated clock offset in µs for PoC-2 clock-skew testing |
| `--allowed-peer-uid <UID>` / `--allowed-peer-cgroup <PATH>` | *(current UID)* / `[]` | Repeatable `SO_PEERCRED` UID and cgroup v2 path allowlists |
| `--gateway-peer-uid <UID>` | `[]` *(repeatable)* | UDS UID(s) attested as `oquenad` authorized to mint delegated JWT-SVIDs |
| `--socket-mode <MODE>` | `0600` | Hardened UDS mode (`0600` or `0660`) |
| `--jwks-listen <ADDR>` | *(none)* | Optional read-only HTTP address serving `GET /.well-known/jwks.json` |

> **Subtle `arond` behaviors:** `--require-nts` strictly overrides `--allow-unsynced-rtc` (a stale `ntpd-rs` snapshot `> 120 s` fails closed). `--allow-software-key-custody` only falls back on `TpmError::Io` during **initial** key generation—never when `jwt-signer.sealed` already exists.

### `pisasud` — A/B Updates & Persistent Storage (`crates/pisasud/src/server.rs`)

Persists `pisasu/slots.json` and writes durable WAL events to `<state-dir>/tecus/pisasud.jsonl`.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | `/run/ibitus/pisasud.sock` | UDS path exposed to `oquenad` |
| `--state-dir <PATH>` | `/var/lib/ibitus` | Persistent node state root directory |
| `--os-version <STR>` | `CARGO_PKG_VERSION` | Immutable OS release string reported for the active slot |
| `--verity-root-hash <HEX>` | `auto` | Active rootfs `dm-verity` hash recorded for Slot A (`auto` reads `/proc/cmdline`; also accepts `live-dm-verity`) |
| `--sysext-root <PATH>` / `--sysext-trust-anchors <PATH>` *(v0.2.0)* | *(none)* | Confinement root and Ed25519 trust anchors for signed EROFS `sysext` images |
| `--luks-device <PATH>` / `--luks-unlock-keyfile <PATH>` | *(none)* | Optional raw LUKS2 device and unlock keyfile for recovery keyslot 1 enrollment |
| `--fulcio-ca-bundle <PATH>` / `--rekor-pubkey <PATH>` *(repeatable)* / `--require-cosign` / `--cosign-pubkey <PATH>` / `--cosign-identity-regexp <RE>` / `--cosign-oidc-issuer <URL>` / `--cosign-require-rekor` | *(optional / `false`)* | Daemon-enforced minimum Cosign static/keyless verification policy |
| `--ota-trust-anchors <PATH>` / `--ota-file-root <PATH>` / `--slot-{a,b}-{root,verity}` / `--esp-linux-dir <PATH>` / `--oci-tls-{ca,cert,key}` / `--power-request-path <PATH>` / `--booted-slot <SLOT>` *(v0.2.0)* | `/dev/vda2..5`, `/boot/efi/EFI/Linux`, `auto` | Streaming OTA verification, A/B slot device paths, OCI mTLS client materials, reboot trigger, and booted-slot reconciliation |
| `--allowed-peer-uid <UID>` / `--allowed-peer-cgroup <PATH>` | *(current UID)* / `[]` | Repeatable `SO_PEERCRED` UID and cgroup v2 path allowlists |
| `--socket-mode <MODE>` | `0600` | Hardened UDS mode (`0600` or `0660`) |

> **Subtle `pisasud` behavior:** `--require-cosign` requires either a static `--cosign-pubkey` or the complete keyless triple (`--fulcio-ca-bundle`, `--cosign-oidc-issuer`, `--cosign-identity-regexp`). RPC callers can tighten verification per request, never weaken the daemon's minimum policy.

### `pisand` — Networking & WireGuard Control (`crates/pisand/src/server.rs`)

Speaks `NETLINK_ROUTE` and live **WireGuard Generic Netlink** via safe `rustix::net`, manages **DHCPv4 / RFC 4861 SLAAC / DNS** resolution, reads `/sys/class/net` & `/proc/net/dev`, and persists WireGuard peer configs.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | `/run/ibitus/pisand.sock` | UDS path exposed to `oquenad` |
| `--state-dir <PATH>` | `/var/lib/ibitus` | Persistent state directory storing WireGuard peer records |
| `--allowed-peer-uid <UID>` / `--allowed-peer-cgroup <PATH>` | *(current UID)* / `[]` | Repeatable `SO_PEERCRED` UID and cgroup v2 path allowlists |
| `--socket-mode <MODE>` | `0600` | Hardened UDS mode (`0600` or `0660`) |

### `ocad` (+ `ibitus-cotis-probe`) — Multi-Tier Cotis Runtime (`crates/ocad/src/server.rs`)

Writes saga state to `<state-dir>/tecus/ocad.jsonl`. Also provides self-re-exec trampoline entrypoints (`ocad --cotis-trampoline --config-stdin`, `ocad --cotis-trampoline-stage2 --config-stdin`, and `ocad --debug-exec-trampoline[-stage2]` with `--rootfs-dir` `pivot_root` isolation in `v0.2.0`) accepting validated config with an empty pre-isolation environment, enforcing 6 Linux namespaces (plus optional `CLONE_NEWUSER`), `pivot_root`, allowlisted bind mounts, non-zero UID/GID, capability drop, `PR_SET_NO_NEW_PRIVS`, and a `seccompiler` BPF `EPERM` deny filter.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | `/run/ibitus/ocad.sock` | UDS path exposed to `oquenad` |
| `--state-dir <PATH>` | `/var/lib/ibitus` | Persistent node state directory for Cotis records & logs |
| `--cgroup-root <PATH>` | `/sys/fs/cgroup` | Cgroup v2 filesystem root |
| `--audit-log <PATH>` | `/run/ibitus/audit-events.jsonl` | Bounded rotating JSONL audit log read by `maiand::StreamLsmEvents` |
| `--isolate-namespaces` | `true` *(flag; cannot be set `false` via CLI)* | Enables Linux namespace unsharing + `pivot_root` inside Tier 1 and debug trampolines (`clap` `SetTrue` without `ArgAction::Set`) |
| `--trust-attestation-anchors <PATH>` / `--trust-attestation-scope <STR>` / `--require-trust-attestation` *(v0.2.0)* | *(none)* / `false` | Ed25519 trust anchor keyring and scope pinning for `CotisSpec.trust_attestation` (fails closed without anchors) |
| `--allowed-peer-uid <UID>` / `--allowed-peer-cgroup <PATH>` | *(current UID)* / `[]` | Repeatable `SO_PEERCRED` UID and cgroup v2 path allowlists |
| `--socket-mode <MODE>` | `0600` | Hardened UDS mode (`0600` or `0660`) |

> **Debug PTY limits (`ocad`):** Dimensions `1..=1024` cols × `1..=512` rows (default `80x24`), `64 KiB`/frame stdin, `8 MiB` stdout cap, `64` stdin audit events per session, and exit code **`124`** on TTL expiry.

### `maiand` — Zero-SSH Observability (`crates/maiand/src/server.rs`)

Serves `/proc`, cgroup v2 stats, non-blocking `/dev/kmsg`, Cedar/LSM JSONL events, NVMe/EDAC/thermal/`pstore` telemetry, OpenMetrics/OTLP snapshots, and redacted POSIX `ustar` `.tar` bundles (`32 KiB` gRPC chunks, `32 MiB` archive cap).

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--uds <PATH>` | `/run/ibitus/maiand.sock` | UDS path exposed to `oquenad` |
| `--audit-log <PATH>` | `/run/ibitus/audit-events.jsonl` | Shared audit JSONL log written by `oquenad` and `ocad` |
| `--kmsg-path <PATH>` / `--sys-root <PATH>` / `--pstore-dir <PATH>` / `--state-dir <PATH>` / `--keep-pstore` | `/dev/kmsg`, `/sys`, `/sys/fs/pstore`, `/var/lib/ibitus`, `false` | Kernel logs, hardware health sysfs root, and durable `pstore` crash-dump archival |
| `--slots-path <PATH>` / `--svid-status-path <PATH>` / `--ntpd-status-path <PATH>` / `--node-id <ID>` / `--trust-domain <NAME>` | `/var/lib/ibitus/pisasu/slots.json`, `/run/ibitus/arond-svid-status.json`, `/run/ibitus/ntpd-rs/status.json`, `ibitus-node-01`, `ibitus.internal` | Monitored sources for `WatchEvents` (`SlotChange`, `SvidExpiryWarning`, clock skew alerts) |
| `--openmetrics-listen <ADDR>` / `--openmetrics-interval-seconds <N>` / `--otlp-endpoint <URL>` / `--otlp-interval-seconds <N>` / `--otlp-expected-spiffe <URI>` / `--tls-{ca-cert,cert,key}` / `--policy-bundle <PATH>` | *(none)* / `15 s` / `30 s` / `spiffe://<td >/system/otel-collector` / `<state-dir>/oquenad/policy-bundle.json` | Optional PQ-TLS 1.3 mTLS OpenMetrics scrape listener and OTLP/gRPC exporter |
| `--allowed-peer-uid <UID>` / `--allowed-peer-cgroup <PATH>` / `--gateway-peer-uid <UID>` / `--gateway-peer-cgroup <PATH>` | *(current UID)* / `[]` | Repeatable UDS peer allowlists (gateway allowlist gates unsanitized support bundles) |
| `--socket-mode <MODE>` | `0600` | Hardened UDS mode (`0600` or `0660`) |

> **Subtle `maiand` behaviors:** `x-ibitus-allow-unsanitized` (for `--no-sanitize` support bundles) requires kernel `SO_PEERCRED` matching `--gateway-peer-uid` (never merely `--allowed-peer-uid`). OpenMetrics `/metrics` requires **both** `InspectRead` and `HardwareRead` and hot-reloads `<state_dir>/oquenad/policy-bundle.json`.

### Production Opt-In vs. Forbidden Dev/Lab Escape Hatches

- **Explicit production opt-in:** `oquenad --allow-host-reboot` (default `false`) enables controlled host reboot/poweroff requests via `/run/ibitus/power.request` and remains strictly gated by Cedar `NodeAdmin`. Operators may intentionally enable it in production nodes that support remote OTA reboots or cryptographic reset.
- **Forbidden in production (lab/VM harnesses only):** `ipisd --allow-ephemeral-state`, `arond --allow-unsynced-rtc`, and `arond --allow-software-key-custody` weaken immutability, time-trust, or TPM 2.0 custody guarantees. None of these flags are accepted by `oquenad`, and none may be enabled in production manifests.

---

## 5. Shared Internal Libraries (`ibitus-cotis-rt` & `tecus`)

| Library Crate | Key Constants & Invariants |
| :--- | :--- |
| **`ibitus-cotis-rt`** (`#![forbid(unsafe_code)]`) | `parse_socket_mode`: allows only `0600` (dir `0700`) or `0660` (dir `0750`); `bind_secure_uds`: rejects symlinks and non-socket files; `PeerAuthPolicy`: kernel `SO_PEERCRED` UID + optional exact/hierarchical `/proc/<pid>/cgroup` path-component boundary (never raw substrings), verified with `pidfd_open` + EUID; `DEFAULT_AUDIT_LOG_MAX_BYTES = 4 MiB` exclusive `flock(2)` JSONL rotation to `<path>.1`; graceful `SIGTERM`/`SIGINT` shutdown propagating `JoinError`. |
| **`tecus`** (`#![forbid(unsafe_code)]`) | `SCHEMA_VERSION = 1` append-only **CRC32C-framed** (Castagnoli, RFC 3720) JSONL WAL flushed via `File::sync_data()`, `flock(2)`, and `O_NOFOLLOW` (`0600`); sortable ULID `SagaId`; state machine `Running` -> `Completed` \| `Compensating` -> `Compensated` \| `Failed`; `MigrationRegistry` for bidirectional (`N <-> N + 1`) JSON schema migrations preserving `_ibitus_forward_extensions` plus CRC32C-verified `StateSnapshotManifest`; `JsonlSagaStore::open` truncates trailing torn lines lacking `\n` and fails closed on mid-file CRC32C/JSON corruption or unknown schema versions. |

## Next Steps

- [Day-2 Node Operations (`v0.2.0`)](../how-to/day2-node-operations.md)
- [Quatiara Contracts, WIT & Cedar](./contracts-quatiara.md)
- [Component Architecture](../explanation/components-deep-dive.md)
