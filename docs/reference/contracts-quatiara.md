# Quatiara Contracts, WIT World, Cedar Schema & Tecus WAL

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Quatiara** (`fike/quatiara`, pinned by git `rev` in `Cargo.toml`) acts as the stable architectural boundary between IbitusOS's kernel/userspace substrate and external control planes.

![IbitusOS Four-Repository Architecture and Least-Awareness Boundaries](../assets/four-repo-topology.svg)

## 1. Node-Sovereign gRPC Contracts (`proto/ibitus/v0/`)

All **8 `.proto` files** (`common.proto` plus **7 gRPC services**, **71 RPCs total**) obey the **Principle of Least Awareness**: every message models local node hardware, Cotes, networking, observability, storage, or atomic A/B slots — never multi-node cluster schedulers.

| Protobuf File | Service Name | Defined RPC Methods / Shared Types |
| :--- | :--- | :--- |
| `common.proto` | *(shared types)* | `SpiffeId`, `ResourceLimits`, `CotisTier`, `CotisState`, `DiskCacheMode`, `SlotId`, `HealthState`, `HealthStatus`, `SystemCotisStatus` |
| `node.proto` | `NodeService` (12) | `GetNodeInfo`, `GetHealth`, `ListSystemCotes`, `Reboot`, `Shutdown`, `GetDay0SeedStatus`, `DiffNodeConfig`, `ApplyNodeConfig`, `InstallPolicyBundle`, `ResetNode`, `GetHardwareInventory`, `GetTopology` |
| `cotis.proto` | `CotisService` (19) | `AllocateCotis`, `StartCotis`, `StopCotis`, `FreezeCotis`, `ThawCotis`, `FreeCotis`, `GetCotis`, `ListCotes`, `SnapshotCotis`, `RestoreCotis`, `HotplugResources`, `AttachDebugCotis`, `OpenDebugSession`, `ExecCotis`, `AttachCotis`, `StreamCotisLogs`, `PortForwardCotis`, `GetCotisStats`, `ListCotisStats` *(uses `PrivateMount` & `CotisSpec.trust_attestation`)* |
| `aron.proto` | `AronService` (5) | `GetTrustBundle`, `GetAttestationStatus`, `MintJwtSvid`, `GetClockReadiness`, `GetAttestationQuote` |
| `pisan.proto` | `PisanService` (6) | `ListInterfaces`, `ConfigureInterface` *(incl. bond/bridge/VRF)*, `ConfigureWireGuardPeer`, `RemoveWireGuardPeer`, `GetMeshStatus`, `GetDatapathStats` |
| `inspect.proto` | `InspectService` (10) | `ListProcesses`, `GetCgroupStats`, `StreamKernelLogs`, `StreamLsmEvents`, `WatchEvents`, `GetHardwareHealth`, `GetTelemetryExportConfig`, `ExportMetricsSnapshot`, `StartPacketCapture`, `GenerateSupportBundle` |
| `pisasu.proto` | `PisasuService` (9) | `GetSlotStatus`, `StageUpdate`, `CommitUpdate`, `RollbackUpdate`, `ConfirmBootHealth`, `GetSagaStatus`, `ListSysexts`, `MountSysext`, `UnmountSysext` |
| `storage.proto` | `StorageService` (10) | `GetStatePartitionStatus`, `PullImage`, `ListImages`, `RemoveImage`, `PruneImages`, `CreateVolume`, `DeleteVolume`, `ListVolumes`, `EscrowRecoveryKey`, `GetStorageDiskUsage` |

## 2. WASI 0.3 Capability Contract (`wit/ibitus-cotis/world.wit`)

Tier 3 Capability Cotes target `package ibitus:cotis@0.1.0;` (`world workload-cotis`):

- `interface identity`: `self-spiffe-id() -> string`, `mint-jwt-svid(audience: list<string>) -> result<jwt-svid, string>` where `record jwt-svid { token: string, spiffe-id: string, expires-unix-ms: u64 }` (X.509 private keys stay strictly inside `arond`).
- `interface telemetry`: structured `emit-event(level, target, message)` and `record-counter(metric-name, delta)` routed directly to `maiand` without shell pipelines.
- `interface lifecycle`: `signal-ready()` and `shutdown-deadline-ms() -> option<u64>`.
- `export run: func() -> result<_, string>`.

## 3. Cedar Schema (`policy/cedar/ibitus.cedarschema`)

- **Principals (`Ibitus::Principal`):** `spiffe_id: String`, `trust_domain: String`, `roles: Set<String>`.
- **Resources:**
  - `Ibitus::Node`: `trust_domain: String`, `is_host_root: Bool`.
  - `Ibitus::Cotis`: `trust_domain: String`, `is_system_cotis: Bool`, `is_host_root: Bool`.
- **Context:** `{ ttl_seconds: Long, break_glass_approvals: Long, break_glass_quorum: Long }`.
- **Roles (`5` total):** `operator`, `auditor`, `updater`, `debugger`, and least-privilege **`orchestrator`** (added in `v0.3.0` pre-tag for `boasaba-cri`).
- **Actions (`25` total):** Baseline (`NodeRead`, `NodeAdmin`, `AronRead`, `AronMintJwt`, `PisanManage`, `InspectRead`, `PisasuRead`, `PisasuUpdate`, `StorageManage`, `CotisManage`, `CotisDebug`), `v0.2.0` (`NodeReset`, `NodeConfigApply`, `PolicyBundleInstall`, `BreakGlassOverride`, `HardwareRead`, `AronAttest`, `PisanRead`, `PisasuSysextManage`, `StorageRead`, `StorageRecoveryEscrow`, `CotisRead`, `InspectExportUnsanitized`, `InspectCapture`), and `v0.3.0` pre-tag (`CotisExec`).
- **Pinned invariants (`immutable-forbid.cedar` + `quatiara::validation`):** Compiled-in forbids always override hot-swapped `SignedPolicyBundle` rules (cross-trust-domain deny, System Cotis/host-root debug deny, `CotisDebug` & `BreakGlassOverride` TTL `1..=900 s`, M-of-N `quorum >= 2`).

Example baseline rule (`policy/cedar/default-deny.cedar`):

```cedar
permit (
    principal,
    action in [Ibitus::Action::"NodeRead", Ibitus::Action::"HardwareRead"],
    resource is Ibitus::Node
) when {
    principal.roles.contains("auditor") && principal.trust_domain == resource.trust_domain
};
```

### Shared Workload Validation (`quatiara::validation` & `RESERVED_COTIS_NAMES`)

Every Cotis creation path (`boasaba`, `ocad`, `ibctl`) shares the same fail-closed validation bounds:

- **Commands & loaders:** `77` forbidden basenames (shells, interpreters, `busybox`, `ssh`, `sudo`, debuggers), `4` dynamic-loader prefixes (`ld-linux`, `ld-musl`, `ld.so`, `ld64.so`), and `24` versioned stems (e.g., `python3`, `bash-*`).
- **Environment:** `11` forbidden prefixes (`LD_`, `DYLD_`, `PYTHON`, `NODE_`, `JAVA_`, etc.) and `38` exact keys (incl. `TMPDIR`, `TZDIR`, `ENV`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`).
- **Private mounts (`MAX_MOUNTS = 64`):** Only `3` allowed source prefixes (`/var/lib/ibitus/{volumes,images,shared}/`; `2` are strictly read-only: `images/`, `shared/`); `13` forbidden source prefixes (`/proc`, `/sys`, `/dev`, `/run`, `/etc`, `/boot`, `/var/lib/ibitus/{aron,tecus,pisasu,pisan}`, etc.); `5` forbidden destination prefixes (`/proc`, `/sys`, `/dev`, `/.old_root`, `/run`).
- **Reserved names:** `20` `RESERVED_COTIS_NAMES` (incl. all `8` `SYSTEM_COTIS_NAMES`: `ipisd`, `arond`, `oquenad`, `ocad`, `pisand`, `maiand`, `pisasud`, `ntpd-rs`, plus role/scope identifiers such as `root`, `host`, `system`, `node`, `init.scope`, `workloads`). Bare SPIFFE prefixes (`/role`, `/role/<r>`, `/workload`, `/system`, `/node`) are rejected.

## 4. `tecus` Durable WAL & Bidirectional Migrations (`crates/tecus`, `SCHEMA_VERSION = 1`)

![IbitusOS Durable tecus Saga Recovery and Zero-SSH Diagnostics Pipeline](../assets/tecus-saga-and-zero-ssh-debug.svg)

- Sortable ULID `SagaId` identifiers.
- Append-only JSON Lines events flushed via `File::sync_data()`: `Started`, `StepSucceeded`, `StepFailed`, `CompensateSucceeded`, `CompensateFailed`, `Finished`.
- State machine: `Running` -> `Completed` | `Compensating` -> `Compensated` | `Failed`.
- On `JsonlSagaStore::open(path)`, uncommitted trailing torn lines (missing terminating `\n`) are truncated automatically so cross-A/B crash replay never concatenates corrupted tails onto new events, while mid-file corruption or unknown schema versions fail closed.
- **`v0.2.0` Migrations & Snapshots (`tecus::migration`):** `MigrationRegistry` runs forward and reverse `SchemaMigrationStep` transitions while `StateSnapshotManifest` (`SNAPSHOT_MANIFEST_SCHEMA_VERSION = 1`, `FORWARD_EXTENSIONS_KEY`) verifies CRC32C checksums for safe A/B rollbacks.

Illustrative CRC32C-framed WAL JSONL line (`<8-hex-crc32c>:<json>`):

```text
9a4f1c2e:{"schema_version":1,"saga_id":"01JEX...","event":{"type":"Started","name":"confirm-boot"}}
```

## Next Steps

- [CLI, PID 1 & All 6 System Cotes](./cli-and-daemons.md)
- [PQ-mTLS & Cedar Authorization](../how-to/cedar-spiffe-authorization.md)
- [Using `quatiara` as a Rust Crate](https://github.com/fike/quatiara/blob/main/docs/using-quatiara.md)
