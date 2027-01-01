// SPDX-License-Identifier: Apache-2.0
//! `NodeService` and `PisasuService` gRPC implementations backed by Cedar PEP and `tecus`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::node_service_server::NodeService;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::pisasu_service_server::PisasuService;
use quatiara::v0::{
    ApplyNodeConfigRequest, ApplyNodeConfigResponse, CommitUpdateRequest, CommitUpdateResponse,
    ConfirmBootHealthRequest, ConfirmBootHealthResponse, Day0SeedSource, DiffNodeConfigRequest,
    DiffNodeConfigResponse, GetClockReadinessRequest, GetDay0SeedStatusRequest,
    GetDay0SeedStatusResponse, GetHealthRequest, GetHealthResponse, GetNodeInfoRequest,
    GetNodeInfoResponse, GetSagaStatusRequest, GetSagaStatusResponse, GetSlotStatusRequest,
    GetSlotStatusResponse, HealthState, HealthStatus, InstallPolicyBundleRequest,
    InstallPolicyBundleResponse, ListSysextsRequest, ListSysextsResponse, ListSystemCotesRequest,
    ListSystemCotesResponse, MountSysextRequest, MountSysextResponse, RebootRequest,
    RebootResponse, ResetNodeRequest, ResetNodeResponse, RollbackUpdateRequest,
    RollbackUpdateResponse, ShutdownRequest, ShutdownResponse, SlotId, SlotMetadata,
    StageUpdateRequest, StageUpdateResponse, SystemCotisStatus, UnmountSysextRequest,
    UnmountSysextResponse,
};
use tecus::{SagaRunner, SagaStep};
use tonic::{Request, Response, Status};

use crate::auth::authorize_request_with_context;
use crate::backend::{BackendEndpoints, BackendPool};
use crate::reset::{
    ResetConfig, clear_tpm_device_if_configured, clear_tpm_seal_artifacts,
    crypto_erase_luks2_header, state_partition_requires_luks_device, validate_reset_confirmation,
    wipe_state_directory, write_maintenance_marker,
};
use crate::server::MAX_GRPC_MESSAGE_BYTES;

static POWER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// How `NodeState` obtains kernel, hardware RoT, and PID 1 telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryMode {
    /// Deterministic synthetic baseline enabled only for tests or the `synthetic-telemetry` feature.
    #[cfg(any(test, feature = "synthetic-telemetry"))]
    Synthetic,
    /// Live inspection of `/proc`, `/sys`, and `/dev/tpmrm0` on a running IbitusOS node.
    Live,
}

const MAX_WATCHDOG_STATUS_BYTES: usize = 16 * 1024;
const MAX_WATCHDOG_STALENESS_MS: u64 = 30_000;
const MAX_DAY0_STATUS_BYTES: usize = 64 * 1024;

#[derive(serde::Deserialize)]
struct DiskWatchdogStatus {
    healthy: bool,
    last_pet_unix_ms: u64,
    #[serde(default)]
    disarmed: bool,
}

#[derive(serde::Deserialize)]
struct DiskDay0SeedStatus {
    seed_present: bool,
    signature_verified: bool,
    #[serde(default)]
    source: String,
    #[serde(default)]
    signer_key_id: String,
    #[serde(default)]
    trust_domain: String,
    #[serde(default)]
    verified_unix_ms: u64,
    #[serde(default)]
    detail: String,
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return None;
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn probe_watchdog_status(root: &Path) -> (bool, u64) {
    let Some(bytes) = read_regular_file_bounded(
        &root.join("run/ibitus/watchdog-status.json"),
        MAX_WATCHDOG_STATUS_BYTES,
    ) else {
        return (false, 0);
    };
    let Ok(st) = serde_json::from_slice::<DiskWatchdogStatus>(&bytes) else {
        return (false, 0);
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let fresh = st.last_pet_unix_ms > 0
        && st.last_pet_unix_ms <= now_ms.saturating_add(5_000)
        && now_ms.saturating_sub(st.last_pet_unix_ms) <= MAX_WATCHDOG_STALENESS_MS;
    (st.healthy && !st.disarmed && fresh, st.last_pet_unix_ms)
}

fn read_day0_seed_status_from_sysroot(root: &Path) -> GetDay0SeedStatusResponse {
    let path = root.join("run/ibitus/day0-seed-status.json");
    let Some(bytes) = read_regular_file_bounded(&path, MAX_DAY0_STATUS_BYTES) else {
        return GetDay0SeedStatusResponse {
            seed_present: false,
            signature_verified: false,
            source: Day0SeedSource::Unspecified as i32,
            signer_key_id: String::new(),
            trust_domain: String::new(),
            verified_unix_ms: 0,
            detail: "day-0 seed status unavailable".to_owned(),
        };
    };
    let Ok(st) = serde_json::from_slice::<DiskDay0SeedStatus>(&bytes) else {
        return GetDay0SeedStatusResponse {
            seed_present: true,
            signature_verified: false,
            source: Day0SeedSource::Unspecified as i32,
            signer_key_id: String::new(),
            trust_domain: String::new(),
            verified_unix_ms: 0,
            detail: "malformed day-0 seed status JSON".to_owned(),
        };
    };
    let source = match st.source.as_str() {
        "smbios_oem" => Day0SeedSource::SmbiosOem,
        "efi_companion" => Day0SeedSource::EfiCompanion,
        "nocloud_verified" => Day0SeedSource::NocloudVerified,
        _ => Day0SeedSource::Unspecified,
    };
    GetDay0SeedStatusResponse {
        seed_present: st.seed_present,
        signature_verified: st.signature_verified,
        source: source as i32,
        signer_key_id: st.signer_key_id,
        trust_domain: st.trust_domain,
        verified_unix_ms: st.verified_unix_ms,
        detail: st.detail,
    }
}

/// Snapshot of node kernel, Root-of-Trust, `dm-verity`, and `ipisd` memory metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTelemetry {
    /// Kernel release string reported via `/proc/sys/kernel/osrelease` or OS fallback.
    pub kernel_release: String,
    /// Whether UEFI Secure Boot variable indicates enforcement mode.
    pub secure_boot_enabled: bool,
    /// Whether TPM 2.0 resource manager (`/dev/tpmrm0`) is present.
    pub tpm_ready: bool,
    /// Whether `/` is mounted read-only as `erofs` over a verified `dm-verity` block device.
    pub dm_verity_enforced: bool,
    /// Resident Set Size (`VmRSS`) in bytes of PID 1 (`ipisd`).
    pub ipisd_rss_bytes: u64,
    /// Whether PID 1 watchdog keepalive is active and fresh.
    pub watchdog_healthy: bool,
    /// Unix epoch timestamp in milliseconds of the last successful watchdog pet.
    pub watchdog_last_pet_unix_ms: u64,
}

impl RuntimeTelemetry {
    /// Returns the deterministic synthetic baseline for offline unit/integration tests.
    #[cfg(any(test, feature = "synthetic-telemetry"))]
    #[must_use]
    pub fn synthetic_default() -> Self {
        Self {
            kernel_release: std::env::consts::OS.to_owned(),
            secure_boot_enabled: true,
            tpm_ready: true,
            dm_verity_enforced: true,
            ipisd_rss_bytes: 0,
            watchdog_healthy: true,
            watchdog_last_pet_unix_ms: 0,
        }
    }

    /// Probes the running Linux host filesystem (`/proc`, `/sys`, `/dev`) for live telemetry.
    #[must_use]
    pub fn probe_live() -> Self {
        Self::probe_from_sysroot(Path::new("/"))
    }

    /// Probes live telemetry under an arbitrary sysroot directory (allowing deterministic testing).
    #[must_use]
    pub fn probe_from_sysroot(root: &Path) -> Self {
        let kernel_release = fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::OS.to_owned());

        let tpm_ready = fs::symlink_metadata(root.join("dev/tpmrm0"))
            .ok()
            .is_some_and(|meta| {
                let ft = meta.file_type();
                if root == Path::new("/") {
                    ft.is_char_device()
                } else {
                    ft.is_char_device() || ft.is_file()
                }
            });

        let secure_boot_enabled = fs::read(
            root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        )
        .ok()
        .is_some_and(|bytes| bytes.get(4) == Some(&1));

        let dm_verity_enforced = fs::read_to_string(root.join("proc/mounts"))
            .ok()
            .and_then(|mounts| parse_proc_mounts_root_dm_name(&mounts).map(str::to_owned))
            .is_some_and(|dm_name| sysfs_dm_name_is_verity(&root.join("sys/block"), &dm_name))
            || fs::read_to_string(root.join("proc/self/mountinfo"))
                .ok()
                .and_then(|info| parse_mountinfo_root_erofs_dev(&info))
                .is_some_and(|dev_id| sysfs_has_dm_verity_device(&root.join("sys/block"), &dev_id));

        let ipisd_rss_bytes = fs::read_to_string(root.join("proc/1/status"))
            .ok()
            .and_then(|status| parse_proc_status_vm_rss_bytes(&status))
            .or_else(|| {
                fs::read_to_string(root.join("sys/fs/cgroup/init.scope/memory.current"))
                    .ok()
                    .and_then(|raw| raw.trim().parse::<u64>().ok())
            })
            .unwrap_or(0);

        let (watchdog_healthy, watchdog_last_pet_unix_ms) = probe_watchdog_status(root);

        Self {
            kernel_release,
            secure_boot_enabled,
            tpm_ready,
            dm_verity_enforced,
            ipisd_rss_bytes,
            watchdog_healthy,
            watchdog_last_pet_unix_ms,
        }
    }
}

/// Parses `/proc/mounts` content and returns the device-mapper block name (e.g. `dm-0`)
/// when `/` is mounted read-only on `erofs` backed by `/dev/dm-*`.
#[must_use]
pub fn parse_proc_mounts_root_dm_name(mounts: &str) -> Option<&str> {
    mounts.lines().find_map(|line| {
        let mut cols = line.split_whitespace();
        let (Some(source), Some(mountpoint), Some(fstype), Some(options)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            return None;
        };
        let dm_name = source.strip_prefix("/dev/")?;
        (dm_name.starts_with("dm-")
            && !dm_name.contains('/')
            && mountpoint == "/"
            && fstype == "erofs"
            && options.split(',').any(|opt| opt == "ro"))
        .then_some(dm_name)
    })
}

/// Parses `/proc/mounts` content and returns `true` if `/` is mounted read-only on `erofs`
/// backed by a device-mapper device (`/dev/dm-*`).
#[must_use]
pub fn parse_proc_mounts_dm_verity(mounts: &str) -> bool {
    parse_proc_mounts_root_dm_name(mounts).is_some()
}

/// Parses `/proc/self/mountinfo` and returns `major:minor` for a read-only `erofs` mount at `/`.
///
/// This handles initramfs-free `dm-mod.create` boots where `/proc/mounts` lists `/dev/root`
/// while `/proc/self/mountinfo` records the underlying `dm-*` device `major:minor`.
#[must_use]
pub fn parse_mountinfo_root_erofs_dev(mountinfo: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_cols = left.split_whitespace();
        let Some(dev_id) = left_cols.nth(2) else {
            continue;
        };
        let Some(mountpoint) = left_cols.nth(1) else {
            continue;
        };
        let Some(options) = left_cols.next() else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        if mountpoint == "/"
            && fstype == "erofs"
            && options.split(',').any(|opt| opt == "ro")
            && !dev_id.is_empty()
        {
            return Some(dev_id.to_owned());
        }
    }
    None
}

fn dm_sysfs_dir_is_verity(dir: &Path) -> bool {
    let ro_enforced = fs::read_to_string(dir.join("ro"))
        .ok()
        .is_some_and(|v| v.trim() == "1");
    if !ro_enforced {
        return false;
    }
    let dm_uuid = fs::read_to_string(dir.join("dm/uuid"))
        .ok()
        .map(|v| v.trim().to_owned())
        .unwrap_or_default();
    if !dm_uuid.is_empty() {
        return dm_uuid.starts_with("CRYPT-VERITY") || dm_uuid.starts_with("VERITY-");
    }
    fs::read_to_string(dir.join("dm/name"))
        .ok()
        .is_some_and(|v| v.trim() == "verity-root")
}

fn sysfs_dm_name_is_verity(sys_block_dir: &Path, dm_name: &str) -> bool {
    if !dm_name.starts_with("dm-") || dm_name.contains('/') || dm_name.contains("..") {
        return false;
    }
    dm_sysfs_dir_is_verity(&sys_block_dir.join(dm_name))
}

fn sysfs_has_dm_verity_device(sys_block_dir: &Path, expected_dev: &str) -> bool {
    let Ok(entries) = fs::read_dir(sys_block_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("dm-") {
            continue;
        }
        let dir = entry.path();
        let dev_matches = fs::read_to_string(dir.join("dev"))
            .ok()
            .is_some_and(|v| v.trim() == expected_dev);
        if dev_matches && dm_sysfs_dir_is_verity(&dir) {
            return true;
        }
    }
    false
}

/// Extracts `VmRSS` in bytes from `/proc/<pid>/status` content (converting reported `kB` to bytes).
#[must_use]
pub fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let num_str = parts.next()?;
        let unit = parts.next()?;
        if unit != "kB" {
            return None;
        }
        let kb = num_str.parse::<u64>().ok()?;
        return kb.checked_mul(1024);
    }
    None
}

/// Shared node runtime state served by `oquenad`.
pub struct NodeState {
    /// Sovereign node identifier.
    pub node_id: String,
    /// SPIFFE trust domain configured for this node.
    pub trust_domain: String,
    /// Immutable OS release string.
    pub os_version: String,
    /// Currently booted A/B slot.
    pub active_slot: SlotId,
    /// Boot confirmation flag toggled by `ConfirmBootHealth`.
    pub boot_confirmed: AtomicBool,
    /// Transactional saga runner for A/B and lifecycle operations.
    pub saga_runner: SagaRunner,
    /// Immutable baseline default-deny Cedar evaluator restored when a dynamic policy expires.
    pub(crate) baseline_evaluator: Arc<PolicyEvaluator>,
    /// Validated default-deny Cedar evaluator (atomically swappable on policy bundle updates).
    pub evaluator: Arc<RwLock<Arc<PolicyEvaluator>>>,
    /// Persistent state directory root (default `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Trusted Ed25519 verifying keys for signed Cedar policy bundles and break-glass approvals.
    pub policy_trust_anchors: crate::node_config::PolicyTrustAnchors,
    /// Monotonically increasing revision of the currently active `SignedPolicyBundle` (`0` = baseline).
    pub active_policy_revision: AtomicU64,
    /// Expiry timestamp (`unix_ms`) of the currently active dynamic policy bundle (`0` = no expiry).
    pub active_policy_expires_unix_ms: AtomicU64,
    /// Serializes `ApplyNodeConfig` and `InstallPolicyBundle` mutations end-to-end.
    pub config_mutation_lock: Arc<tokio::sync::Mutex<()>>,
    /// Start instant for reporting uptime.
    pub started_at: Instant,
    /// Fallback baseline status snapshot of compartmentalized System Cotes.
    pub system_cotes: Vec<SystemCotisStatus>,
    /// Telemetry acquisition mode (defaults to `Live` fail-closed inspection).
    pub telemetry_mode: TelemetryMode,
    /// Sysroot directory probed in `Live` telemetry mode (defaults to `/`).
    pub telemetry_sysroot: PathBuf,
    /// Optional local UDS backend sockets and host power control flags.
    pub backends: BackendEndpoints,
    /// Pooled HTTP/2 UDS client channel cache for sibling System Cotes.
    pub backend_pool: Arc<BackendPool>,
    /// Target paths for remote cryptographic wipe and factory reset (`ResetNode`).
    pub reset_config: ResetConfig,
}

impl NodeState {
    /// Constructs a fail-closed live `NodeState` reading kernel, TPM 2.0, `dm-verity`, and PID 1 telemetry.
    pub fn new(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        saga_runner: SagaRunner,
    ) -> Result<Self, quatiara::policy::PolicyError> {
        Self::new_live(node_id, trust_domain, saga_runner)
    }

    /// Constructs a synthetic baseline `NodeState` strictly for unit and integration tests.
    #[cfg(any(test, feature = "synthetic-telemetry"))]
    pub fn new_synthetic(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        saga_runner: SagaRunner,
    ) -> Result<Self, quatiara::policy::PolicyError> {
        Self::with_telemetry_mode(
            node_id,
            trust_domain,
            saga_runner,
            TelemetryMode::Synthetic,
            BackendEndpoints::empty(),
        )
    }

    /// Constructs a live `NodeState` reading kernel, TPM 2.0, `dm-verity`, and PID 1 telemetry.
    pub fn new_live(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        saga_runner: SagaRunner,
    ) -> Result<Self, quatiara::policy::PolicyError> {
        Self::with_telemetry_mode(
            node_id,
            trust_domain,
            saga_runner,
            TelemetryMode::Live,
            BackendEndpoints::empty(),
        )
    }

    /// Constructs a `NodeState` with explicit UDS backend routing and telemetry mode.
    pub fn with_backends(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        saga_runner: SagaRunner,
        telemetry_mode: TelemetryMode,
        backends: BackendEndpoints,
    ) -> Result<Self, quatiara::policy::PolicyError> {
        Self::with_telemetry_mode(node_id, trust_domain, saga_runner, telemetry_mode, backends)
    }

    /// Overrides the sysroot directory probed for `Live` kernel, TPM, `dm-verity`, and cgroup telemetry.
    #[must_use]
    pub fn with_sysroot(mut self, root: impl Into<PathBuf>) -> Self {
        self.telemetry_sysroot = root.into();
        self
    }

    /// Overrides target paths used by `NodeService.ResetNode` (tests/custom deployments).
    #[must_use]
    pub fn with_reset_config(mut self, cfg: ResetConfig) -> Self {
        self.reset_config = cfg;
        self
    }

    /// Overrides the persistent state directory root used for `node-config.json` and `policy-bundle.json`.
    #[must_use]
    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = state_dir.into();
        self
    }

    /// Configures Ed25519 trust anchors required by `InstallPolicyBundle` and `ApplyNodeConfig` policy updates.
    #[must_use]
    pub fn with_policy_trust_anchors(
        mut self,
        anchors: crate::node_config::PolicyTrustAnchors,
    ) -> Self {
        self.policy_trust_anchors = anchors;
        self
    }

    /// Returns a handle to the currently active default-deny Cedar [`PolicyEvaluator`],
    /// lazily reverting expired dynamic policy bundles to the baseline evaluator while
    /// preserving the monotonic revision floor.
    #[must_use]
    pub fn active_evaluator(&self) -> Arc<PolicyEvaluator> {
        self.active_evaluator_at(ibitus_cotis_rt::now_unix_ms())
    }

    /// Returns the active [`PolicyEvaluator`] evaluated at `now_ms`, reverting expired dynamic
    /// policy bundles to `baseline_evaluator` while preserving `active_policy_revision`.
    #[must_use]
    pub(crate) fn active_evaluator_at(&self, now_ms: u64) -> Arc<PolicyEvaluator> {
        let expires_ms = self.active_policy_expires_unix_ms.load(Ordering::SeqCst);
        if expires_ms != 0 && now_ms >= expires_ms {
            let mut guard = match self.evaluator.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let current_expires = self.active_policy_expires_unix_ms.load(Ordering::SeqCst);
            if current_expires != 0 && now_ms >= current_expires {
                *guard = Arc::clone(&self.baseline_evaluator);
                self.active_policy_expires_unix_ms
                    .store(0, Ordering::SeqCst);
                let rev = self.active_policy_revision.load(Ordering::SeqCst);
                tracing::info!(
                    revision = rev,
                    expired_unix_ms = current_expires,
                    now_unix_ms = now_ms,
                    "active dynamic Cedar policy bundle expired; reverted to baseline evaluator while preserving revision floor"
                );
            }
            return Arc::clone(&guard);
        }
        match self.evaluator.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Synchronizes `active_policy_revision` from `<state_dir>/oquenad/policy-revision.json`.
    pub fn sync_policy_revision_floor(&self) -> Result<u64, String> {
        crate::node_config::sync_policy_revision_floor_for_state(self)
    }

    /// Reloads `<state_dir>/oquenad/policy-bundle.json` if present and valid under `policy_trust_anchors`.
    pub fn reload_persisted_policy_bundle(&self) -> Result<bool, String> {
        crate::node_config::reload_persisted_policy_bundle_for_state(self)
    }

    /// Replays and compensates any incomplete `tecus` gateway sagas persisted before a crash.
    pub fn recover_incomplete_sagas(&self) -> Result<tecus::RecoveryReport, tecus::SagaError> {
        struct BootConfirmRecoveryStep<'a> {
            boot_confirmed: &'a AtomicBool,
        }
        impl SagaStep<()> for BootConfirmRecoveryStep<'_> {
            fn name(&self) -> &'static str {
                "mark_slot_boot_confirmed"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                if let Some(prev) = persisted_context
                    .and_then(|v| v.get("previous"))
                    .and_then(serde_json::Value::as_bool)
                {
                    self.boot_confirmed.store(prev, Ordering::SeqCst);
                }
                Ok(())
            }
        }

        let s_confirm = BootConfirmRecoveryStep {
            boot_confirmed: &self.boot_confirmed,
        };
        let s_reboot = LifecycleIntentStep {
            name: "record_reboot_intent",
        };
        let s_shutdown = LifecycleIntentStep {
            name: "record_shutdown_intent",
        };
        let s_sysctls = crate::node_config::SysctlRecoveryStep {
            sysroot: &self.telemetry_sysroot,
        };
        let s_ifaces = crate::node_config::BackendStepRecovery {
            step_name: "reconcile_interfaces",
        };
        let s_wg = crate::node_config::BackendStepRecovery {
            step_name: "reconcile_wireguard_peers",
        };
        let s_vols = crate::node_config::BackendStepRecovery {
            step_name: "reconcile_volumes",
        };
        let s_policy = crate::node_config::PolicyBundleRecoveryStep { state: self };
        let s_persist = crate::node_config::PersistNodeConfigRecoveryStep {
            state_dir: &self.state_dir,
        };
        let mut registry: std::collections::HashMap<&str, &dyn SagaStep<()>> =
            std::collections::HashMap::new();
        registry.insert(s_confirm.name(), &s_confirm);
        registry.insert(s_reboot.name(), &s_reboot);
        registry.insert(s_shutdown.name(), &s_shutdown);
        registry.insert(s_sysctls.name(), &s_sysctls);
        registry.insert(s_ifaces.name(), &s_ifaces);
        registry.insert(s_wg.name(), &s_wg);
        registry.insert(s_vols.name(), &s_vols);
        registry.insert(s_policy.name(), &s_policy);
        registry.insert(s_persist.name(), &s_persist);
        let mut ctx = ();
        self.saga_runner
            .recover_incomplete_report(&registry, &mut ctx)
    }

    fn with_telemetry_mode(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        saga_runner: SagaRunner,
        telemetry_mode: TelemetryMode,
        backends: BackendEndpoints,
    ) -> Result<Self, quatiara::policy::PolicyError> {
        let trust_domain = trust_domain.into();
        let baseline_evaluator = Arc::new(PolicyEvaluator::for_trust_domain(&trust_domain)?);
        let evaluator = Arc::new(RwLock::new(Arc::clone(&baseline_evaluator)));
        let system_cotes = ["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"]
            .into_iter()
            .map(|name| SystemCotisStatus {
                name: name.to_owned(),
                running: matches!(name, "oquenad"),
                pid: if name == "oquenad" {
                    std::process::id()
                } else {
                    0
                },
                restart_count: 0,
                memory_current_bytes: 0,
                health: Some(HealthStatus {
                    state: HealthState::Healthy as i32,
                    message: "initialized".to_owned(),
                }),
            })
            .collect();

        Ok(Self {
            node_id: node_id.into(),
            trust_domain,
            os_version: env!("CARGO_PKG_VERSION").to_owned(),
            active_slot: SlotId::A,
            boot_confirmed: AtomicBool::new(false),
            saga_runner,
            baseline_evaluator,
            evaluator,
            state_dir: PathBuf::from(crate::reset::DEFAULT_STATE_DIR),
            policy_trust_anchors: crate::node_config::PolicyTrustAnchors::default(),
            active_policy_revision: AtomicU64::new(0),
            active_policy_expires_unix_ms: AtomicU64::new(0),
            config_mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            started_at: Instant::now(),
            system_cotes,
            telemetry_mode,
            telemetry_sysroot: PathBuf::from("/"),
            backends,
            backend_pool: Arc::new(BackendPool::new()),
            reset_config: ResetConfig::default(),
        })
    }

    async fn telemetry_async(&self) -> RuntimeTelemetry {
        match self.telemetry_mode {
            #[cfg(any(test, feature = "synthetic-telemetry"))]
            TelemetryMode::Synthetic => RuntimeTelemetry::synthetic_default(),
            TelemetryMode::Live => {
                let root = self.telemetry_sysroot.clone();
                match tokio::task::spawn_blocking(move || {
                    RuntimeTelemetry::probe_from_sysroot(&root)
                })
                .await
                {
                    Ok(t) => t,
                    Err(err) => {
                        tracing::error!(error = %err, "live telemetry probe task failed; failing closed");
                        RuntimeTelemetry {
                            kernel_release: std::env::consts::OS.to_owned(),
                            secure_boot_enabled: false,
                            tpm_ready: false,
                            dm_verity_enforced: false,
                            ipisd_rss_bytes: 0,
                            watchdog_healthy: false,
                            watchdog_last_pet_unix_ms: 0,
                        }
                    }
                }
            }
        }
    }

    fn node_target(&self) -> TargetResource {
        TargetResource::node(&self.node_id, &self.trust_domain)
    }

    pub(crate) fn authorize_node(
        &self,
        ext: &tonic::Extensions,
        action: Action,
    ) -> Result<crate::tls::PeerIdentity, Status> {
        let evaluator = self.active_evaluator();
        authorize_request_with_context(
            &evaluator,
            ext,
            action,
            &self.node_target(),
            RequestContext::none(),
            self.backends.audit_log.as_deref(),
        )
    }
}

/// Probes `<sysroot>/sys/fs/cgroup/system/<name>/{cgroup.procs,memory.current}` for the six
/// canonical System Cotes plus any additional supervised System Cotis cgroups (e.g. `ntp-daemon`).
#[must_use]
pub fn probe_system_cotes_from_sysroot(root: &Path) -> Vec<SystemCotisStatus> {
    let mut names: Vec<String> = ["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let system_cg_root = root.join("sys/fs/cgroup/system");
    if let Ok(entries) = fs::read_dir(&system_cg_root) {
        let mut extras: Vec<String> = entries
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
            })
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                    })
                    && !names.contains(name)
            })
            .take(64)
            .collect();
        extras.sort();
        names.extend(extras);
    }

    names
        .into_iter()
        .map(|name| {
            let cg_dir = system_cg_root.join(&name);
            let pid = fs::read_to_string(cg_dir.join("cgroup.procs"))
                .ok()
                .and_then(|s| {
                    s.lines()
                        .filter_map(|line| line.trim().parse::<u32>().ok())
                        .find(|p| *p > 0)
                })
                .or_else(|| (name == "oquenad").then(std::process::id))
                .unwrap_or(0);
            let memory_current_bytes = fs::read_to_string(cg_dir.join("memory.current"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let running = pid > 0;
            SystemCotisStatus {
                name,
                running,
                pid,
                restart_count: 0,
                memory_current_bytes,
                health: Some(HealthStatus {
                    state: if running {
                        HealthState::Healthy as i32
                    } else {
                        HealthState::Unhealthy as i32
                    },
                    message: if running {
                        "running".to_owned()
                    } else {
                        "stopped".to_owned()
                    },
                }),
            }
        })
        .collect()
}

/// gRPC implementation of `ibitus.v0.NodeService`.
#[derive(Clone)]
pub struct OquenadNodeService {
    state: Arc<NodeState>,
}

impl OquenadNodeService {
    /// Creates a new `OquenadNodeService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn record_power_transition(
        &self,
        saga_name: &'static str,
        step_name: &'static str,
        power_cmd: &'static str,
    ) -> Result<String, Status> {
        if !self.state.backends.allow_host_reboot {
            return Err(Status::failed_precondition(
                "host reboot/shutdown is disabled (--allow-host-reboot=false)",
            ));
        }

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = LifecycleIntentStep { name: step_name };
                let mut ctx = ();
                runner.execute(saga_name, &[&step], &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(saga = %saga_name, error = %err, "failed recording power transition saga");
                Status::internal("failed recording host power transition")
            })?;
        schedule_host_power_request(&self.state.backends, power_cmd);
        Ok(outcome.saga_id.to_string())
    }
}

struct LifecycleIntentStep {
    name: &'static str,
}

impl SagaStep<()> for LifecycleIntentStep {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn context_json(&self, _ctx: &()) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "step": self.name }))
    }
}

#[tonic::async_trait]
impl NodeService for OquenadNodeService {
    async fn get_node_info(
        &self,
        request: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let telemetry = self.state.telemetry_async().await;
        let active_slot = if self.state.backends.pisasud.is_some()
            && let Ok(ch) = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")
        {
            match tokio::time::timeout(
                Duration::from_millis(500),
                PisasuServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .get_slot_status(GetSlotStatusRequest {}),
            )
            .await
            {
                Ok(Ok(resp)) => resp.into_inner().active_slot,
                _ => self.state.active_slot as i32,
            }
        } else {
            self.state.active_slot as i32
        };

        Ok(Response::new(GetNodeInfoResponse {
            node_id: self.state.node_id.clone(),
            trust_domain: self.state.trust_domain.clone(),
            architecture: std::env::consts::ARCH.to_owned(),
            kernel_release: telemetry.kernel_release,
            os_version: self.state.os_version.clone(),
            active_slot,
            uptime_seconds: self.state.started_at.elapsed().as_secs(),
            secure_boot_enabled: telemetry.secure_boot_enabled,
            tpm_ready: telemetry.tpm_ready,
        }))
    }

    async fn get_health(
        &self,
        request: Request<GetHealthRequest>,
    ) -> Result<Response<GetHealthResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let telemetry = self.state.telemetry_async().await;
        let clock_synchronized = if self.state.backends.arond.is_some() {
            match self
                .state
                .backend_pool
                .channel(&self.state.backends.arond, "arond")
            {
                Ok(ch) => match tokio::time::timeout(
                    Duration::from_millis(500),
                    AronServiceClient::new(ch)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .get_clock_readiness(GetClockReadinessRequest {}),
                )
                .await
                {
                    Ok(Ok(r)) => r.into_inner().synchronized,
                    _ => false,
                },
                _ => false,
            }
        } else {
            // Fail closed when arond clock attestation backend is unavailable.
            false
        };

        let (overall_state, overall_msg) = match (clock_synchronized, telemetry.dm_verity_enforced)
        {
            (true, true) => (HealthState::Healthy, "node control plane operational"),
            (false, false) => (
                HealthState::Unhealthy,
                "clock unsynchronized and dm-verity unverified",
            ),
            (false, true) => (HealthState::Degraded, "clock synchronization unhealthy"),
            (true, false) => (
                HealthState::Degraded,
                "root dm-verity integrity not enforced",
            ),
        };

        Ok(Response::new(GetHealthResponse {
            overall: Some(HealthStatus {
                state: overall_state as i32,
                message: overall_msg.to_owned(),
            }),
            clock_synchronized,
            dm_verity_enforced: telemetry.dm_verity_enforced,
            ipisd_rss_bytes: telemetry.ipisd_rss_bytes,
            watchdog_healthy: telemetry.watchdog_healthy,
            watchdog_last_pet_unix_ms: telemetry.watchdog_last_pet_unix_ms,
        }))
    }

    async fn list_system_cotes(
        &self,
        request: Request<ListSystemCotesRequest>,
    ) -> Result<Response<ListSystemCotesResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let system_cotes = match self.state.telemetry_mode {
            #[cfg(any(test, feature = "synthetic-telemetry"))]
            TelemetryMode::Synthetic => self.state.system_cotes.clone(),
            TelemetryMode::Live => {
                let root = self.state.telemetry_sysroot.clone();
                tokio::task::spawn_blocking(move || probe_system_cotes_from_sysroot(&root))
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "system cotis probe task failed");
                        Status::internal("failed probing system cotes")
                    })?
            }
        };

        Ok(Response::new(ListSystemCotesResponse { system_cotes }))
    }

    async fn reboot(
        &self,
        request: Request<RebootRequest>,
    ) -> Result<Response<RebootResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeAdmin)?;

        let saga_id = self
            .record_power_transition("node_reboot", "record_reboot_intent", "reboot")
            .await?;

        Ok(Response::new(RebootResponse {
            accepted: true,
            saga_id,
        }))
    }

    async fn shutdown(
        &self,
        request: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeAdmin)?;

        let saga_id = self
            .record_power_transition("node_shutdown", "record_shutdown_intent", "poweroff")
            .await?;

        Ok(Response::new(ShutdownResponse {
            accepted: true,
            saga_id,
        }))
    }

    async fn get_day0_seed_status(
        &self,
        request: Request<GetDay0SeedStatusRequest>,
    ) -> Result<Response<GetDay0SeedStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;
        let root = self.state.telemetry_sysroot.clone();
        let resp = tokio::task::spawn_blocking(move || read_day0_seed_status_from_sysroot(&root))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "day-0 status read task failed");
                Status::internal("failed reading day-0 seed status")
            })?;
        Ok(Response::new(resp))
    }

    async fn diff_node_config(
        &self,
        request: Request<DiffNodeConfigRequest>,
    ) -> Result<Response<DiffNodeConfigResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;
        if let Some(desired) = request.get_ref().desired.as_ref() {
            if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::PisanRead)?;
            }
            if !desired.volumes.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::StorageRead)?;
            }
        }
        let (_meta, ext, req) = request.into_parts();
        let resp = crate::node_config::diff_node_config(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn apply_node_config(
        &self,
        request: Request<ApplyNodeConfigRequest>,
    ) -> Result<Response<ApplyNodeConfigResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeConfigApply)?;
        if let Some(desired) = request.get_ref().desired.as_ref() {
            if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::PisanManage)?;
            }
            if !desired.volumes.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::StorageManage)?;
            }
            if desired.policy_bundle.is_some() {
                self.state
                    .authorize_node(request.extensions(), Action::PolicyBundleInstall)?;
            }
        }
        let (meta, ext, req) = request.into_parts();
        let _ = meta;
        let resp = crate::node_config::apply_node_config(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn install_policy_bundle(
        &self,
        request: Request<InstallPolicyBundleRequest>,
    ) -> Result<Response<InstallPolicyBundleResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PolicyBundleInstall)?;
        let (meta, ext, req) = request.into_parts();
        let _ = meta;
        let resp = crate::node_config::install_policy_bundle(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn reset_node(
        &self,
        request: Request<ResetNodeRequest>,
    ) -> Result<Response<ResetNodeResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeReset)?;
        let req = request.into_inner();
        if !req.wipe_state_partition && !req.clear_tpm_seal && !req.reboot_to_maintenance {
            return Err(Status::invalid_argument(
                "ResetNode requires at least one of wipe_state_partition, clear_tpm_seal, or reboot_to_maintenance",
            ));
        }
        validate_reset_confirmation(&self.state.node_id, &req.confirmation_token)
            .map_err(Status::invalid_argument)?;
        if !self.state.backends.allow_host_reboot {
            return Err(Status::failed_precondition(
                "host reset/reboot is disabled (--allow-host-reboot=false)",
            ));
        }

        let cfg = self.state.reset_config.clone();
        let reason = req.reason;
        let wipe_state = req.wipe_state_partition;
        let clear_tpm = req.clear_tpm_seal;
        let maintenance = req.reboot_to_maintenance;
        if wipe_state
            && cfg.luks_device.is_none()
            && state_partition_requires_luks_device(
                &cfg.state_dir,
                Path::new("/proc/self/mountinfo"),
                Path::new("/sys/block"),
            )
        {
            return Err(Status::failed_precondition(
                "encrypted state partition requires --luks-device for factory reset",
            ));
        }

        if let Some(reset_path) = self.state.backends.reset_request_path.clone() {
            let reason_intent = reason.clone();
            let outcome = self
                .state
                .saga_runner
                .execute_blocking(move |runner| {
                    let s_intent = ResetIntentStep {
                        wipe_state,
                        clear_tpm,
                        maintenance,
                        reason: reason_intent,
                    };
                    let mut ctx = ResetSagaContext::default();
                    runner.execute("node_factory_reset", &[&s_intent], &mut ctx)
                })
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "failed recording delegated reset intent saga");
                    Status::internal("failed executing factory reset")
                })?;
            if let Some(cause) = outcome.failure_cause {
                return Err(Status::failed_precondition(cause));
            }
            let payload = serde_json::json!({
                "schema_version": 1,
                "saga_id": outcome.saga_id.to_string(),
                "wipe_state_partition": wipe_state,
                "clear_tpm_seal": clear_tpm,
                "reboot_to_maintenance": maintenance,
                "reason": reason,
            });
            let encoded = serde_json::to_vec(&payload)
                .map_err(|_| Status::internal("failed serializing reset request"))?;
            schedule_privileged_reset_request(reset_path, encoded);
            return Ok(Response::new(ResetNodeResponse {
                accepted: true,
                saga_id: outcome.saga_id.to_string(),
            }));
        }

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let s_intent = ResetIntentStep {
                    wipe_state,
                    clear_tpm,
                    maintenance,
                    reason: reason.clone(),
                };
                let s_maint = WriteMaintenanceModeStep {
                    cfg: cfg.clone(),
                    reason,
                };
                let s_tpm = ClearTpmSealStep { cfg: cfg.clone() };
                let s_wipe = CryptoEraseStateStep { cfg };
                let mut steps: Vec<&dyn SagaStep<ResetSagaContext>> = vec![&s_intent];
                if maintenance {
                    steps.push(&s_maint);
                }
                if clear_tpm {
                    steps.push(&s_tpm);
                }
                if wipe_state {
                    steps.push(&s_wipe);
                }
                let mut ctx = ResetSagaContext::default();
                runner.execute("node_factory_reset", &steps, &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "failed executing node_factory_reset saga");
                Status::internal("failed executing factory reset")
            })?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }

        let power_cmd = if maintenance {
            "reboot-maintenance"
        } else {
            "poweroff"
        };
        schedule_host_power_request(&self.state.backends, power_cmd);

        Ok(Response::new(ResetNodeResponse {
            accepted: true,
            saga_id: outcome.saga_id.to_string(),
        }))
    }
}

#[derive(Default)]
struct ResetSagaContext {
    marker_written: bool,
    destructive_started: bool,
}

struct ResetIntentStep {
    wipe_state: bool,
    clear_tpm: bool,
    maintenance: bool,
    reason: String,
}

impl SagaStep<ResetSagaContext> for ResetIntentStep {
    fn name(&self) -> &'static str {
        "record_reset_intent"
    }
    fn execute(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
    fn context_json(&self, _ctx: &ResetSagaContext) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "wipe_state_partition": self.wipe_state,
            "clear_tpm_seal": self.clear_tpm,
            "reboot_to_maintenance": self.maintenance,
            "reason": self.reason,
        }))
    }
}

struct ClearTpmSealStep {
    cfg: ResetConfig,
}

impl SagaStep<ResetSagaContext> for ClearTpmSealStep {
    fn name(&self) -> &'static str {
        "clear_tpm_seal"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        ctx.destructive_started = true;
        let mut errors = Vec::new();
        if let Err(err) =
            clear_tpm_seal_artifacts(&self.cfg.tpm_sealed_blob_path, &self.cfg.state_dir)
        {
            errors.push(err);
        }
        if let Err(err) = clear_tpm_device_if_configured(self.cfg.tpm_device.as_deref()) {
            errors.push(err);
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
}

struct CryptoEraseStateStep {
    cfg: ResetConfig,
}

impl SagaStep<ResetSagaContext> for CryptoEraseStateStep {
    fn name(&self) -> &'static str {
        "crypto_erase_state"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        ctx.destructive_started = true;
        if let Some(ref luks_dev) = self.cfg.luks_device
            && !crypto_erase_luks2_header(luks_dev)?
        {
            return Err(format!(
                "configured LUKS2 device '{}' does not exist",
                luks_dev.display()
            ));
        }
        let _ = wipe_state_directory(&self.cfg.state_dir)?;
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
}

struct WriteMaintenanceModeStep {
    cfg: ResetConfig,
    reason: String,
}

impl SagaStep<ResetSagaContext> for WriteMaintenanceModeStep {
    fn name(&self) -> &'static str {
        "write_maintenance_mode"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        write_maintenance_marker(&self.cfg.maintenance_marker_path, &self.reason)?;
        ctx.marker_written = true;
        Ok(())
    }
    fn compensate(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        if ctx.marker_written && !ctx.destructive_started {
            let _ = fs::remove_file(&self.cfg.maintenance_marker_path);
        }
        Ok(())
    }
}

fn schedule_host_power_request(backends: &BackendEndpoints, cmd: &'static str) {
    if !backends.allow_host_reboot {
        return;
    }
    let path = backends.power_request_path.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let write_res =
            tokio::task::spawn_blocking(move || write_power_request_atomic(&path, cmd)).await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(error = %err, cmd, "failed writing host power request"),
            Err(err) => tracing::error!(error = %err, cmd, "host power request task failed"),
        }
    });
}

fn schedule_privileged_reset_request(path: PathBuf, payload: Vec<u8>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let write_res = tokio::task::spawn_blocking(move || {
            let raw = std::str::from_utf8(&payload)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            write_power_request_atomic(&path, raw)
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(error = %err, "failed writing delegated reset request");
            }
            Err(err) => tracing::error!(error = %err, "delegated reset request task failed"),
        }
    });
}

fn write_power_request_atomic(path: &Path, cmd: &str) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }
    let seq = POWER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".power.request.tmp.{}.{}", std::process::id(), seq);
    let tmp = match parent {
        Some(dir) => dir.join(tmp_name),
        None => Path::new(&tmp_name).to_path_buf(),
    };

    let write_and_rename = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(format!("{cmd}\n").as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();

    if write_and_rename.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_and_rename
}

/// gRPC implementation of `ibitus.v0.PisasuService` backed by `tecus::SagaRunner`.
#[derive(Clone)]
pub struct OquenadPisasuService {
    state: Arc<NodeState>,
}

impl OquenadPisasuService {
    /// Creates a new `OquenadPisasuService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }
}

struct MarkBootConfirmedStep {
    state: Arc<NodeState>,
    previous: bool,
}

impl SagaStep<()> for MarkBootConfirmedStep {
    fn name(&self) -> &'static str {
        "mark_slot_boot_confirmed"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        self.state.boot_confirmed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        self.state
            .boot_confirmed
            .store(self.previous, Ordering::SeqCst);
        Ok(())
    }

    fn context_json(&self, _ctx: &()) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "previous": self.previous }))
    }
}

#[tonic::async_trait]
impl PisasuService for OquenadPisasuService {
    async fn get_slot_status(
        &self,
        request: Request<GetSlotStatusRequest>,
    ) -> Result<Response<GetSlotStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;

        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .get_slot_status(request.into_inner())
                .await;
        }

        let confirmed = self.state.boot_confirmed.load(Ordering::SeqCst);
        Ok(Response::new(GetSlotStatusResponse {
            active_slot: self.state.active_slot as i32,
            boot_confirmed: confirmed,
            slots: vec![
                SlotMetadata {
                    slot: SlotId::A as i32,
                    active: true,
                    bootable: true,
                    os_version: self.state.os_version.clone(),
                    verity_root_hash: "pending-monangar-manifest".to_owned(),
                    boot_attempts_remaining: if confirmed { 3 } else { 2 },
                },
                SlotMetadata {
                    slot: SlotId::B as i32,
                    active: false,
                    bootable: false,
                    os_version: String::new(),
                    verity_root_hash: String::new(),
                    boot_attempts_remaining: 0,
                },
            ],
        }))
    }

    async fn stage_update(
        &self,
        request: Request<StageUpdateRequest>,
    ) -> Result<Response<StageUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        let req = request.into_inner();
        let target = req.tuf_target.trim();
        if target.is_empty()
            || target.len() > 2_048
            || req.tuf_target != target
            || target
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Status::invalid_argument(
                "tuf_target must be a non-empty URI/target without whitespace or control chars (<= 2048 B)",
            ));
        }
        if !req.expected_verity_root_hash.is_empty() {
            quatiara::validation::validate_sha256_hex(&req.expected_verity_root_hash)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .stage_update(req)
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn commit_update(
        &self,
        request: Request<CommitUpdateRequest>,
    ) -> Result<Response<CommitUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if request.get_ref().reboot_immediately {
            self.state
                .authorize_node(request.extensions(), Action::NodeAdmin)?;
            if !self.state.backends.allow_host_reboot {
                return Err(Status::failed_precondition(
                    "host reboot via CommitUpdate is disabled (--allow-host-reboot=false)",
                ));
            }
        }
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .commit_update(request.into_inner())
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn rollback_update(
        &self,
        request: Request<RollbackUpdateRequest>,
    ) -> Result<Response<RollbackUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .rollback_update(request.into_inner())
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn confirm_boot_health(
        &self,
        request: Request<ConfirmBootHealthRequest>,
    ) -> Result<Response<ConfirmBootHealthResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .confirm_boot_health(request.into_inner())
                .await;
        }

        let previous = self.state.boot_confirmed.load(Ordering::SeqCst);
        let node_state = Arc::clone(&self.state);

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = MarkBootConfirmedStep {
                    state: node_state,
                    previous,
                };
                let mut ctx = ();
                runner.execute("confirm_boot_health", &[&step], &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "confirm_boot_health saga failed");
                Status::internal("failed recording boot health confirmation")
            })?;

        Ok(Response::new(ConfirmBootHealthResponse {
            confirmed_slot: self.state.active_slot as i32,
            saga_id: outcome.saga_id.to_string(),
            confirmed: true,
        }))
    }

    async fn get_saga_status(
        &self,
        request: Request<GetSagaStatusRequest>,
    ) -> Result<Response<GetSagaStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;
        let can_read_all_sagas = crate::auth::authorize_request(
            &self.state.active_evaluator(),
            request.extensions(),
            Action::NodeAdmin,
            &TargetResource::node(&self.state.node_id, &self.state.trust_domain),
        )
        .is_ok();
        let req = request.into_inner();
        let saga_id = tecus::SagaId::from_string(req.saga_id.clone());
        if let Some(record) = self
            .state
            .saga_runner
            .get_record_async(saga_id.clone())
            .await
            .map_err(|err| {
                tracing::error!(saga_id = %saga_id, error = %err, "saga lookup failed");
                Status::internal("failed querying saga status")
            })?
        {
            let is_pisasu_op = matches!(
                record.saga_name.as_str(),
                "confirm_boot_health" | "stage_update" | "commit_update" | "rollback_update"
            );
            if !is_pisasu_op && !can_read_all_sagas {
                return Err(Status::not_found(format!("unknown saga_id '{saga_id}'")));
            }
            let last_error = match record.last_error {
                Some(err) if can_read_all_sagas => err,
                Some(_) => "saga failed".to_owned(),
                None => String::new(),
            };
            return Ok(Response::new(GetSagaStatusResponse {
                saga_id: record.saga_id.to_string(),
                state: record.state.to_string(),
                completed_steps: record.completed_steps,
                last_error,
            }));
        }

        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .get_saga_status(req)
                .await;
        }

        Err(Status::not_found(format!("unknown saga_id '{saga_id}'")))
    }

    async fn list_sysexts(
        &self,
        request: Request<ListSysextsRequest>,
    ) -> Result<Response<ListSysextsResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .list_sysexts(request.into_inner())
            .await
    }

    async fn mount_sysext(
        &self,
        request: Request<MountSysextRequest>,
    ) -> Result<Response<MountSysextResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuSysextManage)?;
        let req = request.into_inner();
        if req.name.is_empty()
            || req.name.len() > 64
            || req.name.contains("..")
            || !req
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Status::invalid_argument(
                "sysext name must be 1..=64 ASCII [A-Za-z0-9._-] without '..'",
            ));
        }
        if !req.image_path.starts_with('/')
            || req.image_path.len() > 1_024
            || req.image_path.contains("..")
            || req.image_path.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Status::invalid_argument(
                "sysext image_path must be an absolute path <= 1024 B without '..' or control chars",
            ));
        }
        quatiara::validation::validate_sha256_hex(&req.expected_verity_root_hash)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .mount_sysext(req)
            .await
    }

    async fn unmount_sysext(
        &self,
        request: Request<UnmountSysextRequest>,
    ) -> Result<Response<UnmountSysextResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuSysextManage)?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .unmount_sysext(request.into_inner())
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_proc_mounts_for_ro_erofs_dm_verity_root() {
        let valid = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
/dev/dm-0 / erofs ro,relatime,user_xattr,acl 0 0\n\
tmpfs /run tmpfs rw,nosuid,nodev,mode=0755 0 0\n";
        assert!(parse_proc_mounts_dm_verity(valid));

        // Each failure case flips exactly one required condition.
        assert!(!parse_proc_mounts_dm_verity(
            "/dev/vda2 / erofs ro,relatime 0 0\n"
        ));
        assert!(!parse_proc_mounts_dm_verity(
            "/dev/dm-0 /mnt erofs ro,relatime 0 0\n"
        ));
        assert!(!parse_proc_mounts_dm_verity(
            "/dev/dm-0 / ext4 ro,relatime 0 0\n"
        ));
        assert!(!parse_proc_mounts_dm_verity(
            "/dev/dm-0 / erofs rw,relatime 0 0\n"
        ));
        assert!(!parse_proc_mounts_dm_verity("incomplete-line\n"));
    }

    #[test]
    fn parses_proc_status_vm_rss_bytes() {
        let valid = "Name:\tipisd\nVmPeak:\t   4096 kB\nVmRSS:\t   1536 kB\nThreads:\t1\n";
        assert_eq!(parse_proc_status_vm_rss_bytes(valid), Some(1536 * 1024));
        assert_eq!(
            parse_proc_status_vm_rss_bytes("Name:\tipisd\nThreads:\t1\n"),
            None
        );
        assert_eq!(
            parse_proc_status_vm_rss_bytes("VmRSS:\tnotanumber kB\n"),
            None
        );
        assert_eq!(parse_proc_status_vm_rss_bytes("VmRSS:\t1024 MB\n"), None);
        assert_eq!(
            parse_proc_status_vm_rss_bytes("VmRSS:\t18446744073709551615 kB\n"),
            None
        );
    }

    #[test]
    fn probes_synthetic_sysroot_and_live_host_safely() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        fs::write(root.join("proc/sys/kernel/osrelease"), "6.12.121-ibitus\n").unwrap();
        fs::write(
            root.join("proc/mounts"),
            "/dev/dm-0 / erofs ro,relatime 0 0\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("proc/1")).unwrap();
        fs::write(
            root.join("proc/1/status"),
            "Name:\tipisd\nVmRSS:\t2048 kB\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("dev")).unwrap();
        fs::write(root.join("dev/tpmrm0"), "").unwrap();
        fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
        fs::write(
            root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            [0x06, 0x00, 0x00, 0x00, 0x01],
        )
        .unwrap();

        fs::create_dir_all(root.join("sys/block/dm-0/dm")).unwrap();
        fs::write(root.join("sys/block/dm-0/ro"), "1\n").unwrap();
        fs::write(root.join("sys/block/dm-0/dm/uuid"), "CRYPT-VERITY-boot\n").unwrap();
        let probed = RuntimeTelemetry::probe_from_sysroot(root);
        assert_eq!(probed.kernel_release, "6.12.121-ibitus");
        assert!(probed.tpm_ready);
        assert!(probed.secure_boot_enabled);
        assert!(probed.dm_verity_enforced);
        assert_eq!(probed.ipisd_rss_bytes, 2048 * 1024);

        // Symlink or directory at dev/tpmrm0 must be rejected.
        fs::remove_file(root.join("dev/tpmrm0")).unwrap();
        fs::create_dir_all(root.join("dev/tpmrm0")).unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).tpm_ready);
        fs::remove_dir(root.join("dev/tpmrm0")).unwrap();
        symlink(root.join("proc/1/status"), root.join("dev/tpmrm0")).unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).tpm_ready);

        // Fallback to cgroup memory.current when /proc/1/status lacks VmRSS, and SecureBoot=0.
        fs::write(root.join("proc/1/status"), "Name:\tipisd\n").unwrap();
        fs::create_dir_all(root.join("sys/fs/cgroup/init.scope")).unwrap();
        fs::write(
            root.join("sys/fs/cgroup/init.scope/memory.current"),
            "3145728\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            [0x06, 0x00, 0x00, 0x00, 0x00],
        )
        .unwrap();
        let fallback = RuntimeTelemetry::probe_from_sysroot(root);
        assert_eq!(fallback.ipisd_rss_bytes, 3_145_728);
        assert!(!fallback.secure_boot_enabled);

        // Default NodeState::new must fail closed to TelemetryMode::Live.
        let store = Arc::new(tecus::InMemorySagaStore::new());
        let state = NodeState::new("live-node", "ibitus.internal", SagaRunner::new(store))
            .expect("builds default live NodeState");
        assert_eq!(state.telemetry_mode, TelemetryMode::Live);
    }

    #[test]
    fn parses_mountinfo_and_sysfs_dm_verity_for_initramfs_free_root_boot() {
        let valid = "26 1 254:0 / / ro,relatime shared:1 - erofs /dev/root ro\n";
        assert_eq!(
            parse_mountinfo_root_erofs_dev(valid),
            Some("254:0".to_owned())
        );

        // Single-condition negative checks.
        assert_eq!(
            parse_mountinfo_root_erofs_dev("26 1 254:0 / /boot ro,relatime - erofs /dev/vda1 ro\n"),
            None
        );
        assert_eq!(
            parse_mountinfo_root_erofs_dev("26 1 254:0 / / rw,relatime - erofs /dev/root rw\n"),
            None
        );
        assert_eq!(
            parse_mountinfo_root_erofs_dev("26 1 254:0 / / ro,relatime - ext4 /dev/root ro\n"),
            None
        );
        assert_eq!(
            parse_mountinfo_root_erofs_dev("26 1 254:0 / / ro,relatime erofs /dev/root ro\n"),
            None
        );
        assert_eq!(
            parse_mountinfo_root_erofs_dev("26 1 - erofs /dev/root ro\n"),
            None
        );

        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("proc/self")).unwrap();
        fs::write(
            root.join("proc/mounts"),
            "/dev/root / erofs ro,relatime 0 0\n",
        )
        .unwrap();
        fs::write(root.join("proc/self/mountinfo"), valid).unwrap();

        // Non-dm block device must not satisfy dm-verity check.
        fs::create_dir_all(root.join("sys/block/loop0/dm")).unwrap();
        fs::write(root.join("sys/block/loop0/dev"), "254:0\n").unwrap();
        fs::write(root.join("sys/block/loop0/ro"), "1\n").unwrap();
        fs::write(root.join("sys/block/loop0/dm/name"), "verity-root\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

        // Matching dm-0 with ro=1 and exact verity-root (empty dm/uuid from dm-mod.create) succeeds.
        let dm0 = root.join("sys/block/dm-0");
        fs::create_dir_all(dm0.join("dm")).unwrap();
        fs::write(dm0.join("dev"), "254:0\n").unwrap();
        fs::write(dm0.join("ro"), "1\n").unwrap();
        fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
        assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

        // Arbitrary dm/name containing "verity" must be rejected.
        fs::write(dm0.join("dm/name"), "fake-verity-disk\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

        // Recognized dm/uuid prefixes satisfy verification even with a custom dm/name.
        fs::write(dm0.join("dm/uuid"), "CRYPT-VERITY-1234\n").unwrap();
        assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        fs::write(dm0.join("dm/uuid"), "VERITY-5678\n").unwrap();
        assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

        // Restore exact verity-root and test remaining negative properties.
        fs::write(dm0.join("dm/uuid"), "").unwrap();
        fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
        fs::write(dm0.join("ro"), "0\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        fs::write(dm0.join("ro"), "1\n").unwrap();

        fs::write(dm0.join("dev"), "254:1\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        fs::write(dm0.join("dev"), "254:0\n").unwrap();

        fs::write(dm0.join("dm/name"), "crypt-root\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    }

    #[test]
    fn exercises_saga_steps_and_system_cotes_pids() {
        let intent = LifecycleIntentStep {
            name: "record_reboot_intent",
        };
        assert_eq!(intent.name(), "record_reboot_intent");
        intent.execute(&mut ()).unwrap();
        intent.compensate(&mut ()).unwrap();

        let store = Arc::new(tecus::InMemorySagaStore::new());
        let state = Arc::new(
            NodeState::new_synthetic("node-1", "ibitus.internal", SagaRunner::new(store)).unwrap(),
        );
        let mark_step = MarkBootConfirmedStep {
            state: Arc::clone(&state),
            previous: false,
        };
        assert_eq!(mark_step.name(), "mark_slot_boot_confirmed");
        mark_step.execute(&mut ()).unwrap();
        assert!(state.boot_confirmed.load(Ordering::SeqCst));
        mark_step.compensate(&mut ()).unwrap();
        assert!(!state.boot_confirmed.load(Ordering::SeqCst));
        let oq = state
            .system_cotes
            .iter()
            .find(|c| c.name == "oquenad")
            .unwrap();
        let ar = state
            .system_cotes
            .iter()
            .find(|c| c.name == "arond")
            .unwrap();
        assert_eq!(oq.pid, std::process::id());
        assert_eq!(ar.pid, 0);

        let dir = tempdir().unwrap();
        let cg = dir.path().join("sys/fs/cgroup/system/arond");
        fs::create_dir_all(&cg).unwrap();
        fs::write(cg.join("cgroup.procs"), "0\n4321\n").unwrap();
        fs::write(cg.join("memory.current"), "65536\n").unwrap();
        let cotes = probe_system_cotes_from_sysroot(dir.path());
        let probed_arond = cotes.iter().find(|c| c.name == "arond").unwrap();
        assert!(probed_arond.running);
        assert_eq!(probed_arond.pid, 4321);
        assert_eq!(probed_arond.memory_current_bytes, 65536);

        let ntp_cg = dir.path().join("sys/fs/cgroup/system/ntp-daemon");
        fs::create_dir_all(&ntp_cg).unwrap();
        fs::write(ntp_cg.join("cgroup.procs"), "5678\n").unwrap();
        fs::write(ntp_cg.join("memory.current"), "32768\n").unwrap();
        let cotes_with_ntp = probe_system_cotes_from_sysroot(dir.path());
        let probed_ntp = cotes_with_ntp
            .iter()
            .find(|c| c.name == "ntp-daemon")
            .unwrap();
        assert!(probed_ntp.running);
        assert_eq!(probed_ntp.pid, 5678);
        assert_eq!(probed_ntp.memory_current_bytes, 32768);

        let probed_oq = cotes.iter().find(|c| c.name == "oquenad").unwrap();
        assert!(probed_oq.running);
        assert_eq!(probed_oq.pid, std::process::id());

        let probed_pisasud = cotes.iter().find(|c| c.name == "pisasud").unwrap();
        assert!(!probed_pisasud.running);
        assert_eq!(probed_pisasud.pid, 0);
        assert_eq!(probed_pisasud.health.as_ref().unwrap().message, "stopped");
    }

    #[tokio::test]
    async fn schedules_host_power_request_into_nested_parent_dir() {
        let dir = tempdir().unwrap();
        let power_path = dir.path().join("nested/power/power.request");
        let backends = BackendEndpoints {
            allow_host_reboot: true,
            power_request_path: power_path.clone(),
            ..BackendEndpoints::default()
        };
        schedule_host_power_request(&backends, "reboot");
        for _ in 0..40 {
            if power_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(fs::read_to_string(&power_path).unwrap(), "reboot\n");
    }

    #[tokio::test]
    async fn delegated_reset_node_writes_reset_request_without_touching_local_state() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let sentinel = state_dir.join("keep-until-pid1.txt");
        fs::write(&sentinel, b"still-here").unwrap();
        let reset_req_path = dir.path().join("power/reset.request");

        let store = Arc::new(tecus::JsonlSagaStore::open(dir.path().join("wal.jsonl")).unwrap());
        let state = Arc::new(
            NodeState::with_backends(
                "node-del",
                "ibitus.internal",
                SagaRunner::new(store),
                TelemetryMode::Synthetic,
                BackendEndpoints {
                    allow_host_reboot: true,
                    power_request_path: dir.path().join("power/power.request"),
                    reset_request_path: Some(reset_req_path.clone()),
                    ..BackendEndpoints::empty()
                },
            )
            .unwrap()
            .with_reset_config(ResetConfig {
                state_dir,
                luks_device: None,
                tpm_sealed_blob_path: dir.path().join("missing.sealed"),
                maintenance_marker_path: dir.path().join("maint.mode"),
                tpm_device: None,
            }),
        );
        let svc = OquenadNodeService::new(state);
        let mut req = Request::new(ResetNodeRequest {
            confirmation_token: "RESET:node-del".to_owned(),
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: true,
            reason: "delegated-test".to_owned(),
        });
        req.extensions_mut()
            .insert(crate::tls::PeerIdentity::from_spiffe_id(
                quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/operator/ops")
                    .unwrap(),
            ));
        let resp = svc.reset_node(req).await.unwrap().into_inner();
        assert!(resp.accepted);
        for _ in 0..40 {
            if reset_req_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let body: serde_json::Value =
            serde_json::from_slice(&fs::read(&reset_req_path).unwrap()).unwrap();
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["saga_id"], resp.saga_id);
        assert_eq!(body["wipe_state_partition"], true);
        assert_eq!(body["clear_tpm_seal"], true);
        assert_eq!(body["reboot_to_maintenance"], true);
        assert!(
            sentinel.exists(),
            "oquenad must not wipe locally when delegated"
        );
    }

    #[test]
    fn recovers_incomplete_boot_confirm_saga_on_startup() {
        use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

        let store = Arc::new(tecus::InMemorySagaStore::new());
        let state = NodeState::new(
            "node-rec",
            "ibitus.internal",
            SagaRunner::new(store.clone()),
        )
        .unwrap();
        state.boot_confirmed.store(true, Ordering::SeqCst);

        let saga_id = SagaId::from_string("OQUENAD-CRASH-1");
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "confirm_boot_health".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "mark_slot_boot_confirmed".to_owned(),
                    context: Some(serde_json::json!({ "previous": false })),
                },
            ))
            .unwrap();

        let report = state.recover_incomplete_sagas().unwrap();
        assert_eq!(report.recovered, vec![saga_id]);
        assert!(report.failed.is_empty());
        assert!(!state.boot_confirmed.load(Ordering::SeqCst));
    }

    #[test]
    fn probes_watchdog_freshness_and_day0_seed_status_safely() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("run/ibitus")).unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        let wd_path = root.join("run/ibitus/watchdog-status.json");
        fs::write(
            &wd_path,
            serde_json::json!({
                "healthy": true,
                "last_pet_unix_ms": now_ms,
                "disarmed": false
            })
            .to_string(),
        )
        .unwrap();
        let probed = RuntimeTelemetry::probe_from_sysroot(root);
        assert!(probed.watchdog_healthy);
        assert_eq!(probed.watchdog_last_pet_unix_ms, now_ms);

        // Stale watchdog timestamp fails closed.
        fs::write(
            &wd_path,
            serde_json::json!({
                "healthy": true,
                "last_pet_unix_ms": now_ms.saturating_sub(MAX_WATCHDOG_STALENESS_MS + 1),
                "disarmed": false
            })
            .to_string(),
        )
        .unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).watchdog_healthy);

        // Day-0 seed status absent -> unspecified/false.
        let absent = read_day0_seed_status_from_sysroot(root);
        assert!(!absent.seed_present);
        assert!(!absent.signature_verified);

        let day0_path = root.join("run/ibitus/day0-seed-status.json");
        fs::write(
            &day0_path,
            serde_json::json!({
                "seed_present": true,
                "signature_verified": true,
                "source": "efi_companion",
                "signer_key_id": "root-2026",
                "trust_domain": "ibitus.internal",
                "verified_unix_ms": now_ms,
                "detail": "verified"
            })
            .to_string(),
        )
        .unwrap();
        let verified = read_day0_seed_status_from_sysroot(root);
        assert!(verified.seed_present);
        assert!(verified.signature_verified);
        assert_eq!(verified.source, Day0SeedSource::EfiCompanion as i32);
        assert_eq!(verified.signer_key_id, "root-2026");

        // Symlinked day-0 status file must be rejected (O_NOFOLLOW).
        fs::remove_file(&day0_path).unwrap();
        let target = root.join("real-day0.json");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &day0_path).unwrap();
        let sym = read_day0_seed_status_from_sysroot(root);
        assert!(!sym.seed_present);
    }

    #[tokio::test]
    async fn reset_node_fails_closed_without_luks_device_and_writes_marker_before_wipe() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(state_dir.join("pisasu")).unwrap();
        fs::write(state_dir.join("pisasu/luks-tpm2.token"), b"{}").unwrap();
        let marker = dir.path().join("run/maintenance.mode");
        let sealed = dir.path().join("state-luks.sealed");
        fs::write(&sealed, b"sealed").unwrap();

        let store = Arc::new(tecus::InMemorySagaStore::new());
        let mut node_state = NodeState::with_backends(
            "node-rst",
            "ibitus.internal",
            SagaRunner::new(store.clone()),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                allow_host_reboot: true,
                power_request_path: dir.path().join("power.req"),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_reset_config(ResetConfig {
            state_dir: state_dir.clone(),
            luks_device: None,
            tpm_sealed_blob_path: sealed.clone(),
            maintenance_marker_path: marker.clone(),
            tpm_device: None,
        });
        node_state.telemetry_sysroot = dir.path().to_path_buf();
        let svc = OquenadNodeService::new(Arc::new(node_state));

        let make_req = || {
            let mut req = Request::new(ResetNodeRequest {
                wipe_state_partition: true,
                clear_tpm_seal: true,
                reboot_to_maintenance: true,
                confirmation_token: "RESET:node-rst".to_owned(),
                reason: "audit-test".to_owned(),
            });
            req.extensions_mut()
                .insert(crate::tls::PeerIdentity::from_spiffe_id(
                    quatiara::spiffe::SpiffeId::parse(
                        "spiffe://ibitus.internal/role/operator/alice",
                    )
                    .unwrap(),
                ));
            req
        };

        // Fail closed when encrypted token exists and luks_device is None.
        let err = svc.reset_node(make_req()).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(sealed.exists());

        // Configured missing luks_device writes marker first, then fails closed cleanly.
        let missing_luks = dir.path().join("missing.luks");
        let node_state2 = NodeState::with_backends(
            "node-rst",
            "ibitus.internal",
            SagaRunner::new(store.clone()),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                allow_host_reboot: true,
                power_request_path: dir.path().join("power2.req"),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_reset_config(ResetConfig {
            state_dir,
            luks_device: Some(missing_luks),
            tpm_sealed_blob_path: sealed,
            maintenance_marker_path: marker.clone(),
            tpm_device: None,
        });
        let svc2 = OquenadNodeService::new(Arc::new(node_state2));
        let resp_err = svc2.reset_node(make_req()).await.unwrap_err();
        assert_eq!(resp_err.code(), tonic::Code::FailedPrecondition);
        // Destructive step already started (clear_tpm_seal ran), so marker stays present for recovery!
        assert!(marker.exists());
        // Verify write_maintenance_mode ran BEFORE clear_tpm_seal and crypto_erase_state.
        use tecus::SagaStore as _;
        let events = store.load_events().unwrap();
        let started_steps: Vec<&str> = events
            .iter()
            .filter_map(|e| match &e.event {
                tecus::SagaEventKind::StepStarted { step, .. } => Some(step.as_str()),
                _ => None,
            })
            .collect();
        let pos_maint = started_steps
            .iter()
            .position(|&s| s == "write_maintenance_mode");
        let pos_tpm = started_steps.iter().position(|&s| s == "clear_tpm_seal");
        let pos_wipe = started_steps
            .iter()
            .position(|&s| s == "crypto_erase_state");
        assert!(pos_maint.is_some() && pos_tpm.is_some() && pos_wipe.is_some());
        assert!(pos_maint < pos_tpm && pos_tpm < pos_wipe);
    }

    #[tokio::test]
    async fn enforces_l1_verity_uuid_l4_saga_scoping_and_m8_pisasu_validation() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::write(
            root.join("proc/mounts"),
            "/dev/dm-0 / erofs ro,relatime 0 0\n",
        )
        .unwrap();
        let dm0 = root.join("sys/block/dm-0");
        fs::create_dir_all(dm0.join("dm")).unwrap();
        fs::write(dm0.join("ro"), "1\n").unwrap();
        // L1: non-verity dm/uuid (e.g. LUKS2) must report dm_verity_enforced = false.
        fs::write(dm0.join("dm/uuid"), "CRYPT-LUKS2-9999\n").unwrap();
        fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        // Empty dm/uuid with arbitrary name must fail; verity-root passes.
        fs::write(dm0.join("dm/uuid"), "").unwrap();
        fs::write(dm0.join("dm/name"), "other-dm\n").unwrap();
        assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
        assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
        // VERITY- prefix passes even with different name.
        fs::write(dm0.join("dm/name"), "custom-ro\n").unwrap();
        fs::write(dm0.join("dm/uuid"), "VERITY-abcd\n").unwrap();
        assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

        // L4: get_saga_status hides non-Pisasu sagas and redacts last_error for updater role.
        struct FailStep;
        impl SagaStep<()> for FailStep {
            fn name(&self) -> &'static str {
                "fail_step"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Err("secret-internal-path:/var/lib/ibitus/key".to_owned())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
        }
        let store = Arc::new(tecus::InMemorySagaStore::new());
        let runner = SagaRunner::new(store);
        let non_pisasu = runner
            .execute("apply_node_config", &[&FailStep], &mut ())
            .unwrap();
        let pisasu_fail = runner
            .execute("stage_update", &[&FailStep], &mut ())
            .unwrap();
        let state = Arc::new(
            NodeState::with_backends(
                "node-l4",
                "ibitus.internal",
                runner,
                TelemetryMode::Synthetic,
                BackendEndpoints {
                    pisasud: Some(dir.path().join("pisasud.sock")),
                    ..BackendEndpoints::empty()
                },
            )
            .unwrap(),
        );
        let svc = OquenadPisasuService::new(state);
        let mk_req = |role_path: &str, saga_id: String| {
            let mut r = Request::new(GetSagaStatusRequest { saga_id });
            r.extensions_mut()
                .insert(crate::PeerIdentity::from_spiffe_id(
                    quatiara::spiffe::SpiffeId::parse(&format!(
                        "spiffe://ibitus.internal{role_path}"
                    ))
                    .unwrap(),
                ));
            r
        };

        assert_eq!(
            svc.get_saga_status(mk_req("/role/updater/ci", non_pisasu.saga_id.to_string(),))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
        let op_view = svc
            .get_saga_status(mk_req(
                "/role/operator/alice",
                non_pisasu.saga_id.to_string(),
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(op_view.last_error.contains("secret-internal-path"));
        let upd_pisasu = svc
            .get_saga_status(mk_req("/role/updater/ci", pisasu_fail.saga_id.to_string()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(upd_pisasu.last_error, "saga failed");

        // M8: stage_update and mount_sysext reject malformed inputs before touching pisasud.
        let mk_stage = |tuf_target: &str, hash: &str| {
            let mut r = Request::new(StageUpdateRequest {
                tuf_target: tuf_target.to_owned(),
                expected_verity_root_hash: hash.to_owned(),
                dry_run: true,
            });
            r.extensions_mut()
                .insert(crate::PeerIdentity::from_spiffe_id(
                    quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/updater/ci")
                        .unwrap(),
                ));
            r
        };
        assert_eq!(
            svc.stage_update(mk_stage("bad target", ""))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            svc.stage_update(mk_stage("https://ok/m.json", "not-hex"))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let mk_mount = |name: &str, path: &str, hash: &str| {
            let mut r = Request::new(MountSysextRequest {
                name: name.to_owned(),
                image_path: path.to_owned(),
                expected_verity_root_hash: hash.to_owned(),
                signature: Vec::new(),
            });
            r.extensions_mut()
                .insert(crate::PeerIdentity::from_spiffe_id(
                    quatiara::spiffe::SpiffeId::parse(
                        "spiffe://ibitus.internal/role/operator/alice",
                    )
                    .unwrap(),
                ));
            r
        };
        let good_hash = "a".repeat(64);
        assert_eq!(
            svc.mount_sysext(mk_mount("../bad", "/var/lib/ibitus/ext.erofs", &good_hash))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            svc.mount_sysext(mk_mount("good-ext", "relative/ext.erofs", &good_hash))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            svc.mount_sysext(mk_mount("good-ext", "/var/lib/ibitus/ext.erofs", "bad"))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
}
