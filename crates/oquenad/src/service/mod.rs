// SPDX-License-Identifier: Apache-2.0
//! `NodeService` and `PisasuService` gRPC implementations backed by Cedar PEP and `tecus`.

mod node_service;
mod pisasu_service;
mod telemetry;
#[cfg(test)]
mod tests;

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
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

pub use node_service::OquenadNodeService;
pub use pisasu_service::OquenadPisasuService;
pub use telemetry::{
    RuntimeTelemetry, TelemetryMode, parse_mountinfo_root_erofs_dev, parse_proc_mounts_dm_verity,
    parse_proc_mounts_root_dm_name, parse_proc_status_vm_rss_bytes,
};

use node_service::*;
use telemetry::*;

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
    boot_telemetry: OnceLock<BootImmutableTelemetry>,
    boot_telemetry_lock: tokio::sync::Mutex<()>,
    /// Optional local UDS backend sockets and host power control flags.
    pub backends: BackendEndpoints,
    /// Pooled HTTP/2 UDS client channel cache for sibling System Cotes.
    pub backend_pool: Arc<BackendPool>,
    /// Shared CA trust-bundle epoch incremented when CA bundle rotates.
    ca_epoch: Arc<AtomicU64>,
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
        self.boot_telemetry = OnceLock::new();
        self
    }

    /// Configures the shared CA trust-bundle rotation epoch counter wired to `ReloadableTlsHandles`.
    pub fn set_ca_epoch(&mut self, epoch: Arc<AtomicU64>) {
        self.ca_epoch = epoch;
    }

    /// Returns the shared CA trust-bundle rotation epoch counter.
    #[must_use]
    pub fn ca_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.ca_epoch)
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
        let s_ifaces = crate::node_config::InterfaceRecoveryStep {
            backends: &self.backends,
        };
        let s_wg = crate::node_config::WireGuardRecoveryStep {
            backends: &self.backends,
        };
        let s_vols = crate::node_config::VolumeRecoveryStep {
            backends: &self.backends,
        };
        let s_policy = crate::node_config::PolicyBundleRecoveryStep { state: self };
        let s_persist = crate::node_config::PersistNodeConfigRecoveryStep {
            state_dir: &self.state_dir,
        };
        struct ResetRecoveryNoopStep {
            name: &'static str,
            destructive: bool,
        }
        impl SagaStep<()> for ResetRecoveryNoopStep {
            fn name(&self) -> &'static str {
                self.name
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
                _persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                if self.destructive {
                    tracing::warn!(
                        step = self.name,
                        "recovered incomplete destructive node_factory_reset step; manual verification required"
                    );
                }
                Ok(())
            }
        }
        let s_reset_intent = ResetRecoveryNoopStep {
            name: "record_reset_intent",
            destructive: false,
        };
        let s_reset_maint = ResetRecoveryNoopStep {
            name: "write_maintenance_mode",
            destructive: false,
        };
        let s_reset_tpm = ResetRecoveryNoopStep {
            name: "clear_tpm_seal",
            destructive: true,
        };
        let s_reset_wipe = ResetRecoveryNoopStep {
            name: "crypto_erase_state",
            destructive: true,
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
        registry.insert(s_reset_intent.name(), &s_reset_intent);
        registry.insert(s_reset_maint.name(), &s_reset_maint);
        registry.insert(s_reset_tpm.name(), &s_reset_tpm);
        registry.insert(s_reset_wipe.name(), &s_reset_wipe);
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
            boot_telemetry: OnceLock::new(),
            boot_telemetry_lock: tokio::sync::Mutex::new(()),
            backends,
            backend_pool: Arc::new(BackendPool::new()),
            ca_epoch: Arc::new(AtomicU64::new(0)),
            reset_config: ResetConfig::default(),
        })
    }

    async fn boot_telemetry_async(&self) -> BootImmutableTelemetry {
        if let Some(boot) = self.boot_telemetry.get() {
            return boot.clone();
        }
        let _guard = self.boot_telemetry_lock.lock().await;
        if let Some(boot) = self.boot_telemetry.get() {
            return boot.clone();
        }
        let root = self.telemetry_sysroot.clone();
        match tokio::task::spawn_blocking(move || BootImmutableTelemetry::probe_from_sysroot(&root))
            .await
        {
            Ok(boot) => {
                let _ = self.boot_telemetry.set(boot.clone());
                boot
            }
            Err(err) => {
                tracing::error!(error = %err, "boot telemetry probe task failed; failing closed");
                BootImmutableTelemetry {
                    kernel_release: std::env::consts::OS.to_owned(),
                    secure_boot_enabled: false,
                }
            }
        }
    }

    async fn node_info_telemetry_async(&self) -> (BootImmutableTelemetry, bool) {
        match self.telemetry_mode {
            #[cfg(any(test, feature = "synthetic-telemetry"))]
            TelemetryMode::Synthetic => (
                BootImmutableTelemetry {
                    kernel_release: std::env::consts::OS.to_owned(),
                    secure_boot_enabled: true,
                },
                true,
            ),
            TelemetryMode::Live => {
                let boot = self.boot_telemetry_async().await;
                let root = self.telemetry_sysroot.clone();
                let tpm_ready = tokio::task::spawn_blocking(move || probe_tpm_ready(&root))
                    .await
                    .unwrap_or(false);
                (boot, tpm_ready)
            }
        }
    }

    async fn telemetry_async(&self) -> RuntimeTelemetry {
        match self.telemetry_mode {
            #[cfg(any(test, feature = "synthetic-telemetry"))]
            TelemetryMode::Synthetic => RuntimeTelemetry::synthetic_default(),
            TelemetryMode::Live => {
                let boot = self.boot_telemetry_async().await;
                let root = self.telemetry_sysroot.clone();
                match tokio::task::spawn_blocking(move || {
                    RuntimeTelemetry::probe_dynamic_with_boot(&root, &boot)
                })
                .await
                {
                    Ok(snap) => snap,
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
            let sys_cg_dir = system_cg_root.join(&name);
            let read_pid = |dir: &Path| {
                fs::read_to_string(dir.join("cgroup.procs"))
                    .ok()
                    .and_then(|s| {
                        s.lines()
                            .filter_map(|line| line.trim().parse::<u32>().ok())
                            .find(|p| *p > 0)
                    })
            };
            let (cg_dir, mut pid) = (sys_cg_dir.clone(), read_pid(&sys_cg_dir));
            let cg_dir = if pid.is_none() && name == "ocad" {
                let wl_ocad = root.join("sys/fs/cgroup/workloads/ocad");
                let wl_pid = read_pid(&wl_ocad);
                if wl_pid.is_some() {
                    pid = wl_pid;
                    wl_ocad
                } else {
                    cg_dir
                }
            } else {
                cg_dir
            };
            let pid = pid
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
