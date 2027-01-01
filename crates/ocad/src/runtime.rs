// SPDX-License-Identifier: Apache-2.0
//! Cotis process supervision, cgroup v2 resource controls, and ephemeral debug TTL registry (`ocad`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quatiara::v0::{CotisRecord, CotisSpec, CotisState, PrivateMount, ResourceLimits, SpiffeId};
use rustix::fs::{Mode, OFlags, open};
use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};
use tecus::{RecoveryReport, SagaError, SagaRunner, SagaStep};
use tracing::warn;

use crate::policy::{
    TrustAttestationPolicy, validate_cotis_spec_with_policy, validate_resource_limits,
};
use crate::trampoline::{TrampolineBindMount, TrampolineConfig};

/// Maximum size of a workload `output.log` before single-generation rotation to `output.log.1`.
pub const MAX_WORKLOAD_LOG_BYTES: u64 = 1024 * 1024;

/// Hard upper bound for `StopCotis` `SIGTERM` grace waits, strictly below `ibitus-cotis-rt`'s
/// 60s gRPC server timeout so RPCs never race cancellation before reaping finishes.
pub const MAX_STOP_GRACE_SECONDS: u32 = 45;

static META_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Propagates `LLVM_PROFILE_FILE` across `.env_clear()` strictly under `#[cfg(coverage)]` so
/// child test processes write coverage into the shared llvm-cov directory instead of scattering
/// `.profraw` files under crate roots. No-op in production builds.
pub(crate) fn preserve_llvm_profile_env(cmd: &mut Command) {
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    #[cfg(not(coverage))]
    let _ = cmd;
}

fn sweep_stale_debug_roots(state_dir: &Path) {
    let debug_roots = state_dir.join("debug-roots");
    let Ok(meta) = fs::symlink_metadata(&debug_roots) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        warn!(path = %debug_roots.display(), "refusing to sweep non-directory debug-roots");
        return;
    }
    let Ok(entries) = fs::read_dir(&debug_roots) else {
        warn!(path = %debug_roots.display(), "failed reading debug-roots directory for startup sweep");
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let remove_res = match entry.file_type() {
            Ok(ft) if ft.is_dir() && !ft.is_symlink() => fs::remove_dir_all(&path),
            Ok(_) => fs::remove_file(&path),
            Err(err) => Err(err),
        };
        if let Err(err) = remove_res {
            warn!(path = %path.display(), error = %err, "failed removing stale debug rootfs entry");
        }
    }
}

/// Runtime bookkeeping for a single allocated Workload Cotis.
pub struct ManagedWorkload {
    /// Immutable validated spec.
    pub spec: CotisSpec,
    /// Current lifecycle state.
    pub state: CotisState,
    /// Host PID when `Running` or `Frozen`.
    pub pid: Option<u32>,
    /// Race-free `pidfd` referencing the running workload process (avoids PID-reuse signaling).
    pub pidfd: Option<OwnedFd>,
    /// Handle to direct child process spawned by `ocad`.
    pub child: Option<Child>,
    /// True while an async allocate/start/stop lifecycle transition is in progress.
    pub starting: bool,
    /// Allocation timestamp (Unix ms).
    pub created_unix_ms: u64,
}

impl ManagedWorkload {
    /// Converts internal runtime state into its Protobuf `CotisRecord` view.
    #[must_use]
    pub fn to_proto(&self) -> CotisRecord {
        CotisRecord {
            spec: Some(self.spec.clone()),
            state: self.state as i32,
            pid: self.pid.unwrap_or(0),
            created_unix_ms: self.created_unix_ms,
        }
    }
}

/// Active ephemeral `Debug Cotis` attachment entry bounded by Cedar TTL (`<= 900s`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugSession {
    /// Ephemeral Debug Cotis identifier.
    pub debug_cotis_id: String,
    /// Target workload Cotis identifier.
    pub target_cotis_id: String,
    /// Approved debug container/tool reference.
    pub debug_image_ref: String,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_unix_ms: u64,
    /// Verified SPIFFE ID of the caller that created this session via `AttachDebugCotis`.
    #[serde(default)]
    pub creator_spiffe_id: Option<String>,
    /// True while a single `OpenDebugSession` stream is currently attached.
    #[serde(default)]
    pub attached: bool,
}

/// Serializable mirror of `ResourceLimits` for `meta.json` persistence.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedLimits {
    #[serde(default)]
    memory_max_bytes: u64,
    #[serde(default)]
    cpu_quota_micros: u64,
    #[serde(default)]
    cpu_period_micros: u64,
    #[serde(default)]
    pids_max: u32,
    #[serde(default)]
    io_weight: u64,
}

/// Serializable mirror of `PrivateMount` for `meta.json` persistence.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMount {
    source: String,
    destination: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    virtio_fs_dax: bool,
}

/// Serializable mirror of `SpiffeId` for `meta.json` persistence.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSpiffeId {
    trust_domain: String,
    path: String,
}

/// Persisted copy of a workload Cotis spec for crash recovery and restart reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCotisMeta {
    cotis_id: String,
    tier: i32,
    image_ref: String,
    command: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    limits: Option<PersistedLimits>,
    #[serde(default)]
    mounts: Vec<PersistedMount>,
    #[serde(default)]
    trusted_workload: bool,
    #[serde(default)]
    requires_io_uring: bool,
    #[serde(default)]
    disk_cache_mode: i32,
    #[serde(default)]
    workload_spiffe_id: Option<PersistedSpiffeId>,
    created_unix_ms: u64,
}

impl PersistedCotisMeta {
    fn from_spec(spec: &CotisSpec, created_unix_ms: u64) -> Self {
        Self {
            cotis_id: spec.cotis_id.clone(),
            tier: spec.tier,
            image_ref: spec.image_ref.clone(),
            command: spec.command.clone(),
            env: spec
                .env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            limits: spec.limits.as_ref().map(|l| PersistedLimits {
                memory_max_bytes: l.memory_max_bytes,
                cpu_quota_micros: l.cpu_quota_micros,
                cpu_period_micros: l.cpu_period_micros,
                pids_max: l.pids_max,
                io_weight: l.io_weight,
            }),
            mounts: spec
                .mounts
                .iter()
                .map(|m| PersistedMount {
                    source: m.source.clone(),
                    destination: m.destination.clone(),
                    read_only: m.read_only,
                    virtio_fs_dax: m.virtio_fs_dax,
                })
                .collect(),
            trusted_workload: spec.trusted_workload,
            requires_io_uring: spec.requires_io_uring,
            disk_cache_mode: spec.disk_cache_mode,
            workload_spiffe_id: spec.workload_spiffe_id.as_ref().map(|s| PersistedSpiffeId {
                trust_domain: s.trust_domain.clone(),
                path: s.path.clone(),
            }),
            created_unix_ms,
        }
    }

    fn into_workload(self) -> ManagedWorkload {
        let spec = CotisSpec {
            cotis_id: self.cotis_id,
            tier: self.tier,
            image_ref: self.image_ref,
            command: self.command,
            env: self.env.into_iter().collect(),
            limits: self.limits.map(|l| ResourceLimits {
                memory_max_bytes: l.memory_max_bytes,
                cpu_quota_micros: l.cpu_quota_micros,
                cpu_period_micros: l.cpu_period_micros,
                pids_max: l.pids_max,
                io_weight: l.io_weight,
            }),
            mounts: self
                .mounts
                .into_iter()
                .map(|m| PrivateMount {
                    source: m.source,
                    destination: m.destination,
                    read_only: m.read_only,
                    virtio_fs_dax: m.virtio_fs_dax,
                })
                .collect(),
            trusted_workload: self.trusted_workload,
            requires_io_uring: self.requires_io_uring,
            disk_cache_mode: self.disk_cache_mode,
            workload_spiffe_id: self.workload_spiffe_id.map(|s| SpiffeId {
                trust_domain: s.trust_domain,
                path: s.path,
            }),
            trust_attestation: Vec::new(),
        };
        ManagedWorkload {
            spec,
            state: CotisState::Stopped,
            pid: None,
            pidfd: None,
            child: None,
            starting: false,
            created_unix_ms: self.created_unix_ms,
        }
    }
}

fn reconcile_orphan_workloads(cgroup_root: &Path) {
    let workloads_dir = cgroup_root.join("workloads");
    let Ok(entries) = fs::read_dir(&workloads_dir) else {
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let kill_file = entry.path().join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
    }
}

fn load_persisted_workloads(
    cotes_dir: &Path,
    cgroup_root: &Path,
    isolate_namespaces: bool,
) -> HashMap<String, ManagedWorkload> {
    reconcile_orphan_workloads(cgroup_root);

    let mut restored = HashMap::new();
    let Ok(entries) = fs::read_dir(cotes_dir) else {
        return restored;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            warn!("skipping unreadable entry while reloading Cotis metadata");
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let Some(dir_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let meta_path = entry.path().join("meta.json");
        let bytes = match fs::read(&meta_path) {
            Ok(b) => b,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                warn!(cotis_id = %dir_name, error = %err, "ignoring unreadable Cotis meta.json");
                continue;
            }
        };
        let meta: PersistedCotisMeta = match serde_json::from_slice(&bytes) {
            Ok(m) => m,
            Err(err) => {
                warn!(cotis_id = %dir_name, error = %err, "ignoring corrupt Cotis meta.json");
                continue;
            }
        };
        if meta.cotis_id != dir_name {
            warn!(
                dir = %dir_name,
                persisted_id = %meta.cotis_id,
                "ignoring mismatched Cotis meta.json"
            );
            continue;
        }
        let workload = meta.into_workload();
        if let Err(err) = validate_cotis_spec_with_policy(&workload.spec, isolate_namespaces) {
            warn!(
                cotis_id = %dir_name,
                error = %err,
                "ignoring persisted Cotis meta.json failing policy validation"
            );
            continue;
        }
        restored.insert(dir_name, workload);
    }
    restored
}

/// Shared runtime registry managed by `ocad`.
pub struct OcadRuntime {
    /// Base state directory (`/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Base cgroup v2 root (`/sys/fs/cgroup`).
    pub cgroup_root: PathBuf,
    /// Self executable path used for `--cotis-trampoline`.
    pub trampoline_bin: PathBuf,
    /// Whether trampoline isolates UTS/IPC/Mount namespaces (`true` in QEMU root, optional in unprivileged tests).
    pub isolate_namespaces: bool,
    /// Admission verification policy for `CotisSpec.trust_attestation` envelopes.
    pub trust_attestation_policy: TrustAttestationPolicy,
    /// Upper bound applied to `StopCotis.grace_seconds` (`<= MAX_STOP_GRACE_SECONDS`).
    pub max_stop_grace: Duration,
    /// Optional audit log JSONL path for denied requests.
    pub audit_log_path: Option<PathBuf>,
    /// Persistent `tecus` saga runner.
    pub saga_runner: SagaRunner,
    /// Synchronized workload map.
    pub workloads: Arc<Mutex<HashMap<String, ManagedWorkload>>>,
    /// Ephemeral debug sessions indexed by `debug_cotis_id`.
    pub debug_sessions: Arc<Mutex<HashMap<String, DebugSession>>>,
    /// Tokio reaper task handles for active debug sessions (aborted on early revocation).
    pub debug_reapers: Arc<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// Live cancellation channels for currently attached `OpenDebugSession` streams.
    pub active_debug_cancels: Arc<Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
}

impl OcadRuntime {
    /// Creates an `OcadRuntime` initialized under `state_dir` and `cgroup_root`.
    pub fn new(
        state_dir: impl Into<PathBuf>,
        cgroup_root: impl Into<PathBuf>,
        trampoline_bin: PathBuf,
        isolate_namespaces: bool,
        audit_log_path: Option<PathBuf>,
        saga_runner: SagaRunner,
    ) -> Result<Self, String> {
        let state_dir = state_dir.into();
        let cgroup_root = cgroup_root.into();
        let cotes_dir = state_dir.join("cotes");
        fs::create_dir_all(&cotes_dir).map_err(|e| e.to_string())?;
        sweep_stale_debug_roots(&state_dir);
        let restored = load_persisted_workloads(&cotes_dir, &cgroup_root, isolate_namespaces);
        Ok(Self {
            state_dir,
            cgroup_root,
            trampoline_bin,
            isolate_namespaces,
            trust_attestation_policy: TrustAttestationPolicy::AllowUnattestedLocal,
            max_stop_grace: Duration::from_secs(u64::from(MAX_STOP_GRACE_SECONDS)),
            audit_log_path,
            saga_runner,
            workloads: Arc::new(Mutex::new(restored)),
            debug_sessions: Arc::new(Mutex::new(HashMap::new())),
            debug_reapers: Arc::new(Mutex::new(HashMap::new())),
            active_debug_cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Configures the admission policy enforced on `CotisSpec.trust_attestation` envelopes.
    #[must_use]
    pub fn with_trust_attestation_policy(mut self, policy: TrustAttestationPolicy) -> Self {
        self.trust_attestation_policy = policy;
        self
    }

    /// Overrides the `StopCotis` `SIGTERM` grace cap (clamped to `MAX_STOP_GRACE_SECONDS`).
    #[must_use]
    pub fn with_max_stop_grace(mut self, grace: Duration) -> Self {
        self.max_stop_grace = grace.min(Duration::from_secs(u64::from(MAX_STOP_GRACE_SECONDS)));
        self
    }

    /// Reconciles child liveness in `ManagedWorkload` via `try_wait`.
    pub fn refresh_liveness(entry: &mut ManagedWorkload) {
        if let Some(child) = entry.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            entry.child = None;
            entry.pid = None;
            entry.pidfd = None;
            entry.state = if status.success() {
                CotisState::Stopped
            } else {
                CotisState::Failed
            };
        }
    }

    /// Returns the cgroup directory for workload `cotis_id` (`<cgroup_root>/workloads/<id>`).
    #[must_use]
    pub fn workload_cgroup_dir(&self, cotis_id: &str) -> PathBuf {
        self.cgroup_root.join("workloads").join(cotis_id)
    }

    /// Atomically kills all processes inside `<cgroup_root>/workloads/<cotis_id>` via `cgroup.kill`
    /// when the control file exists.
    pub fn kill_workload_cgroup(&self, cotis_id: &str) {
        let kill_file = self.workload_cgroup_dir(cotis_id).join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
    }

    /// Replays and compensates any incomplete `tecus` Cotis lifecycle sagas persisted before a crash.
    pub fn recover_incomplete_sagas(&self) -> Result<RecoveryReport, SagaError> {
        fn valid_recovery_cotis_id(val: Option<&serde_json::Value>) -> Option<&str> {
            let id = val?.get("cotis_id")?.as_str()?;
            if id.is_empty()
                || id.len() > 64
                || id.contains('/')
                || id.contains("..")
                || id.contains('\\')
            {
                return None;
            }
            Some(id)
        }

        struct MetaRecoveryStep<'a> {
            runtime: &'a OcadRuntime,
        }
        impl SagaStep<()> for MetaRecoveryStep<'_> {
            fn name(&self) -> &'static str {
                "persist_cotis_meta"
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
                if let Some(cotis_id) = valid_recovery_cotis_id(persisted_context) {
                    self.runtime.cleanup_disk_artifacts(cotis_id);
                    if let Ok(mut guard) = self.runtime.workloads.lock() {
                        guard.remove(cotis_id);
                    }
                }
                Ok(())
            }
        }

        struct SpawnRecoveryStep<'a> {
            runtime: &'a OcadRuntime,
        }
        impl SagaStep<()> for SpawnRecoveryStep<'_> {
            fn name(&self) -> &'static str {
                "spawn_tier1_trampoline"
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
                if let Some(cotis_id) = valid_recovery_cotis_id(persisted_context) {
                    self.runtime.kill_workload_cgroup(cotis_id);
                    let _ = fs::remove_dir(self.runtime.workload_cgroup_dir(cotis_id));
                }
                Ok(())
            }
        }

        let s_meta = MetaRecoveryStep { runtime: self };
        let s_spawn = SpawnRecoveryStep { runtime: self };
        let mut registry: HashMap<&str, &dyn SagaStep<()>> = HashMap::new();
        registry.insert(s_meta.name(), &s_meta);
        registry.insert(s_spawn.name(), &s_spawn);
        let mut ctx = ();
        self.saga_runner
            .recover_incomplete_report(&registry, &mut ctx)
    }

    /// Provisions or updates `memory.max`, `pids.max`, `cpu.max`, and `io.weight` fail-closed.
    pub fn apply_cgroup_limits(
        &self,
        cotis_id: &str,
        limits: &ResourceLimits,
    ) -> Result<PathBuf, String> {
        validate_resource_limits(limits).map_err(|e| e.to_string())?;
        let workloads_parent = self.cgroup_root.join("workloads");
        if !workloads_parent.exists() {
            return Err(format!(
                "cgroup workloads hierarchy missing at '{}'",
                workloads_parent.display()
            ));
        }
        let dir = self.workload_cgroup_dir(cotis_id);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("create workload cgroup '{}': {e}", dir.display()))?;
        fs::write(
            dir.join("memory.max"),
            format!("{}\n", limits.memory_max_bytes),
        )
        .map_err(|e| format!("write memory.max '{}': {e}", dir.display()))?;
        fs::write(dir.join("pids.max"), format!("{}\n", limits.pids_max))
            .map_err(|e| format!("write pids.max '{}': {e}", dir.display()))?;
        if limits.cpu_quota_micros > 0 && limits.cpu_period_micros > 0 {
            fs::write(
                dir.join("cpu.max"),
                format!("{} {}\n", limits.cpu_quota_micros, limits.cpu_period_micros),
            )
            .map_err(|e| format!("write cpu.max '{}': {e}", dir.display()))?;
        }
        if limits.io_weight > 0 {
            match fs::write(
                dir.join("io.weight"),
                format!("default {}\n", limits.io_weight),
            ) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::Unsupported => {}
                Err(err) => return Err(format!("write io.weight '{}': {err}", dir.display())),
            }
        }
        Ok(dir)
    }

    /// Atomically persists workload metadata under `<state_dir>/cotes/<id>/meta.json`.
    pub fn persist_meta(&self, spec: &CotisSpec, created_unix_ms: u64) -> Result<(), String> {
        let dir = self.state_dir.join("cotes").join(&spec.cotis_id);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let meta = PersistedCotisMeta::from_spec(spec, created_unix_ms);
        let bytes = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        let final_path = dir.join("meta.json");
        let seq = META_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!("meta.json.tmp.{}.{seq}", std::process::id()));
        let write_res = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o640)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_path)
                .map_err(|e| e.to_string())?;
            file.write_all(&bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.to_string());
        }
        let dir_fd = open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
        File::from(dir_fd).sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Spawns a Tier 1 isolated workload via `--cotis-trampoline --config-stdin` with an empty
    /// pre-isolation env and bounded rotated pipe logging for `stdout`/`stderr`.
    pub fn spawn_tier1_workload(&self, spec: &CotisSpec) -> Result<Child, String> {
        let limits = spec
            .limits
            .as_ref()
            .ok_or_else(|| "missing ResourceLimits for Tier 1 workload".to_owned())?;
        let cg_dir = self.apply_cgroup_limits(&spec.cotis_id, limits)?;

        let cleanup_cg = |rt: &Self, id: &str, dir: &Path| {
            rt.kill_workload_cgroup(id);
            if rt.cgroup_root != Path::new("/sys/fs/cgroup") {
                let _ = fs::remove_dir_all(dir);
            } else {
                let _ = fs::remove_dir(dir);
            }
        };

        let cotis_dir = self.state_dir.join("cotes").join(&spec.cotis_id);
        if let Err(err) = fs::create_dir_all(&cotis_dir) {
            cleanup_cg(self, &spec.cotis_id, &cg_dir);
            return Err(err.to_string());
        }

        let (log_reader, log_writer) = match std::io::pipe() {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_cg(self, &spec.cotis_id, &cg_dir);
                return Err(format!("create workload log pipe: {err}"));
            }
        };
        let log_writer_err = match log_writer.try_clone() {
            Ok(cloned) => cloned,
            Err(err) => {
                cleanup_cg(self, &spec.cotis_id, &cg_dir);
                return Err(format!("clone workload log pipe: {err}"));
            }
        };

        let cfg = TrampolineConfig {
            cgroup_dir: Some(cg_dir.clone()),
            rootfs_dir: Some(cotis_dir.join("rootfs")),
            isolate_namespaces: self.isolate_namespaces,
            use_user_namespace: false,
            uid: 65534,
            gid: 65534,
            bind_mounts: spec
                .mounts
                .iter()
                .map(|m| TrampolineBindMount {
                    source: PathBuf::from(&m.source),
                    destination: PathBuf::from(&m.destination),
                    read_only: m.read_only,
                })
                .collect(),
            env: spec
                .env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
            command: spec.command.clone(),
        };
        let cfg_bytes = match serde_json::to_vec(&cfg) {
            Ok(b) => b,
            Err(err) => {
                cleanup_cg(self, &spec.cotis_id, &cg_dir);
                return Err(format!("serialize trampoline config: {err}"));
            }
        };

        let mut cmd = Command::new(&self.trampoline_bin);
        cmd.arg("--cotis-trampoline")
            .arg("--config-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::from(log_writer))
            .stderr(Stdio::from(log_writer_err));
        preserve_llvm_profile_env(&mut cmd);

        let mut child = match cmd.spawn() {
            Ok(ch) => ch,
            Err(err) => {
                cleanup_cg(self, &spec.cotis_id, &cg_dir);
                return Err(format!("spawn tier1 workload: {err}"));
            }
        };
        // Drop parent copies of the pipe write ends immediately so EOF arrives when the child exits.
        drop(cmd);

        let log_path = cotis_dir.join("output.log");
        std::thread::spawn(move || {
            drain_bounded_log(log_reader, &log_path, MAX_WORKLOAD_LOG_BYTES);
        });

        if let Some(mut stdin_pipe) = child.stdin.take() {
            if let Err(err) = stdin_pipe.write_all(&cfg_bytes) {
                self.kill_workload_cgroup(&spec.cotis_id);
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir(&cg_dir);
                return Err(format!("write trampoline config to stdin: {err}"));
            }
        } else {
            self.kill_workload_cgroup(&spec.cotis_id);
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir(&cg_dir);
            return Err("missing piped stdin on tier1 trampoline child".to_owned());
        }
        Ok(child)
    }

    /// Freezes or thaws a running Tier 1 workload using cgroup v2 `cgroup.freeze` (or `pidfd`/signal fallback).
    pub fn set_frozen(
        &self,
        cotis_id: &str,
        pid: Option<u32>,
        pidfd: Option<&OwnedFd>,
        frozen: bool,
    ) -> Result<(), String> {
        let freeze_path = self.workload_cgroup_dir(cotis_id).join("cgroup.freeze");
        if freeze_path.exists() {
            let val = if frozen { "1\n" } else { "0\n" };
            if fs::write(&freeze_path, val).is_ok() {
                return Ok(());
            }
        }
        let sig = if frozen { Signal::STOP } else { Signal::CONT };
        if let Some(fd) = pidfd {
            return pidfd_send_signal(fd, sig).map_err(|e| e.to_string());
        }
        if let Some(raw_pid) = pid {
            send_signal(raw_pid, sig)?;
        }
        Ok(())
    }

    /// Terminates a running/frozen workload gracefully via `SIGTERM` (preferring `pidfd`), waiting
    /// asynchronously up to `min(grace_seconds, self.max_stop_grace)` (always `<= 45s`), then
    /// enforcing `cgroup.kill`, `SIGKILL`, and non-blocking child reaping.
    pub async fn stop_workload_async(
        &self,
        cotis_id: &str,
        pid: Option<u32>,
        pidfd: Option<OwnedFd>,
        mut child: Option<Child>,
        grace_seconds: u32,
    ) -> Result<(), String> {
        if let Some(ref fd) = pidfd {
            let _ = pidfd_send_signal(fd, Signal::TERM);
        } else if let Some(raw_pid) = pid {
            let _ = send_signal(raw_pid, Signal::TERM);
        }
        if grace_seconds > 0 && (child.is_some() || pid.is_some()) {
            let now = tokio::time::Instant::now();
            let requested = Duration::from_secs(u64::from(grace_seconds));
            let grace = requested.min(self.max_stop_grace);
            let deadline = now.checked_add(grace).unwrap_or(now);
            loop {
                if let Some(ch) = child.as_mut() {
                    match ch.try_wait() {
                        Ok(Some(_)) | Err(_) => {
                            child = None;
                            break;
                        }
                        Ok(None) => {}
                    }
                } else if let Some(raw_pid) = pid
                    && !Path::new(&format!("/proc/{raw_pid}")).exists()
                {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        self.kill_workload_cgroup(cotis_id);
        if let Some(mut ch) = child.take() {
            let _ = ch.kill();
            let _ = tokio::task::spawn_blocking(move || ch.wait()).await;
        }
        Ok(())
    }

    /// Immediately revokes all ephemeral debug sessions attached to `cotis_id`, cancels active
    /// streams, and aborts their reaper timers.
    pub fn revoke_debug_sessions_for(&self, cotis_id: &str) {
        let Ok(mut sessions) = self.debug_sessions.lock() else {
            return;
        };
        let to_remove: Vec<String> = sessions
            .iter()
            .filter(|(_, s)| s.target_cotis_id == cotis_id)
            .map(|(k, _)| k.clone())
            .collect();
        for id in &to_remove {
            sessions.remove(id);
        }
        drop(sessions);
        if let Ok(mut reapers) = self.debug_reapers.lock() {
            for id in &to_remove {
                if let Some(handle) = reapers.remove(id) {
                    handle.abort();
                }
            }
        }
        if let Ok(mut cancels) = self.active_debug_cancels.lock() {
            for id in &to_remove {
                if let Some(tx) = cancels.remove(id) {
                    let _ = tx.send(true);
                }
            }
        }
    }

    /// Cleans up on-disk metadata and workload cgroup directory after freeing a stopped Cotis.
    pub fn cleanup_disk_artifacts(&self, cotis_id: &str) {
        let dir = self.state_dir.join("cotes").join(cotis_id);
        let _ = fs::remove_dir_all(dir);
        let cg = self.workload_cgroup_dir(cotis_id);
        let _ = fs::remove_dir(cg);
    }
}

/// Opens a non-blocking `pidfd` for `pid` when supported by the host kernel.
#[must_use]
pub fn open_pidfd(pid: u32) -> Option<OwnedFd> {
    let raw = i32::try_from(pid).ok()?;
    let p = Pid::from_raw(raw)?;
    pidfd_open(p, PidfdFlags::NONBLOCK).ok()
}

/// Copies bytes from `reader` into `log_path`, rotating once to `<log_path>.1` so each file stays
/// `<= max_bytes` (total disk usage `<= 2 * max_bytes`).
pub fn drain_bounded_log(mut reader: impl Read, log_path: &Path, max_bytes: u64) {
    if max_bytes == 0 {
        return;
    }
    let backup_path = log_path.with_extension("log.1");
    let open_log = |truncate: bool| {
        OpenOptions::new()
            .create(true)
            .write(true)
            .append(!truncate)
            .truncate(truncate)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(log_path)
            .ok()
    };

    let mut cur_len = fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    let mut file = match open_log(false) {
        Some(f) => f,
        None => return,
    };

    let mut buf = [0u8; 4096];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut remaining = buf.get(..n).unwrap_or(&[]);
        while !remaining.is_empty() {
            if cur_len >= max_bytes {
                drop(file);
                let _ = fs::rename(log_path, &backup_path);
                file = match open_log(true) {
                    Some(f) => f,
                    None => return,
                };
                cur_len = 0;
            }
            let avail_u64 = max_bytes.saturating_sub(cur_len);
            let avail = usize::try_from(avail_u64).unwrap_or(remaining.len()).max(1);
            let take = remaining.len().min(avail);
            let chunk = remaining.get(..take).unwrap_or(&[]);
            if file.write_all(chunk).is_err() {
                return;
            }
            cur_len = cur_len.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
            remaining = remaining.get(take..).unwrap_or(&[]);
        }
    }
    let _ = file.sync_data();
}

fn send_signal(pid: u32, sig: Signal) -> Result<(), String> {
    let raw = i32::try_from(pid).map_err(|_| "pid overflow".to_owned())?;
    let p = Pid::from_raw(raw).ok_or_else(|| "invalid pid 0".to_owned())?;
    kill_process(p, sig).map_err(|e| e.to_string())
}

/// Checks whether a debug session directory path stays clean (helper for tests).
#[must_use]
pub fn workload_log_path(state_dir: &Path, cotis_id: &str) -> PathBuf {
    state_dir.join("cotes").join(cotis_id).join("output.log")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn writes_cgroup_limits_freeze_and_cleans_up_artifacts() {
        let dir = tempdir().unwrap();
        let cg_root = dir.path().join("cg");
        fs::create_dir_all(cg_root.join("workloads")).unwrap();
        let rt = OcadRuntime::new(
            dir.path(),
            &cg_root,
            PathBuf::from("/usr/libexec/ibitus/ocad"),
            false,
            None,
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap();

        let limits = ResourceLimits {
            memory_max_bytes: 33_554_432,
            cpu_quota_micros: 50_000,
            cpu_period_micros: 100_000,
            pids_max: 24,
            io_weight: 100,
        };
        rt.apply_cgroup_limits("app-cg", &limits).unwrap();
        let wl_cg = rt.workload_cgroup_dir("app-cg");
        assert_eq!(
            fs::read_to_string(wl_cg.join("memory.max")).unwrap(),
            "33554432\n"
        );
        assert_eq!(fs::read_to_string(wl_cg.join("pids.max")).unwrap(), "24\n");
        assert_eq!(
            fs::read_to_string(wl_cg.join("cpu.max")).unwrap(),
            "50000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(wl_cg.join("io.weight")).unwrap(),
            "default 100\n"
        );

        fs::write(wl_cg.join("cgroup.freeze"), "0\n").unwrap();
        rt.set_frozen("app-cg", None, None, true).unwrap();
        assert_eq!(
            fs::read_to_string(wl_cg.join("cgroup.freeze")).unwrap(),
            "1\n"
        );
        rt.set_frozen("app-cg", None, None, false).unwrap();
        assert_eq!(
            fs::read_to_string(wl_cg.join("cgroup.freeze")).unwrap(),
            "0\n"
        );

        let log_dir = workload_log_path(dir.path(), "app-cg");
        fs::create_dir_all(log_dir.parent().unwrap()).unwrap();
        fs::write(&log_dir, "line\n").unwrap();
        rt.cleanup_disk_artifacts("app-cg");
        assert!(!log_dir.exists());

        // Bounded log drainer rotates once and keeps total <= 2 * max_bytes.
        let rotate_log = dir.path().join("rotate/output.log");
        fs::create_dir_all(rotate_log.parent().unwrap()).unwrap();
        let data = vec![b'A'; 250];
        drain_bounded_log(std::io::Cursor::new(&data), &rotate_log, 100);
        let cur_len = fs::metadata(&rotate_log).unwrap().len();
        let bak_len = fs::metadata(rotate_log.with_extension("log.1"))
            .unwrap()
            .len();
        assert!(cur_len <= 100 && bak_len <= 100);
        assert_eq!(cur_len + bak_len, 150);

        // Failed spawn cleans up leaked workload cgroup directory.
        let bad_rt = OcadRuntime::new(
            dir.path(),
            &cg_root,
            PathBuf::from("/nonexistent/ocad-trampoline"),
            false,
            None,
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap();
        let bad_spec = CotisSpec {
            cotis_id: "leak-check".to_owned(),
            limits: Some(limits),
            ..Default::default()
        };
        assert!(bad_rt.spawn_tier1_workload(&bad_spec).is_err());
        assert!(!bad_rt.workload_cgroup_dir("leak-check").exists());
    }

    #[test]
    fn recovers_incomplete_persist_meta_saga_and_cleans_artifacts() {
        use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

        let dir = tempdir().unwrap();
        let store = Arc::new(InMemorySagaStore::new());
        let rt = OcadRuntime::new(
            dir.path(),
            dir.path().join("cg"),
            PathBuf::from("/usr/libexec/ibitus/ocad"),
            false,
            None,
            SagaRunner::new(store.clone()),
        )
        .unwrap();

        let orphan_dir = dir.path().join("cotes/orphan-01");
        fs::create_dir_all(&orphan_dir).unwrap();
        let saga_id = SagaId::from_string("OCAD-CRASH-1");
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "allocate_cotis".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "persist_cotis_meta".to_owned(),
                    context: Some(serde_json::json!({ "cotis_id": "orphan-01" })),
                },
            ))
            .unwrap();

        let report = rt.recover_incomplete_sagas().unwrap();
        assert_eq!(report.recovered, vec![saga_id]);
        assert!(report.failed.is_empty());
        assert!(!orphan_dir.exists());
    }
}
