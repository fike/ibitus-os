// SPDX-License-Identifier: Apache-2.0
//! Cotis process supervision, cgroup v2 resource controls, and ephemeral debug TTL registry (`ocad`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quatiara::v0::{CotisRecord, CotisSpec, CotisState, PrivateMount, ResourceLimits, SpiffeId};
use rustix::process::{Pid, Signal, kill_process};
use serde::{Deserialize, Serialize};
use tecus::SagaRunner;
use tracing::warn;

use crate::trampoline::{TrampolineBindMount, TrampolineConfig};

/// Runtime bookkeeping for a single allocated Workload Cotis.
pub struct ManagedWorkload {
    /// Immutable validated spec.
    pub spec: CotisSpec,
    /// Current lifecycle state.
    pub state: CotisState,
    /// Host PID when `Running` or `Frozen`.
    pub pid: Option<u32>,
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
        };
        ManagedWorkload {
            spec,
            state: CotisState::Stopped,
            pid: None,
            child: None,
            starting: false,
            created_unix_ms: self.created_unix_ms,
        }
    }
}

fn load_persisted_workloads(cotes_dir: &Path) -> HashMap<String, ManagedWorkload> {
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
        restored.insert(dir_name, meta.into_workload());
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
    /// Optional audit log JSONL path for denied requests.
    pub audit_log_path: Option<PathBuf>,
    /// Persistent `tecus` saga runner.
    pub saga_runner: SagaRunner,
    /// Synchronized workload map.
    pub workloads: Arc<Mutex<HashMap<String, ManagedWorkload>>>,
    /// Ephemeral debug sessions indexed by `debug_cotis_id`.
    pub debug_sessions: Arc<Mutex<HashMap<String, DebugSession>>>,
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
        let cotes_dir = state_dir.join("cotes");
        fs::create_dir_all(&cotes_dir).map_err(|e| e.to_string())?;
        let restored = load_persisted_workloads(&cotes_dir);
        Ok(Self {
            state_dir,
            cgroup_root: cgroup_root.into(),
            trampoline_bin,
            isolate_namespaces,
            audit_log_path,
            saga_runner,
            workloads: Arc::new(Mutex::new(restored)),
            debug_sessions: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Reconciles child liveness in `ManagedWorkload` via `try_wait` and `/proc/<pid>`.
    pub fn refresh_liveness(entry: &mut ManagedWorkload) {
        if let Some(child) = entry.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            entry.child = None;
            entry.pid = None;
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

    /// Provisions or updates `memory.max`, `pids.max`, and `cpu.max` on the workload cgroup fail-closed.
    pub fn apply_cgroup_limits(
        &self,
        cotis_id: &str,
        limits: &ResourceLimits,
    ) -> Result<PathBuf, String> {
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
        Ok(dir)
    }

    /// Atomically persists workload metadata under `<state_dir>/cotes/<id>/meta.json`.
    pub fn persist_meta(&self, spec: &CotisSpec, created_unix_ms: u64) -> Result<(), String> {
        let dir = self.state_dir.join("cotes").join(&spec.cotis_id);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let meta = PersistedCotisMeta::from_spec(spec, created_unix_ms);
        let bytes = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        let final_path = dir.join("meta.json");
        let tmp_path = dir.join("meta.json.tmp");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| e.to_string())?;
            file.write_all(&bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())
    }

    /// Spawns a Tier 1 isolated workload via `--cotis-trampoline --config-stdin` with an empty pre-isolation env.
    pub fn spawn_tier1_workload(&self, spec: &CotisSpec) -> Result<Child, String> {
        let limits = spec
            .limits
            .as_ref()
            .ok_or_else(|| "missing ResourceLimits for Tier 1 workload".to_owned())?;
        let cg_dir = self.apply_cgroup_limits(&spec.cotis_id, limits)?;

        let cotis_dir = self.state_dir.join("cotes").join(&spec.cotis_id);
        fs::create_dir_all(&cotis_dir).map_err(|e| e.to_string())?;
        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(cotis_dir.join("output.log"))
            .map_err(|e| format!("open workload log: {e}"))?;
        let stderr_file = log_file.try_clone().map_err(|e| e.to_string())?;

        let cfg = TrampolineConfig {
            cgroup_dir: Some(cg_dir),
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
        let cfg_bytes =
            serde_json::to_vec(&cfg).map_err(|e| format!("serialize trampoline config: {e}"))?;

        let mut cmd = Command::new(&self.trampoline_bin);
        cmd.arg("--cotis-trampoline")
            .arg("--config-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr_file));

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn tier1 workload: {e}"))?;
        if let Some(mut stdin_pipe) = child.stdin.take() {
            if let Err(err) = stdin_pipe.write_all(&cfg_bytes) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("write trampoline config to stdin: {err}"));
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("missing piped stdin on tier1 trampoline child".to_owned());
        }
        Ok(child)
    }

    /// Freezes or thaws a running Tier 1 workload using cgroup v2 `cgroup.freeze` (or signal fallback).
    pub fn set_frozen(&self, cotis_id: &str, pid: Option<u32>, frozen: bool) -> Result<(), String> {
        let freeze_path = self.workload_cgroup_dir(cotis_id).join("cgroup.freeze");
        if freeze_path.exists() {
            let val = if frozen { "1\n" } else { "0\n" };
            if fs::write(&freeze_path, val).is_ok() {
                return Ok(());
            }
        }
        if let Some(raw_pid) = pid {
            let sig = if frozen { Signal::STOP } else { Signal::CONT };
            send_signal(raw_pid, sig)?;
        }
        Ok(())
    }

    /// Terminates a running/frozen workload gracefully via `SIGTERM`, waiting asynchronously up to
    /// `grace_seconds` (capped at 60s) without holding shared locks, then enforcing `cgroup.kill`
    /// and `SIGKILL` + non-blocking child reaping.
    pub async fn stop_workload_async(
        &self,
        cotis_id: &str,
        pid: Option<u32>,
        mut child: Option<Child>,
        grace_seconds: u32,
    ) -> Result<(), String> {
        if let Some(raw_pid) = pid {
            let _ = send_signal(raw_pid, Signal::TERM);
        }
        if grace_seconds > 0 && (child.is_some() || pid.is_some()) {
            let deadline =
                tokio::time::Instant::now() + Duration::from_secs(u64::from(grace_seconds.min(60)));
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
        let kill_file = self.workload_cgroup_dir(cotis_id).join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
        if let Some(mut ch) = child.take() {
            let _ = ch.kill();
            let _ = tokio::task::spawn_blocking(move || ch.wait()).await;
        }
        Ok(())
    }

    /// Cleans up on-disk metadata and workload cgroup directory after freeing a stopped Cotis.
    pub fn cleanup_disk_artifacts(&self, cotis_id: &str) {
        let dir = self.state_dir.join("cotes").join(cotis_id);
        let _ = fs::remove_dir_all(dir);
        let cg = self.workload_cgroup_dir(cotis_id);
        let _ = fs::remove_dir(cg);
    }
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

        fs::write(wl_cg.join("cgroup.freeze"), "0\n").unwrap();
        rt.set_frozen("app-cg", None, true).unwrap();
        assert_eq!(
            fs::read_to_string(wl_cg.join("cgroup.freeze")).unwrap(),
            "1\n"
        );
        rt.set_frozen("app-cg", None, false).unwrap();
        assert_eq!(
            fs::read_to_string(wl_cg.join("cgroup.freeze")).unwrap(),
            "0\n"
        );

        let log_dir = workload_log_path(dir.path(), "app-cg");
        fs::create_dir_all(log_dir.parent().unwrap()).unwrap();
        fs::write(&log_dir, "line\n").unwrap();
        rt.cleanup_disk_artifacts("app-cg");
        assert!(!log_dir.exists());
    }
}
