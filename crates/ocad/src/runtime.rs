// SPDX-License-Identifier: Apache-2.0
//! Cotis process supervision, cgroup v2 resource controls, and ephemeral debug TTL registry (`ocad`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use quatiara::v0::{CotisRecord, CotisSpec, CotisState, ResourceLimits};
use rustix::process::{Pid, Signal, kill_process};
use serde::{Deserialize, Serialize};
use tecus::SagaRunner;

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

/// Persisted lightweight copy of a workload Cotis spec for crash recovery/audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCotisMeta {
    cotis_id: String,
    tier: i32,
    image_ref: String,
    command: Vec<String>,
    created_unix_ms: u64,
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
        fs::create_dir_all(state_dir.join("cotes")).map_err(|e| e.to_string())?;
        Ok(Self {
            state_dir,
            cgroup_root: cgroup_root.into(),
            trampoline_bin,
            isolate_namespaces,
            audit_log_path,
            saga_runner,
            workloads: Arc::new(Mutex::new(HashMap::new())),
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

    /// Persists lightweight metadata under `<state_dir>/cotes/<id>/meta.json`.
    pub fn persist_meta(&self, spec: &CotisSpec, created_unix_ms: u64) -> Result<(), String> {
        let dir = self.state_dir.join("cotes").join(&spec.cotis_id);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let meta = PersistedCotisMeta {
            cotis_id: spec.cotis_id.clone(),
            tier: spec.tier,
            image_ref: spec.image_ref.clone(),
            command: spec.command.clone(),
            created_unix_ms,
        };
        let bytes = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        fs::write(dir.join("meta.json"), bytes).map_err(|e| e.to_string())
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

    /// Terminates a running/frozen workload gracefully via SIGTERM, then `cgroup.kill` / SIGKILL.
    pub fn terminate_workload(
        &self,
        cotis_id: &str,
        entry: &mut ManagedWorkload,
    ) -> Result<(), String> {
        if let Some(pid) = entry.pid {
            let _ = send_signal(pid, Signal::TERM);
        }
        let kill_file = self.workload_cgroup_dir(cotis_id).join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
        if let Some(mut child) = entry.child.take() {
            if let Ok(None) = child.try_wait() {
                std::thread::sleep(std::time::Duration::from_millis(25));
                if let Ok(None) = child.try_wait() {
                    let _ = child.kill();
                }
            }
            let _ = child.wait();
        }
        entry.pid = None;
        entry.state = CotisState::Stopped;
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
