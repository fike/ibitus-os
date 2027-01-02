// SPDX-License-Identifier: Apache-2.0
//! Bounded synchronous supervision loop for System Cotes (`ipisd`, ADR-0003).

use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal, wait};
use thiserror::Error;

use crate::cgroup::{CgroupError, CgroupV2Manager};
use crate::manifest::{DEFAULT_READY_TIMEOUT_MS, SystemCotisSpec};

/// Fixed capacity of the supervisor event ring buffer to prevent heap growth in PID 1.
pub const MAX_EVENTS: usize = 256;

/// Default healthy uptime window after which `consecutive_failures` resets to zero.
pub const DEFAULT_HEALTHY_RESET_MS: u64 = 30_000;

/// Default bounded `SIGTERM -> cgroup.kill` grace window during host power transitions.
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 2_000;

/// Typed supervisor lifecycle event stored in the bounded ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    /// System Cotis spawned with OS PID.
    Started {
        /// Spawned child process ID.
        pid: u32,
    },
    /// System Cotis exited and will be restarted after backoff.
    Exited {
        /// Process exit code (if available).
        code: i32,
        /// Scheduled restart backoff in milliseconds.
        backoff_ms: u64,
    },
    /// System Cotis failed to provision, spawn, or attach to its cgroup.
    SpawnFailed {
        /// Scheduled retry backoff in milliseconds.
        backoff_ms: u64,
    },
    /// Restart rate exceeded circuit-breaker threshold; compartment paused.
    CircuitOpened {
        /// Consecutive failures recorded.
        failures: u32,
    },
    /// Readiness wait for a dependency timed out; starting in degraded mode without deadlock.
    ReadinessTimeout {
        /// Blocking dependency name whose readiness gate expired.
        dependency: String,
    },
}

/// Entry recorded in `Supervisor`'s fixed-size ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CotisEvent {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// System Cotis identifier.
    pub cotis_name: String,
    /// Lifecycle transition detail.
    pub kind: EventKind,
}

/// Configuration bounds for `Supervisor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorConfig {
    /// Maximum consecutive failures before a Cotis circuit-breaks (0 disables breaking).
    pub max_consecutive_failures: u32,
    /// Poll tick interval in milliseconds when waiting on child exits.
    pub tick_ms: u64,
    /// Continuous healthy uptime in milliseconds required to reset `consecutive_failures`.
    pub healthy_reset_ms: u64,
    /// Maximum grace window in milliseconds between `SIGTERM` and `cgroup.kill` on shutdown.
    pub shutdown_grace_ms: u64,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_consecutive_failures: 0,
            tick_ms: 50,
            healthy_reset_ms: DEFAULT_HEALTHY_RESET_MS,
            shutdown_grace_ms: DEFAULT_SHUTDOWN_GRACE_MS,
        }
    }
}

/// Errors produced by `ipisd` supervision operations.
#[derive(Debug, Error)]
pub enum SupervisorError {
    /// Underlying cgroup v2 operation failed.
    #[error(transparent)]
    Cgroup(#[from] CgroupError),
    /// Failed to spawn or poll a System Cotis child process.
    #[error("process driver error for '{cotis}': {message}")]
    Process {
        /// Target System Cotis name.
        cotis: String,
        /// Diagnostic failure string.
        message: String,
    },
}

/// Abstraction over process spawning, exit polling, orphan reaping, and termination.
pub trait ProcessDriver {
    /// Spawns the binary specified by `spec` and returns its numeric PID.
    fn spawn(&mut self, spec: &SystemCotisSpec) -> Result<u32, String>;

    /// Non-blocking check whether `pid` has exited (`Some(exit_code)` or `None` if still alive).
    fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String>;

    /// Reaps any exited children/orphaned grandchildren (`waitpid(-1, WNOHANG)`), caching direct
    /// child exit statuses so `poll_exit` never encounters `ECHILD`.
    fn reap_orphans(&mut self) -> u32;

    /// Requests graceful termination (`SIGTERM`) of `pid`.
    fn terminate(&mut self, pid: u32) -> Result<(), String>;

    /// Forces immediate termination (`SIGKILL`) of `pid`.
    fn force_kill(&mut self, pid: u32) -> Result<(), String> {
        self.terminate(pid)
    }

    /// Advances time or sleeps between synchronous supervisor ticks.
    fn sleep_ms(&mut self, ms: u64);

    /// Returns monotonic elapsed milliseconds since driver initialization.
    fn now_ms(&self) -> u64;

    /// Exposes `(pid, pidfd)` handles for live children so an `epoll` loop can observe exits
    /// without polling or PID-reuse races.
    fn active_pidfds(&self) -> Vec<(u32, BorrowedFd<'_>)> {
        Vec::new()
    }

    /// Non-blocking readiness check verifying `path` exists as a socket or regular file.
    fn path_ready(&self, path: &Path) -> bool {
        rustix::fs::lstat(path).is_ok_and(|st| {
            matches!(
                rustix::fs::FileType::from_raw_mode(st.st_mode),
                rustix::fs::FileType::Socket | rustix::fs::FileType::RegularFile
            )
        })
    }
}

/// Builds the OS `Command` for spawning `spec`, always routing through `self_exe --cotis-exec`
/// so session isolation, cgroup attachment, FD validation, and privilege/capability dropping run
/// before `exec`.
#[must_use]
pub fn build_spawn_command(
    spec: &SystemCotisSpec,
    self_exe: &Path,
    cgroup_procs: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(self_exe);
    cmd.arg("--cotis-exec");
    if let Some(procs) = cgroup_procs {
        cmd.arg("--cgroup-procs").arg(procs);
    }
    if let Some(uid) = spec.uid {
        cmd.arg("--uid").arg(uid.to_string());
    }
    if let Some(gid) = spec.gid {
        cmd.arg("--gid").arg(gid.to_string());
    }
    for sup in &spec.supplementary_gids {
        cmd.arg("--sup-gid").arg(sup.to_string());
    }
    for cap in &spec.capabilities {
        cmd.arg("--cap").arg(cap);
    }
    cmd.arg("--").arg(&spec.exec_path).args(&spec.args);
    cmd
}

/// Production synchronous process driver built on `std::process` and `rustix::process`.
pub struct RustixProcessDriver {
    children: HashMap<u32, Child>,
    pidfds: HashMap<u32, OwnedFd>,
    reaped_exits: HashMap<u32, i32>,
    epoch: Instant,
    cotis_exec_bin: Option<PathBuf>,
    cgroup_root: Option<PathBuf>,
    #[cfg(test)]
    direct_for_test: bool,
}

impl Default for RustixProcessDriver {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            pidfds: HashMap::new(),
            reaped_exits: HashMap::new(),
            epoch: Instant::now(),
            cotis_exec_bin: None,
            cgroup_root: None,
            #[cfg(test)]
            direct_for_test: false,
        }
    }
}

impl RustixProcessDriver {
    /// Creates a driver that passes `<cgroup_root>/system/<name>/cgroup.procs` to `--cotis-exec`
    /// so every spawned System Cotis moves into its leaf cgroup before `exec`.
    #[must_use]
    pub fn new_with_cgroup_root(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            children: HashMap::new(),
            pidfds: HashMap::new(),
            reaped_exits: HashMap::new(),
            epoch: Instant::now(),
            cotis_exec_bin: std::env::current_exe().ok(),
            cgroup_root: Some(cgroup_root.into()),
            #[cfg(test)]
            direct_for_test: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_direct_for_test() -> Self {
        Self {
            direct_for_test: true,
            ..Self::default()
        }
    }

    fn send_signal(&self, pid: u32, signal: Signal) -> Result<(), String> {
        if let Some(pfd) = self.pidfds.get(&pid) {
            return pidfd_send_signal(pfd, signal).map_err(|e| e.to_string());
        }
        let raw = i32::try_from(pid).map_err(|_| "pid out of i32 range".to_owned())?;
        let Some(rustix_pid) = Pid::from_raw(raw) else {
            return Err("invalid pid 0".to_owned());
        };
        kill_process(rustix_pid, signal).map_err(|e| e.to_string())
    }
}

impl ProcessDriver for RustixProcessDriver {
    fn spawn(&mut self, spec: &SystemCotisSpec) -> Result<u32, String> {
        #[cfg(test)]
        let mut cmd = if self.direct_for_test {
            let mut direct = Command::new(&spec.exec_path);
            direct.args(&spec.args);
            direct
        } else {
            let self_exe = match self.cotis_exec_bin.clone() {
                Some(path) => path,
                None => std::env::current_exe().map_err(|e| e.to_string())?,
            };
            let cgroup_procs = self
                .cgroup_root
                .as_ref()
                .map(|root| crate::cgroup::cotis_cgroup_procs_path(root, &spec.name))
                .transpose()
                .map_err(|e| e.to_string())?;
            build_spawn_command(spec, &self_exe, cgroup_procs.as_deref())
        };
        #[cfg(not(test))]
        let mut cmd = {
            let self_exe = match self.cotis_exec_bin.clone() {
                Some(path) => path,
                None => std::env::current_exe().map_err(|e| e.to_string())?,
            };
            let cgroup_procs = self
                .cgroup_root
                .as_ref()
                .map(|root| crate::cgroup::cotis_cgroup_procs_path(root, &spec.name))
                .transpose()
                .map_err(|e| e.to_string())?;
            build_spawn_command(spec, &self_exe, cgroup_procs.as_deref())
        };

        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let pid = child.id();
        self.reaped_exits.remove(&pid);
        self.pidfds.remove(&pid);
        if let Ok(raw_pid) = i32::try_from(pid)
            && let Some(rustix_pid) = Pid::from_raw(raw_pid)
            && let Ok(pfd) = pidfd_open(rustix_pid, PidfdFlags::NONBLOCK)
        {
            self.pidfds.insert(pid, pfd);
        }
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String> {
        if let Some(code) = self.reaped_exits.remove(&pid) {
            self.pidfds.remove(&pid);
            return Ok(Some(code));
        }
        let Some(child) = self.children.get_mut(&pid) else {
            self.pidfds.remove(&pid);
            return Ok(Some(-1));
        };
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => {
                self.children.remove(&pid);
                self.pidfds.remove(&pid);
                Ok(Some(status.code().unwrap_or(-1)))
            }
            None => Ok(None),
        }
    }

    fn reap_orphans(&mut self) -> u32 {
        let mut reaped = 0u32;
        loop {
            match wait(rustix::process::WaitOptions::NOHANG) {
                Ok(Some((pid, status))) => {
                    reaped = reaped.saturating_add(1);
                    let raw_pid = pid.as_raw_nonzero().get();
                    if let Ok(u32_pid) = u32::try_from(raw_pid)
                        && self.children.remove(&u32_pid).is_some()
                    {
                        self.pidfds.remove(&u32_pid);
                        let code = status
                            .exit_status()
                            .or_else(|| {
                                status
                                    .terminating_signal()
                                    .map(|sig| 128i32.saturating_add(sig))
                            })
                            .unwrap_or(-1);
                        self.reaped_exits.insert(u32_pid, code);
                    }
                }
                Ok(None) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            }
        }
        reaped
    }

    fn terminate(&mut self, pid: u32) -> Result<(), String> {
        self.send_signal(pid, Signal::TERM)
    }

    fn force_kill(&mut self, pid: u32) -> Result<(), String> {
        self.send_signal(pid, Signal::KILL)
    }

    fn active_pidfds(&self) -> Vec<(u32, BorrowedFd<'_>)> {
        self.pidfds
            .iter()
            .map(|(&pid, fd)| (pid, fd.as_fd()))
            .collect()
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone)]
struct ManagedCotis {
    spec: SystemCotisSpec,
    pid: Option<u32>,
    restart_count: u64,
    consecutive_failures: u32,
    circuit_open: bool,
    started_at_ms: Option<u64>,
    next_restart_at_ms: Option<u64>,
    pending_deps: bool,
    dep_wait_started_at_ms: Option<u64>,
}

const MAX_PENDING_REAP: usize = 64;
const ATTACH_FAIL_TERM_GRACE_MS: u64 = 100;
const ATTACH_FAIL_KILL_REAP_MS: u64 = 50;
const ATTACH_FAIL_POLL_MS: u64 = 10;

/// Bounded synchronous System Cotis supervisor (`ipisd`).
pub struct Supervisor<D: ProcessDriver> {
    driver: D,
    cgroup: CgroupV2Manager,
    config: SupervisorConfig,
    cotes: Vec<ManagedCotis>,
    events: VecDeque<CotisEvent>,
    pending_reap: VecDeque<u32>,
    next_seq: u64,
}

impl<D: ProcessDriver> Supervisor<D> {
    /// Creates a new `Supervisor` managing `specs` under `cgroup`.
    pub fn new(
        driver: D,
        cgroup: CgroupV2Manager,
        specs: Vec<SystemCotisSpec>,
        config: SupervisorConfig,
    ) -> Self {
        let cotes = specs
            .into_iter()
            .map(|spec| ManagedCotis {
                spec,
                pid: None,
                restart_count: 0,
                consecutive_failures: 0,
                circuit_open: false,
                started_at_ms: None,
                next_restart_at_ms: None,
                pending_deps: false,
                dep_wait_started_at_ms: None,
            })
            .collect();
        Self {
            driver,
            cgroup,
            config,
            cotes,
            events: VecDeque::with_capacity(MAX_EVENTS),
            pending_reap: VecDeque::new(),
            next_seq: 0,
        }
    }

    /// Provisions cgroup v2 directories and attempts to spawn every ready System Cotis once,
    /// deferring Cotes with unsatisfied `after` / `ready_path` dependencies non-blockingly so
    /// watchdog petting continues uninterrupted.
    pub fn start_all(&mut self) -> Result<(), SupervisorError> {
        let now = self.driver.now_ms();
        for cotis in &mut self.cotes {
            cotis.pending_deps = false;
            cotis.dep_wait_started_at_ms = None;
        }
        for idx in 0..self.cotes.len() {
            if self.dependencies_blocking_name(idx).is_some() {
                if let Some(cotis) = self.cotes.get_mut(idx) {
                    cotis.pending_deps = true;
                    cotis.dep_wait_started_at_ms = Some(now);
                }
                continue;
            }
            if let Err(err) = self.try_spawn_cotis(idx, now, false) {
                eprintln!("ipisd supervisor start warning: {err}");
            }
        }
        Ok(())
    }

    fn dependencies_blocking_name(&self, idx: usize) -> Option<String> {
        let spec = &self.cotes.get(idx)?.spec;
        for dep_name in &spec.after {
            let Some(dep) = self.cotes.iter().find(|c| &c.spec.name == dep_name) else {
                return Some(dep_name.clone());
            };
            if dep.pid.is_none() {
                return Some(dep_name.clone());
            }
            if let Some(ref ready_path) = dep.spec.ready_path
                && !self.driver.path_ready(Path::new(ready_path))
            {
                return Some(dep_name.clone());
            }
        }
        None
    }

    /// Executes one non-blocking synchronous reaping, readiness-DAG dispatch, deadline-restart,
    /// and uptime-reset tick across all System Cotes, isolating per-Cotis failures so siblings
    /// remain supervised.
    pub fn tick(&mut self) -> Result<(), SupervisorError> {
        let _ = self.driver.reap_orphans();
        self.drain_pending_reap();
        let now = self.driver.now_ms();

        for idx in 0..self.cotes.len() {
            let Some(cotis) = self.cotes.get(idx) else {
                continue;
            };
            if cotis.circuit_open {
                continue;
            }
            let name = cotis.spec.name.clone();
            let active_pid = cotis.pid;
            let restart_due = cotis.next_restart_at_ms;
            let failures_before = cotis.consecutive_failures;
            let started_at = cotis.started_at_ms;
            let pending_deps = cotis.pending_deps;
            let dep_wait_start = cotis.dep_wait_started_at_ms;
            let ready_timeout_ms = if cotis.spec.ready_timeout_ms == 0 {
                DEFAULT_READY_TIMEOUT_MS
            } else {
                cotis.spec.ready_timeout_ms
            };

            if let Some(pid) = active_pid {
                let exit_opt = match self.driver.poll_exit(pid) {
                    Ok(exit) => exit,
                    Err(message) => {
                        eprintln!("ipisd supervisor poll warning for '{name}': {message}");
                        continue;
                    }
                };

                if let Some(code) = exit_opt {
                    self.record_failure(idx, now, Some(code));
                } else if failures_before > 0
                    && let Some(started) = started_at
                    && now.saturating_sub(started) >= self.config.healthy_reset_ms
                    && let Some(cotis_mut) = self.cotes.get_mut(idx)
                {
                    cotis_mut.consecutive_failures = 0;
                }
            } else if pending_deps {
                match self.dependencies_blocking_name(idx) {
                    None => {
                        if let Some(cotis_mut) = self.cotes.get_mut(idx) {
                            cotis_mut.pending_deps = false;
                            cotis_mut.dep_wait_started_at_ms = None;
                        }
                        if let Err(err) = self.try_spawn_cotis(idx, now, false) {
                            eprintln!("ipisd supervisor start warning: {err}");
                        }
                    }
                    Some(blocking_dep) => {
                        let wait_start = dep_wait_start.unwrap_or(now);
                        if now.saturating_sub(wait_start) >= ready_timeout_ms {
                            eprintln!(
                                "ipisd supervisor readiness timeout for '{name}' waiting on '{blocking_dep}'; proceeding degraded"
                            );
                            self.push_event(
                                &name,
                                EventKind::ReadinessTimeout {
                                    dependency: blocking_dep,
                                },
                            );
                            if let Some(cotis_mut) = self.cotes.get_mut(idx) {
                                cotis_mut.pending_deps = false;
                                cotis_mut.dep_wait_started_at_ms = None;
                            }
                            if let Err(err) = self.try_spawn_cotis(idx, now, false) {
                                eprintln!("ipisd supervisor start warning: {err}");
                            }
                        }
                    }
                }
            } else if let Some(due) = restart_due
                && now >= due
                && let Err(err) = self.try_spawn_cotis(idx, now, true)
            {
                eprintln!("ipisd supervisor restart warning: {err}");
            }
        }

        Ok(())
    }

    fn try_spawn_cotis(
        &mut self,
        idx: usize,
        now: u64,
        is_restart: bool,
    ) -> Result<(), SupervisorError> {
        let Some(spec) = self.cotes.get(idx).map(|c| c.spec.clone()) else {
            return Ok(());
        };
        if let Err(err) =
            self.cgroup
                .provision_cotis(&spec.name, spec.memory_max_bytes, spec.pids_max)
        {
            self.record_failure(idx, now, None);
            return Err(SupervisorError::Cgroup(err));
        }
        if let Some(ref ready_path) = spec.ready_path {
            cleanup_stale_ready_path(Path::new(ready_path), Path::new("/run/ibitus"));
        }
        let pid = match self.driver.spawn(&spec) {
            Ok(pid) => pid,
            Err(message) => {
                self.record_failure(idx, now, None);
                return Err(SupervisorError::Process {
                    cotis: spec.name,
                    message,
                });
            }
        };
        if let Err(err) = self.cgroup.attach_pid(&spec.name, pid) {
            self.cleanup_unattached_pid(pid);
            let fail_now = self.driver.now_ms();
            self.record_failure(idx, fail_now, None);
            return Err(SupervisorError::Cgroup(err));
        }
        if let Some(cotis) = self.cotes.get_mut(idx) {
            cotis.pid = Some(pid);
            cotis.started_at_ms = Some(now);
            cotis.next_restart_at_ms = None;
            if is_restart {
                cotis.restart_count = cotis.restart_count.saturating_add(1);
            }
        }
        self.push_event(&spec.name, EventKind::Started { pid });
        Ok(())
    }

    fn cleanup_unattached_pid(&mut self, pid: u32) {
        let _ = self.driver.terminate(pid);
        let term_deadline = self
            .driver
            .now_ms()
            .saturating_add(ATTACH_FAIL_TERM_GRACE_MS);
        loop {
            let _ = self.driver.reap_orphans();
            if matches!(self.driver.poll_exit(pid), Ok(Some(_)) | Err(_)) {
                return;
            }
            if self.driver.now_ms() >= term_deadline {
                break;
            }
            self.driver.sleep_ms(ATTACH_FAIL_POLL_MS);
        }

        let _ = self.driver.force_kill(pid);
        let kill_deadline = self
            .driver
            .now_ms()
            .saturating_add(ATTACH_FAIL_KILL_REAP_MS);
        loop {
            let _ = self.driver.reap_orphans();
            if matches!(self.driver.poll_exit(pid), Ok(Some(_)) | Err(_)) {
                return;
            }
            if self.driver.now_ms() >= kill_deadline {
                break;
            }
            self.driver.sleep_ms(ATTACH_FAIL_POLL_MS);
        }

        self.drain_pending_reap();
        if self.pending_reap.len() >= MAX_PENDING_REAP
            && let Some(evicted) = self.pending_reap.pop_front()
        {
            eprintln!("ipisd supervisor warning: pending_reap full; evicting pid {evicted}");
        }
        self.pending_reap.push_back(pid);
    }

    fn drain_pending_reap(&mut self) {
        let count = self.pending_reap.len();
        for _ in 0..count {
            let Some(pid) = self.pending_reap.pop_front() else {
                break;
            };
            if matches!(self.driver.poll_exit(pid), Ok(None)) {
                let _ = self.driver.force_kill(pid);
                self.pending_reap.push_back(pid);
            }
        }
    }

    fn record_failure(&mut self, idx: usize, now: u64, exit_code: Option<i32>) {
        let Some(cotis) = self.cotes.get_mut(idx) else {
            return;
        };
        let name = cotis.spec.name.clone();
        let restart_on_failure = cotis.spec.restart_on_failure;
        cotis.pid = None;
        cotis.started_at_ms = None;
        cotis.consecutive_failures = cotis.consecutive_failures.saturating_add(1);
        let failures = cotis.consecutive_failures;
        let backoff_ms = exponential_backoff_ms(failures);

        let kind = match exit_code {
            Some(code) => EventKind::Exited { code, backoff_ms },
            None => EventKind::SpawnFailed { backoff_ms },
        };

        let open_circuit = self.config.max_consecutive_failures > 0
            && failures >= self.config.max_consecutive_failures;
        if open_circuit {
            cotis.circuit_open = true;
            cotis.next_restart_at_ms = None;
        } else if restart_on_failure {
            cotis.next_restart_at_ms = Some(now.saturating_add(backoff_ms));
        }

        self.push_event(&name, kind);
        if open_circuit {
            self.push_event(&name, EventKind::CircuitOpened { failures });
        }
    }

    /// Gracefully stops all supervised System Cotes with a bounded `SIGTERM` drain window
    /// before enforcing `cgroup.kill` on every Cotis and waiting up to `500ms` for cgroups to drain.
    pub fn shutdown_all(&mut self) -> Result<(), SupervisorError> {
        for cotis in &self.cotes {
            if let Some(pid) = cotis.pid {
                let _ = self.driver.terminate(pid);
            }
        }

        let deadline = self
            .driver
            .now_ms()
            .saturating_add(self.config.shutdown_grace_ms);
        loop {
            let _ = self.driver.reap_orphans();
            let mut any_alive = false;
            for cotis in &mut self.cotes {
                if let Some(pid) = cotis.pid {
                    if matches!(self.driver.poll_exit(pid), Ok(Some(_)) | Err(_)) {
                        cotis.pid = None;
                        cotis.started_at_ms = None;
                    } else {
                        any_alive = true;
                    }
                }
            }
            if !any_alive || self.driver.now_ms() >= deadline {
                break;
            }
            self.driver.sleep_ms(25);
        }

        let mut first_err: Option<SupervisorError> = None;
        for cotis in &mut self.cotes {
            cotis.pid = None;
            cotis.started_at_ms = None;
            cotis.next_restart_at_ms = None;
            cotis.pending_deps = false;
            cotis.dep_wait_started_at_ms = None;
            if let Err(err) = self.cgroup.kill_cotis(&cotis.spec.name)
                && first_err.is_none()
            {
                first_err = Some(SupervisorError::Cgroup(err));
            }
        }

        let drain_deadline = self.driver.now_ms().saturating_add(500);
        loop {
            let _ = self.driver.reap_orphans();
            self.drain_pending_reap();
            let any_populated = self.cotes.iter().any(|c| {
                self.cgroup
                    .is_cotis_populated(&c.spec.name)
                    .unwrap_or(false)
            });
            if !any_populated || self.driver.now_ms() >= drain_deadline {
                break;
            }
            self.driver.sleep_ms(25);
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Returns milliseconds until the next timer-driven supervisor action is due, or `None`
    /// when every System Cotis is healthy with no pending restarts, dependencies, or orphan reaps.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let now = self.driver.now_ms();
        let mut best: Option<u64> = (!self.pending_reap.is_empty()).then_some(50);
        let update_min = |slot: &mut Option<u64>, candidate: u64| {
            *slot = Some(slot.map_or(candidate, |cur| cur.min(candidate)));
        };

        for cotis in &self.cotes {
            if cotis.circuit_open {
                continue;
            }
            if let Some(due) = cotis.next_restart_at_ms {
                update_min(&mut best, due.saturating_sub(now));
            } else if cotis.pending_deps {
                let ready_timeout_ms = if cotis.spec.ready_timeout_ms == 0 {
                    DEFAULT_READY_TIMEOUT_MS
                } else {
                    cotis.spec.ready_timeout_ms
                };
                let wait_start = cotis.dep_wait_started_at_ms.unwrap_or(now);
                let remaining = ready_timeout_ms.saturating_sub(now.saturating_sub(wait_start));
                update_min(&mut best, remaining.min(100));
            } else if cotis.pid.is_some()
                && cotis.consecutive_failures > 0
                && let Some(started) = cotis.started_at_ms
            {
                let remaining = self
                    .config
                    .healthy_reset_ms
                    .saturating_sub(now.saturating_sub(started));
                update_min(&mut best, remaining);
            }
        }
        best
    }

    /// Returns restart count observed for `cotis_name`.
    #[must_use]
    pub fn restart_count(&self, cotis_name: &str) -> Option<u64> {
        self.cotes
            .iter()
            .find(|c| c.spec.name == cotis_name)
            .map(|c| c.restart_count)
    }

    /// Returns consecutive failure counter observed for `cotis_name`.
    #[must_use]
    pub fn consecutive_failures(&self, cotis_name: &str) -> Option<u32> {
        self.cotes
            .iter()
            .find(|c| c.spec.name == cotis_name)
            .map(|c| c.consecutive_failures)
    }

    /// Returns active PID observed for `cotis_name`.
    #[must_use]
    pub fn active_pid(&self, cotis_name: &str) -> Option<u32> {
        self.cotes
            .iter()
            .find(|c| c.spec.name == cotis_name)
            .and_then(|c| c.pid)
    }

    /// Returns whether `cotis_name` tripped its restart circuit breaker.
    #[must_use]
    pub fn is_circuit_open(&self, cotis_name: &str) -> bool {
        self.cotes
            .iter()
            .find(|c| c.spec.name == cotis_name)
            .is_some_and(|c| c.circuit_open)
    }

    /// Exposes the bounded ring buffer of supervisor events (`len() <= MAX_EVENTS`).
    #[must_use]
    pub fn events(&self) -> &VecDeque<CotisEvent> {
        &self.events
    }

    /// Returns immutable access to the underlying driver (primarily for test inspection).
    #[must_use]
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Returns mutable access to the underlying driver (primarily for test clock advancement).
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    fn push_event(&mut self, cotis_name: &str, kind: EventKind) {
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.events.push_back(CotisEvent {
            seq: self.next_seq,
            cotis_name: cotis_name.to_owned(),
            kind,
        });
    }
}

/// Computes bounded exponential backoff in milliseconds (`50ms * 2^(n-1)`, capped at `5000ms`).
#[must_use]
pub fn exponential_backoff_ms(consecutive_failures: u32) -> u64 {
    let shift = consecutive_failures.saturating_sub(1).min(7);
    50u64.checked_shl(shift).unwrap_or(5_000).min(5_000)
}

fn cleanup_stale_ready_path(path: &Path, allowed_root: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if !path.starts_with(allowed_root) {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_socket() || ft.is_file() {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use tempfile::tempdir;

    use super::*;

    struct MockDriver {
        next_pid: u32,
        crashed_names: HashSet<String>,
        fail_spawn_names: HashSet<String>,
        ignore_term_names: HashSet<String>,
        stuck_reap_names: HashSet<String>,
        exited_pids: HashSet<u32>,
        terminated_pids: Vec<u32>,
        killed_pids: Vec<u32>,
        pid_to_name: HashMap<u32, String>,
        ready_paths: HashSet<PathBuf>,
        sleep_calls: u64,
        clock_ms: u64,
    }

    impl Default for MockDriver {
        fn default() -> Self {
            Self {
                next_pid: 100,
                crashed_names: HashSet::new(),
                fail_spawn_names: HashSet::new(),
                ignore_term_names: HashSet::new(),
                stuck_reap_names: HashSet::new(),
                exited_pids: HashSet::new(),
                terminated_pids: Vec::new(),
                killed_pids: Vec::new(),
                pid_to_name: HashMap::new(),
                ready_paths: HashSet::new(),
                sleep_calls: 0,
                clock_ms: 0,
            }
        }
    }

    impl MockDriver {
        fn advance_ms(&mut self, ms: u64) {
            self.clock_ms = self.clock_ms.saturating_add(ms);
        }
    }

    impl ProcessDriver for MockDriver {
        fn spawn(&mut self, spec: &SystemCotisSpec) -> Result<u32, String> {
            if self.fail_spawn_names.contains(&spec.name) {
                return Err("injected spawn failure".to_owned());
            }
            self.next_pid += 1;
            let pid = self.next_pid;
            self.pid_to_name.insert(pid, spec.name.clone());
            Ok(pid)
        }

        fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String> {
            if self.exited_pids.remove(&pid) {
                self.pid_to_name.remove(&pid);
                return Ok(Some(0));
            }
            if let Some(name) = self.pid_to_name.get(&pid)
                && self.crashed_names.contains(name)
            {
                self.pid_to_name.remove(&pid);
                return Ok(Some(137));
            }
            Ok(None)
        }

        fn reap_orphans(&mut self) -> u32 {
            0
        }

        fn terminate(&mut self, pid: u32) -> Result<(), String> {
            self.terminated_pids.push(pid);
            let ignores_term = self
                .pid_to_name
                .get(&pid)
                .is_some_and(|n| self.ignore_term_names.contains(n));
            if !ignores_term {
                self.exited_pids.insert(pid);
            }
            Ok(())
        }

        fn force_kill(&mut self, pid: u32) -> Result<(), String> {
            self.killed_pids.push(pid);
            let stuck = self
                .pid_to_name
                .get(&pid)
                .is_some_and(|n| self.stuck_reap_names.contains(n));
            if !stuck {
                self.exited_pids.insert(pid);
            }
            Ok(())
        }

        fn sleep_ms(&mut self, ms: u64) {
            self.sleep_calls += 1;
            self.clock_ms = self.clock_ms.saturating_add(ms);
        }

        fn now_ms(&self) -> u64 {
            self.clock_ms
        }

        fn path_ready(&self, path: &Path) -> bool {
            self.ready_paths.contains(path)
        }
    }

    fn sample_specs() -> Vec<SystemCotisSpec> {
        vec![
            SystemCotisSpec {
                name: "arond".to_owned(),
                exec_path: "/usr/libexec/ibitus/arond".to_owned(),
                args: vec![],
                memory_max_bytes: 67_108_864,
                pids_max: 64,
                restart_on_failure: true,
                uid: None,
                gid: None,
                supplementary_gids: vec![],
                capabilities: vec![],
                after: vec![],
                ready_path: None,
                ready_timeout_ms: 0,
            },
            SystemCotisSpec {
                name: "oquenad".to_owned(),
                exec_path: "/usr/libexec/ibitus/oquenad".to_owned(),
                args: vec![],
                memory_max_bytes: 134_217_728,
                pids_max: 128,
                restart_on_failure: true,
                uid: None,
                gid: None,
                supplementary_gids: vec![],
                capabilities: vec![],
                after: vec![],
                ready_path: None,
                ready_timeout_ms: 0,
            },
        ]
    }

    #[test]
    fn survives_1000_oquenad_restarts_with_nonblocking_deadlines_and_healthy_reset() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut driver = MockDriver::default();
        driver.crashed_names.insert("oquenad".to_owned());

        let mut sup = Supervisor::new(driver, cg, sample_specs(), SupervisorConfig::default());
        sup.start_all().unwrap();

        let arond_pid_initial = sup.active_pid("arond").unwrap();

        // One tick records exit; deadline hasn't elapsed yet so restart is deferred without blocking.
        sup.tick().unwrap();
        assert_eq!(sup.active_pid("oquenad"), None);
        assert_eq!(sup.driver().sleep_calls, 0);

        sup.driver_mut().advance_ms(49);
        sup.tick().unwrap();
        assert_eq!(sup.active_pid("oquenad"), None);

        sup.driver_mut().advance_ms(1);
        sup.tick().unwrap();
        assert!(sup.active_pid("oquenad").is_some());
        assert_eq!(sup.restart_count("oquenad"), Some(1));
        assert_eq!(sup.driver().sleep_calls, 0);

        for _ in 1..1_000 {
            sup.tick().unwrap();
            sup.driver_mut().advance_ms(5_000);
            sup.tick().unwrap();
        }

        // PoC-1 requirement: 1,000 forced restarts without blocking tick(), affecting arond, or growing event ring.
        assert_eq!(sup.restart_count("oquenad"), Some(1_000));
        assert_eq!(sup.restart_count("arond"), Some(0));
        assert_eq!(sup.active_pid("arond"), Some(arond_pid_initial));
        assert_eq!(sup.events().len(), MAX_EVENTS);
        assert!(sup.events().capacity() >= MAX_EVENTS);
        assert_eq!(sup.driver().sleep_calls, 0);

        // Once oquenad stops crashing and stays healthy past healthy_reset_ms, failures reset to 0.
        sup.driver_mut().crashed_names.remove("oquenad");
        sup.driver_mut().advance_ms(DEFAULT_HEALTHY_RESET_MS);
        sup.tick().unwrap();
        assert_eq!(sup.consecutive_failures("oquenad"), Some(0));

        sup.shutdown_all().unwrap();
        assert_eq!(sup.active_pid("arond"), None);
    }

    #[test]
    fn opens_circuit_breaker_bounds_backoff_and_builds_confined_command() {
        assert_eq!(exponential_backoff_ms(1), 50);
        assert_eq!(exponential_backoff_ms(4), 400);
        assert_eq!(exponential_backoff_ms(10), 5_000);

        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut driver = MockDriver::default();
        driver.crashed_names.insert("oquenad".to_owned());

        let mut sup = Supervisor::new(
            driver,
            cg,
            sample_specs(),
            SupervisorConfig {
                max_consecutive_failures: 3,
                tick_ms: 10,
                healthy_reset_ms: 1_000,
                shutdown_grace_ms: 100,
            },
        );
        sup.start_all().unwrap();

        for _ in 0..5 {
            sup.tick().unwrap();
            sup.driver_mut().advance_ms(5_000);
        }

        assert!(sup.is_circuit_open("oquenad"));
        assert!(!sup.is_circuit_open("arond"));
        assert_eq!(sup.restart_count("oquenad"), Some(2));

        // Verify confined command ALWAYS builds `--cotis-exec` wrapper cleanly, with optional `--cgroup-procs`.
        let mut confined = sample_specs()[0].clone();
        confined.uid = Some(1001);
        confined.gid = Some(1001);
        confined.supplementary_gids = vec![1000];
        confined.capabilities = vec!["CAP_NET_ADMIN".to_owned()];
        let cmd = build_spawn_command(
            &confined,
            Path::new("/usr/libexec/ibitus/ipisd"),
            Some(Path::new("/sys/fs/cgroup/system/arond/cgroup.procs")),
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--cotis-exec",
                "--cgroup-procs",
                "/sys/fs/cgroup/system/arond/cgroup.procs",
                "--uid",
                "1001",
                "--gid",
                "1001",
                "--sup-gid",
                "1000",
                "--cap",
                "CAP_NET_ADMIN",
                "--",
                "/usr/libexec/ibitus/arond",
            ]
        );

        let unconfined = sample_specs()[1].clone();
        let ucmd = build_spawn_command(&unconfined, Path::new("/usr/libexec/ibitus/ipisd"), None);
        let uargs: Vec<_> = ucmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            uargs,
            vec!["--cotis-exec", "--", "/usr/libexec/ibitus/oquenad"]
        );
    }

    #[test]
    fn rustix_driver_reaps_exited_child_without_echild_panic_and_restarts() {
        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let specs = vec![SystemCotisSpec {
            name: "probe".to_owned(),
            exec_path: exe,
            args: vec![
                "--exact".to_owned(),
                "__nonexistent_ipisd_probe__".to_owned(),
            ],
            memory_max_bytes: 16_777_216,
            pids_max: 16,
            restart_on_failure: true,
            uid: None,
            gid: None,
            supplementary_gids: vec![],
            capabilities: vec![],
            after: vec![],
            ready_path: None,
            ready_timeout_ms: 0,
        }];

        let mut sup = Supervisor::new(
            RustixProcessDriver::new_direct_for_test(),
            cg,
            specs,
            SupervisorConfig {
                max_consecutive_failures: 5,
                tick_ms: 10,
                healthy_reset_ms: 30_000,
                shutdown_grace_ms: 150,
            },
        );
        sup.start_all().unwrap();
        let first_pid = sup.active_pid("probe").unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            sup.tick()
                .expect("tick must never fail with ECHILD when reap_orphans collects child");
            if sup.active_pid("probe").is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sup.active_pid("probe"), None);

        std::thread::sleep(Duration::from_millis(70));
        sup.tick().expect("restart tick succeeds");
        let second_pid = sup.active_pid("probe").expect("restarted child PID");
        assert_ne!(first_pid, second_pid);
        assert_eq!(sup.restart_count("probe"), Some(1));

        sup.shutdown_all().unwrap();
    }

    #[test]
    fn isolates_spawn_failures_opens_circuit_breaker_and_cleans_leaked_pid_on_attach_error() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut driver = MockDriver::default();
        driver.fail_spawn_names.insert("arond".to_owned());

        let mut sup = Supervisor::new(
            driver,
            cg,
            sample_specs(),
            SupervisorConfig {
                max_consecutive_failures: 2,
                tick_ms: 10,
                healthy_reset_ms: 1_000,
                shutdown_grace_ms: 50,
            },
        );
        sup.start_all().unwrap();

        // Failing arond must not prevent sibling oquenad from starting.
        assert_eq!(sup.active_pid("arond"), None);
        assert!(sup.active_pid("oquenad").is_some());
        assert_eq!(sup.consecutive_failures("arond"), Some(1));
        assert!(sup.events().iter().any(|e| {
            e.cotis_name == "arond" && matches!(e.kind, EventKind::SpawnFailed { backoff_ms: 50 })
        }));

        sup.driver_mut().advance_ms(50);
        sup.tick().unwrap();
        assert!(sup.is_circuit_open("arond"));
        assert!(sup.active_pid("oquenad").is_some());

        // Turn cgroup.procs into a directory so attach_pid fails after spawn; driver must terminate leaked PID.
        let leaked_dir = tempdir().unwrap();
        let leaked_cg = CgroupV2Manager::new(leaked_dir.path());
        leaked_cg.init_root_leaf("init.scope", 1).unwrap();
        let arond_procs = leaked_dir.path().join("system/arond/cgroup.procs");
        std::fs::create_dir_all(&arond_procs).unwrap();
        let mut sup2 = Supervisor::new(
            MockDriver::default(),
            leaked_cg,
            sample_specs(),
            SupervisorConfig::default(),
        );
        sup2.start_all().unwrap();
        assert_eq!(sup2.active_pid("arond"), None);
        assert!(sup2.active_pid("oquenad").is_some());
        assert_eq!(sup2.driver().terminated_pids, vec![101]);
        assert!(sup2.driver().killed_pids.is_empty());
        assert!(sup2.pending_reap.is_empty());

        // SR-14: SIGTERM ignored -> SIGKILL escalation -> reaped cleanly.
        let kill_dir = tempdir().unwrap();
        let kill_cg = CgroupV2Manager::new(kill_dir.path());
        kill_cg.init_root_leaf("init.scope", 1).unwrap();
        std::fs::create_dir_all(kill_dir.path().join("system/arond/cgroup.procs")).unwrap();
        let mut kill_drv = MockDriver::default();
        kill_drv.ignore_term_names.insert("arond".to_owned());
        let mut sup3 = Supervisor::new(
            kill_drv,
            kill_cg,
            sample_specs(),
            SupervisorConfig::default(),
        );
        sup3.start_all().unwrap();
        assert_eq!(sup3.driver().terminated_pids, vec![101]);
        assert_eq!(sup3.driver().killed_pids, vec![101]);
        assert!(sup3.pending_reap.is_empty());

        // SR-14: Stuck past SIGKILL window -> retained in pending_reap -> reaped on next tick().
        let stuck_dir = tempdir().unwrap();
        let stuck_cg = CgroupV2Manager::new(stuck_dir.path());
        stuck_cg.init_root_leaf("init.scope", 1).unwrap();
        std::fs::create_dir_all(stuck_dir.path().join("system/arond/cgroup.procs")).unwrap();
        let mut stuck_drv = MockDriver::default();
        stuck_drv.ignore_term_names.insert("arond".to_owned());
        stuck_drv.stuck_reap_names.insert("arond".to_owned());
        let mut sup4 = Supervisor::new(
            stuck_drv,
            stuck_cg,
            sample_specs(),
            SupervisorConfig::default(),
        );
        sup4.start_all().unwrap();
        assert_eq!(
            sup4.pending_reap.iter().copied().collect::<Vec<_>>(),
            vec![101]
        );
        sup4.driver_mut().stuck_reap_names.clear();
        sup4.tick().unwrap();
        assert_eq!(sup4.driver().killed_pids, vec![101, 101]);
        sup4.tick().unwrap();
        assert!(sup4.pending_reap.is_empty());
    }

    #[test]
    fn rustix_driver_kills_and_reaps_child_when_attach_pid_fails() {
        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();
        std::fs::create_dir_all(dir.path().join("system/sleeper/cgroup.procs")).unwrap();

        let specs = vec![SystemCotisSpec {
            name: "sleeper".to_owned(),
            exec_path: "/bin/sleep".to_owned(),
            args: vec!["30".to_owned()],
            memory_max_bytes: 16_777_216,
            pids_max: 16,
            restart_on_failure: false,
            uid: None,
            gid: None,
            supplementary_gids: vec![],
            capabilities: vec![],
            after: vec![],
            ready_path: None,
            ready_timeout_ms: 0,
        }];

        let mut sup = Supervisor::new(
            RustixProcessDriver::new_direct_for_test(),
            cg,
            specs,
            SupervisorConfig::default(),
        );
        sup.start_all().unwrap();
        assert_eq!(sup.active_pid("sleeper"), None);
        assert!(sup.pending_reap.is_empty());
        assert!(sup.driver().children.is_empty());
        assert!(sup.driver().pidfds.is_empty());
        assert!(sup.driver().reaped_exits.is_empty());
    }

    #[test]
    fn computes_event_driven_next_deadline_and_cleans_pidfds() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut driver = MockDriver::default();
        driver.crashed_names.insert("oquenad".to_owned());
        let mut sup = Supervisor::new(driver, cg, sample_specs(), SupervisorConfig::default());
        sup.start_all().unwrap();
        assert_eq!(sup.next_deadline_ms(), None);

        // Exit schedules 50ms backoff deadline.
        sup.tick().unwrap();
        assert_eq!(sup.next_deadline_ms(), Some(50));
        sup.driver_mut().advance_ms(20);
        assert_eq!(sup.next_deadline_ms(), Some(30));

        // Restart transitions to healthy_reset_ms deadline until consecutive_failures clears.
        sup.driver_mut().crashed_names.remove("oquenad");
        sup.driver_mut().advance_ms(30);
        sup.tick().unwrap();
        assert_eq!(sup.next_deadline_ms(), Some(DEFAULT_HEALTHY_RESET_MS));

        sup.driver_mut().advance_ms(DEFAULT_HEALTHY_RESET_MS);
        sup.tick().unwrap();
        assert_eq!(sup.next_deadline_ms(), None);
        sup.shutdown_all().unwrap();
    }

    #[test]
    fn shutdown_attempts_every_cotis_kill_and_polls_cgroup_events_drain() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut sup = Supervisor::new(
            MockDriver::default(),
            cg,
            sample_specs(),
            SupervisorConfig {
                max_consecutive_failures: 0,
                tick_ms: 10,
                healthy_reset_ms: 1_000,
                shutdown_grace_ms: 0,
            },
        );
        sup.start_all().unwrap();

        // Make arond's cgroup.kill fail by replacing it with a directory; oquenad must still be killed.
        std::fs::create_dir_all(dir.path().join("system/arond/cgroup.kill")).unwrap();
        // Keep oquenad populated so shutdown polls up to 500ms drain window.
        std::fs::write(
            dir.path().join("system/oquenad/cgroup.events"),
            "populated 1\n",
        )
        .unwrap();

        let err = sup.shutdown_all().unwrap_err();
        assert!(matches!(err, SupervisorError::Cgroup(_)));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("system/oquenad/cgroup.kill")).unwrap(),
            "1\n"
        );
        assert!(sup.driver().now_ms() >= 500);
    }

    #[test]
    fn enforces_nonblocking_readiness_dag_and_degraded_timeout_fallback() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mk_spec =
            |name: &str, after: Vec<&str>, ready: Option<&str>, timeout_ms: u64| SystemCotisSpec {
                name: name.to_owned(),
                exec_path: format!("/usr/libexec/ibitus/{name}"),
                args: vec![],
                memory_max_bytes: 67_108_864,
                pids_max: 64,
                restart_on_failure: true,
                uid: None,
                gid: None,
                supplementary_gids: vec![],
                capabilities: vec![],
                after: after.into_iter().map(str::to_owned).collect(),
                ready_path: ready.map(str::to_owned),
                ready_timeout_ms: timeout_ms,
            };

        let specs = vec![
            mk_spec(
                "pisand",
                vec![],
                Some("/run/ibitus/pisand/pisand.sock"),
                5_000,
            ),
            mk_spec(
                "ntp-daemon",
                vec!["pisand"],
                Some("/run/ibitus/ntp-daemon/observe"),
                5_000,
            ),
            mk_spec(
                "arond",
                vec!["pisand", "ntp-daemon"],
                Some("/run/ibitus/arond/arond.sock"),
                5_000,
            ),
            mk_spec("oquenad", vec!["arond"], None, 1_000),
        ];

        let mut sup = Supervisor::new(
            MockDriver::default(),
            cg,
            specs,
            SupervisorConfig::default(),
        );
        sup.start_all().unwrap();

        assert!(sup.active_pid("pisand").is_some());
        assert_eq!(sup.active_pid("ntp-daemon"), None);
        assert_eq!(sup.active_pid("arond"), None);
        assert_eq!(sup.active_pid("oquenad"), None);
        assert_eq!(sup.driver().sleep_calls, 0);

        // Mark pisand ready -> ntp-daemon spawns immediately on tick.
        sup.driver_mut()
            .ready_paths
            .insert(PathBuf::from("/run/ibitus/pisand/pisand.sock"));
        sup.tick().unwrap();
        assert!(sup.active_pid("ntp-daemon").is_some());
        assert_eq!(sup.active_pid("arond"), None);
        assert_eq!(sup.active_pid("oquenad"), None);

        // Crash ntp-daemon while waiting; arond stays deferred until ntp-daemon restarts and is ready.
        sup.driver_mut()
            .crashed_names
            .insert("ntp-daemon".to_owned());
        sup.tick().unwrap();
        assert_eq!(sup.active_pid("ntp-daemon"), None);
        assert_eq!(sup.active_pid("arond"), None);
        sup.driver_mut().crashed_names.remove("ntp-daemon");
        sup.driver_mut().advance_ms(50);
        sup.tick().unwrap();
        assert!(sup.active_pid("ntp-daemon").is_some());
        assert_eq!(sup.active_pid("arond"), None);

        // Mark ntp-daemon ready -> arond spawns immediately; oquenad waits for arond.sock.
        sup.driver_mut()
            .ready_paths
            .insert(PathBuf::from("/run/ibitus/ntp-daemon/observe"));
        sup.tick().unwrap();
        assert!(sup.active_pid("arond").is_some());
        assert_eq!(sup.active_pid("oquenad"), None);

        // Advance past oquenad's 1000ms readiness timeout -> proceeds degraded without circuit trip.
        sup.driver_mut().advance_ms(1_000);
        sup.tick().unwrap();
        assert!(sup.active_pid("oquenad").is_some());
        assert!(!sup.is_circuit_open("oquenad"));
        assert!(sup.events().iter().any(|e| {
            e.cotis_name == "oquenad"
                && matches!(
                    &e.kind,
                    EventKind::ReadinessTimeout { dependency } if dependency == "arond"
                )
        }));
    }

    #[test]
    fn cleanup_stale_ready_path_removes_socket_and_file_only_under_allowed_root() {
        let dir = tempdir().unwrap();
        let allowed = dir.path().join("run-ibitus");
        let svc_dir = allowed.join("arond");
        std::fs::create_dir_all(&svc_dir).unwrap();

        let sock_path = svc_dir.join("arond.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        assert!(sock_path.exists());
        cleanup_stale_ready_path(&sock_path, &allowed);
        assert!(!sock_path.exists());

        let file_path = svc_dir.join("observe");
        std::fs::write(&file_path, b"stale").unwrap();
        cleanup_stale_ready_path(&file_path, &allowed);
        assert!(!file_path.exists());

        let outside = dir.path().join("outside.sock");
        std::fs::write(&outside, b"keep").unwrap();
        cleanup_stale_ready_path(&outside, &allowed);
        assert!(outside.exists());

        let link = svc_dir.join("link.sock");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        cleanup_stale_ready_path(&link, &allowed);
        assert!(link.symlink_metadata().is_ok());
        assert!(outside.exists());
    }
}
