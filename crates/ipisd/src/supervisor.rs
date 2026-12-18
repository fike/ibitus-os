// SPDX-License-Identifier: Apache-2.0
//! Bounded synchronous supervision loop for System Cotes (`ipisd`, ADR-0003).

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process, wait};
use thiserror::Error;

use crate::cgroup::{CgroupError, CgroupV2Manager};
use crate::manifest::SystemCotisSpec;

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
    /// Restart rate exceeded circuit-breaker threshold; compartment paused.
    CircuitOpened {
        /// Consecutive failures recorded.
        failures: u32,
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

    /// Advances time or sleeps between synchronous supervisor ticks.
    fn sleep_ms(&mut self, ms: u64);

    /// Returns monotonic elapsed milliseconds since driver initialization.
    fn now_ms(&self) -> u64;
}

/// Builds the OS `Command` for spawning `spec`, routing through `--cotis-exec` when non-root UID,
/// GID, supplementary GIDs, or Linux capability confinement is configured.
#[must_use]
pub fn build_spawn_command(spec: &SystemCotisSpec, self_exe: &Path) -> Command {
    if spec.uid.is_some()
        || spec.gid.is_some()
        || !spec.supplementary_gids.is_empty()
        || !spec.capabilities.is_empty()
    {
        let mut cmd = Command::new(self_exe);
        cmd.arg("--cotis-exec");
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
        return cmd;
    }

    let mut cmd = Command::new(&spec.exec_path);
    cmd.args(&spec.args);
    cmd
}

/// Production synchronous process driver built on `std::process` and `rustix::process`.
pub struct RustixProcessDriver {
    children: HashMap<u32, Child>,
    reaped_exits: HashMap<u32, i32>,
    epoch: Instant,
}

impl Default for RustixProcessDriver {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            reaped_exits: HashMap::new(),
            epoch: Instant::now(),
        }
    }
}

impl ProcessDriver for RustixProcessDriver {
    fn spawn(&mut self, spec: &SystemCotisSpec) -> Result<u32, String> {
        let mut cmd = if spec.uid.is_some()
            || spec.gid.is_some()
            || !spec.supplementary_gids.is_empty()
            || !spec.capabilities.is_empty()
        {
            let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
            build_spawn_command(spec, &self_exe)
        } else {
            build_spawn_command(spec, Path::new(&spec.exec_path))
        };

        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let pid = child.id();
        self.reaped_exits.remove(&pid);
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String> {
        if let Some(code) = self.reaped_exits.remove(&pid) {
            return Ok(Some(code));
        }
        let Some(child) = self.children.get_mut(&pid) else {
            return Ok(Some(-1));
        };
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => {
                self.children.remove(&pid);
                Ok(Some(status.code().unwrap_or(-1)))
            }
            None => Ok(None),
        }
    }

    fn reap_orphans(&mut self) -> u32 {
        let mut reaped = 0u32;
        while let Ok(Some((pid, status))) = wait(rustix::process::WaitOptions::NOHANG) {
            reaped = reaped.saturating_add(1);
            let raw_pid = pid.as_raw_nonzero().get();
            if let Ok(u32_pid) = u32::try_from(raw_pid)
                && self.children.remove(&u32_pid).is_some()
            {
                let code = status
                    .exit_status()
                    .or_else(|| status.terminating_signal().map(|sig| 128 + sig))
                    .unwrap_or(-1);
                self.reaped_exits.insert(u32_pid, code);
            }
        }
        reaped
    }

    fn terminate(&mut self, pid: u32) -> Result<(), String> {
        let raw = i32::try_from(pid).map_err(|_| "pid out of i32 range".to_owned())?;
        let Some(rustix_pid) = Pid::from_raw(raw) else {
            return Err("invalid pid 0".to_owned());
        };
        kill_process(rustix_pid, Signal::TERM).map_err(|e| e.to_string())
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
}

/// Bounded synchronous System Cotis supervisor (`ipisd`).
pub struct Supervisor<D: ProcessDriver> {
    driver: D,
    cgroup: CgroupV2Manager,
    config: SupervisorConfig,
    cotes: Vec<ManagedCotis>,
    events: VecDeque<CotisEvent>,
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
            })
            .collect();
        Self {
            driver,
            cgroup,
            config,
            cotes,
            events: VecDeque::with_capacity(MAX_EVENTS),
            next_seq: 0,
        }
    }

    /// Provisions cgroup v2 directories and spawns every System Cotis once.
    pub fn start_all(&mut self) -> Result<(), SupervisorError> {
        let now = self.driver.now_ms();
        for idx in 0..self.cotes.len() {
            let spec = self.cotes[idx].spec.clone();
            self.cgroup
                .provision_cotis(&spec.name, spec.memory_max_bytes, spec.pids_max)?;
            let pid = self
                .driver
                .spawn(&spec)
                .map_err(|message| SupervisorError::Process {
                    cotis: spec.name.clone(),
                    message,
                })?;
            self.cgroup.attach_pid(&spec.name, pid)?;
            self.cotes[idx].pid = Some(pid);
            self.cotes[idx].started_at_ms = Some(now);
            self.cotes[idx].next_restart_at_ms = None;
            self.push_event(&spec.name, EventKind::Started { pid });
        }
        Ok(())
    }

    /// Executes one non-blocking synchronous reaping, deadline-restart, and uptime-reset tick
    /// across all System Cotes.
    pub fn tick(&mut self) -> Result<(), SupervisorError> {
        let _ = self.driver.reap_orphans();
        let now = self.driver.now_ms();

        for idx in 0..self.cotes.len() {
            if self.cotes[idx].circuit_open {
                continue;
            }
            let name = self.cotes[idx].spec.name.clone();

            if let Some(pid) = self.cotes[idx].pid {
                let exit_opt =
                    self.driver
                        .poll_exit(pid)
                        .map_err(|message| SupervisorError::Process {
                            cotis: name.clone(),
                            message,
                        })?;

                if let Some(code) = exit_opt {
                    self.cotes[idx].pid = None;
                    self.cotes[idx].started_at_ms = None;
                    self.cotes[idx].consecutive_failures =
                        self.cotes[idx].consecutive_failures.saturating_add(1);
                    let failures = self.cotes[idx].consecutive_failures;
                    let backoff_ms = exponential_backoff_ms(failures);
                    self.push_event(&name, EventKind::Exited { code, backoff_ms });

                    if self.config.max_consecutive_failures > 0
                        && failures >= self.config.max_consecutive_failures
                    {
                        self.cotes[idx].circuit_open = true;
                        self.cotes[idx].next_restart_at_ms = None;
                        self.push_event(&name, EventKind::CircuitOpened { failures });
                    } else if self.cotes[idx].spec.restart_on_failure {
                        self.cotes[idx].next_restart_at_ms = Some(now.saturating_add(backoff_ms));
                    }
                } else if self.cotes[idx].consecutive_failures > 0
                    && let Some(started) = self.cotes[idx].started_at_ms
                    && now.saturating_sub(started) >= self.config.healthy_reset_ms
                {
                    self.cotes[idx].consecutive_failures = 0;
                }
            } else if let Some(due) = self.cotes[idx].next_restart_at_ms
                && now >= due
            {
                let spec = self.cotes[idx].spec.clone();
                let new_pid =
                    self.driver
                        .spawn(&spec)
                        .map_err(|message| SupervisorError::Process {
                            cotis: name.clone(),
                            message,
                        })?;
                self.cgroup.attach_pid(&name, new_pid)?;
                self.cotes[idx].pid = Some(new_pid);
                self.cotes[idx].started_at_ms = Some(now);
                self.cotes[idx].next_restart_at_ms = None;
                self.cotes[idx].restart_count += 1;
                self.push_event(&name, EventKind::Started { pid: new_pid });
            }
        }

        Ok(())
    }

    /// Gracefully stops all supervised System Cotes with a bounded `SIGTERM` drain window
    /// before enforcing `cgroup.kill`.
    pub fn shutdown_all(&mut self) -> Result<(), SupervisorError> {
        for idx in 0..self.cotes.len() {
            if let Some(pid) = self.cotes[idx].pid {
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
            for idx in 0..self.cotes.len() {
                if let Some(pid) = self.cotes[idx].pid {
                    if matches!(self.driver.poll_exit(pid), Ok(Some(_)) | Err(_)) {
                        self.cotes[idx].pid = None;
                        self.cotes[idx].started_at_ms = None;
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

        for idx in 0..self.cotes.len() {
            self.cotes[idx].pid = None;
            self.cotes[idx].started_at_ms = None;
            self.cotes[idx].next_restart_at_ms = None;
            self.cgroup.kill_cotis(&self.cotes[idx].spec.name)?;
        }
        let _ = self.driver.reap_orphans();
        Ok(())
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
        self.next_seq += 1;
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
    (50u64 << shift).min(5_000)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use tempfile::tempdir;

    use super::*;

    struct MockDriver {
        next_pid: u32,
        crashed_names: HashSet<String>,
        pid_to_name: HashMap<u32, String>,
        sleep_calls: u64,
        clock_ms: u64,
    }

    impl Default for MockDriver {
        fn default() -> Self {
            Self {
                next_pid: 100,
                crashed_names: HashSet::new(),
                pid_to_name: HashMap::new(),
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
            self.next_pid += 1;
            let pid = self.next_pid;
            self.pid_to_name.insert(pid, spec.name.clone());
            Ok(pid)
        }

        fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String> {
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
            self.pid_to_name.remove(&pid);
            Ok(())
        }

        fn sleep_ms(&mut self, ms: u64) {
            self.sleep_calls += 1;
            self.clock_ms = self.clock_ms.saturating_add(ms);
        }

        fn now_ms(&self) -> u64 {
            self.clock_ms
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

        // Verify confined command builds `--cotis-exec` wrapper cleanly.
        let mut confined = sample_specs()[0].clone();
        confined.uid = Some(1001);
        confined.gid = Some(1001);
        confined.supplementary_gids = vec![1000];
        confined.capabilities = vec!["CAP_NET_ADMIN".to_owned()];
        let cmd = build_spawn_command(&confined, Path::new("/usr/libexec/ibitus/ipisd"));
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--cotis-exec",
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
    }

    #[test]
    fn rustix_driver_reaps_exited_child_without_echild_panic_and_restarts() {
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
        }];

        let mut sup = Supervisor::new(
            RustixProcessDriver::default(),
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
}
