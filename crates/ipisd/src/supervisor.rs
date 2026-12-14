// SPDX-License-Identifier: Apache-2.0
//! Bounded synchronous supervision loop for System Cotes (`ipisd`, ADR-0003).

use std::collections::{HashMap, VecDeque};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process, wait};
use thiserror::Error;

use crate::cgroup::{CgroupError, CgroupV2Manager};
use crate::manifest::SystemCotisSpec;

/// Fixed capacity of the supervisor event ring buffer to prevent heap growth in PID 1.
pub const MAX_EVENTS: usize = 256;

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
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_consecutive_failures: 0,
            tick_ms: 50,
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

    /// Reaps any zombie orphaned grandchildren adopted by PID 1.
    fn reap_orphans(&mut self) -> u32;

    /// Requests termination of `pid`.
    fn terminate(&mut self, pid: u32) -> Result<(), String>;

    /// Advances time or sleeps between synchronous supervisor ticks.
    fn sleep_ms(&mut self, ms: u64);
}

/// Production synchronous process driver built on `std::process` and `rustix::process`.
#[derive(Default)]
pub struct RustixProcessDriver {
    children: HashMap<u32, Child>,
}

impl ProcessDriver for RustixProcessDriver {
    fn spawn(&mut self, spec: &SystemCotisSpec) -> Result<u32, String> {
        let child = Command::new(&spec.exec_path)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let pid = child.id();
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn poll_exit(&mut self, pid: u32) -> Result<Option<i32>, String> {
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
        while let Ok(Some(_)) = wait(rustix::process::WaitOptions::NOHANG) {
            reaped += 1;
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
}

#[derive(Debug, Clone)]
struct ManagedCotis {
    spec: SystemCotisSpec,
    pid: Option<u32>,
    restart_count: u64,
    consecutive_failures: u32,
    circuit_open: bool,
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
            self.push_event(&spec.name, EventKind::Started { pid });
        }
        Ok(())
    }

    /// Executes one synchronous polling/reaping/restart tick across all System Cotes.
    pub fn tick(&mut self) -> Result<(), SupervisorError> {
        let _ = self.driver.reap_orphans();

        for idx in 0..self.cotes.len() {
            if self.cotes[idx].circuit_open {
                continue;
            }
            let Some(pid) = self.cotes[idx].pid else {
                continue;
            };
            let name = self.cotes[idx].spec.name.clone();
            let exit_opt =
                self.driver
                    .poll_exit(pid)
                    .map_err(|message| SupervisorError::Process {
                        cotis: name.clone(),
                        message,
                    })?;

            if let Some(code) = exit_opt {
                self.cotes[idx].pid = None;
                self.cotes[idx].consecutive_failures =
                    self.cotes[idx].consecutive_failures.saturating_add(1);
                let failures = self.cotes[idx].consecutive_failures;
                let backoff_ms = exponential_backoff_ms(failures);
                self.push_event(&name, EventKind::Exited { code, backoff_ms });

                if self.config.max_consecutive_failures > 0
                    && failures >= self.config.max_consecutive_failures
                {
                    self.cotes[idx].circuit_open = true;
                    self.push_event(&name, EventKind::CircuitOpened { failures });
                    continue;
                }

                if self.cotes[idx].spec.restart_on_failure {
                    self.driver.sleep_ms(backoff_ms);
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
                    self.cotes[idx].restart_count += 1;
                    self.push_event(&name, EventKind::Started { pid: new_pid });
                }
            }
        }

        Ok(())
    }

    /// Gracefully stops all supervised System Cotes and enforces `cgroup.kill`.
    pub fn shutdown_all(&mut self) -> Result<(), SupervisorError> {
        for idx in 0..self.cotes.len() {
            if let Some(pid) = self.cotes[idx].pid.take() {
                let _ = self.driver.terminate(pid);
            }
            self.cgroup.kill_cotis(&self.cotes[idx].spec.name)?;
        }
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
    }

    impl Default for MockDriver {
        fn default() -> Self {
            Self {
                next_pid: 100,
                crashed_names: HashSet::new(),
                pid_to_name: HashMap::new(),
                sleep_calls: 0,
            }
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

        fn sleep_ms(&mut self, _ms: u64) {
            self.sleep_calls += 1;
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
            },
            SystemCotisSpec {
                name: "oquenad".to_owned(),
                exec_path: "/usr/libexec/ibitus/oquenad".to_owned(),
                args: vec![],
                memory_max_bytes: 134_217_728,
                pids_max: 128,
                restart_on_failure: true,
            },
        ]
    }

    #[test]
    fn survives_1000_oquenad_restarts_with_bounded_event_ring_and_isolated_peers() {
        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();

        let mut driver = MockDriver::default();
        driver.crashed_names.insert("oquenad".to_owned());

        let mut sup = Supervisor::new(driver, cg, sample_specs(), SupervisorConfig::default());
        sup.start_all().unwrap();

        let arond_pid_initial = sup.active_pid("arond").unwrap();

        for _ in 0..1_000 {
            sup.tick().unwrap();
        }

        // PoC-1 requirement: 1,000 forced restarts without crashing ipisd, affecting arond, or growing event buffer.
        assert_eq!(sup.restart_count("oquenad"), Some(1_000));
        assert_eq!(sup.restart_count("arond"), Some(0));
        assert_eq!(sup.active_pid("arond"), Some(arond_pid_initial));
        assert_eq!(sup.events().len(), MAX_EVENTS);
        assert!(sup.events().capacity() >= MAX_EVENTS);

        sup.shutdown_all().unwrap();
        assert_eq!(sup.active_pid("arond"), None);
    }

    #[test]
    fn opens_circuit_breaker_and_bounds_backoff() {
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
            },
        );
        sup.start_all().unwrap();

        for _ in 0..5 {
            sup.tick().unwrap();
        }

        assert!(sup.is_circuit_open("oquenad"));
        assert!(!sup.is_circuit_open("arond"));
        assert_eq!(sup.restart_count("oquenad"), Some(2));
    }
}
