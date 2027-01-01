// SPDX-License-Identifier: Apache-2.0
//! Event-driven PID 1 wait loop using `epoll`, `pidfd`, `signalfd`, `timerfd`, and `inotify`
//! (`ADR-0003`, `#53`).

use std::collections::{HashMap, HashSet};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::Duration;

use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use rustix::event::epoll::{self, CreateFlags as EpollCreateFlags, EventData, EventFlags};
use rustix::fs::inotify::{self, CreateFlags as InotifyCreateFlags, WatchFlags};
use rustix::io::{Errno, read};
use rustix::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};

const TOKEN_SIGNALFD: u64 = 1;
const TOKEN_TIMERFD: u64 = 2;
const TOKEN_INOTIFY: u64 = 3;
const TOKEN_PIDFD_BASE: u64 = 1u64 << 32;
const MAX_EPOLL_EVENTS: usize = 32;
const MIN_ARMED_TIMER: Duration = Duration::from_millis(1);

/// Graceful host transition or reaping action decoded from `signalfd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalAction {
    /// Ctrl-Alt-Del (`SIGINT` after `CadOff`) requests a graceful reboot.
    Reboot,
    /// `SIGTERM` or `SIGPWR` requests a graceful poweroff.
    PowerOff,
    /// `SIGCHLD` requests immediate orphan reaping and exit status collection.
    ReapChildren,
}

impl SignalAction {
    /// Maps a POSIX signal number to a [`SignalAction`].
    #[must_use]
    pub fn from_signo(signo: i32) -> Option<Self> {
        let sig = Signal::try_from(signo).ok()?;
        match sig {
            Signal::SIGINT => Some(Self::Reboot),
            Signal::SIGTERM | Signal::SIGPWR => Some(Self::PowerOff),
            Signal::SIGCHLD => Some(Self::ReapChildren),
            _ => None,
        }
    }
}

/// Decoded events returned from a single `epoll_wait` cycle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WaitOutcome {
    /// Highest-priority signal action drained from `signalfd`, if any.
    pub signal_action: Option<SignalAction>,
    /// `true` when at least one `SIGCHLD` notification was drained.
    pub sigchld_received: bool,
    /// PIDs whose `pidfd` became readable (exited).
    pub pidfd_exited: Vec<u32>,
    /// `true` when the monotonic `timerfd` expired.
    pub timer_expired: bool,
    /// `true` when at least one watched runtime directory produced an `inotify` event.
    pub inotify_triggered: bool,
}

/// Computes the next `timerfd` sleep duration from supervisor deadlines and watchdog keepalive.
#[must_use]
pub fn compute_next_timer(
    supervisor_deadline_ms: Option<u64>,
    watchdog_next: Option<Duration>,
) -> Option<Duration> {
    let sup_dur = supervisor_deadline_ms.map(Duration::from_millis);
    match (sup_dur, watchdog_next) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Zero-busy-poll PID 1 multiplexer combining `signalfd`, `timerfd`, `inotify`, and `pidfd`s.
pub struct Pid1EventLoop {
    epoll_fd: OwnedFd,
    signal_fd: SignalFd,
    timer_fd: OwnedFd,
    inotify_fd: OwnedFd,
    registered_pidfds: HashMap<u32, RawFd>,
}

impl Pid1EventLoop {
    /// Creates a production PID 1 event loop masking `SIGTERM`, `SIGINT`, `SIGPWR`, and `SIGCHLD`.
    pub fn new(watch_dirs: &[PathBuf]) -> Result<Self, String> {
        Self::new_with_signals(
            &[
                Signal::SIGTERM,
                Signal::SIGINT,
                Signal::SIGPWR,
                Signal::SIGCHLD,
            ],
            watch_dirs,
        )
    }

    /// Creates an event loop masking an explicit signal set (used by isolated unit tests).
    pub fn new_with_signals(signals: &[Signal], watch_dirs: &[PathBuf]) -> Result<Self, String> {
        let epoll_fd =
            epoll::create(EpollCreateFlags::CLOEXEC).map_err(|e| format!("epoll_create: {e}"))?;

        let mut mask = SigSet::empty();
        for &sig in signals {
            mask.add(sig);
        }
        mask.thread_block()
            .map_err(|e| format!("sigprocmask block: {e}"))?;
        let signal_fd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .map_err(|e| format!("signalfd: {e}"))?;

        let timer_fd = timerfd_create(
            TimerfdClockId::Monotonic,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(|e| format!("timerfd_create: {e}"))?;

        let inotify_fd = inotify::init(InotifyCreateFlags::NONBLOCK | InotifyCreateFlags::CLOEXEC)
            .map_err(|e| format!("inotify_init: {e}"))?;

        let watch_flags = WatchFlags::CLOSE_WRITE | WatchFlags::MOVED_TO | WatchFlags::CREATE;
        let mut seen_dirs = HashSet::new();
        for dir in watch_dirs {
            if dir.is_dir() && seen_dirs.insert(dir.clone()) {
                let _ = inotify::add_watch(&inotify_fd, dir, watch_flags);
            }
        }

        epoll::add(
            &epoll_fd,
            signal_fd.as_fd(),
            EventData::new_u64(TOKEN_SIGNALFD),
            EventFlags::IN,
        )
        .map_err(|e| format!("epoll_add signalfd: {e}"))?;
        epoll::add(
            &epoll_fd,
            timer_fd.as_fd(),
            EventData::new_u64(TOKEN_TIMERFD),
            EventFlags::IN,
        )
        .map_err(|e| format!("epoll_add timerfd: {e}"))?;
        epoll::add(
            &epoll_fd,
            inotify_fd.as_fd(),
            EventData::new_u64(TOKEN_INOTIFY),
            EventFlags::IN,
        )
        .map_err(|e| format!("epoll_add inotify: {e}"))?;

        Ok(Self {
            epoll_fd,
            signal_fd,
            timer_fd,
            inotify_fd,
            registered_pidfds: HashMap::new(),
        })
    }

    /// Synchronizes registered `pidfd`s with the supervisor's currently live children.
    pub fn sync_pidfds(&mut self, active: &[(u32, BorrowedFd<'_>)]) -> Result<(), String> {
        let mut live_map: HashMap<u32, RawFd> = HashMap::with_capacity(active.len());
        for &(pid, bfd) in active {
            let raw = bfd.as_raw_fd();
            live_map.insert(pid, raw);
            let already_same = self.registered_pidfds.get(&pid) == Some(&raw);
            if !already_same {
                let token = TOKEN_PIDFD_BASE | u64::from(pid);
                match epoll::add(
                    &self.epoll_fd,
                    bfd,
                    EventData::new_u64(token),
                    EventFlags::IN,
                ) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => return Err(format!("epoll_add pidfd {pid}: {err}")),
                }
            }
        }
        self.registered_pidfds = live_map;
        Ok(())
    }

    /// Arms or disarms the one-shot monotonic `timerfd`, clamping `Some(Duration::ZERO)` to
    /// `1ms` so zero deadlines trigger immediately instead of disarming the timer.
    pub fn arm_timer(&self, timeout: Option<Duration>) -> Result<(), String> {
        let it_value = match timeout {
            Some(dur) => {
                let clamped = dur.max(MIN_ARMED_TIMER);
                let tv_sec = i64::try_from(clamped.as_secs()).unwrap_or(i64::MAX);
                let tv_nsec = i64::from(clamped.subsec_nanos());
                Timespec { tv_sec, tv_nsec }
            }
            None => Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        };
        let spec = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value,
        };
        timerfd_settime(&self.timer_fd, TimerfdTimerFlags::empty(), &spec)
            .map(|_| ())
            .map_err(|e| format!("timerfd_settime: {e}"))
    }

    /// Blocks in `epoll_wait` until a signal, `pidfd` exit, `inotify` event, or timer expiration.
    pub fn wait(
        &mut self,
        active_pidfds: &[(u32, BorrowedFd<'_>)],
        next_timer: Option<Duration>,
    ) -> Result<WaitOutcome, String> {
        self.sync_pidfds(active_pidfds)?;
        self.arm_timer(next_timer)?;

        let mut events = [MaybeUninit::<epoll::Event>::uninit(); MAX_EPOLL_EVENTS];
        let ready = loop {
            match epoll::wait(&self.epoll_fd, &mut events[..], None) {
                Ok(init) => break init,
                Err(Errno::INTR) => continue,
                Err(err) => return Err(format!("epoll_wait: {err}")),
            }
        };

        let mut outcome = WaitOutcome::default();
        for ev in ready.0 {
            let token = ev.data.u64();
            match token {
                TOKEN_SIGNALFD => self.drain_signals(&mut outcome),
                TOKEN_TIMERFD => {
                    drain_timerfd(self.timer_fd.as_fd());
                    outcome.timer_expired = true;
                }
                TOKEN_INOTIFY => {
                    drain_inotify(self.inotify_fd.as_fd());
                    outcome.inotify_triggered = true;
                }
                t if t >= TOKEN_PIDFD_BASE => {
                    let pid = u32::try_from(t & 0xFFFF_FFFF).unwrap_or(0);
                    if pid != 0 {
                        outcome.pidfd_exited.push(pid);
                    }
                }
                _ => {}
            }
        }
        Ok(outcome)
    }

    fn drain_signals(&self, outcome: &mut WaitOutcome) {
        loop {
            match self.signal_fd.read_signal() {
                Ok(Some(info)) => {
                    let signo = i32::try_from(info.ssi_signo).unwrap_or(0);
                    if let Some(action) = SignalAction::from_signo(signo) {
                        if action == SignalAction::ReapChildren {
                            outcome.sigchld_received = true;
                        }
                        outcome.signal_action =
                            Some(merge_signal_action(outcome.signal_action, action));
                    }
                }
                Ok(None) | Err(nix::errno::Errno::EAGAIN) => break,
                Err(_) => break,
            }
        }
    }
}

fn merge_signal_action(current: Option<SignalAction>, incoming: SignalAction) -> SignalAction {
    match (current, incoming) {
        (Some(SignalAction::PowerOff), _) | (_, SignalAction::PowerOff) => SignalAction::PowerOff,
        (Some(SignalAction::Reboot), _) | (_, SignalAction::Reboot) => SignalAction::Reboot,
        _ => incoming,
    }
}

fn drain_timerfd(fd: BorrowedFd<'_>) {
    let mut buf = [0u8; 8];
    loop {
        match read(fd, &mut buf) {
            Ok(0) | Err(Errno::AGAIN | Errno::INTR) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

fn drain_inotify(fd: BorrowedFd<'_>) {
    let mut raw = [MaybeUninit::<u8>::uninit(); 4096];
    let mut reader = inotify::Reader::new(fd, &mut raw);
    while !reader.is_buffer_empty() {
        match reader.next() {
            Ok(_) => {}
            Err(_) => break,
        }
    }
    loop {
        match reader.next() {
            Ok(_) => {}
            Err(Errno::AGAIN | Errno::INTR) => break,
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;
    use tempfile::tempdir;

    use super::*;
    use crate::cgroup::CgroupV2Manager;
    use crate::manifest::SystemCotisSpec;
    use crate::supervisor::{ProcessDriver, RustixProcessDriver, Supervisor, SupervisorConfig};

    fn count_open_fds() -> usize {
        fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
    }

    #[test]
    fn maps_signals_and_computes_minimum_timer_deadline() {
        assert_eq!(
            SignalAction::from_signo(Signal::SIGTERM as i32),
            Some(SignalAction::PowerOff)
        );
        assert_eq!(
            SignalAction::from_signo(Signal::SIGPWR as i32),
            Some(SignalAction::PowerOff)
        );
        assert_eq!(
            SignalAction::from_signo(Signal::SIGINT as i32),
            Some(SignalAction::Reboot)
        );
        assert_eq!(
            SignalAction::from_signo(Signal::SIGCHLD as i32),
            Some(SignalAction::ReapChildren)
        );
        assert_eq!(SignalAction::from_signo(Signal::SIGUSR1 as i32), None);

        assert_eq!(
            merge_signal_action(Some(SignalAction::PowerOff), SignalAction::ReapChildren),
            SignalAction::PowerOff
        );
        assert_eq!(
            merge_signal_action(Some(SignalAction::ReapChildren), SignalAction::Reboot),
            SignalAction::Reboot
        );

        assert_eq!(compute_next_timer(None, None), None);
        assert_eq!(
            compute_next_timer(Some(500), None),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            compute_next_timer(None, Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            compute_next_timer(Some(50), Some(Duration::from_secs(5))),
            Some(Duration::from_millis(50))
        );
        assert_eq!(
            compute_next_timer(Some(6_000), Some(Duration::from_secs(5))),
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn wakes_on_timerfd_zero_clamp_and_inotify_file_creation() {
        let dir = tempdir().unwrap();
        let watch_dir = dir.path().to_path_buf();
        let watch_for_thread = watch_dir.clone();

        let handle = std::thread::spawn(move || {
            let mut loop_ev = Pid1EventLoop::new_with_signals(&[], &[watch_for_thread]).unwrap();

            // Zero duration clamps to 1ms and wakes immediately rather than disarming timerfd.
            let t0 = Instant::now();
            let zero_out = loop_ev.wait(&[], Some(Duration::ZERO)).unwrap();
            assert!(zero_out.timer_expired);
            assert!(t0.elapsed() < Duration::from_secs(1));

            // One-shot 15ms timer wakeup.
            let timer_out = loop_ev.wait(&[], Some(Duration::from_millis(15))).unwrap();
            assert!(timer_out.timer_expired);

            // Spawn writer thread to trigger inotify while blocked without a timer.
            let file_target = watch_dir.join("power.request");
            let writer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(15));
                fs::write(file_target, "reboot\n").unwrap();
            });
            let inotify_out = loop_ev.wait(&[], None).unwrap();
            writer.join().unwrap();
            assert!(inotify_out.inotify_triggered);
        });
        handle.join().unwrap();
    }

    #[test]
    fn tracks_real_pidfd_exit_and_keeps_fd_count_flat_across_restarts() {
        let true_bin = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .map(str::to_owned);
        let (exec_path, args, iterations) = match true_bin {
            Some(path) => (path, Vec::new(), 4usize),
            None => (
                std::env::current_exe()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                vec![
                    "--exact".to_owned(),
                    "__nonexistent_ipisd_event_loop_probe__".to_owned(),
                ],
                3usize,
            ),
        };

        let dir = tempdir().unwrap();
        let cg = CgroupV2Manager::new(dir.path());
        cg.init_root_leaf("init.scope", 1).unwrap();
        let specs = vec![SystemCotisSpec {
            name: "probe".to_owned(),
            exec_path,
            args,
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

        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let handle = std::thread::spawn(move || {
            let mut loop_ev = Pid1EventLoop::new_with_signals(&[Signal::SIGCHLD], &[]).unwrap();
            let mut sup = Supervisor::new(
                RustixProcessDriver::new_direct_for_test(),
                cg,
                specs,
                SupervisorConfig::default(),
            );
            sup.start_all().unwrap();
            let fd_baseline = count_open_fds();
            let mut saw_pidfd_event = false;

            for _ in 0..iterations {
                let mut exited = false;
                while !exited {
                    let active = sup.driver().active_pidfds();
                    // Fallback bounded timer guards multi-threaded cargo test runners where
                    // process-directed SIGCHLD can be delivered to an unblocked sibling thread.
                    let next = sup
                        .next_deadline_ms()
                        .map(Duration::from_millis)
                        .or_else(|| active.is_empty().then_some(Duration::from_millis(10)));
                    let outcome = loop_ev.wait(&active, next).unwrap();
                    if !outcome.pidfd_exited.is_empty() {
                        saw_pidfd_event = true;
                        exited = true;
                    } else if outcome.sigchld_received || sup.active_pid("probe").is_none() {
                        exited = true;
                    }
                    sup.tick().unwrap();
                    if sup.active_pid("probe").is_none() {
                        exited = true;
                    }
                }
                while sup.active_pid("probe").is_none() {
                    let active = sup.driver().active_pidfds();
                    let next = sup.next_deadline_ms().map(Duration::from_millis);
                    let _ = loop_ev.wait(&active, next).unwrap();
                    sup.tick().unwrap();
                }
            }

            let fd_after = count_open_fds();
            sup.shutdown_all().unwrap();
            assert!(
                saw_pidfd_event,
                "expected at least one pidfd readability event"
            );
            assert!(
                fd_after <= fd_baseline.saturating_add(2),
                "pidfd/epoll FD leak detected: baseline={fd_baseline} after={fd_after}"
            );
        });
        handle.join().unwrap();
    }
}
