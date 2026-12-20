// SPDX-License-Identifier: Apache-2.0
//! Interactive non-shell `OpenDebugSession` runtime, PTY/termios management, and diagnostic processor (`ocad`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{
    CotisState, CotisTier, DebugSessionInput, DebugSessionOpen, DebugSessionOutput,
    DebugSessionResize, debug_session_input, debug_session_output,
};
use quatiara::validation::validate_debug_ttl_seconds;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat};
use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::process::{Signal, set_parent_process_death_signal};
use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::termios::{
    LocalModes, OptionalActions, OutputModes, Winsize, tcgetattr, tcsetattr, tcsetwinsize,
};
use rustix::thread::set_no_new_privs;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::policy::{
    FORBIDDEN_BASENAMES, FORBIDDEN_EXECUTABLES, PolicyValidationError, SYSTEM_COTIS_NAMES,
    append_audit_event, validate_executable_path,
};
use crate::runtime::OcadRuntime;
use crate::trampoline::{
    MAX_TRAMPOLINE_CONFIG_BYTES, build_tier1_seccomp_filter, drop_privileges_to_uid_gid,
    ensure_clean_preisolation_env, open_and_validate_workload_exec,
};

/// Audit hook name recorded in `audit-events.jsonl` for interactive debug sessions.
pub const DEBUG_SESSION_AUDIT_HOOK: &str = "ocad.debug_session";

/// Default terminal width when `cols == 0`.
pub const DEFAULT_TERM_COLS: u16 = 80;

/// Default terminal height when `rows == 0`.
pub const DEFAULT_TERM_ROWS: u16 = 24;

/// Upper bound on terminal columns.
pub const MAX_TERM_COLS: u16 = 1024;

/// Upper bound on terminal rows.
pub const MAX_TERM_ROWS: u16 = 512;

/// Maximum bytes accepted in a single `DebugSessionInput::Stdin` frame.
pub const MAX_STDIN_FRAME_BYTES: usize = 64 * 1024;

/// Maximum single line length buffered by the built-in diagnostic command processor.
pub const MAX_LINE_BUFFER_BYTES: usize = 4096;

/// Maximum chunk size emitted per `DebugSessionOutput::Stdout` frame.
pub const MAX_STDOUT_CHUNK_BYTES: usize = 16 * 1024;

/// Maximum bytes read from a single cgroup v2 stat file during `cgroup` inspection.
pub const MAX_CGROUP_STAT_BYTES: usize = 16 * 1024;

/// Maximum `/proc/<pid>/fd` entries displayed by the `fds` diagnostic command.
pub const MAX_PROC_FD_ENTRIES: usize = 256;

/// Standard exit code emitted when a debug session hits its TTL deadline.
pub const DEBUG_TTL_EXIT_CODE: i32 = 124;

/// Transport backing an interactive debug session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyKind {
    /// Genuine Linux pseudoterminal allocated via `openpt` + `ioctl_tiocgptpeer`.
    Pty,
    /// Bounded pipe pair fallback when `/dev/ptmx` is unavailable.
    PipeFallback,
}

impl PtyKind {
    /// Returns a human-readable backend label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pty => "pty",
            Self::PipeFallback => "pipe",
        }
    }
}

/// Clamps gRPC `cols`/`rows` into safe `rustix::termios::Winsize` bounds.
#[must_use]
pub fn clamp_winsize(cols: u32, rows: u32) -> Winsize {
    let ws_col = if cols == 0 {
        DEFAULT_TERM_COLS
    } else {
        u16::try_from(cols.min(u32::from(MAX_TERM_COLS))).unwrap_or(MAX_TERM_COLS)
    };
    let ws_row = if rows == 0 {
        DEFAULT_TERM_ROWS
    } else {
        u16::try_from(rows.min(u32::from(MAX_TERM_ROWS))).unwrap_or(MAX_TERM_ROWS)
    };
    Winsize {
        ws_row,
        ws_col,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Resize-capable terminal handle shared with the input loop.
#[derive(Clone)]
pub struct TerminalHandle {
    kind: PtyKind,
    master_ctl: Option<Arc<OwnedFd>>,
    winsize: Arc<Mutex<(u16, u16)>>,
}

impl TerminalHandle {
    /// Returns the transport kind (`Pty` or `PipeFallback`).
    #[must_use]
    pub fn kind(&self) -> PtyKind {
        self.kind
    }

    /// Returns the current `(cols, rows)` dimensions.
    #[must_use]
    pub fn dimensions(&self) -> (u16, u16) {
        self.winsize
            .lock()
            .map(|g| *g)
            .unwrap_or((DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS))
    }

    /// Applies `TIOCSWINSZ` via `rustix::termios::tcsetwinsize` when backed by a PTY.
    pub fn resize(&self, cols: u32, rows: u32) -> Result<(u16, u16), String> {
        let ws = clamp_winsize(cols, rows);
        if let Some(master) = &self.master_ctl {
            tcsetwinsize(master.as_fd(), ws).map_err(|e| format!("tcsetwinsize: {e}"))?;
        }
        if let Ok(mut guard) = self.winsize.lock() {
            *guard = (ws.ws_col, ws.ws_row);
        }
        Ok((ws.ws_col, ws.ws_row))
    }
}

/// Allocated PTY or pipe-fallback endpoints for a debug session.
pub struct DebugIoPair {
    /// Terminal resize/metadata handle.
    pub terminal: TerminalHandle,
    /// Host-side stdout reader.
    pub host_read: File,
    /// Host-side stdin writer.
    pub host_write: File,
    /// Peer/diagnostic-side stdin reader.
    pub peer_read: File,
    /// Peer/diagnostic-side stdout writer.
    pub peer_write: File,
}

/// Allocates a real Linux PTY (`openpt`, `grantpt`, `unlockpt`, `ioctl_tiocgptpeer`, `tcsetwinsize`),
/// falling back cleanly to bounded pipes when PTY allocation is unavailable.
pub fn allocate_pty_or_fallback(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    match try_allocate_pty(cols, rows) {
        Ok(pair) => Ok(pair),
        Err(_) => allocate_pipe_fallback(cols, rows),
    }
}

/// Allocates a real Linux PTY pair with `O_NOCTTY | O_CLOEXEC` and configured `Winsize`.
pub fn try_allocate_pty(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).map_err(|e| format!("openpt: {e}"))?;
    grantpt(&master).map_err(|e| format!("grantpt: {e}"))?;
    unlockpt(&master).map_err(|e| format!("unlockpt: {e}"))?;
    let slave = ioctl_tiocgptpeer(&master, flags).map_err(|e| format!("ioctl_tiocgptpeer: {e}"))?;

    let ws = clamp_winsize(cols, rows);
    tcsetwinsize(&master, ws).map_err(|e| format!("tcsetwinsize: {e}"))?;

    // Configure clean non-canonical, non-echo PTY discipline so partial lines before EOF are
    // delivered immediately and control characters never generate host signals.
    if let Ok(mut term) = tcgetattr(&slave) {
        term.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        term.output_modes.remove(OutputModes::ONLCR);
        let _ = tcsetattr(&slave, OptionalActions::Now, &term);
    }

    let master_read_fd = master
        .try_clone()
        .map_err(|e| format!("clone pty master read fd: {e}"))?;
    let master_write_fd = master
        .try_clone()
        .map_err(|e| format!("clone pty master write fd: {e}"))?;
    let slave_read_fd = slave
        .try_clone()
        .map_err(|e| format!("clone pty slave read fd: {e}"))?;

    Ok(DebugIoPair {
        terminal: TerminalHandle {
            kind: PtyKind::Pty,
            master_ctl: Some(Arc::new(master)),
            winsize: Arc::new(Mutex::new((ws.ws_col, ws.ws_row))),
        },
        host_read: File::from(master_read_fd),
        host_write: File::from(master_write_fd),
        peer_read: File::from(slave_read_fd),
        peer_write: File::from(slave),
    })
}

/// Allocates a two-pipe fallback pair when `/dev/ptmx` cannot be opened.
pub fn allocate_pipe_fallback(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    let ws = clamp_winsize(cols, rows);
    let (peer_read_pipe, host_write_pipe) =
        std::io::pipe().map_err(|e| format!("create debug stdin pipe: {e}"))?;
    let (host_read_pipe, peer_write_pipe) =
        std::io::pipe().map_err(|e| format!("create debug stdout pipe: {e}"))?;

    Ok(DebugIoPair {
        terminal: TerminalHandle {
            kind: PtyKind::PipeFallback,
            master_ctl: None,
            winsize: Arc::new(Mutex::new((ws.ws_col, ws.ws_row))),
        },
        host_read: File::from(OwnedFd::from(host_read_pipe)),
        host_write: File::from(OwnedFd::from(host_write_pipe)),
        peer_read: File::from(OwnedFd::from(peer_read_pipe)),
        peer_write: File::from(OwnedFd::from(peer_write_pipe)),
    })
}

/// Resolved execution mode for an interactive Debug Cotis session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugEntrypoint {
    /// Pure-Rust built-in diagnostic command processor inside `ocad`.
    BuiltInProcessor,
    /// Approved non-shell host diagnostic binary validated via `validate_executable_path`.
    ApprovedBinary(String),
}

/// Validates `debug_image_ref` against shell/interpreter prohibitions and resolves the
/// non-shell execution mode.
pub fn resolve_debug_entrypoint(
    debug_image_ref: &str,
) -> Result<DebugEntrypoint, PolicyValidationError> {
    let trimmed = debug_image_ref.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || FORBIDDEN_EXECUTABLES.contains(&trimmed)
    {
        return Err(PolicyValidationError::InvalidCommand(
            debug_image_ref.to_owned(),
        ));
    }

    if let Some(exec_path) = trimmed.strip_prefix("exec://") {
        validate_executable_path(exec_path)?;
        return Ok(DebugEntrypoint::ApprovedBinary(exec_path.to_owned()));
    }

    if trimmed.starts_with('/') {
        validate_executable_path(trimmed)?;
        return Ok(DebugEntrypoint::ApprovedBinary(trimmed.to_owned()));
    }

    // Reject image refs whose final path component names any forbidden shell or escalation binary
    // (e.g., `oci://local/sh`, `oci://local/bash:latest`, `busybox`).
    let last_seg = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let base_no_digest = last_seg.split('@').next().unwrap_or(last_seg);
    let base_no_tag = base_no_digest.split(':').next().unwrap_or(base_no_digest);
    let lower = base_no_tag.to_ascii_lowercase();
    if lower.is_empty() || FORBIDDEN_BASENAMES.contains(&lower.as_str()) {
        return Err(PolicyValidationError::InvalidCommand(
            debug_image_ref.to_owned(),
        ));
    }

    Ok(DebugEntrypoint::BuiltInProcessor)
}

/// Sanitizes untrusted terminal/stdin text for audit logs and diagnostic replies.
#[must_use]
pub fn sanitize_diag_text(bytes: &[u8], max_len: usize) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        let mapped = match ch {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => '?',
            c => c,
        };
        if out.len() + mapped.len_utf8() > max_len {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_owned()
}

/// Redacts inline URL userinfo credentials (`scheme://user:pass@host`) while preserving
/// non-credential URLs and query parameters.
#[must_use]
pub fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel_sep) = input.get(cursor..).and_then(|s| s.find("://")) {
        let authority_start = cursor + rel_sep + 3;
        out.push_str(input.get(cursor..authority_start).unwrap_or(""));

        let rest = input.get(authority_start..).unwrap_or("");
        let authority_len = rest
            .find(|c: char| matches!(c, '/' | '?' | '#' | ',') || c.is_whitespace())
            .unwrap_or(rest.len());
        let authority = rest.get(..authority_len).unwrap_or("");
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]");
            out.push_str(authority.get(at_pos..).unwrap_or(""));
        } else {
            out.push_str(authority);
        }
        cursor = authority_start + authority_len;
    }
    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    }
    out
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "KEY",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes).unwrap_or(16_384);
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn set_nonblocking(fd: &File) {
    if let Ok(flags) = fcntl_getfl(fd.as_fd()) {
        let _ = fcntl_setfl(fd.as_fd(), flags | OFlags::NONBLOCK);
    }
}

/// Pure-Rust built-in diagnostic command processor bound to a Debug Cotis session.
struct BuiltInDiagSession {
    runtime: Arc<OcadRuntime>,
    debug_cotis_id: String,
    target_cotis_id: String,
    debug_image_ref: String,
    expires_unix_ms: u64,
    terminal: TerminalHandle,
}

impl BuiltInDiagSession {
    fn banner(&self) -> String {
        let (cols, rows) = self.terminal.dimensions();
        let rem = self.remaining_ttl_secs();
        format!(
            "ibitus-debug session={} target={} backend={} size={}x{} ttl={}s (non-shell diagnostic mode; type 'help')\n",
            self.debug_cotis_id,
            self.target_cotis_id,
            self.terminal.kind().as_str(),
            cols,
            rows,
            rem
        )
    }

    fn remaining_ttl_secs(&self) -> u64 {
        self.expires_unix_ms
            .saturating_sub(now_unix_ms())
            .div_ceil(1000)
    }

    /// Processes a single command line; returns `(output_text, should_exit)`.
    fn handle_line(&self, raw_line: &str) -> (String, bool) {
        let clean = sanitize_diag_text(raw_line.as_bytes(), MAX_LINE_BUFFER_BYTES);
        if clean.is_empty() {
            return (String::new(), false);
        }

        let (cmd, rest) = match clean.split_once(char::is_whitespace) {
            Some((c, r)) => (c, r.trim()),
            None => (clean.as_str(), ""),
        };

        match cmd {
            "help" => (
                "available commands: help, status, env, cgroup, mounts, fds, echo <text>, exit\n"
                    .to_owned(),
                false,
            ),
            "exit" | "quit" => ("closing debug session\n".to_owned(), true),
            "echo" => (format!("{rest}\n"), false),
            "status" => (self.cmd_status(), false),
            "env" => (self.cmd_env(), false),
            "cgroup" => (self.cmd_cgroup(), false),
            "mounts" => (self.cmd_mounts(), false),
            "fds" => (self.cmd_fds(), false),
            other => (
                format!("diag: unknown command '{other}' (type 'help' for commands)\n"),
                false,
            ),
        }
    }

    fn cmd_status(&self) -> String {
        let (cols, rows) = self.terminal.dimensions();
        let rem = self.remaining_ttl_secs();
        let (state_str, tier_str, pid_str) = match self.runtime.workloads.lock() {
            Ok(mut guard) => {
                if let Some(entry) = guard.get_mut(&self.target_cotis_id) {
                    OcadRuntime::refresh_liveness(entry);
                    let st = CotisState::try_from(entry.state as i32)
                        .map(|s| format!("{s:?}"))
                        .unwrap_or_else(|_| "Unknown".to_owned());
                    let tier = CotisTier::try_from(entry.spec.tier)
                        .map(|t| format!("{t:?}"))
                        .unwrap_or_else(|_| "Unspecified".to_owned());
                    let pid = entry
                        .pid
                        .map_or_else(|| "none".to_owned(), |p| p.to_string());
                    (st, tier, pid)
                } else {
                    (
                        "NotFound".to_owned(),
                        "Unknown".to_owned(),
                        "none".to_owned(),
                    )
                }
            }
            Err(_) => (
                "Unavailable".to_owned(),
                "Unknown".to_owned(),
                "none".to_owned(),
            ),
        };

        format!(
            "debug_cotis_id: {}\ntarget_cotis_id: {}\ndebug_image_ref: {}\nstate: {}\ntier: {}\npid: {}\nbackend: {}\nwinsize: {}x{}\nremaining_ttl_secs: {}\n",
            self.debug_cotis_id,
            self.target_cotis_id,
            self.debug_image_ref,
            state_str,
            tier_str,
            pid_str,
            self.terminal.kind().as_str(),
            cols,
            rows,
            rem
        )
    }

    fn cmd_env(&self) -> String {
        let env_map: BTreeMap<String, String> = match self.runtime.workloads.lock() {
            Ok(guard) => guard
                .get(&self.target_cotis_id)
                .map(|w| {
                    w.spec
                        .env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            Err(_) => return "env: workload registry lock unavailable\n".to_owned(),
        };

        if env_map.is_empty() {
            return "env: (empty)\n".to_owned();
        }
        let mut out = String::new();
        for (k, v) in env_map {
            let safe_k = sanitize_diag_text(k.as_bytes(), 128);
            let safe_v = if is_sensitive_env_key(&safe_k) {
                "[REDACTED]".to_owned()
            } else {
                redact_url_userinfo(&sanitize_diag_text(v.as_bytes(), 256))
            };
            out.push_str(&format!("{safe_k}={safe_v}\n"));
        }
        out
    }

    fn cmd_cgroup(&self) -> String {
        let cg_dir = self.runtime.workload_cgroup_dir(&self.target_cotis_id);
        let mut out = format!("cgroup_dir: {}\n", cg_dir.display());
        for file_name in [
            "memory.current",
            "memory.max",
            "pids.current",
            "pids.max",
            "cpu.stat",
            "cgroup.procs",
        ] {
            let path = cg_dir.join(file_name);
            match read_bounded_regular_file(&path, MAX_CGROUP_STAT_BYTES) {
                Some(content) => {
                    let trimmed = content.trim();
                    if trimmed.contains('\n') {
                        out.push_str(&format!("{file_name}:\n"));
                        for line in trimmed.lines().take(16) {
                            out.push_str(&format!(
                                "  {}\n",
                                sanitize_diag_text(line.as_bytes(), 128)
                            ));
                        }
                    } else {
                        out.push_str(&format!(
                            "{file_name}: {}\n",
                            sanitize_diag_text(trimmed.as_bytes(), 128)
                        ));
                    }
                }
                None => {
                    out.push_str(&format!("{file_name}: (unavailable)\n"));
                }
            }
        }
        out
    }

    fn cmd_mounts(&self) -> String {
        let mounts = match self.runtime.workloads.lock() {
            Ok(guard) => guard
                .get(&self.target_cotis_id)
                .map(|w| w.spec.mounts.clone())
                .unwrap_or_default(),
            Err(_) => return "mounts: workload registry lock unavailable\n".to_owned(),
        };

        if mounts.is_empty() {
            return "mounts: (none)\n".to_owned();
        }
        let mut out = String::new();
        for m in mounts {
            let mode = if m.read_only { "ro" } else { "rw" };
            let dax = if m.virtio_fs_dax { ",dax" } else { "" };
            out.push_str(&format!(
                "{} -> {} ({}{})\n",
                sanitize_diag_text(m.source.as_bytes(), 256),
                sanitize_diag_text(m.destination.as_bytes(), 256),
                mode,
                dax
            ));
        }
        out
    }

    fn cmd_fds(&self) -> String {
        let pid = match self.runtime.workloads.lock() {
            Ok(mut guard) => guard.get_mut(&self.target_cotis_id).and_then(|w| {
                OcadRuntime::refresh_liveness(w);
                w.pid
            }),
            Err(_) => None,
        };
        let Some(pid) = pid else {
            return "fds: target Cotis has no active PID\n".to_owned();
        };

        let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            return format!("fds: /proc/{pid}/fd unavailable\n");
        };

        let mut items: Vec<(u32, String)> = Vec::new();
        for entry_res in entries.take(MAX_PROC_FD_ENTRIES) {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(fd_num) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let target = fs::read_link(entry.path())
                .map(|p| sanitize_diag_text(p.to_string_lossy().as_bytes(), 256))
                .unwrap_or_else(|_| "(unreadable)".to_owned());
            items.push((fd_num, target));
        }
        items.sort_by_key(|(fd, _)| *fd);

        let mut out = format!("fds (pid={pid}, count={}):\n", items.len());
        for (fd, target) in items {
            out.push_str(&format!("  {fd} -> {target}\n"));
        }
        out
    }
}

#[derive(Clone)]
struct SessionControlFlags {
    ttl_expired: Arc<AtomicBool>,
    close_requested: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
}

fn run_builtin_diag_loop(
    session: BuiltInDiagSession,
    peer_read: File,
    mut peer_write: File,
    stdin_eof_read: File,
    cancel_read: File,
    flags: SessionControlFlags,
) -> i32 {
    let SessionControlFlags {
        ttl_expired,
        close_requested,
        disconnected,
    } = flags;
    set_nonblocking(&peer_read);
    set_nonblocking(&stdin_eof_read);
    set_nonblocking(&cancel_read);

    let _ = peer_write.write_all(session.banner().as_bytes());
    let _ = peer_write.write_all(b"dbg> ");
    let _ = peer_write.flush();

    let mut line_buf: Vec<u8> = Vec::new();
    let mut read_buf = [0u8; 4096];
    let mut exit_code = 0i32;

    loop {
        if ttl_expired.load(Ordering::Acquire) {
            exit_code = DEBUG_TTL_EXIT_CODE;
            break;
        }
        if disconnected.load(Ordering::Acquire) {
            break;
        }

        let mut fds = [
            PollFd::new(&peer_read, PollFlags::IN),
            PollFd::new(&stdin_eof_read, PollFlags::IN),
            PollFd::new(&cancel_read, PollFlags::IN),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }

        let peer_ready = fds
            .first()
            .is_some_and(|p| p.revents().intersects(PollFlags::IN | PollFlags::HUP));
        let stdin_eof_ready = fds.get(1).is_some_and(|p| {
            p.revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        });
        let cancel_ready = fds.get(2).is_some_and(|p| {
            p.revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        });

        if peer_ready {
            let mut should_exit = false;
            let mut peer_closed = false;
            loop {
                match (&peer_read).read(&mut read_buf) {
                    Ok(0) => {
                        peer_closed = true;
                        break;
                    }
                    Ok(n) => {
                        if let Some(chunk) = read_buf.get(..n) {
                            for &b in chunk {
                                if b == b'\n' || b == b'\r' {
                                    let line = String::from_utf8_lossy(&line_buf).into_owned();
                                    line_buf.clear();
                                    let (reply, exit_now) = session.handle_line(&line);
                                    if !reply.is_empty() {
                                        let _ = peer_write.write_all(reply.as_bytes());
                                    }
                                    if exit_now {
                                        should_exit = true;
                                        break;
                                    }
                                    let _ = peer_write.write_all(b"dbg> ");
                                } else if line_buf.len() < MAX_LINE_BUFFER_BYTES {
                                    line_buf.push(b);
                                }
                            }
                            let _ = peer_write.flush();
                            if should_exit {
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        peer_closed = true;
                        break;
                    }
                }
            }
            if should_exit {
                break;
            }
            if peer_closed {
                if !line_buf.is_empty() {
                    let line = String::from_utf8_lossy(&line_buf).into_owned();
                    line_buf.clear();
                    let (reply, _) = session.handle_line(&line);
                    if !reply.is_empty() {
                        let _ = peer_write.write_all(reply.as_bytes());
                        let _ = peer_write.flush();
                    }
                }
                break;
            }
        }

        if cancel_ready {
            if ttl_expired.load(Ordering::Acquire) {
                exit_code = DEBUG_TTL_EXIT_CODE;
            }
            break;
        }

        if stdin_eof_ready {
            if !line_buf.is_empty() && !close_requested.load(Ordering::Acquire) {
                let line = String::from_utf8_lossy(&line_buf).into_owned();
                line_buf.clear();
                let (reply, _) = session.handle_line(&line);
                if !reply.is_empty() {
                    let _ = peer_write.write_all(reply.as_bytes());
                    let _ = peer_write.flush();
                }
            }
            break;
        }
    }

    let _ = peer_write.flush();
    exit_code
}

static DEBUG_EXEC_SPAWN_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DebugExecConfig {
    bin_path: String,
    resolved_bin_path: String,
    cgroup_dir: Option<PathBuf>,
    uid: u32,
    gid: u32,
}

fn read_bounded_fd(path: &str) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("open debug exec fd '{path}': {e}"))?;
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_TRAMPOLINE_CONFIG_BYTES.saturating_add(1)).unwrap_or(65_537);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read debug exec config: {e}"))?;
    if buf.len() > MAX_TRAMPOLINE_CONFIG_BYTES {
        return Err(format!(
            "debug exec config exceeds {MAX_TRAMPOLINE_CONFIG_BYTES} bytes"
        ));
    }
    Ok(buf)
}

fn parse_fd_pair(args: &[String]) -> Result<(RawFd, RawFd), String> {
    if args.len() != 4
        || args.first().map(String::as_str) != Some("--exec-fd")
        || args.get(2).map(String::as_str) != Some("--config-fd")
    {
        return Err(
            "expected '--debug-exec-trampoline --exec-fd <FD> --config-fd <FD>'".to_owned(),
        );
    }
    let exec_fd: RawFd = args
        .get(1)
        .ok_or_else(|| "missing --exec-fd".to_owned())?
        .parse()
        .map_err(|e| format!("invalid --exec-fd: {e}"))?;
    let cfg_fd: RawFd = args
        .get(3)
        .ok_or_else(|| "missing --config-fd".to_owned())?
        .parse()
        .map_err(|e| format!("invalid --config-fd: {e}"))?;
    if exec_fd < 3 || cfg_fd < 3 || exec_fd == cfg_fd {
        return Err("invalid inherited trampoline descriptor".to_owned());
    }
    Ok((exec_fd, cfg_fd))
}

/// Self-re-exec entrypoint (`ocad --debug-exec-trampoline --exec-fd <M> --config-fd <N>`):
/// refuses leaked pre-isolation environment, attaches to the target cgroup fail-closed,
/// drops privileges to UID/GID `65534` and clears capabilities, enables `PR_SET_NO_NEW_PRIVS`,
/// installs the Tier 1 `seccomp-BPF` filter, and executes the pre-validated `/proc/self/fd/<M>`
/// binary with zero path TOCTOU.
pub fn run_debug_exec_trampoline_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    let (exec_fd, cfg_fd) = parse_fd_pair(args)?;
    let cfg_bytes = read_bounded_fd(&format!("/proc/self/fd/{cfg_fd}"))?;
    let cfg: DebugExecConfig = serde_json::from_slice(&cfg_bytes)
        .map_err(|e| format!("parse debug exec config JSON: {e}"))?;

    validate_executable_path(&cfg.bin_path).map_err(|e| e.to_string())?;
    validate_executable_path(&cfg.resolved_bin_path).map_err(|e| e.to_string())?;
    if cfg.uid == 0 || cfg.gid == 0 {
        return Err("refusing to run approved diagnostic binary as UID/GID 0".to_owned());
    }

    if let Some(cg_dir) = &cfg.cgroup_dir {
        let procs = cg_dir.join("cgroup.procs");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&procs)
            .map_err(|e| {
                format!(
                    "attach debug child cgroup fail-closed '{}': {e}",
                    procs.display()
                )
            })?;
        f.write_all(format!("{}\n", std::process::id()).as_bytes())
            .map_err(|e| format!("write debug child cgroup '{}': {e}", procs.display()))?;
    }

    let exec_proc_path = format!("/proc/self/fd/{exec_fd}");
    let exec_file = File::open(&exec_proc_path)
        .map_err(|e| format!("open inherited exec fd '{exec_proc_path}': {e}"))?;
    let st = fstat(&exec_file)
        .map_err(|e| format!("fstat inherited exec fd '{exec_proc_path}': {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("inherited debug exec target is not a regular file".to_owned());
    }
    if (st.st_mode & 0o111) == 0 {
        return Err("inherited debug exec target is not executable".to_owned());
    }
    if (st.st_mode & 0o022) != 0 {
        return Err("inherited debug exec target must not be group- or world-writable".to_owned());
    }
    let resolved = fs::read_link(format!("/proc/self/fd/{}", exec_file.as_raw_fd()))
        .map_err(|e| format!("resolve inherited debug exec fd: {e}"))?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| "non-UTF-8 resolved debug exec path".to_owned())?;
    validate_executable_path(resolved_str).map_err(|e| e.to_string())?;
    if resolved_str != cfg.resolved_bin_path {
        return Err("inherited debug exec fd does not match validated target".to_owned());
    }
    drop(exec_file);

    drop_privileges_to_uid_gid(cfg.uid, cfg.gid, false)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))?;

    let err = Command::new(&exec_proc_path)
        .arg0(&cfg.bin_path)
        .env_clear()
        .exec();
    Err(format!("exec '{}' failed: {err}", cfg.bin_path))
}

fn spawn_approved_diagnostic_binary(
    trampoline_bin: &Path,
    bin_path: &str,
    peer_read: File,
    peer_write: File,
    cgroup_dir: Option<&Path>,
) -> Result<Child, String> {
    let exec_fd = open_and_validate_workload_exec(bin_path)?;
    let resolved = fs::read_link(format!("/proc/self/fd/{}", exec_fd.as_raw_fd()))
        .map_err(|e| format!("resolve validated debug binary '{bin_path}': {e}"))?;
    let resolved_bin_path = resolved
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 resolved path for '{bin_path}'"))?
        .to_owned();

    let cfg = DebugExecConfig {
        bin_path: bin_path.to_owned(),
        resolved_bin_path,
        cgroup_dir: cgroup_dir.map(Path::to_path_buf),
        uid: 65534,
        gid: 65534,
    };
    let cfg_bytes =
        serde_json::to_vec(&cfg).map_err(|e| format!("serialize debug exec config: {e}"))?;
    if cfg_bytes.len() > MAX_TRAMPOLINE_CONFIG_BYTES {
        return Err("serialized debug exec config exceeds maximum size".to_owned());
    }

    let (cfg_read_pipe, mut cfg_write_pipe) =
        std::io::pipe().map_err(|e| format!("create debug exec config pipe: {e}"))?;
    cfg_write_pipe
        .write_all(&cfg_bytes)
        .map_err(|e| format!("write debug exec config pipe: {e}"))?;
    drop(cfg_write_pipe);
    let cfg_read_fd = OwnedFd::from(cfg_read_pipe);

    let peer_err = peer_write
        .try_clone()
        .map_err(|e| format!("clone debug stderr fd: {e}"))?;

    let _spawn_guard = DEBUG_EXEC_SPAWN_LOCK
        .lock()
        .map_err(|e| format!("lock debug exec spawn: {e}"))?;
    fcntl_setfd(&exec_fd, FdFlags::empty())
        .map_err(|e| format!("clear CLOEXEC on debug exec fd: {e}"))?;
    fcntl_setfd(&cfg_read_fd, FdFlags::empty())
        .map_err(|e| format!("clear CLOEXEC on debug config fd: {e}"))?;

    let mut cmd = Command::new(trampoline_bin);
    cmd.arg("--debug-exec-trampoline")
        .arg("--exec-fd")
        .arg(exec_fd.as_raw_fd().to_string())
        .arg("--config-fd")
        .arg(cfg_read_fd.as_raw_fd().to_string())
        .env_clear()
        .stdin(Stdio::from(peer_read))
        .stdout(Stdio::from(peer_write))
        .stderr(Stdio::from(peer_err));

    let child = cmd.spawn().map_err(|e| {
        format!(
            "spawn approved diagnostic trampoline '{}': {e}",
            trampoline_bin.display()
        )
    })?;
    drop(exec_fd);
    drop(cfg_read_fd);
    Ok(child)
}

fn wait_or_kill_approved_child(
    mut child: Child,
    cancel_read: File,
    ttl_expired: &AtomicBool,
    close_requested: &AtomicBool,
    disconnected: &AtomicBool,
) -> i32 {
    set_nonblocking(&cancel_read);
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    loop {
        if ttl_expired.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return DEBUG_TTL_EXIT_CODE;
        }
        if close_requested.load(Ordering::Acquire) || disconnected.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return 0;
        }
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => return 1,
        }
        let mut fds = [PollFd::new(&cancel_read, PollFlags::IN)];
        let _ = poll(&mut fds, Some(&tick));
    }
}

fn pump_host_stdout(
    mut host_read: File,
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    disconnected: &AtomicBool,
) {
    let mut buf = [0u8; MAX_STDOUT_CHUNK_BYTES];
    loop {
        if disconnected.load(Ordering::Acquire) {
            break;
        }
        match host_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let Some(chunk) = buf.get(..n) else {
                    break;
                };
                if out_tx
                    .blocking_send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stdout(chunk.to_vec())),
                    }))
                    .is_err()
                {
                    disconnected.store(true, Ordering::Release);
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            // Linux PTY masters return EIO once all slave fds have closed.
            Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
            Err(_) => break,
        }
    }
}

fn record_debug_audit(
    audit_log_path: Option<&Path>,
    cotis_id: &str,
    action: &str,
    allowed: bool,
    detail: &str,
) -> String {
    let event_id = format!("dbg-evt-{}", ulid::Ulid::generate());
    let sanitized_detail = sanitize_diag_text(detail.as_bytes(), 384);
    append_audit_event(
        audit_log_path,
        cotis_id,
        DEBUG_SESSION_AUDIT_HOOK,
        action,
        allowed,
        &format!("event_id={event_id} {sanitized_detail}"),
    );
    event_id
}

struct ValidatedDebugOpen {
    open: DebugSessionOpen,
    target_cotis_id: String,
    debug_image_ref: String,
    expires_unix_ms: u64,
    effective_ttl: Duration,
    entrypoint: DebugEntrypoint,
}

fn validate_debug_open(
    runtime: &OcadRuntime,
    open: DebugSessionOpen,
) -> Result<ValidatedDebugOpen, Status> {
    if open.debug_cotis_id.is_empty()
        || open.debug_cotis_id.len() > 128
        || open.debug_cotis_id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Status::invalid_argument("invalid debug_cotis_id"));
    }

    if let Err(err) = validate_debug_ttl_seconds(open.ttl_seconds) {
        record_debug_audit(
            runtime.audit_log_path.as_deref(),
            &open.debug_cotis_id,
            "OpenDebugSession",
            false,
            &err.to_string(),
        );
        return Err(Status::invalid_argument(err.to_string()));
    }

    let now = now_unix_ms();
    let session = {
        let mut sessions = runtime
            .debug_sessions
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some(existing) = sessions.get(&open.debug_cotis_id).cloned() else {
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &open.debug_cotis_id,
                "OpenDebugSession",
                false,
                "unknown debug_cotis_id",
            );
            return Err(Status::not_found(format!(
                "unknown debug session '{}'",
                open.debug_cotis_id
            )));
        };
        if existing.expires_unix_ms <= now {
            sessions.remove(&open.debug_cotis_id);
            if let Ok(mut reapers) = runtime.debug_reapers.lock()
                && let Some(handle) = reapers.remove(&open.debug_cotis_id)
            {
                handle.abort();
            }
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &existing.target_cotis_id,
                "OpenDebugSession",
                false,
                &format!("debug session '{}' expired", open.debug_cotis_id),
            );
            return Err(Status::failed_precondition(format!(
                "debug session '{}' has expired",
                open.debug_cotis_id
            )));
        }
        existing
    };

    let normalized_target = session.target_cotis_id.to_ascii_lowercase();
    if SYSTEM_COTIS_NAMES.contains(&normalized_target.as_str()) {
        record_debug_audit(
            runtime.audit_log_path.as_deref(),
            &session.target_cotis_id,
            "OpenDebugSession",
            false,
            "refused debug session against reserved system Cotis",
        );
        return Err(Status::permission_denied(format!(
            "cannot debug reserved system Cotis '{}'",
            session.target_cotis_id
        )));
    }

    let entrypoint = match resolve_debug_entrypoint(&session.debug_image_ref) {
        Ok(ep) => ep,
        Err(err) => {
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &session.target_cotis_id,
                "OpenDebugSession",
                false,
                &err.to_string(),
            );
            return Err(Status::invalid_argument(err.to_string()));
        }
    };

    let remaining_ms = session.expires_unix_ms.saturating_sub(now);
    let requested_ms = u64::from(open.ttl_seconds.min(900)).saturating_mul(1000);
    let effective_ms = requested_ms.min(remaining_ms).max(1);

    Ok(ValidatedDebugOpen {
        open,
        target_cotis_id: session.target_cotis_id,
        debug_image_ref: session.debug_image_ref,
        expires_unix_ms: session.expires_unix_ms,
        effective_ttl: Duration::from_millis(effective_ms),
        entrypoint,
    })
}

/// Output stream type returned by `OcadServiceImpl::open_debug_session`.
pub type DebugSessionOutputStream =
    Pin<Box<dyn Stream<Item = Result<DebugSessionOutput, Status>> + Send + 'static>>;

/// Opens a bidirectional interactive non-shell Debug Cotis stream backed by a Linux PTY
/// (or pipe fallback).
pub async fn handle_open_debug_session(
    runtime: Arc<OcadRuntime>,
    mut in_stream: Streaming<DebugSessionInput>,
) -> Result<DebugSessionOutputStream, Status> {
    let first_frame = in_stream.message().await?;
    let Some(DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(open)),
    }) = first_frame
    else {
        return Err(Status::invalid_argument(
            "first DebugSessionInput frame must be 'open'",
        ));
    };

    let validated = validate_debug_open(&runtime, open)?;
    let io_pair = allocate_pty_or_fallback(validated.open.cols, validated.open.rows)
        .map_err(Status::internal)?;
    let terminal = io_pair.terminal;
    let (init_cols, init_rows) = terminal.dimensions();

    let (stdin_eof_read_pipe, stdin_eof_write_pipe) =
        std::io::pipe().map_err(|e| Status::internal(format!("create stdin eof pipe: {e}")))?;
    let stdin_eof_read = File::from(OwnedFd::from(stdin_eof_read_pipe));
    let (cancel_read_pipe, cancel_write_pipe) =
        std::io::pipe().map_err(|e| Status::internal(format!("create cancel pipe: {e}")))?;
    let cancel_read = File::from(OwnedFd::from(cancel_read_pipe));

    let ttl_expired = Arc::new(AtomicBool::new(false));
    let close_requested = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));

    let (out_tx, out_rx) = mpsc::channel::<Result<DebugSessionOutput, Status>>(64);

    let open_event_id = record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &validated.target_cotis_id,
        "OpenDebugSession",
        true,
        &format!(
            "debug_cotis_id={} image={} backend={} size={}x{} effective_ttl_ms={}",
            validated.open.debug_cotis_id,
            validated.debug_image_ref,
            terminal.kind().as_str(),
            init_cols,
            init_rows,
            validated.effective_ttl.as_millis()
        ),
    );
    let _ = out_tx
        .send(Ok(DebugSessionOutput {
            frame: Some(debug_session_output::Frame::AuditEventId(open_event_id)),
        }))
        .await;

    let peer_read = io_pair.peer_read;
    let peer_write = io_pair.peer_write;
    let host_read = io_pair.host_read;
    let host_write = io_pair.host_write;

    let worker_handle = match &validated.entrypoint {
        DebugEntrypoint::BuiltInProcessor => {
            let diag = BuiltInDiagSession {
                runtime: Arc::clone(&runtime),
                debug_cotis_id: validated.open.debug_cotis_id.clone(),
                target_cotis_id: validated.target_cotis_id.clone(),
                debug_image_ref: validated.debug_image_ref.clone(),
                expires_unix_ms: validated.expires_unix_ms,
                terminal: terminal.clone(),
            };
            let flags = SessionControlFlags {
                ttl_expired: Arc::clone(&ttl_expired),
                close_requested: Arc::clone(&close_requested),
                disconnected: Arc::clone(&disconnected),
            };
            tokio::task::spawn_blocking(move || {
                run_builtin_diag_loop(
                    diag,
                    peer_read,
                    peer_write,
                    stdin_eof_read,
                    cancel_read,
                    flags,
                )
            })
        }
        DebugEntrypoint::ApprovedBinary(bin_path) => {
            drop(stdin_eof_read);
            let cg_dir = runtime.workload_cgroup_dir(&validated.target_cotis_id);
            let child = spawn_approved_diagnostic_binary(
                &runtime.trampoline_bin,
                bin_path,
                peer_read,
                peer_write,
                cg_dir.exists().then_some(cg_dir.as_path()),
            )
            .map_err(Status::invalid_argument)?;
            let ttl_flag = Arc::clone(&ttl_expired);
            let close_flag = Arc::clone(&close_requested);
            let disc_flag = Arc::clone(&disconnected);
            tokio::task::spawn_blocking(move || {
                wait_or_kill_approved_child(child, cancel_read, &ttl_flag, &close_flag, &disc_flag)
            })
        }
    };

    let stdout_tx = out_tx.clone();
    let stdout_disc = Arc::clone(&disconnected);
    let stdout_handle = tokio::task::spawn_blocking(move || {
        pump_host_stdout(host_read, &stdout_tx, &stdout_disc);
    });

    tokio::spawn(run_session_supervisor(SessionSupervisorArgs {
        runtime,
        target_cotis_id: validated.target_cotis_id,
        debug_cotis_id: validated.open.debug_cotis_id,
        effective_ttl: validated.effective_ttl,
        terminal,
        in_stream,
        out_tx,
        host_write: Some(host_write),
        stdin_eof_write: Some(stdin_eof_write_pipe),
        cancel_write: Some(cancel_write_pipe),
        ttl_expired,
        close_requested,
        disconnected,
        worker_handle,
        stdout_handle,
    }));

    Ok(Box::pin(ReceiverStream::new(out_rx)))
}

struct SessionSupervisorArgs {
    runtime: Arc<OcadRuntime>,
    target_cotis_id: String,
    debug_cotis_id: String,
    effective_ttl: Duration,
    terminal: TerminalHandle,
    in_stream: Streaming<DebugSessionInput>,
    out_tx: mpsc::Sender<Result<DebugSessionOutput, Status>>,
    host_write: Option<File>,
    stdin_eof_write: Option<std::io::PipeWriter>,
    cancel_write: Option<std::io::PipeWriter>,
    ttl_expired: Arc<AtomicBool>,
    close_requested: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    worker_handle: tokio::task::JoinHandle<i32>,
    stdout_handle: tokio::task::JoinHandle<()>,
}

async fn write_stdin_chunk(host_write: &File, bytes: Vec<u8>) -> Result<(), ()> {
    let Ok(cloned) = host_write.try_clone() else {
        return Err(());
    };
    tokio::task::spawn_blocking(move || {
        let mut f = cloned;
        f.write_all(&bytes).and_then(|()| f.flush()).map_err(|_| ())
    })
    .await
    .unwrap_or(Err(()))
}

async fn run_session_supervisor(args: SessionSupervisorArgs) {
    let SessionSupervisorArgs {
        runtime,
        target_cotis_id,
        debug_cotis_id,
        effective_ttl,
        terminal,
        mut in_stream,
        out_tx,
        mut host_write,
        mut stdin_eof_write,
        mut cancel_write,
        ttl_expired,
        close_requested,
        disconnected,
        mut worker_handle,
        mut stdout_handle,
    } = args;

    let deadline = tokio::time::Instant::now()
        .checked_add(effective_ttl)
        .unwrap_or_else(tokio::time::Instant::now);
    let sleep_fut = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep_fut);

    let mut worker_done = false;
    let mut worker_exit_code: Option<i32> = None;

    loop {
        tokio::select! {
            _ = &mut sleep_fut => {
                ttl_expired.store(true, Ordering::Release);
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                record_debug_audit(
                    runtime.audit_log_path.as_deref(),
                    &target_cotis_id,
                    "DebugSessionTimeout",
                    false,
                    &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                );
                let _ = out_tx
                    .send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session TTL expired\n".to_vec(),
                        )),
                    }))
                    .await;
                break;
            }
            _ = out_tx.closed() => {
                disconnected.store(true, Ordering::Release);
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                break;
            }
            res = &mut worker_handle, if !worker_done => {
                worker_done = true;
                worker_exit_code = Some(res.unwrap_or(1));
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                break;
            }
            msg = in_stream.message() => {
                match msg {
                    Ok(Some(input)) => {
                        match input.frame {
                            Some(debug_session_input::Frame::Stdin(bytes)) => {
                                let bounded_len = bytes.len().min(MAX_STDIN_FRAME_BYTES);
                                let slice = bytes.get(..bounded_len).unwrap_or(&[]);
                                let sanitized = sanitize_diag_text(slice, 256);
                                if !sanitized.is_empty() {
                                    record_debug_audit(
                                        runtime.audit_log_path.as_deref(),
                                        &target_cotis_id,
                                        "DebugSessionStdin",
                                        true,
                                        &format!("debug_cotis_id={debug_cotis_id} cmd={sanitized}"),
                                    );
                                }
                                if let Some(ref writer) = host_write
                                    && write_stdin_chunk(writer, slice.to_vec()).await.is_err()
                                {
                                    drop(host_write.take());
                                    drop(stdin_eof_write.take());
                                    drop(cancel_write.take());
                                    break;
                                }
                            }
                            Some(debug_session_input::Frame::Resize(DebugSessionResize { cols, rows })) => {
                                match terminal.resize(cols, rows) {
                                    Ok((new_cols, new_rows)) => {
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            "DebugSessionResize",
                                            true,
                                            &format!("debug_cotis_id={debug_cotis_id} cols={new_cols} rows={new_rows}"),
                                        );
                                    }
                                    Err(err) => {
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            "DebugSessionResize",
                                            false,
                                            &format!("debug_cotis_id={debug_cotis_id} error={err}"),
                                        );
                                    }
                                }
                            }
                            Some(debug_session_input::Frame::Close(true)) => {
                                close_requested.store(true, Ordering::Release);
                                drop(host_write.take());
                                drop(stdin_eof_write.take());
                                drop(cancel_write.take());
                                break;
                            }
                            Some(debug_session_input::Frame::Close(false)) | None => {}
                            Some(debug_session_input::Frame::Open(_)) => {
                                let _ = out_tx
                                    .send(Ok(DebugSessionOutput {
                                        frame: Some(debug_session_output::Frame::Stderr(
                                            b"unexpected duplicate open frame\n".to_vec(),
                                        )),
                                    }))
                                    .await;
                            }
                        }
                    }
                    Ok(None) => {
                        // Client half-closed input stream: close stdin and signal builtin stdin EOF,
                        // while keeping `cancel_write` open so approved binaries do not busy-spin.
                        drop(host_write.take());
                        drop(stdin_eof_write.take());
                        if !worker_done {
                            tokio::select! {
                                _ = &mut sleep_fut => {
                                    ttl_expired.store(true, Ordering::Release);
                                    drop(cancel_write.take());
                                    record_debug_audit(
                                        runtime.audit_log_path.as_deref(),
                                        &target_cotis_id,
                                        "DebugSessionTimeout",
                                        false,
                                        &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                                    );
                                    let _ = out_tx
                                        .send(Ok(DebugSessionOutput {
                                            frame: Some(debug_session_output::Frame::Stderr(
                                                b"debug session TTL expired\n".to_vec(),
                                            )),
                                        }))
                                        .await;
                                }
                                _ = out_tx.closed() => {
                                    disconnected.store(true, Ordering::Release);
                                    drop(cancel_write.take());
                                }
                                res = &mut worker_handle => {
                                    worker_done = true;
                                    worker_exit_code = Some(res.unwrap_or(1));
                                    drop(cancel_write.take());
                                }
                            }
                        }
                        break;
                    }
                    Err(_) => {
                        disconnected.store(true, Ordering::Release);
                        drop(host_write.take());
                        drop(stdin_eof_write.take());
                        drop(cancel_write.take());
                        break;
                    }
                }
            }
        }
    }

    if !worker_done {
        worker_exit_code = worker_handle.await.ok();
    }
    let _ = (&mut stdout_handle).await;

    let final_code = if ttl_expired.load(Ordering::Acquire) {
        DEBUG_TTL_EXIT_CODE
    } else {
        worker_exit_code.unwrap_or(0)
    };

    record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &target_cotis_id,
        "DebugSessionClose",
        true,
        &format!(
            "debug_cotis_id={debug_cotis_id} exit_code={final_code} ttl_expired={} disconnected={}",
            ttl_expired.load(Ordering::Acquire),
            disconnected.load(Ordering::Acquire)
        ),
    );

    if !disconnected.load(Ordering::Acquire) {
        let _ = out_tx
            .send(Ok(DebugSessionOutput {
                frame: Some(debug_session_output::Frame::ExitCode(final_code)),
            }))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::fd::AsRawFd;

    use quatiara::v0::{CotisSpec, PrivateMount, ResourceLimits};
    use rustix::termios::tcgetwinsize;
    use tecus::{InMemorySagaStore, SagaRunner};
    use tempfile::tempdir;

    use super::*;
    use crate::runtime::ManagedWorkload;

    fn test_runtime() -> (tempfile::TempDir, Arc<OcadRuntime>) {
        let dir = tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        fs::create_dir_all(cg_root.join("workloads/app-01")).unwrap();
        fs::write(cg_root.join("workloads/app-01/memory.current"), "4096\n").unwrap();
        fs::write(cg_root.join("workloads/app-01/memory.max"), "33554432\n").unwrap();
        fs::write(cg_root.join("workloads/app-01/pids.current"), "2\n").unwrap();
        fs::write(cg_root.join("workloads/app-01/pids.max"), "16\n").unwrap();

        let audit_log = dir.path().join("audit-events.jsonl");
        let rt = Arc::new(
            OcadRuntime::new(
                dir.path(),
                &cg_root,
                PathBuf::from("/usr/libexec/ibitus/ocad"),
                false,
                Some(audit_log),
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            )
            .unwrap(),
        );
        rt.workloads.lock().unwrap().insert(
            "app-01".to_owned(),
            ManagedWorkload {
                spec: CotisSpec {
                    cotis_id: "app-01".to_owned(),
                    tier: CotisTier::Oci as i32,
                    image_ref: "oci://local/app".to_owned(),
                    command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                    env: HashMap::from([
                        ("APP_MODE".to_owned(), "prod".to_owned()),
                        ("API_TOKEN".to_owned(), "super-secret-value".to_owned()),
                        (
                            "DATABASE_URL".to_owned(),
                            "https://alice:secret@db.internal:5432/app".to_owned(),
                        ),
                        (
                            "PUBLIC_ENDPOINT".to_owned(),
                            "https://db.internal/v1?email=a@b.com".to_owned(),
                        ),
                    ]),
                    mounts: vec![PrivateMount {
                        source: "/var/lib/ibitus/volumes/app-01".to_owned(),
                        destination: "/data".to_owned(),
                        read_only: true,
                        virtio_fs_dax: false,
                    }],
                    limits: Some(ResourceLimits {
                        memory_max_bytes: 32 * 1024 * 1024,
                        pids_max: 16,
                        ..Default::default()
                    }),
                    trusted_workload: true,
                    ..Default::default()
                },
                state: CotisState::Running,
                pid: Some(std::process::id()),
                pidfd: None,
                child: None,
                starting: false,
                created_unix_ms: 1000,
            },
        );
        (dir, rt)
    }

    #[test]
    fn pty_and_pipe_fallback_allocate_and_resize() {
        let pair = allocate_pty_or_fallback(120, 40).unwrap();
        assert_eq!(pair.terminal.dimensions(), (120, 40));
        if pair.terminal.kind() == PtyKind::Pty {
            let master = pair.terminal.master_ctl.as_ref().unwrap();
            let ws = tcgetwinsize(master.as_fd()).unwrap();
            assert_eq!((ws.ws_col, ws.ws_row), (120, 40));
            let (nc, nr) = pair.terminal.resize(132, 50).unwrap();
            assert_eq!((nc, nr), (132, 50));
            let ws2 = tcgetwinsize(master.as_fd()).unwrap();
            assert_eq!((ws2.ws_col, ws2.ws_row), (132, 50));
        }

        // Pipe fallback exercises read/write & resize cleanly.
        let pipe_pair = allocate_pipe_fallback(0, 0).unwrap();
        assert_eq!(pipe_pair.terminal.kind(), PtyKind::PipeFallback);
        assert_eq!(
            pipe_pair.terminal.dimensions(),
            (DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS)
        );
        assert_eq!(pipe_pair.terminal.resize(100, 30).unwrap(), (100, 30));
        assert!(pipe_pair.host_write.as_raw_fd() >= 0);
    }

    #[test]
    fn rejects_all_forbidden_shells_and_sanitizes_diagnostic_output() {
        for bad in [
            "/bin/sh",
            "/bin/bash",
            "/usr/bin/ash",
            "/bin/busybox",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/perl",
            "/usr/bin/ruby",
            "/usr/bin/nc",
            "/usr/bin/ncat",
            "/usr/bin/socat",
            "exec:///bin/sh",
            "exec:///usr/bin/env",
            "exec:///usr/bin/python3",
            "exec:///usr/bin/nc",
            "oci://local/sh",
            "oci://local/bash:latest",
            "oci://local/busybox@sha256:abc",
            "oci://local/python3:3.12",
            "oci://local/nc:latest",
            "sh",
            "",
            "oci://local/bad\nname",
        ] {
            assert!(
                resolve_debug_entrypoint(bad).is_err(),
                "must reject forbidden shell/image ref '{bad}'"
            );
        }

        assert_eq!(
            resolve_debug_entrypoint("oci://local/nettrace").unwrap(),
            DebugEntrypoint::BuiltInProcessor
        );
        assert_eq!(
            resolve_debug_entrypoint("/usr/libexec/ibitus/ibitus-cotis-probe").unwrap(),
            DebugEntrypoint::ApprovedBinary("/usr/libexec/ibitus/ibitus-cotis-probe".to_owned())
        );

        assert_eq!(
            sanitize_diag_text(b"hello\x1b[31m\nworld\r\t!", 64),
            "hello?[31m world  !"
        );
    }

    #[test]
    fn builtin_diagnostic_processor_handles_all_commands_and_redacts_secrets() {
        let (_dir, rt) = test_runtime();
        let proc = BuiltInDiagSession {
            runtime: rt,
            debug_cotis_id: "dbg-app-01-01J".to_owned(),
            target_cotis_id: "app-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms() + 60_000,
            terminal: TerminalHandle {
                kind: PtyKind::PipeFallback,
                master_ctl: None,
                winsize: Arc::new(Mutex::new((90, 30))),
            },
        };

        let (help_out, exit) = proc.handle_line("help");
        assert!(!exit);
        assert!(help_out.contains("status") && help_out.contains("cgroup"));

        let (status_out, exit) = proc.handle_line("status");
        assert!(!exit);
        assert!(status_out.contains("target_cotis_id: app-01"));
        assert!(status_out.contains("winsize: 90x30"));

        let (env_out, exit) = proc.handle_line("env");
        assert!(!exit);
        assert!(env_out.contains("APP_MODE=prod"));
        assert!(env_out.contains("API_TOKEN=[REDACTED]"));
        assert!(!env_out.contains("super-secret-value"));
        assert!(env_out.contains("DATABASE_URL=https://[REDACTED]@db.internal:5432/app"));
        assert!(!env_out.contains("alice:secret"));
        assert!(env_out.contains("PUBLIC_ENDPOINT=https://db.internal/v1?email=a@b.com"));

        let (cg_out, exit) = proc.handle_line("cgroup");
        assert!(!exit);
        assert!(cg_out.contains("memory.current: 4096"));
        assert!(cg_out.contains("pids.max: 16"));

        let (mounts_out, exit) = proc.handle_line("mounts");
        assert!(!exit);
        assert!(mounts_out.contains("/var/lib/ibitus/volumes/app-01 -> /data (ro)"));

        let (fds_out, exit) = proc.handle_line("fds");
        assert!(!exit);
        assert!(fds_out.contains("fds (pid="));

        let (echo_out, exit) = proc.handle_line("echo hi\x07there");
        assert!(!exit);
        assert_eq!(echo_out, "hi?there\n");

        let (unknown_out, exit) = proc.handle_line("uname -a");
        assert!(!exit);
        assert!(unknown_out.contains("unknown command 'uname'"));

        let (exit_out, exit) = proc.handle_line("exit");
        assert!(exit);
        assert!(exit_out.contains("closing"));
    }

    #[test]
    fn debug_exec_trampoline_rejects_bad_args_and_nonzero_env() {
        assert!(run_debug_exec_trampoline_main(&[]).is_err());
        assert!(
            run_debug_exec_trampoline_main(&[
                "--exec-fd".to_owned(),
                "1".to_owned(),
                "--config-fd".to_owned(),
                "4".to_owned(),
            ])
            .is_err()
        );
        assert_eq!(
            redact_url_userinfo("postgres://bob:p@ss@host:5432/db"),
            "postgres://[REDACTED]@host:5432/db"
        );
    }
}
