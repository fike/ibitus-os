// SPDX-License-Identifier: Apache-2.0
//! Interactive non-shell `OpenDebugSession` runtime, PTY/termios management, and diagnostic processor (`ocad`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{
    CotisState, CotisTier, DebugSessionInput, DebugSessionOpen, DebugSessionOutput,
    DebugSessionResize, debug_session_input, debug_session_output,
};
use quatiara::validation::validate_debug_ttl_seconds;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl, fstat};
use rustix::io::Errno;
use rustix::mount::{MountPropagationFlags, mount_change};
use rustix::process::{Pid, Signal, kill_process_group, set_parent_process_death_signal};
use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::termios::{
    LocalModes, OptionalActions, OutputModes, Winsize, tcgetattr, tcsetattr, tcsetwinsize,
};
use rustix::thread::set_no_new_privs;
use tokio::sync::{mpsc, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::policy::{
    FORBIDDEN_EXECUTABLES, PolicyValidationError, SYSTEM_COTIS_NAMES, append_audit_event,
    is_forbidden_executable_basename, validate_executable_path_with_policy,
};
use crate::runtime::OcadRuntime;
use crate::trampoline::{
    ExecValidationPolicy, audit_cloexec_fds_in, build_tier1_seccomp_filter,
    drop_privileges_to_uid_gid, ensure_clean_preisolation_env,
    open_and_validate_workload_exec_with_policy, setup_isolated_debug_rootfs_and_pivot,
    unshare_tier1_namespaces,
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

/// Maximum cumulative stdout bytes forwarded per debug session before terminating (8 MiB).
pub const MAX_DEBUG_SESSION_STDOUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum `DebugSessionStdin` audit events logged per session before rate-limiting.
pub const MAX_STDIN_AUDIT_EVENTS_PER_SESSION: usize = 64;

/// Standard exit code emitted when a debug session hits its TTL deadline.
pub const DEBUG_TTL_EXIT_CODE: i32 = 124;

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "key",
    "api_key",
    "apikey",
    "secret",
    "pass",
    "password",
    "auth",
    "jwt",
    "sig",
    "cookie",
    "access_token",
    "session",
    "credential",
    "dsn",
];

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

/// Validates `debug_image_ref` against strict immutable prefixes and shell/interpreter
/// prohibitions, resolving the non-shell execution mode.
pub fn resolve_debug_entrypoint(
    debug_image_ref: &str,
) -> Result<DebugEntrypoint, PolicyValidationError> {
    resolve_debug_entrypoint_with_policy(debug_image_ref, true)
}

/// Validates `debug_image_ref`, enforcing immutable allowlisted executable prefixes when
/// `require_allowlisted_prefix` is `true` (always `true` in isolated production mode).
pub fn resolve_debug_entrypoint_with_policy(
    debug_image_ref: &str,
    require_allowlisted_prefix: bool,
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
        validate_executable_path_with_policy(exec_path, require_allowlisted_prefix)?;
        return Ok(DebugEntrypoint::ApprovedBinary(exec_path.to_owned()));
    }

    if trimmed.starts_with('/') {
        validate_executable_path_with_policy(trimmed, require_allowlisted_prefix)?;
        return Ok(DebugEntrypoint::ApprovedBinary(trimmed.to_owned()));
    }

    // Reject image refs whose final path component names any forbidden shell, escalation tool,
    // or versioned interpreter binary (e.g., `oci://local/python3.12:latest`, `busybox`).
    let last_seg = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let base_no_digest = last_seg.split('@').next().unwrap_or(last_seg);
    let base_no_tag = base_no_digest.split(':').next().unwrap_or(base_no_digest);
    if base_no_tag.is_empty() || is_forbidden_executable_basename(base_no_tag) {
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

fn redact_url_query_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut in_query = false;
    while i < bytes.len() {
        let ch = input.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
        if ch == '?' {
            in_query = true;
            out.push('?');
            i += 1;
            continue;
        }
        if matches!(ch, '#' | ' ' | '\t' | '\n' | '\r' | ',') {
            in_query = false;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_query {
            let rest = input.get(i..).unwrap_or("");
            if let Some(eq_pos) = rest.find('=') {
                let delim_pos = rest.find(['&', '#', ',', ' ', '\t', '\n', '\r']);
                if delim_pos.is_none_or(|d| eq_pos < d) {
                    let param = rest.get(..eq_pos).unwrap_or("");
                    let lower = param.to_ascii_lowercase();
                    if SENSITIVE_QUERY_KEYS.contains(&lower.as_str()) {
                        out.push_str(param);
                        out.push_str("=[REDACTED]");
                        let val_start = eq_pos + 1;
                        let val_end = rest
                            .get(val_start..)
                            .and_then(|s| s.find(['&', '#', ',', ' ', '\t', '\n', '\r']))
                            .map_or(rest.len(), |off| val_start + off);
                        i += val_end;
                        continue;
                    }
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.starts_with("eyJ")
        && h.len() >= 8
        && p.len() >= 8
        && !s.is_empty()
        && [h, p, s].iter().all(|part| {
            part.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

fn redact_bearer_and_jwts(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut after_bearer = false;
    for segment in input.split_inclusive(char::is_whitespace) {
        let trimmed = segment.trim_end_matches(char::is_whitespace);
        let ws = segment.get(trimmed.len()..).unwrap_or("");
        if after_bearer {
            after_bearer = false;
            if !trimmed.is_empty() {
                out.push_str("[REDACTED]");
                out.push_str(ws);
                continue;
            }
        }
        if trimmed.eq_ignore_ascii_case("bearer") && !ws.is_empty() {
            after_bearer = true;
            out.push_str(segment);
            continue;
        }
        if looks_like_jwt(trimmed) {
            out.push_str("[REDACTED_JWT]");
            out.push_str(ws);
            continue;
        }
        out.push_str(segment);
    }
    out
}

fn redact_url_and_secrets(input: &str) -> String {
    redact_bearer_and_jwts(&redact_url_query_secrets(&redact_url_userinfo(input)))
}

/// Redacts URL userinfo, sensitive query parameters, Bearer tokens, inline JWTs, and
/// `SENSITIVE_KEY=value` pairs from untrusted diagnostic/stdin text prior to audit logging.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let step1 = redact_url_and_secrets(input);
    let mut out = String::with_capacity(step1.len());
    for segment in step1.split_inclusive(char::is_whitespace) {
        let trimmed = segment.trim_end_matches(char::is_whitespace);
        let ws = segment.get(trimmed.len()..).unwrap_or("");
        if let Some((k, _)) = trimmed.split_once('=')
            && !k.contains("://")
            && !k.contains('?')
            && !k.contains('&')
            && is_sensitive_env_key(k)
        {
            out.push_str(k);
            out.push_str("=[REDACTED]");
            out.push_str(ws);
            continue;
        }
        out.push_str(segment);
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
        "DSN",
        "COOKIE",
        "JWT",
        "SESSION",
        "BEARER",
        "SIGNING",
        "CERT",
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
                redact_url_and_secrets(&sanitize_diag_text(v.as_bytes(), 256))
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
    revoked: Arc<AtomicBool>,
    stdout_capped: Arc<AtomicBool>,
}

impl SessionControlFlags {
    fn is_cancelled(&self) -> bool {
        self.ttl_expired.load(Ordering::Acquire)
            || self.close_requested.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
            || self.revoked.load(Ordering::Acquire)
            || self.stdout_capped.load(Ordering::Acquire)
    }

    fn is_reader_gone(&self) -> bool {
        self.ttl_expired.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
            || self.revoked.load(Ordering::Acquire)
    }
}

fn write_nonblocking_cancelable(
    writer: &mut File,
    bytes: &[u8],
    cancel_read: &File,
    flags: &SessionControlFlags,
) -> bool {
    let mut offset = 0usize;
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    while offset < bytes.len() {
        if flags.is_cancelled() {
            return false;
        }
        let Some(remaining) = bytes.get(offset..) else {
            return true;
        };
        match writer.write(remaining) {
            Ok(0) => return false,
            Ok(n) => {
                offset = offset.saturating_add(n);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let mut fds = [
                    PollFd::new(&*writer, PollFlags::OUT),
                    PollFd::new(cancel_read, PollFlags::IN),
                ];
                match poll(&mut fds, Some(&tick)) {
                    Ok(_) => {
                        if fds.get(1).is_some_and(|p| {
                            p.revents()
                                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                        }) {
                            return false;
                        }
                        if fds.first().is_some_and(|p| {
                            p.revents().intersects(PollFlags::ERR | PollFlags::HUP)
                        }) {
                            return false;
                        }
                    }
                    Err(Errno::INTR) => continue,
                    Err(_) => return false,
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn run_builtin_diag_loop(
    session: BuiltInDiagSession,
    peer_read: File,
    mut peer_write: File,
    stdin_eof_read: File,
    cancel_read: File,
    flags: SessionControlFlags,
) -> i32 {
    set_nonblocking(&peer_read);
    set_nonblocking(&peer_write);
    set_nonblocking(&stdin_eof_read);
    set_nonblocking(&cancel_read);

    if !write_nonblocking_cancelable(
        &mut peer_write,
        session.banner().as_bytes(),
        &cancel_read,
        &flags,
    ) || !write_nonblocking_cancelable(&mut peer_write, b"dbg> ", &cancel_read, &flags)
    {
        return if flags.ttl_expired.load(Ordering::Acquire) {
            DEBUG_TTL_EXIT_CODE
        } else {
            0
        };
    }

    let mut line_buf: Vec<u8> = Vec::new();
    let mut read_buf = [0u8; 4096];
    let mut exit_code = 0i32;

    loop {
        if flags.ttl_expired.load(Ordering::Acquire) {
            exit_code = DEBUG_TTL_EXIT_CODE;
            break;
        }
        if flags.disconnected.load(Ordering::Acquire)
            || flags.revoked.load(Ordering::Acquire)
            || flags.stdout_capped.load(Ordering::Acquire)
        {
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
                                    if !reply.is_empty()
                                        && !write_nonblocking_cancelable(
                                            &mut peer_write,
                                            reply.as_bytes(),
                                            &cancel_read,
                                            &flags,
                                        )
                                    {
                                        should_exit = true;
                                        break;
                                    }
                                    if exit_now {
                                        should_exit = true;
                                        break;
                                    }
                                    if !write_nonblocking_cancelable(
                                        &mut peer_write,
                                        b"dbg> ",
                                        &cancel_read,
                                        &flags,
                                    ) {
                                        should_exit = true;
                                        break;
                                    }
                                } else if line_buf.len() < MAX_LINE_BUFFER_BYTES {
                                    line_buf.push(b);
                                }
                            }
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
                        let _ = write_nonblocking_cancelable(
                            &mut peer_write,
                            reply.as_bytes(),
                            &cancel_read,
                            &flags,
                        );
                    }
                }
                break;
            }
        }

        if cancel_ready {
            if flags.ttl_expired.load(Ordering::Acquire) {
                exit_code = DEBUG_TTL_EXIT_CODE;
            }
            break;
        }

        if stdin_eof_ready {
            if !line_buf.is_empty() && !flags.close_requested.load(Ordering::Acquire) {
                let line = String::from_utf8_lossy(&line_buf).into_owned();
                line_buf.clear();
                let (reply, _) = session.handle_line(&line);
                if !reply.is_empty() {
                    let _ = write_nonblocking_cancelable(
                        &mut peer_write,
                        reply.as_bytes(),
                        &cancel_read,
                        &flags,
                    );
                }
            }
            break;
        }
    }

    if flags.ttl_expired.load(Ordering::Acquire) {
        exit_code = DEBUG_TTL_EXIT_CODE;
    }
    exit_code
}

#[derive(Debug, Clone)]
struct DebugExecArgs {
    bin_path: String,
    expected_dev: u64,
    expected_ino: u64,
    uid: u32,
    gid: u32,
    cgroup_dir: Option<PathBuf>,
    rootfs_dir: Option<PathBuf>,
    isolate_namespaces: bool,
}

fn parse_debug_exec_args(args: &[String]) -> Result<DebugExecArgs, String> {
    let mut bin_path: Option<String> = None;
    let mut expected_dev: Option<u64> = None;
    let mut expected_ino: Option<u64> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cgroup_dir: Option<PathBuf> = None;
    let mut rootfs_dir: Option<PathBuf> = None;
    let mut isolate_namespaces = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args
            .get(i)
            .ok_or_else(|| "missing debug exec argument".to_owned())?
            .as_str();
        match flag {
            "--bin" => {
                if bin_path.is_some() {
                    return Err("duplicate --bin argument".to_owned());
                }
                i += 1;
                bin_path = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value for --bin".to_owned())?
                        .clone(),
                );
            }
            "--expected-dev" => {
                if expected_dev.is_some() {
                    return Err("duplicate --expected-dev argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --expected-dev".to_owned())?;
                expected_dev = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --expected-dev: {e}"))?,
                );
            }
            "--expected-ino" => {
                if expected_ino.is_some() {
                    return Err("duplicate --expected-ino argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --expected-ino".to_owned())?;
                expected_ino = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --expected-ino: {e}"))?,
                );
            }
            "--uid" => {
                if uid.is_some() {
                    return Err("duplicate --uid argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --uid".to_owned())?;
                uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uid: {e}"))?,
                );
            }
            "--gid" => {
                if gid.is_some() {
                    return Err("duplicate --gid argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --gid".to_owned())?;
                gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --gid: {e}"))?,
                );
            }
            "--cgroup-dir" => {
                if cgroup_dir.is_some() {
                    return Err("duplicate --cgroup-dir argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --cgroup-dir".to_owned())?;
                let pb = PathBuf::from(raw);
                if !pb.is_absolute() || raw.contains("..") || raw.contains('\0') {
                    return Err(format!("invalid --cgroup-dir '{raw}'"));
                }
                cgroup_dir = Some(pb);
            }
            "--rootfs-dir" => {
                if rootfs_dir.is_some() {
                    return Err("duplicate --rootfs-dir argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --rootfs-dir".to_owned())?;
                let pb = PathBuf::from(raw);
                if !pb.is_absolute() || raw.contains("..") || raw.contains('\0') {
                    return Err(format!("invalid --rootfs-dir '{raw}'"));
                }
                rootfs_dir = Some(pb);
            }
            "--isolate-namespaces" => {
                isolate_namespaces = true;
            }
            other => {
                return Err(format!("unexpected debug exec trampoline flag '{other}'"));
            }
        }
        i += 1;
    }

    let bin_path = bin_path.ok_or_else(|| "missing required --bin".to_owned())?;
    let expected_dev = expected_dev.ok_or_else(|| "missing required --expected-dev".to_owned())?;
    let expected_ino = expected_ino.ok_or_else(|| "missing required --expected-ino".to_owned())?;
    let uid = uid.ok_or_else(|| "missing required --uid".to_owned())?;
    let gid = gid.ok_or_else(|| "missing required --gid".to_owned())?;
    if uid == 0 || gid == 0 {
        return Err("refusing to run approved diagnostic binary as UID/GID 0".to_owned());
    }
    if isolate_namespaces && rootfs_dir.is_none() {
        return Err("missing required --rootfs-dir when --isolate-namespaces is set".to_owned());
    }
    validate_executable_path_with_policy(&bin_path, isolate_namespaces)
        .map_err(|e| e.to_string())?;

    Ok(DebugExecArgs {
        bin_path,
        expected_dev,
        expected_ino,
        uid,
        gid,
        cgroup_dir,
        rootfs_dir,
        isolate_namespaces,
    })
}

fn execute_debug_exec_stage2(parsed: &DebugExecArgs) -> Result<(), String> {
    let exec_fd = if parsed.isolate_namespaces {
        let rootfs = parsed
            .rootfs_dir
            .as_deref()
            .ok_or_else(|| "missing required --rootfs-dir for isolated debug exec".to_owned())?;
        setup_isolated_debug_rootfs_and_pivot(
            rootfs,
            &parsed.bin_path,
            parsed.expected_dev,
            parsed.expected_ino,
        )?
    } else {
        let policy = ExecValidationPolicy::for_isolate_namespaces(false);
        let fd = open_and_validate_workload_exec_with_policy(&parsed.bin_path, policy)?;
        let st = fstat(&fd).map_err(|e| format!("fstat debug exec target: {e}"))?;
        if st.st_dev != parsed.expected_dev || st.st_ino != parsed.expected_ino {
            return Err("debug exec target identity changed (dev/ino mismatch)".to_owned());
        }
        fd
    };

    drop_privileges_to_uid_gid(parsed.uid, parsed.gid, false, parsed.isolate_namespaces)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))?;

    if parsed.isolate_namespaces {
        audit_cloexec_fds_in(
            Path::new("/proc/self/fd"),
            Path::new("/proc/self/fdinfo"),
            &[],
        )?;
    }

    let exec_proc_path = format!("/proc/self/fd/{}", exec_fd.as_raw_fd());
    let mut cmd = Command::new(&exec_proc_path);
    cmd.arg0(&parsed.bin_path).env_clear();
    if !parsed.isolate_namespaces {
        crate::runtime::preserve_llvm_profile_env(&mut cmd);
    }
    let err = cmd.exec();
    Err(format!("exec '{}' failed: {err}", parsed.bin_path))
}

/// Self-re-exec entrypoint (`ocad --debug-exec-trampoline ...`): refuses leaked pre-isolation
/// environment, attaches to the existing target cgroup without creating files, optionally unshares
/// namespaces into a stage-2 child, verifies `(st_dev, st_ino)`, drops privileges fail-closed,
/// enables `PR_SET_NO_NEW_PRIVS`, installs seccomp-BPF, audits `O_CLOEXEC`, and executes the binary.
pub fn run_debug_exec_trampoline_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    let parsed = parse_debug_exec_args(args)?;

    if let Some(cg_dir) = &parsed.cgroup_dir {
        let procs = cg_dir.join("cgroup.procs");
        let mut f = OpenOptions::new()
            .append(true)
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

    if !parsed.isolate_namespaces {
        return execute_debug_exec_stage2(&parsed);
    }

    unshare_tier1_namespaces(false)?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| format!("debug mount MS_PRIVATE: {e}"))?;

    let rootfs = parsed
        .rootfs_dir
        .as_ref()
        .ok_or_else(|| "missing required --rootfs-dir for isolated debug exec".to_owned())?;
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut stage2_cmd = Command::new(self_exe);
    stage2_cmd
        .arg("--debug-exec-trampoline-stage2")
        .arg("--bin")
        .arg(&parsed.bin_path)
        .arg("--expected-dev")
        .arg(parsed.expected_dev.to_string())
        .arg("--expected-ino")
        .arg(parsed.expected_ino.to_string())
        .arg("--uid")
        .arg(parsed.uid.to_string())
        .arg("--gid")
        .arg(parsed.gid.to_string())
        .arg("--rootfs-dir")
        .arg(rootfs)
        .arg("--isolate-namespaces")
        .env_clear();
    crate::runtime::preserve_llvm_profile_env(&mut stage2_cmd);
    let mut child = stage2_cmd
        .spawn()
        .map_err(|e| format!("spawn debug exec stage2: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("wait debug exec stage2: {e}"))?;
    if !status.success() {
        return Err(format!("debug exec stage2 exited with {status}"));
    }
    Ok(())
}

/// Stage-2 entrypoint invoked inside isolated namespaces (`ocad --debug-exec-trampoline-stage2`).
pub fn run_debug_exec_trampoline_stage2_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    let parsed = parse_debug_exec_args(args)?;
    execute_debug_exec_stage2(&parsed)
}

fn spawn_approved_diagnostic_binary(
    trampoline_bin: &Path,
    bin_path: &str,
    peer_read: File,
    peer_write: File,
    cgroup_dir: Option<&Path>,
    rootfs_dir: Option<&Path>,
    isolate_namespaces: bool,
) -> Result<Child, String> {
    let policy = ExecValidationPolicy::for_isolate_namespaces(isolate_namespaces);
    let exec_fd = open_and_validate_workload_exec_with_policy(bin_path, policy)?;
    let st =
        fstat(&exec_fd).map_err(|e| format!("fstat validated debug binary '{bin_path}': {e}"))?;
    let resolved = fs::read_link(format!("/proc/self/fd/{}", exec_fd.as_raw_fd()))
        .map_err(|e| format!("resolve validated debug binary '{bin_path}': {e}"))?;
    let resolved_bin_path = resolved
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 resolved path for '{bin_path}'"))?
        .to_owned();
    drop(exec_fd);

    let peer_err = peer_write
        .try_clone()
        .map_err(|e| format!("clone debug stderr fd: {e}"))?;

    let mut cmd = Command::new(trampoline_bin);
    cmd.arg("--debug-exec-trampoline")
        .arg("--bin")
        .arg(&resolved_bin_path)
        .arg("--expected-dev")
        .arg(st.st_dev.to_string())
        .arg("--expected-ino")
        .arg(st.st_ino.to_string())
        .arg("--uid")
        .arg("65534")
        .arg("--gid")
        .arg("65534");
    if let Some(cg) = cgroup_dir {
        cmd.arg("--cgroup-dir").arg(cg);
    }
    if let Some(rootfs) = rootfs_dir {
        cmd.arg("--rootfs-dir").arg(rootfs);
    }
    if isolate_namespaces {
        cmd.arg("--isolate-namespaces");
    }
    cmd.process_group(0)
        .env_clear()
        .stdin(Stdio::from(peer_read))
        .stdout(Stdio::from(peer_write))
        .stderr(Stdio::from(peer_err));
    crate::runtime::preserve_llvm_profile_env(&mut cmd);

    cmd.spawn().map_err(|e| {
        format!(
            "spawn approved diagnostic trampoline '{}': {e}",
            trampoline_bin.display()
        )
    })
}

fn kill_child_process_group(child: &mut Child) {
    if let Ok(raw_pid) = i32::try_from(child.id())
        && let Some(pgid) = Pid::from_raw(raw_pid)
    {
        let _ = kill_process_group(pgid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_or_kill_approved_child(
    mut child: Child,
    cancel_read: File,
    flags: &SessionControlFlags,
) -> i32 {
    set_nonblocking(&cancel_read);
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    loop {
        if flags.ttl_expired.load(Ordering::Acquire) {
            kill_child_process_group(&mut child);
            return DEBUG_TTL_EXIT_CODE;
        }
        if flags.is_cancelled() {
            kill_child_process_group(&mut child);
            return 0;
        }
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => {
                kill_child_process_group(&mut child);
                return 1;
            }
        }
        let mut fds = [PollFd::new(&cancel_read, PollFlags::IN)];
        let _ = poll(&mut fds, Some(&tick));
    }
}

fn send_frame_bounded(
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    frame: Result<DebugSessionOutput, Status>,
    flags: &SessionControlFlags,
) -> bool {
    let mut pending = frame;
    for _ in 0..20 {
        if flags.is_reader_gone() {
            return false;
        }
        match out_tx.try_send(pending) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                flags.disconnected.store(true, Ordering::Release);
                return false;
            }
            Err(mpsc::error::TrySendError::Full(returned)) => {
                pending = returned;
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    flags.disconnected.store(true, Ordering::Release);
    false
}

fn pump_host_stdout(
    mut host_read: File,
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    flags: &SessionControlFlags,
) {
    set_nonblocking(&host_read);
    let mut buf = [0u8; MAX_STDOUT_CHUNK_BYTES];
    let mut total_bytes = 0usize;
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    loop {
        if flags.is_reader_gone() || flags.stdout_capped.load(Ordering::Acquire) {
            break;
        }
        let mut fds = [PollFd::new(&host_read, PollFlags::IN)];
        match poll(&mut fds, Some(&tick)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
        match host_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_DEBUG_SESSION_STDOUT_BYTES.saturating_sub(total_bytes);
                if remaining == 0 {
                    flags.stdout_capped.store(true, Ordering::Release);
                    flags.close_requested.store(true, Ordering::Release);
                    let _ = out_tx.try_send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session stdout limit exceeded\n".to_vec(),
                        )),
                    }));
                    break;
                }
                let take = n.min(remaining);
                let Some(chunk) = buf.get(..take) else {
                    break;
                };
                total_bytes = total_bytes.saturating_add(take);
                if !send_frame_bounded(
                    out_tx,
                    Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stdout(chunk.to_vec())),
                    }),
                    flags,
                ) {
                    break;
                }
                if take < n || total_bytes >= MAX_DEBUG_SESSION_STDOUT_BYTES {
                    flags.stdout_capped.store(true, Ordering::Release);
                    flags.close_requested.store(true, Ordering::Release);
                    let _ = out_tx.try_send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session stdout limit exceeded\n".to_vec(),
                        )),
                    }));
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            // Linux PTY masters return EIO once all slave fds have closed.
            Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
            Err(_) => break,
        }
    }
}

pub(crate) fn record_debug_audit(
    audit_log_path: Option<&Path>,
    cotis_id: &str,
    caller_spiffe: Option<&str>,
    action: &str,
    allowed: bool,
    detail: &str,
) -> String {
    let event_id = format!("dbg-evt-{}", ulid::Ulid::generate());
    let caller = caller_spiffe.unwrap_or("local-uds");
    let sanitized_detail = sanitize_diag_text(detail.as_bytes(), 384);
    append_audit_event(
        audit_log_path,
        cotis_id,
        DEBUG_SESSION_AUDIT_HOOK,
        action,
        allowed,
        &format!("event_id={event_id} caller={caller} {sanitized_detail}"),
    );
    event_id
}

struct DebugSessionAttachGuard {
    runtime: Arc<OcadRuntime>,
    debug_cotis_id: String,
}

impl Drop for DebugSessionAttachGuard {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.runtime.debug_sessions.lock()
            && let Some(s) = sessions.get_mut(&self.debug_cotis_id)
        {
            s.attached = false;
        }
        if let Ok(mut cancels) = self.runtime.active_debug_cancels.lock() {
            cancels.remove(&self.debug_cotis_id);
        }
    }
}

struct ValidatedDebugOpen {
    open: DebugSessionOpen,
    target_cotis_id: String,
    debug_image_ref: String,
    expires_unix_ms: u64,
    effective_ttl: Duration,
    entrypoint: DebugEntrypoint,
    attach_guard: DebugSessionAttachGuard,
    cancel_rx: watch::Receiver<bool>,
}

fn validate_debug_open(
    runtime: &Arc<OcadRuntime>,
    caller_spiffe: Option<&str>,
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
            caller_spiffe,
            "OpenDebugSession",
            false,
            &err.to_string(),
        );
        return Err(Status::invalid_argument(err.to_string()));
    }

    let now = now_unix_ms();
    let (session, cancel_rx) = {
        let mut sessions = runtime
            .debug_sessions
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some(existing) = sessions.get_mut(&open.debug_cotis_id) else {
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &open.debug_cotis_id,
                caller_spiffe,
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
            let target_id = existing.target_cotis_id.clone();
            sessions.remove(&open.debug_cotis_id);
            if let Ok(mut reapers) = runtime.debug_reapers.lock()
                && let Some(handle) = reapers.remove(&open.debug_cotis_id)
            {
                handle.abort();
            }
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                &format!("debug session '{}' expired", open.debug_cotis_id),
            );
            return Err(Status::failed_precondition(format!(
                "debug session '{}' has expired",
                open.debug_cotis_id
            )));
        }
        if let Some(ref creator) = existing.creator_spiffe_id
            && caller_spiffe != Some(creator.as_str())
        {
            let target_id = existing.target_cotis_id.clone();
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                "caller SPIFFE ID does not match session creator",
            );
            return Err(Status::permission_denied(
                "debug session belongs to a different principal",
            ));
        }
        if existing.attached {
            let target_id = existing.target_cotis_id.clone();
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                "debug session already has an active attached stream",
            );
            return Err(Status::failed_precondition(
                "debug session already has an active attached stream",
            ));
        }
        existing.attached = true;
        let snapshot = existing.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Ok(mut cancels) = runtime.active_debug_cancels.lock() {
            cancels.insert(open.debug_cotis_id.clone(), cancel_tx);
        }
        (snapshot, cancel_rx)
    };

    let attach_guard = DebugSessionAttachGuard {
        runtime: Arc::clone(runtime),
        debug_cotis_id: open.debug_cotis_id.clone(),
    };

    let normalized_target = session.target_cotis_id.to_ascii_lowercase();
    if SYSTEM_COTIS_NAMES.contains(&normalized_target.as_str()) {
        record_debug_audit(
            runtime.audit_log_path.as_deref(),
            &session.target_cotis_id,
            caller_spiffe,
            "OpenDebugSession",
            false,
            "refused debug session against reserved system Cotis",
        );
        return Err(Status::permission_denied(format!(
            "cannot debug reserved system Cotis '{}'",
            session.target_cotis_id
        )));
    }

    let entrypoint = match resolve_debug_entrypoint_with_policy(
        &session.debug_image_ref,
        runtime.isolate_namespaces,
    ) {
        Ok(ep) => ep,
        Err(err) => {
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &session.target_cotis_id,
                caller_spiffe,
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
        attach_guard,
        cancel_rx,
    })
}

/// Output stream type returned by `OcadServiceImpl::open_debug_session`.
pub type DebugSessionOutputStream =
    Pin<Box<dyn Stream<Item = Result<DebugSessionOutput, Status>> + Send + 'static>>;

/// Opens a bidirectional interactive non-shell Debug Cotis stream backed by a Linux PTY
/// (or pipe fallback), binding creator identity, enforcing single attach, bounded stdout,
/// non-blocking cancelable I/O, and live `FreeCotis` revocation.
pub async fn handle_open_debug_session(
    runtime: Arc<OcadRuntime>,
    caller_spiffe: Option<String>,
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

    let validated = validate_debug_open(&runtime, caller_spiffe.as_deref(), open)?;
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

    let flags = SessionControlFlags {
        ttl_expired: Arc::new(AtomicBool::new(false)),
        close_requested: Arc::new(AtomicBool::new(false)),
        disconnected: Arc::new(AtomicBool::new(false)),
        revoked: Arc::new(AtomicBool::new(false)),
        stdout_capped: Arc::new(AtomicBool::new(false)),
    };

    let (out_tx, out_rx) = mpsc::channel::<Result<DebugSessionOutput, Status>>(64);

    let open_event_id = record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &validated.target_cotis_id,
        caller_spiffe.as_deref(),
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
            let w_flags = flags.clone();
            tokio::task::spawn_blocking(move || {
                run_builtin_diag_loop(
                    diag,
                    peer_read,
                    peer_write,
                    stdin_eof_read,
                    cancel_read,
                    w_flags,
                )
            })
        }
        DebugEntrypoint::ApprovedBinary(bin_path) => {
            drop(stdin_eof_read);
            let cg_dir = runtime.workload_cgroup_dir(&validated.target_cotis_id);
            let rootfs_dir = if runtime.isolate_namespaces {
                let dir = runtime
                    .state_dir
                    .join("debug-roots")
                    .join(ulid::Ulid::generate().to_string());
                fs::create_dir_all(&dir)
                    .map_err(|e| Status::internal(format!("create debug rootfs dir: {e}")))?;
                Some(dir)
            } else {
                None
            };
            let child = match spawn_approved_diagnostic_binary(
                &runtime.trampoline_bin,
                bin_path,
                peer_read,
                peer_write,
                cg_dir.exists().then_some(cg_dir.as_path()),
                rootfs_dir.as_deref(),
                runtime.isolate_namespaces,
            ) {
                Ok(child) => child,
                Err(err) => {
                    if let Some(dir) = &rootfs_dir {
                        let _ = fs::remove_dir_all(dir);
                    }
                    return Err(Status::invalid_argument(err));
                }
            };
            let w_flags = flags.clone();
            tokio::task::spawn_blocking(move || {
                let code = wait_or_kill_approved_child(child, cancel_read, &w_flags);
                if let Some(dir) = rootfs_dir {
                    let _ = fs::remove_dir_all(dir);
                }
                code
            })
        }
    };

    let stdout_tx = out_tx.clone();
    let stdout_flags = flags.clone();
    let stdout_handle = tokio::task::spawn_blocking(move || {
        pump_host_stdout(host_read, &stdout_tx, &stdout_flags);
    });

    tokio::spawn(run_session_supervisor(SessionSupervisorArgs {
        runtime,
        target_cotis_id: validated.target_cotis_id,
        debug_cotis_id: validated.open.debug_cotis_id,
        caller_spiffe,
        effective_ttl: validated.effective_ttl,
        terminal,
        in_stream,
        out_tx,
        host_write: Some(host_write),
        stdin_eof_write: Some(stdin_eof_write_pipe),
        cancel_write: Some(cancel_write_pipe),
        flags,
        cancel_rx: validated.cancel_rx,
        _attach_guard: validated.attach_guard,
        worker_handle,
        stdout_handle,
    }));

    Ok(Box::pin(ReceiverStream::new(out_rx)))
}

struct SessionSupervisorArgs {
    runtime: Arc<OcadRuntime>,
    target_cotis_id: String,
    debug_cotis_id: String,
    caller_spiffe: Option<String>,
    effective_ttl: Duration,
    terminal: TerminalHandle,
    in_stream: Streaming<DebugSessionInput>,
    out_tx: mpsc::Sender<Result<DebugSessionOutput, Status>>,
    host_write: Option<File>,
    stdin_eof_write: Option<std::io::PipeWriter>,
    cancel_write: Option<std::io::PipeWriter>,
    flags: SessionControlFlags,
    cancel_rx: watch::Receiver<bool>,
    _attach_guard: DebugSessionAttachGuard,
    worker_handle: tokio::task::JoinHandle<i32>,
    stdout_handle: tokio::task::JoinHandle<()>,
}

async fn write_stdin_chunk_bounded(
    host_write: &File,
    bytes: Vec<u8>,
    deadline: Instant,
    flags: SessionControlFlags,
) -> Result<(), ()> {
    let Ok(cloned) = host_write.try_clone() else {
        return Err(());
    };
    tokio::task::spawn_blocking(move || {
        set_nonblocking(&cloned);
        let mut f = cloned;
        let mut offset = 0usize;
        let tick = Timespec {
            tv_sec: 0,
            tv_nsec: 25_000_000,
        };
        while offset < bytes.len() {
            if flags.is_cancelled() || Instant::now() >= deadline {
                return Err(());
            }
            let Some(remaining) = bytes.get(offset..) else {
                return Ok(());
            };
            match f.write(remaining) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    offset = offset.saturating_add(n);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    let mut pfd = [PollFd::new(&f, PollFlags::OUT)];
                    match poll(&mut pfd, Some(&tick)) {
                        Ok(_) => {
                            if pfd.first().is_some_and(|p| {
                                p.revents().intersects(PollFlags::ERR | PollFlags::HUP)
                            }) {
                                return Err(());
                            }
                        }
                        Err(Errno::INTR) => continue,
                        Err(_) => return Err(()),
                    }
                }
                Err(_) => return Err(()),
            }
        }
        let _ = f.flush();
        Ok(())
    })
    .await
    .unwrap_or(Err(()))
}

async fn send_supervisor_frame(
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    frame: DebugSessionOutput,
) {
    let _ = tokio::time::timeout(Duration::from_millis(250), out_tx.send(Ok(frame))).await;
}

async fn run_session_supervisor(args: SessionSupervisorArgs) {
    let SessionSupervisorArgs {
        runtime,
        target_cotis_id,
        debug_cotis_id,
        caller_spiffe,
        effective_ttl,
        terminal,
        mut in_stream,
        out_tx,
        mut host_write,
        mut stdin_eof_write,
        mut cancel_write,
        flags,
        mut cancel_rx,
        _attach_guard,
        mut worker_handle,
        mut stdout_handle,
    } = args;
    let mut terminal = Some(terminal);

    let std_deadline = Instant::now()
        .checked_add(effective_ttl)
        .unwrap_or_else(Instant::now);
    let deadline = tokio::time::Instant::now()
        .checked_add(effective_ttl)
        .unwrap_or_else(tokio::time::Instant::now);
    let sleep_fut = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep_fut);

    let mut worker_done = false;
    let mut worker_exit_code: Option<i32> = None;
    let mut stdin_audit_count = 0usize;
    let mut stdin_rate_limit_logged = false;

    loop {
        tokio::select! {
            _ = &mut sleep_fut => {
                flags.ttl_expired.store(true, Ordering::Release);
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                record_debug_audit(
                    runtime.audit_log_path.as_deref(),
                    &target_cotis_id,
                    caller_spiffe.as_deref(),
                    "DebugSessionTimeout",
                    false,
                    &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                );
                send_supervisor_frame(
                    &out_tx,
                    DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session TTL expired\n".to_vec(),
                        )),
                    },
                )
                .await;
                break;
            }
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    flags.revoked.store(true, Ordering::Release);
                    drop(host_write.take());
                    drop(stdin_eof_write.take());
                    drop(cancel_write.take());
                    record_debug_audit(
                        runtime.audit_log_path.as_deref(),
                        &target_cotis_id,
                        caller_spiffe.as_deref(),
                        "DebugSessionRevoked",
                        false,
                        &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                    );
                    send_supervisor_frame(
                        &out_tx,
                        DebugSessionOutput {
                            frame: Some(debug_session_output::Frame::Stderr(
                                b"debug session revoked\n".to_vec(),
                            )),
                        },
                    )
                    .await;
                    break;
                }
            }
            _ = out_tx.closed() => {
                flags.disconnected.store(true, Ordering::Release);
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
                                let sanitized = redact_sensitive_text(&sanitize_diag_text(slice, 256));
                                if !sanitized.is_empty() {
                                    if stdin_audit_count < MAX_STDIN_AUDIT_EVENTS_PER_SESSION {
                                        stdin_audit_count += 1;
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionStdin",
                                            true,
                                            &format!("debug_cotis_id={debug_cotis_id} cmd={sanitized}"),
                                        );
                                    } else if !stdin_rate_limit_logged {
                                        stdin_rate_limit_logged = true;
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionStdin",
                                            true,
                                            &format!("debug_cotis_id={debug_cotis_id} stdin_audit_rate_limited=true"),
                                        );
                                    }
                                }
                                if let Some(ref writer) = host_write {
                                    let write_fut = write_stdin_chunk_bounded(
                                        writer,
                                        slice.to_vec(),
                                        std_deadline,
                                        flags.clone(),
                                    );
                                    let mut write_failed = false;
                                    let mut break_outer = false;
                                    tokio::select! {
                                        res = write_fut => {
                                            if res.is_err() {
                                                write_failed = true;
                                            }
                                        }
                                        _ = &mut sleep_fut => {
                                            flags.ttl_expired.store(true, Ordering::Release);
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionTimeout",
                                                false,
                                                &format!("debug_cotis_id={debug_cotis_id} ttl expired during stdin write"),
                                            );
                                            send_supervisor_frame(
                                                &out_tx,
                                                DebugSessionOutput {
                                                    frame: Some(debug_session_output::Frame::Stderr(
                                                        b"debug session TTL expired\n".to_vec(),
                                                    )),
                                                },
                                            )
                                            .await;
                                            break_outer = true;
                                        }
                                        changed = cancel_rx.changed() => {
                                            if changed.is_ok() && *cancel_rx.borrow() {
                                                flags.revoked.store(true, Ordering::Release);
                                                record_debug_audit(
                                                    runtime.audit_log_path.as_deref(),
                                                    &target_cotis_id,
                                                    caller_spiffe.as_deref(),
                                                    "DebugSessionRevoked",
                                                    false,
                                                    &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                                                );
                                                break_outer = true;
                                            }
                                        }
                                        _ = out_tx.closed() => {
                                            flags.disconnected.store(true, Ordering::Release);
                                            break_outer = true;
                                        }
                                    }
                                    if write_failed || break_outer {
                                        drop(host_write.take());
                                        drop(stdin_eof_write.take());
                                        drop(cancel_write.take());
                                        break;
                                    }
                                }
                            }
                                    Some(debug_session_input::Frame::Resize(DebugSessionResize { cols, rows })) => {
                                if let Some(ref term) = terminal {
                                    match term.resize(cols, rows) {
                                        Ok((new_cols, new_rows)) => {
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionResize",
                                                true,
                                                &format!("debug_cotis_id={debug_cotis_id} cols={new_cols} rows={new_rows}"),
                                            );
                                        }
                                        Err(err) => {
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionResize",
                                                false,
                                                &format!("debug_cotis_id={debug_cotis_id} error={err}"),
                                            );
                                        }
                                    }
                                }
                            }
                            Some(debug_session_input::Frame::Close(true)) => {
                                flags.close_requested.store(true, Ordering::Release);
                                drop(host_write.take());
                                drop(stdin_eof_write.take());
                                drop(cancel_write.take());
                                break;
                            }
                            Some(debug_session_input::Frame::Close(false)) | None => {}
                            Some(debug_session_input::Frame::Open(_)) => {
                                send_supervisor_frame(
                                    &out_tx,
                                    DebugSessionOutput {
                                        frame: Some(debug_session_output::Frame::Stderr(
                                            b"unexpected duplicate open frame\n".to_vec(),
                                        )),
                                    },
                                )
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
                                    flags.ttl_expired.store(true, Ordering::Release);
                                    drop(cancel_write.take());
                                    record_debug_audit(
                                        runtime.audit_log_path.as_deref(),
                                        &target_cotis_id,
                                        caller_spiffe.as_deref(),
                                        "DebugSessionTimeout",
                                        false,
                                        &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                                    );
                                    send_supervisor_frame(
                                        &out_tx,
                                        DebugSessionOutput {
                                            frame: Some(debug_session_output::Frame::Stderr(
                                                b"debug session TTL expired\n".to_vec(),
                                            )),
                                        },
                                    )
                                    .await;
                                }
                                changed = cancel_rx.changed() => {
                                    if changed.is_ok() && *cancel_rx.borrow() {
                                        flags.revoked.store(true, Ordering::Release);
                                        drop(cancel_write.take());
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionRevoked",
                                            false,
                                            &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                                        );
                                        send_supervisor_frame(
                                            &out_tx,
                                            DebugSessionOutput {
                                                frame: Some(debug_session_output::Frame::Stderr(
                                                    b"debug session revoked\n".to_vec(),
                                                )),
                                            },
                                        )
                                        .await;
                                    }
                                }
                                _ = out_tx.closed() => {
                                    flags.disconnected.store(true, Ordering::Release);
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
                        flags.disconnected.store(true, Ordering::Release);
                        drop(host_write.take());
                        drop(stdin_eof_write.take());
                        drop(cancel_write.take());
                        break;
                    }
                }
            }
        }
    }

    // Always release host PTY/pipe descriptors before waiting so master_ctl never leaks
    // if the worker or stdout drain exceeds the 2s bound.
    drop(host_write.take());
    drop(stdin_eof_write.take());
    drop(cancel_write.take());
    drop(terminal.take());

    if !worker_done {
        match tokio::time::timeout(Duration::from_secs(2), &mut worker_handle).await {
            Ok(res) => {
                worker_exit_code = res.ok();
            }
            Err(_) => {
                worker_handle.abort();
            }
        }
    }
    if tokio::time::timeout(Duration::from_secs(2), &mut stdout_handle)
        .await
        .is_err()
    {
        stdout_handle.abort();
    }

    let final_code = if flags.ttl_expired.load(Ordering::Acquire) {
        DEBUG_TTL_EXIT_CODE
    } else if flags.stdout_capped.load(Ordering::Acquire) || flags.revoked.load(Ordering::Acquire) {
        1
    } else {
        worker_exit_code.unwrap_or(0)
    };

    record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &target_cotis_id,
        caller_spiffe.as_deref(),
        "DebugSessionClose",
        true,
        &format!(
            "debug_cotis_id={debug_cotis_id} exit_code={final_code} ttl_expired={} disconnected={} revoked={} stdout_capped={}",
            flags.ttl_expired.load(Ordering::Acquire),
            flags.disconnected.load(Ordering::Acquire),
            flags.revoked.load(Ordering::Acquire),
            flags.stdout_capped.load(Ordering::Acquire)
        ),
    );

    if !flags.disconnected.load(Ordering::Acquire) {
        send_supervisor_frame(
            &out_tx,
            DebugSessionOutput {
                frame: Some(debug_session_output::Frame::ExitCode(final_code)),
            },
        )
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
            "/usr/bin/python3.12",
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
            "oci://local/python3.12:latest",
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

        // Expanded redaction: DSN, COOKIE, JWT, SESSION, query params, Bearer, inline JWT.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigvalue";
        assert!(is_sensitive_env_key("APP_DSN"));
        assert!(is_sensitive_env_key("SESSION_COOKIE"));
        assert!(is_sensitive_env_key("AUTH_JWT"));
        assert!(is_sensitive_env_key("USER_SESSION"));
        let redacted_qs = redact_sensitive_text(&format!(
            "https://api.internal/v1?token=secret123&email=a@b.com Bearer mytok456 {jwt} API_SECRET=abc"
        ));
        assert!(redacted_qs.contains("token=[REDACTED]"));
        assert!(redacted_qs.contains("email=a@b.com"));
        assert!(redacted_qs.contains("Bearer [REDACTED]"));
        assert!(redacted_qs.contains("[REDACTED_JWT]"));
        assert!(redacted_qs.contains("API_SECRET=[REDACTED]"));
        assert!(!redacted_qs.contains("secret123"));
        assert!(!redacted_qs.contains("mytok456"));
        assert!(!redacted_qs.contains("sigvalue"));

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
    fn debug_exec_trampoline_rejects_bad_args_and_missing_cgroup_procs() {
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
        let dir = tempdir().unwrap();
        let cg_missing = dir.path().join("cg-empty");
        fs::create_dir_all(&cg_missing).unwrap();
        let err = parse_debug_exec_args(&[
            "--bin".to_owned(),
            "/usr/libexec/ibitus/ibitus-cotis-probe".to_owned(),
            "--expected-dev".to_owned(),
            "1".to_owned(),
            "--expected-ino".to_owned(),
            "2".to_owned(),
            "--uid".to_owned(),
            "65534".to_owned(),
            "--gid".to_owned(),
            "65534".to_owned(),
            "--cgroup-dir".to_owned(),
            cg_missing.display().to_string(),
        ]);
        assert!(err.is_ok());

        // Isolated debug exec requires an absolute non-traversal, non-duplicate --rootfs-dir.
        let base_iso = [
            "--bin".to_owned(),
            "/usr/libexec/ibitus/ibitus-cotis-probe".to_owned(),
            "--expected-dev".to_owned(),
            "1".to_owned(),
            "--expected-ino".to_owned(),
            "2".to_owned(),
            "--uid".to_owned(),
            "65534".to_owned(),
            "--gid".to_owned(),
            "65534".to_owned(),
            "--isolate-namespaces".to_owned(),
        ];
        assert!(parse_debug_exec_args(&base_iso).is_err());
        let mut rel_root = base_iso.to_vec();
        rel_root.extend(["--rootfs-dir".to_owned(), "rel/root".to_owned()]);
        assert!(parse_debug_exec_args(&rel_root).is_err());
        let mut trav_root = base_iso.to_vec();
        trav_root.extend(["--rootfs-dir".to_owned(), "/var/lib/../escape".to_owned()]);
        assert!(parse_debug_exec_args(&trav_root).is_err());
        let mut dup_root = base_iso.to_vec();
        dup_root.extend([
            "--rootfs-dir".to_owned(),
            "/var/lib/ibitus/debug-roots/a".to_owned(),
            "--rootfs-dir".to_owned(),
            "/var/lib/ibitus/debug-roots/b".to_owned(),
        ]);
        assert!(parse_debug_exec_args(&dup_root).is_err());
        let mut ok_root = base_iso.to_vec();
        ok_root.extend([
            "--rootfs-dir".to_owned(),
            "/var/lib/ibitus/debug-roots/a".to_owned(),
        ]);
        assert!(parse_debug_exec_args(&ok_root).is_ok());
        // Spawning with missing cgroup.procs must fail (never creating it via .create(true)).
        let fake_procs = cg_missing.join("cgroup.procs");
        assert!(!fake_procs.exists());
        assert!(
            OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&fake_procs)
                .is_err()
        );
        assert_eq!(
            redact_url_userinfo("postgres://bob:p@ss@host:5432/db"),
            "postgres://[REDACTED]@host:5432/db"
        );
    }

    #[test]
    fn pump_host_stdout_does_not_deadlock_on_stalled_reader() {
        let (r, mut w) = std::io::pipe().unwrap();
        let host_read = File::from(OwnedFd::from(r));
        let (out_tx, _out_rx) = mpsc::channel::<Result<DebugSessionOutput, Status>>(1);
        let flags = SessionControlFlags {
            ttl_expired: Arc::new(AtomicBool::new(false)),
            close_requested: Arc::new(AtomicBool::new(false)),
            disconnected: Arc::new(AtomicBool::new(false)),
            revoked: Arc::new(AtomicBool::new(false)),
            stdout_capped: Arc::new(AtomicBool::new(false)),
        };
        let f_clone = flags.clone();
        let jh = std::thread::spawn(move || {
            pump_host_stdout(host_read, &out_tx, &f_clone);
        });
        // Write 2 chunks to fill the 1-slot channel; pump must detect full stalled reader and exit!
        w.write_all(b"chunk-1").unwrap();
        std::thread::sleep(Duration::from_millis(40));
        w.write_all(b"chunk-2").unwrap();
        drop(w);
        jh.join().unwrap();
        assert!(flags.disconnected.load(Ordering::Acquire));
    }
}
