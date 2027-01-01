// SPDX-License-Identifier: Apache-2.0
//! Interactive non-shell `OpenDebugSession` runtime, PTY/termios management, and diagnostic processor (`ocad`).

mod builtin_diag;
mod exec_trampoline;
mod pty;
mod redact;
mod supervisor;
#[cfg(test)]
mod tests;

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
    ExecValidationPolicy, audit_cloexec_fds_in, build_debug_seccomp_filter,
    drop_privileges_to_uid_gid, ensure_clean_preisolation_env,
    open_and_validate_workload_exec_with_policy, setup_isolated_debug_rootfs_and_pivot,
    unshare_tier1_namespaces,
};

pub use exec_trampoline::{run_debug_exec_trampoline_main, run_debug_exec_trampoline_stage2_main};
pub use pty::{
    DebugIoPair, PtyKind, TerminalHandle, allocate_pipe_fallback, allocate_pty_or_fallback,
    clamp_winsize, try_allocate_pty,
};
pub use redact::{redact_sensitive_text, redact_url_userinfo, sanitize_diag_text};
pub(crate) use supervisor::record_debug_audit;
pub use supervisor::{DebugSessionOutputStream, handle_open_debug_session};

use builtin_diag::*;
use exec_trampoline::*;
use redact::*;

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

pub(super) const SENSITIVE_QUERY_KEYS: &[&str] = &[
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

pub(super) fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes).unwrap_or(16_384);
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub(super) fn set_nonblocking(fd: &File) {
    if let Ok(flags) = fcntl_getfl(fd.as_fd()) {
        let _ = fcntl_setfl(fd.as_fd(), flags | OFlags::NONBLOCK);
    }
}
