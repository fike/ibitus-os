// SPDX-License-Identifier: Apache-2.0
//! CRI v1 streaming handlers (`StreamCotisLogs`, `ExecCotis`, `AttachCotis`, `PortForwardCotis`),
//! dual stdout/stderr CRI log capture, and safe `setns` helpers (`#20`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{
    AttachCotisInput, AttachCotisOutput, CotisLogEntry, CotisLogStream, CotisState, CotisTier,
    ExecCotisInput, ExecCotisOutput, PortForwardCotisInput, PortForwardCotisOutput,
    StreamCotisLogsRequest, attach_cotis_input, attach_cotis_output, exec_cotis_input,
    exec_cotis_output, port_forward_cotis_input, port_forward_cotis_output,
};
use quatiara::validation::{validate_port, validate_tail_lines, validate_workload_command};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::process::set_parent_process_death_signal;
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space, set_no_new_privs};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::debug_session::allocate_pty_or_fallback;
use crate::policy::{append_audit_event, validate_executable_path_with_policy};
use crate::runtime::{OcadRuntime, preserve_llvm_profile_env};
use crate::trampoline::{
    ExecValidationPolicy, Tier1LandlockPolicy, apply_tier1_landlock, audit_cloexec_fds_in,
    build_tier1_seccomp_filter, drop_privileges_to_uid_gid,
    open_and_validate_workload_exec_with_policy,
};

/// Pinned streaming return type for `StreamCotisLogs`.
pub type CotisLogOutputStream =
    Pin<Box<dyn Stream<Item = Result<CotisLogEntry, Status>> + Send + 'static>>;
/// Pinned streaming return type for `ExecCotis`.
pub type ExecCotisOutputStream =
    Pin<Box<dyn Stream<Item = Result<ExecCotisOutput, Status>> + Send + 'static>>;
/// Pinned streaming return type for `AttachCotis`.
pub type AttachCotisOutputStream =
    Pin<Box<dyn Stream<Item = Result<AttachCotisOutput, Status>> + Send + 'static>>;
/// Pinned streaming return type for `PortForwardCotis`.
pub type PortForwardCotisOutputStream =
    Pin<Box<dyn Stream<Item = Result<PortForwardCotisOutput, Status>> + Send + 'static>>;

const MAX_EXEC_CHUNK_BYTES: usize = 16 * 1024;
const MAX_EXEC_TIMEOUT_SECS: u32 = 900;
const DEFAULT_EXEC_TIMEOUT_SECS: u32 = 60;
const EXEC_TIMEOUT_EXIT_CODE: i32 = 124;
const PORTFORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CriLogRecord {
    ts: u64,
    stream: i32,
    msg_b64: String,
    partial: bool,
}

fn open_rotated_file(path: &Path, truncate: bool) -> Option<File> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .append(!truncate)
        .truncate(truncate)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

fn write_rotated_bytes(
    path: &Path,
    backup: &Path,
    max_bytes: u64,
    file: &mut File,
    cur_len: &mut u64,
    mut remaining: &[u8],
) -> bool {
    while !remaining.is_empty() {
        if *cur_len >= max_bytes {
            let _ = fs::rename(path, backup);
            let Some(next) = open_rotated_file(path, true) else {
                return false;
            };
            *file = next;
            *cur_len = 0;
        }
        let avail_u64 = max_bytes.saturating_sub(*cur_len);
        let avail = usize::try_from(avail_u64).unwrap_or(remaining.len()).max(1);
        let take = remaining.len().min(avail);
        let chunk = remaining.get(..take).unwrap_or(&[]);
        if file.write_all(chunk).is_err() {
            return false;
        }
        *cur_len = cur_len.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
        remaining = remaining.get(take..).unwrap_or(&[]);
    }
    true
}

fn set_nonblock(fd: impl AsFd) {
    if let Ok(flags) = fcntl_getfl(fd.as_fd()) {
        let _ = fcntl_setfl(fd.as_fd(), flags | OFlags::NONBLOCK);
    }
}

/// Drains separate stdout and stderr pipes into rotated `output.log`, rotated structured
/// `cri.log` (JSONL), and broadcasts live [`CotisLogEntry`] frames for `AttachCotis` / follow.
pub(crate) fn drain_dual_logs_cancelable(
    mut stdout_r: std::io::PipeReader,
    mut stderr_r: std::io::PipeReader,
    cancel_r: std::io::PipeReader,
    raw_log_path: &Path,
    cri_log_path: &Path,
    max_bytes: u64,
    log_tx: broadcast::Sender<CotisLogEntry>,
) {
    if max_bytes == 0 {
        return;
    }
    set_nonblock(&stdout_r);
    set_nonblock(&stderr_r);
    let raw_bak = raw_log_path.with_extension("log.1");
    let cri_bak = cri_log_path.with_extension("log.1");
    let mut raw_len = fs::metadata(raw_log_path).map(|m| m.len()).unwrap_or(0);
    let mut cri_len = fs::metadata(cri_log_path).map(|m| m.len()).unwrap_or(0);
    let (Some(mut raw_f), Some(mut cri_f)) = (
        open_rotated_file(raw_log_path, false),
        open_rotated_file(cri_log_path, false),
    ) else {
        return;
    };

    let mut out_open = true;
    let mut err_open = true;
    let mut buf = [0u8; 4096];

    let mut drain_one = |reader: &mut std::io::PipeReader, stream: CotisLogStream| -> bool {
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return false,
                Ok(n) => {
                    let chunk = buf.get(..n).unwrap_or(&[]);
                    let _ = write_rotated_bytes(
                        raw_log_path,
                        &raw_bak,
                        max_bytes,
                        &mut raw_f,
                        &mut raw_len,
                        chunk,
                    );
                    let ts = now_unix_ms();
                    let partial = !chunk.ends_with(b"\n");
                    let rec = CriLogRecord {
                        ts,
                        stream: stream as i32,
                        msg_b64: STANDARD.encode(chunk),
                        partial,
                    };
                    if let Ok(mut line) = serde_json::to_vec(&rec) {
                        line.push(b'\n');
                        let _ = write_rotated_bytes(
                            cri_log_path,
                            &cri_bak,
                            max_bytes,
                            &mut cri_f,
                            &mut cri_len,
                            &line,
                        );
                    }
                    let _ = log_tx.send(CotisLogEntry {
                        timestamp_unix_ms: ts,
                        stream: stream as i32,
                        message: chunk.to_vec(),
                        partial,
                    });
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return true,
                Err(_) => return false,
            }
        }
    };

    while out_open || err_open {
        let (out_ev, err_ev, cancel_ev) = {
            let mut fds = [
                PollFd::new(
                    &stdout_r,
                    if out_open {
                        PollFlags::IN
                    } else {
                        PollFlags::empty()
                    },
                ),
                PollFd::new(
                    &stderr_r,
                    if err_open {
                        PollFlags::IN
                    } else {
                        PollFlags::empty()
                    },
                ),
                PollFd::new(&cancel_r, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => (fds[0].revents(), fds[1].revents(), fds[2].revents()),
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            }
        };
        if out_open && !out_ev.is_empty() {
            out_open = drain_one(&mut stdout_r, CotisLogStream::Stdout);
        }
        if err_open && !err_ev.is_empty() {
            err_open = drain_one(&mut stderr_r, CotisLogStream::Stderr);
        }
        if !cancel_ev.is_empty() {
            if out_open {
                let _ = drain_one(&mut stdout_r, CotisLogStream::Stdout);
            }
            if err_open {
                let _ = drain_one(&mut stderr_r, CotisLogStream::Stderr);
            }
            break;
        }
    }
    let _ = raw_f.sync_data();
    let _ = cri_f.sync_data();
}

/// Returns the structured CRI log path (`<state_dir>/cotes/<cotis_id>/cri.log`).
#[must_use]
pub fn workload_cri_log_path(state_dir: &Path, cotis_id: &str) -> PathBuf {
    state_dir.join("cotes").join(cotis_id).join("cri.log")
}

fn read_historical_log_entries(
    state_dir: &Path,
    cotis_id: &str,
    since_unix_ms: u64,
    tail_lines: u32,
) -> Vec<CotisLogEntry> {
    let cri_path = workload_cri_log_path(state_dir, cotis_id);
    let cri_bak = cri_path.with_extension("log.1");
    let mut entries = Vec::new();
    let mut read_cri = false;
    for p in [&cri_bak, &cri_path] {
        let Ok(file) = File::open(p) else {
            continue;
        };
        read_cri = true;
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Ok(rec) = serde_json::from_str::<CriLogRecord>(&line)
                && rec.ts >= since_unix_ms
                && let Ok(message) = STANDARD.decode(&rec.msg_b64)
            {
                entries.push(CotisLogEntry {
                    timestamp_unix_ms: rec.ts,
                    stream: rec.stream,
                    message,
                    partial: rec.partial,
                });
            }
        }
    }
    if !read_cri {
        let raw_path = crate::runtime::workload_log_path(state_dir, cotis_id);
        let raw_bak = raw_path.with_extension("log.1");
        for p in [&raw_bak, &raw_path] {
            let Ok(file) = File::open(p) else {
                continue;
            };
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let mut msg = line.into_bytes();
                msg.push(b'\n');
                entries.push(CotisLogEntry {
                    timestamp_unix_ms: 0,
                    stream: CotisLogStream::Stdout as i32,
                    message: msg,
                    partial: false,
                });
            }
        }
    }
    if tail_lines > 0 {
        let keep = usize::try_from(tail_lines).unwrap_or(entries.len());
        if entries.len() > keep {
            entries.drain(0..entries.len() - keep);
        }
    }
    entries
}

/// Handles `CotisService.StreamCotisLogs` (ordered historical tail + optional live follow).
pub async fn handle_stream_cotis_logs(
    rt: Arc<OcadRuntime>,
    req: StreamCotisLogsRequest,
) -> Result<CotisLogOutputStream, Status> {
    let permit = rt
        .cri_stream_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted("maximum concurrent CRI streams reached"))?;
    validate_tail_lines(req.tail_lines).map_err(|e| Status::invalid_argument(e.to_string()))?;
    let (mut rx, active) = {
        let mut map = rt
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&req.cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{}'", req.cotis_id)))?;
        OcadRuntime::refresh_liveness(entry);
        let active = matches!(entry.state, CotisState::Running | CotisState::Frozen);
        (entry.log_broadcast.subscribe(), active)
    };
    let history = read_historical_log_entries(
        &rt.state_dir,
        &req.cotis_id,
        req.since_unix_ms,
        req.tail_lines,
    );
    let (tx, out_rx) = mpsc::channel(128);
    let follow = req.follow;
    let since_ms = req.since_unix_ms;
    let cid = req.cotis_id;
    tokio::spawn(async move {
        let _permit = permit;
        for item in history {
            if tx.send(Ok(item)).await.is_err() {
                return;
            }
        }
        if !follow || !active {
            return;
        }
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                recv = rx.recv() => {
                    match recv {
                        Ok(item) => {
                            if item.timestamp_unix_ms >= since_ms && tx.send(Ok(item)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = tick.tick() => {
                    let still_active = rt
                        .workloads
                        .lock()
                        .ok()
                        .and_then(|mut map| {
                            let e = map.get_mut(&cid)?;
                            OcadRuntime::refresh_liveness(e);
                            Some(matches!(e.state, CotisState::Running | CotisState::Frozen))
                        })
                        .unwrap_or(false);
                    if !still_active {
                        while let Ok(item) = rx.try_recv() {
                            if item.timestamp_unix_ms >= since_ms {
                                let _ = tx.send(Ok(item)).await;
                            }
                        }
                        break;
                    }
                }
            }
        }
    });
    Ok(Box::pin(ReceiverStream::new(out_rx)))
}

fn spawn_exec_child(
    rt: &OcadRuntime,
    target_pid: Option<u32>,
    cg_dir: &Path,
    cmd_args: &[String],
    stdin_file: Option<File>,
    stdout_file: Option<File>,
    stderr_file: Option<File>,
) -> Result<Child, String> {
    if rt.isolate_namespaces {
        let pid = target_pid.ok_or_else(|| "target Cotis has no active PID".to_owned())?;
        let mut cmd = Command::new(&rt.trampoline_bin);
        cmd.arg("--cotis-exec-trampoline")
            .arg("--target-pid")
            .arg(pid.to_string())
            .arg("--cgroup-dir")
            .arg(cg_dir)
            .arg("--")
            .args(cmd_args)
            .env_clear();
        preserve_llvm_profile_env(&mut cmd);
        cmd.stdin(stdin_file.map_or_else(Stdio::null, Stdio::from))
            .stdout(stdout_file.map_or_else(Stdio::null, Stdio::from))
            .stderr(stderr_file.map_or_else(Stdio::null, Stdio::from));
        return cmd
            .spawn()
            .map_err(|e| format!("spawn exec trampoline: {e}"));
    }
    let Some(bin) = cmd_args.first() else {
        return Err("empty exec command".to_owned());
    };
    let mut cmd = Command::new(bin);
    cmd.args(cmd_args.get(1..).unwrap_or(&[])).env_clear();
    preserve_llvm_profile_env(&mut cmd);
    cmd.stdin(stdin_file.map_or_else(Stdio::null, Stdio::from))
        .stdout(stdout_file.map_or_else(Stdio::null, Stdio::from))
        .stderr(stderr_file.map_or_else(Stdio::null, Stdio::from));
    cmd.spawn().map_err(|e| format!("spawn exec '{bin}': {e}"))
}

fn spawn_pipe_forwarder(
    mut reader: impl Read + Send + 'static,
    tx: mpsc::Sender<Result<ExecCotisOutput, Status>>,
    is_stderr: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; MAX_EXEC_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let data = buf.get(..n).unwrap_or(&[]).to_vec();
                    let frame = if is_stderr {
                        exec_cotis_output::Frame::Stderr(data)
                    } else {
                        exec_cotis_output::Frame::Stdout(data)
                    };
                    if tx
                        .blocking_send(Ok(ExecCotisOutput { frame: Some(frame) }))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
                Err(_) => break,
            }
        }
    })
}

fn spawn_stdin_writer(
    mut writer: impl Write + Send + 'static,
) -> (mpsc::Sender<Vec<u8>>, std::thread::JoinHandle<()>) {
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(32);
    let jh = std::thread::spawn(move || {
        while let Some(bytes) = in_rx.blocking_recv() {
            if writer.write_all(&bytes).is_err() {
                break;
            }
        }
        drop(writer);
    });
    (in_tx, jh)
}

fn verify_pid_in_cgroup_text(cgroup_text: &str, expected_rel: &Path) -> Result<(), String> {
    let rel_str = expected_rel.to_string_lossy().trim_matches('/').to_owned();
    let expected = if rel_str.is_empty() {
        "/".to_owned()
    } else {
        format!("/{rel_str}")
    };
    let expected_scope = format!("{expected}/sandbox.scope");
    for line in cgroup_text.lines() {
        if let Some(actual) = line.strip_prefix("0::") {
            let trimmed = actual.trim();
            if trimmed == expected || trimmed == expected_scope {
                return Ok(());
            }
            return Err(format!(
                "PID cgroup '{trimmed}' does not match expected '{expected}'"
            ));
        }
    }
    Err("missing unified cgroup v2 ('0::') entry".to_owned())
}

fn verify_pid_in_cgroup(pid: u32, cg_dir: &Path, cgroup_root: &Path) -> Result<(), String> {
    let rel = cg_dir.strip_prefix(cgroup_root).map_err(|_| {
        format!(
            "cgroup dir '{}' is outside root '{}'",
            cg_dir.display(),
            cgroup_root.display()
        )
    })?;
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|e| format!("read /proc/{pid}/cgroup: {e}"))?;
    verify_pid_in_cgroup_text(&text, rel)
}

fn pin_and_verify_target_pid(pid: u32, cg_dir: Option<&Path>) -> Result<OwnedFd, String> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let raw_pid = i32::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid target PID {pid}"))?;
    let typed_pid = Pid::from_raw(raw_pid).ok_or_else(|| format!("invalid target PID {pid}"))?;
    let pidfd = pidfd_open(typed_pid, PidfdFlags::empty())
        .map_err(|e| format!("pidfd_open target {pid}: {e}"))?;
    if let Some(dir) = cg_dir {
        verify_pid_in_cgroup(pid, dir, Path::new("/sys/fs/cgroup"))?;
    }
    Ok(pidfd)
}

fn ensure_pidfd_alive(pidfd: &OwnedFd, pid: u32) -> Result<(), String> {
    use rustix::event::Timespec;
    let mut pfd = [PollFd::new(pidfd, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if poll(&mut pfd, Some(&zero)).is_ok_and(|n| n > 0 && pfd[0].revents().contains(PollFlags::IN))
    {
        return Err(format!("target PID {pid} exited before setns"));
    }
    Ok(())
}

/// Handles bidirectional `CotisService.ExecCotis` with strict executable allowlisting,
/// optional PTY allocation/resize, timeout enforcement, and audit recording.
pub async fn handle_exec_cotis(
    rt: Arc<OcadRuntime>,
    caller: Option<String>,
    mut in_stream: Streaming<ExecCotisInput>,
) -> Result<ExecCotisOutputStream, Status> {
    let permit = rt
        .cri_stream_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted("maximum concurrent CRI streams reached"))?;
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for ExecCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read ExecCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing ExecCotisOpen frame"))?;
    let open = match first.frame {
        Some(exec_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first ExecCotisInput frame must be Open",
            ));
        }
    };
    validate_workload_command(&open.command)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    if let Some(bin) = open.command.first() {
        validate_executable_path_with_policy(bin, rt.isolate_namespaces)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
    }
    let target_pid = {
        let mut map = rt
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&open.cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{}'", open.cotis_id)))?;
        OcadRuntime::refresh_liveness(entry);
        if CotisTier::try_from(entry.spec.tier) != Ok(CotisTier::Oci) {
            return Err(Status::failed_precondition(
                "ExecCotis is only supported for CotisTier::Oci workloads",
            ));
        }
        if entry.state != CotisState::Running {
            return Err(Status::failed_precondition(format!(
                "Cotis '{}' is not running",
                open.cotis_id
            )));
        }
        entry.pid
    };

    let audit_id = format!("exec-{}", ulid::Ulid::generate());
    let detail = format!(
        "audit_id={audit_id} caller={} cmd={}",
        caller.as_deref().unwrap_or("local"),
        open.command.first().map_or("", String::as_str)
    );
    append_audit_event(
        rt.audit_log_path.as_deref(),
        &open.cotis_id,
        "ocad.cri_exec",
        "ExecCotis",
        true,
        &detail,
    );

    let timeout_secs = if open.timeout_seconds == 0 {
        DEFAULT_EXEC_TIMEOUT_SECS
    } else {
        open.timeout_seconds.min(MAX_EXEC_TIMEOUT_SECS)
    };
    let cg_dir = rt.workload_cgroup_dir(&open.cotis_id);
    let (tx, rx) = mpsc::channel(128);
    let _ = tx
        .send(Ok(ExecCotisOutput {
            frame: Some(exec_cotis_output::Frame::AuditEventId(audit_id)),
        }))
        .await;

    let mut term_handle = None;
    let (stdin_w, child, out_jh, err_jh) = if open.tty {
        let pair = allocate_pty_or_fallback(open.cols, open.rows)
            .map_err(|e| Status::internal(format!("allocate exec PTY: {e}")))?;
        let child = spawn_exec_child(
            &rt,
            target_pid,
            &cg_dir,
            &open.command,
            open.stdin.then_some(pair.peer_read),
            open.stdout.then_some(
                pair.peer_write
                    .try_clone()
                    .map_err(|e| Status::internal(e.to_string()))?,
            ),
            open.stderr.then_some(pair.peer_write),
        )
        .map_err(Status::internal)?;
        let out_jh = open
            .stdout
            .then(|| spawn_pipe_forwarder(pair.host_read, tx.clone(), false));
        term_handle = Some(pair.terminal);
        (open.stdin.then_some(pair.host_write), child, out_jh, None)
    } else {
        let (in_r, in_w) = if open.stdin {
            let (r, w) = std::io::pipe().map_err(|e| Status::internal(e.to_string()))?;
            (
                Some(File::from(OwnedFd::from(r))),
                Some(File::from(OwnedFd::from(w))),
            )
        } else {
            (None, None)
        };
        let (out_r, out_w) = if open.stdout {
            let (r, w) = std::io::pipe().map_err(|e| Status::internal(e.to_string()))?;
            (Some(r), Some(File::from(OwnedFd::from(w))))
        } else {
            (None, None)
        };
        let (err_r, err_w) = if open.stderr {
            let (r, w) = std::io::pipe().map_err(|e| Status::internal(e.to_string()))?;
            (Some(r), Some(File::from(OwnedFd::from(w))))
        } else {
            (None, None)
        };
        let child = spawn_exec_child(&rt, target_pid, &cg_dir, &open.command, in_r, out_w, err_w)
            .map_err(Status::internal)?;
        let out_jh = out_r.map(|r| spawn_pipe_forwarder(r, tx.clone(), false));
        let err_jh = err_r.map(|r| spawn_pipe_forwarder(r, tx.clone(), true));
        (in_w, child, out_jh, err_jh)
    };

    let (in_tx, in_jh) = match stdin_w {
        Some(w) => {
            let (itx, ijh) = spawn_stdin_writer(w);
            (Some(itx), Some(ijh))
        }
        None => (None, None),
    };
    tokio::spawn(async move {
        let _permit = permit;
        let mut child = child;
        let mut in_tx = in_tx;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(timeout_secs));
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let exit_code = loop {
            tokio::select! {
                _ = tx.closed() => {
                    drop(in_tx.take());
                    let _ = child.kill();
                    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
                    break 0;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drop(in_tx.take());
                    let _ = child.kill();
                    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
                    break EXEC_TIMEOUT_EXIT_CODE;
                }
                msg = in_stream.message() => {
                    match msg {
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Stdin(bytes)) })) => {
                            if let Some(ref sender) = in_tx
                                && sender.send(bytes).await.is_err()
                            {
                                in_tx = None;
                            }
                        }
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Resize(r)) })) => {
                            if let Some(ref term) = term_handle {
                                let _ = term.resize(r.cols, r.rows);
                            }
                        }
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Close(true)) })) | Ok(None) | Err(_) => {
                            drop(in_tx.take());
                            let _ = child.kill();
                            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
                            break 0;
                        }
                        _ => {}
                    }
                }
                _ = tick.tick() => {
                    match child.try_wait() {
                        Ok(Some(st)) => break st.code().unwrap_or(1),
                        Ok(None) => {}
                        Err(_) => break 1,
                    }
                }
            }
        };
        drop(in_tx);
        if let Some(jh) = in_jh {
            let _ = tokio::task::spawn_blocking(move || jh.join()).await;
        }
        if let Some(jh) = out_jh {
            let _ = tokio::task::spawn_blocking(move || jh.join()).await;
        }
        if let Some(jh) = err_jh {
            let _ = tokio::task::spawn_blocking(move || jh.join()).await;
        }
        let _ = tx
            .send(Ok(ExecCotisOutput {
                frame: Some(exec_cotis_output::Frame::ExitCode(exit_code)),
            }))
            .await;
    });

    Ok(Box::pin(ReceiverStream::new(rx)))
}

/// Handles bidirectional `CotisService.AttachCotis` streaming live stdout/stderr frames.
pub async fn handle_attach_cotis(
    rt: Arc<OcadRuntime>,
    caller: Option<String>,
    mut in_stream: Streaming<AttachCotisInput>,
) -> Result<AttachCotisOutputStream, Status> {
    let permit = rt
        .cri_stream_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted("maximum concurrent CRI streams reached"))?;
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for AttachCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read AttachCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing AttachCotisOpen frame"))?;
    let open = match first.frame {
        Some(attach_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first AttachCotisInput frame must be Open",
            ));
        }
    };
    let mut log_rx = {
        let mut map = rt
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&open.cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{}'", open.cotis_id)))?;
        OcadRuntime::refresh_liveness(entry);
        if CotisTier::try_from(entry.spec.tier) != Ok(CotisTier::Oci) {
            return Err(Status::failed_precondition(
                "AttachCotis is only supported for CotisTier::Oci workloads",
            ));
        }
        if entry.state != CotisState::Running {
            return Err(Status::failed_precondition(format!(
                "Cotis '{}' is not running",
                open.cotis_id
            )));
        }
        entry.log_broadcast.subscribe()
    };

    let audit_id = format!("attach-{}", ulid::Ulid::generate());
    append_audit_event(
        rt.audit_log_path.as_deref(),
        &open.cotis_id,
        "ocad.cri_attach",
        "AttachCotis",
        true,
        &format!(
            "audit_id={audit_id} caller={}",
            caller.as_deref().unwrap_or("local")
        ),
    );
    let (tx, rx) = mpsc::channel(128);
    let _ = tx
        .send(Ok(AttachCotisOutput {
            frame: Some(attach_cotis_output::Frame::AuditEventId(audit_id)),
        }))
        .await;
    let cid = open.cotis_id;
    let want_out = open.stdout || (!open.stdout && !open.stderr);
    let want_err = open.stderr;
    tokio::spawn(async move {
        let _permit = permit;
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                msg = in_stream.message() => {
                    if let Ok(Some(AttachCotisInput { frame: Some(attach_cotis_input::Frame::Close(true)) })) | Ok(None) | Err(_) = msg {
                        break;
                    }
                }
                ev = log_rx.recv() => {
                    match ev {
                        Ok(item) => {
                            let is_err = item.stream == CotisLogStream::Stderr as i32;
                            if (is_err && !want_err) || (!is_err && !want_out) {
                                continue;
                            }
                            let frame = if is_err {
                                attach_cotis_output::Frame::Stderr(item.message)
                            } else {
                                attach_cotis_output::Frame::Stdout(item.message)
                            };
                            if tx.send(Ok(AttachCotisOutput { frame: Some(frame) })).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = tick.tick() => {
                    let running = rt.workloads.lock().ok().and_then(|mut map| {
                        let e = map.get_mut(&cid)?;
                        OcadRuntime::refresh_liveness(e);
                        Some(matches!(e.state, CotisState::Running | CotisState::Frozen))
                    }).unwrap_or(false);
                    if !running {
                        break;
                    }
                }
            }
        }
        let _ = tx
            .send(Ok(AttachCotisOutput {
                frame: Some(attach_cotis_output::Frame::ExitCode(0)),
            }))
            .await;
    });
    Ok(Box::pin(ReceiverStream::new(rx)))
}

/// Handles bidirectional `CotisService.PortForwardCotis` over loopback (direct in dev mode or
/// via safe `setns(CLONE_NEWNET)` helper in isolated production mode).
pub async fn handle_port_forward_cotis(
    rt: Arc<OcadRuntime>,
    caller: Option<String>,
    mut in_stream: Streaming<PortForwardCotisInput>,
) -> Result<PortForwardCotisOutputStream, Status> {
    let permit = rt
        .cri_stream_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted("maximum concurrent CRI streams reached"))?;
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for PortForwardCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read PortForwardCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing PortForwardCotisOpen frame"))?;
    let open = match first.frame {
        Some(port_forward_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first PortForwardCotisInput frame must be Open",
            ));
        }
    };
    let port =
        validate_port(open.target_port).map_err(|e| Status::invalid_argument(e.to_string()))?;
    let target_pid = {
        let mut map = rt
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&open.cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{}'", open.cotis_id)))?;
        OcadRuntime::refresh_liveness(entry);
        if CotisTier::try_from(entry.spec.tier) != Ok(CotisTier::Oci) {
            return Err(Status::failed_precondition(
                "PortForwardCotis is only supported for CotisTier::Oci workloads",
            ));
        }
        if entry.state != CotisState::Running {
            return Err(Status::failed_precondition(format!(
                "Cotis '{}' is not running",
                open.cotis_id
            )));
        }
        entry.pid
    };

    let audit_id = format!("pf-{}", ulid::Ulid::generate());
    append_audit_event(
        rt.audit_log_path.as_deref(),
        &open.cotis_id,
        "ocad.cri_portforward",
        "PortForwardCotis",
        true,
        &format!(
            "audit_id={audit_id} caller={} port={port}",
            caller.as_deref().unwrap_or("local")
        ),
    );
    let (tx, rx) = mpsc::channel(128);
    let _ = tx
        .send(Ok(PortForwardCotisOutput {
            frame: Some(port_forward_cotis_output::Frame::AuditEventId(audit_id)),
        }))
        .await;

    if rt.isolate_namespaces {
        let pid = target_pid.ok_or_else(|| Status::failed_precondition("missing workload PID"))?;
        let cg_dir = rt.workload_cgroup_dir(&open.cotis_id);
        let mut cmd = Command::new(&rt.trampoline_bin);
        cmd.arg("--cotis-portforward-trampoline")
            .arg("--target-pid")
            .arg(pid.to_string())
            .arg("--cgroup-dir")
            .arg(&cg_dir)
            .arg("--port")
            .arg(port.to_string())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        preserve_llvm_profile_env(&mut cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| Status::internal(format!("spawn portforward trampoline: {e}")))?;
        let (in_tx, in_jh) = match child.stdin.take() {
            Some(w) => {
                let (itx, ijh) = spawn_stdin_writer(w);
                (Some(itx), Some(ijh))
            }
            None => (None, None),
        };
        let stdout_r = child.stdout.take();
        let tx_out = tx.clone();
        let jh = stdout_r.map(|mut r| {
            std::thread::spawn(move || {
                let mut buf = [0u8; MAX_EXEC_CHUNK_BYTES];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx_out
                                .blocking_send(Ok(PortForwardCotisOutput {
                                    frame: Some(port_forward_cotis_output::Frame::Data(
                                        buf.get(..n).unwrap_or(&[]).to_vec(),
                                    )),
                                }))
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })
        });
        tokio::spawn(async move {
            let _permit = permit;
            let mut in_tx = in_tx;
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    msg = in_stream.message() => {
                        match msg {
                            Ok(Some(PortForwardCotisInput { frame: Some(port_forward_cotis_input::Frame::Data(bytes)) })) => {
                                if let Some(ref sender) = in_tx
                                    && sender.send(bytes).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(Some(PortForwardCotisInput { frame: Some(port_forward_cotis_input::Frame::Close(true)) })) | Ok(None) | Err(_) => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            drop(in_tx.take());
            let _ = child.kill();
            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
            if let Some(h) = in_jh {
                let _ = tokio::task::spawn_blocking(move || h.join()).await;
            }
            if let Some(h) = jh {
                let _ = tokio::task::spawn_blocking(move || h.join()).await;
            }
            let _ = tx
                .send(Ok(PortForwardCotisOutput {
                    frame: Some(port_forward_cotis_output::Frame::Closed(true)),
                }))
                .await;
        });
        return Ok(Box::pin(ReceiverStream::new(rx)));
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = tokio::time::timeout(PORTFORWARD_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| Status::deadline_exceeded("port-forward connect timed out"))?
        .map_err(|e| Status::unavailable(format!("port-forward connect {addr}: {e}")))?;
    let (mut tcp_r, mut tcp_w) = stream.into_split();
    tokio::spawn(async move {
        let _permit = permit;
        let mut buf = vec![0u8; MAX_EXEC_CHUNK_BYTES];
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                read_res = tcp_r.read(&mut buf) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = buf.get(..n).unwrap_or(&[]).to_vec();
                            if tx.send(Ok(PortForwardCotisOutput {
                                frame: Some(port_forward_cotis_output::Frame::Data(chunk)),
                            })).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                msg = in_stream.message() => {
                    match msg {
                        Ok(Some(PortForwardCotisInput { frame: Some(port_forward_cotis_input::Frame::Data(bytes)) })) => {
                            if tcp_w.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(PortForwardCotisInput { frame: Some(port_forward_cotis_input::Frame::Close(true)) })) | Ok(None) | Err(_) => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = tcp_w.shutdown().await;
        let _ = tx
            .send(Ok(PortForwardCotisOutput {
                frame: Some(port_forward_cotis_output::Frame::Closed(true)),
            }))
            .await;
    });
    Ok(Box::pin(ReceiverStream::new(rx)))
}

fn drain_pending_nonblock(writer: &mut impl Write, pending: &mut VecDeque<u8>) -> Result<(), ()> {
    while !pending.is_empty() {
        let (front, _) = pending.as_slices();
        match writer.write(front) {
            Ok(0) => return Err(()),
            Ok(n) => {
                pending.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn relay_nonblocking_bidirectional<R1, W1, R2, W2>(
    a_in: &mut R1,
    b_out: &mut W1,
    b_in: &mut R2,
    a_out: &mut W2,
) where
    R1: Read + AsFd,
    W1: Write + AsFd,
    R2: Read + AsFd,
    W2: Write + AsFd,
{
    let mut to_b = VecDeque::<u8>::new();
    let mut to_a = VecDeque::<u8>::new();
    let mut a_eof = false;
    let mut b_eof = false;
    let mut buf = [0u8; MAX_EXEC_CHUNK_BYTES];
    loop {
        if (a_eof && to_b.is_empty()) || (b_eof && to_a.is_empty()) {
            break;
        }
        let a_in_flags = if !a_eof && to_b.len() < MAX_EXEC_CHUNK_BYTES * 4 {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let b_in_flags = if !b_eof && to_a.len() < MAX_EXEC_CHUNK_BYTES * 4 {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let b_out_flags = if !to_b.is_empty() {
            PollFlags::OUT
        } else {
            PollFlags::empty()
        };
        let a_out_flags = if !to_a.is_empty() {
            PollFlags::OUT
        } else {
            PollFlags::empty()
        };
        let (ai, bo, bi, ao) = {
            let mut fds = [
                PollFd::new(&*a_in, a_in_flags),
                PollFd::new(&*b_out, b_out_flags),
                PollFd::new(&*b_in, b_in_flags),
                PollFd::new(&*a_out, a_out_flags),
            ];
            if poll(&mut fds, None).is_err() {
                break;
            }
            (
                fds[0].revents(),
                fds[1].revents(),
                fds[2].revents(),
                fds[3].revents(),
            )
        };
        if !ai.is_empty() {
            match a_in.read(&mut buf) {
                Ok(0) => a_eof = true,
                Ok(n) => to_b.extend(buf.get(..n).unwrap_or(&[])),
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if !bi.is_empty() {
            match b_in.read(&mut buf) {
                Ok(0) => b_eof = true,
                Ok(n) => to_a.extend(buf.get(..n).unwrap_or(&[])),
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if (!to_b.is_empty() || !bo.is_empty()) && drain_pending_nonblock(b_out, &mut to_b).is_err()
        {
            break;
        }
        if (!to_a.is_empty() || !ao.is_empty()) && drain_pending_nonblock(a_out, &mut to_a).is_err()
        {
            break;
        }
    }
}

/// Safe `setns(CLONE_NEWNET)` loopback relay helper (`ocad --cotis-portforward-trampoline`).
pub fn run_portforward_trampoline_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
    let (mut target_pid, mut port, mut cgroup_dir) = (None::<u32>, None::<u16>, None::<PathBuf>);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target-pid" => {
                i += 1;
                target_pid = Some(
                    args.get(i)
                        .ok_or_else(|| "missing --target-pid value".to_owned())?
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --target-pid: {e}"))?,
                );
            }
            "--cgroup-dir" => {
                i += 1;
                cgroup_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing --cgroup-dir value".to_owned())?,
                ));
            }
            "--port" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing --port value".to_owned())?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --port: {e}"))?;
                port = Some(validate_port(raw).map_err(|e| e.to_string())?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
        i += 1;
    }
    let pid = target_pid.ok_or_else(|| "missing --target-pid".to_owned())?;
    let port = port.ok_or_else(|| "missing --port".to_owned())?;
    let pidfd = pin_and_verify_target_pid(pid, cgroup_dir.as_deref())?;
    let ns_fd = rustix::fs::open(
        format!("/proc/{pid}/ns/net").as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("open netns for pid {pid}: {e}"))?;
    ensure_pidfd_alive(&pidfd, pid)?;
    move_into_link_name_space(ns_fd.as_fd(), Some(LinkNameSpaceType::Network))
        .map_err(|e| format!("setns(CLONE_NEWNET): {e}"))?;
    drop(ns_fd);
    drop(pidfd);
    drop_privileges_to_uid_gid(65534, 65534, false, true)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let sock_r = std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        PORTFORWARD_CONNECT_TIMEOUT,
    )
    .map_err(|e| format!("connect loopback:{port}: {e}"))?;
    let _ = sock_r.set_nonblocking(true);
    let mut sock_r = sock_r;
    let mut sock_w = sock_r
        .try_clone()
        .map_err(|e| format!("clone loopback socket: {e}"))?;
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    set_nonblock(stdin.as_fd());
    set_nonblock(stdout.as_fd());
    relay_nonblocking_bidirectional(&mut stdin, &mut sock_w, &mut sock_r, &mut stdout);
    Ok(())
}

/// Safe fail-closed `setns` exec helper (`ocad --cotis-exec-trampoline`) entering all 6 target
/// namespaces, verifying `cgroup`/`pidfd`/CLOEXEC/exec path, applying Landlock + seccomp, and
/// spawning the command inside the joined `CLONE_NEWPID` namespace.
pub fn run_exec_trampoline_main(args: &[String]) -> Result<i32, String> {
    let _ = set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
    let mut target_pid = None::<u32>;
    let mut cgroup_dir = None::<PathBuf>;
    let mut cmd_start = None::<usize>;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target-pid" => {
                i += 1;
                target_pid = Some(
                    args.get(i)
                        .ok_or_else(|| "missing --target-pid value".to_owned())?
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --target-pid: {e}"))?,
                );
            }
            "--cgroup-dir" => {
                i += 1;
                cgroup_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing --cgroup-dir value".to_owned())?,
                ));
            }
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
        i += 1;
    }
    let pid = target_pid.ok_or_else(|| "missing --target-pid".to_owned())?;
    let cg_dir = cgroup_dir.ok_or_else(|| "missing --cgroup-dir".to_owned())?;
    let cmd = args.get(cmd_start.unwrap_or(args.len())..).unwrap_or(&[]);
    validate_workload_command(cmd).map_err(|e| e.to_string())?;
    let bin = cmd
        .first()
        .ok_or_else(|| "missing exec command".to_owned())?;
    validate_executable_path_with_policy(bin, true).map_err(|e| e.to_string())?;

    let pidfd = pin_and_verify_target_pid(pid, Some(&cg_dir))?;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(cg_dir.join("cgroup.procs"))
            .map_err(|e| format!("attach exec cgroup: {e}"))?;
        f.write_all(format!("{}\n", std::process::id()).as_bytes())
            .map_err(|e| format!("write exec cgroup.procs: {e}"))?;
    }

    let ns_specs = [
        ("ipc", LinkNameSpaceType::InterProcessCommunication),
        ("uts", LinkNameSpaceType::HostNameAndNISDomainName),
        ("net", LinkNameSpaceType::Network),
        ("cgroup", LinkNameSpaceType::ControlGroup),
        ("pid", LinkNameSpaceType::ProcessID),
        ("mnt", LinkNameSpaceType::Mount),
    ];
    let mut ns_fds = Vec::with_capacity(ns_specs.len());
    for (ns_name, ns_type) in ns_specs {
        let fd = rustix::fs::open(
            format!("/proc/{pid}/ns/{ns_name}").as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| format!("open target namespace '{ns_name}': {e}"))?;
        ns_fds.push((ns_name, fd, ns_type));
    }
    ensure_pidfd_alive(&pidfd, pid)?;
    for (ns_name, fd, ns_type) in ns_fds {
        move_into_link_name_space(fd.as_fd(), Some(ns_type))
            .map_err(|e| format!("setns({ns_name}): {e}"))?;
    }
    drop(pidfd);
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;

    // Validate workload executable strictly inside the joined mount namespace.
    let validated_exec = open_and_validate_workload_exec_with_policy(
        bin,
        ExecValidationPolicy::for_isolate_namespaces(true),
    )?;
    drop(validated_exec);
    audit_cloexec_fds_in(
        Path::new("/proc/self/fd"),
        Path::new("/proc/self/fdinfo"),
        &[],
    )?;

    drop_privileges_to_uid_gid(65534, 65534, false, true)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    let landlock_policy = Tier1LandlockPolicy {
        require_enforcement: true,
        ro_exec_paths: vec![
            PathBuf::from(bin),
            PathBuf::from("/usr"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
        ],
        ro_paths: vec![
            PathBuf::from("/proc"),
            PathBuf::from("/etc"),
            PathBuf::from("/dev/urandom"),
            PathBuf::from("/dev/random"),
            PathBuf::from("/dev/zero"),
            PathBuf::from("/dev/full"),
        ],
        rw_paths: vec![PathBuf::from("/tmp"), PathBuf::from("/dev/null")],
        allowed_tcp_bind_ports: Vec::new(),
        allowed_tcp_connect_ports: Vec::new(),
    };
    let _ = apply_tier1_landlock(&landlock_policy)?;
    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply exec seccomp: {e}"))?;

    // Safe zero-unsafe re-fork so the child actually enters the joined CLONE_NEWPID namespace.
    let status = Command::new(bin)
        .args(cmd.get(1..).unwrap_or(&[]))
        .env_clear()
        .status()
        .map_err(|e| format!("spawn '{bin}' inside target namespaces: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn dual_log_drainer_rotates_and_reads_historical_entries_with_tail_and_since() {
        let dir = tempdir().unwrap();
        let raw_path = dir.path().join("output.log");
        let cri_path = dir.path().join("cri.log");
        let (out_r, mut out_w) = std::io::pipe().unwrap();
        let (err_r, mut err_w) = std::io::pipe().unwrap();
        let (cancel_r, cancel_w) = std::io::pipe().unwrap();
        let (tx, mut rx) = broadcast::channel(16);

        let raw_t = raw_path.clone();
        let cri_t = cri_path.clone();
        let jh = std::thread::spawn(move || {
            drain_dual_logs_cancelable(out_r, err_r, cancel_r, &raw_t, &cri_t, 4096, tx);
        });
        out_w.write_all(b"line-out\n").unwrap();
        err_w.write_all(b"line-err\n").unwrap();
        drop(out_w);
        drop(err_w);
        jh.join().unwrap();
        drop(cancel_w);

        let mut live = Vec::new();
        while let Ok(item) = rx.try_recv() {
            live.push(String::from_utf8_lossy(&item.message).into_owned());
        }
        assert_eq!(live.len(), 2);

        let cotes_dir = dir.path().join("cotes/app-1");
        fs::create_dir_all(&cotes_dir).unwrap();
        fs::copy(&raw_path, cotes_dir.join("output.log")).unwrap();
        fs::copy(&cri_path, cotes_dir.join("cri.log")).unwrap();
        let all = read_historical_log_entries(dir.path(), "app-1", 0, 0);
        assert_eq!(all.len(), 2);
        let tail1 = read_historical_log_entries(dir.path(), "app-1", 0, 1);
        assert_eq!(tail1.len(), 1);
        let future = read_historical_log_entries(dir.path(), "app-1", u64::MAX, 0);
        assert!(future.is_empty());

        // Fallback to raw output.log when cri.log is absent.
        fs::remove_file(cotes_dir.join("cri.log")).unwrap();
        let fallback = read_historical_log_entries(dir.path(), "app-1", 0, 0);
        assert_eq!(fallback.len(), 2);
        assert_eq!(fallback[0].stream, CotisLogStream::Stdout as i32);

        // Rotation splits bytes across primary and .log.1 backup.
        let rot_path = dir.path().join("rot.log");
        let rot_bak = rot_path.with_extension("log.1");
        let mut rot_f = open_rotated_file(&rot_path, true).unwrap();
        let mut cur_len = 0u64;
        assert!(write_rotated_bytes(
            &rot_path,
            &rot_bak,
            10,
            &mut rot_f,
            &mut cur_len,
            b"0123456789abc",
        ));
        assert!(rot_bak.exists());
        assert_eq!(fs::read_to_string(&rot_path).unwrap(), "abc");
    }

    #[test]
    fn trampoline_helpers_reject_missing_and_invalid_flags() {
        for bad_pf in [
            vec![],
            vec!["--unknown".to_owned()],
            vec!["--target-pid".to_owned()],
            vec!["--target-pid".to_owned(), "not-a-pid".to_owned()],
            vec!["--target-pid".to_owned(), "123".to_owned()],
            vec![
                "--target-pid".to_owned(),
                "123".to_owned(),
                "--port".to_owned(),
            ],
            vec![
                "--target-pid".to_owned(),
                "123".to_owned(),
                "--port".to_owned(),
                "0".to_owned(),
            ],
        ] {
            assert!(
                run_portforward_trampoline_main(&bad_pf).is_err(),
                "{bad_pf:?}"
            );
        }
        for bad_exec in [
            vec![],
            vec!["--unknown".to_owned()],
            vec!["--target-pid".to_owned()],
            vec!["--target-pid".to_owned(), "bad".to_owned()],
            vec!["--cgroup-dir".to_owned()],
            vec![
                "--target-pid".to_owned(),
                "123".to_owned(),
                "--".to_owned(),
                "/bin/sh".to_owned(),
            ],
            vec!["--target-pid".to_owned(), "123".to_owned(), "--".to_owned()],
        ] {
            assert!(run_exec_trampoline_main(&bad_exec).is_err(), "{bad_exec:?}");
        }
    }

    #[tokio::test]
    async fn cri_streaming_validates_errors_follow_logs_and_pty_exec_resize() {
        use quatiara::v0::cotis_service_client::CotisServiceClient;
        use quatiara::v0::cotis_service_server::CotisServiceServer;
        use quatiara::v0::{AttachCotisOpen, ExecCotisOpen, ExecCotisResize, PortForwardCotisOpen};
        use tokio::net::{UnixListener, UnixStream};
        use tonic::transport::{Endpoint, Server, Uri};
        use tower::service_fn;

        let dir = tempdir().unwrap();
        let probe_bin = ["/usr/bin/cat", "/bin/cat"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .expect("cat binary available");
        let cg_root = dir.path().join("cg");
        fs::create_dir_all(cg_root.join("workloads")).unwrap();
        let ocad_bin = std::env::current_exe().unwrap();
        let rt = Arc::new(
            OcadRuntime::new(
                dir.path(),
                &cg_root,
                ocad_bin,
                false,
                Some(dir.path().join("audit.jsonl")),
                tecus::SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
            )
            .unwrap(),
        );
        let (log_tx, _) = broadcast::channel(16);
        rt.workloads.lock().unwrap().insert(
            "stopped-1".to_owned(),
            crate::runtime::ManagedWorkload {
                spec: quatiara::v0::CotisSpec {
                    cotis_id: "stopped-1".to_owned(),
                    tier: CotisTier::Oci as i32,
                    ..Default::default()
                },
                state: CotisState::Stopped,
                pid: None,
                pidfd: None,
                child: None,
                starting: false,
                created_unix_ms: 1,
                log_broadcast: log_tx.clone(),
            },
        );
        let (live_tx, _) = broadcast::channel(16);
        rt.workloads.lock().unwrap().insert(
            "live-1".to_owned(),
            crate::runtime::ManagedWorkload {
                spec: quatiara::v0::CotisSpec {
                    cotis_id: "live-1".to_owned(),
                    tier: CotisTier::Oci as i32,
                    ..Default::default()
                },
                state: CotisState::Running,
                pid: Some(std::process::id()),
                pidfd: None,
                child: None,
                starting: false,
                created_unix_ms: 1,
                log_broadcast: live_tx.clone(),
            },
        );

        let uds = dir.path().join("cri-unit.sock");
        let listener = UnixListener::bind(&uds).unwrap();
        let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
        let svc = crate::service::OcadServiceImpl::new(Arc::clone(&rt));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(CotisServiceServer::new(svc))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let uds_c = uds.clone();
        let ch = Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = uds_c.clone();
                async move {
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                        UnixStream::connect(p).await?,
                    ))
                }
            }))
            .await
            .unwrap();
        let mut client = CotisServiceClient::new(ch);

        // StreamCotisLogs error paths and follow draining until workload stops.
        assert_eq!(
            client
                .stream_cotis_logs(StreamCotisLogsRequest {
                    cotis_id: "missing".to_owned(),
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            client
                .stream_cotis_logs(StreamCotisLogsRequest {
                    cotis_id: "stopped-1".to_owned(),
                    tail_lines: 99_999,
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let mut follow_stream = client
            .stream_cotis_logs(StreamCotisLogsRequest {
                cotis_id: "live-1".to_owned(),
                follow: true,
                tail_lines: 10,
                since_unix_ms: 0,
            })
            .await
            .unwrap()
            .into_inner();
        let _ = live_tx.send(CotisLogEntry {
            timestamp_unix_ms: 50,
            stream: CotisLogStream::Stderr as i32,
            message: b"err-follow\n".to_vec(),
            partial: false,
        });
        let got = follow_stream.message().await.unwrap().unwrap();
        assert_eq!(got.message, b"err-follow\n");
        rt.workloads
            .lock()
            .unwrap()
            .get_mut("live-1")
            .unwrap()
            .state = CotisState::Stopped;
        assert!(follow_stream.message().await.unwrap().is_none());
        rt.workloads
            .lock()
            .unwrap()
            .get_mut("live-1")
            .unwrap()
            .state = CotisState::Running;

        // ExecCotis: non-Open, empty, missing, stopped.
        let (tx, rx) = mpsc::channel(4);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(4);
        drop(tx);
        assert_eq!(
            client
                .exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(4);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "stopped-1".to_owned(),
                command: vec![probe_bin.display().to_string()],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        // ExecCotis with PTY, stdin, resize, and close.
        let (tx, rx) = mpsc::channel(8);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "live-1".to_owned(),
                command: vec![probe_bin.display().to_string()],
                tty: true,
                stdin: true,
                stdout: true,
                stderr: true,
                timeout_seconds: 5,
                cols: 100,
                rows: 30,
            })),
        })
        .await
        .unwrap();
        let mut pty_out = client
            .exec_cotis(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        let _ = pty_out.message().await.unwrap().unwrap();
        let _ = tx
            .send(ExecCotisInput {
                frame: Some(exec_cotis_input::Frame::Resize(ExecCotisResize {
                    cols: 120,
                    rows: 40,
                })),
            })
            .await;
        let _ = tx
            .send(ExecCotisInput {
                frame: Some(exec_cotis_input::Frame::Stdin(b"hi\n".to_vec())),
            })
            .await;
        let _ = tx
            .send(ExecCotisInput {
                frame: Some(exec_cotis_input::Frame::Close(true)),
            })
            .await;
        while let Ok(Some(_)) = pty_out.message().await {}

        // AttachCotis & PortForwardCotis error paths.
        let (tx, rx) = mpsc::channel(4);
        tx.send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .attach_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(4);
        tx.send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Open(AttachCotisOpen {
                cotis_id: "stopped-1".to_owned(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .attach_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        let (tx, rx) = mpsc::channel(4);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .port_forward_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(4);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "stopped-1".to_owned(),
                    target_port: 8080,
                },
            )),
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .port_forward_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        let _ = stop_tx.send(());
        let _ = srv.await;
    }

    #[test]
    fn verifies_pid_cgroup_and_nonblocking_relay_roundtrips_large_payload() {
        assert!(
            verify_pid_in_cgroup_text("0::/workloads/app-1\n", Path::new("workloads/app-1"))
                .is_ok()
        );
        assert!(
            verify_pid_in_cgroup_text(
                "0::/workloads/app-1/sandbox.scope\n",
                Path::new("workloads/app-1")
            )
            .is_ok()
        );
        assert!(
            verify_pid_in_cgroup_text("0::/workloads/other\n", Path::new("workloads/app-1"))
                .is_err()
        );
        assert!(
            verify_pid_in_cgroup_text("1:cpu:/workloads/app-1\n", Path::new("workloads/app-1"))
                .is_err()
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client_a = std::net::TcpStream::connect(addr).unwrap();
        let (mut server_a, _) = listener.accept().unwrap();
        let mut client_b = std::net::TcpStream::connect(addr).unwrap();
        let (mut server_b, _) = listener.accept().unwrap();
        client_a.set_nonblocking(true).unwrap();
        server_a.set_nonblocking(true).unwrap();
        client_b.set_nonblocking(true).unwrap();
        server_b.set_nonblocking(true).unwrap();

        let payload = vec![0x5Au8; 128 * 1024];
        let payload_tx = payload.clone();
        let relay = std::thread::spawn(move || {
            let mut sa_w = server_a.try_clone().unwrap();
            let mut sb_w = server_b.try_clone().unwrap();
            relay_nonblocking_bidirectional(&mut server_a, &mut sb_w, &mut server_b, &mut sa_w);
        });
        let writer = std::thread::spawn(move || {
            client_a.set_nonblocking(false).unwrap();
            client_a.write_all(&payload_tx).unwrap();
            client_a.shutdown(std::net::Shutdown::Write).unwrap();
        });
        client_b.set_nonblocking(false).unwrap();
        let mut received = Vec::new();
        client_b.read_to_end(&mut received).unwrap();
        writer.join().unwrap();
        relay.join().unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }
}
