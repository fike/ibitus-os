// SPDX-License-Identifier: Apache-2.0
//! CRI v1 streaming handlers (`StreamCotisLogs`, `ExecCotis`, `AttachCotis`, `PortForwardCotis`),
//! dual stdout/stderr CRI log capture, and safe `setns` helpers (`#20`).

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
    AttachCotisInput, AttachCotisOutput, CotisLogEntry, CotisLogStream, CotisState, ExecCotisInput,
    ExecCotisOutput, PortForwardCotisInput, PortForwardCotisOutput, StreamCotisLogsRequest,
    attach_cotis_input, attach_cotis_output, exec_cotis_input, exec_cotis_output,
    port_forward_cotis_input, port_forward_cotis_output,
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
use crate::trampoline::{build_tier1_seccomp_filter, drop_privileges_to_uid_gid};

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

/// Handles bidirectional `CotisService.ExecCotis` with strict executable allowlisting,
/// optional PTY allocation/resize, timeout enforcement, and audit recording.
pub async fn handle_exec_cotis(
    rt: Arc<OcadRuntime>,
    caller: Option<String>,
    mut in_stream: Streaming<ExecCotisInput>,
) -> Result<ExecCotisOutputStream, Status> {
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

    tokio::spawn(async move {
        let mut child = child;
        let mut stdin_w = stdin_w;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(timeout_secs));
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let exit_code = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    let _ = child.kill();
                    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
                    break EXEC_TIMEOUT_EXIT_CODE;
                }
                msg = in_stream.message() => {
                    match msg {
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Stdin(bytes)) })) => {
                            if let Some(ref mut w) = stdin_w
                                && w.write_all(&bytes).is_err()
                            {
                                stdin_w = None;
                            }
                        }
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Resize(r)) })) => {
                            if let Some(ref term) = term_handle {
                                let _ = term.resize(r.cols, r.rows);
                            }
                        }
                        Ok(Some(ExecCotisInput { frame: Some(exec_cotis_input::Frame::Close(true)) })) | Ok(None) | Err(_) => {
                            drop(stdin_w.take());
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
        drop(stdin_w);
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
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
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
        let mut cmd = Command::new(&rt.trampoline_bin);
        cmd.arg("--cotis-portforward-trampoline")
            .arg("--target-pid")
            .arg(pid.to_string())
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
        let mut stdin_w = child.stdin.take();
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
            while let Ok(Some(msg)) = in_stream.message().await {
                match msg.frame {
                    Some(port_forward_cotis_input::Frame::Data(bytes)) => {
                        if let Some(ref mut w) = stdin_w
                            && w.write_all(&bytes).is_err()
                        {
                            break;
                        }
                    }
                    Some(port_forward_cotis_input::Frame::Close(true)) => break,
                    _ => {}
                }
            }
            drop(stdin_w);
            let _ = child.kill();
            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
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
        let mut buf = vec![0u8; MAX_EXEC_CHUNK_BYTES];
        loop {
            tokio::select! {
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

/// Safe `setns(CLONE_NEWNET)` loopback relay helper (`ocad --cotis-portforward-trampoline`).
pub fn run_portforward_trampoline_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
    let (mut target_pid, mut port) = (None::<u32>, None::<u16>);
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
    let ns_fd = File::open(format!("/proc/{pid}/ns/net"))
        .map_err(|e| format!("open netns for pid {pid}: {e}"))?;
    move_into_link_name_space(ns_fd.as_fd(), Some(LinkNameSpaceType::Network))
        .map_err(|e| format!("setns(CLONE_NEWNET): {e}"))?;
    drop(ns_fd);
    drop_privileges_to_uid_gid(65534, 65534, false, true)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let mut sock = std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        PORTFORWARD_CONNECT_TIMEOUT,
    )
    .map_err(|e| format!("connect loopback:{port}: {e}"))?;
    let _ = sock.set_nonblocking(true);
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    set_nonblock(stdin.as_fd());
    let mut buf = [0u8; MAX_EXEC_CHUNK_BYTES];
    loop {
        let (in_ev, sock_ev) = {
            let mut fds = [
                PollFd::new(&stdin, PollFlags::IN),
                PollFd::new(&sock, PollFlags::IN),
            ];
            if poll(&mut fds, None).is_err() {
                break;
            }
            (fds[0].revents(), fds[1].revents())
        };
        if !in_ev.is_empty() {
            match stdin.lock().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if sock.write_all(buf.get(..n).unwrap_or(&[])).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !sock_ev.is_empty() {
            match sock.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if stdout.write_all(buf.get(..n).unwrap_or(&[])).is_err()
                        || stdout.flush().is_err()
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
    }
    Ok(())
}

/// Safe `setns` exec helper (`ocad --cotis-exec-trampoline`).
pub fn run_exec_trampoline_main(args: &[String]) -> Result<(), String> {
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
    let cmd = args.get(cmd_start.unwrap_or(args.len())..).unwrap_or(&[]);
    validate_workload_command(cmd).map_err(|e| e.to_string())?;
    let bin = cmd
        .first()
        .ok_or_else(|| "missing exec command".to_owned())?;
    validate_executable_path_with_policy(bin, true).map_err(|e| e.to_string())?;
    if let Some(cg) = cgroup_dir {
        let mut f = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(cg.join("cgroup.procs"))
            .map_err(|e| format!("attach exec cgroup: {e}"))?;
        let _ = f.write_all(format!("{}\n", std::process::id()).as_bytes());
    }
    for (ns_name, ns_type) in [
        ("ipc", LinkNameSpaceType::InterProcessCommunication),
        ("uts", LinkNameSpaceType::HostNameAndNISDomainName),
        ("net", LinkNameSpaceType::Network),
        ("pid", LinkNameSpaceType::ProcessID),
    ] {
        if let Ok(fd) = File::open(format!("/proc/{pid}/ns/{ns_name}")) {
            move_into_link_name_space(fd.as_fd(), Some(ns_type))
                .map_err(|e| format!("setns({ns_name}): {e}"))?;
        }
    }
    drop_privileges_to_uid_gid(65534, 65534, false, true)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply exec seccomp: {e}"))?;
    use std::os::unix::process::CommandExt as _;
    let err = Command::new(bin)
        .args(cmd.get(1..).unwrap_or(&[]))
        .env_clear()
        .exec();
    Err(format!("exec '{bin}' failed: {err}"))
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
}
