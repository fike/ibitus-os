// SPDX-License-Identifier: Apache-2.0
//! Shared System Cotis runtime helpers (`#![forbid(unsafe_code)]`).
//!
//! Unifies secure UDS binding (`0700`/`0750` parent dirs, atomic temp-bind + rename, symlink
//! rejection), kernel `SO_PEERCRED` + `pidfd`-verified cgroup v2 peer authorization, bounded
//! graceful `SIGTERM` + `SIGINT` shutdown, JSON `tracing`, and `now_unix_ms` across System Cotes.

#![forbid(unsafe_code)]

pub mod dirfs;
pub mod http1;

use std::fs::{self, OpenOptions, Permissions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, geteuid, pidfd_open};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::Stream;
use tonic::transport::Server;
use tonic::transport::server::{Connected, Router};
use tracing_subscriber::EnvFilter;

/// Default bounded graceful shutdown drain window before forcing server task exit.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum audit JSONL file size before rotation to `<path>.1` (4 MiB).
pub const DEFAULT_AUDIT_LOG_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Relative path under `state_dir` for the TPM-sealed Factotum ES256 JWT signing key envelope.
pub const ARON_JWT_SIGNER_SEALED_REL: &str = "aron/jwt-signer.sealed";
/// Relative path under `state_dir` for the software-custody PKCS#8 Factotum ES256 signing key.
pub const ARON_JWT_SIGNER_PKCS8_REL: &str = "aron/jwt-signer.pkcs8";
/// Relative path under `state_dir` for the TPM 2.0 Attestation Key blob.
pub const ARON_AK_BLOB_REL: &str = "aron/ak.blob";

static UDS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors produced while binding hardened UDS listeners or supervising System Cotis servers.
#[derive(Debug, Error)]
pub enum CotisRuntimeError {
    /// Socket path was empty, invalid, or pointed to a non-socket file/directory.
    #[error("invalid UDS path: {0}")]
    InvalidSocketPath(String),
    /// Refused to unlink or follow a symlink at the target socket path.
    #[error("refused symlink at UDS path: {0}")]
    RefusedSymlink(String),
    /// Unsupported socket permission mode requested.
    #[error("invalid UDS mode '{0}' (only 0600 or 0660 allowed)")]
    InvalidSocketMode(String),
    /// Filesystem or listener bind I/O error.
    #[error("UDS I/O error: {0}")]
    Io(#[from] io::Error),
    /// Underlying `tonic` gRPC transport server error.
    #[error("gRPC server transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// Server task panicked or was cancelled.
    #[error("server task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Verified Unix Domain Socket peer credentials captured from kernel `SO_PEERCRED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Kernel-verified effective peer UID.
    pub uid: u32,
    /// Kernel-verified effective peer GID.
    pub gid: u32,
    /// Peer PID if reported by the kernel.
    pub pid: Option<i32>,
    /// Peer cgroup v2 path read from `/proc/<pid>/cgroup` after `pidfd` + UID verification.
    pub cgroup_path: Option<String>,
}

/// Matches a peer cgroup v2 path against an allowlisted pattern using exact or hierarchical
/// component boundaries (never raw substring matching).
#[must_use]
pub fn cgroup_path_matches(actual: &str, allowed: &str) -> bool {
    if actual.is_empty()
        || allowed.is_empty()
        || !actual.starts_with('/')
        || !allowed.starts_with('/')
        || actual.contains("..")
        || allowed.contains("..")
        || actual.contains('\0')
        || allowed.contains('\0')
    {
        return false;
    }
    let norm_actual = if actual == "/" {
        "/"
    } else {
        actual.trim_end_matches('/')
    };
    let norm_allowed = if allowed == "/" {
        "/"
    } else {
        allowed.trim_end_matches('/')
    };
    if norm_allowed == "/" {
        return norm_actual == "/";
    }
    norm_actual == norm_allowed
        || norm_actual
            .strip_prefix(norm_allowed)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Fail-closed authorization policy enforced on accepted UDS peer connections via `SO_PEERCRED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    allowed_uids: Vec<u32>,
    allowed_cgroup_substrings: Vec<String>,
    lookup_peer_cgroup: bool,
}

impl PeerAuthPolicy {
    /// Authorizes only connections originating from this process's current effective UID.
    #[must_use]
    pub fn allow_current_uid() -> Self {
        Self {
            allowed_uids: vec![geteuid().as_raw()],
            allowed_cgroup_substrings: Vec::new(),
            lookup_peer_cgroup: false,
        }
    }

    /// Authorizes only connections whose `SO_PEERCRED` UID appears in `uids` (empty denies all).
    #[must_use]
    pub fn allow_uids(uids: Vec<u32>) -> Self {
        Self {
            allowed_uids: uids,
            allowed_cgroup_substrings: Vec::new(),
            lookup_peer_cgroup: false,
        }
    }

    /// Resolves `allowed_uids` when non-empty, or falls back to the current effective UID.
    #[must_use]
    pub fn from_allowed_or_current(allowed_uids: &[u32]) -> Self {
        if allowed_uids.is_empty() {
            Self::allow_current_uid()
        } else {
            Self::allow_uids(allowed_uids.to_vec())
        }
    }

    /// Restricts connections further so the peer's cgroup v2 path must match at least one path
    /// by exact or hierarchical component boundary.
    #[must_use]
    pub fn with_cgroup_allowlist(mut self, patterns: Vec<String>) -> Self {
        self.allowed_cgroup_substrings = patterns;
        self
    }

    /// Explicitly requests `pidfd`-verified peer cgroup v2 lookup even without a cgroup
    /// allowlist (for daemons such as `arond` and `maiand` that authorize per-RPC using
    /// `PeerCredentials.cgroup_path`).
    #[must_use]
    pub fn with_peer_cgroup_lookup(mut self, enabled: bool) -> Self {
        self.lookup_peer_cgroup = enabled;
        self
    }

    /// Returns `true` when this policy requires a verified peer cgroup v2 path.
    #[must_use]
    pub fn requires_cgroup(&self) -> bool {
        self.lookup_peer_cgroup || !self.allowed_cgroup_substrings.is_empty()
    }

    /// Evaluates whether `creds` satisfies both UID and optional cgroup v2 constraints.
    #[must_use]
    pub fn authorize(&self, creds: &PeerCredentials) -> bool {
        if !self.allowed_uids.contains(&creds.uid) {
            return false;
        }
        if !self.allowed_cgroup_substrings.is_empty() {
            let Some(cg) = &creds.cgroup_path else {
                return false;
            };
            if !self
                .allowed_cgroup_substrings
                .iter()
                .any(|pat| cgroup_path_matches(cg, pat))
            {
                return false;
            }
        }
        true
    }
}

/// Parses a `--socket-mode` string (`0600` or `0660`), returning `(socket_mode, parent_dir_mode)`.
pub fn parse_socket_mode(raw: &str) -> Result<(u32, u32), CotisRuntimeError> {
    match raw.trim() {
        "0600" | "600" => Ok((0o600, 0o700)),
        "0660" | "660" => Ok((0o660, 0o750)),
        _ => Err(CotisRuntimeError::InvalidSocketMode(raw.to_owned())),
    }
}

const MAX_PROC_FILE_BYTES: u64 = 64 * 1024;

fn read_proc_file_bounded(path: &Path) -> Option<String> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = fs::File::from(fd);
    if !file.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_PROC_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PROC_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Reads the cgroup v2 unified (`0::`) path for `pid` under a custom `proc_root`.
/// Fails closed (returns `None`) when only legacy cgroup v1 entries are present.
#[must_use]
pub fn read_pid_cgroup_from(proc_root: &Path, pid: i32) -> Option<String> {
    let raw = read_proc_file_bounded(&proc_root.join(pid.to_string()).join("cgroup"))?;
    raw.lines().find_map(|line| {
        let path = line.strip_prefix("0::")?.trim();
        path.starts_with('/').then(|| path.to_owned())
    })
}

/// Reads the effective UID (second column of `Uid:`) from `<proc_root>/<pid>/status`.
#[must_use]
pub fn read_pid_euid_from(proc_root: &Path, pid: i32) -> Option<u32> {
    let raw = read_proc_file_bounded(&proc_root.join(pid.to_string()).join("status"))?;
    raw.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        rest.split_whitespace().nth(1)?.parse::<u32>().ok()
    })
}

/// Reads the cgroup v2 path for `pid` under `/proc` (without `pidfd` check).
#[must_use]
pub fn read_pid_cgroup(pid: i32) -> Option<String> {
    read_pid_cgroup_from(Path::new("/proc"), pid)
}

/// Reads and verifies `pid`'s cgroup v2 path using a pinned `pidfd` and effective UID match to
/// mitigate PID-reuse races between `SO_PEERCRED` and `/proc/<pid>/cgroup`.
///
/// NOTE: Kernel `SO_PEERPIDFD` eliminates the `SO_PEERCRED` -> `pidfd_open` window directly, but
/// `rustix` 1.1.6 does not yet expose `SO_PEERPIDFD`. Because this crate enforces
/// `#![forbid(unsafe_code)]` and avoids adding `nix` to keep `Cargo.lock` unchanged, we keep
/// `pidfd_open` + bounded `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` procfs reads + `poll` liveness
/// verification until `rustix` adds `SO_PEERPIDFD`.
#[must_use]
pub fn read_verified_peer_cgroup(pid: i32, expected_uid: u32) -> Option<String> {
    let rustix_pid = Pid::from_raw(pid)?;
    let pidfd = pidfd_open(rustix_pid, PidfdFlags::NONBLOCK).ok()?;
    let proc_root = Path::new("/proc");
    if read_pid_euid_from(proc_root, pid) != Some(expected_uid) {
        return None;
    }
    let cg = read_pid_cgroup_from(proc_root, pid)?;
    let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let _ = poll(&mut fds, Some(&zero)).ok()?;
    if fds
        .first()
        .is_none_or(|pfd| pfd.revents().contains(PollFlags::IN))
    {
        return None;
    }
    Some(cg)
}

/// Binds a Unix Domain Socket with hardened parent (`0700`/`0750`) and socket (`0600`/`0660`) modes,
/// rejecting symlinks and non-socket files, avoiding `EPERM` on shared directories owned by another
/// UID, and eliminating the bind-to-chmod permission window via temp-bind + `chmod` + atomic rename.
pub fn bind_secure_uds(
    path: &Path,
    socket_mode: u32,
    parent_mode: u32,
) -> Result<UnixListener, CotisRuntimeError> {
    if path.as_os_str().is_empty() {
        return Err(CotisRuntimeError::InvalidSocketPath(
            "--uds path must not be empty".to_owned(),
        ));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(CotisRuntimeError::RefusedSymlink(
                    parent.display().to_string(),
                ));
            }
            if !ft.is_dir() {
                return Err(CotisRuntimeError::InvalidSocketPath(format!(
                    "parent '{}' is not a directory",
                    parent.display()
                )));
            }
            if meta.uid() == geteuid().as_raw() {
                let effective_mode = parent_mode | (meta.mode() & 0o2000);
                fs::set_permissions(parent, Permissions::from_mode(effective_mode))?;
            } else if (meta.mode() & 0o002) != 0 {
                return Err(CotisRuntimeError::InvalidSocketPath(format!(
                    "shared parent '{}' is world-writable",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, Permissions::from_mode(parent_mode))?;
        }
        Err(err) => return Err(CotisRuntimeError::Io(err)),
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ftype = meta.file_type();
            if ftype.is_symlink() {
                return Err(CotisRuntimeError::RefusedSymlink(
                    path.display().to_string(),
                ));
            }
            if !ftype.is_socket() {
                return Err(CotisRuntimeError::InvalidSocketPath(format!(
                    "'{}' exists and is not a Unix socket",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CotisRuntimeError::Io(err)),
    }

    let seq = UDS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".s.{}.{seq}", std::process::id()));
    let listener = UnixListener::bind(&tmp_path)?;
    if let Err(err) = fs::set_permissions(&tmp_path, Permissions::from_mode(socket_mode)) {
        drop(listener);
        let _ = fs::remove_file(&tmp_path);
        return Err(CotisRuntimeError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(listener);
        let _ = fs::remove_file(&tmp_path);
        return Err(CotisRuntimeError::Io(err));
    }
    Ok(listener)
}

/// Initializes structured JSON `tracing` output honoring `RUST_LOG` (defaulting to `info`).
/// Idempotent when called more than once in the same process.
pub fn init_json_tracing(service_name: &'static str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .try_init();
    tracing::debug!(
        service = service_name,
        "structured JSON tracing initialized"
    );
}

/// Returns a hardened `tonic` `Server` builder configured with HTTP/2 keepalives and per-RPC
/// tracing spans (no blanket timeout so long-running `StageUpdate`/`PullImage` RPCs obey
/// per-RPC `grpc-timeout` deadlines).
#[must_use]
pub fn grpc_server_builder(service_name: &'static str) -> Server {
    grpc_server_builder_with_timeout(service_name, None)
}

/// Returns a hardened `tonic` `Server` builder with HTTP/2 keepalives, per-RPC tracing spans,
/// and an optional blanket per-request timeout.
#[must_use]
pub fn grpc_server_builder_with_timeout(
    service_name: &'static str,
    timeout: Option<Duration>,
) -> Server {
    let mut builder = Server::builder()
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .trace_fn(move |req| {
            tracing::info_span!("grpc_rpc", service = service_name, path = %req.uri().path())
        });
    if let Some(limit) = timeout {
        builder = builder.timeout(limit);
    }
    builder
}

/// Accepted UDS stream carrying kernel-verified `PeerCredentials` as `tonic` `ConnectInfo`.
pub struct AuthenticatedUnixStream {
    stream: UnixStream,
    creds: PeerCredentials,
}

impl AsyncRead for AuthenticatedUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for AuthenticatedUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connected for AuthenticatedUnixStream {
    type ConnectInfo = PeerCredentials;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.creds.clone()
    }
}

/// Incoming UDS stream that enforces `PeerAuthPolicy` via `SO_PEERCRED` + `pidfd`-verified
/// cgroup v2 checks off the async reactor thread via `spawn_blocking`.
pub struct AuthenticatedUnixIncoming {
    rx: mpsc::Receiver<Result<AuthenticatedUnixStream, io::Error>>,
    accept_task: JoinHandle<()>,
}

fn is_resource_exhaustion_accept_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().map(Errno::from_raw_os_error),
        Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM)
    )
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    matches!(
        err.raw_os_error().map(Errno::from_raw_os_error),
        Some(
            Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM | Errno::PROTO | Errno::PERM
        )
    )
}

impl AuthenticatedUnixIncoming {
    /// Wraps `listener` with mandatory `SO_PEERCRED` `policy` enforcement.
    #[must_use]
    pub fn new(listener: UnixListener, policy: PeerAuthPolicy) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let lookup_cgroup = policy.requires_cgroup();
        let accept_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Err(err) if is_transient_accept_error(&err) => {
                        tracing::warn!(
                            error = %err,
                            "transient UDS accept error; continuing accept loop"
                        );
                        if is_resource_exhaustion_accept_error(&err) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        continue;
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                    Ok((stream, _addr)) => {
                        let Ok(peer_cred) = stream.peer_cred() else {
                            tracing::warn!("rejected UDS peer: failed reading SO_PEERCRED");
                            continue;
                        };
                        let uid = peer_cred.uid();
                        let gid = peer_cred.gid();
                        let pid = peer_cred.pid();
                        let cgroup_path = if lookup_cgroup {
                            match pid {
                                Some(raw_pid) => tokio::task::spawn_blocking(move || {
                                    read_verified_peer_cgroup(raw_pid, uid)
                                })
                                .await
                                .ok()
                                .flatten(),
                                None => None,
                            }
                        } else {
                            None
                        };
                        let creds = PeerCredentials {
                            uid,
                            gid,
                            pid,
                            cgroup_path,
                        };
                        if policy.authorize(&creds) {
                            if tx
                                .send(Ok(AuthenticatedUnixStream { stream, creds }))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else {
                            tracing::warn!(
                                uid = creds.uid,
                                gid = creds.gid,
                                pid = ?creds.pid,
                                cgroup = ?creds.cgroup_path,
                                "rejected unauthorized UDS peer"
                            );
                        }
                    }
                }
            }
        });
        Self { rx, accept_task }
    }
}

impl Drop for AuthenticatedUnixIncoming {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Stream for AuthenticatedUnixIncoming {
    type Item = Result<AuthenticatedUnixStream, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

/// Handle controlling a running System Cotis UDS gRPC server.
pub struct CotisServerHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl CotisServerHandle {
    /// Signals graceful shutdown and awaits server completion, propagating panics and transport errors.
    pub async fn shutdown(mut self) -> Result<(), CotisRuntimeError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await??;
        Ok(())
    }

    /// Awaits server termination without triggering shutdown, propagating panics and transport errors.
    pub async fn wait(self) -> Result<(), CotisRuntimeError> {
        self.join_handle.await??;
        Ok(())
    }
}

/// Serves a pre-configured `tonic` `Router` over `listener`, enforcing `SO_PEERCRED` `policy`
/// and a bounded graceful shutdown drain window (`DEFAULT_SHUTDOWN_DRAIN_TIMEOUT`).
pub fn serve_router_with_shutdown<F>(
    listener: UnixListener,
    policy: PeerAuthPolicy,
    router: Router,
    shutdown: F,
) -> CotisServerHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (drain_tx, drain_rx) = oneshot::channel::<()>();
    let incoming = AuthenticatedUnixIncoming::new(listener, policy);

    let join_handle = tokio::spawn(async move {
        let serve_fut = router.serve_with_incoming_shutdown(incoming, async move {
            tokio::select! {
                _ = shutdown => {}
                _ = shutdown_rx => {}
            }
            let _ = drain_tx.send(());
        });
        tokio::pin!(serve_fut);
        tokio::select! {
            res = &mut serve_fut => res,
            _ = async {
                let _ = drain_rx.await;
                tokio::time::sleep(DEFAULT_SHUTDOWN_DRAIN_TIMEOUT).await;
            } => {
                tracing::warn!(
                    timeout_secs = DEFAULT_SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
                    "shutdown drain window elapsed; exiting server task"
                );
                Ok(())
            }
        }
    });

    CotisServerHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Waits for either `SIGINT` (Ctrl-C) or `SIGTERM` from `ipisd`.
pub async fn shutdown_signal() {
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(error = %err, "failed to register SIGTERM handler; relying on SIGINT");
            None
        }
    };

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received SIGINT; shutting down System Cotis");
        }
        _ = async {
            match sigterm.as_mut() {
                Some(s) => {
                    let _ = s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => {
            tracing::info!("received SIGTERM; shutting down System Cotis");
        }
    }
}

fn reject_symlink_or_non_regular(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refused symlink or non-regular JSONL path '{}'",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Appends one serialized JSON line to `path` serialized by a sidecar `<path>.lock` `flock(2)`,
/// rotating to `<path>.1` before exceeding `max_bytes`, refusing symlinks on active/lock/backup
/// paths, opening with `O_NOFOLLOW | O_CLOEXEC`, and enforcing `0600` (or `0660` in group-writable
/// shared audit dirs).
pub fn append_bounded_jsonl(path: &Path, line: &str, max_bytes: u64) -> io::Result<()> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let backup = PathBuf::from(format!("{}.1", path.display()));
    reject_symlink_or_non_regular(path)?;
    reject_symlink_or_non_regular(&lock_path)?;
    reject_symlink_or_non_regular(&backup)?;

    let mut file_mode = 0o600u32;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        if let Ok(meta) = fs::symlink_metadata(parent)
            && (meta.mode() & 0o020) != 0
        {
            file_mode = 0o660;
        }
    }

    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(file_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    let lock_meta = lock_file.metadata()?;
    if !lock_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("lockfile '{}' is not a regular file", lock_path.display()),
        ));
    }
    if (lock_meta.mode() & 0o777) != file_mode {
        let _ = lock_file.set_permissions(Permissions::from_mode(file_mode));
    }
    flock(&lock_file, FlockOperation::LockExclusive).map_err(io::Error::from)?;

    let clean_line = line.replace(['\n', '\r'], " ");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(file_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("JSONL path '{}' is not a regular file", path.display()),
        ));
    }
    let current_len = meta.len();
    if current_len == 0 {
        let _ = file.set_permissions(Permissions::from_mode(file_mode));
    }
    let record_len = u64::try_from(clean_line.len().saturating_add(1)).unwrap_or(u64::MAX);
    if max_bytes > 0 && current_len > 0 && current_len.saturating_add(record_len) > max_bytes {
        drop(file);
        fs::rename(path, &backup)?;
        let mut rotated = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(file_mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let _ = rotated.set_permissions(Permissions::from_mode(file_mode));
        writeln!(rotated, "{clean_line}")?;
        rotated.flush()?;
        drop(lock_file);
        return Ok(());
    }

    writeln!(file, "{clean_line}")?;
    file.flush()?;
    drop(lock_file);
    Ok(())
}

/// Returns the current Unix epoch timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener as StdUnixListener;

    use hyper_util::rt::TokioIo;
    use tempfile::tempdir;
    use tonic::body::Body;
    use tonic::server::NamedService;
    use tonic::transport::Endpoint;
    use tower::{Service, service_fn};

    use super::*;

    #[derive(Clone)]
    struct DummyGrpcService;

    impl NamedService for DummyGrpcService {
        const NAME: &'static str = "ibitus.test.DummyService";
    }

    impl Service<tonic::codegen::http::Request<Body>> for DummyGrpcService {
        type Response = tonic::codegen::http::Response<Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: tonic::codegen::http::Request<Body>) -> Self::Future {
            Box::pin(async { Ok(tonic::codegen::http::Response::new(Body::empty())) })
        }
    }

    #[test]
    fn parses_socket_modes_and_enforces_exact_cgroup_v2_policy() {
        assert_eq!(parse_socket_mode("0600").unwrap(), (0o600, 0o700));
        assert_eq!(parse_socket_mode("600").unwrap(), (0o600, 0o700));
        assert_eq!(parse_socket_mode("0660").unwrap(), (0o660, 0o750));
        assert_eq!(parse_socket_mode("660").unwrap(), (0o660, 0o750));
        assert!(matches!(
            parse_socket_mode("0775"),
            Err(CotisRuntimeError::InvalidSocketMode(_))
        ));
        assert!(matches!(
            parse_socket_mode("0644"),
            Err(CotisRuntimeError::InvalidSocketMode(_))
        ));

        // Exact/hierarchical cgroup v2 matching blocks substring spoofing and empty patterns.
        assert!(cgroup_path_matches("/system/oquenad", "/system/oquenad"));
        assert!(cgroup_path_matches(
            "/system/oquenad/sub",
            "/system/oquenad"
        ));
        assert!(!cgroup_path_matches(
            "/workloads/system/oquenad",
            "/system/oquenad"
        ));
        assert!(!cgroup_path_matches(
            "/system/oquenad-evil",
            "/system/oquenad"
        ));
        assert!(!cgroup_path_matches("/system/oquenad", ""));
        assert!(!cgroup_path_matches("", "/system/oquenad"));
        assert!(!cgroup_path_matches("system/oquenad", "/system/oquenad"));
        assert!(!cgroup_path_matches("/system/../evil", "/system"));
        assert!(cgroup_path_matches("/", "/"));
        assert!(!cgroup_path_matches("/system/oquenad", "/"));

        let dir = tempdir().unwrap();
        let proc_pid_dir = dir.path().join("42");
        fs::create_dir_all(&proc_pid_dir).unwrap();
        fs::write(
            proc_pid_dir.join("cgroup"),
            "0::/system/oquenad\n1:name=systemd:/\n",
        )
        .unwrap();
        fs::write(
            proc_pid_dir.join("status"),
            "Name:\toquenad\nUid:\t1000\t1001\t1001\t1001\n",
        )
        .unwrap();
        assert_eq!(
            read_pid_cgroup_from(dir.path(), 42).as_deref(),
            Some("/system/oquenad")
        );
        assert_eq!(read_pid_euid_from(dir.path(), 42), Some(1001));
        // Legacy cgroup v1 lines must fail closed (None).
        fs::write(proc_pid_dir.join("cgroup"), "1:blkio:/system/legacy\n").unwrap();
        assert_eq!(read_pid_cgroup_from(dir.path(), 42), None);
        assert_eq!(read_pid_cgroup_from(dir.path(), 999_999), None);

        let deny_all = PeerAuthPolicy::allow_uids(Vec::new());
        let sample = PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: Some(42),
            cgroup_path: Some("/system/oquenad".to_owned()),
        };
        assert!(!deny_all.authorize(&sample));

        let uid_only = PeerAuthPolicy::from_allowed_or_current(&[1000]);
        assert!(!uid_only.requires_cgroup());
        assert!(uid_only.authorize(&sample));
        assert!(!uid_only.authorize(&PeerCredentials {
            uid: 1001,
            ..sample.clone()
        }));

        let with_cg = uid_only.with_cgroup_allowlist(vec!["/system/oquenad".to_owned()]);
        assert!(with_cg.requires_cgroup());
        assert!(with_cg.authorize(&sample));
        assert!(!with_cg.authorize(&PeerCredentials {
            cgroup_path: Some("/workloads/system/oquenad".to_owned()),
            ..sample.clone()
        }));
        assert!(!with_cg.authorize(&PeerCredentials {
            cgroup_path: Some("/system/oquenad-evil".to_owned()),
            ..sample.clone()
        }));
        assert!(!with_cg.authorize(&PeerCredentials {
            cgroup_path: None,
            ..sample
        }));

        let cur = PeerAuthPolicy::from_allowed_or_current(&[]);
        assert!(cur.authorize(&PeerCredentials {
            uid: geteuid().as_raw(),
            gid: 0,
            pid: None,
            cgroup_path: None,
        }));
        assert!(now_unix_ms() > 1_700_000_000_000);

        init_json_tracing("test-rt");
        init_json_tracing("test-rt");
    }

    #[tokio::test]
    async fn bind_secure_uds_enforces_modes_preserves_sgid_and_peercred_blocks_unauthorized() {
        let dir = tempdir().unwrap();
        assert!(matches!(
            bind_secure_uds(Path::new(""), 0o600, 0o700),
            Err(CotisRuntimeError::InvalidSocketPath(_))
        ));

        let sock_dir = dir.path().join("run_ibitus");
        let sock_path = sock_dir.join("test.sock");

        // Symlink parent dir must fail closed.
        let real_parent = dir.path().join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = dir.path().join("sym_parent");
        symlink(&real_parent, &sym_parent).unwrap();
        assert!(matches!(
            bind_secure_uds(&sym_parent.join("a.sock"), 0o600, 0o700),
            Err(CotisRuntimeError::RefusedSymlink(_))
        ));

        // Regular file at target path must fail closed.
        fs::create_dir_all(&sock_dir).unwrap();
        fs::write(&sock_path, b"not-a-socket").unwrap();
        assert!(matches!(
            bind_secure_uds(&sock_path, 0o600, 0o700),
            Err(CotisRuntimeError::InvalidSocketPath(_))
        ));
        fs::remove_file(&sock_path).unwrap();

        // Dangling symlink at target path must fail closed.
        symlink(dir.path().join("victim"), &sock_path).unwrap();
        assert!(matches!(
            bind_secure_uds(&sock_path, 0o600, 0o700),
            Err(CotisRuntimeError::RefusedSymlink(_))
        ));
        fs::remove_file(&sock_path).unwrap();

        // Preserve SGID bit (0o2000) on owned parent directory.
        let sgid_dir = dir.path().join("sgid_dir");
        fs::create_dir_all(&sgid_dir).unwrap();
        fs::set_permissions(&sgid_dir, Permissions::from_mode(0o2750)).unwrap();
        let sgid_sock = sgid_dir.join("svc.sock");
        let sgid_listener = bind_secure_uds(&sgid_sock, 0o660, 0o750).unwrap();
        assert_eq!(
            fs::metadata(&sgid_dir).unwrap().permissions().mode() & 0o7777,
            0o2750
        );
        assert_eq!(
            fs::metadata(&sgid_sock).unwrap().permissions().mode() & 0o777,
            0o660
        );
        drop(sgid_listener);

        // Fresh non-existent socket path binds cleanly via temp-bind + rename.
        let fresh_sock = sock_dir.join("fresh.sock");
        let fresh_listener = bind_secure_uds(&fresh_sock, 0o600, 0o700).unwrap();
        drop(fresh_listener);
        let _ = fs::remove_file(&fresh_sock);

        // Overlong socket filename (> NAME_MAX) returns non-NotFound I/O error.
        let overlong_sock = sock_dir.join("a".repeat(300));
        assert!(matches!(
            bind_secure_uds(&overlong_sock, 0o600, 0o700),
            Err(CotisRuntimeError::Io(_))
        ));

        // Pre-existing stale socket is cleanly replaced with 0600 / 0700.
        let stale = StdUnixListener::bind(&sock_path).unwrap();
        drop(stale);
        let listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let parent_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        // Unauthorized SO_PEERCRED policy must reject connection before gRPC.
        let deny_router = grpc_server_builder("test").add_service(DummyGrpcService);
        let deny_handle = serve_router_with_shutdown(
            listener,
            PeerAuthPolicy::allow_uids(vec![u32::MAX - 1]),
            deny_router,
            std::future::pending(),
        );
        let connect_res = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn({
                let p = sock_path.clone();
                move |_| {
                    let p = p.clone();
                    async move {
                        let stream = UnixStream::connect(&p).await?;
                        Ok::<_, io::Error>(TokioIo::new(stream))
                    }
                }
            }))
            .await;
        if let Ok(mut client) = connect_res {
            let req = tonic::codegen::http::Request::new(Body::empty());
            if std::future::poll_fn(|cx| client.poll_ready(cx))
                .await
                .is_ok()
            {
                assert!(client.call(req).await.is_err());
            }
        }
        deny_handle.shutdown().await.unwrap();

        // Authorized current UID connects and completes HTTP/2 request cleanly.
        let allow_listener = bind_secure_uds(&sock_path, 0o660, 0o750).unwrap();
        assert_eq!(
            fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let allow_router = grpc_server_builder("test").add_service(DummyGrpcService);
        let allow_handle = serve_router_with_shutdown(
            allow_listener,
            PeerAuthPolicy::allow_current_uid(),
            allow_router,
            std::future::pending(),
        );
        let mut ch = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn({
                let p = sock_path.clone();
                move |_| {
                    let p = p.clone();
                    async move {
                        let stream = UnixStream::connect(&p).await?;
                        Ok::<_, io::Error>(TokioIo::new(stream))
                    }
                }
            }))
            .await
            .unwrap();
        std::future::poll_fn(|cx| ch.poll_ready(cx)).await.unwrap();
        let resp = ch
            .call(
                tonic::codegen::http::Request::builder()
                    .uri("/ibitus.test.DummyService/Ping")
                    .method("POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        allow_handle.shutdown().await.unwrap();

        // Live cgroup v2 allowlist check exercises read_verified_peer_cgroup() over SO_PEERCRED + pidfd.
        let my_cgroup = read_pid_cgroup(i32::try_from(std::process::id()).unwrap()).unwrap();
        let cg_deny_listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let cg_deny_handle = serve_router_with_shutdown(
            cg_deny_listener,
            PeerAuthPolicy::allow_current_uid()
                .with_cgroup_allowlist(vec!["/nonexistent-ibitus-cgroup-xyz".to_owned()]),
            grpc_server_builder("test").add_service(DummyGrpcService),
            std::future::pending(),
        );
        if let Ok(mut ch) = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn({
                let p = sock_path.clone();
                move |_| {
                    let p = p.clone();
                    async move {
                        let stream = UnixStream::connect(&p).await?;
                        Ok::<_, io::Error>(TokioIo::new(stream))
                    }
                }
            }))
            .await
            && std::future::poll_fn(|cx| ch.poll_ready(cx)).await.is_ok()
        {
            assert!(
                ch.call(tonic::codegen::http::Request::new(Body::empty()))
                    .await
                    .is_err()
            );
        }
        cg_deny_handle.shutdown().await.unwrap();

        let cg_allow_listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let cg_allow_handle = serve_router_with_shutdown(
            cg_allow_listener,
            PeerAuthPolicy::allow_current_uid().with_cgroup_allowlist(vec![my_cgroup]),
            grpc_server_builder("test").add_service(DummyGrpcService),
            std::future::pending(),
        );
        let mut ch = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn({
                let p = sock_path.clone();
                move |_| {
                    let p = p.clone();
                    async move {
                        let stream = UnixStream::connect(&p).await?;
                        Ok::<_, io::Error>(TokioIo::new(stream))
                    }
                }
            }))
            .await
            .unwrap();
        std::future::poll_fn(|cx| ch.poll_ready(cx)).await.unwrap();
        let resp = ch
            .call(
                tonic::codegen::http::Request::builder()
                    .uri("/ibitus.test.DummyService/Ping")
                    .method("POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        cg_allow_handle.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn server_handle_propagates_join_error_and_hardens_bounded_jsonl() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_stream::StreamExt;

        let panicked: JoinHandle<Result<(), tonic::transport::Error>> =
            tokio::spawn(async { panic!("simulated server panic") });
        let handle = CotisServerHandle {
            shutdown_tx: None,
            join_handle: panicked,
        };
        assert!(matches!(
            handle.wait().await,
            Err(CotisRuntimeError::Join(_))
        ));

        let panicked2: JoinHandle<Result<(), tonic::transport::Error>> =
            tokio::spawn(async { panic!("simulated shutdown panic") });
        let handle2 = CotisServerHandle {
            shutdown_tx: None,
            join_handle: panicked2,
        };
        assert!(matches!(
            handle2.shutdown().await,
            Err(CotisRuntimeError::Join(_))
        ));

        let dir = tempdir().unwrap();
        let raw_sock = dir.path().join("raw.sock");
        let listener = bind_secure_uds(&raw_sock, 0o600, 0o700).unwrap();
        let mut incoming =
            AuthenticatedUnixIncoming::new(listener, PeerAuthPolicy::allow_current_uid());
        let mut client = UnixStream::connect(&raw_sock).await.unwrap();
        let mut accepted = incoming.next().await.unwrap().unwrap();
        assert_eq!(accepted.connect_info().uid, geteuid().as_raw());
        accepted.write_all(b"ping").await.unwrap();
        accepted.flush().await.unwrap();
        accepted.shutdown().await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"ping");

        // Verify PeerAuthPolicy::requires_cgroup() and transient accept error classification.
        let uid_only = PeerAuthPolicy::allow_current_uid();
        assert!(!uid_only.requires_cgroup());
        assert!(
            PeerAuthPolicy::allow_current_uid()
                .with_peer_cgroup_lookup(true)
                .requires_cgroup()
        );
        assert!(
            PeerAuthPolicy::allow_current_uid()
                .with_cgroup_allowlist(vec!["/system/oquenad".to_owned()])
                .requires_cgroup()
        );
        assert!(is_transient_accept_error(&io::Error::from(
            io::ErrorKind::ConnectionAborted
        )));
        assert!(is_transient_accept_error(&io::Error::from(
            io::ErrorKind::Interrupted
        )));
        assert!(is_transient_accept_error(&io::Error::from_raw_os_error(
            Errno::MFILE.raw_os_error()
        )));
        assert!(is_transient_accept_error(&io::Error::from_raw_os_error(
            Errno::NOBUFS.raw_os_error()
        )));
        assert!(is_resource_exhaustion_accept_error(
            &io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())
        ));
        assert!(!is_resource_exhaustion_accept_error(&io::Error::from(
            io::ErrorKind::ConnectionAborted
        )));
        assert!(!is_transient_accept_error(&io::Error::from_raw_os_error(
            Errno::BADF.raw_os_error()
        )));
        assert!(!is_transient_accept_error(&io::Error::from_raw_os_error(
            Errno::INVAL.raw_os_error()
        )));

        // Private parent dir -> 0600 JSONL + sidecar lockfile + rotation.
        let priv_dir = dir.path().join("priv");
        fs::create_dir_all(&priv_dir).unwrap();
        fs::set_permissions(&priv_dir, Permissions::from_mode(0o700)).unwrap();
        let log_path = priv_dir.join("audit.jsonl");
        let rec1 = r#"{"seq":1,"event":"denied"}"#;
        let rec2 = r#"{"seq":2,"event":"denied-again"}"#;
        append_bounded_jsonl(&log_path, rec1, 40).unwrap();
        assert_eq!(
            fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(priv_dir.join("audit.jsonl.lock").exists());
        append_bounded_jsonl(&log_path, rec2, 40).unwrap();
        let active = fs::read_to_string(&log_path).unwrap();
        let backup = fs::read_to_string(priv_dir.join("audit.jsonl.1")).unwrap();
        assert_eq!(active.trim(), rec2);
        assert_eq!(backup.trim(), rec1);
        assert!(active.len() <= 40);

        // Shared group-writable parent dir -> 0660 JSONL + sidecar lockfile (even under restrictive umask).
        let shared_dir = dir.path().join("shared");
        fs::create_dir_all(&shared_dir).unwrap();
        fs::set_permissions(&shared_dir, Permissions::from_mode(0o2770)).unwrap();
        let shared_log = shared_dir.join("events.jsonl");
        let shared_lock = shared_dir.join("events.jsonl.lock");
        append_bounded_jsonl(&shared_log, rec1, 1024).unwrap();
        assert_eq!(
            fs::metadata(&shared_log).unwrap().permissions().mode() & 0o777,
            0o660
        );
        assert_eq!(
            fs::metadata(&shared_lock).unwrap().permissions().mode() & 0o777,
            0o660
        );
        // Simulate restrictive umask-created lockfile and confirm append restores 0660.
        fs::set_permissions(&shared_lock, Permissions::from_mode(0o640)).unwrap();
        append_bounded_jsonl(&shared_log, rec2, 1024).unwrap();
        assert_eq!(
            fs::metadata(&shared_lock).unwrap().permissions().mode() & 0o777,
            0o660
        );

        // Reject symlinks on active path, sidecar lockfile, and rotation backup.
        let sym_log = dir.path().join("sym-audit.jsonl");
        symlink(&log_path, &sym_log).unwrap();
        assert!(append_bounded_jsonl(&sym_log, rec1, 1024).is_err());

        let lock_sym_target = dir.path().join("lock-sym.jsonl");
        symlink(&log_path, dir.path().join("lock-sym.jsonl.lock")).unwrap();
        assert!(append_bounded_jsonl(&lock_sym_target, rec1, 1024).is_err());

        let bak_sym_target = dir.path().join("bak-sym.jsonl");
        symlink(&log_path, dir.path().join("bak-sym.jsonl.1")).unwrap();
        assert!(append_bounded_jsonl(&bak_sym_target, rec1, 1024).is_err());
    }
}
