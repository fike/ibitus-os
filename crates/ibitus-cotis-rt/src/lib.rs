// SPDX-License-Identifier: Apache-2.0
//! Shared System Cotis runtime helpers (`#![forbid(unsafe_code)]`).
//!
//! Unifies secure UDS binding (`0700`/`0750` parent dirs, `0600`/`0660` sockets, symlink
//! rejection), kernel `SO_PEERCRED` peer UID/cgroup authorization, graceful `SIGTERM` + `SIGINT`
//! shutdown, `JoinError` propagation, and `now_unix_ms` across backend System Cotes.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions, Permissions};
use std::future::Future;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, flock};
use rustix::process::geteuid;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::Stream;
use tonic::transport::server::{Connected, Router};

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
    /// Peer cgroup v2 path read from `/proc/<pid>/cgroup` if available.
    pub cgroup_path: Option<String>,
}

/// Fail-closed authorization policy enforced on accepted UDS peer connections via `SO_PEERCRED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    allowed_uids: Vec<u32>,
    allowed_cgroup_substrings: Vec<String>,
}

impl PeerAuthPolicy {
    /// Authorizes only connections originating from this process's current effective UID.
    #[must_use]
    pub fn allow_current_uid() -> Self {
        Self {
            allowed_uids: vec![geteuid().as_raw()],
            allowed_cgroup_substrings: Vec::new(),
        }
    }

    /// Authorizes only connections whose `SO_PEERCRED` UID appears in `uids` (empty denies all).
    #[must_use]
    pub fn allow_uids(uids: Vec<u32>) -> Self {
        Self {
            allowed_uids: uids,
            allowed_cgroup_substrings: Vec::new(),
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

    /// Restricts connections further so the peer's cgroup v2 path must match at least one pattern.
    #[must_use]
    pub fn with_cgroup_allowlist(mut self, patterns: Vec<String>) -> Self {
        self.allowed_cgroup_substrings = patterns;
        self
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
                .any(|pat| cg.contains(pat.as_str()))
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

/// Reads the cgroup v2 path for `pid` under `/proc`.
#[must_use]
pub fn read_pid_cgroup(pid: i32) -> Option<String> {
    read_pid_cgroup_from(Path::new("/proc"), pid)
}

/// Reads the cgroup v2 path for `pid` under a custom `proc_root` (testable without `/proc`).
#[must_use]
pub fn read_pid_cgroup_from(proc_root: &Path, pid: i32) -> Option<String> {
    let raw = fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).ok()?;
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            return Some(path.trim().to_owned());
        }
    }
    raw.lines()
        .find_map(|line| line.splitn(3, ':').nth(2).map(|p| p.trim().to_owned()))
}

/// Binds a Unix Domain Socket with hardened parent (`0700`/`0750`) and socket (`0600`/`0660`) modes,
/// rejecting symlinks and non-socket files before unlinking/binding.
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

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, Permissions::from_mode(parent_mode))?;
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
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CotisRuntimeError::Io(err)),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(socket_mode))?;
    Ok(listener)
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

/// Incoming UDS stream that enforces `PeerAuthPolicy` via kernel `SO_PEERCRED` before accepting.
pub struct AuthenticatedUnixIncoming {
    listener: UnixListener,
    policy: PeerAuthPolicy,
}

impl AuthenticatedUnixIncoming {
    /// Wraps `listener` with mandatory `SO_PEERCRED` `policy` enforcement.
    #[must_use]
    pub fn new(listener: UnixListener, policy: PeerAuthPolicy) -> Self {
        Self { listener, policy }
    }
}

impl Stream for AuthenticatedUnixIncoming {
    type Item = Result<AuthenticatedUnixStream, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.listener.poll_accept(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(Ok((stream, _addr))) => {
                    let Ok(peer_cred) = stream.peer_cred() else {
                        tracing::warn!("rejected UDS peer: failed reading SO_PEERCRED");
                        continue;
                    };
                    let pid = peer_cred.pid();
                    let creds = PeerCredentials {
                        uid: peer_cred.uid(),
                        gid: peer_cred.gid(),
                        pid,
                        cgroup_path: pid.and_then(read_pid_cgroup),
                    };
                    if self.policy.authorize(&creds) {
                        return Poll::Ready(Some(Ok(AuthenticatedUnixStream { stream, creds })));
                    }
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
/// and graceful shutdown on `shutdown`.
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
    let incoming = AuthenticatedUnixIncoming::new(listener, policy);

    let join_handle = tokio::spawn(async move {
        router
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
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

/// Default maximum audit JSONL file size before rotation to `<path>.1` (4 MiB).
pub const DEFAULT_AUDIT_LOG_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Appends one serialized JSON line to `path` under an exclusive `flock(2)`, rotating to
/// `<path>.1` before exceeding `max_bytes`, and refusing symlinks or non-regular files.
pub fn append_bounded_jsonl(path: &Path, line: &str, max_bytes: u64) -> io::Result<()> {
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
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let clean_line = line.replace(['\n', '\r'], " ");
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    flock(&file, FlockOperation::LockExclusive).map_err(io::Error::from)?;

    let current_len = file.metadata()?.len();
    let record_len = u64::try_from(clean_line.len().saturating_add(1)).unwrap_or(u64::MAX);
    if max_bytes > 0 && current_len > 0 && current_len.saturating_add(record_len) > max_bytes {
        let backup = PathBuf::from(format!("{}.1", path.display()));
        let _ = fs::rename(path, &backup);
        let mut rotated = OpenOptions::new().create(true).append(true).open(path)?;
        flock(&rotated, FlockOperation::LockExclusive).map_err(io::Error::from)?;
        writeln!(rotated, "{clean_line}")?;
        rotated.flush()?;
        drop(file);
        return Ok(());
    }

    writeln!(file, "{clean_line}")?;
    file.flush()?;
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
    use tonic::transport::{Endpoint, Server};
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
    fn parses_socket_modes_and_enforces_peer_policy_and_proc_cgroup() {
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

        let dir = tempdir().unwrap();
        let proc_pid_dir = dir.path().join("42");
        fs::create_dir_all(&proc_pid_dir).unwrap();
        fs::write(
            proc_pid_dir.join("cgroup"),
            "0::/system/oquenad\n1:name=systemd:/\n",
        )
        .unwrap();
        assert_eq!(
            read_pid_cgroup_from(dir.path(), 42).as_deref(),
            Some("/system/oquenad")
        );
        fs::write(proc_pid_dir.join("cgroup"), "1:blkio:/system/legacy\n").unwrap();
        assert_eq!(
            read_pid_cgroup_from(dir.path(), 42).as_deref(),
            Some("/system/legacy")
        );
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
        assert!(uid_only.authorize(&sample));
        assert!(!uid_only.authorize(&PeerCredentials {
            uid: 1001,
            ..sample.clone()
        }));

        let with_cg = uid_only.with_cgroup_allowlist(vec!["/system/oquenad".to_owned()]);
        assert!(with_cg.authorize(&sample));
        assert!(!with_cg.authorize(&PeerCredentials {
            cgroup_path: Some("/workloads/evil".to_owned()),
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
    }

    #[tokio::test]
    async fn bind_secure_uds_enforces_modes_rejects_symlinks_and_peercred_blocks_unauthorized() {
        let dir = tempdir().unwrap();
        assert!(matches!(
            bind_secure_uds(Path::new(""), 0o600, 0o700),
            Err(CotisRuntimeError::InvalidSocketPath(_))
        ));

        let sock_dir = dir.path().join("run_ibitus");
        let sock_path = sock_dir.join("test.sock");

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

        // Fresh non-existent socket path exercises the NotFound arm and binds cleanly.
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

        // Pre-existing stale socket is cleanly unlinked and re-bound with 0600 / 0700.
        let stale = StdUnixListener::bind(&sock_path).unwrap();
        drop(stale);
        let listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let parent_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        // Unauthorized SO_PEERCRED policy (requiring different UID) must reject connection before gRPC.
        let deny_router = Server::builder().add_service(DummyGrpcService);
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
        if let Ok(ch) = connect_res {
            let mut client = ch;
            let req = tonic::codegen::http::Request::new(Body::empty());
            let ready = std::future::poll_fn(|cx| client.poll_ready(cx)).await;
            if ready.is_ok() {
                let resp = client.call(req).await;
                assert!(
                    resp.is_err(),
                    "unauthorized UDS peer must not complete HTTP/2 RPC"
                );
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
        let allow_router = Server::builder().add_service(DummyGrpcService);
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

        // Live cgroup v2 allowlist check exercises read_pid_cgroup() over SO_PEERCRED.
        let my_cgroup = fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|raw| {
                raw.lines()
                    .find_map(|l| l.strip_prefix("0::"))
                    .map(|p| p.trim().to_owned())
            })
            .unwrap_or_else(|| "/".to_owned());
        let cg_deny_listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let cg_deny_handle = serve_router_with_shutdown(
            cg_deny_listener,
            PeerAuthPolicy::allow_current_uid()
                .with_cgroup_allowlist(vec!["/nonexistent-ibitus-cgroup-xyz".to_owned()]),
            Server::builder().add_service(DummyGrpcService),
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
            let req = tonic::codegen::http::Request::new(Body::empty());
            assert!(ch.call(req).await.is_err());
        }
        cg_deny_handle.shutdown().await.unwrap();

        let cg_allow_listener = bind_secure_uds(&sock_path, 0o600, 0o700).unwrap();
        let cg_allow_handle = serve_router_with_shutdown(
            cg_allow_listener,
            PeerAuthPolicy::allow_current_uid().with_cgroup_allowlist(vec![my_cgroup]),
            Server::builder().add_service(DummyGrpcService),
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
    async fn server_handle_propagates_join_error_and_wait() {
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

        // Bounded JSONL logger rotates to `<path>.1`, bounds active size, and refuses symlinks.
        let log_path = dir.path().join("nested/audit.jsonl");
        let rec1 = r#"{"seq":1,"event":"denied"}"#;
        let rec2 = r#"{"seq":2,"event":"denied-again"}"#;
        append_bounded_jsonl(&log_path, rec1, 40).unwrap();
        append_bounded_jsonl(&log_path, rec2, 40).unwrap();
        let active = fs::read_to_string(&log_path).unwrap();
        let backup = fs::read_to_string(dir.path().join("nested/audit.jsonl.1")).unwrap();
        assert_eq!(active.trim(), rec2);
        assert_eq!(backup.trim(), rec1);
        assert!(active.len() <= 40);

        let sym_log = dir.path().join("sym-audit.jsonl");
        symlink(&log_path, &sym_log).unwrap();
        assert!(append_bounded_jsonl(&sym_log, rec1, 1024).is_err());
    }
}
