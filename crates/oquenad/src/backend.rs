// SPDX-License-Identifier: Apache-2.0
//! UDS backend endpoint registry and pooled `tonic` UDS transport channels for `oquenad`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::Status;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

/// Optional UDS paths and host power/audit paths wired into `oquenad`.
#[derive(Debug, Clone, Default)]
pub struct BackendEndpoints {
    /// `pisasud` UDS socket path.
    pub pisasud: Option<PathBuf>,
    /// `pisand` UDS socket path.
    pub pisand: Option<PathBuf>,
    /// `arond` UDS socket path.
    pub arond: Option<PathBuf>,
    /// `ocad` UDS socket path.
    pub ocad: Option<PathBuf>,
    /// `maiand` UDS socket path.
    pub maiand: Option<PathBuf>,
    /// JSONL audit event file shared with `maiand::StreamLsmEvents`.
    pub audit_log: Option<PathBuf>,
    /// Control file watched by PID 1 (`ipisd`) for controlled reboot/poweroff.
    pub power_request_path: PathBuf,
    /// Optional privileged reset delegation path monitored by PID 1 (`ipisd`).
    pub reset_request_path: Option<PathBuf>,
    /// When `true`, `NodeService::{Reboot,Shutdown}` writes to `power_request_path`.
    pub allow_host_reboot: bool,
}

impl BackendEndpoints {
    /// Returns the default powerless endpoint table for offline tests.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            power_request_path: PathBuf::from("/run/ibitus/power.request"),
            ..Self::default()
        }
    }
}

/// Default per-RPC timeout for fast unary backend calls.
pub const FAST_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Extended per-RPC timeout for long-running storage/OTA unary RPCs (`StageUpdate`, `PullImage`, `PruneImages`).
pub const LONG_RPC_TIMEOUT: Duration = Duration::from_secs(600);

/// Wraps a unary backend payload with an explicit per-RPC deadline.
#[must_use]
pub fn with_rpc_timeout<T>(payload: T, timeout: Duration) -> tonic::Request<T> {
    let mut req = tonic::Request::new(payload);
    req.set_timeout(timeout);
    req
}

/// Thread-safe lazy HTTP/2 UDS channel cache preventing per-RPC `Endpoint` churn.
#[derive(Debug, Default)]
pub struct BackendPool {
    channels: Mutex<HashMap<PathBuf, Channel>>,
}

impl BackendPool {
    /// Creates an empty [`BackendPool`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a pooled lazy UDS `Channel` with bounded connect/RPC/keepalive timeouts for `uds`.
    pub fn channel(&self, uds: &Option<PathBuf>, name: &str) -> Result<Channel, Status> {
        let path = uds
            .as_ref()
            .ok_or_else(|| Status::unavailable(format!("{name} backend UDS is not configured")))?
            .clone();

        let mut guard = self.channels.lock().map_err(|err| {
            tracing::error!(backend = %name, error = %err, "backend channel pool lock poisoned");
            Status::internal("backend channel pool unavailable")
        })?;
        if let Some(ch) = guard.get(&path) {
            return Ok(ch.clone());
        }

        let endpoint_path = path.clone();
        let ch = Endpoint::from_shared("http://localhost")
            .map_err(|err| {
                tracing::error!(backend = %name, error = %err, "failed to construct backend endpoint");
                Status::internal("failed to initialize backend channel")
            })?
            .connect_timeout(Duration::from_secs(3))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .connect_with_connector_lazy(service_fn(move |_| {
                let p = endpoint_path.clone();
                async move {
                    let stream = UnixStream::connect(&p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(stream))
                }
            }));
        guard.insert(path, ch.clone());
        Ok(ch)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;
    use tonic::Code;

    use super::*;

    #[test]
    fn empty_endpoints_disable_host_reboot_and_unconfigured_channel_fails_unavailable() {
        let endpoints = BackendEndpoints::empty();
        assert!(!endpoints.allow_host_reboot);
        assert_eq!(
            endpoints.power_request_path,
            PathBuf::from("/run/ibitus/power.request")
        );
        assert!(endpoints.arond.is_none());

        let pool = BackendPool::new();
        let err = pool.channel(&None, "arond").unwrap_err();
        assert_eq!(err.code(), Code::Unavailable);
        assert!(err.message().contains("arond"));
    }

    #[tokio::test]
    async fn pool_caches_channels_per_path_and_connects_over_uds() {
        let dir = tempdir().unwrap();
        let sock_a = dir.path().join("a.sock");
        let sock_b = dir.path().join("b.sock");

        let listener = UnixListener::bind(&sock_a).unwrap();
        let accept_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"HTTP/2").await;
        });

        let pool = BackendPool::new();
        let _ch_a1 = pool.channel(&Some(sock_a.clone()), "svc-a").unwrap();
        let _ch_a2 = pool.channel(&Some(sock_a.clone()), "svc-a").unwrap();
        let _ch_b = pool.channel(&Some(sock_b), "svc-b").unwrap();

        assert_eq!(pool.channels.lock().unwrap().len(), 2);

        // Exercise the connector closure against a live UnixListener.
        let mut client = quatiara::v0::node_service_client::NodeServiceClient::new(_ch_a1.clone());
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            client.get_node_info(quatiara::v0::GetNodeInfoRequest {}),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_millis(200), accept_task).await;
    }
}
