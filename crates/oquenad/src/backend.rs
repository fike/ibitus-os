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

    /// Returns a pooled lazy UDS `Channel` with bounded connect/RPC timeouts for `uds`.
    pub fn channel(&self, uds: &Option<PathBuf>, name: &str) -> Result<Channel, Status> {
        let path = uds
            .as_ref()
            .ok_or_else(|| Status::unavailable(format!("{name} backend UDS is not configured")))?
            .clone();

        let mut guard = self
            .channels
            .lock()
            .map_err(|_| Status::internal("backend channel pool lock poisoned"))?;
        if let Some(ch) = guard.get(&path) {
            return Ok(ch.clone());
        }

        let endpoint_path = path.clone();
        let ch = Endpoint::from_shared("http://localhost")
            .map_err(|e| Status::internal(e.to_string()))?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(30))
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

/// Connects a `tonic::transport::Channel` to a sibling System Cotis Unix Domain Socket.
pub async fn connect_uds_channel(uds: &Option<PathBuf>, name: &str) -> Result<Channel, Status> {
    let path = uds
        .as_ref()
        .ok_or_else(|| Status::unavailable(format!("{name} backend UDS is not configured")))?
        .clone();

    Endpoint::from_shared("http://localhost")
        .map_err(|e| Status::internal(e.to_string()))?
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(30))
        .connect_with_connector(service_fn(move |_| {
            let p = path.clone();
            async move {
                let stream = UnixStream::connect(&p).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| Status::unavailable(format!("failed connecting to {name} backend: {e}")))
}
