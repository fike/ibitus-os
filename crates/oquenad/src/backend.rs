// SPDX-License-Identifier: Apache-2.0
//! UDS backend endpoint registry and `tonic` UDS transport connector for `oquenad`.

use std::path::PathBuf;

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

/// Connects a `tonic::transport::Channel` to a sibling System Cotis Unix Domain Socket.
pub async fn connect_uds_channel(uds: &Option<PathBuf>, name: &str) -> Result<Channel, Status> {
    let path = uds
        .as_ref()
        .ok_or_else(|| Status::unavailable(format!("{name} backend UDS is not configured")))?
        .clone();

    Endpoint::from_shared("http://localhost")
        .map_err(|e| Status::internal(e.to_string()))?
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
