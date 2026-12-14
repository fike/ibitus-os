// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `maiand`.

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use quatiara::v0::inspect_service_server::InspectServiceServer;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::service::{MaiandConfig, MaiandServiceImpl};

/// Command-line flags for the `maiand` observability System Cotis.
#[derive(Debug, Parser)]
#[command(name = "maiand", about = "IbitusOS zero-SSH observability daemon")]
pub struct MaiandArgs {
    /// Unix Domain Socket path exposed to `oquenad`.
    #[arg(long, default_value = "/run/ibitus/maiand.sock")]
    pub uds: PathBuf,

    /// Audit JSONL log path shared with `oquenad` and `ocad`.
    #[arg(long, default_value = "/run/ibitus/audit-events.jsonl")]
    pub audit_log: PathBuf,

    /// Kernel ring buffer path (`/dev/kmsg`).
    #[arg(long, default_value = "/dev/kmsg")]
    pub kmsg_path: PathBuf,
}

/// Handle controlling a background `maiand` UDS server.
pub struct MaiandHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl MaiandHandle {
    /// Signals graceful server shutdown and awaits completion.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Starts `InspectService` over `listener` until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    cfg: Arc<MaiandConfig>,
    shutdown: F,
) -> MaiandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = MaiandServiceImpl::new(cfg);
    let incoming = UnixListenerStream::new(listener);

    let join_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(InspectServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
    });

    MaiandHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Starts `maiand` UDS listener until Ctrl-C shutdown.
pub async fn run_cli(args: MaiandArgs) -> Result<(), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds must not be empty".to_owned());
    }

    let cfg = Arc::new(MaiandConfig {
        audit_log_path: args.audit_log,
        kmsg_path: args.kmsg_path,
        ..MaiandConfig::default()
    });

    if args.uds.exists() {
        let _ = fs::remove_file(&args.uds);
    }
    if let Some(parent) = args.uds.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let listener = UnixListener::bind(&args.uds).map_err(|e| e.to_string())?;
    let handle = serve_uds_with_shutdown(listener, cfg, async {
        let _ = tokio::signal::ctrl_c().await;
    });
    println!("maiand: ready (uds={})", args.uds.display());
    handle
        .join_handle
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn parses_default_args_and_rejects_empty_uds() {
        let parsed = MaiandArgs::try_parse_from(["maiand"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/maiand.sock"));

        let dir = tempdir().unwrap();
        let err = run_cli(MaiandArgs {
            uds: PathBuf::new(),
            audit_log: dir.path().join("audit.jsonl"),
            kmsg_path: dir.path().join("kmsg"),
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));
    }
}
