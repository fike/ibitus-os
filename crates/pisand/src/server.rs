// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `pisand`.

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use quatiara::v0::pisan_service_server::PisanServiceServer;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::netlink::LinuxNetlinkDriver;
use crate::service::{PisanState, PisandServiceImpl};

/// Command-line flags for the `pisand` System Cotis.
#[derive(Debug, Parser)]
#[command(
    name = "pisand",
    about = "IbitusOS NETLINK_ROUTE and mesh networking daemon"
)]
pub struct PisandArgs {
    /// Unix Domain Socket path exposed to `oquenad`.
    #[arg(long, default_value = "/run/ibitus/pisand.sock")]
    pub uds: PathBuf,

    /// Persistent node state directory storing WireGuard peer configuration.
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,
}

/// Handle controlling a background `pisand` UDS server.
pub struct PisandHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl PisandHandle {
    /// Signals graceful server shutdown and awaits completion.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Starts `PisanService` over `listener` until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<PisanState>,
    shutdown: F,
) -> PisandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = PisandServiceImpl::new(state);
    let incoming = UnixListenerStream::new(listener);

    let join_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(PisanServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
    });

    PisandHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Starts `pisand` UDS listener until Ctrl-C shutdown.
pub async fn run_cli(args: PisandArgs) -> Result<(), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds must not be empty".to_owned());
    }
    let netlink = Arc::new(LinuxNetlinkDriver);
    let state = Arc::new(PisanState::new(&args.state_dir, netlink)?);

    if args.uds.exists() {
        let _ = fs::remove_file(&args.uds);
    }
    if let Some(parent) = args.uds.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let listener = UnixListener::bind(&args.uds).map_err(|e| e.to_string())?;
    let handle = serve_uds_with_shutdown(listener, state, async {
        let _ = tokio::signal::ctrl_c().await;
    });
    println!("pisand: ready (uds={})", args.uds.display());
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
    async fn parses_defaults_and_rejects_empty_uds() {
        let parsed = PisandArgs::try_parse_from(["pisand"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/pisand.sock"));

        let dir = tempdir().unwrap();
        let err = run_cli(PisandArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));
    }
}
