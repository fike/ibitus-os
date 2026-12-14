// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `pisasud`.

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use quatiara::v0::pisasu_service_server::PisasuServiceServer;
use quatiara::v0::storage_service_server::StorageServiceServer;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::service::{PisasudStorageService, PisasudUpdateService};
use crate::state::PisasuState;

/// Command-line flags for the `pisasud` System Cotis.
#[derive(Debug, Parser)]
#[command(
    name = "pisasud",
    about = "IbitusOS A/B update and persistent storage daemon"
)]
pub struct PisasudArgs {
    /// Unix Domain Socket path exposed to `oquenad`.
    #[arg(long, default_value = "/run/ibitus/pisasud.sock")]
    pub uds: PathBuf,

    /// Persistent node state root directory (normally `/var/lib/ibitus`).
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Immutable OS release string reported by active slot.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub os_version: String,

    /// Active rootfs `dm-verity` hash recorded for Slot A.
    #[arg(long, default_value = "live-dm-verity")]
    pub verity_root_hash: String,
}

/// Handle controlling a background `pisasud` UDS server.
pub struct PisasudHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl PisasudHandle {
    /// Gracefully stops the background UDS server and awaits completion.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Starts `pisasud` gRPC servers on `listener` until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<PisasuState>,
    shutdown: F,
) -> PisasudHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let update_svc = PisasudUpdateService::new(state.clone());
    let storage_svc = PisasudStorageService::new(state);
    let incoming = UnixListenerStream::new(listener);

    let join_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(PisasuServiceServer::new(update_svc))
            .add_service(StorageServiceServer::new(storage_svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
    });

    PisasudHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Initializes state directories and runs `pisasud` until Ctrl-C shutdown.
pub async fn run_cli(args: PisasudArgs) -> Result<(), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds path must not be empty".to_owned());
    }
    let wal_path = args.state_dir.join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).map_err(|e| e.to_string())?);
    let state = Arc::new(
        PisasuState::open(
            &args.state_dir,
            SagaRunner::new(store),
            &args.os_version,
            &args.verity_root_hash,
        )
        .map_err(|e| e.to_string())?,
    );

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
    println!("pisasud: ready (uds={})", args.uds.display());
    handle
        .join_handle
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn rejects_empty_uds_flag_and_parses_defaults() {
        let parsed = PisasudArgs::try_parse_from(["pisasud"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/pisasud.sock"));

        let dir = tempdir().unwrap();
        let bad = PisasudArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
        };
        let err = run_cli(bad).await.unwrap_err();
        assert!(err.contains("--uds"));
    }
}
