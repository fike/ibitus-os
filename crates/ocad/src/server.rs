// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `ocad`.

use std::env;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use quatiara::v0::cotis_service_server::CotisServiceServer;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::runtime::OcadRuntime;
use crate::service::OcadServiceImpl;

/// Command-line flags for the `ocad` System Cotis.
#[derive(Debug, Parser)]
#[command(name = "ocad", about = "IbitusOS multi-tier Cotis execution daemon")]
pub struct OcadArgs {
    /// Unix Domain Socket path exposed to `oquenad`.
    #[arg(long, default_value = "/run/ibitus/ocad.sock")]
    pub uds: PathBuf,

    /// Persistent node state directory storing Cotis records & logs.
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Cgroup v2 filesystem root.
    #[arg(long, default_value = "/sys/fs/cgroup")]
    pub cgroup_root: PathBuf,

    /// Audit JSONL log path consumed by `maiand::StreamLsmEvents`.
    #[arg(long, default_value = "/run/ibitus/audit-events.jsonl")]
    pub audit_log: PathBuf,

    /// Enable Linux UTS/IPC/Mount namespace unsharing inside the Tier 1 trampoline.
    #[arg(long, default_value_t = true)]
    pub isolate_namespaces: bool,
}

/// Handle controlling a background `ocad` UDS server.
pub struct OcadHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl OcadHandle {
    /// Signals graceful server shutdown and awaits completion.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Starts `CotisService` over `listener` until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    runtime: Arc<OcadRuntime>,
    shutdown: F,
) -> OcadHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = OcadServiceImpl::new(runtime);
    let incoming = UnixListenerStream::new(listener);

    let join_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(CotisServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
    });

    OcadHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Starts `ocad` UDS listener until Ctrl-C shutdown.
pub async fn run_cli(args: OcadArgs) -> Result<(), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds must not be empty".to_owned());
    }

    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let wal_path = args.state_dir.join("tecus/ocad.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).map_err(|e| e.to_string())?);
    let runtime = Arc::new(OcadRuntime::new(
        &args.state_dir,
        &args.cgroup_root,
        exe,
        args.isolate_namespaces,
        Some(args.audit_log),
        SagaRunner::new(store),
    )?);

    if args.uds.exists() {
        let _ = fs::remove_file(&args.uds);
    }
    if let Some(parent) = args.uds.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let listener = UnixListener::bind(&args.uds).map_err(|e| e.to_string())?;
    let handle = serve_uds_with_shutdown(listener, runtime, async {
        let _ = tokio::signal::ctrl_c().await;
    });
    println!("ocad: ready (uds={})", args.uds.display());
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
        let parsed = OcadArgs::try_parse_from(["ocad"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/ocad.sock"));
        assert!(parsed.isolate_namespaces);

        let dir = tempdir().unwrap();
        let err = run_cli(OcadArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            cgroup_root: dir.path().join("cgroup"),
            audit_log: dir.path().join("audit.jsonl"),
            isolate_namespaces: false,
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));
    }
}
