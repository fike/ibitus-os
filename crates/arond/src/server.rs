// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `arond`.

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use quatiara::v0::aron_service_server::AronServiceServer;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::clock::SystemClockProbe;
use crate::service::{AronState, ArondServiceImpl};
use crate::tpm::LinuxTpmrmDevice;

/// Command-line flags for the `arond` System Cotis.
#[derive(Debug, Parser)]
#[command(
    name = "arond",
    about = "IbitusOS Factotum TPM 2.0 identity System Cotis"
)]
pub struct ArondArgs {
    /// Unix Domain Socket path exposed to `oquenad` and local attestation.
    #[arg(long, default_value = "/run/ibitus/arond.sock")]
    pub uds: PathBuf,

    /// Path to Linux TPM 2.0 resource manager device node.
    #[arg(long, default_value = "/dev/tpmrm0")]
    pub tpmrm: PathBuf,

    /// Path to PEM-encoded SPIFFE trust bundle CA certificate(s).
    #[arg(long, default_value = "/usr/lib/ibitus/certs/ca.pem")]
    pub ca_cert: PathBuf,

    /// Persistent state directory storing confined Factotum keys.
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Node SPIFFE trust domain.
    #[arg(long, default_value = "ibitus.internal")]
    pub trust_domain: String,

    /// Sovereign node identifier.
    #[arg(long, default_value = "ibitus-node-01")]
    pub node_id: String,

    /// Optional Bottom Turtle SPIRE endpoint(s).
    #[arg(long)]
    pub spire_endpoint: Vec<String>,

    /// Simulated clock offset in microseconds (for PoC-2 clock skew validation).
    #[arg(long, default_value_t = 0)]
    pub simulated_skew_micros: i64,
}

/// Handle controlling a background `arond` UDS server.
pub struct ArondHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl ArondHandle {
    /// Signals graceful server shutdown and awaits completion.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Serves `AronService` over `listener` until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<AronState>,
    shutdown: F,
) -> ArondHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = ArondServiceImpl::new(state);
    let incoming = UnixListenerStream::new(listener);

    let join_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(AronServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown => {}
                    _ = shutdown_rx => {}
                }
            })
            .await
    });

    ArondHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    }
}

/// Starts `arond` UDS listener until Ctrl-C shutdown.
pub async fn run_cli(args: ArondArgs) -> Result<(), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds must not be empty".to_owned());
    }
    let tpm = Arc::new(LinuxTpmrmDevice::new(&args.tpmrm));
    let clock = Arc::new(SystemClockProbe {
        simulated_offset_micros: args.simulated_skew_micros,
        ..SystemClockProbe::default()
    });
    let state = Arc::new(AronState::new(
        &args.node_id,
        &args.trust_domain,
        &args.ca_cert,
        &args.state_dir,
        args.spire_endpoint,
        tpm,
        clock,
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
    let handle = serve_uds_with_shutdown(listener, state, async {
        let _ = tokio::signal::ctrl_c().await;
    });
    println!(
        "arond: ready (uds={}, tpmrm={})",
        args.uds.display(),
        args.tpmrm.display()
    );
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
        let parsed = ArondArgs::try_parse_from(["arond"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/arond.sock"));

        let dir = tempdir().unwrap();
        let bad = ArondArgs {
            uds: PathBuf::new(),
            tpmrm: PathBuf::from("/dev/tpmrm0"),
            ca_cert: dir.path().join("ca.pem"),
            state_dir: dir.path().to_path_buf(),
            trust_domain: "ibitus.internal".to_owned(),
            node_id: "node-01".to_owned(),
            spire_endpoint: vec![],
            simulated_skew_micros: 0,
        };
        assert!(run_cli(bad).await.is_err());
    }
}
