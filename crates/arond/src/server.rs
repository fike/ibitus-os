// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `arond`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::aron_service_server::AronServiceServer;
use tokio::net::UnixListener;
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

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `arond` UDS server.
pub type ArondHandle = CotisServerHandle;

/// Serves `AronService` over `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    state: Arc<AronState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> ArondHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let svc = ArondServiceImpl::new(state);
    let router = Server::builder().add_service(AronServiceServer::new(svc));
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Serves `AronService` over `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<AronState>,
    shutdown: F,
) -> ArondHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_uds_with_policy(
        listener,
        state,
        PeerAuthPolicy::allow_current_uid(),
        shutdown,
    )
}

/// Starts `arond` UDS listener until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: ArondArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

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

    let handle = serve_uds_with_policy(listener, state, policy, shutdown_signal());
    tracing::info!(
        uds = %args.uds.display(),
        tpmrm = %args.tpmrm.display(),
        socket_mode = %args.socket_mode,
        "arond ready"
    );
    println!(
        "arond: ready (uds={}, tpmrm={})",
        args.uds.display(),
        args.tpmrm.display()
    );
    handle.wait().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use hyper_util::rt::TokioIo;
    use quatiara::v0::GetClockReadinessRequest;
    use quatiara::v0::aron_service_client::AronServiceClient;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use crate::tpm::MockTpmDevice;

    use super::*;

    #[tokio::test]
    async fn parses_default_args_rejects_empty_uds_and_unauthorized_peercred() {
        let parsed = ArondArgs::try_parse_from(["arond"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/arond.sock"));
        assert_eq!(parsed.socket_mode, "0600");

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
            allowed_peer_uids: vec![],
            socket_mode: "0600".to_owned(),
        };
        assert!(run_cli(bad).await.is_err());

        let sock = dir.path().join("sec/arond.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let state = Arc::new(
            AronState::new(
                "node-01",
                "ibitus.internal",
                dir.path().join("ca.pem"),
                dir.path(),
                vec![],
                Arc::new(MockTpmDevice::healthy()),
                Arc::new(SystemClockProbe::default()),
            )
            .unwrap(),
        );
        let handle = serve_uds_with_policy(
            listener,
            state,
            PeerAuthPolicy::allow_uids(vec![u32::MAX - 1]),
            std::future::pending(),
        );
        if let Ok(ch) = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn(move |_| {
                let p = sock.clone();
                async move {
                    let s = UnixStream::connect(&p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
        {
            assert!(
                AronServiceClient::new(ch)
                    .get_clock_readiness(GetClockReadinessRequest {})
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }
}
