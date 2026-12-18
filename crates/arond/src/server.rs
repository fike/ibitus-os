// SPDX-License-Identifier: Apache-2.0
//! UDS listener, optional read-only JWKS HTTP endpoint, and CLI startup for `arond`.

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::aron_service_server::AronServiceServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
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

    /// Optional PEM certificate file used to report real active X.509 SVID `notAfter`.
    #[arg(long)]
    pub svid_cert: Option<PathBuf>,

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

    /// Allow valid RTC wall-clock (>= 2024-01-01) when kernel adjtimex reports initial STA_UNSYNC
    /// (explicit pre-v0.2.0 / offline VM harness opt-in until ntpd-rs ships; disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_unsynced_rtc: bool,

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// UDS UID(s) attested as `oquenad` gateway callers authorized to mint delegated JWT-SVIDs.
    #[arg(long = "gateway-peer-uid")]
    pub gateway_peer_uids: Vec<u32>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,

    /// Optional read-only HTTP listen address serving `GET /.well-known/jwks.json`.
    #[arg(long)]
    pub jwks_listen: Option<SocketAddr>,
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

/// Serves a bounded read-only HTTP endpoint responding `200 OK` on `GET /.well-known/jwks.json`.
pub fn serve_jwks_http<F>(
    listener: TcpListener,
    jwks_json: Arc<String>,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let body = Arc::clone(&jwks_json);
                    tokio::spawn(async move {
                        handle_jwks_conn(stream, &body).await;
                    });
                }
            }
        }
    })
}

async fn handle_jwks_conn(mut stream: TcpStream, jwks_json: &str) {
    let mut buf = [0u8; 4096];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
    else {
        return;
    };
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next();
    let target = parts.next();

    let resp = match (method, target) {
        (Some("GET"), Some("/.well-known/jwks.json")) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nCache-Control: max-age=60\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            jwks_json.len(),
            jwks_json
        ),
        (Some(m), _) if m != "GET" => {
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
        }
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
    };
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Starts `arond` UDS listener (and optional JWKS HTTP server) until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: ArondArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

    let tpm = Arc::new(LinuxTpmrmDevice::new(&args.tpmrm));
    let clock = Arc::new(SystemClockProbe {
        simulated_offset_micros: args.simulated_skew_micros,
        require_kernel_sync: !args.allow_unsynced_rtc,
        ..SystemClockProbe::default()
    });
    let mut state = AronState::new(
        &args.node_id,
        &args.trust_domain,
        &args.ca_cert,
        &args.state_dir,
        args.spire_endpoint,
        tpm,
        clock,
    )?
    .with_attested_gateway_uids(args.gateway_peer_uids);
    if let Some(svid_cert) = args.svid_cert {
        state = state.with_svid_cert_path(svid_cert);
    }
    let state = Arc::new(state);

    let mut jwks_guard: Option<(oneshot::Sender<()>, JoinHandle<()>)> = None;
    if let Some(jwks_addr) = args.jwks_listen {
        let jwks_body = Arc::new(
            fs::read_to_string(&state.jwks_path)
                .map_err(|e| format!("read JWKS '{}': {e}", state.jwks_path.display()))?,
        );
        let tcp_listener = TcpListener::bind(jwks_addr)
            .await
            .map_err(|e| format!("bind JWKS {jwks_addr}: {e}"))?;
        let (tx, rx) = oneshot::channel::<()>();
        let task = serve_jwks_http(tcp_listener, jwks_body, async move {
            let _ = rx.await;
        });
        jwks_guard = Some((tx, task));
    }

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
    let res = handle.wait().await.map_err(|e| e.to_string());
    if let Some((tx, task)) = jwks_guard {
        let _ = tx.send(());
        let _ = task.await;
    }
    res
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
        assert!(!parsed.allow_unsynced_rtc);
        assert!(
            ArondArgs::try_parse_from(["arond", "--allow-unsynced-rtc"])
                .unwrap()
                .allow_unsynced_rtc
        );

        let dir = tempdir().unwrap();
        let bad = ArondArgs {
            uds: PathBuf::new(),
            tpmrm: PathBuf::from("/dev/tpmrm0"),
            ca_cert: dir.path().join("ca.pem"),
            svid_cert: None,
            state_dir: dir.path().to_path_buf(),
            trust_domain: "ibitus.internal".to_owned(),
            node_id: "node-01".to_owned(),
            spire_endpoint: vec![],
            simulated_skew_micros: 0,
            allow_unsynced_rtc: false,
            allowed_peer_uids: vec![],
            gateway_peer_uids: vec![],
            socket_mode: "0600".to_owned(),
            jwks_listen: None,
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
