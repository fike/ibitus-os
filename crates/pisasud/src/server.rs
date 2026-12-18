// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `pisasud`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::pisasu_service_server::PisasuServiceServer;
use quatiara::v0::storage_service_server::StorageServiceServer;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::UnixListener;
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

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `pisasud` UDS server.
pub type PisasudHandle = CotisServerHandle;

/// Starts `pisasud` gRPC servers on `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    state: Arc<PisasuState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> PisasudHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let update_svc = PisasudUpdateService::new(state.clone());
    let storage_svc = PisasudStorageService::new(state);
    let router = Server::builder()
        .add_service(PisasuServiceServer::new(update_svc))
        .add_service(StorageServiceServer::new(storage_svc));
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Starts `pisasud` gRPC servers on `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<PisasuState>,
    shutdown: F,
) -> PisasudHandle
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

/// Initializes state directories and runs `pisasud` until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: PisasudArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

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

    let handle = serve_uds_with_policy(listener, state, policy, shutdown_signal());
    tracing::info!(uds = %args.uds.display(), socket_mode = %args.socket_mode, "pisasud ready");
    println!("pisasud: ready (uds={})", args.uds.display());
    handle.wait().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use hyper_util::rt::TokioIo;
    use quatiara::v0::GetSlotStatusRequest;
    use quatiara::v0::pisasu_service_client::PisasuServiceClient;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use super::*;

    #[tokio::test]
    async fn rejects_empty_uds_bad_mode_and_unauthorized_peercred() {
        let parsed = PisasudArgs::try_parse_from(["pisasud"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/pisasud.sock"));
        assert_eq!(parsed.socket_mode, "0600");

        let dir = tempdir().unwrap();
        let bad = PisasudArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
            allowed_peer_uids: Vec::new(),
            socket_mode: "0600".to_owned(),
        };
        let err = run_cli(bad).await.unwrap_err();
        assert!(err.contains("--uds"));

        let bad_mode = PisasudArgs {
            uds: dir.path().join("bad.sock"),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
            allowed_peer_uids: Vec::new(),
            socket_mode: "0775".to_owned(),
        };
        assert!(run_cli(bad_mode).await.is_err());

        let sock = dir.path().join("sec/pisasud.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let state = Arc::new(
            PisasuState::open(
                dir.path(),
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
                "0.1.0",
                &"0".repeat(64),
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
                PisasuServiceClient::new(ch)
                    .get_slot_status(GetSlotStatusRequest {})
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }
}
