// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `pisand`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::pisan_service_server::PisanServiceServer;
use tokio::net::UnixListener;

use crate::netlink::LinuxNetlinkDriver;
use crate::service::{PisanState, PisandServiceImpl};

const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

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

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// Optional `SO_PEERCRED` peer UID(s) permitted to invoke mutating RPCs (defaults to
    /// `--allowed-peer-uid` / current UID when both mutate flags are omitted).
    #[arg(long = "mutate-peer-uid")]
    pub mutate_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on mutating RPCs.
    #[arg(long = "mutate-peer-cgroup")]
    pub mutate_peer_cgroups: Vec<String>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `pisand` UDS server.
pub type PisandHandle = CotisServerHandle;

/// Starts `PisanService` over `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    state: Arc<PisanState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> PisandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let svc = PisandServiceImpl::new(state);
    // `pisand` enforces per-RPC `PeerCredentials` (including optional cgroup allowlists) inside
    // each handler, so always enable verified peer cgroup lookup on the listener.
    let policy = policy.with_peer_cgroup_lookup(true);
    let router = grpc_server_builder("pisand").add_service(
        PisanServiceServer::new(svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
    );
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Starts `PisanService` over `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<PisanState>,
    shutdown: F,
) -> PisandHandle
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

/// Starts `pisand` UDS listener until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: PisandArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let read_policy = policy.clone();
    let mutate_policy = if args.mutate_peer_uids.is_empty() && args.mutate_peer_cgroups.is_empty() {
        policy.clone()
    } else {
        let mut mp = if args.mutate_peer_uids.is_empty() {
            PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids)
        } else {
            PeerAuthPolicy::from_allowed_or_current(&args.mutate_peer_uids)
        };
        if !args.mutate_peer_cgroups.is_empty() {
            mp = mp.with_cgroup_allowlist(args.mutate_peer_cgroups.clone());
        }
        mp
    };
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

    let netlink = Arc::new(LinuxNetlinkDriver);
    let state = Arc::new(
        PisanState::new(&args.state_dir, netlink)?.with_peer_policies(read_policy, mutate_policy),
    );
    if let Err(err) = state.resume_persisted_dhcp_leases().await {
        tracing::warn!(error = %err, "failed resuming persisted DHCPv4 leases on startup");
    }

    let handle = serve_uds_with_policy(listener, Arc::clone(&state), policy, shutdown_signal());
    tracing::info!(uds = %args.uds.display(), socket_mode = %args.socket_mode, "pisand ready");
    println!("pisand: ready (uds={})", args.uds.display());
    let res = handle.wait().await.map_err(|e| e.to_string());
    state.shutdown_background_tasks().await;
    res
}

#[cfg(test)]
mod tests {
    use hyper_util::rt::TokioIo;
    use quatiara::v0::GetMeshStatusRequest;
    use quatiara::v0::pisan_service_client::PisanServiceClient;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use crate::netlink::MockNetlinkDriver;

    use super::*;

    #[tokio::test]
    async fn parses_defaults_rejects_empty_uds_and_unauthorized_peercred() {
        let parsed =
            PisandArgs::try_parse_from(["pisand", "--allowed-peer-cgroup", "/system/oquenad"])
                .unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/pisand.sock"));
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);

        let dir = tempdir().unwrap();
        let err = run_cli(PisandArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            allowed_peer_uids: vec![],
            allowed_peer_cgroups: vec![],
            mutate_peer_uids: vec![],
            mutate_peer_cgroups: vec![],
            socket_mode: "0600".to_owned(),
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));

        let sock = dir.path().join("sec/pisand.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let state =
            Arc::new(PisanState::new(dir.path(), Arc::new(MockNetlinkDriver::default())).unwrap());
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
                PisanServiceClient::new(ch)
                    .get_mesh_status(GetMeshStatusRequest {})
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }
}
