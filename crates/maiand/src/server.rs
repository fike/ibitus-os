// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `maiand`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::inspect_service_server::InspectServiceServer;
use tokio::net::UnixListener;

use crate::service::{MaiandConfig, MaiandServiceImpl};

const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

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

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// UDS UID(s) attested as `oquenad` gateway callers permitted to pass `x-ibitus-allow-unsanitized`.
    #[arg(long = "gateway-peer-uid")]
    pub gateway_peer_uids: Vec<u32>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `maiand` UDS server.
pub type MaiandHandle = CotisServerHandle;

/// Starts `InspectService` over `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    cfg: Arc<MaiandConfig>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> MaiandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let svc = MaiandServiceImpl::new(cfg);
    let router = grpc_server_builder("maiand").add_service(
        InspectServiceServer::new(svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
    );
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Starts `InspectService` over `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    cfg: Arc<MaiandConfig>,
    shutdown: F,
) -> MaiandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_uds_with_policy(listener, cfg, PeerAuthPolicy::allow_current_uid(), shutdown)
}

/// Starts `maiand` UDS listener until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: MaiandArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

    let trusted_gateway_uids = if !args.gateway_peer_uids.is_empty() {
        args.gateway_peer_uids
    } else if !args.allowed_peer_uids.is_empty() {
        args.allowed_peer_uids.clone()
    } else {
        vec![rustix::process::geteuid().as_raw()]
    };
    let cfg = Arc::new(MaiandConfig {
        audit_log_path: args.audit_log,
        kmsg_path: args.kmsg_path,
        trusted_gateway_uids,
        trusted_gateway_cgroups: args.allowed_peer_cgroups.clone(),
        ..MaiandConfig::default()
    });

    let handle = serve_uds_with_policy(listener, cfg, policy, shutdown_signal());
    tracing::info!(uds = %args.uds.display(), socket_mode = %args.socket_mode, "maiand ready");
    println!("maiand: ready (uds={})", args.uds.display());
    handle.wait().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use hyper_util::rt::TokioIo;
    use quatiara::v0::ListProcessesRequest;
    use quatiara::v0::inspect_service_client::InspectServiceClient;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use super::*;

    #[tokio::test]
    async fn parses_default_args_rejects_empty_uds_and_unauthorized_peercred() {
        let parsed =
            MaiandArgs::try_parse_from(["maiand", "--allowed-peer-cgroup", "/system/oquenad"])
                .unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/maiand.sock"));
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);

        let dir = tempdir().unwrap();
        let err = run_cli(MaiandArgs {
            uds: PathBuf::new(),
            audit_log: dir.path().join("audit.jsonl"),
            kmsg_path: dir.path().join("kmsg"),
            allowed_peer_uids: vec![],
            allowed_peer_cgroups: vec![],
            gateway_peer_uids: vec![],
            socket_mode: "0600".to_owned(),
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));

        let sock = dir.path().join("sec/maiand.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let cfg = Arc::new(MaiandConfig {
            audit_log_path: dir.path().join("audit.jsonl"),
            kmsg_path: dir.path().join("kmsg"),
            ..MaiandConfig::default()
        });
        let handle = serve_uds_with_policy(
            listener,
            cfg,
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
                InspectServiceClient::new(ch)
                    .list_processes(ListProcessesRequest {
                        cotis_id: String::new(),
                    })
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }
}
