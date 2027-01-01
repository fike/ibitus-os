// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `ocad`.

use std::env;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::cotis_service_server::CotisServiceServer;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::UnixListener;

use crate::policy::{CotisTrustAttestationVerifier, TrustAttestationPolicy};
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

    /// Optional JSON file of pinned Ed25519 public keys (`kid -> base64`) verifying
    /// `CotisSpec.trust_attestation` envelopes.
    #[arg(long)]
    pub trust_attestation_anchors: Option<PathBuf>,

    /// Optional cluster/node scope claim required inside verified `trust_attestation` envelopes.
    #[arg(long)]
    pub trust_attestation_scope: Option<String>,

    /// Fail closed unless `--trust-attestation-anchors` is configured to verify Tier-1 envelopes.
    #[arg(long, default_value_t = false)]
    pub require_trust_attestation: bool,

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `ocad` UDS server.
pub type OcadHandle = CotisServerHandle;

/// Starts `CotisService` over `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    runtime: Arc<OcadRuntime>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> OcadHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let svc = OcadServiceImpl::new(runtime);
    let router = grpc_server_builder("ocad")
        .add_service(CotisServiceServer::new(svc).max_decoding_message_size(4 * 1024 * 1024));
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Starts `CotisService` over `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    runtime: Arc<OcadRuntime>,
    shutdown: F,
) -> OcadHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_uds_with_policy(
        listener,
        runtime,
        PeerAuthPolicy::allow_current_uid(),
        shutdown,
    )
}

/// Builds the `TrustAttestationPolicy` from CLI flags, failing closed when strict mode or scope
/// pinning is requested without `--trust-attestation-anchors`.
pub fn build_trust_attestation_policy(args: &OcadArgs) -> Result<TrustAttestationPolicy, String> {
    match args.trust_attestation_anchors.as_deref() {
        Some(path) => {
            let mut verifier =
                CotisTrustAttestationVerifier::from_anchors_file(path).map_err(|e| e.to_string())?;
            if let Some(scope) = args.trust_attestation_scope.as_deref() {
                verifier = verifier
                    .with_expected_scope(scope)
                    .map_err(|e| e.to_string())?;
            }
            Ok(TrustAttestationPolicy::RequireVerified(verifier))
        }
        None if args.require_trust_attestation || args.trust_attestation_scope.is_some() => {
            Err(
                "--require-trust-attestation and --trust-attestation-scope require --trust-attestation-anchors"
                    .to_owned(),
            )
        }
        None => Ok(TrustAttestationPolicy::AllowUnattestedLocal),
    }
}

/// Starts `ocad` UDS listener until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: OcadArgs) -> Result<(), String> {
    let trust_policy = build_trust_attestation_policy(&args)?;
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let wal_path = args.state_dir.join("tecus/ocad.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).map_err(|e| e.to_string())?);
    let runtime = Arc::new(
        OcadRuntime::new(
            &args.state_dir,
            &args.cgroup_root,
            exe,
            args.isolate_namespaces,
            Some(args.audit_log),
            SagaRunner::new(store),
        )?
        .with_trust_attestation_policy(trust_policy),
    );
    match runtime.recover_incomplete_sagas() {
        Ok(report) => {
            if !report.recovered.is_empty() || !report.failed.is_empty() {
                tracing::info!(
                    recovered = report.recovered.len(),
                    failed = report.failed.len(),
                    "ocad completed startup tecus saga recovery"
                );
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "ocad startup tecus saga recovery failed");
        }
    }

    let runtime_shutdown = Arc::clone(&runtime);
    let handle = serve_uds_with_policy(listener, runtime, policy, shutdown_signal());
    tracing::info!(uds = %args.uds.display(), socket_mode = %args.socket_mode, "ocad ready");
    println!("ocad: ready (uds={})", args.uds.display());
    let wait_res = handle.wait().await.map_err(|e| e.to_string());
    runtime_shutdown.join_all_log_drainers_async().await;
    wait_res
}

#[cfg(test)]
mod tests {
    use hyper_util::rt::TokioIo;
    use quatiara::v0::ListCotesRequest;
    use quatiara::v0::cotis_service_client::CotisServiceClient;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use super::*;

    #[tokio::test]
    async fn parses_default_args_rejects_empty_uds_and_unauthorized_peercred() {
        let parsed =
            OcadArgs::try_parse_from(["ocad", "--allowed-peer-cgroup", "/system/oquenad"]).unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/ocad.sock"));
        assert!(parsed.isolate_namespaces);
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);

        let dir = tempdir().unwrap();
        let err = run_cli(OcadArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            cgroup_root: dir.path().join("cgroup"),
            audit_log: dir.path().join("audit.jsonl"),
            isolate_namespaces: false,
            trust_attestation_anchors: None,
            trust_attestation_scope: None,
            require_trust_attestation: false,
            allowed_peer_uids: vec![],
            allowed_peer_cgroups: vec![],
            socket_mode: "0600".to_owned(),
        })
        .await
        .unwrap_err();
        assert!(err.contains("--uds"));

        // Strict trust attestation flags fail closed without anchors file.
        let strict_args =
            OcadArgs::try_parse_from(["ocad", "--require-trust-attestation"]).unwrap();
        assert!(build_trust_attestation_policy(&strict_args).is_err());
        let scoped_args =
            OcadArgs::try_parse_from(["ocad", "--trust-attestation-scope", "node-1"]).unwrap();
        assert!(build_trust_attestation_policy(&scoped_args).is_err());
        let default_args = OcadArgs::try_parse_from(["ocad"]).unwrap();
        assert!(matches!(
            build_trust_attestation_policy(&default_args).unwrap(),
            TrustAttestationPolicy::AllowUnattestedLocal
        ));

        // Valid anchors file + scope builds RequireVerified policy cleanly.
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use base64::Engine as _;
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let anchors_path = dir.path().join("anchors.json");
        std::fs::write(
            &anchors_path,
            serde_json::json!({
                "k1": base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref())
            })
            .to_string(),
        )
        .unwrap();
        let verified_args = OcadArgs::try_parse_from([
            "ocad",
            "--trust-attestation-anchors",
            &anchors_path.display().to_string(),
            "--trust-attestation-scope",
            "ibitus.default",
        ])
        .unwrap();
        assert!(matches!(
            build_trust_attestation_policy(&verified_args).unwrap(),
            TrustAttestationPolicy::RequireVerified(_)
        ));
        let bad_scope_args = OcadArgs::try_parse_from([
            "ocad",
            "--trust-attestation-anchors",
            &anchors_path.display().to_string(),
            "--trust-attestation-scope",
            "   ",
        ])
        .unwrap();
        assert!(build_trust_attestation_policy(&bad_scope_args).is_err());
        let missing_anchors_args = OcadArgs::try_parse_from([
            "ocad",
            "--trust-attestation-anchors",
            &dir.path().join("absent.json").display().to_string(),
        ])
        .unwrap();
        assert!(build_trust_attestation_policy(&missing_anchors_args).is_err());

        let sock = dir.path().join("sec/ocad.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let runtime = Arc::new(
            OcadRuntime::new(
                dir.path(),
                dir.path().join("cgroup"),
                PathBuf::from("/usr/libexec/ibitus/ocad"),
                false,
                None,
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            )
            .unwrap(),
        );
        let handle = serve_uds_with_policy(
            listener,
            runtime,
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
                CotisServiceClient::new(ch)
                    .list_cotes(ListCotesRequest {})
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }
}
