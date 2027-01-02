// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring, authenticated OpenMetrics/OTLP startup, and CLI entrypoint for `maiand`.

use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::spiffe::SpiffeId;
use quatiara::transport::GatewayEndpoint;
use quatiara::v0::inspect_service_server::InspectServiceServer;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;

use crate::metrics::{
    OpenMetricsServerHandle, TelemetryExportConfig, spawn_openmetrics_https_server,
    spawn_otlp_push_loop,
};
use crate::service::{MaiandConfig, MaiandServiceImpl, MaiandState};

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

    /// Sysfs root directory (`/sys`).
    #[arg(long, default_value = "/sys")]
    pub sys_root: PathBuf,

    /// Kernel `pstore` / `ramoops` directory (`/sys/fs/pstore`).
    #[arg(long, default_value = "/sys/fs/pstore")]
    pub pstore_dir: PathBuf,

    /// Persistent state directory storing archived `pstore` crash dumps under `maiand/crashes`.
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Retain volatile entries inside `pstore_dir` after durable archive instead of clearing them.
    #[arg(long, default_value_t = false)]
    pub keep_pstore: bool,

    /// `pisasud` A/B slot state JSON path monitored for `SlotChange` events.
    #[arg(long, default_value = "/var/lib/ibitus/pisasu/slots.json")]
    pub slots_path: PathBuf,

    /// `arond` X.509-SVID runtime status JSON path monitored for `SvidExpiryWarning` events.
    #[arg(long, default_value = "/run/ibitus/arond-svid-status.json")]
    pub svid_status_path: PathBuf,

    /// `ntpd-rs` NTS clock status JSON path monitored for clock skew alerts.
    #[arg(long, default_value = "/run/ibitus/ntpd-rs/status.json")]
    pub ntpd_status_path: PathBuf,

    /// Sovereign node identifier.
    #[arg(long, default_value = "ibitus-node-01")]
    pub node_id: String,

    /// Node SPIFFE trust domain.
    #[arg(long, default_value = "ibitus.internal")]
    pub trust_domain: String,

    /// Optional OpenMetrics HTTPS listen address (requires `--tls-ca-cert`, `--tls-cert`, `--tls-key`).
    #[arg(long)]
    pub openmetrics_listen: Option<SocketAddr>,

    /// OpenMetrics scrape interval advertised via `GetTelemetryExportConfig` in seconds.
    #[arg(long, default_value_t = 15)]
    pub openmetrics_interval_seconds: u32,

    /// Optional OTLP/gRPC collector endpoint (`https://host:port` or `unix:///abs/path`).
    #[arg(long)]
    pub otlp_endpoint: Option<String>,

    /// OTLP/gRPC push interval in seconds.
    #[arg(long, default_value_t = 30)]
    pub otlp_interval_seconds: u32,

    /// Expected SPIFFE ID of the remote OTLP/gRPC collector.
    #[arg(long)]
    pub otlp_expected_spiffe: Option<String>,

    /// PEM CA trust bundle path used for OpenMetrics PQ-TLS 1.3 mTLS and OTLP push.
    #[arg(long)]
    pub tls_ca_cert: Option<PathBuf>,

    /// PEM X.509-SVID certificate path used for OpenMetrics PQ-TLS 1.3 mTLS and OTLP push.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// PEM private key path used for OpenMetrics PQ-TLS 1.3 mTLS and OTLP push.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// UDS UID(s) attested as `oquenad` gateway callers permitted to pass `x-ibitus-allow-unsanitized`.
    #[arg(long = "gateway-peer-uid")]
    pub gateway_peer_uids: Vec<u32>,

    /// Optional cgroup v2 path(s) required alongside `--gateway-peer-uid` for unsanitized bundles.
    #[arg(long = "gateway-peer-cgroup")]
    pub gateway_peer_cgroups: Vec<String>,

    /// Optional dynamic Cedar policy bundle JSON path reloaded by the OpenMetrics listener.
    #[arg(long)]
    pub policy_bundle: Option<PathBuf>,

    /// Optional Ed25519 trust-anchor keyring JSON path verifying dynamic Cedar policy bundles.
    #[arg(long)]
    pub policy_trust_anchors: Option<PathBuf>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

/// Handle controlling a background `maiand` UDS server.
pub type MaiandHandle = CotisServerHandle;

/// Starts `InspectService` backed by an explicit [`MaiandState`] over `listener` enforcing
/// `policy` until `shutdown` resolves.
pub fn serve_state_with_policy<F>(
    listener: UnixListener,
    state: Arc<MaiandState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> MaiandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    state.poll_events_once(true);
    serve_state_with_policy_seeded(listener, state, policy, shutdown)
}

fn serve_state_with_policy_seeded<F>(
    listener: UnixListener,
    state: Arc<MaiandState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> MaiandHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let policy = if !state.cfg.trusted_gateway_cgroups.is_empty() {
        policy.with_peer_cgroup_lookup(true)
    } else {
        policy
    };
    let svc = MaiandServiceImpl::from_state(state);
    let router = grpc_server_builder("maiand").add_service(
        InspectServiceServer::new(svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
    );
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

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
    serve_state_with_policy(listener, Arc::new(MaiandState::new(cfg)), policy, shutdown)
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

/// Starts `maiand` UDS listener (plus optional authenticated OpenMetrics/OTLP exporters) until
/// `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: MaiandArgs) -> Result<(), String> {
    run_cli_with_shutdown(args, shutdown_signal()).await
}

fn validate_cgroup_arg(flag: &str, path: &str) -> Result<(), String> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains('\0')
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(format!("invalid {flag} cgroup v2 path '{path}'"));
    }
    Ok(())
}

pub(crate) fn validate_args(args: &MaiandArgs) -> Result<(u32, u32), String> {
    if args.uds.as_os_str().is_empty() {
        return Err("--uds path must not be empty".to_owned());
    }
    let modes = parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let node_id = args.node_id.trim();
    if node_id.is_empty() || node_id.len() > 128 || node_id.chars().any(char::is_control) {
        return Err(format!("invalid --node-id '{}'", args.node_id));
    }
    SpiffeId::parse(&format!("spiffe://{}/system/maiand", args.trust_domain))
        .map_err(|e| format!("invalid --trust-domain '{}': {e}", args.trust_domain))?;
    for cg in &args.allowed_peer_cgroups {
        validate_cgroup_arg("--allowed-peer-cgroup", cg)?;
    }
    for cg in &args.gateway_peer_cgroups {
        validate_cgroup_arg("--gateway-peer-cgroup", cg)?;
    }
    if let Some(ref spiffe) = args.otlp_expected_spiffe {
        SpiffeId::parse(spiffe)
            .map_err(|e| format!("invalid --otlp-expected-spiffe '{spiffe}': {e}"))?;
    }
    if args.openmetrics_listen.is_some() || args.otlp_endpoint.is_some() {
        if args.tls_ca_cert.is_none() || args.tls_cert.is_none() || args.tls_key.is_none() {
            return Err(
                "OpenMetrics HTTPS and OTLP push require --tls-ca-cert, --tls-cert, and --tls-key"
                    .to_owned(),
            );
        }
        if let Some(ref ep) = args.otlp_endpoint {
            GatewayEndpoint::parse(ep).map_err(|e| e.to_string())?;
        }
    }
    Ok(modes)
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

fn cleanup_uds_if_socket(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if !ft.is_symlink() && ft.is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn shutdown_exporters(
    om_handle: Option<OpenMetricsServerHandle>,
    otlp_handle: Option<tokio::task::JoinHandle<()>>,
) {
    let om_fut = async move {
        if let Some(h) = om_handle {
            h.shutdown().await;
        }
    };
    let otlp_fut = async move {
        if let Some(h) = otlp_handle {
            let _ = h.await;
        }
    };
    tokio::join!(om_fut, otlp_fut);
}

async fn wait_and_shutdown_exporters(
    mut shutdown_rx: watch::Receiver<bool>,
    om_handle: Option<OpenMetricsServerHandle>,
    otlp_handle: Option<tokio::task::JoinHandle<()>>,
) {
    wait_shutdown(&mut shutdown_rx).await;
    shutdown_exporters(om_handle, otlp_handle).await;
}

/// Starts `maiand` UDS listener (plus optional authenticated OpenMetrics/OTLP exporters) until
/// `shutdown` resolves.
pub async fn run_cli_with_shutdown<F>(args: MaiandArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (sock_mode, parent_mode) = validate_args(&args)?;

    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;
    let uds_path = args.uds.clone();

    // Fail closed: never widen trusted_gateway_uids/cgroups from allowed_peer_uids/cgroups.
    let trusted_gateway_uids = args.gateway_peer_uids;
    let trusted_gateway_cgroups = args.gateway_peer_cgroups;
    let cfg = Arc::new(MaiandConfig {
        sys_root: args.sys_root,
        pstore_dir: args.pstore_dir,
        state_dir: args.state_dir,
        clear_pstore_after_archive: !args.keep_pstore,
        kmsg_path: args.kmsg_path,
        audit_log_path: args.audit_log,
        slots_path: args.slots_path,
        svid_status_path: args.svid_status_path,
        ntpd_status_path: args.ntpd_status_path,
        node_id: args.node_id,
        trust_domain: args.trust_domain,
        policy_bundle_path: args.policy_bundle,
        policy_trust_anchors_path: args.policy_trust_anchors,
        telemetry: TelemetryExportConfig {
            openmetrics_listen: args.openmetrics_listen,
            openmetrics_interval_seconds: args.openmetrics_interval_seconds,
            otlp_endpoint: args.otlp_endpoint,
            otlp_interval_seconds: args.otlp_interval_seconds,
            otlp_expected_spiffe: args.otlp_expected_spiffe,
            tls_ca_cert: args.tls_ca_cert,
            tls_cert: args.tls_cert,
            tls_key: args.tls_key,
        },
        trusted_gateway_uids,
        trusted_gateway_cgroups,
        ..MaiandConfig::default()
    });

    let state = Arc::new(MaiandState::new(Arc::clone(&cfg)));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let waiter_tx = shutdown_tx.clone();
    let waiter_task = tokio::spawn(async move {
        shutdown.await;
        let _ = waiter_tx.send(true);
    });

    let mut om_handle = None;
    if let Some(listen_addr) = cfg.telemetry.openmetrics_listen {
        let tcp = match TcpListener::bind(listen_addr).await {
            Ok(t) => t,
            Err(e) => {
                waiter_task.abort();
                cleanup_uds_if_socket(&uds_path);
                return Err(format!("bind openmetrics {listen_addr}: {e}"));
            }
        };
        let cfg_om = Arc::clone(&cfg);
        let started_at = state.started_at;
        let probe_om = state.nvme_probe();
        let mut om_shutdown = shutdown_rx.clone();
        let startup = tokio::task::spawn_blocking(move || {
            spawn_openmetrics_https_server(tcp, cfg_om, started_at, probe_om, async move {
                wait_shutdown(&mut om_shutdown).await;
            })
        })
        .await;
        match startup {
            Ok(Ok(handle)) => om_handle = Some(handle),
            Ok(Err(e)) => {
                let _ = shutdown_tx.send(true);
                waiter_task.abort();
                cleanup_uds_if_socket(&uds_path);
                return Err(e.to_string());
            }
            Err(e) => {
                let _ = shutdown_tx.send(true);
                waiter_task.abort();
                cleanup_uds_if_socket(&uds_path);
                return Err(format!("openmetrics startup task join error: {e}"));
            }
        }
    }

    let mut otlp_shutdown = shutdown_rx.clone();
    let otlp_handle = if cfg.telemetry.otlp_endpoint.is_some() {
        Some(spawn_otlp_push_loop(
            Arc::clone(&cfg),
            state.started_at,
            state.nvme_probe(),
            async move {
                wait_shutdown(&mut otlp_shutdown).await;
            },
        ))
    } else {
        None
    };

    let state_seed = Arc::clone(&state);
    let mut poll_shutdown = shutdown_rx.clone();
    let poll_join = tokio::select! {
        () = wait_shutdown(&mut poll_shutdown) => {
            let _ = shutdown_tx.send(true);
            shutdown_exporters(om_handle, otlp_handle).await;
            waiter_task.abort();
            drop(listener);
            cleanup_uds_if_socket(&uds_path);
            return Ok(());
        }
        res = tokio::task::spawn_blocking(move || state_seed.poll_events_once(true)) => res,
    };
    if let Err(e) = poll_join {
        let _ = shutdown_tx.send(true);
        shutdown_exporters(om_handle, otlp_handle).await;
        waiter_task.abort();
        cleanup_uds_if_socket(&uds_path);
        return Err(format!("initial event poll join error: {e}"));
    }

    let poller_state = Arc::clone(&state);
    let mut poller_shutdown = shutdown_rx.clone();
    let poller_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                () = wait_shutdown(&mut poller_shutdown) => break,
                _ = ticker.tick() => {
                    let st = Arc::clone(&poller_state);
                    let _ = tokio::task::spawn_blocking(move || st.poll_events_once(false)).await;
                }
            }
        }
    });

    let exp_shutdown = shutdown_rx.clone();
    let mut uds_shutdown = shutdown_rx;
    let handle = serve_state_with_policy_seeded(listener, state, policy, async move {
        wait_shutdown(&mut uds_shutdown).await;
    });
    tracing::info!(uds = %uds_path.display(), socket_mode = %args.socket_mode, "maiand ready");
    println!("maiand: ready (uds={})", uds_path.display());

    let (wait_res, ()) = tokio::join!(
        async {
            let res = handle.wait().await.map_err(|e| e.to_string());
            let _ = shutdown_tx.send(true);
            res
        },
        wait_and_shutdown_exporters(exp_shutdown, om_handle, otlp_handle),
    );
    poller_handle.abort();
    let _ = poller_handle.await;
    waiter_task.abort();
    if wait_res.is_err() {
        cleanup_uds_if_socket(&uds_path);
    }
    wait_res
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

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };

    fn test_args(dir: &std::path::Path, uds: PathBuf) -> MaiandArgs {
        MaiandArgs {
            uds,
            audit_log: dir.join("audit.jsonl"),
            kmsg_path: dir.join("kmsg"),
            sys_root: dir.join("sys"),
            pstore_dir: dir.join("pstore"),
            state_dir: dir.join("state"),
            keep_pstore: false,
            slots_path: dir.join("slots.json"),
            svid_status_path: dir.join("svid.json"),
            ntpd_status_path: dir.join("ntpd.json"),
            node_id: "ibitus-node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            openmetrics_listen: None,
            openmetrics_interval_seconds: 15,
            otlp_endpoint: None,
            otlp_interval_seconds: 30,
            otlp_expected_spiffe: None,
            tls_ca_cert: None,
            tls_cert: None,
            tls_key: None,
            allowed_peer_uids: vec![],
            allowed_peer_cgroups: vec![],
            gateway_peer_uids: vec![],
            gateway_peer_cgroups: vec![],
            policy_bundle: None,
            policy_trust_anchors: None,
            socket_mode: "0600".to_owned(),
        }
    }

    #[tokio::test]
    async fn parses_default_args_rejects_empty_uds_and_unauthorized_peercred() {
        let parsed = MaiandArgs::try_parse_from([
            "maiand",
            "--allowed-peer-cgroup",
            "/system/oquenad",
            "--svid-status-path",
            "/tmp/custom-svid.json",
        ])
        .unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/maiand.sock"));
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);
        assert!(parsed.gateway_peer_uids.is_empty());
        assert!(parsed.gateway_peer_cgroups.is_empty());
        assert_eq!(
            parsed.svid_status_path,
            PathBuf::from("/tmp/custom-svid.json")
        );

        let gw_parsed = MaiandArgs::try_parse_from([
            "maiand",
            "--allowed-peer-uid",
            "1000",
            "--allowed-peer-cgroup",
            "/system/other",
            "--gateway-peer-cgroup",
            "/system/oquenad",
            "--policy-bundle",
            "/var/lib/ibitus/oquenad/policy-bundle.json",
        ])
        .unwrap();
        assert!(gw_parsed.gateway_peer_uids.is_empty());
        assert_eq!(gw_parsed.gateway_peer_cgroups, vec!["/system/oquenad"]);
        assert_eq!(
            gw_parsed.policy_bundle,
            Some(PathBuf::from("/var/lib/ibitus/oquenad/policy-bundle.json"))
        );

        let dir = tempdir().unwrap();
        let err = run_cli(test_args(dir.path(), PathBuf::new()))
            .await
            .unwrap_err();
        assert!(err.contains("--uds"));

        // Fail closed when OpenMetrics or OTLP is requested without TLS credentials.
        let mut no_tls_args = test_args(dir.path(), dir.path().join("om.sock"));
        no_tls_args.openmetrics_listen = Some("127.0.0.1:0".parse().unwrap());
        let tls_err = run_cli(no_tls_args).await.unwrap_err();
        assert!(tls_err.contains("--tls-ca-cert"));

        let mut bad_otlp_args = test_args(dir.path(), dir.path().join("otlp.sock"));
        bad_otlp_args.otlp_endpoint = Some("http://insecure:4317".to_owned());
        bad_otlp_args.tls_ca_cert = Some(dir.path().join("ca.pem"));
        bad_otlp_args.tls_cert = Some(dir.path().join("cert.pem"));
        bad_otlp_args.tls_key = Some(dir.path().join("key.pem"));
        assert!(run_cli(bad_otlp_args).await.is_err());

        let mut bad_mode_args = test_args(dir.path(), dir.path().join("mode.sock"));
        bad_mode_args.socket_mode = "0777".to_owned();
        assert!(run_cli(bad_mode_args).await.is_err());

        // Exercise full run_cli_with_shutdown with OpenMetrics PQ-TLS + OTLP loop + UDS shutdown.
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        srv_params.subject_alt_names.push(SanType::URI(
            "spiffe://ibitus.internal/system/maiand".try_into().unwrap(),
        ));
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let ca_path = dir.path().join("cli-ca.pem");
        let cert_path = dir.path().join("cli-srv.pem");
        let key_path = dir.path().join("cli-srv.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&key_path, srv_key.serialize_pem()).unwrap();

        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let om_addr = probe_listener.local_addr().unwrap();
        drop(probe_listener);

        let mut full_args = test_args(dir.path(), dir.path().join("full/maiand.sock"));
        full_args.openmetrics_listen = Some(om_addr);
        full_args.otlp_endpoint = Some("https://127.0.0.1:4317".to_owned());
        full_args.otlp_interval_seconds = 60;
        full_args.tls_ca_cert = Some(ca_path);
        full_args.tls_cert = Some(cert_path);
        full_args.tls_key = Some(key_path);
        full_args.allowed_peer_uids = vec![rustix::process::geteuid().as_raw()];

        let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
        let cli_task = tokio::spawn(run_cli_with_shutdown(full_args, async move {
            let _ = shut_rx.await;
        }));
        let mut om_alive = false;
        for _ in 0..50 {
            if tokio::net::TcpStream::connect(om_addr).await.is_ok() {
                om_alive = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            om_alive,
            "OpenMetrics listener did not stay alive during runtime"
        );
        // Confirm listener remains up (not killed right after startup).
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(tokio::net::TcpStream::connect(om_addr).await.is_ok());

        let _ = shut_tx.send(());
        cli_task.await.unwrap().unwrap();
        assert!(
            tokio::net::TcpStream::connect(om_addr).await.is_err(),
            "OpenMetrics listener must stop after shutdown"
        );

        let sock = dir.path().join("sec/maiand.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let cfg = Arc::new(MaiandConfig {
            audit_log_path: dir.path().join("audit.jsonl"),
            kmsg_path: dir.path().join("kmsg"),
            pstore_dir: dir.path().join("pstore"),
            state_dir: dir.path().join("state"),
            sys_root: dir.path().join("sys"),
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

    #[tokio::test]
    async fn validates_flags_before_bind_and_unlinks_uds_on_startup_failure() {
        let dir = tempdir().unwrap();

        let bad_dir_uds = dir.path().join("never-created/maiand.sock");
        let mut bad_spiffe = test_args(dir.path(), bad_dir_uds.clone());
        bad_spiffe.openmetrics_listen = Some("127.0.0.1:0".parse().unwrap());
        bad_spiffe.otlp_expected_spiffe = Some("not-a-spiffe-id".to_owned());
        bad_spiffe.tls_ca_cert = Some(dir.path().join("ca.pem"));
        bad_spiffe.tls_cert = Some(dir.path().join("cert.pem"));
        bad_spiffe.tls_key = Some(dir.path().join("key.pem"));
        assert!(run_cli(bad_spiffe).await.is_err());
        assert!(!bad_dir_uds.parent().unwrap().exists());

        let mut bad_cg = test_args(dir.path(), bad_dir_uds.clone());
        bad_cg.allowed_peer_cgroups = vec!["relative/cg".to_owned()];
        assert!(run_cli(bad_cg).await.is_err());
        assert!(!bad_dir_uds.parent().unwrap().exists());

        let mut bad_node = test_args(dir.path(), bad_dir_uds.clone());
        bad_node.node_id = "   ".to_owned();
        assert!(run_cli(bad_node).await.is_err());
        assert!(!bad_dir_uds.parent().unwrap().exists());

        let mut bad_td = test_args(dir.path(), bad_dir_uds.clone());
        bad_td.trust_domain = "bad domain/x".to_owned();
        assert!(run_cli(bad_td).await.is_err());
        assert!(!bad_dir_uds.parent().unwrap().exists());

        // Bind a TCP port so OpenMetrics bind fails after bind_secure_uds; verify UDS is unlinked.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let cleanup_uds = dir.path().join("cleanup/maiand.sock");
        let mut fail_start = test_args(dir.path(), cleanup_uds.clone());
        fail_start.openmetrics_listen = Some(occupied_addr);
        fail_start.tls_ca_cert = Some(dir.path().join("missing-ca.pem"));
        fail_start.tls_cert = Some(dir.path().join("missing-cert.pem"));
        fail_start.tls_key = Some(dir.path().join("missing-key.pem"));
        assert!(run_cli(fail_start).await.is_err());
        assert!(!cleanup_uds.exists());
        drop(occupied);
    }
}
