// SPDX-License-Identifier: Apache-2.0
//! UDS listener, bounded dynamic JWKS HTTP endpoint, and CLI startup for `arond`.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::spiffe::SpiffeId;
use quatiara::v0::aron_service_server::AronServiceServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::clock::{ClockProbe, SystemClockProbe};
use crate::jwt::KeyCustodyPolicy;
use crate::service::{AronState, ArondServiceImpl};
use crate::svid::{
    AcmeEndpoint, AcmeMtlsAuthority, AcmeTlsMaterials, DEFAULT_RENEW_BEFORE_SECS,
    DEFAULT_SVID_STATUS_PATH, ReenrollAwareAuthority, SvidAuthority, SvidRotator,
    SvidRotatorConfig, SvidRuntimeStatus, inspect_leaf_validity, read_regular_bounded,
    write_svid_status,
};
use crate::tpm::{DEFAULT_ATTESTATION_PCR_MASK, LinuxTpmrmDevice, TpmBackend};

const MAX_JWKS_CONNECTIONS: usize = 32;
const MAX_JWKS_REQUEST_BYTES: usize = 4_096;
const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const JWKS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const JWKS_ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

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

    /// Optional PEM certificate file used to report real active X.509 SVID `notAfter`
    /// and serve as the target leaf certificate for automatic rotation.
    #[arg(long)]
    pub svid_cert: Option<PathBuf>,

    /// Optional PEM private key file rotated alongside `--svid-cert` (`0600` or `0640`).
    #[arg(long)]
    pub svid_key: Option<PathBuf>,

    /// File mode applied to rotated `--svid-key` files (`0600` or `0640`).
    #[arg(long, default_value = "0600")]
    pub svid_key_mode: String,

    /// Standardized runtime SVID status JSON path (`0644`).
    #[arg(long, default_value = DEFAULT_SVID_STATUS_PATH)]
    pub svid_status_path: PathBuf,

    /// Optional ACME-mTLS authority endpoint (`https://host:port[/base]` or `unix:///path.sock`)
    /// enabling automatic X.509-SVID rotation.
    #[arg(long)]
    pub acme_endpoint: Option<String>,

    /// Allowed `SO_PEERCRED` peer UID(s) when `--acme-endpoint` uses `unix://`.
    #[arg(long = "acme-peer-uid")]
    pub acme_peer_uids: Vec<u32>,

    /// Optional post-expiration X.509-SVID re-enrollment endpoint (`unix:///path.sock` with
    /// `SO_PEERCRED`, or `https://host:port[/base]` using server-auth PQ-TLS 1.3 pinned to
    /// `--ca-cert` plus a live TPM-AK `TPM2_Quote`).
    #[arg(long)]
    pub acme_reenroll_endpoint: Option<String>,

    /// Allowed `SO_PEERCRED` peer UID(s) when `--acme-reenroll-endpoint` uses `unix://`
    /// (falls back to `--acme-peer-uid` when empty).
    #[arg(long = "acme-reenroll-peer-uid")]
    pub acme_reenroll_peer_uids: Vec<u32>,

    /// Optional SPIFFE ID requested during automatic X.509-SVID rotation
    /// (defaults to `spiffe://<trust_domain>/system/oquenad`).
    #[arg(long)]
    pub svid_spiffe_id: Option<String>,

    /// DNS SAN(s) included in SVID CSRs and validated on renewed server certificates.
    #[arg(long = "svid-dns-name")]
    pub svid_dns_names: Vec<String>,

    /// IP SAN(s) included in SVID CSRs and validated on renewed server certificates.
    #[arg(long = "svid-ip-san")]
    pub svid_ip_sans: Vec<std::net::IpAddr>,

    /// Minimum lead time in seconds prior to leaf `notAfter` before triggering SVID renewal.
    #[arg(long, default_value_t = DEFAULT_RENEW_BEFORE_SECS)]
    pub svid_renew_before_secs: u64,

    /// SVID expiration check interval in seconds.
    #[arg(long, default_value_t = 30)]
    pub svid_poll_interval_secs: u64,

    /// Persistent state directory storing confined Factotum keys.
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Signed `PcrPolicyBundle` JSON path enabling `IBTPMv3\0` `TPM2_PolicyAuthorize` custody.
    #[arg(long, default_value = "/run/ibitus/arond/pcr-policy.json")]
    pub pcr_policy: PathBuf,

    /// Node SPIFFE trust domain.
    #[arg(long, default_value = "ibitus.internal")]
    pub trust_domain: String,

    /// Sovereign node identifier.
    #[arg(long, default_value = "ibitus-node-01")]
    pub node_id: String,

    /// Optional Bottom Turtle SPIRE endpoint(s).
    #[arg(long)]
    pub spire_endpoint: Vec<String>,

    /// Simulated clock offset in microseconds (gated to `test-hooks` builds for PoC-2 skew testing).
    #[cfg(any(test, feature = "test-hooks"))]
    #[arg(long, default_value_t = 0)]
    pub simulated_skew_micros: i64,

    /// Allow valid RTC wall-clock (>= 2024-01-01) when kernel adjtimex reports initial STA_UNSYNC
    /// (explicit pre-v0.2.0 / offline VM harness opt-in until ntpd-rs ships; disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_unsynced_rtc: bool,

    /// Path to the `ntpd-rs` NTS verification status JSON snapshot.
    #[arg(long, default_value = crate::clock::DEFAULT_NTPD_STATUS_PATH)]
    pub ntpd_status_path: PathBuf,

    /// Fail closed unless `ntpd-rs` reports fresh NTS-authenticated clock synchronization.
    #[arg(long, default_value_t = false)]
    pub require_nts: bool,

    /// Optional absolute path to `ntp-ctl` binary polled to emit `--ntpd-status-path`.
    #[arg(long)]
    pub ntp_ctl: Option<PathBuf>,

    /// Optional absolute path to `ntp.toml` passed to `ntp-ctl status -c`.
    #[arg(long)]
    pub ntp_config: Option<PathBuf>,

    /// Steady-state polling interval in seconds for `ntp-ctl` status updates.
    #[arg(long, default_value_t = crate::clock::DEFAULT_NTP_POLL_INTERVAL_SECS)]
    pub ntp_poll_interval_secs: u64,

    /// Explicit opt-in allowing unencrypted `0600` PKCS#8 Factotum key custody when TPM 2.0 is unavailable.
    #[arg(long, default_value_t = false)]
    pub allow_software_key_custody: bool,

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// UDS UID(s) attested as `oquenad` gateway callers authorized to mint delegated JWT-SVIDs.
    #[arg(long = "gateway-peer-uid")]
    pub gateway_peer_uids: Vec<u32>,

    /// Optional required cgroup v2 path pattern enforced on attested gateway UDS callers.
    #[arg(long)]
    pub gateway_peer_cgroup: Option<String>,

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
    // `arond` inspects `PeerCredentials.cgroup_path` in `authorize_mint_caller` and
    // `authorize_attestation_caller`, so always enable verified peer cgroup lookup.
    let policy = policy.with_peer_cgroup_lookup(true);
    let router = grpc_server_builder("arond")
        .add_service(AronServiceServer::new(svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES));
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

/// Serves a bounded read-only HTTP endpoint dynamically serializing `state.signer.jwks_json()`
/// on `GET /.well-known/jwks.json`.
pub fn serve_jwks_http<F>(
    listener: TcpListener,
    state: Arc<AronState>,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sem = Arc::new(Semaphore::new(MAX_JWKS_CONNECTIONS));
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(conn) => conn,
                        Err(err) => {
                            tracing::warn!(error = %err, "transient JWKS HTTP accept error; backing off");
                            tokio::select! {
                                _ = &mut shutdown => break,
                                () = tokio::time::sleep(JWKS_ACCEPT_BACKOFF) => {}
                            }
                            continue;
                        }
                    };
                    if let Ok(permit) = Arc::clone(&sem).try_acquire_owned() {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_jwks_conn(stream, &st).await;
                        });
                    } else {
                        tracing::warn!("JWKS HTTP connection cap reached; shedding connection");
                    }
                }
            }
        }
    })
}

async fn handle_jwks_conn(mut stream: TcpStream, state: &AronState) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_res = tokio::time::timeout(JWKS_IO_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remaining = MAX_JWKS_REQUEST_BYTES.saturating_sub(buf.len());
            let take = n.min(remaining);
            if let Some(slice) = chunk.get(..take) {
                buf.extend_from_slice(slice);
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_JWKS_REQUEST_BYTES {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    if !matches!(read_res, Ok(Ok(()))) || buf.is_empty() {
        return;
    }

    let req_text = String::from_utf8_lossy(&buf);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next();
    let target = parts.next();

    let resp = match (method, target) {
        (Some("GET"), Some("/.well-known/jwks.json")) => match state.signer.jwks_json() {
            Ok(jwks_json) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nCache-Control: max-age=60\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                jwks_json.len(),
                jwks_json
            ),
            Err(err) => {
                tracing::error!(error = %err, "failed serializing dynamic JWKS payload");
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            }
        },
        (Some(m), _) if m != "GET" => {
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned()
        }
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
    };
    let _ = tokio::time::timeout(JWKS_IO_TIMEOUT, async {
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

/// Starts `arond` UDS listener (and optional JWKS HTTP server + SVID rotator) until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: ArondArgs) -> Result<(), String> {
    run_cli_with_shutdown(args, shutdown_signal()).await
}

fn build_reenroll_authority(
    endpoint_raw: &str,
    ca_cert: &std::path::Path,
    reenroll_peer_uids: &[u32],
    fallback_peer_uids: &[u32],
    tpm: Arc<dyn TpmBackend>,
) -> Result<Arc<dyn SvidAuthority>, String> {
    let endpoint = AcmeEndpoint::parse(endpoint_raw).map_err(|e| e.to_string())?;
    let mut auth = match &endpoint {
        AcmeEndpoint::Https { .. } => AcmeMtlsAuthority::new(
            endpoint,
            Some(AcmeTlsMaterials::ServerAuthOnlyPath {
                ca_path: ca_cert.to_path_buf(),
            }),
        )
        .map_err(|e| e.to_string())?
        .with_tpm_reenroll_backend(tpm, DEFAULT_ATTESTATION_PCR_MASK),
        AcmeEndpoint::Unix { .. } => {
            AcmeMtlsAuthority::new(endpoint, None).map_err(|e| e.to_string())?
        }
    };
    let peer_uids = if reenroll_peer_uids.is_empty() {
        fallback_peer_uids
    } else {
        reenroll_peer_uids
    };
    if !peer_uids.is_empty() {
        auth = auth.with_allowed_uds_peer_uids(peer_uids.to_vec());
    }
    Ok(Arc::new(auth))
}

/// Starts `arond` UDS listener (and optional JWKS HTTP server + SVID rotator) until `shutdown` resolves.
pub async fn run_cli_with_shutdown<F>(args: ArondArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;

    if args.allow_unsynced_rtc {
        tracing::warn!("--allow-unsynced-rtc enabled: bypassing kernel adjtimex STA_UNSYNC gate");
    }
    let custody_policy = if args.allow_software_key_custody {
        tracing::warn!(
            "--allow-software-key-custody enabled: permitting unencrypted 0600 PKCS#8 Factotum key fallback"
        );
        KeyCustodyPolicy::AllowSoftwareFallback
    } else {
        KeyCustodyPolicy::RequireTpm
    };

    #[cfg(any(test, feature = "test-hooks"))]
    let simulated_offset_micros = args.simulated_skew_micros;
    #[cfg(not(any(test, feature = "test-hooks")))]
    let simulated_offset_micros = 0;

    let tpm: Arc<dyn TpmBackend> = Arc::new(
        LinuxTpmrmDevice::new(&args.tpmrm)
            .with_ak_blob_path(args.state_dir.join(ibitus_cotis_rt::ARON_AK_BLOB_REL))
            .with_pcr_policy_path(&args.pcr_policy),
    );
    let ntpd_status_path = args.ntpd_status_path.clone();
    let clock: Arc<dyn ClockProbe> = Arc::new(SystemClockProbe {
        simulated_offset_micros,
        require_kernel_sync: !args.allow_unsynced_rtc,
        ntpd_status_path: args.ntpd_status_path,
        require_nts: args.require_nts,
        ..SystemClockProbe::default()
    });
    let mut state = AronState::new_with_custody(
        &args.node_id,
        &args.trust_domain,
        &args.ca_cert,
        &args.state_dir,
        args.spire_endpoint,
        Arc::clone(&tpm),
        Arc::clone(&clock),
        custody_policy,
    )?
    .with_attested_gateway_uids(args.gateway_peer_uids)
    .with_svid_status_path(&args.svid_status_path);
    if let Some(cg) = args.gateway_peer_cgroup {
        state = state.with_attested_gateway_cgroup(cg);
    }
    if let Some(svid_cert) = &args.svid_cert {
        state = state.with_svid_cert_path(svid_cert);
    }
    let state = Arc::new(state);

    let svid_spiffe = match &args.svid_spiffe_id {
        Some(raw) => SpiffeId::parse(raw).map_err(|e| format!("invalid --svid-spiffe-id: {e}"))?,
        None => SpiffeId::parse(&format!("spiffe://{}/system/oquenad", args.trust_domain))
            .map_err(|e| format!("invalid default SVID SPIFFE ID: {e}"))?,
    };

    let mut svid_guard: Option<(oneshot::Sender<()>, JoinHandle<()>)> = None;
    if args.acme_endpoint.is_some() || args.acme_reenroll_endpoint.is_some() {
        let cert_path = args.svid_cert.clone().ok_or_else(|| {
            "--acme-endpoint/--acme-reenroll-endpoint requires --svid-cert to store rotated SVID certificates".to_owned()
        })?;
        let key_path = args.svid_key.clone().ok_or_else(|| {
            "--acme-endpoint/--acme-reenroll-endpoint requires --svid-key to store rotated SVID private keys".to_owned()
        })?;
        let primary: Option<Arc<dyn SvidAuthority>> = match &args.acme_endpoint {
            Some(endpoint_raw) => {
                let endpoint = AcmeEndpoint::parse(endpoint_raw).map_err(|e| e.to_string())?;
                let tls = match &endpoint {
                    AcmeEndpoint::Https { .. } => Some(AcmeTlsMaterials::Paths {
                        ca_path: args.ca_cert.clone(),
                        cert_path: cert_path.clone(),
                        key_path: key_path.clone(),
                    }),
                    AcmeEndpoint::Unix { .. } => None,
                };
                let mut auth = AcmeMtlsAuthority::new(endpoint, tls).map_err(|e| e.to_string())?;
                if !args.acme_peer_uids.is_empty() {
                    auth = auth.with_allowed_uds_peer_uids(args.acme_peer_uids.clone());
                }
                Some(Arc::new(auth))
            }
            None => None,
        };
        let reenroll: Option<Arc<dyn SvidAuthority>> = match &args.acme_reenroll_endpoint {
            Some(endpoint_raw) => Some(build_reenroll_authority(
                endpoint_raw,
                &args.ca_cert,
                &args.acme_reenroll_peer_uids,
                &args.acme_peer_uids,
                tpm,
            )?),
            None => None,
        };
        let authority: Arc<dyn SvidAuthority> = match (primary, reenroll) {
            (Some(p), Some(r)) => Arc::new(ReenrollAwareAuthority::new(p, r, Arc::clone(&clock))),
            (Some(p), None) => p,
            (None, Some(r)) => r,
            (None, None) => {
                return Err("missing ACME renewal or re-enrollment authority".to_owned());
            }
        };
        for dns in &args.svid_dns_names {
            if dns.is_empty()
                || dns
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(format!("invalid --svid-dns-name '{dns}'"));
            }
        }
        if args.svid_dns_names.is_empty() && args.svid_ip_sans.is_empty() {
            tracing::warn!(
                "no --svid-dns-name or --svid-ip-san configured; rotated SVID will carry only SPIFFE URI SAN"
            );
        }
        let poll_secs = args.svid_poll_interval_secs.max(1);
        let key_file_mode = match args.svid_key_mode.as_str() {
            "0600" | "600" => 0o600,
            "0640" | "640" => 0o640,
            other => {
                return Err(format!(
                    "invalid --svid-key-mode '{other}' (expected '0600' or '0640')"
                ));
            }
        };
        let rot_cfg = SvidRotatorConfig {
            dns_names: args.svid_dns_names,
            ip_sans: args.svid_ip_sans,
            key_file_mode,
            renew_before_secs: args.svid_renew_before_secs,
            poll_interval: Duration::from_secs(poll_secs),
            ..SvidRotatorConfig::new(
                svid_spiffe,
                cert_path,
                key_path,
                &args.ca_cert,
                &args.svid_status_path,
            )
        };
        let rotator = Arc::new(SvidRotator::new(rot_cfg, authority, clock));
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            rotator
                .run(async move {
                    let _ = rx.await;
                })
                .await;
        });
        svid_guard = Some((tx, task));
    } else if let Some(cert_path) = &args.svid_cert {
        let not_after_unix_ms = read_regular_bounded(cert_path, 512 * 1024)
            .ok()
            .and_then(|pem| inspect_leaf_validity(&pem).ok())
            .map_or(0, |(_, na)| na.saturating_mul(1000));
        let init_status = SvidRuntimeStatus {
            spiffe_id: svid_spiffe.to_string(),
            not_after_unix_ms,
            last_rotated_unix_ms: None,
            renewal_error: None,
        };
        if let Err(err) = write_svid_status(&args.svid_status_path, &init_status) {
            tracing::warn!(
                error = %err,
                path = %args.svid_status_path.display(),
                "failed writing initial arond SVID status snapshot"
            );
        }
    }

    let mut jwks_guard: Option<(oneshot::Sender<()>, JoinHandle<()>)> = None;
    if let Some(jwks_addr) = args.jwks_listen {
        let tcp_listener = TcpListener::bind(jwks_addr)
            .await
            .map_err(|e| format!("bind JWKS {jwks_addr}: {e}"))?;
        let (tx, rx) = oneshot::channel::<()>();
        let task = serve_jwks_http(tcp_listener, Arc::clone(&state), async move {
            let _ = rx.await;
        });
        jwks_guard = Some((tx, task));
    }

    let mut ntp_guard: Option<(oneshot::Sender<()>, JoinHandle<()>)> = None;
    if let Some(ntp_ctl) = args.ntp_ctl {
        let ntp_config = args.ntp_config;
        let steady_secs = args.ntp_poll_interval_secs.max(1);
        let status_out = ntpd_status_path;
        let (tx, mut rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                let ctl_path = ntp_ctl.clone();
                let cfg_path = ntp_config.clone();
                let out_path = status_out.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let now_secs = SystemClockProbe::default().now_unix_secs();
                    match crate::clock::poll_ntp_ctl_once(
                        &ctl_path,
                        cfg_path.as_deref(),
                        Duration::from_secs(crate::clock::DEFAULT_NTP_POLL_TIMEOUT_SECS),
                        now_secs,
                    ) {
                        Ok(snap) => {
                            crate::clock::write_ntpd_status_atomic(&out_path, &snap)?;
                            Ok::<bool, String>(snap.synchronized)
                        }
                        Err(err) => {
                            let unsync = crate::clock::NtpdStatusSnapshot {
                                updated_unix_secs: now_secs,
                                nts_peers_active: 0,
                                stratum: 16,
                                offset_micros: 0,
                                synchronized: false,
                                monotonic_uptime_secs: Some(crate::clock::monotonic_now_secs()),
                            };
                            let _ = crate::clock::write_ntpd_status_atomic(&out_path, &unsync);
                            Err(err)
                        }
                    }
                })
                .await;

                let synced = match res {
                    Ok(Ok(is_synced)) => is_synced,
                    Ok(Err(err)) => {
                        tracing::debug!(error = %err, "ntp-ctl status poll failed; retrying");
                        false
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "ntp-ctl poll task join error");
                        false
                    }
                };
                let sleep_secs = if synced {
                    backoff_secs = 1;
                    steady_secs
                } else {
                    let wait = backoff_secs.min(steady_secs);
                    backoff_secs = backoff_secs.saturating_mul(2).min(steady_secs);
                    wait
                };
                tokio::select! {
                    _ = &mut rx => break,
                    () = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
                }
            }
        });
        ntp_guard = Some((tx, task));
    }

    let handle = serve_uds_with_policy(listener, state, policy, shutdown);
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
    if let Some((tx, task)) = ntp_guard {
        let _ = tx.send(());
        let _ = task.await;
    }
    if let Some((tx, task)) = svid_guard {
        let _ = tx.send(());
        let _ = task.await;
    }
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
        let parsed =
            ArondArgs::try_parse_from(["arond", "--allowed-peer-cgroup", "/system/oquenad"])
                .unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/arond.sock"));
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(
            parsed.svid_status_path,
            PathBuf::from(DEFAULT_SVID_STATUS_PATH)
        );
        assert_eq!(parsed.svid_renew_before_secs, DEFAULT_RENEW_BEFORE_SECS);
        assert!(!parsed.allow_unsynced_rtc);
        assert!(!parsed.require_nts);
        assert!(!parsed.allow_software_key_custody);
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);
        assert!(
            ArondArgs::try_parse_from(["arond", "--require-nts"])
                .unwrap()
                .require_nts
        );
        assert!(
            ArondArgs::try_parse_from(["arond", "--allow-unsynced-rtc"])
                .unwrap()
                .allow_unsynced_rtc
        );
        assert!(
            ArondArgs::try_parse_from(["arond", "--allow-software-key-custody"])
                .unwrap()
                .allow_software_key_custody
        );
        let with_ntp = ArondArgs::try_parse_from([
            "arond",
            "--ntp-ctl",
            "/usr/libexec/ibitus/ntp-ctl",
            "--ntp-config",
            "/usr/lib/ibitus/ntp.toml",
            "--ntp-poll-interval-secs",
            "5",
        ])
        .unwrap();
        assert_eq!(
            with_ntp.ntp_ctl,
            Some(PathBuf::from("/usr/libexec/ibitus/ntp-ctl"))
        );
        assert_eq!(
            with_ntp.ntp_config,
            Some(PathBuf::from("/usr/lib/ibitus/ntp.toml"))
        );
        assert_eq!(with_ntp.ntp_poll_interval_secs, 5);

        let dir = tempdir().unwrap();
        let bad = ArondArgs {
            uds: PathBuf::new(),
            tpmrm: PathBuf::from("/dev/tpmrm0"),
            ca_cert: dir.path().join("ca.pem"),
            svid_cert: None,
            svid_key: None,
            svid_key_mode: "0600".to_owned(),
            svid_status_path: dir.path().join("arond-svid-status.json"),
            acme_endpoint: None,
            acme_peer_uids: vec![],
            acme_reenroll_endpoint: None,
            acme_reenroll_peer_uids: vec![],
            svid_spiffe_id: None,
            svid_dns_names: vec![],
            svid_ip_sans: vec![],
            svid_renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
            svid_poll_interval_secs: 30,
            state_dir: dir.path().to_path_buf(),
            pcr_policy: dir.path().join("pcr-policy.json"),
            trust_domain: "ibitus.internal".to_owned(),
            node_id: "node-01".to_owned(),
            spire_endpoint: vec![],
            simulated_skew_micros: 0,
            allow_unsynced_rtc: false,
            ntpd_status_path: PathBuf::from(crate::clock::DEFAULT_NTPD_STATUS_PATH),
            require_nts: false,
            ntp_ctl: None,
            ntp_config: None,
            ntp_poll_interval_secs: crate::clock::DEFAULT_NTP_POLL_INTERVAL_SECS,
            allow_software_key_custody: false,
            allowed_peer_uids: vec![],
            allowed_peer_cgroups: vec![],
            gateway_peer_uids: vec![],
            gateway_peer_cgroup: None,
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

    #[tokio::test]
    async fn run_cli_with_shutdown_initializes_svid_status_and_rotator() {
        let dir = tempdir().unwrap();
        let ca = rcgen::generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca.cert.pem()).unwrap();

        let svid =
            rcgen::generate_simple_self_signed(["oquenad.ibitus.internal".to_owned()]).unwrap();
        let cert_path = dir.path().join("server.pem");
        let key_path = dir.path().join("server.key");
        std::fs::write(&cert_path, svid.cert.pem()).unwrap();
        std::fs::write(&key_path, svid.signing_key.serialize_pem()).unwrap();

        let status_path = dir.path().join("run/arond-svid-status.json");
        let uds1 = dir.path().join("run/arond1.sock");
        let args1 = ArondArgs::try_parse_from([
            "arond",
            "--uds",
            uds1.to_str().unwrap(),
            "--tpmrm",
            dir.path().join("no-tpmrm").to_str().unwrap(),
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--svid-cert",
            cert_path.to_str().unwrap(),
            "--svid-status-path",
            status_path.to_str().unwrap(),
            "--state-dir",
            dir.path().join("state1").to_str().unwrap(),
            "--allow-unsynced-rtc",
            "--allow-software-key-custody",
            "--jwks-listen",
            "127.0.0.1:0",
        ])
        .unwrap();

        run_cli_with_shutdown(args1, async {
            tokio::time::sleep(Duration::from_millis(40)).await;
        })
        .await
        .unwrap();

        let st = crate::svid::read_svid_status(&status_path).unwrap();
        assert_eq!(st.spiffe_id, "spiffe://ibitus.internal/system/oquenad");
        assert!(st.not_after_unix_ms > 0);
        assert_eq!(st.last_rotated_unix_ms, None);

        // Also test --acme-endpoint + --svid-key + --svid-spiffe-id startup and clean shutdown.
        let uds2 = dir.path().join("run/arond2.sock");
        let acme_sock = dir.path().join("run/acme.sock");
        let args2 = ArondArgs::try_parse_from([
            "arond",
            "--uds",
            uds2.to_str().unwrap(),
            "--tpmrm",
            dir.path().join("no-tpmrm").to_str().unwrap(),
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--svid-cert",
            cert_path.to_str().unwrap(),
            "--svid-key",
            key_path.to_str().unwrap(),
            "--svid-status-path",
            status_path.to_str().unwrap(),
            "--svid-spiffe-id",
            "spiffe://ibitus.internal/node/node-01",
            "--acme-endpoint",
            &format!("unix://{}", acme_sock.display()),
            "--acme-reenroll-endpoint",
            &format!("unix://{}", dir.path().join("run/reenroll.sock").display()),
            "--acme-reenroll-peer-uid",
            "0",
            "--svid-poll-interval-secs",
            "1",
            "--state-dir",
            dir.path().join("state2").to_str().unwrap(),
            "--allow-unsynced-rtc",
            "--allow-software-key-custody",
        ])
        .unwrap();

        let with_sans = ArondArgs::try_parse_from([
            "arond",
            "--svid-dns-name",
            "oquenad.ibitus.internal",
            "--svid-ip-san",
            "127.0.0.1",
            "--gateway-peer-cgroup",
            "/system/oquenad",
            "--acme-reenroll-endpoint",
            "https://ca.ibitus.internal:8443/acme",
            "--acme-reenroll-peer-uid",
            "1000",
        ])
        .unwrap();
        assert_eq!(with_sans.svid_dns_names, vec!["oquenad.ibitus.internal"]);
        assert_eq!(
            with_sans.acme_reenroll_endpoint.as_deref(),
            Some("https://ca.ibitus.internal:8443/acme")
        );
        assert_eq!(with_sans.acme_reenroll_peer_uids, vec![1000]);
        assert_eq!(
            with_sans.svid_ip_sans,
            vec!["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            with_sans.gateway_peer_cgroup.as_deref(),
            Some("/system/oquenad")
        );

        run_cli_with_shutdown(args2, async {
            tokio::time::sleep(Duration::from_millis(40)).await;
        })
        .await
        .unwrap();

        // JWKS HTTP server responds 200 OK and shuts down promptly even with an idle client socket.
        let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_addr = jwks_listener.local_addr().unwrap();
        let jwks_state = Arc::new(
            AronState::new(
                "node-01",
                "ibitus.internal",
                ca_path,
                &dir.path().join("jwks-state"),
                vec![],
                Arc::new(MockTpmDevice::healthy()),
                Arc::new(SystemClockProbe::default()),
            )
            .unwrap(),
        );
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let jwks_task = serve_jwks_http(jwks_listener, jwks_state, async move {
            let _ = stop_rx.await;
        });
        let mut client = TcpStream::connect(jwks_addr).await.unwrap();
        client
            .write_all(b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("\"kty\":\"EC\""));
        let _idle_client = TcpStream::connect(jwks_addr).await.unwrap();
        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(3), jwks_task)
            .await
            .unwrap()
            .unwrap();
    }
}
