// SPDX-License-Identifier: Apache-2.0
//! Isolated Day-0 Maintenance Mode PQ-TLS 1.3 server with ephemeral TPM-EK-attested certificate
//! accepting only `GetNodeInfo`, `GetHealth`, `DiffNodeConfig`, and `ApplyNodeConfig` before
//! transitioning cleanly into mandatory PQ-mTLS provisioned runtime (`fike/monangar#12`).

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::digest;
use ibitus_cotis_rt::{bind_secure_uds, now_unix_ms, parse_socket_mode};
use quatiara::spiffe::SpiffeId;
use quatiara::v0::node_service_server::{NodeService, NodeServiceServer};
use quatiara::v0::{
    ApplyNodeConfigRequest, ApplyNodeConfigResponse, DiffNodeConfigRequest, DiffNodeConfigResponse,
    GetDay0SeedStatusRequest, GetDay0SeedStatusResponse, GetHardwareInventoryRequest,
    GetHardwareInventoryResponse, GetHealthRequest, GetHealthResponse, GetNodeInfoRequest,
    GetNodeInfoResponse, GetTopologyRequest, GetTopologyResponse, HealthState, HealthStatus,
    InstallPolicyBundleRequest, InstallPolicyBundleResponse, ListSystemCotesRequest,
    ListSystemCotesResponse, RebootRequest, RebootResponse, ResetNodeRequest, ResetNodeResponse,
    ShutdownRequest, ShutdownResponse,
};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::version::TLS13;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};
use tracing::warn;

use crate::cli::OquenadArgs;
use crate::server::{
    GRPC_REQUEST_TIMEOUT, HTTP2_KEEPALIVE_INTERVAL, HTTP2_KEEPALIVE_TIMEOUT,
    HTTP2_MAX_CONCURRENT_STREAMS, MAX_ACTIVE_CONNECTIONS, MAX_CONCURRENT_HANDSHAKES,
    MAX_CONCURRENT_REQUESTS_PER_CONN, MAX_GRPC_MESSAGE_BYTES, TLS_HANDSHAKE_TIMEOUT,
};
use crate::service::NodeState;
use crate::tls::{PeerIdentity, install_crypto_provider};

/// Default path where `ipisd` exports the public TPM 2.0 Endorsement Key JSON (`0644`).
pub const DEFAULT_TPM_EK_PATH: &str = "/run/ibitus/tpm-ek.json";
/// URI SAN prefix embedding the TPM 2.0 Endorsement Key SHA-256 fingerprint.
pub const TPM_EK_URI_PREFIX: &str = "urn:ibitus:tpm-ek:sha256:";
const MAX_TPM_EK_BYTES: usize = 16 * 1024;

/// Public TPM 2.0 Endorsement Key identity read from `/run/ibitus/tpm-ek.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmEkRecord {
    /// Record schema version (must equal `1`).
    pub schema_version: u32,
    /// Public key algorithm identifier (e.g. `"ecc_nist_p256"`).
    pub algorithm: String,
    /// Lowercase 64-character SHA-256 hex digest of the EK public key point.
    pub fingerprint_sha256: String,
    /// Optional TPM2 `Name` hex string.
    #[serde(default)]
    pub tpm_name_hex: String,
}

/// Generated ephemeral ECDSA P-256 Maintenance Mode certificate and isolated TLS 1.3 config.
#[derive(Clone)]
pub struct EphemeralMaintenanceCert {
    /// DER-encoded ephemeral leaf certificate.
    pub cert_der: Vec<u8>,
    /// Lowercase 64-hex SHA-256 digest of `cert_der`.
    pub cert_sha256: String,
    /// Lowercase 64-hex TPM 2.0 Endorsement Key fingerprint bound in the URI SAN.
    pub tpm_ek_fingerprint: String,
    /// Composite domain-separated SHA-256 attestation fingerprint printed on serial console.
    pub attestation_fp: String,
    /// Isolated PQ-TLS 1.3-only `ServerConfig` (`with_no_client_auth()` strictly in Maintenance Mode).
    pub server_config: Arc<ServerConfig>,
}

/// Outcome returned when the Day-0 Maintenance Mode phase exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceOutcome {
    /// Initial `NodeConfig` was applied, `provisioned.json` written, and marker removed.
    Provisioned,
    /// Graceful shutdown signal arrived before provisioning completed.
    Shutdown,
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Loads and validates the public TPM 2.0 EK JSON file (`O_NOFOLLOW`, regular file, `<= 16 KiB`).
pub fn load_tpm_ek_record(path: &Path) -> Result<TpmEkRecord, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open TPM EK file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat TPM EK file '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "TPM EK file '{}' must be a regular file",
            path.display()
        ));
    }
    let max_u64 = u64::try_from(MAX_TPM_EK_BYTES).unwrap_or(16_384);
    if meta.len() > max_u64 {
        return Err(format!(
            "TPM EK file '{}' exceeds maximum {MAX_TPM_EK_BYTES} bytes",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read TPM EK file '{}': {e}", path.display()))?;
    let rec: TpmEkRecord =
        serde_json::from_slice(&buf).map_err(|e| format!("parse TPM EK JSON: {e}"))?;
    if rec.schema_version != 1 {
        return Err(format!(
            "unsupported TPM EK schema_version {} (expected 1)",
            rec.schema_version
        ));
    }
    if rec.fingerprint_sha256.len() != 64
        || !rec
            .fingerprint_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("TPM EK fingerprint_sha256 must be exactly 64 hex characters".to_owned());
    }
    Ok(TpmEkRecord {
        fingerprint_sha256: rec.fingerprint_sha256.to_ascii_lowercase(),
        ..rec
    })
}

/// Generates an ephemeral ECDSA P-256 certificate carrying `urn:ibitus:tpm-ek:sha256:<ek_fp>`
/// and builds an isolated PQ-TLS 1.3 `ServerConfig` strictly for Day-0 Maintenance Mode.
pub fn generate_ephemeral_maintenance_cert(
    tpm_ek_fingerprint: &str,
    require_pq: bool,
) -> Result<EphemeralMaintenanceCert, String> {
    if tpm_ek_fingerprint.len() != 64 || !tpm_ek_fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("TPM EK fingerprint must be 64 hex characters".to_owned());
    }
    let ek_lower = tpm_ek_fingerprint.to_ascii_lowercase();
    install_crypto_provider();

    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("generate ephemeral maintenance keypair: {e}"))?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])
        .map_err(|e| format!("maintenance cert params: {e}"))?;
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let ek_uri = format!("{TPM_EK_URI_PREFIX}{ek_lower}");
    params.subject_alt_names.push(SanType::URI(
        ek_uri
            .try_into()
            .map_err(|e| format!("invalid TPM EK URI SAN: {e}"))?,
    ));
    let cert = params
        .self_signed(&kp)
        .map_err(|e| format!("self-sign ephemeral maintenance cert: {e}"))?;
    let cert_der = cert.der().to_vec();
    let cert_sha256 = encode_lower_hex(digest::digest(&digest::SHA256, &cert_der).as_ref());

    let mut att_ctx = digest::Context::new(&digest::SHA256);
    att_ctx.update(b"ibitus-maintenance-v1\0");
    att_ctx.update(ek_lower.as_bytes());
    att_ctx.update(b"\0");
    att_ctx.update(cert_sha256.as_bytes());
    let attestation_fp = encode_lower_hex(att_ctx.finish().as_ref());

    let mut base_provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        base_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
    }
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
    let mut server_config = ServerConfig::builder_with_provider(Arc::new(base_provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| format!("maintenance TLS 1.3 setup: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
        .map_err(|e| format!("maintenance TLS cert/key setup: {e}"))?;
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    server_config.session_storage = Arc::new(NoServerSessionStorage {});
    server_config.send_tls13_tickets = 0;

    Ok(EphemeralMaintenanceCert {
        cert_der,
        cert_sha256,
        tpm_ek_fingerprint: ek_lower,
        attestation_fp,
        server_config: Arc::new(server_config),
    })
}

/// Formats the machine-parseable serial/VGA banner from public SHA-256 fingerprint strings only.
#[must_use]
pub fn format_maintenance_banner_fields(
    tpm_ek_fingerprint: &str,
    leaf_digest_hex: &str,
    attestation_fp: &str,
    listen: Option<SocketAddr>,
) -> String {
    let ep = listen.map_or_else(|| "uds".to_owned(), |a| a.to_string());
    format!(
        "=== IBITUS-OS DAY-0 MAINTENANCE MODE ===\n\
         LISTEN={ep}\n\
         TPM_EK_FINGERPRINT=sha256:{tpm_ek_fingerprint}\n\
         MAINTENANCE_TLS_CERT_SHA256=sha256:{leaf_digest_hex}\n\
         MAINTENANCE_ATTESTATION_FP=sha256:{attestation_fp}\n\
         === AWAITING INITIAL ibctl apply ===\n"
    )
}

/// Formats the machine-parseable serial/VGA banner displayed during Day-0 Maintenance Mode.
#[must_use]
pub fn format_maintenance_banner(
    info: &EphemeralMaintenanceCert,
    listen: Option<SocketAddr>,
) -> String {
    format_maintenance_banner_fields(
        &info.tpm_ek_fingerprint,
        &info.cert_sha256,
        &info.attestation_fp,
        listen,
    )
}

struct MaintenanceStream<IO> {
    inner: TlsStream<IO>,
    _conn_permit: OwnedSemaphorePermit,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaintenanceStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaintenanceStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> Connected for MaintenanceStream<IO> {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

#[derive(Clone)]
struct MaintenanceNodeService {
    state: Arc<NodeState>,
    tpm_ek_fingerprint: String,
    cert_sha256: String,
    maintenance_marker: std::path::PathBuf,
    provisioning_started: Arc<std::sync::atomic::AtomicBool>,
    provisioned_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl MaintenanceNodeService {
    fn maintenance_extensions(&self) -> Result<tonic::Extensions, Status> {
        let spiffe = SpiffeId::from_parts(
            self.state.trust_domain.clone(),
            "/role/operator/day0-maintenance".to_owned(),
        )
        .map_err(|e| Status::internal(format!("invalid maintenance SPIFFE identity: {e}")))?;
        let mut ext = tonic::Extensions::new();
        ext.insert(PeerIdentity::from_spiffe_id(spiffe));
        Ok(ext)
    }

    fn write_provisioned_marker(&self) -> Result<(), String> {
        let oq_dir = self.state.state_dir.join("oquenad");
        fs::create_dir_all(&oq_dir).map_err(|e| format!("mkdir '{}': {e}", oq_dir.display()))?;
        let target = oq_dir.join("provisioned.json");
        let tmp = oq_dir.join("provisioned.json.tmp");
        let record = serde_json::json!({
            "schema_version": 1,
            "node_id": self.state.node_id,
            "trust_domain": self.state.trust_domain,
            "tpm_ek_fingerprint": self.tpm_ek_fingerprint,
            "maintenance_cert_sha256": self.cert_sha256,
            "provisioned_unix_ms": now_unix_ms(),
        });
        let bytes =
            serde_json::to_vec(&record).map_err(|e| format!("serialize provisioned.json: {e}"))?;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open '{}': {e}", tmp.display()))?;
        std::io::Write::write_all(&mut f, &bytes)
            .map_err(|e| format!("write '{}': {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync '{}': {e}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod '{}': {e}", tmp.display()))?;
        fs::rename(&tmp, &target).map_err(|e| format!("rename '{}': {e}", target.display()))?;
        Ok(())
    }
}

fn maintenance_disabled_rpc() -> Status {
    Status::failed_precondition(
        "RPC disabled in Day-0 Maintenance Mode; apply initial NodeConfig first",
    )
}

#[tonic::async_trait]
impl NodeService for MaintenanceNodeService {
    async fn get_node_info(
        &self,
        _request: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        Ok(Response::new(GetNodeInfoResponse {
            node_id: self.state.node_id.clone(),
            trust_domain: self.state.trust_domain.clone(),
            architecture: std::env::consts::ARCH.to_owned(),
            kernel_release: String::new(),
            os_version: "maintenance-day0".to_owned(),
            active_slot: self.state.active_slot as i32,
            uptime_seconds: self.state.started_at.elapsed().as_secs(),
            secure_boot_enabled: false,
            tpm_ready: true,
        }))
    }

    async fn get_health(
        &self,
        _request: Request<GetHealthRequest>,
    ) -> Result<Response<GetHealthResponse>, Status> {
        Ok(Response::new(GetHealthResponse {
            overall: Some(HealthStatus {
                state: HealthState::Degraded as i32,
                message: "day-0 maintenance mode: awaiting initial NodeConfig".to_owned(),
            }),
            clock_synchronized: false,
            dm_verity_enforced: false,
            ipisd_rss_bytes: 0,
            watchdog_healthy: false,
            watchdog_last_pet_unix_ms: 0,
        }))
    }

    async fn list_system_cotes(
        &self,
        _request: Request<ListSystemCotesRequest>,
    ) -> Result<Response<ListSystemCotesResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn reboot(
        &self,
        _request: Request<RebootRequest>,
    ) -> Result<Response<RebootResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn shutdown(
        &self,
        _request: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn get_day0_seed_status(
        &self,
        _request: Request<GetDay0SeedStatusRequest>,
    ) -> Result<Response<GetDay0SeedStatusResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn diff_node_config(
        &self,
        request: Request<DiffNodeConfigRequest>,
    ) -> Result<Response<DiffNodeConfigResponse>, Status> {
        let ext = self.maintenance_extensions()?;
        let resp =
            crate::node_config::diff_node_config(&self.state, &ext, request.into_inner()).await?;
        Ok(Response::new(resp))
    }

    async fn apply_node_config(
        &self,
        request: Request<ApplyNodeConfigRequest>,
    ) -> Result<Response<ApplyNodeConfigResponse>, Status> {
        use std::sync::atomic::Ordering;

        let req = request.into_inner();
        let is_dry_run = req.dry_run;
        if !is_dry_run
            && self
                .provisioning_started
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err(Status::failed_precondition(
                "maintenance provisioning already in progress",
            ));
        }
        let ext = match self.maintenance_extensions() {
            Ok(ext) => ext,
            Err(err) => {
                if !is_dry_run {
                    self.provisioning_started.store(false, Ordering::SeqCst);
                }
                return Err(err);
            }
        };
        let resp = match crate::node_config::apply_node_config(&self.state, &ext, req).await {
            Ok(resp) => resp,
            Err(err) => {
                if !is_dry_run {
                    self.provisioning_started.store(false, Ordering::SeqCst);
                }
                return Err(err);
            }
        };
        if !is_dry_run {
            if let Err(err) = self.write_provisioned_marker() {
                self.provisioning_started.store(false, Ordering::SeqCst);
                return Err(Status::internal(err));
            }
            match fs::remove_file(&self.maintenance_marker) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    warn!(error = %err, "failed removing maintenance marker after provisioning");
                }
            }
            if let Some(tx) = self.provisioned_tx.lock().await.take() {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let _ = tx.send(());
                });
            }
        }
        Ok(Response::new(resp))
    }

    async fn install_policy_bundle(
        &self,
        _request: Request<InstallPolicyBundleRequest>,
    ) -> Result<Response<InstallPolicyBundleResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn reset_node(
        &self,
        _request: Request<ResetNodeRequest>,
    ) -> Result<Response<ResetNodeResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn get_hardware_inventory(
        &self,
        _request: Request<GetHardwareInventoryRequest>,
    ) -> Result<Response<GetHardwareInventoryResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }

    async fn get_topology(
        &self,
        _request: Request<GetTopologyRequest>,
    ) -> Result<Response<GetTopologyResponse>, Status> {
        Err(maintenance_disabled_rpc())
    }
}

fn spawn_maintenance_handshake<IO>(
    stream: IO,
    acceptor: TlsAcceptor,
    tx: mpsc::Sender<Result<MaintenanceStream<IO>, std::io::Error>>,
    handshake_permit: OwnedSemaphorePermit,
    conn_permit: OwnedSemaphorePermit,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let tls_stream =
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    warn!("rejected maintenance TLS handshake: {err}");
                    return;
                }
                Err(_) => {
                    warn!("dropped stalled maintenance TLS handshake after timeout");
                    return;
                }
            };
        drop(handshake_permit);
        if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            warn!("rejected maintenance TLS client without h2 ALPN");
            return;
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tx.send(Ok(MaintenanceStream {
                inner: tls_stream,
                _conn_permit: conn_permit,
            })),
        )
        .await;
    });
}

fn spawn_maintenance_tonic<IO, F>(
    rx: mpsc::Receiver<Result<MaintenanceStream<IO>, std::io::Error>>,
    svc: MaintenanceNodeService,
    shutdown: F,
) -> tokio::task::JoinHandle<Result<(), tonic::transport::Error>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        Server::builder()
            .concurrency_limit_per_connection(MAX_CONCURRENT_REQUESTS_PER_CONN)
            .load_shed(true)
            .max_concurrent_streams(Some(HTTP2_MAX_CONCURRENT_STREAMS))
            .timeout(GRPC_REQUEST_TIMEOUT)
            .http2_keepalive_interval(Some(HTTP2_KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(HTTP2_KEEPALIVE_TIMEOUT))
            .tcp_nodelay(true)
            .add_service(
                NodeServiceServer::new(svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(ReceiverStream::new(rx), shutdown)
            .await
    })
}

/// Runs the isolated Day-0 Maintenance Mode PQ-TLS 1.3 phase on `args.listen` and/or `args.uds`
/// until either `ApplyNodeConfig` provisions the node or `shutdown` fires, dropping all
/// listeners cleanly before returning so Phase 2 can rebind the same addresses.
pub async fn serve_maintenance_phase<F>(
    args: &OquenadArgs,
    state: Arc<NodeState>,
    shutdown: &mut Pin<&mut F>,
) -> Result<MaintenanceOutcome, String>
where
    F: std::future::Future<Output = ()>,
{
    if args.uds.is_none() && args.listen.is_none() {
        return Err("at least one of --uds or --listen must be provided".to_owned());
    }
    let ek = load_tpm_ek_record(&args.tpm_ek_path)?;
    let cert = generate_ephemeral_maintenance_cert(&ek.fingerprint_sha256, args.require_pq)?;
    let (provisioned_tx, provisioned_rx) = oneshot::channel::<()>();
    let svc = MaintenanceNodeService {
        state,
        tpm_ek_fingerprint: cert.tpm_ek_fingerprint.clone(),
        cert_sha256: cert.cert_sha256.clone(),
        maintenance_marker: args.maintenance_marker.clone(),
        provisioning_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        provisioned_tx: Arc::new(Mutex::new(Some(provisioned_tx))),
    };

    let mut stop_txs = Vec::new();
    let mut accept_stops = Vec::new();
    let mut joins = Vec::new();
    let mut bound_tcp = None;

    if let Some(uds_path) = &args.uds {
        let (sock_mode, parent_mode) =
            parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
        let listener =
            bind_secure_uds(uds_path, sock_mode, parent_mode).map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(Arc::clone(&cert.server_config));
        let hs = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
        let ac = Arc::new(Semaphore::new(MAX_ACTIVE_CONNECTIONS));
        let (tx, rx) = mpsc::channel(128);
        let (stop_tx, stop_rx) = oneshot::channel();
        let (acc_tx, mut acc_rx) = oneshot::channel();
        let acc_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut acc_rx => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                if let (Ok(cp), Ok(hp)) = (
                                    Arc::clone(&ac).try_acquire_owned(),
                                    Arc::clone(&hs).try_acquire_owned(),
                                ) {
                                    spawn_maintenance_handshake(stream, acceptor.clone(), tx.clone(), hp, cp);
                                }
                            }
                            Err(err) => {
                                warn!("transient maintenance UDS accept error: {err}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
        accept_stops.push((acc_tx, acc_task));
        stop_txs.push(stop_tx);
        joins.push(spawn_maintenance_tonic(rx, svc.clone(), async move {
            let _ = stop_rx.await;
        }));
    }

    if let Some(addr) = args.listen {
        let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
        bound_tcp = listener.local_addr().ok();
        let acceptor = TlsAcceptor::from(Arc::clone(&cert.server_config));
        let hs = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
        let ac = Arc::new(Semaphore::new(MAX_ACTIVE_CONNECTIONS));
        let (tx, rx) = mpsc::channel(128);
        let (stop_tx, stop_rx) = oneshot::channel();
        let (acc_tx, mut acc_rx) = oneshot::channel();
        let acc_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut acc_rx => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                if let (Ok(cp), Ok(hp)) = (
                                    Arc::clone(&ac).try_acquire_owned(),
                                    Arc::clone(&hs).try_acquire_owned(),
                                ) {
                                    let _ = stream.set_nodelay(true);
                                    spawn_maintenance_handshake(stream, acceptor.clone(), tx.clone(), hp, cp);
                                }
                            }
                            Err(err) => {
                                warn!("transient maintenance TCP accept error: {err}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
        accept_stops.push((acc_tx, acc_task));
        stop_txs.push(stop_tx);
        joins.push(spawn_maintenance_tonic(rx, svc, async move {
            let _ = stop_rx.await;
        }));
    }

    let leaf_digest_hex =
        encode_lower_hex(digest::digest(&digest::SHA256, &cert.cert_der).as_ref());
    let mut att_ctx = digest::Context::new(&digest::SHA256);
    att_ctx.update(b"ibitus-maintenance-v1\0");
    att_ctx.update(ek.fingerprint_sha256.as_bytes());
    att_ctx.update(b"\0");
    att_ctx.update(leaf_digest_hex.as_bytes());
    let att_fp = encode_lower_hex(att_ctx.finish().as_ref());
    let banner = format_maintenance_banner_fields(
        &ek.fingerprint_sha256,
        &leaf_digest_hex,
        &att_fp,
        bound_tcp,
    );
    print!("{banner}");
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let outcome = tokio::select! {
        _ = provisioned_rx => MaintenanceOutcome::Provisioned,
        _ = shutdown.as_mut() => MaintenanceOutcome::Shutdown,
    };

    for (acc_tx, acc_task) in accept_stops {
        let _ = acc_tx.send(());
        let _ = acc_task.await;
    }
    for tx in stop_txs {
        let _ = tx.send(());
    }
    for jh in joins {
        let abort_handle = jh.abort_handle();
        match tokio::time::timeout(Duration::from_secs(5), jh).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => return Err(format!("maintenance server transport error: {e}")),
            Ok(Err(e)) => return Err(format!("maintenance task join error: {e}")),
            Err(_) => {
                warn!("maintenance server shutdown drain exceeded 5s; aborting stalled task");
                abort_handle.abort();
            }
        }
    }
    Ok(outcome)
}
