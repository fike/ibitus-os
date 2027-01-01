// SPDX-License-Identifier: Apache-2.0
//! gRPC `AronService` implementation backed by TPM 2.0 CRB, clock gate, `SO_PEERCRED` attestation, and Factotum ES256 signer.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest;
use ibitus_cotis_rt::{PeerCredentials, cgroup_path_matches};
use quatiara::spiffe::SpiffeId;
use quatiara::v0::aron_service_server::AronService;
use quatiara::v0::{
    GetAttestationQuoteRequest, GetAttestationQuoteResponse, GetAttestationStatusRequest,
    GetAttestationStatusResponse, GetClockReadinessRequest, GetClockReadinessResponse,
    GetTrustBundleRequest, GetTrustBundleResponse, MintJwtSvidRequest, MintJwtSvidResponse,
    SpireEndpointHealth,
};
use quatiara::validation::{validate_attestation_nonce, validate_pcr_mask};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::process::geteuid;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use std::io::Read as _;
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};

use crate::clock::ClockProbe;
use crate::jwt::{DEFAULT_JWT_TTL_SECS, FactotumSigner, KeyCustodyPolicy};
use crate::tpm::{DEFAULT_ATTESTATION_PCR_MASK, TpmBackend, TpmError};

/// Default sysfs path exposing the TCG measured-boot binary event log.
pub const DEFAULT_TCG_EVENT_LOG_PATH: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
/// Hard upper bound on bytes read from the TCG event log (`4 MiB`).
pub const MAX_TCG_EVENT_LOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_ATTESTATION_RPCS: usize = 4;
const MAX_CONCURRENT_MINT_TPM_PROBES: usize = 8;

/// Metadata header propagated by an attested `oquenad` gateway identifying the mTLS caller SPIFFE ID.
pub const ATTESTED_CALLER_HEADER: &str = "x-ibitus-attested-caller";

/// Reserved System Cotis and control-plane role names sourced from `quatiara::spiffe::RESERVED_COTIS_NAMES`.
pub use quatiara::spiffe::RESERVED_COTIS_NAMES as RESERVED_SYSTEM_SUBJECTS;

/// Returns the current process's effective UID for gateway attestation configuration in tests and CLI.
#[must_use]
pub fn current_euid() -> u32 {
    geteuid().as_raw()
}

/// Shared identity & attestation state owned by `arond`.
pub struct AronState {
    /// Sovereign node identifier.
    pub node_id: String,
    /// SPIFFE trust domain served by this node.
    pub trust_domain: String,
    /// Path to PEM trust bundle CA certificate(s).
    pub ca_cert_path: PathBuf,
    /// Optional path to this node's active X.509 SVID PEM used for `svid_expires_unix_ms`.
    pub svid_cert_path: Option<PathBuf>,
    /// Optional path to the standardized SVID runtime status JSON (`arond-svid-status.json`).
    pub svid_status_path: Option<PathBuf>,
    /// Path to the kernel TCG measured-boot binary event log (bounded to 4 MiB).
    pub tcg_event_log_path: PathBuf,
    /// Public JWKS JSON output path (`<state_dir>/aron/jwks.json`).
    pub jwks_path: PathBuf,
    /// UDS UIDs authorized as attested gateways (`oquenad`) for `MintJwtSvid` forwarding.
    pub attested_gateway_uids: Vec<u32>,
    /// Optional required cgroup v2 path substring for gateway UDS callers.
    pub attested_gateway_cgroup: Option<String>,
    /// Optional dual-SPIRE HA server endpoint addresses (`host:port` or `unix:///...`).
    pub spire_endpoints: Vec<String>,
    /// Hardware `/dev/tpmrm0` (or test mock) backend.
    pub tpm: Arc<dyn TpmBackend>,
    /// Clock readiness & skew guard.
    pub clock: Arc<dyn ClockProbe>,
    /// Confined ES256 Factotum JWT-SVID signer.
    pub signer: FactotumSigner,
    bundle_seq: Mutex<(Option<[u8; 32]>, u64)>,
    attestation_sem: Arc<Semaphore>,
    mint_tpm_sem: Arc<Semaphore>,
}

impl AronState {
    /// Constructs a new `AronState` requiring TPM SRK sealing (`KeyCustodyPolicy::RequireTpm`).
    pub fn new(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
        state_dir: &Path,
        spire_endpoints: Vec<String>,
        tpm: Arc<dyn TpmBackend>,
        clock: Arc<dyn ClockProbe>,
    ) -> Result<Self, String> {
        Self::new_with_custody(
            node_id,
            trust_domain,
            ca_cert_path,
            state_dir,
            spire_endpoints,
            tpm,
            clock,
            KeyCustodyPolicy::RequireTpm,
        )
    }

    /// Constructs a new `AronState` with an explicit [`KeyCustodyPolicy`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_custody(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
        state_dir: &Path,
        spire_endpoints: Vec<String>,
        tpm: Arc<dyn TpmBackend>,
        clock: Arc<dyn ClockProbe>,
        custody_policy: KeyCustodyPolicy,
    ) -> Result<Self, String> {
        let signer = FactotumSigner::load_or_generate_with_policy(
            state_dir,
            Some(tpm.as_ref()),
            custody_policy,
        )
        .map_err(|e| e.to_string())?;
        let jwks_path = state_dir.join("aron/jwks.json");
        signer
            .write_jwks_file(&jwks_path)
            .map_err(|e| e.to_string())?;

        Ok(Self {
            node_id: node_id.into(),
            trust_domain: trust_domain.into(),
            ca_cert_path: ca_cert_path.into(),
            svid_cert_path: None,
            svid_status_path: None,
            tcg_event_log_path: PathBuf::from(DEFAULT_TCG_EVENT_LOG_PATH),
            jwks_path,
            attested_gateway_uids: Vec::new(),
            attested_gateway_cgroup: None,
            spire_endpoints,
            tpm,
            clock,
            signer,
            bundle_seq: Mutex::new((None, 0)),
            attestation_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_ATTESTATION_RPCS)),
            mint_tpm_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_MINT_TPM_PROBES)),
        })
    }

    /// Configures UID(s) permitted to forward attested `MintJwtSvid` requests on behalf of `oquenad`.
    #[must_use]
    pub fn with_attested_gateway_uids(mut self, uids: Vec<u32>) -> Self {
        self.attested_gateway_uids = uids;
        self
    }

    /// Restricts attested gateway forwarding further to callers whose cgroup matches `pattern`.
    #[must_use]
    pub fn with_attested_gateway_cgroup(mut self, pattern: impl Into<String>) -> Self {
        self.attested_gateway_cgroup = Some(pattern.into());
        self
    }

    /// Configures the PEM certificate file used to report real X.509 `notAfter` in `GetAttestationStatus`.
    #[must_use]
    pub fn with_svid_cert_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.svid_cert_path = Some(path.into());
        self
    }

    /// Configures the standardized SVID runtime status JSON path used as fallback/sync target.
    #[must_use]
    pub fn with_svid_status_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.svid_status_path = Some(path.into());
        self
    }

    /// Overrides the kernel TCG measured-boot event log path returned in `GetAttestationQuote`.
    #[must_use]
    pub fn with_tcg_event_log_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.tcg_event_log_path = path.into();
        self
    }

    fn next_bundle_sequence(&self, digest: [u8; 32]) -> Result<u64, Status> {
        let mut guard = self
            .bundle_seq
            .lock()
            .map_err(|_| Status::internal("trust bundle sequence state unavailable"))?;
        if guard.0 == Some(digest) {
            return Ok(guard.1);
        }
        guard.1 = guard.1.saturating_add(1);
        guard.0 = Some(digest);
        Ok(guard.1)
    }
}

/// `AronService` gRPC server handler.
#[derive(Clone)]
pub struct ArondServiceImpl {
    state: Arc<AronState>,
}

impl ArondServiceImpl {
    /// Creates an `ArondServiceImpl` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<AronState>) -> Self {
        Self { state }
    }
}

/// Verifies caller attestation for `MintJwtSvid` using kernel `SO_PEERCRED` UID + anchored cgroup v2
/// and mandatory gateway `x-ibitus-attested-caller` identity.
pub fn authorize_mint_caller(
    creds: &PeerCredentials,
    subject_cotis_id: &str,
    trust_domain: &str,
    attested_caller_header: Option<&str>,
    gateway_uids: &[u32],
    gateway_cgroup: Option<&str>,
) -> Result<(), Status> {
    if let Some(cg_id) = creds
        .cgroup_path
        .as_deref()
        .and_then(extract_workload_cgroup_id)
    {
        if cg_id != subject_cotis_id {
            return Err(Status::permission_denied(format!(
                "workload cgroup '{cg_id}' cannot mint JWT-SVID for '{subject_cotis_id}'"
            )));
        }
        return Ok(());
    }

    if gateway_uids.contains(&creds.uid) {
        if let Some(pattern) = gateway_cgroup
            && !creds
                .cgroup_path
                .as_deref()
                .is_some_and(|cg| cgroup_path_matches(cg, pattern))
        {
            return Err(Status::permission_denied(
                "gateway UDS peer failed attested cgroup check",
            ));
        }
        let uri = attested_caller_header.ok_or_else(|| {
            Status::permission_denied(format!(
                "gateway MintJwtSvid call missing required {ATTESTED_CALLER_HEADER} header"
            ))
        })?;
        let parsed = SpiffeId::parse(uri).map_err(|e| {
            Status::permission_denied(format!("invalid {ATTESTED_CALLER_HEADER}: {e}"))
        })?;
        if parsed.trust_domain() != trust_domain {
            return Err(Status::permission_denied(format!(
                "{ATTESTED_CALLER_HEADER} trust domain mismatch"
            )));
        }
        let path = parsed.path();
        let is_operator = path
            .strip_prefix("/role/operator/")
            .is_some_and(|subj| !subj.is_empty() && !subj.contains('/'));
        let is_matching_workload = path
            .strip_prefix("/workload/")
            .is_some_and(|wl_id| wl_id == subject_cotis_id);
        if is_operator || is_matching_workload {
            return Ok(());
        }
        return Err(Status::permission_denied(format!(
            "attested caller '{parsed}' is not permitted to mint JWT-SVID for '{subject_cotis_id}'"
        )));
    }

    Err(Status::permission_denied(format!(
        "UDS peer uid={} is not attested for subject '{subject_cotis_id}'",
        creds.uid
    )))
}

/// Verifies caller authorization for `GetAttestationStatus` and `GetAttestationQuote`.
/// Workload cgroups are always denied; callers must match `gateway_uids` (plus optional anchored
/// `gateway_cgroup`) or the current effective UID when `gateway_uids` is empty.
pub fn authorize_attestation_caller(
    creds: &PeerCredentials,
    gateway_uids: &[u32],
    gateway_cgroup: Option<&str>,
) -> Result<(), Status> {
    if creds
        .cgroup_path
        .as_deref()
        .and_then(extract_workload_cgroup_id)
        .is_some()
    {
        return Err(Status::permission_denied(
            "workload cgroup is not authorized to invoke node attestation RPCs",
        ));
    }
    if !gateway_uids.is_empty() {
        if !gateway_uids.contains(&creds.uid) {
            return Err(Status::permission_denied(format!(
                "UDS peer uid={} is not authorized for node attestation RPCs",
                creds.uid
            )));
        }
        if let Some(pattern) = gateway_cgroup
            && !creds
                .cgroup_path
                .as_deref()
                .is_some_and(|cg| cgroup_path_matches(cg, pattern))
        {
            return Err(Status::permission_denied(
                "attestation UDS peer failed attested cgroup check",
            ));
        }
        return Ok(());
    }
    if creds.uid == current_euid() {
        return Ok(());
    }
    Err(Status::permission_denied(format!(
        "UDS peer uid={} is not authorized for node attestation RPCs",
        creds.uid
    )))
}

fn extract_attested_caller_header(
    metadata: &tonic::metadata::MetadataMap,
) -> Result<Option<String>, Status> {
    let mut values = metadata.get_all(ATTESTED_CALLER_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Status::permission_denied(format!(
            "duplicate {ATTESTED_CALLER_HEADER} header"
        )));
    }
    let val = first.to_str().map_err(|_| {
        Status::permission_denied(format!("invalid non-UTF-8 {ATTESTED_CALLER_HEADER} header"))
    })?;
    Ok(Some(val.to_owned()))
}

fn extract_workload_cgroup_id(cg: &str) -> Option<&str> {
    let normalized = cg.strip_prefix("0::").unwrap_or(cg);
    let rest = normalized.strip_prefix("/workloads/")?;
    let id = rest.split('/').next().unwrap_or("");
    if validate_cotis_segment(id).is_ok() && !RESERVED_SYSTEM_SUBJECTS.contains(&id) {
        Some(id)
    } else {
        None
    }
}

fn read_svid_not_after_unix_ms(cert_path: Option<&Path>, status_path: Option<&Path>) -> u64 {
    if let Some(p) = cert_path
        && let Ok(pem) = crate::svid::read_regular_bounded(p, 512 * 1024)
        && let Ok((_, not_after_secs)) = crate::svid::inspect_leaf_validity(&pem)
    {
        return not_after_secs.saturating_mul(1000);
    }
    if let Some(sp) = status_path
        && let Some(status) = crate::svid::read_svid_status(sp)
    {
        return status.not_after_unix_ms;
    }
    0
}

async fn probe_spire_endpoint(ep: &str, now_ms: u64) -> SpireEndpointHealth {
    let timeout = Duration::from_millis(300);
    let trimmed = ep.trim();
    let reachable = if trimmed.is_empty() {
        false
    } else if let Some(uds_path) = trimmed.strip_prefix("unix://").or_else(|| {
        if trimmed.starts_with('/') {
            Some(trimmed)
        } else {
            None
        }
    }) {
        tokio::time::timeout(timeout, UnixStream::connect(uds_path))
            .await
            .is_ok_and(|res| res.is_ok())
    } else {
        let (scheme_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (Some(443u16), r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (Some(80u16), r)
        } else {
            (None, trimmed)
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty()
            || authority
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            false
        } else {
            let connect_target = if let Some(after_bracket) = authority.strip_prefix('[') {
                if let Some((ip, tail)) = after_bracket.split_once(']') {
                    if tail.is_empty() {
                        scheme_port.map(|p| format!("[{ip}]:{p}"))
                    } else {
                        Some(authority.to_owned())
                    }
                } else {
                    None
                }
            } else if authority.contains(':') {
                Some(authority.to_owned())
            } else {
                scheme_port.map(|p| format!("{authority}:{p}"))
            };
            match connect_target {
                Some(target) => tokio::time::timeout(timeout, TcpStream::connect(target))
                    .await
                    .is_ok_and(|res| res.is_ok()),
                None => false,
            }
        }
    };

    SpireEndpointHealth {
        server_name: ep.to_owned(),
        reachable,
        bundle_signature_valid: false,
        allowlist_in_sync: false,
        last_sync_unix_ms: if reachable { now_ms } else { 0 },
    }
}

#[tonic::async_trait]
impl AronService for ArondServiceImpl {
    async fn get_trust_bundle(
        &self,
        request: Request<GetTrustBundleRequest>,
    ) -> Result<Response<GetTrustBundleResponse>, Status> {
        let req = request.into_inner();
        if !req.trust_domain.is_empty() && req.trust_domain != self.state.trust_domain {
            return Err(Status::not_found(format!(
                "unknown trust domain '{}' (node configured for '{}')",
                req.trust_domain, self.state.trust_domain
            )));
        }

        let ca_path = self.state.ca_cert_path.clone();
        let (authorities_der, hash_bytes) = tokio::task::spawn_blocking(move || {
            let ca_pem = crate::svid::read_regular_bounded(&ca_path, 512 * 1024)
                .map_err(|e| Status::failed_precondition(format!("read trust bundle: {e}")))?;
            let mut authorities_der = Vec::new();
            let mut ctx = digest::Context::new(&digest::SHA256);
            for cert in CertificateDer::pem_slice_iter(&ca_pem) {
                let der = cert.map_err(|e| Status::internal(format!("parse CA PEM: {e}")))?;
                ctx.update(der.as_ref());
                authorities_der.push(der.as_ref().to_vec());
            }
            if authorities_der.is_empty() {
                return Err(Status::failed_precondition(
                    "trust bundle CA file contains zero certificates",
                ));
            }
            let hash_bytes: [u8; 32] = ctx
                .finish()
                .as_ref()
                .try_into()
                .map_err(|_| Status::internal("unexpected SHA-256 digest length"))?;
            Ok::<_, Status>((authorities_der, hash_bytes))
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "trust bundle read task failed");
            Status::internal("failed reading trust bundle")
        })??;

        let sequence_number = self.state.next_bundle_sequence(hash_bytes)?;

        Ok(Response::new(GetTrustBundleResponse {
            trust_domain: self.state.trust_domain.clone(),
            x509_authorities_der: authorities_der,
            sequence_number,
        }))
    }

    async fn get_attestation_status(
        &self,
        request: Request<GetAttestationStatusRequest>,
    ) -> Result<Response<GetAttestationStatusResponse>, Status> {
        let creds = request
            .extensions()
            .get::<PeerCredentials>()
            .cloned()
            .ok_or_else(|| {
                Status::unauthenticated("missing verified SO_PEERCRED peer credentials")
            })?;
        authorize_attestation_caller(
            &creds,
            &self.state.attested_gateway_uids,
            self.state.attested_gateway_cgroup.as_deref(),
        )?;
        let _permit = self
            .state
            .attestation_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("attestation RPC concurrency limit reached"))?;

        let tpm = Arc::clone(&self.state.tpm);
        let svid_path = self.state.svid_cert_path.clone();
        let svid_status_path = self.state.svid_status_path.clone();
        let (tpm_ok, svid_expires_unix_ms) = tokio::task::spawn_blocking(move || {
            let tpm_ok = tpm.probe_manufacturer().is_ok();
            let expires =
                read_svid_not_after_unix_ms(svid_path.as_deref(), svid_status_path.as_deref());
            (tpm_ok, expires)
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "attestation probe task failed");
            Status::internal("attestation probe failed")
        })?;

        let now_ms = self.state.clock.now_unix_secs().saturating_mul(1000);
        let node_spiffe = SpiffeId::parse(&format!(
            "spiffe://{}/node/{}",
            self.state.trust_domain, self.state.node_id
        ))
        .map_err(|e| Status::internal(e.to_string()))?;

        let mut spire_servers = Vec::with_capacity(self.state.spire_endpoints.len());
        for ep in &self.state.spire_endpoints {
            spire_servers.push(probe_spire_endpoint(ep, now_ms).await);
        }

        Ok(Response::new(GetAttestationStatusResponse {
            node_spiffe_id: Some(node_spiffe.to_proto()),
            tpm_resource_manager_ok: tpm_ok,
            spire_servers,
            svid_expires_unix_ms,
        }))
    }

    async fn mint_jwt_svid(
        &self,
        request: Request<MintJwtSvidRequest>,
    ) -> Result<Response<MintJwtSvidResponse>, Status> {
        let creds = request
            .extensions()
            .get::<PeerCredentials>()
            .cloned()
            .ok_or_else(|| {
                Status::unauthenticated("missing verified SO_PEERCRED peer credentials")
            })?;

        let attested_caller = extract_attested_caller_header(request.metadata())?;

        let req = request.into_inner();
        let subject_id = req.subject_cotis_id.trim();
        if subject_id.is_empty() || subject_id != req.subject_cotis_id {
            return Err(Status::invalid_argument(
                "subject_cotis_id must be a non-empty valid Cotis identifier",
            ));
        }
        let normalized = subject_id.to_ascii_lowercase();
        if RESERVED_SYSTEM_SUBJECTS.contains(&normalized.as_str()) {
            return Err(Status::permission_denied(format!(
                "reserved System Cotis subject '{subject_id}' cannot be minted via MintJwtSvid"
            )));
        }
        validate_cotis_segment(subject_id)?;

        // Authorize caller before probing clock or TPM to prevent unauthorized oracle/DoS probes.
        authorize_mint_caller(
            &creds,
            subject_id,
            &self.state.trust_domain,
            attested_caller.as_deref(),
            &self.state.attested_gateway_uids,
            self.state.attested_gateway_cgroup.as_deref(),
        )?;

        let clock = self.state.clock.check();
        if !clock.synchronized || clock.clock_skew_blocked {
            return Err(Status::failed_precondition(
                "clock skew gate blocked JWT-SVID minting (fail-closed)",
            ));
        }

        let probe_permit = self
            .state
            .mint_tpm_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("TPM probe concurrency limit reached"))?;
        let tpm = Arc::clone(&self.state.tpm);
        let tpm_ok = tokio::task::spawn_blocking(move || tpm.probe_manufacturer().is_ok())
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "TPM probe task failed");
                Status::internal("TPM readiness check failed")
            })?;
        drop(probe_permit);
        if !tpm_ok {
            return Err(Status::failed_precondition(
                "TPM resource manager gate blocked JWT-SVID minting (fail-closed)",
            ));
        }

        let spiffe = SpiffeId::parse(&format!(
            "spiffe://{}/workload/{subject_id}",
            self.state.trust_domain
        ))
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let subject_uri = spiffe.to_string();

        let (token, expires_unix_ms) = self
            .state
            .signer
            .mint_es256_jwt(
                &subject_uri,
                &req.audience,
                self.state.clock.now_unix_secs(),
                DEFAULT_JWT_TTL_SECS,
            )
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        Ok(Response::new(MintJwtSvidResponse {
            token,
            spiffe_id: Some(spiffe.to_proto()),
            expires_unix_ms,
        }))
    }

    async fn get_clock_readiness(
        &self,
        _request: Request<GetClockReadinessRequest>,
    ) -> Result<Response<GetClockReadinessResponse>, Status> {
        let report = self.state.clock.check();
        Ok(Response::new(GetClockReadinessResponse {
            synchronized: report.synchronized,
            rtc_synced: report.rtc_synced,
            estimated_offset_micros: report.estimated_offset_micros,
            source_daemon: report.source_daemon,
            nts_verified: report.nts_verified,
        }))
    }

    async fn get_attestation_quote(
        &self,
        request: Request<GetAttestationQuoteRequest>,
    ) -> Result<Response<GetAttestationQuoteResponse>, Status> {
        let creds = request
            .extensions()
            .get::<PeerCredentials>()
            .cloned()
            .ok_or_else(|| {
                Status::unauthenticated("missing verified SO_PEERCRED peer credentials")
            })?;
        authorize_attestation_caller(
            &creds,
            &self.state.attested_gateway_uids,
            self.state.attested_gateway_cgroup.as_deref(),
        )?;
        let _permit = self
            .state
            .attestation_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("attestation RPC concurrency limit reached"))?;

        let req = request.into_inner();
        validate_attestation_nonce(&req.nonce)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let pcr_mask = if req.pcr_mask == 0 {
            DEFAULT_ATTESTATION_PCR_MASK
        } else {
            validate_pcr_mask(req.pcr_mask).map_err(|e| Status::invalid_argument(e.to_string()))?
        };
        if !req.pcr_hash_alg.is_empty() && !req.pcr_hash_alg.eq_ignore_ascii_case("sha256") {
            return Err(Status::invalid_argument(format!(
                "unsupported pcr_hash_alg '{}' (only 'sha256' is supported)",
                req.pcr_hash_alg
            )));
        }

        let tpm = Arc::clone(&self.state.tpm);
        let nonce = req.nonce;
        let event_log_path = self.state.tcg_event_log_path.clone();
        let (quote, tcg_event_log) = tokio::task::spawn_blocking(move || {
            let quote = tpm.generate_quote(&nonce, pcr_mask)?;
            let log = read_tcg_event_log_bounded(&event_log_path);
            Ok::<_, TpmError>((quote, log))
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "attestation quote task failed");
            Status::internal("attestation quote task failed")
        })?
        .map_err(|err| match err {
            TpmError::Io(msg) => Status::unavailable(format!("TPM unavailable: {msg}")),
            TpmError::ResponseCode(rc) => {
                Status::failed_precondition(format!("TPM quote failed with code 0x{rc:08x}"))
            }
            TpmError::MalformedResponse(msg) => Status::internal(format!("TPM quote error: {msg}")),
        })?;

        let quoted_unix_ms = self.state.clock.now_unix_secs().saturating_mul(1000);
        Ok(Response::new(GetAttestationQuoteResponse {
            ak_public_der: quote.ak_public_der,
            ak_key_id: quote.ak_key_id,
            tpms_attest: quote.tpms_attest,
            signature: quote.signature,
            signature_algorithm: quote.signature_algorithm,
            tcg_event_log,
            pcr_mask: quote.pcr_mask,
            pcr_values: quote.pcr_values.into_iter().collect(),
            quoted_unix_ms,
        }))
    }
}

fn read_tcg_event_log_bounded(path: &Path) -> Vec<u8> {
    let Ok(fd) = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Vec::new();
    };
    let Ok(st) = fstat(&fd) else {
        return Vec::new();
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Vec::new();
    }
    let mut file = fs::File::from(fd);
    let mut out = Vec::new();
    let limit = u64::try_from(MAX_TCG_EVENT_LOG_BYTES).unwrap_or(u64::MAX);
    if file.by_ref().take(limit).read_to_end(&mut out).is_err() {
        return Vec::new();
    }
    out
}

fn validate_cotis_segment(segment: &str) -> Result<(), Status> {
    if !segment.is_empty()
        && segment.len() <= 64
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(Status::invalid_argument(format!(
            "invalid subject_cotis_id '{segment}'"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_cgroup_extraction_and_strict_gateway_caller_allowlist() {
        assert_eq!(extract_workload_cgroup_id("0::/workloads/api"), Some("api"));
        assert_eq!(
            extract_workload_cgroup_id("/workloads/api/child"),
            Some("api")
        );
        // Unanchored spoofed path must be rejected.
        assert_eq!(extract_workload_cgroup_id("/evil/workloads/victim"), None);
        assert_eq!(extract_workload_cgroup_id("0::/system/oquenad"), None);
        assert_eq!(extract_workload_cgroup_id("0::/workloads/ocad"), None);

        let gw_creds = PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(42),
            cgroup_path: Some("/system/oquenad".to_owned()),
        };
        // Missing header fails closed.
        assert!(
            authorize_mint_caller(&gw_creds, "api", "ibitus.internal", None, &[1002], None)
                .is_err()
        );
        // Operator and matching workload succeed.
        assert!(
            authorize_mint_caller(
                &gw_creds,
                "api",
                "ibitus.internal",
                Some("spiffe://ibitus.internal/role/operator/alice"),
                &[1002],
                None
            )
            .is_ok()
        );
        assert!(
            authorize_mint_caller(
                &gw_creds,
                "api",
                "ibitus.internal",
                Some("spiffe://ibitus.internal/workload/api"),
                &[1002],
                None
            )
            .is_ok()
        );
        // Auditor, updater, debugger, system, node, and foreign trust domains are denied.
        for bad_uri in [
            "spiffe://ibitus.internal/role/auditor/bob",
            "spiffe://ibitus.internal/role/updater/ci",
            "spiffe://ibitus.internal/role/debugger/oncall",
            "spiffe://ibitus.internal/system/oquenad",
            "spiffe://ibitus.internal/node/n1",
            "spiffe://ibitus.internal/workload/other",
            "spiffe://evil.example/role/operator/alice",
        ] {
            assert!(
                authorize_mint_caller(
                    &gw_creds,
                    "api",
                    "ibitus.internal",
                    Some(bad_uri),
                    &[1002],
                    None
                )
                .is_err(),
                "expected denial for {bad_uri}"
            );
        }

        // Anchored cgroup matching rejects substring bypass like /system/oquenad-evil.
        let evil_gw = PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(43),
            cgroup_path: Some("/system/oquenad-evil".to_owned()),
        };
        assert!(
            authorize_mint_caller(
                &evil_gw,
                "api",
                "ibitus.internal",
                Some("spiffe://ibitus.internal/role/operator/alice"),
                &[1002],
                Some("/system/oquenad")
            )
            .is_err()
        );
        assert!(
            authorize_mint_caller(
                &gw_creds,
                "api",
                "ibitus.internal",
                Some("spiffe://ibitus.internal/role/operator/alice"),
                &[1002],
                Some("/system/oquenad")
            )
            .is_ok()
        );

        // Attestation authorization rejects workload cgroups, unauthorized UIDs, and evil cgroups.
        let wl_creds = PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(44),
            cgroup_path: Some("/workloads/api".to_owned()),
        };
        assert!(authorize_attestation_caller(&wl_creds, &[1002], Some("/system/oquenad")).is_err());
        assert!(authorize_attestation_caller(&evil_gw, &[1002], Some("/system/oquenad")).is_err());
        assert!(authorize_attestation_caller(&gw_creds, &[1002], Some("/system/oquenad")).is_ok());
        assert!(authorize_attestation_caller(&gw_creds, &[9999], None).is_err());
        let self_creds = PeerCredentials {
            uid: current_euid(),
            gid: 0,
            pid: None,
            cgroup_path: Some("/system/oquenad".to_owned()),
        };
        assert!(authorize_attestation_caller(&self_creds, &[], None).is_ok());

        // Non-regular TCG event log path (directory / symlink) returns empty vector.
        let dir = tempfile::tempdir().unwrap();
        assert!(read_tcg_event_log_bounded(dir.path()).is_empty());
        let real = dir.path().join("log.bin");
        fs::write(&real, b"abc").unwrap();
        let sym = dir.path().join("log.sym");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        assert!(read_tcg_event_log_bounded(&sym).is_empty());
        assert_eq!(read_tcg_event_log_bounded(&real), b"abc");
    }

    #[tokio::test]
    async fn rpc_enforces_authz_before_probes_peercred_sem_and_symlink_ca() {
        use crate::clock::FixedClockProbe;
        use crate::tpm::TpmBackend;

        struct FailingTpm;
        impl TpmBackend for FailingTpm {
            fn probe_manufacturer(&self) -> Result<String, TpmError> {
                Err(TpmError::Io("tpm down".to_owned()))
            }
            fn get_random(&self, _n: u16) -> Result<Vec<u8>, TpmError> {
                Err(TpmError::Io("tpm down".to_owned()))
            }
            fn seal_secret(&self, _p: &[u8]) -> Result<Vec<u8>, TpmError> {
                Err(TpmError::Io("tpm down".to_owned()))
            }
            fn unseal_secret(&self, _s: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, TpmError> {
                Err(TpmError::Io("tpm down".to_owned()))
            }
            fn generate_quote(
                &self,
                _nonce: &[u8],
                _mask: u32,
            ) -> Result<crate::tpm::AttestationQuote, TpmError> {
                Err(TpmError::Io("tpm down".to_owned()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let real_ca = dir.path().join("real-ca.pem");
        fs::write(&real_ca, b"placeholder").unwrap();
        let sym_ca = dir.path().join("sym-ca.pem");
        std::os::unix::fs::symlink(&real_ca, &sym_ca).unwrap();

        let state = Arc::new(
            AronState::new_with_custody(
                "n1",
                "ibitus.internal",
                &sym_ca,
                dir.path(),
                vec![],
                Arc::new(FailingTpm),
                Arc::new(FixedClockProbe {
                    now: 1_000,
                    offset_micros: 999_999,
                    max_micros: 500_000,
                }),
                KeyCustodyPolicy::AllowSoftwareFallback,
            )
            .unwrap()
            .with_attested_gateway_uids(vec![1002]),
        );
        let svc = ArondServiceImpl::new(Arc::clone(&state));

        // Unauthorized mint_jwt_svid returns PermissionDenied BEFORE clock/TPM probes.
        let mut mint_req = Request::new(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "app-01".to_owned(),
        });
        mint_req.extensions_mut().insert(PeerCredentials {
            uid: 9999,
            gid: 9999,
            pid: Some(50),
            cgroup_path: Some("/other".to_owned()),
        });
        assert_eq!(
            svc.mint_jwt_svid(mint_req).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );

        // Missing PeerCredentials on attestation RPCs returns Unauthenticated.
        assert_eq!(
            svc.get_attestation_status(Request::new(GetAttestationStatusRequest {}))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            svc.get_attestation_quote(Request::new(GetAttestationQuoteRequest {
                nonce: vec![0x11; 32],
                pcr_mask: 0,
                pcr_hash_alg: "sha256".to_owned(),
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );

        // Exhausted attestation semaphore returns ResourceExhausted.
        let _permits = state
            .attestation_sem
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_ATTESTATION_RPCS as u32)
            .await
            .unwrap();
        let mut att_req = Request::new(GetAttestationStatusRequest {});
        att_req.extensions_mut().insert(PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(51),
            cgroup_path: Some("/system/oquenad".to_owned()),
        });
        assert_eq!(
            svc.get_attestation_status(att_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted
        );

        // Uppercase subject_cotis_id must be rejected to prevent Cedar forbid case bypass.
        for bad_sub in ["Api-01", "OQUENAD", "bad/seg"] {
            assert!(validate_cotis_segment(bad_sub).is_err());
        }
        let mut upper_req = Request::new(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "App-01".to_owned(),
        });
        upper_req.extensions_mut().insert(PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(52),
            cgroup_path: Some("/system/oquenad".to_owned()),
        });
        assert_eq!(
            svc.mint_jwt_svid(upper_req).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Exhausted mint TPM probe semaphore returns ResourceExhausted.
        let healthy_state = Arc::new(
            AronState::new_with_custody(
                "n1",
                "ibitus.internal",
                &sym_ca,
                &dir.path().join("mint-sem"),
                vec![],
                Arc::new(FailingTpm),
                Arc::new(FixedClockProbe {
                    now: 1_750_000_000,
                    offset_micros: 0,
                    max_micros: 500_000,
                }),
                KeyCustodyPolicy::AllowSoftwareFallback,
            )
            .unwrap()
            .with_attested_gateway_uids(vec![1002]),
        );
        let healthy_svc = ArondServiceImpl::new(Arc::clone(&healthy_state));
        let _mint_permits = healthy_state
            .mint_tpm_sem
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_MINT_TPM_PROBES as u32)
            .await
            .unwrap();
        let mut mint_sem_req = Request::new(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "app-01".to_owned(),
        });
        mint_sem_req.extensions_mut().insert(PeerCredentials {
            uid: 1002,
            gid: 1002,
            pid: Some(53),
            cgroup_path: Some("/system/oquenad".to_owned()),
        });
        mint_sem_req.metadata_mut().insert(
            ATTESTED_CALLER_HEADER,
            "spiffe://ibitus.internal/role/operator/alice"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            healthy_svc
                .mint_jwt_svid(mint_sem_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted
        );

        // Symlinked ca_cert_path in get_trust_bundle returns FailedPrecondition.
        assert_eq!(
            svc.get_trust_bundle(Request::new(GetTrustBundleRequest {
                trust_domain: String::new(),
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::FailedPrecondition
        );

        // Reject multi-segment operator SPIFFE IDs (`/role/operator/a/b` and trailing slash).
        for bad_op in [
            "spiffe://ibitus.internal/role/operator/a/b",
            "spiffe://ibitus.internal/role/operator/alice/",
        ] {
            let mut req = Request::new(MintJwtSvidRequest {
                audience: vec!["https://svc.internal".to_owned()],
                subject_cotis_id: "app-01".to_owned(),
            });
            req.extensions_mut().insert(PeerCredentials {
                uid: 1002,
                gid: 1002,
                pid: Some(53),
                cgroup_path: Some("/system/oquenad".to_owned()),
            });
            req.metadata_mut()
                .insert(ATTESTED_CALLER_HEADER, bad_op.parse().unwrap());
            assert_eq!(
                healthy_svc.mint_jwt_svid(req).await.unwrap_err().code(),
                tonic::Code::PermissionDenied,
                "expected denial for {bad_op}"
            );
        }

        // probe_spire_endpoint strips /path, ?query, and #fragment before TCP connect.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ep_url = format!("https://127.0.0.1:{port}/api/v1?x=1#frag");
        let health = probe_spire_endpoint(&ep_url, 1234).await;
        assert!(health.reachable, "expected reachability for {ep_url}");
        assert_eq!(health.last_sync_unix_ms, 1234);
        assert!(
            !probe_spire_endpoint("https://bad host:1/a", 1234)
                .await
                .reachable
        );
        assert!(!probe_spire_endpoint("https://[::1/a", 1234).await.reachable);
    }
}
