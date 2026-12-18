// SPDX-License-Identifier: Apache-2.0
//! gRPC `AronService` implementation backed by TPM 2.0 CRB, clock gate, `SO_PEERCRED` attestation, and Factotum ES256 signer.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use ibitus_cotis_rt::PeerCredentials;
use quatiara::spiffe::SpiffeId;
use quatiara::v0::aron_service_server::AronService;
use quatiara::v0::{
    GetAttestationStatusRequest, GetAttestationStatusResponse, GetClockReadinessRequest,
    GetClockReadinessResponse, GetTrustBundleRequest, GetTrustBundleResponse, MintJwtSvidRequest,
    MintJwtSvidResponse, SpireEndpointHealth,
};
use rustix::process::geteuid;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::net::{TcpStream, UnixStream};
use tonic::{Request, Response, Status};
use x509_parser::parse_x509_certificate;

use crate::clock::ClockProbe;
use crate::jwt::{DEFAULT_JWT_TTL_SECS, FactotumSigner};
use crate::tpm::TpmBackend;

/// Metadata header propagated by an attested `oquenad` gateway identifying the mTLS caller SPIFFE ID.
pub const ATTESTED_CALLER_HEADER: &str = "x-ibitus-attested-caller";

/// Reserved System Cotis and control-plane role names that can never be minted as workload JWT-SVIDs.
pub const RESERVED_SYSTEM_SUBJECTS: &[&str] = &[
    "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud", "system", "node", "host",
    "root", "admin", "operator", "viewer",
];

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
    /// Public JWKS JSON output path (`<state_dir>/jwks.json`).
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
}

impl AronState {
    /// Constructs a new `AronState` loading/generating the TPM-sealed (when available) ES256 Factotum key
    /// under `<state_dir>/aron/` and publishing `<state_dir>/jwks.json`.
    pub fn new(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
        state_dir: &Path,
        spire_endpoints: Vec<String>,
        tpm: Arc<dyn TpmBackend>,
        clock: Arc<dyn ClockProbe>,
    ) -> Result<Self, String> {
        let signer = FactotumSigner::load_or_generate_with_tpm(state_dir, tpm.as_ref())
            .map_err(|e| e.to_string())?;
        let jwks_path = state_dir.join("jwks.json");
        signer
            .write_jwks_file(&jwks_path)
            .map_err(|e| e.to_string())?;

        Ok(Self {
            node_id: node_id.into(),
            trust_domain: trust_domain.into(),
            ca_cert_path: ca_cert_path.into(),
            svid_cert_path: None,
            jwks_path,
            attested_gateway_uids: Vec::new(),
            attested_gateway_cgroup: None,
            spire_endpoints,
            tpm,
            clock,
            signer,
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

/// Verifies caller attestation for `MintJwtSvid` using kernel `SO_PEERCRED` UID + cgroup v2 and optional gateway identity.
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
                .is_some_and(|cg| cg.contains(pattern))
        {
            return Err(Status::permission_denied(
                "gateway UDS peer failed attested cgroup check",
            ));
        }
        if let Some(uri) = attested_caller_header {
            let parsed = SpiffeId::parse(uri).map_err(|e| {
                Status::permission_denied(format!("invalid {ATTESTED_CALLER_HEADER}: {e}"))
            })?;
            if parsed.trust_domain() != trust_domain {
                return Err(Status::permission_denied(format!(
                    "{ATTESTED_CALLER_HEADER} trust domain mismatch"
                )));
            }
            if let Some(wl_id) = parsed.path().strip_prefix("/workload/")
                && wl_id != subject_cotis_id
            {
                return Err(Status::permission_denied(format!(
                    "attested workload caller '{wl_id}' cannot mint JWT-SVID for '{subject_cotis_id}'"
                )));
            }
            if parsed.path().starts_with("/system/") {
                return Err(Status::permission_denied(
                    "System Cotis callers cannot mint workload JWT-SVIDs via gateway forwarding",
                ));
            }
        }
        return Ok(());
    }

    Err(Status::permission_denied(format!(
        "UDS peer uid={} is not attested for subject '{subject_cotis_id}'",
        creds.uid
    )))
}

fn extract_workload_cgroup_id(cg: &str) -> Option<&str> {
    let (_, rest) = cg.split_once("/workloads/")?;
    let id = rest.split('/').next().unwrap_or("");
    if id.is_empty() { None } else { Some(id) }
}

fn read_svid_not_after_unix_ms(path: Option<&Path>) -> u64 {
    let Some(cert_path) = path else {
        return 0;
    };
    let Ok(pem) = fs::read(cert_path) else {
        return 0;
    };
    let Some(Ok(der)) = CertificateDer::pem_slice_iter(&pem).next() else {
        return 0;
    };
    let Ok((_, cert)) = parse_x509_certificate(der.as_ref()) else {
        return 0;
    };
    let secs = cert.validity().not_after.timestamp();
    u64::try_from(secs).unwrap_or(0).saturating_mul(1000)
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
        let target = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        tokio::time::timeout(timeout, TcpStream::connect(target))
            .await
            .is_ok_and(|res| res.is_ok())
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

        let ca_pem = fs::read(&self.state.ca_cert_path)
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

        let hash = ctx.finish();
        let b = hash.as_ref();
        let sequence_number = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);

        Ok(Response::new(GetTrustBundleResponse {
            trust_domain: self.state.trust_domain.clone(),
            x509_authorities_der: authorities_der,
            sequence_number,
        }))
    }

    async fn get_attestation_status(
        &self,
        _request: Request<GetAttestationStatusRequest>,
    ) -> Result<Response<GetAttestationStatusResponse>, Status> {
        let tpm_ok = self.state.tpm.probe_manufacturer().is_ok();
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

        let svid_expires_unix_ms =
            read_svid_not_after_unix_ms(self.state.svid_cert_path.as_deref());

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

        let clock = self.state.clock.check();
        if !clock.synchronized || clock.clock_skew_blocked {
            return Err(Status::failed_precondition(
                "clock skew gate blocked JWT-SVID minting (fail-closed)",
            ));
        }
        if self.state.tpm.probe_manufacturer().is_err() {
            return Err(Status::failed_precondition(
                "TPM resource manager gate blocked JWT-SVID minting (fail-closed)",
            ));
        }

        let attested_caller = request
            .metadata()
            .get(ATTESTED_CALLER_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let req = request.into_inner();
        let subject_id = req.subject_cotis_id.trim();
        if subject_id.is_empty() || subject_id != req.subject_cotis_id {
            return Err(Status::invalid_argument(
                "subject_cotis_id must be a non-empty valid Cotis identifier",
            ));
        }
        validate_cotis_segment(subject_id)?;
        let normalized = subject_id.to_ascii_lowercase();
        if RESERVED_SYSTEM_SUBJECTS.contains(&normalized.as_str()) {
            return Err(Status::permission_denied(format!(
                "reserved System Cotis subject '{subject_id}' cannot be minted via MintJwtSvid"
            )));
        }

        authorize_mint_caller(
            &creds,
            subject_id,
            &self.state.trust_domain,
            attested_caller.as_deref(),
            &self.state.attested_gateway_uids,
            self.state.attested_gateway_cgroup.as_deref(),
        )?;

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
        }))
    }
}

fn validate_cotis_segment(segment: &str) -> Result<(), Status> {
    if !segment.is_empty()
        && segment.len() <= 64
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(Status::invalid_argument(format!(
            "invalid subject_cotis_id '{segment}'"
        )))
    }
}
