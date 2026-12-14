// SPDX-License-Identifier: Apache-2.0
//! gRPC `AronService` implementation backed by TPM 2.0 CRB, clock gate, and Factotum ES256 signer.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::digest;
use quatiara::spiffe::SpiffeId;
use quatiara::v0::aron_service_server::AronService;
use quatiara::v0::{
    GetAttestationStatusRequest, GetAttestationStatusResponse, GetClockReadinessRequest,
    GetClockReadinessResponse, GetTrustBundleRequest, GetTrustBundleResponse, MintJwtSvidRequest,
    MintJwtSvidResponse, SpireEndpointHealth,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tonic::{Request, Response, Status};

use crate::clock::ClockProbe;
use crate::jwt::{DEFAULT_JWT_TTL_SECS, FactotumSigner};
use crate::tpm::TpmBackend;

/// Shared identity & attestation state owned by `arond`.
pub struct AronState {
    /// Sovereign node identifier.
    pub node_id: String,
    /// SPIFFE trust domain served by this node.
    pub trust_domain: String,
    /// Path to PEM trust bundle CA certificate(s).
    pub ca_cert_path: PathBuf,
    /// Optional dual-SPIRE HA server endpoint names (`spire-server-a`, `spire-server-b`).
    pub spire_endpoints: Vec<String>,
    /// Hardware `/dev/tpmrm0` (or test mock) backend.
    pub tpm: Arc<dyn TpmBackend>,
    /// Clock readiness & skew guard.
    pub clock: Arc<dyn ClockProbe>,
    /// Confined ES256 Factotum JWT-SVID signer.
    pub signer: FactotumSigner,
}

impl AronState {
    /// Constructs a new `AronState` loading/generating the confined ES256 Factotum key under `state_dir`.
    pub fn new(
        node_id: impl Into<String>,
        trust_domain: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
        state_dir: &Path,
        spire_endpoints: Vec<String>,
        tpm: Arc<dyn TpmBackend>,
        clock: Arc<dyn ClockProbe>,
    ) -> Result<Self, String> {
        let signer = FactotumSigner::load_or_generate(state_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            node_id: node_id.into(),
            trust_domain: trust_domain.into(),
            ca_cert_path: ca_cert_path.into(),
            spire_endpoints,
            tpm,
            clock,
            signer,
        })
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

        // Only report configured external Bottom Turtle SPIRE endpoints; an empty list honestly
        // reflects local TPM attestation without a remote HA SPIRE cluster configured.
        let spire_servers = self
            .state
            .spire_endpoints
            .iter()
            .map(|ep| SpireEndpointHealth {
                server_name: ep.clone(),
                reachable: false,
                bundle_signature_valid: false,
                allowlist_in_sync: false,
                last_sync_unix_ms: 0,
            })
            .collect();

        Ok(Response::new(GetAttestationStatusResponse {
            node_spiffe_id: Some(node_spiffe.to_proto()),
            tpm_resource_manager_ok: tpm_ok,
            spire_servers,
            svid_expires_unix_ms: now_ms.saturating_add(3_600_000),
        }))
    }

    async fn mint_jwt_svid(
        &self,
        request: Request<MintJwtSvidRequest>,
    ) -> Result<Response<MintJwtSvidResponse>, Status> {
        let clock = self.state.clock.check();
        if clock.clock_skew_blocked {
            return Err(Status::failed_precondition(
                "clock skew gate blocked JWT-SVID minting (fail-closed)",
            ));
        }

        let req = request.into_inner();
        let cotis_id = if req.subject_cotis_id.trim().is_empty() {
            "default".to_owned()
        } else {
            validate_cotis_segment(&req.subject_cotis_id)?;
            req.subject_cotis_id
        };

        let spiffe = SpiffeId::parse(&format!(
            "spiffe://{}/workload/{}",
            self.state.trust_domain, cotis_id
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
    if segment.len() <= 64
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
