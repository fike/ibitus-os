// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mTLS configuration, atomic certificate hot-reloading, and SPIFFE SAN extraction.

use std::sync::{Arc, RwLock};

use quatiara::spiffe::{SpiffeError, SpiffeId};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use thiserror::Error;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

/// Verified mTLS peer identity injected into `tonic::Request::extensions()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Validated SPIFFE ID extracted from the peer certificate's URI SAN.
    pub spiffe_id: SpiffeId,
    /// Role strings derived from the SPIFFE ID path (e.g. `/role/operator/...` -> `["operator"]`).
    pub roles: Vec<String>,
}

impl PeerIdentity {
    /// Constructs a `PeerIdentity` from a validated `SpiffeId`.
    #[must_use]
    pub fn from_spiffe_id(spiffe_id: SpiffeId) -> Self {
        let mut roles = Vec::new();
        if let Some(role) = spiffe_id.role_from_path() {
            roles.push(role.to_owned());
        }
        Self { spiffe_id, roles }
    }
}

/// Errors produced during TLS configuration, cert reload, or SPIFFE extraction.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Failed to parse PEM certificates or private key.
    #[error("PEM parsing error: {0}")]
    Pem(String),
    /// Missing certificate or private key in PEM input.
    #[error("missing {0} in PEM input")]
    MissingPemItem(&'static str),
    /// Failed to build `rustls` server or client verifier configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(String),
    /// Failed to parse peer X.509 certificate or extract a single valid SPIFFE SAN URI.
    #[error("invalid peer SPIFFE certificate: {0}")]
    InvalidSpiffeCert(String),
    /// Extracted URI failed SPIFFE specification validation.
    #[error("invalid SPIFFE URI: {0}")]
    Spiffe(#[from] SpiffeError),
}

/// Installs the post-quantum `aws-lc-rs` crypto provider idempotently across threads/tests.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Lock-minimal atomic server certificate resolver supporting live TLS certificate rotation
/// without restarting listeners or leaking descriptors/tasks.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCertResolver {
    /// Initializes the resolver with PEM-encoded leaf certificate chain and private key.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let key = load_certified_key(cert_pem, key_pem)?;
        Ok(Self {
            current: RwLock::new(Arc::new(key)),
        })
    }

    /// Atomically swaps the active TLS certificate and key in place.
    pub fn reload_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsError> {
        let next = Arc::new(load_certified_key(cert_pem, key_pem)?);
        let mut guard = self
            .current
            .write()
            .map_err(|_| TlsError::Rustls("cert resolver lock poisoned".to_owned()))?;
        *guard = next;
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|guard| Arc::clone(&*guard))
    }
}

/// Builds a strict TLS 1.3-only mutual-TLS `ServerConfig` backed by `ReloadableCertResolver` with `h2` ALPN.
pub fn build_mtls_server_config(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), TlsError> {
    build_mtls_server_config_with_options(ca_pem, server_cert_pem, server_key_pem, false)
}

/// Builds a strict TLS 1.3-only mutual-TLS `ServerConfig` optionally restricting key exchange to
/// hybrid Post-Quantum ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`).
pub fn build_mtls_server_config_with_options(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    require_pq: bool,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), TlsError> {
    install_crypto_provider();

    let mut root_store = rustls::RootCertStore::empty();
    for cert in parse_certs(ca_pem)? {
        root_store
            .add(cert)
            .map_err(|e| TlsError::Rustls(e.to_string()))?;
    }

    let mut base_provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        base_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
    }
    let provider = Arc::new(base_provider);
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .build()
            .map_err(|e| TlsError::Rustls(e.to_string()))?;

    let resolver = Arc::new(ReloadableCertResolver::from_pem(
        server_cert_pem,
        server_key_pem,
    )?);

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver.clone());
    config.alpn_protocols = vec![b"h2".to_vec()];

    Ok((Arc::new(config), resolver))
}

/// Extracts and validates the single SPIFFE ID URI from an X.509 leaf certificate DER payload.
pub fn extract_spiffe_id(cert_der: &[u8]) -> Result<SpiffeId, TlsError> {
    let (_, cert) =
        parse_x509_certificate(cert_der).map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?;

    let san = cert
        .subject_alternative_name()
        .map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?
        .ok_or_else(|| {
            TlsError::InvalidSpiffeCert("certificate missing SubjectAlternativeName".to_owned())
        })?;

    let mut spiffe_uris = san.value.general_names.iter().filter_map(|gn| match gn {
        GeneralName::URI(uri) if uri.starts_with("spiffe://") => Some(*uri),
        _ => None,
    });

    let first = spiffe_uris.next().ok_or_else(|| {
        TlsError::InvalidSpiffeCert("certificate contains no spiffe:// SAN URI".to_owned())
    })?;

    if spiffe_uris.next().is_some() {
        return Err(TlsError::InvalidSpiffeCert(
            "certificate contains multiple spiffe:// SAN URIs".to_owned(),
        ));
    }

    Ok(SpiffeId::parse(first)?)
}

fn load_certified_key(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey, TlsError> {
    install_crypto_provider();
    let certs = parse_certs(cert_pem)?;
    if certs.is_empty() {
        return Err(TlsError::MissingPemItem("certificate"));
    }
    let key_der = parse_private_key(key_pem)?;
    let signing_key = any_supported_type(&key_der).map_err(|e| TlsError::Rustls(e.to_string()))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

fn parse_certs(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Pem(e.to_string()))
}

fn parse_private_key(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_slice(pem_bytes).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => TlsError::MissingPemItem("private key"),
        other => TlsError::Pem(other.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, SanType};

    use super::*;

    fn make_spiffe_cert(uris: &[&str]) -> Vec<u8> {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().unwrap()));
        }
        let cert = params.signed_by(&key, &issuer).unwrap();
        cert.der().to_vec()
    }

    #[test]
    fn extracts_single_spiffe_san_and_rejects_missing_or_multiple() {
        let valid_der = make_spiffe_cert(&["spiffe://ibitus.internal/role/operator/alice"]);
        let spiffe = extract_spiffe_id(&valid_der).expect("extracts spiffe");
        assert_eq!(spiffe.role_from_path(), Some("operator"));

        let no_spiffe_der = make_spiffe_cert(&["https://example.com/not-spiffe"]);
        assert!(matches!(
            extract_spiffe_id(&no_spiffe_der),
            Err(TlsError::InvalidSpiffeCert(_))
        ));

        let multi_der = make_spiffe_cert(&[
            "spiffe://ibitus.internal/role/operator/a",
            "spiffe://ibitus.internal/role/auditor/b",
        ]);
        assert!(matches!(
            extract_spiffe_id(&multi_der),
            Err(TlsError::InvalidSpiffeCert(_))
        ));
    }

    #[test]
    fn require_pq_restricts_kx_groups_strictly_to_mlkem_hybrids() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let (pq_cfg, _) = build_mtls_server_config_with_options(
            ca_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
            true,
        )
        .unwrap();
        let pq_groups: Vec<_> = pq_cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            pq_groups,
            vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.name(),
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768.name(),
            ]
        );

        let (default_cfg, _) = build_mtls_server_config_with_options(
            ca_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
            false,
        )
        .unwrap();
        assert!(default_cfg.crypto_provider().kx_groups.len() > 2);
    }
}
