// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mTLS configuration, atomic certificate and CA hot-reloading, and SPIFFE SAN extraction.

use std::sync::{Arc, RwLock};

use quatiara::spiffe::{SpiffeError, SpiffeId};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as RustlsError, ServerConfig, SignatureScheme,
};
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

    /// Atomically swaps the active TLS certificate and key in place after validating `ServerAuth`
    /// EKU and key-pair correspondence (`CertifiedKey::keys_match`).
    pub fn reload_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsError> {
        let next = Arc::new(load_certified_key(cert_pem, key_pem)?);
        self.swap_certified_key(next)
    }

    pub(crate) fn swap_certified_key(&self, next: Arc<CertifiedKey>) -> Result<(), TlsError> {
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

/// Reloadable mandatory mutual-TLS client certificate verifier supporting zero-restart CA
/// trust-bundle rotation inside a single `Arc<ServerConfig>`.
#[derive(Debug)]
pub struct ReloadableClientCertVerifier {
    current: RwLock<Arc<dyn ClientCertVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ReloadableClientCertVerifier {
    /// Builds a mandatory client verifier initialized from PEM-encoded CA certificate(s).
    pub fn from_ca_pem(ca_pem: &[u8], provider: Arc<CryptoProvider>) -> Result<Self, TlsError> {
        let verifier = build_client_verifier(ca_pem, Arc::clone(&provider))?;
        Ok(Self {
            current: RwLock::new(verifier),
            provider,
        })
    }

    /// Atomically replaces the active CA trust bundle after validating the replacement PEM.
    pub fn reload_ca_pem(&self, ca_pem: &[u8]) -> Result<(), TlsError> {
        let next = build_client_verifier(ca_pem, Arc::clone(&self.provider))?;
        self.swap_verifier(next)
    }

    pub(crate) fn build_candidate(
        &self,
        ca_pem: &[u8],
    ) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
        build_client_verifier(ca_pem, Arc::clone(&self.provider))
    }

    pub(crate) fn swap_verifier(&self, next: Arc<dyn ClientCertVerifier>) -> Result<(), TlsError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| TlsError::Rustls("CA verifier lock poisoned".to_owned()))?;
        *guard = next;
        Ok(())
    }

    fn current(&self) -> Result<Arc<dyn ClientCertVerifier>, RustlsError> {
        self.current
            .read()
            .map(|guard| Arc::clone(&*guard))
            .map_err(|_| RustlsError::General("CA verifier lock poisoned".to_owned()))
    }
}

impl ClientCertVerifier for ReloadableClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Per rustls ClientCertVerifier docs, returning an empty hint list instructs clients
        // to always present their client certificate even across live CA bundle rotations.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        self.current()?
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.current()?.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.current()?.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current()
            .map(|v| v.supported_verify_schemes())
            .unwrap_or_default()
    }
}

/// Handles for atomically hot-reloading both the server X.509-SVID and client CA trust bundle.
#[derive(Debug, Clone)]
pub struct ReloadableTlsHandles {
    /// Active server certificate and private-key resolver.
    pub cert_resolver: Arc<ReloadableCertResolver>,
    /// Active mTLS client CA trust-bundle verifier.
    pub ca_verifier: Arc<ReloadableClientCertVerifier>,
}

/// Builds a strict TLS 1.3-only mutual-TLS `ServerConfig` enforcing hybrid Post-Quantum ML-KEM
/// key exchange (`X25519MLKEM768`, `SECP256R1MLKEM768`) and disabling TLS 1.3 session tickets.
pub fn build_mtls_server_config(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), TlsError> {
    build_mtls_server_config_with_options(ca_pem, server_cert_pem, server_key_pem, true)
}

/// Builds a strict TLS 1.3-only mutual-TLS `ServerConfig` optionally restricting key exchange to
/// hybrid Post-Quantum ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`).
pub fn build_mtls_server_config_with_options(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    require_pq: bool,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), TlsError> {
    let (config, handles) =
        build_mtls_server_config_reloadable(ca_pem, server_cert_pem, server_key_pem, require_pq)?;
    Ok((config, handles.cert_resolver))
}

/// Builds a strict TLS 1.3-only mutual-TLS `ServerConfig` returning reload handles for both the
/// server X.509-SVID and the client CA trust bundle.
pub fn build_mtls_server_config_reloadable(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    require_pq: bool,
) -> Result<(Arc<ServerConfig>, ReloadableTlsHandles), TlsError> {
    install_crypto_provider();

    let mut base_provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        base_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
    }
    let provider = Arc::new(base_provider);
    let ca_verifier = Arc::new(ReloadableClientCertVerifier::from_ca_pem(
        ca_pem,
        Arc::clone(&provider),
    )?);
    let cert_resolver = Arc::new(ReloadableCertResolver::from_pem(
        server_cert_pem,
        server_key_pem,
    )?);

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_client_cert_verifier(Arc::clone(&ca_verifier) as Arc<dyn ClientCertVerifier>)
        .with_cert_resolver(Arc::clone(&cert_resolver) as Arc<dyn ResolvesServerCert>);
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
    config.max_early_data_size = 0;

    Ok((
        Arc::new(config),
        ReloadableTlsHandles {
            cert_resolver,
            ca_verifier,
        },
    ))
}

/// Extracts and validates the single SPIFFE ID URI from an X.509 leaf certificate DER payload,
/// rejecting certificates carrying any additional URI SAN (regardless of scheme or casing).
pub fn extract_spiffe_id(cert_der: &[u8]) -> Result<SpiffeId, TlsError> {
    let (_, cert) =
        parse_x509_certificate(cert_der).map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?;

    let san = cert
        .subject_alternative_name()
        .map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?
        .ok_or_else(|| {
            TlsError::InvalidSpiffeCert("certificate missing SubjectAlternativeName".to_owned())
        })?;

    let mut uris = san.value.general_names.iter().filter_map(|gn| match gn {
        GeneralName::URI(uri) => Some(*uri),
        _ => None,
    });

    let first = uris.next().ok_or_else(|| {
        TlsError::InvalidSpiffeCert("certificate contains no spiffe:// SAN URI".to_owned())
    })?;

    if uris.next().is_some() {
        return Err(TlsError::InvalidSpiffeCert(
            "certificate contains multiple URI SAN entries".to_owned(),
        ));
    }

    if !first.starts_with("spiffe://") {
        return Err(TlsError::InvalidSpiffeCert(
            "certificate URI SAN does not use spiffe:// scheme".to_owned(),
        ));
    }

    Ok(SpiffeId::parse(first)?)
}

pub(crate) fn load_certified_key(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<CertifiedKey, TlsError> {
    install_crypto_provider();
    let certs = parse_certs(cert_pem)?;
    let leaf = certs
        .first()
        .ok_or(TlsError::MissingPemItem("certificate"))?;
    validate_server_leaf_eku(leaf.as_ref())?;
    let key_der = parse_private_key(key_pem)?;
    let signing_key = any_supported_type(&key_der).map_err(|e| TlsError::Rustls(e.to_string()))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| TlsError::Rustls(format!("certificate and private key mismatch: {e}")))?;
    Ok(certified)
}

fn build_client_verifier(
    ca_pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    let certs = parse_certs(ca_pem)?;
    if certs.is_empty() {
        return Err(TlsError::MissingPemItem("CA certificate"));
    }
    let mut root_store = rustls::RootCertStore::empty();
    for cert in certs {
        root_store
            .add(cert)
            .map_err(|e| TlsError::Rustls(e.to_string()))?;
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
        .build()
        .map_err(|e| TlsError::Rustls(e.to_string()))
}

fn validate_server_leaf_eku(cert_der: &[u8]) -> Result<(), TlsError> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| TlsError::Rustls(format!("parse leaf cert: {e}")))?;
    let eku = cert
        .extended_key_usage()
        .map_err(|e| TlsError::Rustls(format!("parse leaf EKU: {e}")))?
        .ok_or_else(|| {
            TlsError::Rustls("server certificate missing ServerAuth ExtendedKeyUsage".to_owned())
        })?;
    if !eku.value.server_auth {
        return Err(TlsError::Rustls(
            "server certificate missing ServerAuth ExtendedKeyUsage".to_owned(),
        ));
    }
    Ok(())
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

    fn make_ca(cn: &str) -> (KeyPair, CertificateParams, rcgen::Certificate) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, cn);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        (ca_key, ca_params, ca_cert)
    }

    fn make_spiffe_cert(uris: &[&str]) -> Vec<u8> {
        let (ca_key, ca_params, _) = make_ca("test-ca");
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

    fn make_server_cert(
        issuer: &Issuer<'_, &KeyPair>,
        eku: Option<ExtendedKeyUsagePurpose>,
    ) -> (rcgen::Certificate, KeyPair) {
        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        if let Some(purpose) = eku {
            srv_params.extended_key_usages.push(purpose);
        }
        let srv_cert = srv_params.signed_by(&srv_key, issuer).unwrap();
        (srv_cert, srv_key)
    }

    #[test]
    fn extracts_single_spiffe_san_and_rejects_missing_or_multiple_uris() {
        let valid_der = make_spiffe_cert(&["spiffe://ibitus.internal/role/operator/alice"]);
        let spiffe = extract_spiffe_id(&valid_der).expect("extracts spiffe");
        assert_eq!(spiffe.role_from_path(), Some("operator"));

        let no_spiffe_der = make_spiffe_cert(&["https://example.com/not-spiffe"]);
        assert!(matches!(
            extract_spiffe_id(&no_spiffe_der),
            Err(TlsError::InvalidSpiffeCert(_))
        ));

        for multi in [
            vec![
                "spiffe://ibitus.internal/role/operator/a",
                "spiffe://ibitus.internal/role/auditor/b",
            ],
            vec![
                "spiffe://ibitus.internal/role/operator/a",
                "https://example.com/extra",
            ],
            vec![
                "spiffe://ibitus.internal/role/operator/a",
                "SPIFFE://ibitus.internal/role/auditor/b",
            ],
        ] {
            let multi_der = make_spiffe_cert(&multi);
            assert!(
                matches!(
                    extract_spiffe_id(&multi_der),
                    Err(TlsError::InvalidSpiffeCert(_))
                ),
                "expected rejection for {multi:?}"
            );
        }
    }

    #[test]
    fn validates_keys_match_and_server_auth_eku_on_load_and_reload() {
        let (ca_key, ca_params, _) = make_ca("test-ca");
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let (cert1, key1) = make_server_cert(&issuer, Some(ExtendedKeyUsagePurpose::ServerAuth));
        let (cert2, key2) = make_server_cert(&issuer, Some(ExtendedKeyUsagePurpose::ServerAuth));
        let (client_only, client_key) =
            make_server_cert(&issuer, Some(ExtendedKeyUsagePurpose::ClientAuth));
        let (no_eku, no_eku_key) = make_server_cert(&issuer, None);

        // Mismatched cert/key fails initial load.
        assert!(matches!(
            ReloadableCertResolver::from_pem(
                cert1.pem().as_bytes(),
                key2.serialize_pem().as_bytes(),
            ),
            Err(TlsError::Rustls(_))
        ));
        // Missing ServerAuth EKU fails initial load.
        assert!(matches!(
            ReloadableCertResolver::from_pem(
                client_only.pem().as_bytes(),
                client_key.serialize_pem().as_bytes(),
            ),
            Err(TlsError::Rustls(_))
        ));
        assert!(matches!(
            ReloadableCertResolver::from_pem(
                no_eku.pem().as_bytes(),
                no_eku_key.serialize_pem().as_bytes(),
            ),
            Err(TlsError::Rustls(_))
        ));

        // Valid load succeeds; mismatched reload fails and keeps cert1 active.
        let resolver = ReloadableCertResolver::from_pem(
            cert1.pem().as_bytes(),
            key1.serialize_pem().as_bytes(),
        )
        .unwrap();
        let before = Arc::clone(&*resolver.current.read().unwrap());
        assert!(
            resolver
                .reload_pem(cert2.pem().as_bytes(), key1.serialize_pem().as_bytes())
                .is_err()
        );
        let after_bad = Arc::clone(&*resolver.current.read().unwrap());
        assert!(Arc::ptr_eq(&before, &after_bad));

        // Valid reload swaps cleanly.
        resolver
            .reload_pem(cert2.pem().as_bytes(), key2.serialize_pem().as_bytes())
            .unwrap();
        let after_good = Arc::clone(&*resolver.current.read().unwrap());
        assert!(!Arc::ptr_eq(&before, &after_good));
    }

    #[test]
    fn default_config_enforces_pq_disables_tickets_and_supports_ca_reload() {
        let (ca1_key, ca1_params, ca1_cert) = make_ca("test-ca-1");
        let issuer1 = Issuer::from_params(&ca1_params, &ca1_key);
        let (ca2_key, ca2_params, ca2_cert) = make_ca("test-ca-2");
        let issuer2 = Issuer::from_params(&ca2_params, &ca2_key);

        let (srv_cert, srv_key) =
            make_server_cert(&issuer1, Some(ExtendedKeyUsagePurpose::ServerAuth));

        let (default_cfg, handles) = build_mtls_server_config_reloadable(
            ca1_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
            true,
        )
        .unwrap();
        let pq_groups: Vec<_> = default_cfg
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
        assert_eq!(default_cfg.send_tls13_tickets, 0);
        assert_eq!(default_cfg.max_tls13_tickets, 0);
        assert_eq!(default_cfg.max_early_data_size, 0);

        let (def_wrapper, _) = build_mtls_server_config(
            ca1_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert_eq!(def_wrapper.crypto_provider().kx_groups.len(), 2);

        let (classic_cfg, _) = build_mtls_server_config_with_options(
            ca1_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
            false,
        )
        .unwrap();
        assert!(classic_cfg.crypto_provider().kx_groups.len() > 2);

        // Verify live CA verifier rotation and rejection of empty PEM.
        assert!(handles.ca_verifier.root_hint_subjects().is_empty());
        assert!(handles.ca_verifier.offer_client_auth());
        assert!(handles.ca_verifier.client_auth_mandatory());

        let (cli1, _) = make_server_cert(&issuer1, Some(ExtendedKeyUsagePurpose::ClientAuth));
        let (cli2, _) = make_server_cert(&issuer2, Some(ExtendedKeyUsagePurpose::ClientAuth));
        let cli1_der = CertificateDer::from(cli1.der().to_vec());
        let cli2_der = CertificateDer::from(cli2.der().to_vec());
        let now = UnixTime::now();

        assert!(
            handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_ok()
        );
        assert!(
            handles
                .ca_verifier
                .verify_client_cert(&cli2_der, &[], now)
                .is_err()
        );
        assert!(matches!(
            handles.ca_verifier.reload_ca_pem(b""),
            Err(TlsError::MissingPemItem("CA certificate"))
        ));
        // Previous CA remains active after invalid reload.
        assert!(
            handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_ok()
        );

        handles
            .ca_verifier
            .reload_ca_pem(ca2_cert.pem().as_bytes())
            .unwrap();
        assert!(
            handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_err()
        );
        assert!(
            handles
                .ca_verifier
                .verify_client_cert(&cli2_der, &[], now)
                .is_ok()
        );
    }
}
