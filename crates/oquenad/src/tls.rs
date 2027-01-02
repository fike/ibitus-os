// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mTLS configuration, atomic certificate and CA hot-reloading, and SPIFFE SAN extraction.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use aws_lc_rs::digest;

use quatiara::spiffe::{SpiffeError, SpiffeId};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as RustlsError, ServerConfig, SignatureScheme,
};
use std::net::IpAddr;
use thiserror::Error;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use x509_parser::time::ASN1Time;

/// Verified mTLS peer identity injected into `tonic::Request::extensions()`.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    /// Validated SPIFFE ID extracted from the peer certificate's URI SAN.
    pub spiffe_id: SpiffeId,
    /// Role strings derived from the SPIFFE ID path (e.g. `/role/operator/...` -> `["operator"]`).
    pub roles: Vec<String>,
    /// Optional peer leaf X.509 `notAfter` Unix epoch timestamp (seconds) enforced on each RPC.
    pub cert_not_after_unix_secs: Option<u64>,
    /// CA trust-bundle epoch observed at TLS handshake time.
    pub accepted_ca_epoch: u64,
    /// Shared live CA trust-bundle epoch incremented whenever the CA bundle changes.
    pub active_ca_epoch: Option<Arc<AtomicU64>>,
}

impl PartialEq for PeerIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.spiffe_id == other.spiffe_id
            && self.roles == other.roles
            && self.cert_not_after_unix_secs == other.cert_not_after_unix_secs
            && self.accepted_ca_epoch == other.accepted_ca_epoch
    }
}

impl Eq for PeerIdentity {}

impl PeerIdentity {
    /// Constructs a `PeerIdentity` from a validated `SpiffeId` (tests / maintenance mode).
    #[must_use]
    pub fn from_spiffe_id(spiffe_id: SpiffeId) -> Self {
        let mut roles = Vec::new();
        if let Some(role) = spiffe_id.role_from_path() {
            roles.push(role.to_owned());
        }
        Self {
            spiffe_id,
            roles,
            cert_not_after_unix_secs: None,
            accepted_ca_epoch: 0,
            active_ca_epoch: None,
        }
    }

    /// Constructs a `PeerIdentity` pinned to leaf `notAfter` and the active CA rotation epoch.
    #[must_use]
    pub fn from_mtls_handshake(
        spiffe_id: SpiffeId,
        cert_not_after_unix_secs: u64,
        active_ca_epoch: Arc<AtomicU64>,
    ) -> Self {
        let accepted_ca_epoch = active_ca_epoch.load(Ordering::SeqCst);
        let mut peer = Self::from_spiffe_id(spiffe_id);
        peer.cert_not_after_unix_secs = Some(cert_not_after_unix_secs);
        peer.accepted_ca_epoch = accepted_ca_epoch;
        peer.active_ca_epoch = Some(active_ca_epoch);
        peer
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

#[derive(Debug)]
pub(crate) struct SharedTlsState {
    certified_key: Arc<CertifiedKey>,
    client_verifier: Arc<dyn ClientCertVerifier>,
    ca_sha256: [u8; 32],
}

#[derive(Debug)]
enum CertResolverSlot {
    Standalone(RwLock<Arc<CertifiedKey>>),
    Shared(Arc<RwLock<SharedTlsState>>),
}

#[derive(Debug)]
enum ClientVerifierSlot {
    Standalone(RwLock<Arc<dyn ClientCertVerifier>>),
    Shared(Arc<RwLock<SharedTlsState>>),
}

/// Lock-minimal atomic server certificate resolver supporting live TLS certificate rotation
/// without restarting listeners or leaking descriptors/tasks.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    slot: CertResolverSlot,
}

impl ReloadableCertResolver {
    /// Initializes the resolver with PEM-encoded leaf certificate chain and private key.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let key = load_certified_key(cert_pem, key_pem)?;
        Ok(Self {
            slot: CertResolverSlot::Standalone(RwLock::new(Arc::new(key))),
        })
    }

    fn from_shared(shared: Arc<RwLock<SharedTlsState>>) -> Self {
        Self {
            slot: CertResolverSlot::Shared(shared),
        }
    }

    /// Atomically swaps the active TLS certificate and key in place after validating `ServerAuth`
    /// EKU and key-pair correspondence (`CertifiedKey::keys_match`).
    pub fn reload_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsError> {
        let next = Arc::new(load_certified_key(cert_pem, key_pem)?);
        self.swap_certified_key(next)
    }

    pub(crate) fn swap_certified_key(&self, next: Arc<CertifiedKey>) -> Result<(), TlsError> {
        match &self.slot {
            CertResolverSlot::Standalone(lock) => {
                let mut guard = lock
                    .write()
                    .map_err(|_| TlsError::Rustls("cert resolver lock poisoned".to_owned()))?;
                *guard = next;
            }
            CertResolverSlot::Shared(lock) => {
                let mut guard = lock
                    .write()
                    .map_err(|_| TlsError::Rustls("shared TLS state lock poisoned".to_owned()))?;
                guard.certified_key = next;
            }
        }
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match &self.slot {
            CertResolverSlot::Standalone(lock) => lock.read().ok().map(|guard| Arc::clone(&*guard)),
            CertResolverSlot::Shared(lock) => lock
                .read()
                .ok()
                .map(|guard| Arc::clone(&guard.certified_key)),
        }
    }
}

/// Reloadable mandatory mutual-TLS client certificate verifier supporting zero-restart CA
/// trust-bundle rotation inside a single `Arc<ServerConfig>`.
#[derive(Debug)]
pub struct ReloadableClientCertVerifier {
    slot: ClientVerifierSlot,
    provider: Arc<CryptoProvider>,
}

impl ReloadableClientCertVerifier {
    /// Builds a mandatory client verifier initialized from PEM-encoded CA certificate(s).
    pub fn from_ca_pem(ca_pem: &[u8], provider: Arc<CryptoProvider>) -> Result<Self, TlsError> {
        let verifier = build_client_verifier(ca_pem, Arc::clone(&provider))?;
        Ok(Self {
            slot: ClientVerifierSlot::Standalone(RwLock::new(verifier)),
            provider,
        })
    }

    fn from_shared(shared: Arc<RwLock<SharedTlsState>>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            slot: ClientVerifierSlot::Shared(shared),
            provider,
        }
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
        match &self.slot {
            ClientVerifierSlot::Standalone(lock) => {
                let mut guard = lock
                    .write()
                    .map_err(|_| TlsError::Rustls("CA verifier lock poisoned".to_owned()))?;
                *guard = next;
            }
            ClientVerifierSlot::Shared(lock) => {
                let mut guard = lock
                    .write()
                    .map_err(|_| TlsError::Rustls("shared TLS state lock poisoned".to_owned()))?;
                guard.client_verifier = next;
            }
        }
        Ok(())
    }

    fn current(&self) -> Result<Arc<dyn ClientCertVerifier>, RustlsError> {
        match &self.slot {
            ClientVerifierSlot::Standalone(lock) => lock
                .read()
                .map(|guard| Arc::clone(&*guard))
                .map_err(|_| RustlsError::General("CA verifier lock poisoned".to_owned())),
            ClientVerifierSlot::Shared(lock) => lock
                .read()
                .map(|guard| Arc::clone(&guard.client_verifier))
                .map_err(|_| RustlsError::General("shared TLS state lock poisoned".to_owned())),
        }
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
    shared: Arc<RwLock<SharedTlsState>>,
    provider: Arc<CryptoProvider>,
    ca_epoch: Arc<AtomicU64>,
}

fn sha256_ca(ca_pem: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, ca_pem);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

impl ReloadableTlsHandles {
    /// Returns the shared CA rotation epoch counter incremented whenever `ca_pem` changes.
    #[must_use]
    pub fn ca_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.ca_epoch)
    }

    /// Validates candidate server certificate/key chain against `ca_pem` and candidate CA bundle,
    /// then swaps BOTH atomically under a single `RwLock` write acquisition.
    pub fn reload_atomic(
        &self,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<(), TlsError> {
        let next_verifier = self
            .ca_verifier
            .build_candidate(ca_pem)
            .map_err(|e| TlsError::Rustls(format!("invalid CA bundle: {e}")))?;
        let next_key = Arc::new(
            load_certified_key_for_ca(cert_pem, key_pem, ca_pem, Arc::clone(&self.provider))
                .map_err(|e| TlsError::Rustls(format!("invalid server cert/key: {e}")))?,
        );
        let next_ca_hash = sha256_ca(ca_pem);
        let mut guard = self
            .shared
            .write()
            .map_err(|_| TlsError::Rustls("shared TLS state lock poisoned".to_owned()))?;
        let ca_changed = guard.ca_sha256 != next_ca_hash;
        guard.certified_key = next_key;
        guard.client_verifier = next_verifier;
        guard.ca_sha256 = next_ca_hash;
        if ca_changed {
            self.ca_epoch.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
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
    let initial_verifier = build_client_verifier(ca_pem, Arc::clone(&provider))?;
    let initial_key = Arc::new(load_certified_key_for_ca(
        server_cert_pem,
        server_key_pem,
        ca_pem,
        Arc::clone(&provider),
    )?);
    let shared = Arc::new(RwLock::new(SharedTlsState {
        certified_key: initial_key,
        client_verifier: initial_verifier,
        ca_sha256: sha256_ca(ca_pem),
    }));
    let ca_verifier = Arc::new(ReloadableClientCertVerifier::from_shared(
        Arc::clone(&shared),
        Arc::clone(&provider),
    ));
    let cert_resolver = Arc::new(ReloadableCertResolver::from_shared(Arc::clone(&shared)));

    let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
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
            shared,
            provider,
            ca_epoch: Arc::new(AtomicU64::new(0)),
        },
    ))
}

/// Extracts the single SPIFFE ID URI and leaf `notAfter` Unix epoch timestamp (seconds).
pub fn extract_spiffe_id_and_expiry(cert_der: &[u8]) -> Result<(SpiffeId, u64), TlsError> {
    let (rem, cert) =
        parse_x509_certificate(cert_der).map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?;
    if !rem.is_empty() {
        return Err(TlsError::InvalidSpiffeCert(
            "certificate DER contains trailing bytes".to_owned(),
        ));
    }
    let not_after = u64::try_from(cert.validity().not_after.timestamp()).map_err(|_| {
        TlsError::InvalidSpiffeCert("peer certificate notAfter before Unix epoch".to_owned())
    })?;
    let spiffe_id = extract_spiffe_id_from_parsed(&cert)?;
    Ok((spiffe_id, not_after))
}

/// Extracts and validates the single SPIFFE ID URI from an X.509 leaf certificate DER payload,
/// rejecting certificates carrying any additional URI SAN (regardless of scheme or casing).
pub fn extract_spiffe_id(cert_der: &[u8]) -> Result<SpiffeId, TlsError> {
    let (rem, cert) =
        parse_x509_certificate(cert_der).map_err(|e| TlsError::InvalidSpiffeCert(e.to_string()))?;
    if !rem.is_empty() {
        return Err(TlsError::InvalidSpiffeCert(
            "certificate DER contains trailing bytes".to_owned(),
        ));
    }
    extract_spiffe_id_from_parsed(&cert)
}

fn extract_spiffe_id_from_parsed(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<SpiffeId, TlsError> {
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

pub(crate) fn load_certified_key_for_ca(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<CertifiedKey, TlsError> {
    let certified = load_certified_key(cert_pem, key_pem)?;
    validate_server_chain_against_ca(&certified.cert, ca_pem, provider)?;
    Ok(certified)
}

fn validate_server_chain_against_ca(
    certs: &[CertificateDer<'_>],
    ca_pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<(), TlsError> {
    let leaf_der = certs
        .first()
        .ok_or(TlsError::MissingPemItem("certificate"))?;
    let (rem, leaf) = parse_x509_certificate(leaf_der.as_ref())
        .map_err(|e| TlsError::Rustls(format!("parse leaf cert: {e}")))?;
    if !rem.is_empty() {
        return Err(TlsError::Rustls(
            "server leaf certificate DER contains trailing bytes".to_owned(),
        ));
    }
    let now_asn1 = ASN1Time::now();
    if !leaf.validity().is_valid_at(now_asn1) {
        return Err(TlsError::Rustls(
            "server leaf certificate is expired or not yet valid".to_owned(),
        ));
    }
    let ca_certs = parse_certs(ca_pem)?;
    if ca_certs.is_empty() {
        return Err(TlsError::MissingPemItem("CA certificate"));
    }

    // Prefer rustls WebPkiServerVerifier when the leaf carries a DNS or IP SAN.
    let server_name_opt = leaf
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|san| {
            san.value.general_names.iter().find_map(|gn| match gn {
                GeneralName::DNSName(dns) => ServerName::try_from((*dns).to_owned()).ok(),
                GeneralName::IPAddress(bytes) => {
                    let ip: Option<IpAddr> = match *bytes {
                        [a, b, c, d] => Some(IpAddr::from([*a, *b, *c, *d])),
                        b if b.len() == 16 => {
                            let arr: [u8; 16] = b.try_into().ok()?;
                            Some(IpAddr::from(arr))
                        }
                        _ => None,
                    };
                    ip.map(ServerName::from)
                }
                _ => None,
            })
        });

    if let Some(server_name) = server_name_opt {
        let mut root_store = rustls::RootCertStore::empty();
        for ca in ca_certs {
            root_store
                .add(ca)
                .map_err(|e| TlsError::Rustls(e.to_string()))?;
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| TlsError::Rustls(e.to_string()))?;
        let intermediates = certs.get(1..).unwrap_or(&[]);
        verifier
            .verify_server_cert(leaf_der, intermediates, &server_name, &[], UnixTime::now())
            .map_err(|e| TlsError::Rustls(format!("server certificate chain rejected: {e}")))?;
        return Ok(());
    }

    // Fallback for SPIFFE-only URI SAN leaves: cryptographically verify leaf -> intermediates -> CA.
    let parsed_intermediates: Vec<_> = certs
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .map(|der| {
            let (irem, icert) = parse_x509_certificate(der.as_ref())
                .map_err(|e| TlsError::Rustls(format!("parse intermediate cert: {e}")))?;
            if !irem.is_empty() {
                return Err(TlsError::Rustls(
                    "intermediate certificate DER contains trailing bytes".to_owned(),
                ));
            }
            if !icert.validity().is_valid_at(now_asn1) || !icert.is_ca() {
                return Err(TlsError::Rustls(
                    "intermediate certificate is expired or not a CA".to_owned(),
                ));
            }
            Ok(icert)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let parsed_roots: Vec<_> = ca_certs
        .iter()
        .map(|der| {
            let (rrem, rcert) = parse_x509_certificate(der.as_ref())
                .map_err(|e| TlsError::Rustls(format!("parse CA cert: {e}")))?;
            if !rrem.is_empty() {
                return Err(TlsError::Rustls(
                    "CA certificate DER contains trailing bytes".to_owned(),
                ));
            }
            Ok(rcert)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut current = &leaf;
    for _depth in 0..=parsed_intermediates.len() {
        if parsed_roots.iter().any(|root| {
            root.validity().is_valid_at(now_asn1)
                && root.is_ca()
                && current.issuer() == root.subject()
                && current.verify_signature(Some(root.public_key())).is_ok()
        }) {
            return Ok(());
        }
        let Some(next) = parsed_intermediates.iter().find(|inter| {
            current.issuer() == inter.subject()
                && current.verify_signature(Some(inter.public_key())).is_ok()
        }) else {
            break;
        };
        current = next;
    }
    Err(TlsError::Rustls(
        "server certificate chain does not verify to trusted CA bundle".to_owned(),
    ))
}

fn validate_server_leaf_eku(cert_der: &[u8]) -> Result<(), TlsError> {
    let (rem, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| TlsError::Rustls(format!("parse leaf cert: {e}")))?;
    if !rem.is_empty() {
        return Err(TlsError::Rustls(
            "server leaf certificate DER contains trailing bytes".to_owned(),
        ));
    }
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
        let read_key = |r: &ReloadableCertResolver| match &r.slot {
            CertResolverSlot::Standalone(lock) => Arc::clone(&*lock.read().unwrap()),
            CertResolverSlot::Shared(lock) => Arc::clone(&lock.read().unwrap().certified_key),
        };
        let before = read_key(&resolver);
        assert!(
            resolver
                .reload_pem(cert2.pem().as_bytes(), key1.serialize_pem().as_bytes())
                .is_err()
        );
        let after_bad = read_key(&resolver);
        assert!(Arc::ptr_eq(&before, &after_bad));

        // Valid reload swaps cleanly.
        resolver
            .reload_pem(cert2.pem().as_bytes(), key2.serialize_pem().as_bytes())
            .unwrap();
        let after_good = read_key(&resolver);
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

    #[test]
    fn rejects_trailing_der_expired_leaf_and_wrong_ca_including_spiffe_only_leaves() {
        let (ca1_key, ca1_params, ca1_cert) = make_ca("chain-ca-1");
        let issuer1 = Issuer::from_params(&ca1_params, &ca1_key);
        let (ca2_key, ca2_params, ca2_cert) = make_ca("chain-ca-2");
        let issuer2 = Issuer::from_params(&ca2_params, &ca2_key);

        // Trailing DER byte rejected by extract_spiffe_id and validate_server_leaf_eku (L5).
        let spiffe_cert = make_spiffe_cert(&["spiffe://ibitus.internal/role/operator/alice"]);
        let mut with_trailing = spiffe_cert.clone();
        with_trailing.push(0x00);
        assert!(extract_spiffe_id(&with_trailing).is_err());
        assert!(validate_server_leaf_eku(&with_trailing).is_err());

        // Wrong CA rejected on initial build and atomic reload (M1).
        let (srv1_cert, srv1_key) =
            make_server_cert(&issuer1, Some(ExtendedKeyUsagePurpose::ServerAuth));
        let (srv2_cert, srv2_key) =
            make_server_cert(&issuer2, Some(ExtendedKeyUsagePurpose::ServerAuth));
        assert!(
            build_mtls_server_config_reloadable(
                ca1_cert.pem().as_bytes(),
                srv2_cert.pem().as_bytes(),
                srv2_key.serialize_pem().as_bytes(),
                true,
            )
            .is_err()
        );
        let (_cfg, handles) = build_mtls_server_config_reloadable(
            ca1_cert.pem().as_bytes(),
            srv1_cert.pem().as_bytes(),
            srv1_key.serialize_pem().as_bytes(),
            true,
        )
        .unwrap();
        assert!(
            handles
                .reload_atomic(
                    ca1_cert.pem().as_bytes(),
                    srv2_cert.pem().as_bytes(),
                    srv2_key.serialize_pem().as_bytes(),
                )
                .is_err()
        );

        // Expired leaf rejected (M1).
        let exp_key = KeyPair::generate().unwrap();
        let mut exp_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        exp_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        exp_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        exp_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let exp_cert = exp_params.signed_by(&exp_key, &issuer1).unwrap();
        assert!(
            handles
                .reload_atomic(
                    ca1_cert.pem().as_bytes(),
                    exp_cert.pem().as_bytes(),
                    exp_key.serialize_pem().as_bytes(),
                )
                .is_err()
        );

        // SPIFFE-only URI SAN leaf chain verification: trusted CA succeeds, wrong CA fails (M1).
        let spiffe_key = KeyPair::generate().unwrap();
        let mut spiffe_params = CertificateParams::default();
        spiffe_params.subject_alt_names = vec![rcgen::SanType::URI(
            "spiffe://ibitus.internal/system/oquenad"
                .try_into()
                .unwrap(),
        )];
        spiffe_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let spiffe_leaf = spiffe_params.signed_by(&spiffe_key, &issuer1).unwrap();
        assert!(
            handles
                .reload_atomic(
                    ca1_cert.pem().as_bytes(),
                    spiffe_leaf.pem().as_bytes(),
                    spiffe_key.serialize_pem().as_bytes(),
                )
                .is_ok()
        );
        assert!(
            handles
                .reload_atomic(
                    ca2_cert.pem().as_bytes(),
                    spiffe_leaf.pem().as_bytes(),
                    spiffe_key.serialize_pem().as_bytes(),
                )
                .is_err()
        );

        // Server-cert-only rotation preserves ca_epoch; CA rotation increments it and auth rejects old peers.
        let epoch = handles.ca_epoch();
        assert_eq!(epoch.load(Ordering::SeqCst), 0);
        let peer_ok = PeerIdentity::from_mtls_handshake(
            SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
            u64::MAX,
            Arc::clone(&epoch),
        );
        let mut ext = tonic::Extensions::new();
        ext.insert(peer_ok);
        let eval = quatiara::policy::PolicyEvaluator::for_trust_domain("ibitus.internal").unwrap();
        let target = quatiara::policy::TargetResource::node("n1", "ibitus.internal");
        assert!(
            crate::auth::authorize_request(
                &eval,
                &ext,
                quatiara::policy::Action::NodeRead,
                &target
            )
            .is_ok()
        );
        // Same CA bundle -> epoch unchanged.
        handles
            .reload_atomic(
                ca1_cert.pem().as_bytes(),
                spiffe_leaf.pem().as_bytes(),
                spiffe_key.serialize_pem().as_bytes(),
            )
            .unwrap();
        assert_eq!(epoch.load(Ordering::SeqCst), 0);
        assert!(
            crate::auth::authorize_request(
                &eval,
                &ext,
                quatiara::policy::Action::NodeRead,
                &target
            )
            .is_ok()
        );
        // New CA bundle -> epoch increments, existing peer rejected Unauthenticated.
        let ca2_leaf_key = KeyPair::generate().unwrap();
        let mut ca2_leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        ca2_leaf_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let ca2_leaf = ca2_leaf_params
            .signed_by(&ca2_leaf_key, &Issuer::from_params(&ca2_params, &ca2_key))
            .unwrap();
        handles
            .reload_atomic(
                ca2_cert.pem().as_bytes(),
                ca2_leaf.pem().as_bytes(),
                ca2_leaf_key.serialize_pem().as_bytes(),
            )
            .unwrap();
        assert_eq!(epoch.load(Ordering::SeqCst), 1);
        assert_eq!(
            crate::auth::authorize_request(
                &eval,
                &ext,
                quatiara::policy::Action::NodeRead,
                &target
            )
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );
        // Expired peer cert rejected Unauthenticated.
        let expired_peer = PeerIdentity::from_mtls_handshake(
            SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
            1,
            Arc::clone(&epoch),
        );
        let mut exp_ext = tonic::Extensions::new();
        exp_ext.insert(expired_peer);
        assert_eq!(
            crate::auth::authorize_request(
                &eval,
                &exp_ext,
                quatiara::policy::Action::NodeRead,
                &target
            )
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );
    }
}
