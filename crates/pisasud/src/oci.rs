// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust OCI Distribution Spec v2 puller, bounded TLS 1.3 HTTP/1.1 client, and
//! Cosign/Sigstore signature verifier (`#15`).

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::CosignVerificationPolicy;
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::ota::{sha256_hex_lower, strip_sha256_prefix};
use crate::state::{StateError, atomic_write_bytes, validate_prefixed_digest};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const P256_SPKI_PREFIX: &[u8; 26] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ED25519_SPKI_PREFIX: &[u8; 12] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const FULCIO_OID_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const FULCIO_OID_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

/// Parsed OCI image reference (`oci://host[:port]/repo[:tag|@sha256:...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    /// Registry hostname or IP literal.
    pub host: String,
    /// Registry TCP port (`443` default for TLS, `80` for loopback HTTP).
    pub port: u16,
    /// Whether TLS 1.3 HTTPS is required.
    pub use_tls: bool,
    /// Repository path (e.g. `org/app`).
    pub repo: String,
    /// Tag or digest reference (defaults to `latest`).
    pub reference: String,
}

/// Cosign Simple Signing payload + signature + optional Fulcio certificate & Rekor entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignSignatureBundle {
    /// Raw Simple Signing JSON payload bytes.
    pub payload_json: Vec<u8>,
    /// Base64-encoded ASN.1 ECDSA-P256 or raw Ed25519 signature over `payload_json`.
    pub signature_b64: String,
    /// Optional Fulcio signing certificate PEM chain for keyless verification.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Optional Rekor transparency log bundle JSON string.
    #[serde(default)]
    pub rekor_bundle_json: Option<String>,
}

/// Result returned by [`pull_oci_distribution_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciPullResult {
    /// Verified manifest digest (`sha256:<hex>`).
    pub digest_sha256: String,
    /// Total bytes across manifest, config, and layers.
    pub total_bytes: u64,
    /// Whether Cosign verification succeeded.
    pub signature_verified: bool,
    /// Verified signer identity or static-key fingerprint label.
    pub verified_signer: String,
}

/// Bounded async HTTP/1.1 client supporting optional TLS 1.3 and mTLS client authentication.
#[derive(Clone)]
pub struct OciHttpClient {
    tls_config: Option<Arc<ClientConfig>>,
    timeout: Duration,
}

impl Default for OciHttpClient {
    fn default() -> Self {
        Self {
            tls_config: None,
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }
}

impl OciHttpClient {
    /// Constructs a client configured with explicit TLS CA bundle (and optional mTLS client identity).
    pub fn with_tls_pem(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> Result<Self, StateError> {
        let mut roots = rustls::RootCertStore::empty();
        for cert_res in CertificateDer::pem_slice_iter(ca_pem) {
            let der = cert_res.map_err(|e| StateError::Io(format!("parse CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| StateError::Io(format!("add CA root: {e}")))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| StateError::Io(format!("TLS protocol config: {e}")))?
            .with_root_certificates(roots);
        let cfg = match (client_cert_pem, client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| StateError::Io(format!("parse client cert PEM: {e}")))?;
                let key = PrivateKeyDer::from_pem_slice(key_pem)
                    .map_err(|e| StateError::Io(format!("parse client key PEM: {e}")))?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| StateError::Io(format!("configure mTLS client auth: {e}")))?
            }
            _ => builder.with_no_client_auth(),
        };
        Ok(Self {
            tls_config: Some(Arc::new(cfg)),
            timeout: DEFAULT_HTTP_TIMEOUT,
        })
    }

    /// Performs a bounded `GET` against an `http://` (loopback only) or `https://` URL.
    pub async fn get_url_bounded(
        &self,
        url: &str,
        max_bytes: u64,
        accept: &[&str],
    ) -> Result<Vec<u8>, StateError> {
        let (use_tls, host, port, path) = parse_http_url(url)?;
        if !use_tls && !is_loopback_host(&host) {
            return Err(StateError::PreconditionFailed(format!(
                "refusing plaintext HTTP to non-loopback host '{host}'"
            )));
        }
        self.get_parts(&host, port, use_tls, &path, max_bytes, accept)
            .await
    }

    /// Performs a bounded HTTP/1.1 `GET` request against `(host, port, path)`.
    pub async fn get_parts(
        &self,
        host: &str,
        port: u16,
        use_tls: bool,
        path: &str,
        max_bytes: u64,
        accept: &[&str],
    ) -> Result<Vec<u8>, StateError> {
        let addr = format!("{host}:{port}");
        let stream = tokio::time::timeout(self.timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| StateError::Io(format!("connect timeout to {addr}")))?
            .map_err(|e| StateError::Io(format!("connect {addr}: {e}")))?;

        let accept_hdr = if accept.is_empty() {
            "*/*".to_owned()
        } else {
            accept.join(", ")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: {accept_hdr}\r\nConnection: close\r\n\r\n"
        );

        if use_tls {
            let tls_cfg = self.tls_config.clone().ok_or_else(|| {
                StateError::PreconditionFailed(
                    "TLS CA bundle not configured for HTTPS registry pull".to_owned(),
                )
            })?;
            let server_name = ServerName::try_from(host.to_owned())
                .map_err(|_| StateError::InvalidIdentifier(format!("invalid TLS host '{host}'")))?;
            let connector = TlsConnector::from(tls_cfg);
            let mut tls_stream =
                tokio::time::timeout(self.timeout, connector.connect(server_name, stream))
                    .await
                    .map_err(|_| StateError::Io(format!("TLS handshake timeout to {addr}")))?
                    .map_err(|e| StateError::Io(format!("TLS handshake {addr}: {e}")))?;
            exchange_http1(&mut tls_stream, req.as_bytes(), max_bytes, self.timeout).await
        } else {
            let mut plain = stream;
            exchange_http1(&mut plain, req.as_bytes(), max_bytes, self.timeout).await
        }
    }
}

/// Parses an OCI image reference (`oci://...`, `https://...`, or `http://127.0.0.1:...`).
pub fn parse_oci_reference(image_ref: &str) -> Result<OciReference, StateError> {
    let trimmed = image_ref.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(StateError::InvalidIdentifier(image_ref.to_owned()));
    }
    let (use_tls, rest) = if let Some(s) = trimmed.strip_prefix("http://") {
        (false, s)
    } else if let Some(s) = trimmed.strip_prefix("https://") {
        (true, s)
    } else if let Some(s) = trimmed.strip_prefix("oci://") {
        (true, s)
    } else {
        (true, trimmed)
    };
    let (authority, repo_and_ref) = rest
        .split_once('/')
        .ok_or_else(|| StateError::InvalidIdentifier(format!("missing OCI repo: '{image_ref}'")))?;
    let (host, port) = parse_host_port(authority, if use_tls { 443 } else { 80 })?;
    if !use_tls && !is_loopback_host(&host) {
        return Err(StateError::PreconditionFailed(format!(
            "plaintext HTTP OCI registry '{host}' rejected (TLS required)"
        )));
    }
    let (repo, reference) = if let Some((r, digest)) = repo_and_ref.split_once('@') {
        (r, digest)
    } else if let Some((r, tag)) = repo_and_ref.rsplit_once(':') {
        (r, tag)
    } else {
        (repo_and_ref, "latest")
    };
    if repo.is_empty() || reference.is_empty() || repo.contains(' ') {
        return Err(StateError::InvalidIdentifier(image_ref.to_owned()));
    }
    Ok(OciReference {
        host,
        port,
        use_tls,
        repo: repo.to_owned(),
        reference: reference.to_owned(),
    })
}

/// Returns `true` when `image_ref` specifies an explicit remote registry host (`host:port` or FQDN).
#[must_use]
pub fn looks_like_remote_registry(image_ref: &str) -> bool {
    let trimmed = image_ref.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("oci://")
        && let Some((authority, _)) = rest.split_once('/')
    {
        return authority.contains('.') || authority.contains(':') || authority == "localhost";
    }
    false
}

/// Verifies a Cosign Simple Signing bundle against `policy` and `manifest_digest`.
pub fn verify_cosign_policy(
    manifest_digest: &str,
    bundle: &CosignSignatureBundle,
    policy: &CosignVerificationPolicy,
) -> Result<String, StateError> {
    let want_digest = format!(
        "sha256:{}",
        strip_sha256_prefix(manifest_digest).to_ascii_lowercase()
    );
    let payload: serde_json::Value = serde_json::from_slice(&bundle.payload_json)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Cosign payload JSON: {e}")))?;
    let got_type = payload
        .pointer("/critical/type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if got_type != "cosign container image signature" {
        return Err(StateError::PreconditionFailed(format!(
            "unexpected Cosign payload type '{got_type}'"
        )));
    }
    let got_digest = payload
        .pointer("/critical/image/docker-manifest-digest")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if got_digest != want_digest {
        return Err(StateError::PreconditionFailed(format!(
            "Cosign payload digest mismatch: expected {want_digest}, got {got_digest}"
        )));
    }

    let sig_bytes = STANDARD.decode(bundle.signature_b64.trim()).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Cosign signature b64: {e}"))
    })?;

    if policy.require_rekor_tlog {
        validate_rekor_bundle(bundle.rekor_bundle_json.as_deref())?;
    }

    if !policy.trusted_public_key_pem.is_empty() {
        let spki = decode_public_key_spki_der(&policy.trusted_public_key_pem)?;
        verify_spki_signature(&spki, &bundle.payload_json, &sig_bytes)?;
        let fp = sha256_hex_lower(&spki);
        return Ok(format!("key:sha256:{}", &fp[..16]));
    }

    let cert_pem = bundle.cert_pem.as_deref().ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Fulcio cert_pem or trusted_public_key_pem".to_owned(),
        )
    })?;
    verify_fulcio_keyless_cert(
        cert_pem.as_bytes(),
        &bundle.payload_json,
        &sig_bytes,
        policy,
    )
}

/// Pulls an OCI Distribution v2 manifest, verifies its SHA-256 digest and optional Cosign
/// signature, and persists config/layer blobs read-only (`0o444`) under `blobs_dir/sha256/`.
pub async fn pull_oci_distribution_v2(
    oci_ref: &OciReference,
    expected_digest_sha256: &str,
    cosign_policy: Option<&CosignVerificationPolicy>,
    blobs_dir: &Path,
    client: &OciHttpClient,
) -> Result<OciPullResult, StateError> {
    validate_prefixed_digest(expected_digest_sha256)?;
    let want_hex = strip_sha256_prefix(expected_digest_sha256).to_ascii_lowercase();
    let want_prefixed = format!("sha256:{want_hex}");

    let manifest_path = format!("/v2/{}/manifests/{}", oci_ref.repo, oci_ref.reference);
    let manifest_bytes = client
        .get_parts(
            &oci_ref.host,
            oci_ref.port,
            oci_ref.use_tls,
            &manifest_path,
            MAX_MANIFEST_BYTES,
            &[
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ],
        )
        .await?;

    let got_hex = sha256_hex_lower(&manifest_bytes);
    if got_hex != want_hex {
        return Err(StateError::InvalidDigest(format!(
            "OCI manifest digest mismatch: expected {want_prefixed}, got sha256:{got_hex}"
        )));
    }

    let (signature_verified, verified_signer) = if let Some(policy) = cosign_policy
        && policy.required
    {
        let sig_tag = format!("sha256-{want_hex}.sig");
        let sig_manifest_path = format!("/v2/{}/manifests/{sig_tag}", oci_ref.repo);
        let sig_manifest_raw = client
            .get_parts(
                &oci_ref.host,
                oci_ref.port,
                oci_ref.use_tls,
                &sig_manifest_path,
                MAX_MANIFEST_BYTES,
                &["application/vnd.oci.image.manifest.v1+json"],
            )
            .await?;
        let bundle = fetch_cosign_bundle(oci_ref, &sig_manifest_raw, client).await?;
        let signer = verify_cosign_policy(&want_prefixed, &bundle, policy)?;
        (true, signer)
    } else {
        (false, String::new())
    };

    let manifest_doc: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OCI manifest JSON: {e}")))?;
    let mut total_bytes = u64::try_from(manifest_bytes.len()).unwrap_or(0);
    let store_dir = blobs_dir.join("sha256");
    fs::create_dir_all(&store_dir).map_err(|e| StateError::Io(e.to_string()))?;
    persist_blob_readonly(&store_dir.join(&want_hex), &manifest_bytes)?;

    let mut blob_digests = Vec::new();
    if let Some(cfg_digest) = manifest_doc
        .pointer("/config/digest")
        .and_then(serde_json::Value::as_str)
    {
        blob_digests.push(cfg_digest.to_owned());
    }
    if let Some(layers) = manifest_doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
    {
        for layer in layers {
            if let Some(d) = layer.get("digest").and_then(serde_json::Value::as_str) {
                blob_digests.push(d.to_owned());
            }
        }
    }
    for bd in blob_digests {
        validate_prefixed_digest(&bd)?;
        let hex = strip_sha256_prefix(&bd).to_ascii_lowercase();
        let blob_path = format!("/v2/{}/blobs/sha256:{hex}", oci_ref.repo);
        let blob_bytes = client
            .get_parts(
                &oci_ref.host,
                oci_ref.port,
                oci_ref.use_tls,
                &blob_path,
                MAX_BLOB_BYTES,
                &[],
            )
            .await?;
        let blob_got = sha256_hex_lower(&blob_bytes);
        if blob_got != hex {
            return Err(StateError::InvalidDigest(format!(
                "OCI blob digest mismatch: expected sha256:{hex}, got sha256:{blob_got}"
            )));
        }
        persist_blob_readonly(&store_dir.join(&hex), &blob_bytes)?;
        total_bytes = total_bytes.saturating_add(u64::try_from(blob_bytes.len()).unwrap_or(0));
    }

    Ok(OciPullResult {
        digest_sha256: want_prefixed,
        total_bytes,
        signature_verified,
        verified_signer,
    })
}

async fn fetch_cosign_bundle(
    oci_ref: &OciReference,
    sig_manifest_raw: &[u8],
    client: &OciHttpClient,
) -> Result<CosignSignatureBundle, StateError> {
    let doc: serde_json::Value = serde_json::from_slice(sig_manifest_raw).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Cosign .sig manifest: {e}"))
    })?;
    let layer = doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Cosign .sig manifest has no layers".into())
        })?;
    let digest = layer
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| StateError::PreconditionFailed("Cosign .sig layer missing digest".into()))?;
    validate_prefixed_digest(digest)?;
    let hex = strip_sha256_prefix(digest).to_ascii_lowercase();
    let ann = layer
        .get("annotations")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Cosign .sig layer missing annotations".into())
        })?;
    let signature_b64 = ann
        .get("dev.cosignproject.cosign/signature")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "missing dev.cosignproject.cosign/signature annotation".to_owned(),
            )
        })?
        .to_owned();
    let cert_pem = ann
        .get("dev.sigstore.cosign/certificate")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let rekor_bundle_json = ann
        .get("dev.sigstore.cosign/bundle")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let payload_path = format!("/v2/{}/blobs/sha256:{hex}", oci_ref.repo);
    let payload_json = client
        .get_parts(
            &oci_ref.host,
            oci_ref.port,
            oci_ref.use_tls,
            &payload_path,
            MAX_MANIFEST_BYTES,
            &[],
        )
        .await?;
    if sha256_hex_lower(&payload_json) != hex {
        return Err(StateError::InvalidDigest(
            "Cosign payload blob digest mismatch".to_owned(),
        ));
    }
    Ok(CosignSignatureBundle {
        payload_json,
        signature_b64,
        cert_pem,
        rekor_bundle_json,
    })
}

fn validate_rekor_bundle(raw: Option<&str>) -> Result<(), StateError> {
    let text = raw.ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Rekor transparency log bundle".into(),
        )
    })?;
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor bundle JSON: {e}")))?;
    let has_set = val
        .get("SignedEntryTimestamp")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_log_id = val
        .pointer("/Payload/logID")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_set || !has_log_id {
        return Err(StateError::PreconditionFailed(
            "Rekor bundle missing SignedEntryTimestamp or Payload.logID".to_owned(),
        ));
    }
    Ok(())
}

fn verify_fulcio_keyless_cert(
    cert_pem: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
    policy: &CosignVerificationPolicy,
) -> Result<String, StateError> {
    let cert_der = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert_pem".to_owned()))?
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio cert PEM: {e}")))?;
    let (_, cert) = parse_x509_certificate(cert_der.as_ref())
        .map_err(|e| StateError::PreconditionFailed(format!("parse Fulcio X.509 cert: {e}")))?;
    if !cert.validity().is_valid() {
        return Err(StateError::PreconditionFailed(
            "Fulcio signing certificate expired or not yet valid".to_owned(),
        ));
    }
    let mut san_id = String::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::URI(uri) => {
                    san_id = (*uri).to_owned();
                    break;
                }
                GeneralName::RFC822Name(mail) => {
                    san_id = (*mail).to_owned();
                    break;
                }
                _ => {}
            }
        }
    }
    if !policy.certificate_identity_regexp.is_empty()
        && !matches_simple_pattern(&policy.certificate_identity_regexp, &san_id)
    {
        return Err(StateError::PreconditionFailed(format!(
            "Fulcio certificate identity '{san_id}' does not match policy"
        )));
    }
    if !policy.certificate_oidc_issuer.is_empty() {
        let mut issuer_matched = false;
        for ext in cert.extensions() {
            let oid_s = ext.oid.to_id_string();
            if (oid_s == FULCIO_OID_ISSUER_V1 || oid_s == FULCIO_OID_ISSUER_V2)
                && let Ok(text) = std::str::from_utf8(ext.value)
                && text.contains(&policy.certificate_oidc_issuer)
            {
                issuer_matched = true;
                break;
            }
        }
        if !issuer_matched {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate OIDC issuer extension mismatch".to_owned(),
            ));
        }
    }
    verify_spki_signature(cert.public_key().raw, payload, sig_bytes)?;
    Ok(if san_id.is_empty() {
        "fulcio:verified".to_owned()
    } else {
        san_id
    })
}

fn verify_spki_signature(spki_der: &[u8], payload: &[u8], sig: &[u8]) -> Result<(), StateError> {
    if spki_der.len() == P256_SPKI_PREFIX.len() + 65
        && spki_der.get(..P256_SPKI_PREFIX.len()) == Some(P256_SPKI_PREFIX.as_slice())
    {
        let point = spki_der
            .get(P256_SPKI_PREFIX.len()..)
            .ok_or_else(|| StateError::PreconditionFailed("missing P-256 point".to_owned()))?;
        return UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(payload, sig)
            .map_err(|_| {
                StateError::PreconditionFailed("Cosign ECDSA-P256 signature invalid".to_owned())
            });
    }
    if spki_der.len() == ED25519_SPKI_PREFIX.len() + 32
        && spki_der.get(..ED25519_SPKI_PREFIX.len()) == Some(ED25519_SPKI_PREFIX.as_slice())
    {
        let raw_pub = spki_der
            .get(ED25519_SPKI_PREFIX.len()..)
            .ok_or_else(|| StateError::PreconditionFailed("missing Ed25519 key".to_owned()))?;
        return UnparsedPublicKey::new(&ED25519, raw_pub)
            .verify(payload, sig)
            .map_err(|_| {
                StateError::PreconditionFailed("Cosign Ed25519 signature invalid".to_owned())
            });
    }
    Err(StateError::PreconditionFailed(
        "unsupported Cosign public key algorithm (expected EC P-256 or Ed25519 SPKI)".to_owned(),
    ))
}

fn decode_public_key_spki_der(pem: &[u8]) -> Result<Vec<u8>, StateError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| StateError::PreconditionFailed("Cosign pubkey PEM not UTF-8".to_owned()))?;
    let mut in_block = false;
    let mut body = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t == "-----BEGIN PUBLIC KEY-----" {
            in_block = true;
        } else if t == "-----END PUBLIC KEY-----" {
            break;
        } else if in_block {
            body.push_str(t);
        }
    }
    if body.is_empty() {
        return Err(StateError::PreconditionFailed(
            "invalid Cosign BEGIN PUBLIC KEY PEM".to_owned(),
        ));
    }
    STANDARD
        .decode(body.as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Cosign PEM base64: {e}")))
}

fn matches_simple_pattern(pattern: &str, value: &str) -> bool {
    let stripped = pattern.strip_prefix('^').unwrap_or(pattern);
    let stripped = stripped.strip_suffix('$').unwrap_or(stripped);
    if let Some((prefix, suffix)) = stripped.split_once(".*") {
        return value.starts_with(prefix) && value.ends_with(suffix);
    }
    stripped == value
}

fn persist_blob_readonly(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    use std::os::unix::fs::PermissionsExt;
    atomic_write_bytes(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
        .map_err(|e| StateError::Io(e.to_string()))
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), StateError> {
    let (use_tls, rest) = if let Some(s) = url.strip_prefix("https://") {
        (true, s)
    } else if let Some(s) = url.strip_prefix("http://") {
        (false, s)
    } else {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid URL '{url}'"
        )));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = parse_host_port(authority, if use_tls { 443 } else { 80 })?;
    Ok((use_tls, host, port, path))
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), StateError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| StateError::InvalidIdentifier(authority.to_owned()))?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| StateError::InvalidIdentifier(authority.to_owned()))?
        } else {
            default_port
        };
        return Ok((ip.to_owned(), port));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| StateError::InvalidIdentifier(authority.to_owned()))?;
        return Ok((h.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
    max_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, StateError> {
    tokio::time::timeout(timeout, async {
        stream
            .write_all(req)
            .await
            .map_err(|e| StateError::Io(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| StateError::Io(e.to_string()))?;

        let mut buf = Vec::with_capacity(4_096);
        let max_total =
            max_bytes.saturating_add(u64::try_from(MAX_HTTP_HEADER_BYTES).unwrap_or(16_384));
        let mut chunk = [0u8; 4_096];
        let header_end = loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| StateError::Io(e.to_string()))?;
            if n == 0 {
                return Err(StateError::Io(
                    "unexpected EOF before HTTP headers".to_owned(),
                ));
            }
            if let Some(s) = chunk.get(..n) {
                buf.extend_from_slice(s);
            }
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err(StateError::PreconditionFailed(
                    "HTTP response headers exceeded 16 KiB".to_owned(),
                ));
            }
        };

        let header_bytes = buf
            .get(..header_end)
            .ok_or_else(|| StateError::Io("HTTP header slice error".to_owned()))?;
        let header_str = std::str::from_utf8(header_bytes)
            .map_err(|_| StateError::Io("non-UTF8 HTTP response headers".to_owned()))?;
        let (status_code, headers) = parse_http_headers(header_str)?;
        if status_code != 200 {
            return Err(StateError::PreconditionFailed(format!(
                "HTTP registry returned status {status_code}"
            )));
        }

        let mut body_raw = buf.split_off(header_end.saturating_add(4));
        while u64::try_from(body_raw.len()).unwrap_or(u64::MAX) <= max_total {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| StateError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            if let Some(s) = chunk.get(..n) {
                body_raw.extend_from_slice(s);
            }
            if u64::try_from(body_raw.len()).unwrap_or(u64::MAX) > max_bytes.saturating_add(65_536)
            {
                return Err(StateError::PreconditionFailed(
                    "HTTP response body exceeded size cap".to_owned(),
                ));
            }
        }

        let body = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked_body(&body_raw, max_bytes)?
        } else {
            if u64::try_from(body_raw.len()).unwrap_or(u64::MAX) > max_bytes {
                return Err(StateError::PreconditionFailed(
                    "HTTP response body exceeded max_bytes".to_owned(),
                ));
            }
            body_raw
        };
        Ok(body)
    })
    .await
    .map_err(|_| StateError::Io("HTTP exchange timed out".to_owned()))?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_headers(raw: &str) -> Result<(u16, BTreeMap<String, String>), StateError> {
    let mut lines = raw.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| StateError::Io("missing HTTP status line".to_owned()))?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| StateError::Io(format!("malformed HTTP status line '{status_line}'")))?;
    let mut map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((code, map))
}

fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, StateError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = raw
            .get(pos..)
            .ok_or_else(|| StateError::Io("truncated chunked body".to_owned()))?;
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| StateError::Io("missing chunk size CRLF".to_owned()))?;
        let size_line = std::str::from_utf8(rest.get(..crlf).unwrap_or(&[]))
            .map_err(|_| StateError::Io("invalid chunk size UTF-8".to_owned()))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| StateError::Io(format!("invalid chunk size '{hex}'")))?;
        pos = pos.saturating_add(crlf).saturating_add(2);
        if size == 0 {
            break;
        }
        let end = pos.saturating_add(size);
        let chunk = raw
            .get(pos..end)
            .ok_or_else(|| StateError::Io("truncated chunk payload".to_owned()))?;
        if u64::try_from(out.len().saturating_add(chunk.len())).unwrap_or(u64::MAX) > max_bytes {
            return Err(StateError::PreconditionFailed(
                "chunked body exceeded max_bytes".to_owned(),
            ));
        }
        out.extend_from_slice(chunk);
        pos = end.saturating_add(2);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rcgen::SigningKey as _;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn pulls_verified_cosign_oci_v2_image_from_loopback_and_rejects_unsigned() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pub_pem = kp.public_key_pem();
        let cfg_bytes = br#"{"architecture":"amd64"}"#.to_vec();
        let layer_bytes = b"layer-tar-payload".to_vec();
        let cfg_hex = sha256_hex_lower(&cfg_bytes);
        let layer_hex = sha256_hex_lower(&layer_bytes);

        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{cfg_hex}"), "size": cfg_bytes.len() },
            "layers": [{ "digest": format!("sha256:{layer_hex}"), "size": layer_bytes.len() }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_hex = sha256_hex_lower(&manifest_bytes);
        let manifest_digest = format!("sha256:{manifest_hex}");

        let simple_signing = serde_json::to_vec(&serde_json::json!({
            "critical": {
                "identity": { "docker-reference": "127.0.0.1/org/app" },
                "image": { "docker-manifest-digest": manifest_digest },
                "type": "cosign container image signature"
            }
        }))
        .unwrap();
        let sig_bytes = kp.sign(&simple_signing).unwrap();
        let ss_hex = sha256_hex_lower(&simple_signing);

        let sig_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": [{
                "digest": format!("sha256:{ss_hex}"),
                "size": simple_signing.len(),
                "annotations": {
                    "dev.cosignproject.cosign/signature": STANDARD.encode(&sig_bytes)
                }
            }]
        }))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let m_bytes = manifest_bytes.clone();
        let c_bytes = cfg_bytes.clone();
        let l_bytes = layer_bytes.clone();
        let sm_bytes = sig_manifest.clone();
        let ss_bytes = simple_signing.clone();
        let l_hex = layer_hex.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let first = String::from_utf8_lossy(&req_buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let (code, body) = if path == "/v2/org/app/manifests/v1" {
                    (200, m_bytes.as_slice())
                } else if path == format!("/v2/org/app/manifests/sha256-{manifest_hex}.sig") {
                    (200, sm_bytes.as_slice())
                } else if path == format!("/v2/org/app/blobs/sha256:{cfg_hex}") {
                    (200, c_bytes.as_slice())
                } else if path == format!("/v2/org/app/blobs/sha256:{l_hex}") {
                    (200, l_bytes.as_slice())
                } else if path == format!("/v2/org/app/blobs/sha256:{ss_hex}") {
                    (200, ss_bytes.as_slice())
                } else {
                    (404, b"not found".as_slice())
                };
                let hdr = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let dir = tempdir().unwrap();
        let oci_ref = parse_oci_reference(&format!("http://{addr}/org/app:v1")).unwrap();
        let policy = CosignVerificationPolicy {
            required: true,
            trusted_public_key_pem: pub_pem.into_bytes(),
            ..CosignVerificationPolicy::default()
        };
        let res = pull_oci_distribution_v2(
            &oci_ref,
            &manifest_digest,
            Some(&policy),
            dir.path(),
            &OciHttpClient::default(),
        )
        .await
        .unwrap();
        assert!(res.signature_verified);
        assert!(res.verified_signer.starts_with("key:sha256:"));
        let layer_blob = dir.path().join("sha256").join(&layer_hex);
        assert_eq!(
            fs::metadata(&layer_blob).unwrap().permissions().mode() & 0o777,
            0o444
        );

        // Wrong key rejects pull fail-closed.
        let other_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let bad_policy = CosignVerificationPolicy {
            required: true,
            trusted_public_key_pem: other_kp.public_key_pem().into_bytes(),
            ..CosignVerificationPolicy::default()
        };
        assert!(
            pull_oci_distribution_v2(
                &oci_ref,
                &manifest_digest,
                Some(&bad_policy),
                dir.path(),
                &OciHttpClient::default(),
            )
            .await
            .is_err()
        );

        // Plaintext HTTP for non-loopback registry is rejected.
        assert!(parse_oci_reference("http://registry.example.com/org/app:1").is_err());
        assert!(looks_like_remote_registry("oci://ghcr.io/fike/app:1"));
        assert!(!looks_like_remote_registry("oci://local/test:1"));
        srv.abort();
    }

    #[test]
    fn verifies_chunked_patterns_rekor_tls_client_and_fulcio_keyless_cert() {
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", 32).unwrap(),
            b"hello world"
        );
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert!(decode_chunked_body(b"zz\r\n", 16).is_err());

        assert!(matches_simple_pattern(
            "^https://github.com/fike/.*$",
            "https://github.com/fike/ibitus-os"
        ));
        assert!(matches_simple_pattern("^exact", "exact"));
        assert!(!matches_simple_pattern("^exact", "exact-extra"));

        let good_rekor = r#"{"SignedEntryTimestamp":"abc","Payload":{"logID":"deadbeef"}}"#;
        assert!(validate_rekor_bundle(Some(good_rekor)).is_ok());
        assert!(validate_rekor_bundle(None).is_err());
        assert!(validate_rekor_bundle(Some(r#"{"Payload":{}}"#)).is_err());

        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names.push(rcgen::SanType::URI(
            "https://github.com/fike/ibitus-os/.github/workflows/release.yml"
                .try_into()
                .unwrap(),
        ));
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                b"https://token.actions.githubusercontent.com".to_vec(),
            ));
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = cert.pem();
        assert!(OciHttpClient::with_tls_pem(cert_pem.as_bytes(), None, None).is_ok());
        assert!(
            OciHttpClient::with_tls_pem(
                cert_pem.as_bytes(),
                Some(cert_pem.as_bytes()),
                Some(kp.serialize_pem().as_bytes())
            )
            .is_ok()
        );

        let payload = b"fulcio-payload";
        let sig = kp.sign(payload).unwrap();
        let policy = CosignVerificationPolicy {
            required: true,
            certificate_identity_regexp: "^https://github.com/fike/.*$".to_owned(),
            certificate_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            trusted_public_key_pem: Vec::new(),
            require_rekor_tlog: true,
        };
        let signer =
            verify_fulcio_keyless_cert(cert_pem.as_bytes(), payload, &sig, &policy).unwrap();
        assert!(signer.starts_with("https://github.com/fike/ibitus-os/"));

        let bad_id_policy = CosignVerificationPolicy {
            certificate_identity_regexp: "^https://evil.example/.*$".to_owned(),
            ..policy.clone()
        };
        assert!(
            verify_fulcio_keyless_cert(cert_pem.as_bytes(), payload, &sig, &bad_id_policy).is_err()
        );

        let bad_issuer_policy = CosignVerificationPolicy {
            certificate_oidc_issuer: "https://wrong-issuer.example".to_owned(),
            ..policy
        };
        assert!(
            verify_fulcio_keyless_cert(cert_pem.as_bytes(), payload, &sig, &bad_issuer_policy)
                .is_err()
        );

        assert!(parse_http_url("ftp://example.com/a").is_err());
        assert!(decode_public_key_spki_der(b"not-a-pem").is_err());
    }
}
