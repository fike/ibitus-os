// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust OCI Distribution Spec v2 puller, bounded TLS 1.3 HTTP/1.1 client, and
//! Cosign/Sigstore signature verifier (`#15`, `#85`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::CosignVerificationPolicy;
use rustix::fs::{Mode, OFlags, fchmod, fsync, open};
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use ulid::Ulid;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::ota::{sha256_hex_lower, strip_sha256_prefix};
use crate::state::{StateError, validate_prefixed_digest};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 1_024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MANIFEST_LAYERS: usize = 64;
const MAX_REKOR_BUNDLE_BYTES: usize = 256 * 1024;
const MAX_REKOR_BODY_BYTES: usize = 64 * 1024;
const MAX_FULCIO_CHAIN_CERTS: usize = 8;
const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_HTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(1_800);
const FILE_STREAM_CHANNEL_CAPACITY: usize = 8;
const P256_SPKI_PREFIX: &[u8; 26] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ED25519_SPKI_PREFIX: &[u8; 12] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const FULCIO_OID_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const FULCIO_OID_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

/// Daemon-pinned Fulcio root CA bundle, Rekor log public keys, and minimum Cosign policy.
#[derive(Debug, Clone, Default)]
pub struct CosignTrustConfig {
    /// PEM-encoded pinned Fulcio root CA certificate(s) for keyless verification.
    pub fulcio_ca_pem: Vec<u8>,
    /// PEM-encoded pinned Rekor transparency log SPKI public key(s).
    pub rekor_pubkeys_pem: Vec<Vec<u8>>,
    /// Optional minimum Cosign policy enforced by `pisasud` that callers cannot weaken.
    pub min_policy: Option<CosignVerificationPolicy>,
}

/// Resolves the effective Cosign policy combining daemon minimum enforcement with the caller request.
///
/// Fails closed if the daemon enforces `required = true` and the caller omits `cosign_policy`,
/// attempts to disable verification or Rekor logging, or alters pinned keys/issuer/identity.
pub fn resolve_effective_cosign_policy(
    daemon_min: Option<&CosignVerificationPolicy>,
    requested: Option<&CosignVerificationPolicy>,
) -> Result<Option<CosignVerificationPolicy>, StateError> {
    if let Some(min) = daemon_min
        && min.required
    {
        let req = requested.ok_or_else(|| {
            StateError::PreconditionFailed(
                "daemon requires Cosign verification policy (caller omitted cosign_policy)"
                    .to_owned(),
            )
        })?;
        if !req.required {
            return Err(StateError::PreconditionFailed(
                "caller cannot disable daemon-required Cosign verification".to_owned(),
            ));
        }
        if min.require_rekor_tlog && !req.require_rekor_tlog {
            return Err(StateError::PreconditionFailed(
                "caller cannot disable daemon-required Rekor transparency log verification"
                    .to_owned(),
            ));
        }
        if !min.trusted_public_key_pem.is_empty() {
            if req.trusted_public_key_pem != min.trusted_public_key_pem {
                return Err(StateError::PreconditionFailed(
                    "caller trusted_public_key_pem does not match daemon-pinned Cosign key"
                        .to_owned(),
                ));
            }
        } else if !req.trusted_public_key_pem.is_empty() {
            return Err(StateError::PreconditionFailed(
                "caller cannot supply trusted_public_key_pem when daemon enforces keyless Cosign verification"
                    .to_owned(),
            ));
        }
        if !min.certificate_oidc_issuer.is_empty()
            && req.certificate_oidc_issuer != min.certificate_oidc_issuer
        {
            return Err(StateError::PreconditionFailed(
                "caller certificate_oidc_issuer does not match daemon-pinned issuer".to_owned(),
            ));
        }
        if !min.certificate_identity_regexp.is_empty()
            && req.certificate_identity_regexp != min.certificate_identity_regexp
        {
            return Err(StateError::PreconditionFailed(
                "caller certificate_identity_regexp does not match daemon-pinned pattern"
                    .to_owned(),
            ));
        }
        return Ok(Some(req.clone()));
    }
    Ok(requested.cloned())
}

/// Parsed OCI image reference (`oci://host[:port]/repo[:tag|@sha256:...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    /// Registry hostname or IP literal (IPv6 without brackets).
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

/// Bounded async HTTP/1.1 client supporting strict TLS 1.3 (and optional mTLS client auth).
#[derive(Clone)]
pub struct OciHttpClient {
    tls_config: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
    idle_timeout: Duration,
    total_timeout: Duration,
}

impl Default for OciHttpClient {
    fn default() -> Self {
        Self {
            tls_config: None,
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_HTTP_IDLE_TIMEOUT,
            total_timeout: DEFAULT_HTTP_TOTAL_TIMEOUT,
        }
    }
}

impl OciHttpClient {
    /// Overrides connect, per-read/write idle, and overall transfer timeout ceilings.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        idle_timeout: Duration,
        total_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.idle_timeout = idle_timeout;
        self.total_timeout = total_timeout;
        self
    }
    /// Constructs a client enforcing TLS 1.3 only with an explicit CA bundle (and optional mTLS).
    pub fn with_tls_pem(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> Result<Self, StateError> {
        let mut roots = rustls::RootCertStore::empty();
        let mut added = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(ca_pem) {
            let der = cert_res.map_err(|e| StateError::Io(format!("parse CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| StateError::Io(format!("add CA root: {e}")))?;
            added = added.saturating_add(1);
        }
        if added == 0 {
            return Err(StateError::PreconditionFailed(
                "TLS CA bundle contained no valid certificates".to_owned(),
            ));
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| StateError::Io(format!("TLS 1.3 protocol config: {e}")))?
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
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(StateError::PreconditionFailed(
                    "mTLS requires both client certificate and client key".to_owned(),
                ));
            }
        };
        Ok(Self {
            tls_config: Some(Arc::new(cfg)),
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_HTTP_IDLE_TIMEOUT,
            total_timeout: DEFAULT_HTTP_TOTAL_TIMEOUT,
        })
    }

    /// Performs a bounded `GET` against an `https://` or numeric-loopback `http://` URL.
    pub async fn get_url_bounded(
        &self,
        url: &str,
        max_bytes: u64,
        accept: &[&str],
    ) -> Result<Vec<u8>, StateError> {
        let mut out = Vec::new();
        self.get_url_to_writer(url, max_bytes, accept, &mut out)
            .await?;
        Ok(out)
    }

    /// Streams a bounded `GET` response for an `https://` or numeric-loopback `http://` URL
    /// directly into `writer`.
    pub async fn get_url_to_writer<W: Write>(
        &self,
        url: &str,
        max_bytes: u64,
        accept: &[&str],
        writer: &mut W,
    ) -> Result<u64, StateError> {
        let (use_tls, host, port, path) = parse_http_url(url)?;
        if !use_tls && !is_loopback_host(&host) {
            return Err(StateError::PreconditionFailed(format!(
                "refusing plaintext HTTP to non-loopback host '{host}'"
            )));
        }
        self.get_parts_to_writer(
            &HttpGetTarget {
                host: &host,
                port,
                use_tls,
                path: &path,
                max_bytes,
                accept,
            },
            writer,
        )
        .await
    }

    /// Performs a bounded HTTP/1.1 `GET` request against `(host, port, path)` returning bytes.
    pub async fn get_parts(
        &self,
        host: &str,
        port: u16,
        use_tls: bool,
        path: &str,
        max_bytes: u64,
        accept: &[&str],
    ) -> Result<Vec<u8>, StateError> {
        let mut out = Vec::new();
        self.get_parts_to_writer(
            &HttpGetTarget {
                host,
                port,
                use_tls,
                path,
                max_bytes,
                accept,
            },
            &mut out,
        )
        .await?;
        Ok(out)
    }

    /// Streams a bounded `GET` response for an `https://` or numeric-loopback `http://` URL
    /// directly into a newly created `0o600` file via a bounded `mpsc` + `spawn_blocking` writer,
    /// returning `(bytes_written, lowercase_sha256_hex)`. Removes `dst_path` on any error.
    pub async fn get_url_to_hashed_file(
        &self,
        url: &str,
        max_bytes: u64,
        accept: &[&str],
        dst_path: &Path,
    ) -> Result<(u64, String), StateError> {
        let (use_tls, host, port, path) = parse_http_url(url)?;
        if !use_tls && !is_loopback_host(&host) {
            return Err(StateError::PreconditionFailed(format!(
                "refusing plaintext HTTP to non-loopback host '{host}'"
            )));
        }
        let target = HttpGetTarget {
            host: &host,
            port,
            use_tls,
            path: &path,
            max_bytes,
            accept,
        };
        let dst_owned = dst_path.to_path_buf();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(FILE_STREAM_CHANNEL_CAPACITY);
        let writer_task =
            tokio::task::spawn_blocking(move || -> Result<(u64, String), StateError> {
                let fd = open(
                    &dst_owned,
                    OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::WRONLY
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|e| {
                    StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
                })?;
                let mut file = File::from(fd);
                let mut ctx = digest::Context::new(&digest::SHA256);
                let mut written = 0u64;
                while let Some(chunk) = rx.blocking_recv() {
                    if let Err(err) = file.write_all(&chunk) {
                        drop(file);
                        let _ = fs::remove_file(&dst_owned);
                        return Err(StateError::Io(err.to_string()));
                    }
                    ctx.update(&chunk);
                    written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
                }
                if let Err(err) = file.sync_all() {
                    drop(file);
                    let _ = fs::remove_file(&dst_owned);
                    return Err(StateError::Io(err.to_string()));
                }
                Ok((written, encode_hex_lower(ctx.finish().as_ref())))
            });

        let fetch_res = self.get_parts_to_channel(&target, &tx).await;
        drop(tx);
        let writer_res = writer_task
            .await
            .map_err(|e| StateError::Io(e.to_string()))?;
        // Prefer the writer's underlying disk/I/O error over a generic closed-channel error.
        let out = match writer_res {
            Ok(val) => val,
            Err(err) => {
                let _ = fs::remove_file(dst_path);
                return Err(err);
            }
        };
        if let Err(err) = fetch_res {
            let _ = fs::remove_file(dst_path);
            return Err(err);
        }
        Ok(out)
    }

    async fn get_parts_to_channel(
        &self,
        target: &HttpGetTarget<'_>,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Result<u64, StateError> {
        let mut sink = ChunkSink::<std::io::Sink>::Channel(tx);
        self.get_parts_to_sink(target, &mut sink).await
    }

    /// Streams a bounded HTTP/1.1 `GET` response directly into `writer`.
    pub async fn get_parts_to_writer<W: Write>(
        &self,
        target: &HttpGetTarget<'_>,
        writer: &mut W,
    ) -> Result<u64, StateError> {
        let mut sink = ChunkSink::Writer(writer);
        self.get_parts_to_sink(target, &mut sink).await
    }

    async fn get_parts_to_sink<W: Write>(
        &self,
        target: &HttpGetTarget<'_>,
        sink: &mut ChunkSink<'_, W>,
    ) -> Result<u64, StateError> {
        validate_request_components(
            target.host,
            target.port,
            target.use_tls,
            target.path,
            target.accept,
        )?;
        let addr = format_host_port(target.host, target.port);
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| StateError::Io(format!("connect timeout to {addr}")))?
            .map_err(|e| StateError::Io(format!("connect {addr}: {e}")))?;

        let accept_hdr = if target.accept.is_empty() {
            "*/*".to_owned()
        } else {
            target.accept.join(", ")
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {addr}\r\nAccept: {accept_hdr}\r\nConnection: close\r\n\r\n",
            target.path
        );

        if target.use_tls {
            let tls_cfg = self.tls_config.clone().ok_or_else(|| {
                StateError::PreconditionFailed(
                    "TLS CA bundle not configured for HTTPS registry pull".to_owned(),
                )
            })?;
            let server_name = ServerName::try_from(target.host.to_owned()).map_err(|_| {
                StateError::InvalidIdentifier(format!("invalid TLS host '{}'", target.host))
            })?;
            let connector = TlsConnector::from(tls_cfg);
            let mut tls_stream =
                tokio::time::timeout(self.connect_timeout, connector.connect(server_name, stream))
                    .await
                    .map_err(|_| StateError::Io(format!("TLS handshake timeout to {addr}")))?
                    .map_err(|e| StateError::Io(format!("TLS handshake {addr}: {e}")))?;
            exchange_http1_to_sink(
                &mut tls_stream,
                req.as_bytes(),
                target.max_bytes,
                self.idle_timeout,
                self.total_timeout,
                sink,
            )
            .await
        } else {
            let mut plain = stream;
            exchange_http1_to_sink(
                &mut plain,
                req.as_bytes(),
                target.max_bytes,
                self.idle_timeout,
                self.total_timeout,
                sink,
            )
            .await
        }
    }
}

/// Target parameters for streaming HTTP/1.1 `GET` requests.
pub struct HttpGetTarget<'a> {
    /// Registry hostname or IPv6/IPv4 literal (IPv6 without brackets).
    pub host: &'a str,
    /// Registry TCP port (must be non-zero).
    pub port: u16,
    /// Whether TLS 1.3 HTTPS is required.
    pub use_tls: bool,
    /// Absolute request path starting with `/`.
    pub path: &'a str,
    /// Hard upper bound on decoded response body bytes.
    pub max_bytes: u64,
    /// HTTP `Accept` header media types.
    pub accept: &'a [&'a str],
}

/// Parses an OCI image reference (`oci://...`, `https://...`, or numeric loopback `http://...`).
pub fn parse_oci_reference(image_ref: &str) -> Result<OciReference, StateError> {
    let trimmed = image_ref.trim();
    if trimmed.is_empty()
        || has_control_or_whitespace(trimmed)
        || trimmed.contains('#')
        || trimmed.contains("..")
    {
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
    let (repo, reference, is_digest) = if let Some((r, digest)) = repo_and_ref.split_once('@') {
        (r, digest, true)
    } else if let Some((r, tag)) = repo_and_ref.rsplit_once(':') {
        (r, tag, false)
    } else {
        (repo_and_ref, "latest", false)
    };
    if !is_valid_oci_repo(repo) {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid OCI repository '{repo}'"
        )));
    }
    if is_digest {
        validate_prefixed_digest(reference)?;
    } else if !is_valid_oci_tag(reference) {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid OCI tag '{reference}'"
        )));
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

/// Verifies a Cosign Simple Signing bundle against `policy`, `manifest_digest`, and `trust`.
pub fn verify_cosign_policy(
    manifest_digest: &str,
    bundle: &CosignSignatureBundle,
    policy: &CosignVerificationPolicy,
    trust: &CosignTrustConfig,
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

    if !policy.trusted_public_key_pem.is_empty() {
        let spki = decode_public_key_spki_der(&policy.trusted_public_key_pem)?;
        verify_spki_signature(&spki, &bundle.payload_json, &sig_bytes)?;
        if policy.require_rekor_tlog {
            let _ = validate_rekor_bundle(
                bundle.rekor_bundle_json.as_deref(),
                &trust.rekor_pubkeys_pem,
                &bundle.payload_json,
                &sig_bytes,
                &spki,
                None,
            )?;
        }
        let fp = sha256_hex_lower(&spki);
        return Ok(format!("key:sha256:{}", &fp[..16]));
    }

    let cert_pem = bundle.cert_pem.as_deref().ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Fulcio cert_pem or trusted_public_key_pem".to_owned(),
        )
    })?;
    let leaf_der = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert_pem".to_owned()))?
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio cert PEM: {e}")))?;
    let (_, leaf_cert) = parse_x509_certificate(leaf_der.as_ref())
        .map_err(|e| StateError::PreconditionFailed(format!("parse Fulcio leaf cert: {e}")))?;
    let check_time_secs = if policy.require_rekor_tlog {
        validate_rekor_bundle(
            bundle.rekor_bundle_json.as_deref(),
            &trust.rekor_pubkeys_pem,
            &bundle.payload_json,
            &sig_bytes,
            leaf_cert.public_key().raw,
            Some(leaf_der.as_ref()),
        )?
    } else {
        now_unix_secs()
    };

    verify_fulcio_keyless_cert_at(
        cert_pem.as_bytes(),
        &bundle.payload_json,
        &sig_bytes,
        policy,
        &trust.fulcio_ca_pem,
        check_time_secs,
    )
}

/// Pulls an OCI Distribution v2 manifest, verifies its SHA-256 digest and optional Cosign
/// signature, and streams config/layer blobs directly to read-only (`0o444`) files under
/// `blobs_dir/sha256/` (`fchmod` before `rename` + parent `fsync`).
pub async fn pull_oci_distribution_v2(
    oci_ref: &OciReference,
    expected_digest_sha256: &str,
    cosign_policy: Option<&CosignVerificationPolicy>,
    trust: &CosignTrustConfig,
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
        let signer = verify_cosign_policy(&want_prefixed, &bundle, policy, trust)?;
        (true, signer)
    } else {
        (false, String::new())
    };

    let manifest_doc: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OCI manifest JSON: {e}")))?;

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
        if layers.len() > MAX_MANIFEST_LAYERS {
            return Err(StateError::PreconditionFailed(format!(
                "OCI manifest exceeds {MAX_MANIFEST_LAYERS} layer cap ({})",
                layers.len()
            )));
        }
        for layer in layers {
            if let Some(d) = layer.get("digest").and_then(serde_json::Value::as_str) {
                blob_digests.push(d.to_owned());
            }
        }
    }

    let mut total_bytes = u64::try_from(manifest_bytes.len()).unwrap_or(0);
    let store_dir = blobs_dir.join("sha256");
    let store_dir_init = store_dir.clone();
    let manifest_hex_init = want_hex.clone();
    let manifest_bytes_init = manifest_bytes.clone();
    tokio::task::spawn_blocking(move || -> Result<(), StateError> {
        fs::create_dir_all(&store_dir_init).map_err(|e| StateError::Io(e.to_string()))?;
        persist_blob_readonly(
            &store_dir_init.join(&manifest_hex_init),
            &manifest_bytes_init,
        )
    })
    .await
    .map_err(|e| StateError::Io(e.to_string()))??;

    for bd in blob_digests {
        validate_prefixed_digest(&bd)?;
        let hex = strip_sha256_prefix(&bd).to_ascii_lowercase();
        let blob_path = format!("/v2/{}/blobs/sha256:{hex}", oci_ref.repo);
        let written = stream_blob_readonly(
            client,
            oci_ref,
            &blob_path,
            &store_dir,
            &hex,
            MAX_BLOB_BYTES,
        )
        .await?;
        total_bytes = total_bytes.saturating_add(written);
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
    let layers = doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Cosign .sig manifest has no layers".into())
        })?;
    if layers.len() > MAX_MANIFEST_LAYERS {
        return Err(StateError::PreconditionFailed(format!(
            "Cosign .sig manifest exceeds {MAX_MANIFEST_LAYERS} layer cap"
        )));
    }
    let layer = layers.first().ok_or_else(|| {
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

fn validate_rekor_bundle(
    raw: Option<&str>,
    rekor_pubkeys_pem: &[Vec<u8>],
    payload_json: &[u8],
    sig_bytes: &[u8],
    expected_signer_spki_der: &[u8],
    expected_cert_der: Option<&[u8]>,
) -> Result<i64, StateError> {
    if rekor_pubkeys_pem.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Rekor verification requires pinned Rekor log public key(s)".to_owned(),
        ));
    }
    let text = raw.ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Rekor transparency log bundle".into(),
        )
    })?;
    if text.len() > MAX_REKOR_BUNDLE_BYTES {
        return Err(StateError::PreconditionFailed(
            "Rekor bundle exceeds maximum allowed size".to_owned(),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor bundle JSON: {e}")))?;
    let set_b64 = val
        .get("SignedEntryTimestamp")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing SignedEntryTimestamp".to_owned())
        })?;
    let set_bytes = STANDARD
        .decode(set_b64.as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor SET base64: {e}")))?;

    let payload_obj = val.get("Payload").ok_or_else(|| {
        StateError::PreconditionFailed("Rekor bundle missing Payload object".to_owned())
    })?;
    let log_id = payload_obj
        .get("logID")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing Payload.logID".to_owned())
        })?;
    if log_id.len() != 64 || !log_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.logID must be a 64-character SHA-256 hex string".to_owned(),
        ));
    }
    let integrated_time = payload_obj
        .get("integratedTime")
        .and_then(serde_json::Value::as_i64)
        .filter(|&t| t > 0)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor Payload.integratedTime must be a positive Unix timestamp".to_owned(),
            )
        })?;
    let log_index = payload_obj
        .get("logIndex")
        .and_then(serde_json::Value::as_i64)
        .filter(|&i| i >= 0)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor Payload.logIndex must be a non-negative integer".to_owned(),
            )
        })?;
    let _ = log_index;
    let body_b64 = payload_obj
        .get("body")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing Payload.body".to_owned())
        })?;

    let mut matched_spki = None;
    for pem in rekor_pubkeys_pem {
        let spki = decode_public_key_spki_der(pem)?;
        if sha256_hex_lower(&spki) == log_id {
            matched_spki = Some(spki);
            break;
        }
    }
    let rekor_spki = matched_spki.ok_or_else(|| {
        StateError::PreconditionFailed(format!(
            "Rekor Payload.logID '{log_id}' does not match any pinned Rekor public key"
        ))
    })?;

    let canonical = canonicalize_jcs(payload_obj)?;
    verify_spki_signature(&rekor_spki, canonical.as_bytes(), &set_bytes).map_err(|_| {
        StateError::PreconditionFailed(
            "Rekor SignedEntryTimestamp cryptographic verification failed".to_owned(),
        )
    })?;

    let body_bytes = STANDARD
        .decode(body_b64.trim().as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor Payload.body: {e}")))?;
    if body_bytes.len() > MAX_REKOR_BODY_BYTES {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body exceeds size bound".to_owned(),
        ));
    }
    let body_doc: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Rekor Payload.body JSON: {e}"))
    })?;
    let kind = body_doc
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if kind != "hashedrekord" {
        return Err(StateError::PreconditionFailed(format!(
            "unsupported Rekor entry kind '{kind}' (expected 'hashedrekord')"
        )));
    }
    let hash_alg = body_doc
        .pointer("/spec/data/hash/algorithm")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let hash_val = body_doc
        .pointer("/spec/data/hash/value")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let want_payload_hex = sha256_hex_lower(payload_json);
    if hash_alg != "sha256" || !hash_val.eq_ignore_ascii_case(&want_payload_hex) {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body data hash does not bind Cosign payload_json".to_owned(),
        ));
    }
    let entry_sig_b64 = body_doc
        .pointer("/spec/signature/content")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor entry missing spec.signature.content".to_owned())
        })?;
    let entry_sig = STANDARD
        .decode(entry_sig_b64.trim().as_bytes())
        .map_err(|e| {
            StateError::PreconditionFailed(format!("invalid Rekor entry signature b64: {e}"))
        })?;
    if entry_sig != sig_bytes {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body signature does not match Cosign signature".to_owned(),
        ));
    }
    let pub_content_b64 = body_doc
        .pointer("/spec/signature/publicKey/content")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor entry missing spec.signature.publicKey.content".to_owned(),
            )
        })?;
    let pub_content = STANDARD
        .decode(pub_content_b64.trim().as_bytes())
        .map_err(|e| {
            StateError::PreconditionFailed(format!("invalid Rekor publicKey content b64: {e}"))
        })?;
    if let Some(leaf_der) = expected_cert_der {
        let mut iter = CertificateDer::pem_slice_iter(&pub_content);
        let entry_cert = iter
            .next()
            .ok_or_else(|| {
                StateError::PreconditionFailed(
                    "Rekor entry publicKey missing certificate PEM".to_owned(),
                )
            })?
            .map_err(|e| {
                StateError::PreconditionFailed(format!("invalid Rekor entry cert PEM: {e}"))
            })?;
        if iter.next().is_some() || entry_cert.as_ref() != leaf_der {
            return Err(StateError::PreconditionFailed(
                "Rekor Payload.body certificate does not match Fulcio leaf certificate".to_owned(),
            ));
        }
    } else {
        let entry_spki = decode_public_key_spki_der(&pub_content)?;
        if entry_spki != expected_signer_spki_der {
            return Err(StateError::PreconditionFailed(
                "Rekor Payload.body public key does not match trusted Cosign key".to_owned(),
            ));
        }
    }

    Ok(integrated_time)
}

fn canonicalize_jcs(value: &serde_json::Value) -> Result<String, StateError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

fn write_jcs_value(value: &serde_json::Value, out: &mut String) -> Result<(), StateError> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            let rendered = serde_json::to_string(n).map_err(|e| {
                StateError::PreconditionFailed(format!("JCS number serialize error: {e}"))
            })?;
            out.push_str(&rendered);
        }
        serde_json::Value::String(s) => {
            let rendered = serde_json::to_string(s).map_err(|e| {
                StateError::PreconditionFailed(format!("JCS string serialize error: {e}"))
            })?;
            out.push_str(&rendered);
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let rendered_k = serde_json::to_string(k).map_err(|e| {
                    StateError::PreconditionFailed(format!("JCS key serialize error: {e}"))
                })?;
                out.push_str(&rendered_k);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn verify_fulcio_keyless_cert_at(
    cert_pem: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
    policy: &CosignVerificationPolicy,
    fulcio_ca_pem: &[u8],
    check_time_secs: i64,
) -> Result<String, StateError> {
    if policy.certificate_identity_regexp.trim().is_empty()
        || policy.certificate_oidc_issuer.trim().is_empty()
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio keyless verification requires non-empty identity regexp and OIDC issuer"
                .to_owned(),
        ));
    }
    if fulcio_ca_pem.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Fulcio keyless verification requires pinned Fulcio root CA bundle".to_owned(),
        ));
    }

    let root_ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(fulcio_ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio root CA PEM: {e}")))?;
    if root_ders.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Fulcio root CA bundle is empty".to_owned(),
        ));
    }
    let mut roots = Vec::with_capacity(root_ders.len());
    for der in &root_ders {
        let (_, ca) = parse_x509_certificate(der.as_ref()).map_err(|e| {
            StateError::PreconditionFailed(format!("parse Fulcio root CA X.509: {e}"))
        })?;
        roots.push((der.as_ref(), ca));
    }

    let chain_ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio cert PEM: {e}")))?;
    if chain_ders.is_empty() || chain_ders.len() > MAX_FULCIO_CHAIN_CERTS {
        return Err(StateError::PreconditionFailed(format!(
            "Fulcio cert chain length must be 1..={MAX_FULCIO_CHAIN_CERTS}"
        )));
    }
    let mut parsed_chain: Vec<X509Certificate<'_>> = Vec::with_capacity(chain_ders.len());
    for der in &chain_ders {
        let (_, c) = parse_x509_certificate(der.as_ref())
            .map_err(|e| StateError::PreconditionFailed(format!("parse Fulcio X.509 cert: {e}")))?;
        parsed_chain.push(c);
    }

    let leaf = parsed_chain
        .first()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    validate_fulcio_leaf_constraints(leaf, check_time_secs)?;
    verify_fulcio_chain(&chain_ders, &parsed_chain, &roots, check_time_secs)?;

    let mut matched_san = None;
    if let Ok(Some(san_ext)) = leaf.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            let candidate = match name {
                GeneralName::URI(uri) => Some(*uri),
                GeneralName::RFC822Name(mail) => Some(*mail),
                _ => None,
            };
            if let Some(val) = candidate
                && matches_simple_pattern(&policy.certificate_identity_regexp, val)
            {
                matched_san = Some(val.to_owned());
                break;
            }
        }
    }
    let san_id = matched_san.ok_or_else(|| {
        StateError::PreconditionFailed(
            "Fulcio certificate has no SAN matching policy identity pattern".to_owned(),
        )
    })?;

    verify_fulcio_issuer_extension(leaf, &policy.certificate_oidc_issuer)?;
    verify_spki_signature(leaf.public_key().raw, payload, sig_bytes)?;
    Ok(san_id)
}

fn validate_fulcio_leaf_constraints(
    leaf: &X509Certificate<'_>,
    check_time_secs: i64,
) -> Result<(), StateError> {
    if !is_cert_valid_at(leaf, check_time_secs) {
        return Err(StateError::PreconditionFailed(
            "Fulcio signing certificate expired or not yet valid at verification time".to_owned(),
        ));
    }
    if let Some(bc) = leaf
        .basic_constraints()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf BasicConstraints: {e}")))?
        && bc.value.ca
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf certificate must not have BasicConstraints CA=TRUE".to_owned(),
        ));
    }
    let ku = leaf
        .key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf KeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio leaf missing KeyUsage extension".to_owned())
        })?;
    if !ku.value.digital_signature() || ku.value.key_cert_sign() || ku.value.crl_sign() {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf KeyUsage must permit digitalSignature and forbid keyCertSign/cRLSign"
                .to_owned(),
        ));
    }
    let eku = leaf
        .extended_key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf ExtendedKeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Fulcio leaf missing ExtendedKeyUsage extension".to_owned(),
            )
        })?;
    if !eku.value.code_signing || eku.value.any {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf ExtendedKeyUsage must include codeSigning and forbid anyEKU".to_owned(),
        ));
    }
    Ok(())
}

fn validate_ca_constraints(
    ca: &X509Certificate<'_>,
    check_time_secs: i64,
    subordinate_cas: usize,
) -> Result<(), StateError> {
    if !is_cert_valid_at(ca, check_time_secs) {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA/intermediate certificate expired or not yet valid".to_owned(),
        ));
    }
    let bc = ca
        .basic_constraints()
        .map_err(|e| StateError::PreconditionFailed(format!("parse CA BasicConstraints: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio CA certificate missing BasicConstraints".into())
        })?;
    if !bc.value.ca {
        return Err(StateError::PreconditionFailed(
            "Fulcio issuer certificate lacks CA=TRUE".to_owned(),
        ));
    }
    if let Some(max_len) = bc.value.path_len_constraint
        && subordinate_cas > usize::try_from(max_len).unwrap_or(usize::MAX)
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA pathLenConstraint exceeded".to_owned(),
        ));
    }
    let ku = ca
        .key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse CA KeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio CA certificate missing KeyUsage".to_owned())
        })?;
    if !ku.value.key_cert_sign() {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA certificate KeyUsage lacks keyCertSign".to_owned(),
        ));
    }
    Ok(())
}

fn verify_fulcio_chain(
    chain_ders: &[CertificateDer<'static>],
    parsed_chain: &[X509Certificate<'_>],
    roots: &[(&[u8], X509Certificate<'_>)],
    check_time_secs: i64,
) -> Result<(), StateError> {
    let leaf_der = chain_ders
        .first()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    for (idx, inter) in parsed_chain.iter().enumerate().skip(1) {
        let subordinate_cas = idx.saturating_sub(1);
        validate_ca_constraints(inter, check_time_secs, subordinate_cas)?;
        let child = parsed_chain
            .get(idx - 1)
            .ok_or_else(|| StateError::PreconditionFailed("Fulcio chain index error".to_owned()))?;
        if child.issuer() != inter.subject() {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate chain issuer DN mismatch".to_owned(),
            ));
        }
        child
            .verify_signature(Some(inter.public_key()))
            .map_err(|e| {
                StateError::PreconditionFailed(format!(
                    "Fulcio certificate chain signature invalid: {e}"
                ))
            })?;
    }

    let top = parsed_chain
        .last()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    let top_der = chain_ders
        .last()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    let top_subordinate_cas = parsed_chain.len().saturating_sub(1);

    for (root_der, root_ca) in roots {
        if *root_der == leaf_der.as_ref() {
            continue;
        }
        if *root_der == top_der.as_ref() {
            validate_ca_constraints(
                root_ca,
                check_time_secs,
                top_subordinate_cas.saturating_sub(1),
            )?;
            return Ok(());
        }
        if top.issuer() == root_ca.subject()
            && validate_ca_constraints(root_ca, check_time_secs, top_subordinate_cas).is_ok()
            && top.verify_signature(Some(root_ca.public_key())).is_ok()
        {
            return Ok(());
        }
    }
    Err(StateError::PreconditionFailed(
        "Fulcio signing certificate does not chain to a pinned root CA".to_owned(),
    ))
}

fn is_cert_valid_at(cert: &X509Certificate<'_>, check_time_secs: i64) -> bool {
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    nb <= check_time_secs && check_time_secs <= na
}

fn verify_fulcio_issuer_extension(
    leaf: &X509Certificate<'_>,
    expected_issuer: &str,
) -> Result<(), StateError> {
    let mut v2_values = Vec::new();
    let mut v1_values = Vec::new();
    for ext in leaf.extensions() {
        let oid_s = ext.oid.to_id_string();
        if oid_s == FULCIO_OID_ISSUER_V2 {
            v2_values.push(ext.value);
        } else if oid_s == FULCIO_OID_ISSUER_V1 {
            v1_values.push(ext.value);
        }
    }
    if !v2_values.is_empty() {
        if v2_values.len() != 1 {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate contains duplicate OIDC issuer v2 extensions".to_owned(),
            ));
        }
        let decoded = decode_der_utf8_string(v2_values[0])?;
        if decoded != expected_issuer {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate OIDC issuer v2 extension mismatch".to_owned(),
            ));
        }
        return Ok(());
    }
    if v1_values.len() == 1 {
        let raw_utf8 = std::str::from_utf8(v1_values[0]).map_err(|_| {
            StateError::PreconditionFailed("Fulcio issuer v1 extension not UTF-8".to_owned())
        })?;
        if raw_utf8 == expected_issuer {
            return Ok(());
        }
        return Err(StateError::PreconditionFailed(
            "Fulcio certificate OIDC issuer v1 extension mismatch".to_owned(),
        ));
    }
    Err(StateError::PreconditionFailed(
        "Fulcio certificate missing OIDC issuer extension".to_owned(),
    ))
}

fn decode_der_utf8_string(bytes: &[u8]) -> Result<&str, StateError> {
    if bytes.first() != Some(&0x0C) {
        return Err(StateError::PreconditionFailed(
            "Fulcio issuer v2 extension is not an ASN.1 DER UTF8String".to_owned(),
        ));
    }
    let Some(&len_b) = bytes.get(1) else {
        return Err(StateError::PreconditionFailed(
            "truncated DER UTF8String length".to_owned(),
        ));
    };
    let (hdr_len, content_len) = if len_b < 0x80 {
        (2usize, usize::from(len_b))
    } else if len_b == 0x81 {
        let Some(&l0) = bytes.get(2) else {
            return Err(StateError::PreconditionFailed(
                "truncated DER UTF8String length".to_owned(),
            ));
        };
        if l0 < 0x80 {
            return Err(StateError::PreconditionFailed(
                "non-minimal DER UTF8String length".to_owned(),
            ));
        }
        (3usize, usize::from(l0))
    } else if len_b == 0x82 {
        let (Some(&l0), Some(&l1)) = (bytes.get(2), bytes.get(3)) else {
            return Err(StateError::PreconditionFailed(
                "truncated DER UTF8String length".to_owned(),
            ));
        };
        let len = (usize::from(l0) << 8) | usize::from(l1);
        if len < 256 {
            return Err(StateError::PreconditionFailed(
                "non-minimal DER UTF8String length".to_owned(),
            ));
        }
        (4usize, len)
    } else {
        return Err(StateError::PreconditionFailed(
            "unsupported DER UTF8String length encoding".to_owned(),
        ));
    };
    let end = hdr_len
        .checked_add(content_len)
        .filter(|&e| e == bytes.len())
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "DER UTF8String length does not match extension byte length".to_owned(),
            )
        })?;
    let payload = bytes
        .get(hdr_len..end)
        .ok_or_else(|| StateError::PreconditionFailed("DER UTF8String slice error".to_owned()))?;
    std::str::from_utf8(payload).map_err(|_| {
        StateError::PreconditionFailed("DER UTF8String payload is not valid UTF-8".to_owned())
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
    let mut finished = false;
    let mut body = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !in_block {
            if t == "-----BEGIN PUBLIC KEY-----" && !finished {
                in_block = true;
            } else {
                return Err(StateError::PreconditionFailed(
                    "invalid Cosign BEGIN PUBLIC KEY PEM".to_owned(),
                ));
            }
        } else if t == "-----END PUBLIC KEY-----" {
            in_block = false;
            finished = true;
        } else {
            body.push_str(t);
        }
    }
    if in_block || !finished || body.is_empty() {
        return Err(StateError::PreconditionFailed(
            "invalid Cosign BEGIN PUBLIC KEY PEM".to_owned(),
        ));
    }
    STANDARD
        .decode(body.as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Cosign PEM base64: {e}")))
}

fn unescape_literal_segment(seg: &str) -> Option<String> {
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '[' | ']' | '(' | ')' | '{' | '}' | '|' | '+' | '?' | '*' | '^' | '$' => {
                return None;
            }
            '\\' => match chars.next() {
                Some('.') => out.push('.'),
                _ => return None,
            },
            _ => out.push(ch),
        }
    }
    Some(out)
}

fn matches_simple_pattern(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() || value.is_empty() {
        return false;
    }
    let stripped = pattern.strip_prefix('^').unwrap_or(pattern);
    let stripped = stripped.strip_suffix('$').unwrap_or(stripped);
    if let Some((raw_prefix, raw_suffix)) = stripped.split_once(".*") {
        if raw_suffix.contains(".*") {
            return false;
        }
        let (Some(prefix), Some(suffix)) = (
            unescape_literal_segment(raw_prefix),
            unescape_literal_segment(raw_suffix),
        ) else {
            return false;
        };
        return value.len() >= prefix.len().saturating_add(suffix.len())
            && value.starts_with(&prefix)
            && value.ends_with(&suffix);
    }
    unescape_literal_segment(stripped).is_some_and(|lit| lit == value)
}

fn create_temp_blob_file(
    store_dir: &Path,
    target_name: &str,
) -> Result<(PathBuf, File), StateError> {
    let tmp = store_dir.join(format!(
        ".{target_name}.{}.{}.tmp",
        std::process::id(),
        Ulid::generate()
    ));
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    Ok((tmp, File::from(fd)))
}

fn finalize_blob_readonly(
    tmp: &Path,
    file: File,
    dst: &Path,
    store_dir: &Path,
) -> Result<(), StateError> {
    let finalize_res = (|| -> Result<(), StateError> {
        fchmod(&file, Mode::from_raw_mode(0o444)).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        file.sync_all().map_err(|e| StateError::Io(e.to_string()))?;
        drop(file);
        fs::rename(tmp, dst).map_err(|e| StateError::Io(e.to_string()))?;
        let dir_fd = open(
            store_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        fsync(&dir_fd).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        Ok(())
    })();
    if finalize_res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    finalize_res
}

fn persist_blob_readonly(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("blob");
    let (tmp, mut file) = create_temp_blob_file(parent, fname)?;
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(StateError::Io(err.to_string()));
    }
    finalize_blob_readonly(&tmp, file, path, parent)
}

async fn stream_blob_readonly(
    client: &OciHttpClient,
    oci_ref: &OciReference,
    blob_path: &str,
    store_dir: &Path,
    hex: &str,
    max_bytes: u64,
) -> Result<u64, StateError> {
    let store_owned = store_dir.to_path_buf();
    let hex_owned = hex.to_owned();
    let (tmp, init_res) =
        tokio::task::spawn_blocking(move || create_temp_blob_file(&store_owned, &hex_owned))
            .await
            .map_err(|e| StateError::Io(e.to_string()))??;
    let dst = store_dir.join(hex);
    let tmp_clone = tmp.clone();
    let store_clone = store_dir.to_path_buf();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(FILE_STREAM_CHANNEL_CAPACITY);
    let writer_task =
        tokio::task::spawn_blocking(move || -> Result<(u64, String, File), StateError> {
            let mut file = init_res;
            let mut ctx = digest::Context::new(&digest::SHA256);
            let mut written = 0u64;
            while let Some(chunk) = rx.blocking_recv() {
                if let Err(err) = file.write_all(&chunk) {
                    drop(file);
                    let _ = fs::remove_file(&tmp_clone);
                    return Err(StateError::Io(err.to_string()));
                }
                ctx.update(&chunk);
                written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
            }
            let got_hex = encode_hex_lower(ctx.finish().as_ref());
            Ok((written, got_hex, file))
        });

    let _drop_guard = (tmp.clone(), store_clone.clone());
    let fetch_res = client
        .get_parts_to_channel(
            &HttpGetTarget {
                host: &oci_ref.host,
                port: oci_ref.port,
                use_tls: oci_ref.use_tls,
                path: blob_path,
                max_bytes,
                accept: &[],
            },
            &tx,
        )
        .await;
    drop(tx);
    let writer_res = writer_task
        .await
        .map_err(|e| StateError::Io(e.to_string()))?;
    // Prefer writer disk errors over "streaming file writer terminated early".
    let (written, got_hex, file) = match writer_res {
        Ok(val) => val,
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    };
    if let Err(err) = fetch_res {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if got_hex != hex {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(StateError::InvalidDigest(format!(
            "OCI blob digest mismatch: expected sha256:{hex}, got sha256:{got_hex}"
        )));
    }
    let tmp_fin = tmp.clone();
    let fin_res = tokio::task::spawn_blocking(move || {
        finalize_blob_readonly(&tmp_fin, file, &dst, &store_clone)
    })
    .await;
    match fin_res {
        Ok(Ok(())) => Ok(written),
        Ok(Err(err)) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
        Err(join_err) => {
            let _ = fs::remove_file(&tmp);
            Err(StateError::Io(join_err.to_string()))
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
}

fn is_valid_oci_repo(repo: &str) -> bool {
    if repo.is_empty() || repo.len() > 256 || repo.starts_with('/') || repo.ends_with('/') {
        return false;
    }
    repo.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    })
}

fn is_valid_oci_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.starts_with('.')
        && !tag.starts_with('-')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn validate_request_components(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    accept: &[&str],
) -> Result<(), StateError> {
    if host.is_empty() || port == 0 || has_control_or_whitespace(host) || host.contains('@') {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid HTTP host/port '{host}:{port}'"
        )));
    }
    if host.contains(':') && Ipv6Addr::from_str(host).is_err() {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid IPv6 literal '{host}'"
        )));
    }
    if !use_tls && !is_loopback_host(host) {
        return Err(StateError::PreconditionFailed(format!(
            "refusing plaintext HTTP to non-loopback host '{host}'"
        )));
    }
    if !path.starts_with('/') || has_control_or_whitespace(path) || path.contains('#') {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid HTTP request path '{path}'"
        )));
    }
    for val in accept {
        if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(StateError::InvalidIdentifier(
                "invalid HTTP Accept header value".to_owned(),
            ));
        }
    }
    Ok(())
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), StateError> {
    if url.is_empty() || has_control_or_whitespace(url) || url.contains('#') {
        return Err(StateError::InvalidIdentifier(format!(
            "invalid URL '{url}'"
        )));
    }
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
    if authority.contains('@') {
        return Err(StateError::InvalidIdentifier(format!(
            "URL userinfo is not permitted in '{url}'"
        )));
    }
    let (host, port) = parse_host_port(authority, if use_tls { 443 } else { 80 })?;
    Ok((use_tls, host, port, path))
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), StateError> {
    if authority.is_empty() || has_control_or_whitespace(authority) || authority.contains('@') {
        return Err(StateError::InvalidIdentifier(authority.to_owned()));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_str, after) = rest
            .split_once(']')
            .ok_or_else(|| StateError::InvalidIdentifier(authority.to_owned()))?;
        let parsed = Ipv6Addr::from_str(ip_str)
            .map_err(|_| StateError::InvalidIdentifier(authority.to_owned()))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            parse_nonzero_port(p_str, authority)?
        } else {
            return Err(StateError::InvalidIdentifier(authority.to_owned()));
        };
        return Ok((parsed.to_string(), port));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(StateError::InvalidIdentifier(authority.to_owned()));
    }
    if let Some((h, p_str)) = authority.split_once(':') {
        if h.is_empty() || p_str.contains(':') {
            return Err(StateError::InvalidIdentifier(authority.to_owned()));
        }
        let port = parse_nonzero_port(p_str, authority)?;
        return Ok((h.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

fn parse_nonzero_port(p_str: &str, authority: &str) -> Result<u16, StateError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StateError::InvalidIdentifier(authority.to_owned()));
    }
    let port = p_str
        .parse::<u16>()
        .map_err(|_| StateError::InvalidIdentifier(authority.to_owned()))?;
    if port == 0 {
        return Err(StateError::InvalidIdentifier(authority.to_owned()));
    }
    Ok(port)
}

fn is_loopback_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

struct ParsedHttpResponse {
    status_code: u16,
    content_length: Option<u64>,
    chunked: bool,
}

enum ChunkSink<'a, W> {
    Writer(&'a mut W),
    Channel(&'a tokio::sync::mpsc::Sender<Vec<u8>>),
}

impl<W: Write> ChunkSink<'_, W> {
    async fn push(&mut self, bytes: &[u8]) -> Result<(), StateError> {
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Writer(w) => w
                .write_all(bytes)
                .map_err(|e| StateError::Io(e.to_string())),
            Self::Channel(tx) => tx
                .send(bytes.to_vec())
                .await
                .map_err(|_| StateError::Io("streaming file writer terminated early".to_owned())),
        }
    }

    fn flush(&mut self) -> Result<(), StateError> {
        match self {
            Self::Writer(w) => w.flush().map_err(|e| StateError::Io(e.to_string())),
            Self::Channel(_) => Ok(()),
        }
    }
}

async fn exchange_http1_to_sink<S, W>(
    stream: &mut S,
    req: &[u8],
    max_bytes: u64,
    idle_timeout: Duration,
    total_timeout: Duration,
    sink: &mut ChunkSink<'_, W>,
) -> Result<u64, StateError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: Write,
{
    tokio::time::timeout(total_timeout, async {
        tokio::time::timeout(idle_timeout, stream.write_all(req))
            .await
            .map_err(|_| StateError::Io("HTTP request write idle timeout".to_owned()))?
            .map_err(|e| StateError::Io(e.to_string()))?;
        tokio::time::timeout(idle_timeout, stream.flush())
            .await
            .map_err(|_| StateError::Io("HTTP request flush idle timeout".to_owned()))?
            .map_err(|e| StateError::Io(e.to_string()))?;

        let mut buf = Vec::with_capacity(4_096);
        let mut scratch = [0u8; 8_192];
        let header_end = loop {
            let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
                .await
                .map_err(|_| StateError::Io("HTTP header read idle timeout".to_owned()))?
                .map_err(|e| StateError::Io(e.to_string()))?;
            if n == 0 {
                return Err(StateError::Io(
                    "unexpected EOF before HTTP headers".to_owned(),
                ));
            }
            if let Some(s) = scratch.get(..n) {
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
        let parsed = parse_http_headers(header_str)?;
        if parsed.status_code != 200 {
            return Err(StateError::PreconditionFailed(format!(
                "HTTP registry returned status {}",
                parsed.status_code
            )));
        }

        let initial = buf.split_off(header_end.saturating_add(4));
        if parsed.chunked {
            stream_chunked_body(stream, initial, max_bytes, idle_timeout, sink).await
        } else if let Some(expected_len) = parsed.content_length {
            if expected_len > max_bytes {
                return Err(StateError::PreconditionFailed(
                    "HTTP Content-Length exceeded max_bytes".to_owned(),
                ));
            }
            if u64::try_from(initial.len()).unwrap_or(u64::MAX) > expected_len {
                return Err(StateError::PreconditionFailed(
                    "HTTP response contained unexpected trailing bytes past Content-Length"
                        .to_owned(),
                ));
            }
            let mut written = u64::try_from(initial.len()).unwrap_or(0);
            sink.push(&initial).await?;
            while written < expected_len {
                let remain = expected_len.saturating_sub(written);
                let cap = usize::try_from(remain.min(8_192)).unwrap_or(8_192);
                let slice = scratch
                    .get_mut(..cap)
                    .ok_or_else(|| StateError::Io("scratch buffer bounds error".to_owned()))?;
                let n = tokio::time::timeout(idle_timeout, stream.read(slice))
                    .await
                    .map_err(|_| StateError::Io("HTTP body read idle timeout".to_owned()))?
                    .map_err(|e| StateError::Io(e.to_string()))?;
                if n == 0 {
                    return Err(StateError::Io(
                        "unexpected EOF before Content-Length satisfied".to_owned(),
                    ));
                }
                let chunk = slice
                    .get(..n)
                    .ok_or_else(|| StateError::Io("read slice bounds error".to_owned()))?;
                sink.push(chunk).await?;
                written = written.saturating_add(u64::try_from(n).unwrap_or(0));
            }
            sink.flush()?;
            Ok(written)
        } else {
            let mut written = u64::try_from(initial.len()).unwrap_or(u64::MAX);
            if written > max_bytes {
                return Err(StateError::PreconditionFailed(
                    "HTTP response body exceeded max_bytes".to_owned(),
                ));
            }
            sink.push(&initial).await?;
            loop {
                let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
                    .await
                    .map_err(|_| StateError::Io("HTTP body read idle timeout".to_owned()))?
                    .map_err(|e| StateError::Io(e.to_string()))?;
                if n == 0 {
                    break;
                }
                let next_total = written.saturating_add(u64::try_from(n).unwrap_or(0));
                if next_total > max_bytes {
                    return Err(StateError::PreconditionFailed(
                        "HTTP response body exceeded max_bytes".to_owned(),
                    ));
                }
                let chunk = scratch
                    .get(..n)
                    .ok_or_else(|| StateError::Io("read slice bounds error".to_owned()))?;
                sink.push(chunk).await?;
                written = next_total;
            }
            sink.flush()?;
            Ok(written)
        }
    })
    .await
    .map_err(|_| StateError::Io("HTTP transfer exceeded total timeout".to_owned()))?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_headers(raw: &str) -> Result<ParsedHttpResponse, StateError> {
    if raw.is_empty() {
        return Err(StateError::Io("missing HTTP status line".to_owned()));
    }
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'\n' {
            return Err(StateError::Io(
                "HTTP response headers contain bare LF".to_owned(),
            ));
        }
        if bytes[pos] == b'\r' {
            if bytes.get(pos + 1) != Some(&b'\n') {
                return Err(StateError::Io(
                    "HTTP response headers contain bare CR".to_owned(),
                ));
            }
            pos = pos.saturating_add(2);
            continue;
        }
        pos = pos.saturating_add(1);
    }

    let mut lines = raw.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| StateError::Io("missing HTTP status line".to_owned()))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| StateError::Io(format!("malformed HTTP status line '{status_line}'")))?;
    let code_str = rest
        .get(..3)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| StateError::Io(format!("malformed HTTP status code '{status_line}'")))?;
    if !matches!(rest.as_bytes().get(3), None | Some(b' ')) {
        return Err(StateError::Io(format!(
            "malformed HTTP status line '{status_line}'"
        )));
    }
    let status_code = code_str
        .parse::<u16>()
        .ok()
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| StateError::Io(format!("invalid HTTP status code '{code_str}'")))?;

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(StateError::Io("HTTP header obs-fold rejected".to_owned()));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(StateError::Io(format!("malformed HTTP header '{line}'")));
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(StateError::Io(format!("invalid HTTP header name '{name}'")));
        }
        let key = name.to_ascii_lowercase();
        let trimmed_val = val.trim();
        if key == "content-length" {
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(StateError::Io(format!(
                    "invalid Content-Length '{trimmed_val}'"
                )));
            }
            let cl = trimmed_val.parse::<u64>().map_err(|_| {
                StateError::Io(format!("overflowing Content-Length '{trimmed_val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != cl
            {
                return Err(StateError::Io(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(cl);
        } else if key == "transfer-encoding" {
            if !trimmed_val.eq_ignore_ascii_case("chunked") {
                return Err(StateError::Io(format!(
                    "unsupported Transfer-Encoding '{trimmed_val}'"
                )));
            }
            chunked = true;
        }
        headers.insert(key, trimmed_val.to_owned());
    }
    if chunked && content_length.is_some() {
        return Err(StateError::Io(
            "HTTP response must not combine Transfer-Encoding and Content-Length".to_owned(),
        ));
    }
    Ok(ParsedHttpResponse {
        status_code,
        content_length,
        chunked,
    })
}

async fn read_more<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
) -> Result<usize, StateError> {
    let mut scratch = [0u8; 8_192];
    let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
        .await
        .map_err(|_| StateError::Io("HTTP chunk read idle timeout".to_owned()))?
        .map_err(|e| StateError::Io(e.to_string()))?;
    if n > 0
        && let Some(s) = scratch.get(..n)
    {
        buf.extend_from_slice(s);
    }
    Ok(n)
}

async fn read_crlf_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_len: usize,
    idle_timeout: Duration,
) -> Result<String, StateError> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            if pos > max_len {
                return Err(StateError::Io("HTTP line exceeded bound".to_owned()));
            }
            let raw_line: Vec<u8> = buf.drain(..pos).collect();
            buf.drain(..2);
            if raw_line.iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(StateError::Io(
                    "bare CR/LF rejected in chunked body".to_owned(),
                ));
            }
            return String::from_utf8(raw_line)
                .map_err(|_| StateError::Io("invalid UTF-8 in chunked framing".to_owned()));
        }
        if buf.len() > max_len {
            return Err(StateError::Io("HTTP line exceeded bound".to_owned()));
        }
        if read_more(stream, buf, idle_timeout).await? == 0 {
            return Err(StateError::Io(
                "unexpected EOF reading chunked line".to_owned(),
            ));
        }
    }
}

async fn stream_chunked_body<S, W>(
    stream: &mut S,
    mut buf: Vec<u8>,
    max_bytes: u64,
    idle_timeout: Duration,
    sink: &mut ChunkSink<'_, W>,
) -> Result<u64, StateError>
where
    S: AsyncRead + Unpin,
    W: Write,
{
    let mut written = 0u64;
    let mut trailer_bytes = 0usize;
    loop {
        let size_line =
            read_crlf_line(stream, &mut buf, MAX_CHUNK_LINE_BYTES, idle_timeout).await?;
        let hex = match size_line.split_once(';') {
            Some((h, ext)) => {
                if ext.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(StateError::Io("invalid chunk extension bytes".to_owned()));
                }
                h
            }
            None => size_line.as_str(),
        };
        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StateError::Io(format!("invalid chunk size '{hex}'")));
        }
        let size = u64::from_str_radix(hex, 16)
            .map_err(|_| StateError::Io(format!("invalid chunk size '{hex}'")))?;
        if size == 0 {
            loop {
                let trailer =
                    read_crlf_line(stream, &mut buf, MAX_HTTP_HEADER_BYTES, idle_timeout).await?;
                if trailer.is_empty() {
                    if !buf.is_empty() {
                        return Err(StateError::PreconditionFailed(
                            "unexpected trailing bytes after chunked terminator".to_owned(),
                        ));
                    }
                    sink.flush()?;
                    return Ok(written);
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len().saturating_add(2));
                if trailer_bytes > MAX_HTTP_HEADER_BYTES {
                    return Err(StateError::PreconditionFailed(
                        "HTTP chunked trailers exceeded 16 KiB".to_owned(),
                    ));
                }
            }
        }
        if written.saturating_add(size) > max_bytes {
            return Err(StateError::PreconditionFailed(
                "chunked body exceeded max_bytes".to_owned(),
            ));
        }

        let mut remaining = size;
        while remaining > 0 {
            if buf.is_empty() && read_more(stream, &mut buf, idle_timeout).await? == 0 {
                return Err(StateError::Io("truncated chunk payload".to_owned()));
            }
            let take = usize::try_from(remaining.min(u64::try_from(buf.len()).unwrap_or(u64::MAX)))
                .unwrap_or(buf.len());
            let chunk: Vec<u8> = buf.drain(..take).collect();
            sink.push(&chunk).await?;
            let delta = u64::try_from(chunk.len()).unwrap_or(0);
            written = written.saturating_add(delta);
            remaining = remaining.saturating_sub(delta);
        }

        while buf.len() < 2 {
            if read_more(stream, &mut buf, idle_timeout).await? == 0 {
                return Err(StateError::Io(
                    "missing CRLF after chunk payload".to_owned(),
                ));
            }
        }
        if buf.get(..2) != Some(b"\r\n".as_slice()) {
            return Err(StateError::Io(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        buf.drain(..2);
    }
}

#[cfg(test)]
fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, StateError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| StateError::Io(e.to_string()))?;
    rt.block_on(async {
        let mut cursor = std::io::Cursor::new(raw);
        let mut out = Vec::new();
        let mut sink = ChunkSink::Writer(&mut out);
        stream_chunked_body(
            &mut cursor,
            Vec::new(),
            max_bytes,
            DEFAULT_HTTP_IDLE_TIMEOUT,
            &mut sink,
        )
        .await?;
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SigningKey as _,
    };
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    fn der_utf8_string(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = vec![0x0C];
        if b.len() < 128 {
            out.push(u8::try_from(b.len()).unwrap());
        } else {
            out.push(0x81);
            out.push(u8::try_from(b.len()).unwrap());
        }
        out.extend_from_slice(b);
        out
    }

    fn build_fulcio_chain(
        issuer_oid_v2: &[u8],
        leaf_is_ca: bool,
        with_code_signing_eku: bool,
        san_uris: &[&str],
    ) -> (String, String, KeyPair, String) {
        let root_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_p = CertificateParams::default();
        root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_p
            .distinguished_name
            .push(DnType::CommonName, "test-fulcio-root");
        root_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_cert = root_p.self_signed(&root_kp).unwrap();
        let root_issuer = Issuer::from_params(&root_p, &root_kp);

        let inter_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut inter_p = CertificateParams::default();
        inter_p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_p
            .distinguished_name
            .push(DnType::CommonName, "test-fulcio-inter");
        inter_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let inter_cert = inter_p.signed_by(&inter_kp, &root_issuer).unwrap();
        let inter_issuer = Issuer::from_params(&inter_p, &inter_kp);

        let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        if leaf_is_ca {
            leaf_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        leaf_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if with_code_signing_eku {
            leaf_p
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::CodeSigning);
        } else {
            leaf_p
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
        }
        for u in san_uris {
            leaf_p
                .subject_alt_names
                .push(rcgen::SanType::URI((*u).try_into().unwrap()));
        }
        if !issuer_oid_v2.is_empty() {
            leaf_p
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                    issuer_oid_v2.to_vec(),
                ));
        }
        let leaf_cert = leaf_p.signed_by(&leaf_kp, &inter_issuer).unwrap();
        let chain_pem = format!("{}{}", leaf_cert.pem(), inter_cert.pem());
        (root_cert.pem(), chain_pem, leaf_kp, leaf_cert.pem())
    }

    fn build_signed_rekor_bundle(
        rekor_kp: &KeyPair,
        payload_json: &[u8],
        sig_bytes: &[u8],
        signer_pub_pem: &[u8],
        integrated_time: i64,
    ) -> String {
        let rekor_spki = decode_public_key_spki_der(rekor_kp.public_key_pem().as_bytes()).unwrap();
        let log_id = sha256_hex_lower(&rekor_spki);
        let body = serde_json::json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": {
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": sha256_hex_lower(payload_json),
                    }
                },
                "signature": {
                    "content": STANDARD.encode(sig_bytes),
                    "publicKey": {
                        "content": STANDARD.encode(signer_pub_pem),
                    }
                }
            }
        });
        let payload = serde_json::json!({
            "body": STANDARD.encode(serde_json::to_vec(&body).unwrap()),
            "integratedTime": integrated_time,
            "logIndex": 42,
            "logID": log_id,
        });
        let jcs = canonicalize_jcs(&payload).unwrap();
        let set_sig = rekor_kp.sign(jcs.as_bytes()).unwrap();
        serde_json::json!({
            "SignedEntryTimestamp": STANDARD.encode(set_sig),
            "Payload": payload,
        })
        .to_string()
    }

    #[tokio::test]
    async fn pulls_verified_cosign_oci_v2_image_from_loopback_and_rejects_unsigned() {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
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
        let trust = CosignTrustConfig::default();
        let res = pull_oci_distribution_v2(
            &oci_ref,
            &manifest_digest,
            Some(&policy),
            &trust,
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
        let other_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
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
                &trust,
                dir.path(),
                &OciHttpClient::default(),
            )
            .await
            .is_err()
        );

        // Daemon minimum Cosign policy blocks omitting or weakening caller policy.
        let min_trust = CosignTrustConfig {
            min_policy: Some(policy.clone()),
            ..CosignTrustConfig::default()
        };
        assert!(resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), None).is_err());
        assert!(
            resolve_effective_cosign_policy(
                min_trust.min_policy.as_ref(),
                Some(&CosignVerificationPolicy {
                    required: false,
                    ..policy.clone()
                }),
            )
            .is_err()
        );
        assert!(
            resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), Some(&bad_policy))
                .is_err()
        );
        assert!(
            resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), Some(&policy)).is_ok()
        );

        // Static-key minimum policy rejects empty caller key as well as mismatched key.
        assert!(
            resolve_effective_cosign_policy(
                min_trust.min_policy.as_ref(),
                Some(&CosignVerificationPolicy {
                    trusted_public_key_pem: Vec::new(),
                    ..policy.clone()
                }),
            )
            .is_err()
        );

        // Keyless minimum policy must reject any caller-supplied static public key so Fulcio
        // CA chain, OIDC issuer, and identity regexp pinning cannot be bypassed.
        let keyless_min = CosignVerificationPolicy {
            required: true,
            trusted_public_key_pem: Vec::new(),
            certificate_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            certificate_identity_regexp: "^https://github\\.com/fike/.*".to_owned(),
            require_rekor_tlog: true,
        };
        assert!(
            resolve_effective_cosign_policy(Some(&keyless_min), Some(&keyless_min)).is_ok(),
            "matching keyless caller policy must be accepted"
        );
        assert!(
            resolve_effective_cosign_policy(
                Some(&keyless_min),
                Some(&CosignVerificationPolicy {
                    trusted_public_key_pem:
                        b"-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n".to_vec(),
                    ..keyless_min.clone()
                }),
            )
            .is_err(),
            "keyless minimum policy must reject caller-supplied static key"
        );

        // Reject > 64 layers manifest.
        let many_layers: Vec<serde_json::Value> = (0..=MAX_MANIFEST_LAYERS)
            .map(|_| serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }))
            .collect();
        let many_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": many_layers,
        }))
        .unwrap();
        let many_hex = sha256_hex_lower(&many_manifest);
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener2.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    many_manifest.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&many_manifest).await;
            }
        });
        let many_ref = parse_oci_reference(&format!("http://{addr2}/org/big:v1")).unwrap();
        assert!(
            pull_oci_distribution_v2(
                &many_ref,
                &format!("sha256:{many_hex}"),
                None,
                &trust,
                dir.path(),
                &OciHttpClient::default(),
            )
            .await
            .is_err()
        );
        srv2.abort();
        srv.abort();
    }

    #[test]
    fn enforces_fulcio_chain_rekor_set_der_issuer_patterns_url_and_framing() {
        // Chunked framing strict checks.
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", 32).unwrap(),
            b"hello world"
        );
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert!(decode_chunked_body(b"zz\r\n", 16).is_err());
        assert!(decode_chunked_body(b" 5\r\nhello\r\n0\r\n\r\n", 16).is_err());
        assert!(decode_chunked_body(b"5\r\nhelloxx0\r\n\r\n", 16).is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\njunk", 16).is_err());

        // Header framing rejects bare LF, conflicting CL, and CL+TE.
        assert!(parse_http_headers("HTTP/1.1 200 OK\nContent-Length: 0").is_err());
        assert!(
            parse_http_headers("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2")
                .is_err()
        );
        assert!(
            parse_http_headers(
                "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked"
            )
            .is_err()
        );
        assert!(parse_http_headers("HTTP/1.1 200 OK\r\nContent-Length: 5").is_ok());

        // Pattern matching rejects overlap, empty, and regex syntax.
        assert!(matches_simple_pattern(
            "^https://github.com/fike/.*$",
            "https://github.com/fike/ibitus-os"
        ));
        assert!(matches_simple_pattern("^exact", "exact"));
        assert!(!matches_simple_pattern("^exact", "exact-extra"));
        assert!(!matches_simple_pattern("ab.*ba", "aba"));
        assert!(!matches_simple_pattern("a(b|c)", "ab"));
        assert!(!matches_simple_pattern("", "abc"));
        assert!(!matches_simple_pattern("a.*b.*c", "abc"));

        // Numeric loopback only; IPv6 literal & CRLF validation.
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("localhost"));
        assert!(parse_oci_reference("http://localhost:5000/org/app:1").is_err());
        assert!(parse_oci_reference("http://registry.example.com/org/app:1").is_err());
        let v6_ref = parse_oci_reference("http://[::1]:5000/org/app:v1").unwrap();
        assert_eq!(v6_ref.host, "::1");
        assert_eq!(v6_ref.port, 5000);
        assert_eq!(format_host_port(&v6_ref.host, v6_ref.port), "[::1]:5000");
        assert!(parse_http_url("http://127.0.0.1:8080/a\r\nX-Evil: 1").is_err());
        assert!(parse_http_url("ftp://example.com/a").is_err());
        assert!(parse_http_url("https://user:pass@example.com/a").is_err());
        assert!(looks_like_remote_registry("oci://ghcr.io/fike/app:1"));
        assert!(!looks_like_remote_registry("oci://local/test:1"));

        // Full Fulcio root -> intermediate -> leaf + Rekor SET cryptographic verify.
        let issuer_url = "https://token.actions.githubusercontent.com";
        let (root_pem, chain_pem, leaf_kp, leaf_pem) = build_fulcio_chain(
            &der_utf8_string(issuer_url),
            false,
            true,
            &[
                "https://other.example/skip",
                "https://github.com/fike/ibitus-os/.github/workflows/release.yml",
            ],
        );
        assert!(OciHttpClient::with_tls_pem(root_pem.as_bytes(), None, None).is_ok());
        assert!(OciHttpClient::with_tls_pem(b"", None, None).is_err());
        assert!(
            OciHttpClient::with_tls_pem(root_pem.as_bytes(), Some(leaf_pem.as_bytes()), None)
                .is_err()
        );

        let rekor_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let manifest_digest = format!("sha256:{}", "d".repeat(64));
        let payload_json = serde_json::to_vec(&serde_json::json!({
            "critical": {
                "identity": { "docker-reference": "ghcr.io/fike/ibitus-os" },
                "image": { "docker-manifest-digest": manifest_digest },
                "type": "cosign container image signature"
            }
        }))
        .unwrap();
        let sig = leaf_kp.sign(&payload_json).unwrap();
        let rekor_json = build_signed_rekor_bundle(
            &rekor_kp,
            &payload_json,
            &sig,
            leaf_pem.as_bytes(),
            now_unix_secs(),
        );
        let policy = CosignVerificationPolicy {
            required: true,
            certificate_identity_regexp: "^https://github.com/fike/.*$".to_owned(),
            certificate_oidc_issuer: issuer_url.to_owned(),
            trusted_public_key_pem: Vec::new(),
            require_rekor_tlog: true,
        };
        let trust = CosignTrustConfig {
            fulcio_ca_pem: root_pem.into_bytes(),
            rekor_pubkeys_pem: vec![rekor_kp.public_key_pem().into_bytes()],
            min_policy: None,
        };
        let bundle = CosignSignatureBundle {
            payload_json: payload_json.clone(),
            signature_b64: STANDARD.encode(&sig),
            cert_pem: Some(chain_pem.clone()),
            rekor_bundle_json: Some(rekor_json),
        };
        let signer = verify_cosign_policy(&manifest_digest, &bundle, &policy, &trust).unwrap();
        assert!(signer.starts_with("https://github.com/fike/ibitus-os/"));

        // Reject forged Rekor bundle (missing SET crypto signature).
        let forged = CosignSignatureBundle {
            rekor_bundle_json: Some(
                r#"{"SignedEntryTimestamp":"abc","Payload":{"logID":"deadbeef"}}"#.to_owned(),
            ),
            ..bundle.clone()
        };
        assert!(verify_cosign_policy(&manifest_digest, &forged, &policy, &trust).is_err());

        // Reject Rekor Payload.body mismatch.
        let wrong_body_rekor = build_signed_rekor_bundle(
            &rekor_kp,
            b"different-payload",
            &sig,
            leaf_pem.as_bytes(),
            now_unix_secs(),
        );
        assert!(
            verify_cosign_policy(
                &manifest_digest,
                &CosignSignatureBundle {
                    rekor_bundle_json: Some(wrong_body_rekor),
                    ..bundle.clone()
                },
                &policy,
                &trust,
            )
            .is_err()
        );

        // Reject self-signed leaf certificate (no root CA chain).
        let (_, _, self_kp, self_leaf_pem) = build_fulcio_chain(
            &der_utf8_string(issuer_url),
            false,
            true,
            &["https://github.com/fike/ibitus-os/rel"],
        );
        let self_sig = self_kp.sign(&payload_json).unwrap();
        assert!(
            verify_fulcio_keyless_cert_at(
                self_leaf_pem.as_bytes(),
                &payload_json,
                &self_sig,
                &policy,
                self_leaf_pem.as_bytes(),
                now_unix_secs(),
            )
            .is_err()
        );

        // Reject CA=TRUE leaf and non-codeSigning EKU.
        let (ca_root, ca_chain, ca_leaf_kp, _) = build_fulcio_chain(
            &der_utf8_string(issuer_url),
            true,
            true,
            &["https://github.com/fike/ibitus-os/rel"],
        );
        assert!(
            verify_fulcio_keyless_cert_at(
                ca_chain.as_bytes(),
                &payload_json,
                &ca_leaf_kp.sign(&payload_json).unwrap(),
                &policy,
                ca_root.as_bytes(),
                now_unix_secs(),
            )
            .is_err()
        );
        let (eku_root, eku_chain, eku_leaf_kp, _) = build_fulcio_chain(
            &der_utf8_string(issuer_url),
            false,
            false,
            &["https://github.com/fike/ibitus-os/rel"],
        );
        assert!(
            verify_fulcio_keyless_cert_at(
                eku_chain.as_bytes(),
                &payload_json,
                &eku_leaf_kp.sign(&payload_json).unwrap(),
                &policy,
                eku_root.as_bytes(),
                now_unix_secs(),
            )
            .is_err()
        );

        // Reject raw non-DER issuer v2 extension and substring issuer match.
        let (raw_root, raw_chain, raw_kp, _) = build_fulcio_chain(
            issuer_url.as_bytes(),
            false,
            true,
            &["https://github.com/fike/ibitus-os/rel"],
        );
        assert!(
            verify_fulcio_keyless_cert_at(
                raw_chain.as_bytes(),
                &payload_json,
                &raw_kp.sign(&payload_json).unwrap(),
                &policy,
                raw_root.as_bytes(),
                now_unix_secs(),
            )
            .is_err()
        );
        let sub_issuer_policy = CosignVerificationPolicy {
            certificate_oidc_issuer: "https://token.actions".to_owned(),
            ..policy.clone()
        };
        assert!(
            verify_cosign_policy(&manifest_digest, &bundle, &sub_issuer_policy, &trust).is_err()
        );

        // Reject empty identity or issuer constraints.
        assert!(
            verify_fulcio_keyless_cert_at(
                chain_pem.as_bytes(),
                &payload_json,
                &sig,
                &CosignVerificationPolicy {
                    certificate_identity_regexp: String::new(),
                    ..policy
                },
                &trust.fulcio_ca_pem,
                now_unix_secs(),
            )
            .is_err()
        );

        assert!(decode_public_key_spki_der(b"not-a-pem").is_err());
    }

    #[tokio::test]
    async fn streaming_writer_surfaces_disk_error_instead_of_closed_channel() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req).await;
                let body = vec![b'x'; 4096];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let missing_parent_dst = dir.path().join("no-such-dir/artifact.bin");
        let err = OciHttpClient::default()
            .get_url_to_hashed_file(
                &format!("http://{addr}/artifact.bin"),
                65_536,
                &[],
                &missing_parent_dst,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("terminated early"),
            "writer error was masked by channel close: {msg}"
        );
        assert!(
            msg.contains("No such file") || msg.contains("os error 2"),
            "unexpected disk error message: {msg}"
        );
        let _ = srv.await;
    }
}
