// SPDX-License-Identifier: Apache-2.0
//! Automatic X.509-SVID rotation (`SvidAuthority`, bounded HTTP/1.1 PQ-TLS 1.3 mTLS
//! `AcmeMtlsAuthority`, `SvidRotator`, and `/run/ibitus/arond-svid-status.json` persistence).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::spiffe::SpiffeId;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType,
};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{BasicConstraints, GeneralName};
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::clock::ClockProbe;

/// Default runtime status JSON path observed by `arond` and `maiand` `WatchEvents`.
pub const DEFAULT_SVID_STATUS_PATH: &str = "/run/ibitus/arond-svid-status.json";

/// Minimum renewal lead time in seconds prior to `notAfter`.
pub const DEFAULT_RENEW_BEFORE_SECS: u64 = 300;

/// Default background SVID expiration check interval.
pub const DEFAULT_SVID_POLL_INTERVAL: Duration = Duration::from_secs(30);

const MAX_PEM_READ_BYTES: usize = 512 * 1024;
const MAX_STATUS_READ_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: u64 = 1024 * 1024;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS: u64 = 60;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors produced during SVID inspection, CSR generation, authority exchange, or atomic persistence.
#[derive(Debug, Error)]
pub enum SvidError {
    /// Fail-closed clock readiness gate blocked SVID renewal.
    #[error("clock skew gate blocked SVID renewal: {0}")]
    ClockSkewBlocked(String),
    /// Invalid endpoint, SPIFFE ID, or filesystem path configuration.
    #[error("invalid SVID configuration: {0}")]
    InvalidConfig(String),
    /// Key generation, CSR construction, or PEM/DER parsing error.
    #[error("SVID cryptographic error: {0}")]
    Crypto(String),
    /// Authority HTTP/TLS transport or protocol error.
    #[error("SVID authority error: {0}")]
    Authority(String),
    /// Returned certificate failed SPIFFE SAN, SPKI, or validity checks.
    #[error("renewed SVID validation failed: {0}")]
    Validation(String),
    /// Bounded atomic filesystem read/write failure.
    #[error("SVID I/O error: {0}")]
    Io(String),
}

/// Renewed X.509-SVID certificate chain and CA trust bundle returned by [`SvidAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewedSvidBundle {
    /// PEM-encoded leaf certificate (optionally followed by intermediates).
    pub cert_pem: Vec<u8>,
    /// PEM-encoded SPIFFE trust bundle CA certificate(s).
    pub ca_pem: Vec<u8>,
    /// Leaf certificate `notAfter` timestamp in Unix epoch milliseconds.
    pub expires_unix_ms: u64,
}

/// Standardized runtime SVID status JSON written atomically (`0644`) to `svid_status_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvidRuntimeStatus {
    /// Active node or gateway SPIFFE URI.
    pub spiffe_id: String,
    /// Active leaf X.509 `notAfter` timestamp in Unix epoch milliseconds (`0` if absent).
    pub not_after_unix_ms: u64,
    /// Timestamp in Unix epoch milliseconds of the most recent successful rotation (`null` if never rotated).
    pub last_rotated_unix_ms: Option<u64>,
    /// Most recent rotation error (`null` when healthy).
    pub renewal_error: Option<String>,
}

/// Abstract X.509-SVID renewal authority (ACME-mTLS, SPIRE Workload API, or test mock).
#[tonic::async_trait]
pub trait SvidAuthority: Send + Sync {
    /// Submits a PKCS#10 DER CSR for `node_spiffe` and returns a renewed leaf chain + CA bundle.
    async fn renew_svid(
        &self,
        csr_der: &[u8],
        node_spiffe: &SpiffeId,
        current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError>;
}

/// Parsed endpoint for [`AcmeMtlsAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeEndpoint {
    /// HTTPS endpoint enforcing mandatory PQ-TLS 1.3 mutual TLS.
    Https {
        /// Server hostname or IP literal.
        host: String,
        /// TCP port (defaults to `443`).
        port: u16,
        /// Base path prefix (e.g. `"/acme"` or `""`).
        base_path: String,
    },
    /// Local Unix Domain Socket endpoint spoken over bounded HTTP/1.1.
    Unix {
        /// Absolute filesystem path to the Unix socket.
        socket_path: PathBuf,
        /// Base path prefix (e.g. `"/acme"` or `""`).
        base_path: String,
    },
}

impl AcmeEndpoint {
    /// Parses an ACME authority endpoint (`https://host[:port][/base]` or `unix:///path/to.sock`).
    /// Rejects plaintext `http://` TCP endpoints and `..` path traversal.
    pub fn parse(raw: &str) -> Result<Self, SvidError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || raw.bytes().any(|b| b.is_ascii_control())
            || trimmed.contains("..")
            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(SvidError::InvalidConfig(format!(
                "invalid ACME endpoint '{raw}'"
            )));
        }
        if trimmed.starts_with("http://") {
            return Err(SvidError::InvalidConfig(
                "plaintext http:// ACME authority rejected; use https:// (PQ-TLS 1.3 mTLS) or unix://"
                    .to_owned(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("https://") {
            let (authority, base_path) = match rest.split_once('/') {
                Some((a, p)) => {
                    let trimmed_p = p.trim_end_matches('/');
                    if trimmed_p.is_empty() {
                        (a, String::new())
                    } else {
                        (a, format!("/{trimmed_p}"))
                    }
                }
                None => (rest, String::new()),
            };
            let (host, port) = parse_host_port(authority, 443)?;
            if host.is_empty() {
                return Err(SvidError::InvalidConfig(format!(
                    "missing host in ACME endpoint '{raw}'"
                )));
            }
            return Ok(Self::Https {
                host,
                port,
                base_path,
            });
        }
        let uds_raw = trimmed.strip_prefix("unix://").unwrap_or(trimmed);
        if !uds_raw.starts_with('/') {
            return Err(SvidError::InvalidConfig(format!(
                "ACME endpoint '{raw}' must start with https:// or unix:///"
            )));
        }
        Ok(Self::Unix {
            socket_path: PathBuf::from(uds_raw),
            base_path: String::new(),
        })
    }
}

/// TLS credentials source for [`AcmeMtlsAuthority`].
#[derive(Clone)]
pub enum AcmeTlsMaterials {
    /// Load CA bundle, client leaf cert, and client private key fresh from disk on each renewal.
    Paths {
        /// PEM-encoded trust bundle CA path.
        ca_path: PathBuf,
        /// PEM-encoded client mTLS leaf certificate path.
        cert_path: PathBuf,
        /// PEM-encoded client mTLS private key path.
        key_path: PathBuf,
    },
    /// In-memory PEM credentials (useful in unit tests or bootstrap flows).
    Inline {
        /// PEM-encoded trust bundle CA bytes.
        ca_pem: Vec<u8>,
        /// PEM-encoded client mTLS leaf certificate bytes.
        cert_pem: Vec<u8>,
        /// PEM-encoded client mTLS private key bytes.
        key_pem: Zeroizing<Vec<u8>>,
    },
}

/// Optional TPM attestation quote header provider attached to ACME renewal requests.
pub type TpmQuoteHeaderProvider = Arc<dyn Fn() -> Option<(String, String)> + Send + Sync>;

/// Pure-Rust bounded HTTP/1.1 ACME-mTLS authority client over `tokio_rustls::TlsConnector`
/// (mandatory PQ-TLS 1.3 mTLS) or `tokio::net::UnixStream` (enforcing `SO_PEERCRED` UID allowlist).
#[derive(Clone)]
pub struct AcmeMtlsAuthority {
    endpoint: AcmeEndpoint,
    tls: Option<AcmeTlsMaterials>,
    require_pq: bool,
    timeout: Duration,
    tpm_quote_provider: Option<TpmQuoteHeaderProvider>,
    allowed_uds_peer_uids: Vec<u32>,
}

fn default_acme_uds_peer_uids() -> Vec<u32> {
    let euid = rustix::process::geteuid().as_raw();
    if euid == 0 { vec![0] } else { vec![0, euid] }
}

impl AcmeMtlsAuthority {
    /// Constructs an HTTPS PQ-TLS 1.3 mTLS ACME authority client using on-disk credentials.
    pub fn new_https_from_paths(
        endpoint_url: &str,
        ca_path: impl Into<PathBuf>,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Result<Self, SvidError> {
        let endpoint = AcmeEndpoint::parse(endpoint_url)?;
        if !matches!(endpoint, AcmeEndpoint::Https { .. }) {
            return Err(SvidError::InvalidConfig(
                "new_https_from_paths requires an https:// endpoint".to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            tls: Some(AcmeTlsMaterials::Paths {
                ca_path: ca_path.into(),
                cert_path: cert_path.into(),
                key_path: key_path.into(),
            }),
            require_pq: true,
            timeout: DEFAULT_HTTP_TIMEOUT,
            tpm_quote_provider: None,
            allowed_uds_peer_uids: default_acme_uds_peer_uids(),
        })
    }

    /// Constructs an ACME authority client from a parsed [`AcmeEndpoint`] and optional TLS materials.
    pub fn new(endpoint: AcmeEndpoint, tls: Option<AcmeTlsMaterials>) -> Result<Self, SvidError> {
        if matches!(endpoint, AcmeEndpoint::Https { .. }) && tls.is_none() {
            return Err(SvidError::InvalidConfig(
                "HTTPS ACME endpoint requires mTLS credentials".to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            tls,
            require_pq: true,
            timeout: DEFAULT_HTTP_TIMEOUT,
            tpm_quote_provider: None,
            allowed_uds_peer_uids: default_acme_uds_peer_uids(),
        })
    }

    /// Restricts `unix://` ACME authority peer UIDs verified via `SO_PEERCRED` (empty denies all).
    #[must_use]
    pub fn with_allowed_uds_peer_uids(mut self, uids: Vec<u32>) -> Self {
        self.allowed_uds_peer_uids = uids;
        self
    }

    /// Overrides the per-request HTTP/TLS exchange timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures whether TLS 1.3 key exchange restricts strictly to hybrid PQ ML-KEM groups.
    #[must_use]
    pub fn with_require_pq(mut self, require_pq: bool) -> Self {
        self.require_pq = require_pq;
        self
    }

    /// Attaches an optional TPM attestation quote + nonce header provider (`(quote_b64, nonce_hex)`).
    #[must_use]
    pub fn with_tpm_quote_provider(mut self, provider: TpmQuoteHeaderProvider) -> Self {
        self.tpm_quote_provider = Some(provider);
        self
    }

    fn build_client_config(
        &self,
        override_cert_pem: Option<&[u8]>,
    ) -> Result<Arc<ClientConfig>, SvidError> {
        let Some(materials) = &self.tls else {
            return Err(SvidError::InvalidConfig(
                "missing TLS materials for HTTPS ACME authority".to_owned(),
            ));
        };
        let (ca_pem, cert_pem, key_pem) = match materials {
            AcmeTlsMaterials::Paths {
                ca_path,
                cert_path,
                key_path,
            } => {
                let ca = read_regular_bounded(ca_path, MAX_PEM_READ_BYTES)?;
                let cert = match override_cert_pem {
                    Some(c) if !c.is_empty() => c.to_vec(),
                    _ => read_regular_bounded(cert_path, MAX_PEM_READ_BYTES)?,
                };
                let key = read_private_key_bounded(key_path, MAX_PEM_READ_BYTES)?;
                (ca, cert, key)
            }
            AcmeTlsMaterials::Inline {
                ca_pem,
                cert_pem,
                key_pem,
            } => (ca_pem.clone(), cert_pem.clone(), key_pem.clone()),
        };

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if self.require_pq {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
            ];
        }

        let mut roots = rustls::RootCertStore::empty();
        let mut root_count = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(&ca_pem) {
            let der = cert_res.map_err(|e| SvidError::Crypto(format!("parse ACME CA PEM: {e}")))?;
            roots
                .add(der)
                .map_err(|e| SvidError::Crypto(format!("add ACME CA root: {e}")))?;
            root_count = root_count.saturating_add(1);
        }
        if root_count == 0 {
            return Err(SvidError::Crypto(
                "ACME CA bundle contains zero certificates".to_owned(),
            ));
        }

        let client_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SvidError::Crypto(format!("parse client SVID cert PEM: {e}")))?;
        if client_certs.is_empty() {
            return Err(SvidError::Crypto(
                "client mTLS cert PEM contains zero certificates".to_owned(),
            ));
        }
        let client_key = PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| SvidError::Crypto(format!("parse client SVID key PEM: {e}")))?;

        let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| SvidError::Crypto(format!("TLS 1.3 config error: {e}")))?
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| SvidError::Crypto(format!("configure mTLS client auth: {e}")))?;
        Ok(Arc::new(cfg))
    }

    async fn send_http1(
        &self,
        tls_cfg: Option<&Arc<ClientConfig>>,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, SvidError> {
        let host_header = match &self.endpoint {
            AcmeEndpoint::Https { host, port, .. } => format_host_port(host, *port),
            AcmeEndpoint::Unix { .. } => "localhost".to_owned(),
        };

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        for (name, val) in extra_headers {
            if name.bytes().any(|b| b.is_ascii_control())
                || val.bytes().any(|b| b.is_ascii_control())
            {
                return Err(SvidError::InvalidConfig(format!(
                    "control character rejected in ACME HTTP header '{name}'"
                )));
            }
            req.push_str(name);
            req.push_str(": ");
            req.push_str(val);
            req.push_str("\r\n");
        }
        if !body.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        let mut wire = req.into_bytes();
        wire.extend_from_slice(body);

        let allow_empty_body = method.eq_ignore_ascii_case("HEAD");
        match &self.endpoint {
            AcmeEndpoint::Https { host, port, .. } => {
                let cfg = tls_cfg.ok_or_else(|| {
                    SvidError::InvalidConfig("HTTPS ACME request missing TLS config".to_owned())
                })?;
                let addr = format_host_port(host, *port);
                let raw = tokio::time::timeout(self.timeout, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| SvidError::Authority(format!("TCP connect timeout to {addr}")))?
                    .map_err(|e| SvidError::Authority(format!("TCP connect {addr}: {e}")))?;
                let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                    SvidError::InvalidConfig(format!("invalid ACME TLS server name '{host}'"))
                })?;
                let connector = TlsConnector::from(Arc::clone(cfg));
                let mut tls_stream =
                    tokio::time::timeout(self.timeout, connector.connect(server_name, raw))
                        .await
                        .map_err(|_| {
                            SvidError::Authority(format!("TLS 1.3 handshake timeout to {addr}"))
                        })?
                        .map_err(|e| {
                            SvidError::Authority(format!("TLS 1.3 mTLS handshake {addr}: {e}"))
                        })?;
                exchange_http1(&mut tls_stream, &wire, allow_empty_body, self.timeout).await
            }
            AcmeEndpoint::Unix { socket_path, .. } => {
                let mut stream =
                    tokio::time::timeout(self.timeout, UnixStream::connect(socket_path))
                        .await
                        .map_err(|_| {
                            SvidError::Authority(format!(
                                "UDS connect timeout to {}",
                                socket_path.display()
                            ))
                        })?
                        .map_err(|e| {
                            SvidError::Authority(format!(
                                "UDS connect {}: {e}",
                                socket_path.display()
                            ))
                        })?;
                let peer_cred = stream.peer_cred().map_err(|e| {
                    SvidError::Authority(format!(
                        "SO_PEERCRED failed on ACME UDS {}: {e}",
                        socket_path.display()
                    ))
                })?;
                if !self.allowed_uds_peer_uids.contains(&peer_cred.uid()) {
                    return Err(SvidError::Authority(format!(
                        "ACME UDS peer uid={} is not in allowlist {:?}",
                        peer_cred.uid(),
                        self.allowed_uds_peer_uids
                    )));
                }
                exchange_http1(&mut stream, &wire, allow_empty_body, self.timeout).await
            }
        }
    }

    fn base_path(&self) -> &str {
        match &self.endpoint {
            AcmeEndpoint::Https { base_path, .. } | AcmeEndpoint::Unix { base_path, .. } => {
                base_path.as_str()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce", default)]
    new_nonce: Option<String>,
    #[serde(default)]
    renew: Option<String>,
    #[serde(rename = "newOrder", default)]
    new_order: Option<String>,
}

#[derive(Debug, Serialize)]
struct AcmeRenewRequest<'a> {
    spiffe_id: &'a str,
    csr_der_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_cert_pem: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct AcmeRenewResponse {
    cert_pem: String,
    ca_pem: String,
}

#[tonic::async_trait]
impl SvidAuthority for AcmeMtlsAuthority {
    async fn renew_svid(
        &self,
        csr_der: &[u8],
        node_spiffe: &SpiffeId,
        current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError> {
        if csr_der.is_empty() {
            return Err(SvidError::Crypto("CSR DER payload is empty".to_owned()));
        }
        let tls_cfg = match &self.endpoint {
            AcmeEndpoint::Https { .. } => Some(self.build_client_config(current_cert_pem)?),
            AcmeEndpoint::Unix { .. } => None,
        };

        let base = self.base_path().to_owned();
        let dir_path = format!("{base}/directory");
        let dir_resp = self
            .send_http1(tls_cfg.as_ref(), "GET", &dir_path, &[], &[])
            .await?;
        if dir_resp.status_code != 200 {
            return Err(SvidError::Authority(format!(
                "ACME directory returned HTTP {}",
                dir_resp.status_code
            )));
        }
        let directory: AcmeDirectory = serde_json::from_slice(&dir_resp.body).map_err(|e| {
            SvidError::Authority(format!("invalid ACME directory JSON response: {e}"))
        })?;

        let nonce = if let Some(n) = dir_resp.headers.get("replay-nonce")
            && !n.is_empty()
        {
            n.clone()
        } else {
            let nonce_target = directory
                .new_nonce
                .as_deref()
                .map(|raw| normalize_endpoint_path(raw, &base))
                .transpose()?
                .unwrap_or_else(|| format!("{base}/new-nonce"));
            let nonce_resp = self
                .send_http1(tls_cfg.as_ref(), "HEAD", &nonce_target, &[], &[])
                .await?;
            if nonce_resp.status_code != 200 && nonce_resp.status_code != 204 {
                return Err(SvidError::Authority(format!(
                    "ACME new-nonce returned HTTP {}",
                    nonce_resp.status_code
                )));
            }
            nonce_resp
                .headers
                .get("replay-nonce")
                .filter(|v| !v.is_empty())
                .cloned()
                .ok_or_else(|| {
                    SvidError::Authority(
                        "ACME new-nonce response missing Replay-Nonce header".to_owned(),
                    )
                })?
        };

        let renew_target = directory
            .renew
            .as_deref()
            .or(directory.new_order.as_deref())
            .map(|raw| normalize_endpoint_path(raw, &base))
            .transpose()?
            .unwrap_or_else(|| format!("{base}/renew"));

        let spiffe_str = node_spiffe.to_string();
        let current_pem_str = match current_cert_pem {
            Some(bytes) => Some(std::str::from_utf8(bytes).map_err(|_| {
                SvidError::Crypto("current certificate PEM is not valid UTF-8".to_owned())
            })?),
            None => None,
        };
        let req_payload = AcmeRenewRequest {
            spiffe_id: &spiffe_str,
            csr_der_b64: STANDARD.encode(csr_der),
            current_cert_pem: current_pem_str,
        };
        let req_json = serde_json::to_vec(&req_payload)
            .map_err(|e| SvidError::Authority(format!("serialize ACME renew request: {e}")))?;

        let mut extra_headers_owned: Vec<(&str, String)> = vec![
            ("Replay-Nonce", nonce),
            ("X-Ibitus-Spiffe-Id", spiffe_str.clone()),
        ];
        if let Some(provider) = &self.tpm_quote_provider
            && let Some((quote_b64, quote_nonce_hex)) = provider()
        {
            extra_headers_owned.push(("X-Ibitus-Tpm-Quote", quote_b64));
            extra_headers_owned.push(("X-Ibitus-Nonce", quote_nonce_hex));
        }
        let header_refs: Vec<(&str, &str)> = extra_headers_owned
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let renew_resp = self
            .send_http1(
                tls_cfg.as_ref(),
                "POST",
                &renew_target,
                &header_refs,
                &req_json,
            )
            .await?;
        if renew_resp.status_code != 200 && renew_resp.status_code != 201 {
            return Err(SvidError::Authority(format!(
                "ACME renew returned HTTP {}",
                renew_resp.status_code
            )));
        }

        let parsed: AcmeRenewResponse = serde_json::from_slice(&renew_resp.body)
            .map_err(|e| SvidError::Authority(format!("invalid ACME renew JSON response: {e}")))?;
        let cert_pem = parsed.cert_pem.into_bytes();
        let ca_pem = parsed.ca_pem.into_bytes();
        let (_, not_after_secs) = inspect_leaf_validity(&cert_pem)?;

        Ok(RenewedSvidBundle {
            cert_pem,
            ca_pem,
            expires_unix_ms: not_after_secs.saturating_mul(1000),
        })
    }
}

/// Configuration for [`SvidRotator`].
#[derive(Debug, Clone)]
pub struct SvidRotatorConfig {
    /// SPIFFE ID requested in the CSR SAN and verified on returned leaf certificates.
    pub spiffe_id: SpiffeId,
    /// Optional DNS SANs included in the generated CSR alongside the SPIFFE URI SAN.
    pub dns_names: Vec<String>,
    /// Optional IP SANs included in the generated CSR alongside the SPIFFE URI SAN.
    pub ip_sans: Vec<IpAddr>,
    /// Require renewed leaf certificates to include the `serverAuth` ExtendedKeyUsage.
    pub require_server_auth: bool,
    /// Active server/node X.509-SVID certificate PEM path (`0644`).
    pub cert_path: PathBuf,
    /// Active private key PEM path (`0600`).
    pub key_path: PathBuf,
    /// Active SPIFFE trust bundle CA certificate(s) PEM path (`0644`).
    pub ca_path: PathBuf,
    /// Runtime SVID status JSON path (`0644`, default `/run/ibitus/arond-svid-status.json`).
    pub status_path: PathBuf,
    /// Minimum renewal lead time before `notAfter` in seconds.
    pub renew_before_secs: u64,
    /// Background polling interval between expiration checks.
    pub poll_interval: Duration,
}

impl SvidRotatorConfig {
    /// Builds a configuration with default renewal lead time (`300s`), poll interval (`30s`),
    /// and mandatory `serverAuth` EKU verification.
    #[must_use]
    pub fn new(
        spiffe_id: SpiffeId,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        ca_path: impl Into<PathBuf>,
        status_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            spiffe_id,
            dns_names: Vec::new(),
            ip_sans: Vec::new(),
            require_server_auth: true,
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            ca_path: ca_path.into(),
            status_path: status_path.into(),
            renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
            poll_interval: DEFAULT_SVID_POLL_INTERVAL,
        }
    }
}

/// Automatic X.509-SVID rotator enforcing fail-closed clock readiness, fresh ephemeral ECDSA P-256
/// keypairs, strict SPIFFE/SPKI validation, and atomic `O_NOFOLLOW` credential updates.
pub struct SvidRotator {
    config: SvidRotatorConfig,
    authority: Arc<dyn SvidAuthority>,
    clock: Arc<dyn ClockProbe>,
    rotate_lock: Mutex<()>,
}

impl SvidRotator {
    /// Creates a new [`SvidRotator`] backed by `authority` and `clock`.
    #[must_use]
    pub fn new(
        config: SvidRotatorConfig,
        authority: Arc<dyn SvidAuthority>,
        clock: Arc<dyn ClockProbe>,
    ) -> Self {
        Self {
            config,
            authority,
            clock,
            rotate_lock: Mutex::new(()),
        }
    }

    /// Returns the rotator configuration.
    #[must_use]
    pub fn config(&self) -> &SvidRotatorConfig {
        &self.config
    }

    /// Evaluates whether the active leaf certificate at `cert_path` is missing, unreadable,
    /// invalid, or has reached its renewal deadline (`notAfter - max(lifetime / 3, renew_before_secs)`).
    pub fn needs_renewal(&self) -> bool {
        let Ok(pem) = read_regular_bounded(&self.config.cert_path, MAX_PEM_READ_BYTES) else {
            return true;
        };
        let Ok((not_before, not_after)) = inspect_leaf_validity(&pem) else {
            return true;
        };
        if not_after <= not_before {
            return true;
        }
        let now = self.clock.now_unix_secs();
        let deadline =
            compute_renewal_deadline_secs(not_before, not_after, self.config.renew_before_secs);
        now >= deadline
    }

    /// Synchronizes `status_path` with the currently active leaf certificate on disk (preserving
    /// `last_rotated_unix_ms` when already present).
    pub fn sync_status_from_disk(
        &self,
        renewal_error: Option<String>,
    ) -> Result<SvidRuntimeStatus, SvidError> {
        let existing = read_svid_status(&self.config.status_path);
        let not_after_unix_ms = read_regular_bounded(&self.config.cert_path, MAX_PEM_READ_BYTES)
            .ok()
            .and_then(|pem| inspect_leaf_validity(&pem).ok())
            .map_or_else(
                || existing.as_ref().map_or(0, |s| s.not_after_unix_ms),
                |(_, not_after)| not_after.saturating_mul(1000),
            );
        let status = SvidRuntimeStatus {
            spiffe_id: self.config.spiffe_id.to_string(),
            not_after_unix_ms,
            last_rotated_unix_ms: existing.and_then(|s| s.last_rotated_unix_ms),
            renewal_error,
        };
        write_svid_status(&self.config.status_path, &status)?;
        Ok(status)
    }

    /// Checks whether renewal is due and, if so, performs one fail-closed rotation cycle under
    /// `rotate_lock`. Returns `Ok(Some(status))` if rotated, `Ok(None)` if active SVID is valid.
    pub async fn maybe_rotate(&self) -> Result<Option<SvidRuntimeStatus>, SvidError> {
        let _guard = self.rotate_lock.lock().await;
        if !self.needs_renewal() {
            let _ = self.sync_status_from_disk(None);
            return Ok(None);
        }
        self.rotate_once_locked().await.map(Some)
    }

    /// Executes one full X.509-SVID rotation cycle regardless of remaining certificate lifetime.
    pub async fn rotate_once(&self) -> Result<SvidRuntimeStatus, SvidError> {
        let _guard = self.rotate_lock.lock().await;
        self.rotate_once_locked().await
    }

    async fn rotate_once_locked(&self) -> Result<SvidRuntimeStatus, SvidError> {
        match self.rotate_once_inner().await {
            Ok(status) => Ok(status),
            Err(err) => {
                if validate_write_target_nofollow(&self.config.status_path).is_ok() {
                    let _ = self.sync_status_from_disk(Some(err.to_string()));
                }
                Err(err)
            }
        }
    }

    async fn rotate_once_inner(&self) -> Result<SvidRuntimeStatus, SvidError> {
        self.validate_all_write_targets()?;

        let clock_report = self.clock.check();
        if !clock_report.synchronized || clock_report.clock_skew_blocked {
            return Err(SvidError::ClockSkewBlocked(format!(
                "source={}, offset_micros={}",
                clock_report.source_daemon, clock_report.estimated_offset_micros
            )));
        }

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| SvidError::Crypto(format!("generate ECDSA P-256 keypair: {e}")))?;
        let key_pem = Zeroizing::new(key_pair.serialize_pem());
        let expected_spki = key_pair.subject_public_key_info();

        let spiffe_str = self.config.spiffe_id.to_string();
        let mut params = CertificateParams::new(self.config.dns_names.clone())
            .map_err(|e| SvidError::Crypto(format!("build CSR params: {e}")))?;
        params
            .distinguished_name
            .push(DnType::CommonName, spiffe_str.clone());
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let uri_ia5 = spiffe_str
            .as_str()
            .try_into()
            .map_err(|e| SvidError::InvalidConfig(format!("invalid SPIFFE SAN URI: {e}")))?;
        params.subject_alt_names.push(SanType::URI(uri_ia5));
        for ip in &self.config.ip_sans {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }

        let csr = params
            .serialize_request(&key_pair)
            .map_err(|e| SvidError::Crypto(format!("serialize PKCS#10 CSR: {e}")))?;
        drop(key_pair);

        let current_cert_pem =
            read_regular_bounded(&self.config.cert_path, MAX_PEM_READ_BYTES).ok();

        let bundle = self
            .authority
            .renew_svid(
                csr.der(),
                &self.config.spiffe_id,
                current_cert_pem.as_deref(),
            )
            .await?;

        let existing_ca_pem = match fs::symlink_metadata(&self.config.ca_path) {
            Ok(_) => Some(read_regular_bounded(
                &self.config.ca_path,
                MAX_PEM_READ_BYTES,
            )?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(SvidError::Io(format!(
                    "stat existing CA '{}': {err}",
                    self.config.ca_path.display()
                )));
            }
        };

        let now_secs = self.clock.now_unix_secs();
        let not_after_secs = validate_renewed_bundle_strict(
            &bundle,
            &expected_spki,
            &self.config.spiffe_id,
            &self.config.dns_names,
            &self.config.ip_sans,
            self.config.require_server_auth,
            existing_ca_pem.as_deref(),
            now_secs,
        )?;

        // Re-verify all 4 target paths and parents before writing any file so a symlink at any
        // path fails atomically without leaving ca.pem, server.key, server.pem, or status out of sync.
        self.validate_all_write_targets()?;

        commit_rotated_files_atomic(&[
            (&self.config.ca_path, &bundle.ca_pem, 0o644),
            (&self.config.key_path, key_pem.as_bytes(), 0o600),
            (&self.config.cert_path, &bundle.cert_pem, 0o644),
        ])?;

        let now_ms = now_secs.saturating_mul(1000);
        let status = SvidRuntimeStatus {
            spiffe_id: spiffe_str,
            not_after_unix_ms: not_after_secs.saturating_mul(1000),
            last_rotated_unix_ms: Some(now_ms),
            renewal_error: None,
        };
        write_svid_status(&self.config.status_path, &status)?;

        tracing::info!(
            spiffe_id = %status.spiffe_id,
            not_after_unix_ms = status.not_after_unix_ms,
            "rotated X.509-SVID credentials atomically"
        );
        Ok(status)
    }

    fn validate_all_write_targets(&self) -> Result<(), SvidError> {
        for path in [
            &self.config.ca_path,
            &self.config.key_path,
            &self.config.cert_path,
            &self.config.status_path,
        ] {
            validate_write_target_nofollow(path)?;
        }
        Ok(())
    }

    /// Runs the periodic renewal loop until `shutdown` resolves.
    pub async fn run<F>(self: Arc<Self>, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        let _ = self.sync_status_from_disk(None);
        if let Err(err) = self.maybe_rotate().await {
            tracing::warn!(error = %err, "initial SVID rotation check failed");
        }

        let mut ticker = tokio::time::interval(self.config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("shutting down SVID rotator loop");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(err) = self.maybe_rotate().await {
                        tracing::warn!(error = %err, "SVID rotation attempt failed");
                    }
                }
            }
        }
    }
}

/// Computes the Unix epoch deadline (seconds) when renewal triggers:
/// `not_after - max((not_after - not_before) / 3, renew_before_secs)`.
#[must_use]
pub fn compute_renewal_deadline_secs(
    not_before_secs: u64,
    not_after_secs: u64,
    renew_before_secs: u64,
) -> u64 {
    let lifetime = not_after_secs.saturating_sub(not_before_secs);
    let third = lifetime / 3;
    let lead = third.max(renew_before_secs);
    not_after_secs.saturating_sub(lead)
}

/// Parses the leaf X.509 certificate in `cert_pem` and returns `(not_before_unix_secs, not_after_unix_secs)`.
pub fn inspect_leaf_validity(cert_pem: &[u8]) -> Result<(u64, u64), SvidError> {
    let leaf = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| SvidError::Validation("PEM contains no certificate".to_owned()))?
        .map_err(|e| SvidError::Validation(format!("parse leaf PEM: {e}")))?;
    let (_, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| SvidError::Validation(format!("parse leaf X.509 DER: {e}")))?;
    let not_before = u64::try_from(cert.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("leaf notBefore before Unix epoch".to_owned()))?;
    let not_after = u64::try_from(cert.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("leaf notAfter before Unix epoch".to_owned()))?;
    Ok((not_before, not_after))
}

/// Validates a renewed SVID bundle against the generated public key SPKI, expected SPIFFE ID,
/// RFC 5280 BasicConstraints/KU/EKU, cryptographic leaf->intermediate->CA chain, and validity window.
pub fn validate_renewed_bundle(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    now_secs: u64,
) -> Result<u64, SvidError> {
    validate_renewed_bundle_with_policy(
        bundle,
        expected_spki_der,
        expected_spiffe,
        &[],
        None,
        now_secs,
    )
}

/// Validates a renewed SVID bundle with full DNS SAN allowlist and CA cross-sign pinning against
/// `existing_ca_pem` (if already present on disk), requiring `serverAuth` EKU.
pub fn validate_renewed_bundle_with_policy(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    expected_dns_names: &[String],
    existing_ca_pem: Option<&[u8]>,
    now_secs: u64,
) -> Result<u64, SvidError> {
    validate_renewed_bundle_strict(
        bundle,
        expected_spki_der,
        expected_spiffe,
        expected_dns_names,
        &[],
        true,
        existing_ca_pem,
        now_secs,
    )
}

/// Validates a renewed SVID bundle with DNS/IP SAN allowlist + presence checks, explicit
/// `serverAuth` EKU enforcement, and CA cross-sign pinning against `existing_ca_pem`.
#[allow(clippy::too_many_arguments)]
pub fn validate_renewed_bundle_strict(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    expected_dns_names: &[String],
    expected_ip_sans: &[IpAddr],
    require_server_auth: bool,
    existing_ca_pem: Option<&[u8]>,
    now_secs: u64,
) -> Result<u64, SvidError> {
    const MAX_CHAIN_INTERMEDIATES: usize = 6;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle.cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SvidError::Validation(format!("parse renewed cert PEM: {e}")))?;
    let leaf = certs.first().ok_or_else(|| {
        SvidError::Validation("renewed cert_pem contains no certificates".to_owned())
    })?;
    if certs.len().saturating_sub(1) > MAX_CHAIN_INTERMEDIATES {
        return Err(SvidError::Validation(format!(
            "renewed certificate chain exceeds {MAX_CHAIN_INTERMEDIATES} intermediates"
        )));
    }

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle.ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SvidError::Validation(format!("parse renewed CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(SvidError::Validation(
            "renewed ca_pem contains no CA certificates".to_owned(),
        ));
    }

    let mut parsed_cas: Vec<X509Certificate<'_>> = Vec::with_capacity(ca_certs.len());
    for ca in &ca_certs {
        let (_, parsed_ca) = parse_x509_certificate(ca.as_ref())
            .map_err(|e| SvidError::Validation(format!("invalid CA X.509 DER: {e}")))?;
        validate_ca_cert_constraints(&parsed_ca, now_secs)?;
        parsed_cas.push(parsed_ca);
    }

    let mut parsed_chain: Vec<X509Certificate<'_>> = Vec::with_capacity(certs.len());
    for der in &certs {
        let (_, parsed) = parse_x509_certificate(der.as_ref())
            .map_err(|e| SvidError::Validation(format!("parse renewed chain X.509 DER: {e}")))?;
        parsed_chain.push(parsed);
    }
    let parsed_leaf = parsed_chain
        .first()
        .ok_or_else(|| SvidError::Validation("missing leaf cert".to_owned()))?;

    if parsed_leaf.public_key().raw != expected_spki_der {
        return Err(SvidError::Validation(
            "renewed leaf public key does not match generated ephemeral keypair".to_owned(),
        ));
    }
    if parsed_leaf.is_ca() {
        return Err(SvidError::Validation(
            "renewed leaf certificate must not have BasicConstraints CA=TRUE".to_owned(),
        ));
    }

    let ku = parsed_leaf
        .key_usage()
        .map_err(|e| SvidError::Validation(format!("parse leaf KeyUsage: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing KeyUsage extension".to_owned())
        })?;
    if !ku.value.digital_signature() || ku.value.key_cert_sign() || ku.value.crl_sign() {
        return Err(SvidError::Validation(
            "renewed leaf KeyUsage must include digitalSignature and exclude keyCertSign/cRLSign"
                .to_owned(),
        ));
    }

    let eku = parsed_leaf
        .extended_key_usage()
        .map_err(|e| SvidError::Validation(format!("parse leaf ExtendedKeyUsage: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing ExtendedKeyUsage extension".to_owned())
        })?;
    if eku.value.any {
        return Err(SvidError::Validation(
            "renewed leaf ExtendedKeyUsage must not include anyExtendedKeyUsage".to_owned(),
        ));
    }
    if require_server_auth {
        if !eku.value.server_auth {
            return Err(SvidError::Validation(
                "renewed server SVID leaf ExtendedKeyUsage must include serverAuth".to_owned(),
            ));
        }
    } else if !eku.value.server_auth && !eku.value.client_auth {
        return Err(SvidError::Validation(
            "renewed leaf ExtendedKeyUsage must include serverAuth or clientAuth".to_owned(),
        ));
    }

    let san = parsed_leaf
        .subject_alternative_name()
        .map_err(|e| SvidError::Validation(format!("parse leaf SAN: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing SubjectAlternativeName".to_owned())
        })?;
    let mut matched_uri: Option<&str> = None;
    let mut seen_dns: Vec<String> = Vec::new();
    let mut seen_ips: Vec<IpAddr> = Vec::new();
    for gn in &san.value.general_names {
        match gn {
            GeneralName::URI(uri) => {
                if matched_uri.is_some() {
                    return Err(SvidError::Validation(
                        "renewed leaf contains multiple URI SAN entries".to_owned(),
                    ));
                }
                matched_uri = Some(*uri);
            }
            GeneralName::DNSName(dns) => {
                let allowed = expected_dns_names
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(dns));
                if !allowed {
                    return Err(SvidError::Validation(format!(
                        "renewed leaf contains unexpected DNS SAN '{dns}'"
                    )));
                }
                seen_dns.push(dns.to_ascii_lowercase());
            }
            GeneralName::IPAddress(raw) => {
                let ip = match raw.len() {
                    4 => {
                        let arr: [u8; 4] = (*raw).try_into().map_err(|_| {
                            SvidError::Validation("invalid IPv4 SAN byte length".to_owned())
                        })?;
                        IpAddr::from(arr)
                    }
                    16 => {
                        let arr: [u8; 16] = (*raw).try_into().map_err(|_| {
                            SvidError::Validation("invalid IPv6 SAN byte length".to_owned())
                        })?;
                        IpAddr::from(arr)
                    }
                    len => {
                        return Err(SvidError::Validation(format!(
                            "renewed leaf contains invalid IP SAN byte length {len}"
                        )));
                    }
                };
                if !expected_ip_sans.contains(&ip) {
                    return Err(SvidError::Validation(format!(
                        "renewed leaf contains unexpected IP SAN '{ip}'"
                    )));
                }
                seen_ips.push(ip);
            }
            other => {
                return Err(SvidError::Validation(format!(
                    "renewed leaf contains disallowed SAN entry type: {other:?}"
                )));
            }
        }
    }
    for req_dns in expected_dns_names {
        let lower = req_dns.to_ascii_lowercase();
        if !seen_dns.iter().any(|d| d == &lower) {
            return Err(SvidError::Validation(format!(
                "renewed leaf missing requested DNS SAN '{req_dns}'"
            )));
        }
    }
    for req_ip in expected_ip_sans {
        if !seen_ips.contains(req_ip) {
            return Err(SvidError::Validation(format!(
                "renewed leaf missing requested IP SAN '{req_ip}'"
            )));
        }
    }
    let first_uri = matched_uri
        .ok_or_else(|| SvidError::Validation("renewed leaf missing SPIFFE URI SAN".to_owned()))?;
    let parsed_spiffe = SpiffeId::parse(first_uri)
        .map_err(|e| SvidError::Validation(format!("invalid leaf SPIFFE SAN: {e}")))?;
    if &parsed_spiffe != expected_spiffe {
        return Err(SvidError::Validation(format!(
            "renewed leaf SPIFFE SAN '{parsed_spiffe}' != expected '{expected_spiffe}'"
        )));
    }

    let not_before = u64::try_from(parsed_leaf.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("leaf notBefore before Unix epoch".to_owned()))?;
    let not_after = u64::try_from(parsed_leaf.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("leaf notAfter before Unix epoch".to_owned()))?;
    if not_after <= not_before {
        return Err(SvidError::Validation(
            "renewed leaf notAfter <= notBefore".to_owned(),
        ));
    }
    if not_after <= now_secs {
        return Err(SvidError::Validation(
            "renewed leaf certificate is already expired".to_owned(),
        ));
    }
    if not_before > now_secs.saturating_add(LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS) {
        return Err(SvidError::Validation(
            "renewed leaf certificate is not yet valid".to_owned(),
        ));
    }

    // Verify intermediates' CA constraints, pathLen, and leaf -> intermediate -> root CA signatures.
    for (idx, inter) in parsed_chain.iter().enumerate().skip(1) {
        validate_ca_cert_constraints(inter, now_secs)?;
        let subordinate_cas = idx.saturating_sub(1);
        if let Some(bc) = inter.basic_constraints().map_err(|e| {
            SvidError::Validation(format!("parse intermediate BasicConstraints: {e}"))
        })? && let Some(max_len) = bc.value.path_len_constraint
            && subordinate_cas > usize::try_from(max_len).unwrap_or(usize::MAX)
        {
            return Err(SvidError::Validation(
                "intermediate BasicConstraints pathLenConstraint exceeded".to_owned(),
            ));
        }
    }
    for pair in parsed_chain.windows(2) {
        let child = &pair[0];
        let parent = &pair[1];
        if child.issuer() != parent.subject() {
            return Err(SvidError::Validation(
                "certificate chain issuer DN does not match parent subject DN".to_owned(),
            ));
        }
        child
            .verify_signature(Some(parent.public_key()))
            .map_err(|e| {
                SvidError::Validation(format!("certificate chain signature invalid: {e}"))
            })?;
    }
    let top = parsed_chain
        .last()
        .ok_or_else(|| SvidError::Validation("missing chain top certificate".to_owned()))?;
    let subordinate_cas_below_root = parsed_chain.len().saturating_sub(1);
    let anchored = parsed_cas.iter().any(|ca| {
        if top.issuer() != ca.subject() {
            return false;
        }
        if let Ok(Some(bc)) = ca.basic_constraints()
            && let Some(max_len) = bc.value.path_len_constraint
            && subordinate_cas_below_root > usize::try_from(max_len).unwrap_or(usize::MAX)
        {
            return false;
        }
        top.verify_signature(Some(ca.public_key())).is_ok()
    });
    if !anchored {
        return Err(SvidError::Validation(
            "renewed leaf chain is not signed by any CA in renewed ca_pem".to_owned(),
        ));
    }

    // Refuse blind replacement of an existing CA trust bundle unless every new CA either matches
    // an existing CA byte-for-byte or is cross-signed by an existing CA.
    if let Some(old_pem) = existing_ca_pem {
        let old_der: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(old_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SvidError::Validation(format!("parse existing CA PEM: {e}")))?;
        if old_der.is_empty() {
            return Err(SvidError::Validation(
                "existing ca_path contains zero certificates".to_owned(),
            ));
        }
        let mut old_parsed = Vec::with_capacity(old_der.len());
        for d in &old_der {
            let (_, c) = parse_x509_certificate(d.as_ref())
                .map_err(|e| SvidError::Validation(format!("parse existing CA DER: {e}")))?;
            old_parsed.push(c);
        }
        for (new_der, new_ca) in ca_certs.iter().zip(parsed_cas.iter()) {
            let pinned_exact = old_der.iter().any(|old| old.as_ref() == new_der.as_ref());
            let cross_signed = old_parsed.iter().any(|old_ca| {
                new_ca.issuer() == old_ca.subject()
                    && new_ca.verify_signature(Some(old_ca.public_key())).is_ok()
            });
            if !pinned_exact && !cross_signed {
                return Err(SvidError::Validation(
                    "renewed ca_pem introduces unanchored CA not matching or cross-signed by existing ca_path"
                        .to_owned(),
                ));
            }
        }
    }

    let _ = leaf;
    Ok(not_after)
}

fn validate_ca_cert_constraints(
    cert: &X509Certificate<'_>,
    now_secs: u64,
) -> Result<(), SvidError> {
    let bc = cert
        .basic_constraints()
        .map_err(|e| SvidError::Validation(format!("parse CA BasicConstraints: {e}")))?;
    if !matches!(
        bc.map(|ext| ext.value),
        Some(BasicConstraints { ca: true, .. })
    ) {
        return Err(SvidError::Validation(
            "CA certificate missing BasicConstraints CA=TRUE".to_owned(),
        ));
    }
    let ku = cert
        .key_usage()
        .map_err(|e| SvidError::Validation(format!("parse CA KeyUsage: {e}")))?
        .ok_or_else(|| SvidError::Validation("CA certificate missing KeyUsage".to_owned()))?;
    if !ku.value.key_cert_sign() {
        return Err(SvidError::Validation(
            "CA certificate KeyUsage missing keyCertSign".to_owned(),
        ));
    }
    let nb = u64::try_from(cert.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("CA notBefore before Unix epoch".to_owned()))?;
    let na = u64::try_from(cert.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("CA notAfter before Unix epoch".to_owned()))?;
    if na <= nb
        || now_secs >= na
        || nb > now_secs.saturating_add(LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS)
    {
        return Err(SvidError::Validation(
            "CA certificate is expired or not yet valid".to_owned(),
        ));
    }
    Ok(())
}

/// Safely reads a private key regular non-symlink file up to `max_bytes`, requiring strict `0600`
/// permissions (no group/other bits), into zeroizing memory.
pub fn read_private_key_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, SvidError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SvidError::Io(format!("open '{}': {e}", path.display())))?;
    let st = fstat(&fd).map_err(|e| SvidError::Io(format!("fstat '{}': {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SvidError::Io(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(SvidError::Io(format!(
            "private key '{}' has overly permissive mode {:o} (must be 0600)",
            path.display(),
            st.st_mode & 0o777
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(SvidError::Io(format!(
            "'{}' exceeds maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SvidError::Io(format!("read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(SvidError::Io(format!(
            "'{}' exceeded maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Safely reads a regular non-symlink file up to `max_bytes` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SvidError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SvidError::Io(format!("open '{}': {e}", path.display())))?;
    let st = fstat(&fd).map_err(|e| SvidError::Io(format!("fstat '{}': {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SvidError::Io(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(SvidError::Io(format!(
            "'{}' exceeds maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SvidError::Io(format!("read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(SvidError::Io(format!(
            "'{}' exceeded maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Reads and parses [`SvidRuntimeStatus`] safely via `O_NOFOLLOW` if present.
#[must_use]
pub fn read_svid_status(path: &Path) -> Option<SvidRuntimeStatus> {
    let bytes = read_regular_bounded(path, MAX_STATUS_READ_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Atomically writes [`SvidRuntimeStatus`] JSON (`0644`) to `path`.
pub fn write_svid_status(path: &Path, status: &SvidRuntimeStatus) -> Result<(), SvidError> {
    let mut payload = serde_json::to_vec_pretty(status)
        .map_err(|e| SvidError::Io(format!("serialize SVID status: {e}")))?;
    payload.push(b'\n');
    atomic_write_file_nofollow(path, &payload, 0o644)
}

fn validate_write_target_nofollow(path: &Path) -> Result<(), SvidError> {
    if path.as_os_str().is_empty() {
        return Err(SvidError::InvalidConfig(
            "target file path must not be empty".to_owned(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SvidError::Io(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        )));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(SvidError::Io(format!(
            "refusing symlink parent directory '{}'",
            parent.display()
        )));
    }
    Ok(())
}

fn stage_atomic_temp_file(path: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf, SvidError> {
    validate_write_target_nofollow(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| SvidError::Io(format!("create parent '{}': {e}", parent.display())))?;

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("svid-file");
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| SvidError::Io(format!("create temp '{}': {e}", tmp_path.display())))?;

    let write_res = (|| -> Result<(), SvidError> {
        file.write_all(bytes)
            .map_err(|e| SvidError::Io(format!("write temp '{}': {e}", tmp_path.display())))?;
        fchmod(&file, Mode::from_raw_mode(mode))
            .map_err(|e| SvidError::Io(format!("fchmod temp '{}': {e}", tmp_path.display())))?;
        file.sync_all()
            .map_err(|e| SvidError::Io(format!("sync temp '{}': {e}", tmp_path.display())))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SvidError::Io(format!(
            "chmod temp '{}': {err}",
            tmp_path.display()
        )));
    }
    Ok(tmp_path)
}

fn sync_parent_dir(path: &Path) {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(dir_fd) = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let dir_file = File::from(dir_fd);
        let _ = dir_file.sync_all();
    }
}

fn snapshot_existing_secret(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, SvidError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_regular_bounded(path, MAX_PEM_READ_BYTES)
            .map(Zeroizing::new)
            .map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SvidError::Io(format!(
            "snapshot '{}': {err}",
            path.display()
        ))),
    }
}

fn commit_rotated_files_atomic(targets: &[(&Path, &[u8], u32)]) -> Result<(), SvidError> {
    let mut snapshots = Vec::with_capacity(targets.len());
    for (path, _, _) in targets {
        snapshots.push(snapshot_existing_secret(path)?);
    }

    let mut staged: Vec<PathBuf> = Vec::with_capacity(targets.len());
    for (path, bytes, mode) in targets {
        match stage_atomic_temp_file(path, bytes, *mode) {
            Ok(tmp) => staged.push(tmp),
            Err(err) => {
                for leftover in staged {
                    let _ = fs::remove_file(&leftover);
                }
                return Err(err);
            }
        }
    }

    let mut committed_count = 0usize;
    for (idx, ((path, _, _), tmp)) in targets.iter().zip(staged.iter()).enumerate() {
        if let Err(err) = fs::rename(tmp, path) {
            for leftover in staged.iter().skip(idx) {
                let _ = fs::remove_file(leftover);
            }
            for back in 0..committed_count {
                let (prev_path, _, prev_mode) = targets[back];
                match &snapshots[back] {
                    Some(prev_bytes) => {
                        let _ = atomic_write_file_nofollow(prev_path, prev_bytes, prev_mode);
                    }
                    None => {
                        let _ = fs::remove_file(prev_path);
                    }
                }
                sync_parent_dir(prev_path);
            }
            return Err(SvidError::Io(format!(
                "rename '{}' -> '{}' failed (rolled back {committed_count} file(s)): {err}",
                tmp.display(),
                path.display()
            )));
        }
        committed_count = committed_count.saturating_add(1);
    }

    for (path, _, _) in targets {
        sync_parent_dir(path);
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` using an `O_NOFOLLOW | O_EXCL` temporary file in the same
/// parent directory, explicit `fchmod` (`mode`), `sync_all()`, and `rename()`.
pub fn atomic_write_file_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SvidError> {
    let tmp_path = stage_atomic_temp_file(path, bytes, mode)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SvidError::Io(format!(
            "rename '{}' -> '{}': {err}",
            tmp_path.display(),
            path.display()
        )));
    }
    sync_parent_dir(path);
    Ok(())
}

struct HttpResponse {
    status_code: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
    allow_empty_body: bool,
    timeout: Duration,
) -> Result<HttpResponse, SvidError> {
    tokio::time::timeout(timeout, async {
        stream
            .write_all(req)
            .await
            .map_err(|e| SvidError::Authority(format!("HTTP write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| SvidError::Authority(format!("HTTP flush failed: {e}")))?;

        let mut buf = Vec::with_capacity(4_096);
        let mut chunk = vec![0u8; 4_096];
        let header_end = loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| SvidError::Authority(format!("HTTP read failed: {e}")))?;
            if n == 0 {
                return Err(SvidError::Authority(
                    "unexpected EOF before HTTP response headers".to_owned(),
                ));
            }
            if let Some(s) = chunk.get(..n) {
                buf.extend_from_slice(s);
            }
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err(SvidError::Authority(
                    "HTTP response headers exceeded 16 KiB limit".to_owned(),
                ));
            }
        };

        let header_bytes = buf
            .get(..header_end)
            .ok_or_else(|| SvidError::Authority("HTTP header slice out of bounds".to_owned()))?;
        let header_str = std::str::from_utf8(header_bytes)
            .map_err(|_| SvidError::Authority("non-UTF-8 HTTP response headers".to_owned()))?;
        let (status_code, headers) = parse_http_headers(header_str)?;

        let mut body_raw = buf.split_off(header_end.saturating_add(4));
        if allow_empty_body {
            return Ok(HttpResponse {
                status_code,
                headers,
                body: Vec::new(),
            });
        }

        let is_chunked = match headers.get("transfer-encoding") {
            Some(te) => {
                let tokens: Vec<String> = te
                    .split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect();
                if tokens.as_slice() != ["chunked"] {
                    return Err(SvidError::Authority(format!(
                        "unsupported Transfer-Encoding header '{te}'"
                    )));
                }
                true
            }
            None => false,
        };
        let content_length = headers
            .get("content-length")
            .map(|v| {
                v.parse::<u64>().map_err(|_| {
                    SvidError::Authority(format!("invalid Content-Length header '{v}'"))
                })
            })
            .transpose()?;

        if is_chunked && content_length.is_some() {
            return Err(SvidError::Authority(
                "conflicting Transfer-Encoding and Content-Length headers".to_owned(),
            ));
        }

        if let Some(cl) = content_length
            && cl > MAX_HTTP_BODY_BYTES
        {
            return Err(SvidError::Authority(
                "HTTP response Content-Length exceeds 1 MiB limit".to_owned(),
            ));
        }

        let body = loop {
            if let Some(cl) = content_length
                && u64::try_from(body_raw.len()).unwrap_or(u64::MAX) >= cl
            {
                let cl_usize = usize::try_from(cl).unwrap_or(usize::MAX);
                body_raw.truncate(cl_usize);
                break body_raw;
            }
            if is_chunked
                && let ChunkedState::Complete(decoded) =
                    try_decode_chunked_body(&body_raw, MAX_HTTP_BODY_BYTES)?
            {
                break decoded;
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| SvidError::Authority(format!("HTTP body read failed: {e}")))?;
            if n == 0 {
                if is_chunked {
                    match try_decode_chunked_body(&body_raw, MAX_HTTP_BODY_BYTES)? {
                        ChunkedState::Complete(decoded) => break decoded,
                        ChunkedState::Incomplete => {
                            return Err(SvidError::Authority(
                                "truncated chunked HTTP response body".to_owned(),
                            ));
                        }
                    }
                }
                if let Some(cl) = content_length
                    && u64::try_from(body_raw.len()).unwrap_or(u64::MAX) < cl
                {
                    return Err(SvidError::Authority(format!(
                        "truncated HTTP response body: received {} of {cl} bytes",
                        body_raw.len()
                    )));
                }
                if u64::try_from(body_raw.len()).unwrap_or(u64::MAX) > MAX_HTTP_BODY_BYTES {
                    return Err(SvidError::Authority(
                        "HTTP response body exceeded 1 MiB limit".to_owned(),
                    ));
                }
                break body_raw;
            }
            if let Some(s) = chunk.get(..n) {
                body_raw.extend_from_slice(s);
            }
            if u64::try_from(body_raw.len()).unwrap_or(u64::MAX)
                > MAX_HTTP_BODY_BYTES.saturating_add(65_536)
            {
                return Err(SvidError::Authority(
                    "HTTP response body exceeded 1 MiB limit".to_owned(),
                ));
            }
        };

        Ok(HttpResponse {
            status_code,
            headers,
            body,
        })
    })
    .await
    .map_err(|_| SvidError::Authority("HTTP/1.1 exchange timed out".to_owned()))?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_headers(raw: &str) -> Result<(u16, BTreeMap<String, String>), SvidError> {
    let mut lines = raw.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| SvidError::Authority("missing HTTP status line".to_owned()))?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            SvidError::Authority(format!("malformed HTTP status line '{status_line}'"))
        })?;
    let mut map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((code, map))
}

enum ChunkedState {
    Complete(Vec<u8>),
    Incomplete,
}

fn try_decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<ChunkedState, SvidError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rest) = raw.get(pos..) else {
            return Ok(ChunkedState::Incomplete);
        };
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(ChunkedState::Incomplete);
        };
        let size_line = std::str::from_utf8(rest.get(..crlf).unwrap_or(&[]))
            .map_err(|_| SvidError::Authority("invalid chunk size UTF-8".to_owned()))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SvidError::Authority(format!("invalid chunk size '{hex}'")));
        }
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| SvidError::Authority(format!("invalid chunk size '{hex}'")))?;
        pos = pos
            .checked_add(crlf)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| SvidError::Authority("chunked offset overflow".to_owned()))?;
        if size == 0 {
            let trailer_start = pos;
            loop {
                let Some(trailer_rest) = raw.get(pos..) else {
                    return Ok(ChunkedState::Incomplete);
                };
                if trailer_rest.len() > MAX_HTTP_HEADER_BYTES.saturating_add(2) {
                    return Err(SvidError::Authority(
                        "chunked trailer section exceeded 16 KiB limit".to_owned(),
                    ));
                }
                if trailer_rest.starts_with(b"\r\n") {
                    pos = pos.checked_add(2).ok_or_else(|| {
                        SvidError::Authority("chunked trailer offset overflow".to_owned())
                    })?;
                    if pos != raw.len() {
                        return Err(SvidError::Authority(
                            "unexpected trailing bytes after chunked body".to_owned(),
                        ));
                    }
                    return Ok(ChunkedState::Complete(out));
                }
                let Some(line_end) = trailer_rest.windows(2).position(|w| w == b"\r\n") else {
                    if trailer_rest.contains(&b'\n') {
                        return Err(SvidError::Authority(
                            "invalid bare LF in chunked trailer".to_owned(),
                        ));
                    }
                    return Ok(ChunkedState::Incomplete);
                };
                if trailer_rest
                    .get(..line_end)
                    .is_some_and(|line| line.contains(&b'\n') || line.contains(&b'\r'))
                {
                    return Err(SvidError::Authority(
                        "invalid bare CR/LF in chunked trailer".to_owned(),
                    ));
                }
                pos = pos
                    .checked_add(line_end)
                    .and_then(|v| v.checked_add(2))
                    .ok_or_else(|| {
                        SvidError::Authority("chunked trailer offset overflow".to_owned())
                    })?;
                if pos.saturating_sub(trailer_start) > MAX_HTTP_HEADER_BYTES {
                    return Err(SvidError::Authority(
                        "chunked trailer section exceeded 16 KiB limit".to_owned(),
                    ));
                }
            }
        }
        let next_total = out
            .len()
            .checked_add(size)
            .ok_or_else(|| SvidError::Authority("chunked body size overflow".to_owned()))?;
        if u64::try_from(next_total).unwrap_or(u64::MAX) > max_bytes {
            return Err(SvidError::Authority(
                "chunked body exceeded maximum size".to_owned(),
            ));
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| SvidError::Authority("chunk offset overflow".to_owned()))?;
        let after_crlf = end
            .checked_add(2)
            .ok_or_else(|| SvidError::Authority("chunk CRLF offset overflow".to_owned()))?;
        if raw.len() < after_crlf {
            return Ok(ChunkedState::Incomplete);
        }
        let chunk = raw
            .get(pos..end)
            .ok_or_else(|| SvidError::Authority("truncated chunk payload".to_owned()))?;
        if raw.get(end..after_crlf) != Some(b"\r\n") {
            return Err(SvidError::Authority(
                "chunk payload missing terminating CRLF".to_owned(),
            ));
        }
        out.extend_from_slice(chunk);
        pos = after_crlf;
    }
}

#[cfg(test)]
fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, SvidError> {
    match try_decode_chunked_body(raw, max_bytes)? {
        ChunkedState::Complete(out) => Ok(out),
        ChunkedState::Incomplete => Err(SvidError::Authority("truncated chunked body".to_owned())),
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), SvidError> {
    if authority
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SvidError::InvalidConfig(format!(
            "invalid host '{authority}'"
        )));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| SvidError::InvalidConfig(format!("invalid host '{authority}'")))?;
        if ip.parse::<Ipv6Addr>().is_err() {
            return Err(SvidError::InvalidConfig(format!(
                "invalid IPv6 literal '{authority}'"
            )));
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| SvidError::InvalidConfig(format!("invalid port '{authority}'")))?
        } else {
            return Err(SvidError::InvalidConfig(format!(
                "invalid host '{authority}'"
            )));
        };
        return Ok((ip.to_owned(), port));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(SvidError::InvalidConfig(format!(
                "invalid host '{authority}'"
            )));
        }
        let port = p_str
            .parse::<u16>()
            .map_err(|_| SvidError::InvalidConfig(format!("invalid port '{authority}'")))?;
        return Ok((h.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

fn normalize_endpoint_path(raw: &str, base_path: &str) -> Result<String, SvidError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw.bytes().any(|b| b.is_ascii_control())
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(SvidError::Authority(format!("unsafe ACME path '{raw}'")));
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let path = match rest.split_once('/') {
            Some((_, p)) => format!("/{p}"),
            None => "/".to_owned(),
        };
        return Ok(path);
    }
    if trimmed.starts_with("http://") {
        return Err(SvidError::Authority(
            "ACME directory returned plaintext http:// URL".to_owned(),
        ));
    }
    if trimmed.starts_with('/') {
        return Ok(trimmed.to_owned());
    }
    Ok(format!("{base_path}/{}", trimmed.trim_start_matches('/')))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;

    use rcgen::{BasicConstraints, IsCa, Issuer, date_time_ymd};
    use rustls::ServerConfig;
    use rustls::server::WebPkiClientVerifier;
    use tempfile::tempdir;
    use tokio::net::{TcpListener, UnixListener};
    use tokio_rustls::TlsAcceptor;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::prelude::FromDer as _;

    struct CsrPubKey(Vec<u8>);

    impl PublicKeyData for CsrPubKey {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }

    use super::*;
    use crate::clock::FixedClockProbe;

    struct TestCa {
        ca_key: KeyPair,
        ca_params: CertificateParams,
        ca_pem: Vec<u8>,
    }

    impl TestCa {
        fn new(cn: &str) -> Self {
            let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.distinguished_name.push(DnType::CommonName, cn);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            Self {
                ca_key,
                ca_params,
                ca_pem: ca_cert.pem().into_bytes(),
            }
        }

        fn sign_leaf(
            &self,
            spiffe_uri: &str,
            not_before_unix_secs: u64,
            not_after_unix_secs: u64,
            dns_names: &[&str],
        ) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(
                dns_names
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let epoch = date_time_ymd(1970, 1, 1);
            params.not_before = epoch + Duration::from_secs(not_before_unix_secs);
            params.not_after = epoch + Duration::from_secs(not_after_unix_secs);
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            params
                .subject_alt_names
                .push(SanType::URI(spiffe_uri.try_into().unwrap()));
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                cert.pem().into_bytes(),
                Zeroizing::new(key.serialize_pem().into_bytes()),
            )
        }

        fn sign_csr_der(
            &self,
            csr_der: &[u8],
            not_before_unix_secs: u64,
            not_after_unix_secs: u64,
            override_spiffe: Option<&str>,
            extra_uri: Option<&str>,
        ) -> Vec<u8> {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let (_, csr) = X509CertificationRequest::from_der(csr_der).unwrap();
            let raw_pub = csr
                .certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .as_ref()
                .to_vec();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            let epoch = date_time_ymd(1970, 1, 1);
            params.not_before = epoch + Duration::from_secs(not_before_unix_secs);
            params.not_after = epoch + Duration::from_secs(not_after_unix_secs);
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            if let Some(spiffe) = override_spiffe {
                params
                    .subject_alt_names
                    .push(SanType::URI(spiffe.try_into().unwrap()));
            } else if let Some(exts) = csr.requested_extensions() {
                for ext in exts {
                    if let ParsedExtension::SubjectAlternativeName(san) = ext {
                        for gn in &san.general_names {
                            match gn {
                                GeneralName::URI(uri) => {
                                    params
                                        .subject_alt_names
                                        .push(SanType::URI((*uri).try_into().unwrap()));
                                }
                                GeneralName::DNSName(dns) => {
                                    params
                                        .subject_alt_names
                                        .push(SanType::DnsName((*dns).try_into().unwrap()));
                                }
                                GeneralName::IPAddress(raw) if raw.len() == 4 => {
                                    let arr: [u8; 4] = (*raw).try_into().unwrap();
                                    params
                                        .subject_alt_names
                                        .push(SanType::IpAddress(IpAddr::from(arr)));
                                }
                                GeneralName::IPAddress(raw) if raw.len() == 16 => {
                                    let arr: [u8; 16] = (*raw).try_into().unwrap();
                                    params
                                        .subject_alt_names
                                        .push(SanType::IpAddress(IpAddr::from(arr)));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            if let Some(extra) = extra_uri {
                params
                    .subject_alt_names
                    .push(SanType::URI(extra.try_into().unwrap()));
            }
            let cert = params.signed_by(&CsrPubKey(raw_pub), &issuer).unwrap();
            cert.pem().into_bytes()
        }
    }

    struct StaticAuthority {
        ca: TestCa,
        now_secs: u64,
        ttl_secs: i64,
        override_spiffe: Option<String>,
        extra_uri: Option<String>,
        wrong_key: bool,
        fail_msg: Option<String>,
        calls: AtomicUsize,
    }

    #[tonic::async_trait]
    impl SvidAuthority for StaticAuthority {
        async fn renew_svid(
            &self,
            csr_der: &[u8],
            node_spiffe: &SpiffeId,
            _current_cert_pem: Option<&[u8]>,
        ) -> Result<RenewedSvidBundle, SvidError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(msg) = &self.fail_msg {
                return Err(SvidError::Authority(msg.clone()));
            }
            let nb = self.now_secs.saturating_sub(10);
            let na = self
                .now_secs
                .saturating_add(u64::try_from(self.ttl_secs).unwrap());
            let cert_pem = if self.wrong_key {
                let (wrong_cert, _) = self.ca.sign_leaf(&node_spiffe.to_string(), nb, na, &[]);
                wrong_cert
            } else {
                self.ca.sign_csr_der(
                    csr_der,
                    nb,
                    na,
                    self.override_spiffe.as_deref(),
                    self.extra_uri.as_deref(),
                )
            };
            let (_, not_after_secs) = inspect_leaf_validity(&cert_pem)?;
            Ok(RenewedSvidBundle {
                cert_pem,
                ca_pem: self.ca.ca_pem.clone(),
                expires_unix_ms: not_after_secs.saturating_mul(1000),
            })
        }
    }

    #[test]
    fn renewal_deadline_respects_one_third_lifetime_and_minimum_floor() {
        // 3600s lifetime -> lifetime/3 = 1200s > 300s -> deadline = not_after - 1200
        assert_eq!(compute_renewal_deadline_secs(1000, 4600, 300), 3400);
        // 600s lifetime -> lifetime/3 = 200s < 300s -> deadline = not_after - 300
        assert_eq!(compute_renewal_deadline_secs(1000, 1600, 300), 1300);
        // Saturating underflow when lifetime < renew_before_secs
        assert_eq!(compute_renewal_deadline_secs(100, 200, 500), 0);
    }

    #[tokio::test]
    async fn rotator_renews_atomically_enforces_clock_skew_and_validates_bundle() {
        let dir = tempdir().unwrap();
        let ca = TestCa::new("ibitus-test-ca");
        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
        let now_secs = 1_750_000_000u64;

        // Seed an expiring leaf (lifetime 300s, created 250s ago, expires in 50s -> past 2/3 deadline).
        let (init_cert, init_key) = ca.sign_leaf(
            &spiffe.to_string(),
            now_secs - 250,
            now_secs + 50,
            &["localhost"],
        );

        let cert_path = dir.path().join("certs/server.pem");
        let key_path = dir.path().join("certs/server.key");
        let ca_path = dir.path().join("certs/ca.pem");
        let status_path = dir.path().join("run/arond-svid-status.json");
        atomic_write_file_nofollow(&cert_path, &init_cert, 0o644).unwrap();
        atomic_write_file_nofollow(&key_path, &init_key, 0o600).unwrap();
        atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();

        let cfg = SvidRotatorConfig {
            renew_before_secs: 30,
            poll_interval: Duration::from_millis(50),
            ..SvidRotatorConfig::new(
                spiffe.clone(),
                &cert_path,
                &key_path,
                &ca_path,
                &status_path,
            )
        };

        // 1. Fail-closed clock skew gate blocks rotation and records renewal_error without touching certs.
        let skewed_clock = Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 900_000,
            max_micros: 500_000,
        });
        let auth_ok = Arc::new(StaticAuthority {
            ca,
            now_secs,
            ttl_secs: 3600,
            override_spiffe: None,
            extra_uri: None,
            wrong_key: false,
            fail_msg: None,
            calls: AtomicUsize::new(0),
        });
        let skewed_rotator = SvidRotator::new(cfg.clone(), auth_ok.clone(), skewed_clock);
        assert!(skewed_rotator.needs_renewal());
        let err = skewed_rotator.maybe_rotate().await.unwrap_err();
        assert!(matches!(err, SvidError::ClockSkewBlocked(_)));
        assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&cert_path).unwrap(), init_cert);
        let status_skew = read_svid_status(&status_path).unwrap();
        assert!(status_skew.renewal_error.is_some());
        assert_eq!(status_skew.last_rotated_unix_ms, None);

        let healthy_clock = Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        });

        // 2. Mismatched SPKI, wrong SPIFFE SAN, and extra URI SAN are rejected without overwriting files.
        for (wrong_key, override_spiffe, extra_uri) in [
            (true, None, None),
            (
                false,
                Some("spiffe://ibitus.internal/system/wrong".to_owned()),
                None,
            ),
            (false, None, Some("https://evil.example/extra".to_owned())),
        ] {
            let bad_auth = Arc::new(StaticAuthority {
                ca: TestCa::new("bad-ca"),
                now_secs,
                ttl_secs: 3600,
                override_spiffe,
                extra_uri,
                wrong_key,
                fail_msg: None,
                calls: AtomicUsize::new(0),
            });
            let r = SvidRotator::new(cfg.clone(), bad_auth, healthy_clock.clone());
            assert!(matches!(
                r.rotate_once().await,
                Err(SvidError::Validation(_))
            ));
            assert_eq!(fs::read(&cert_path).unwrap(), init_cert);
            assert_eq!(fs::read(&key_path).unwrap(), *init_key);
        }

        // 3. Healthy rotation atomically updates cert (0644), key (0600), CA (0644), and status JSON.
        let rotator = SvidRotator::new(cfg, auth_ok.clone(), healthy_clock);
        let rotated = rotator.maybe_rotate().await.unwrap().unwrap();
        assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 1);
        assert_eq!(rotated.spiffe_id, spiffe.to_string());
        assert_eq!(rotated.last_rotated_unix_ms, Some(now_secs * 1000));
        assert!(rotated.not_after_unix_ms > now_secs * 1000);
        assert_eq!(rotated.renewal_error, None);
        assert!(!rotator.needs_renewal());

        // Second call within window is a no-op.
        assert!(rotator.maybe_rotate().await.unwrap().is_none());
        assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 1);

        assert_eq!(
            fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&ca_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&status_path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let disk_status: serde_json::Value =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        assert_eq!(disk_status["spiffe_id"], spiffe.to_string());
        assert_eq!(disk_status["last_rotated_unix_ms"], now_secs * 1000);
        assert!(disk_status["renewal_error"].is_null());

        // Symlink protection on atomic_write_file_nofollow.
        let sym = dir.path().join("certs/evil.link");
        std::os::unix::fs::symlink(&cert_path, &sym).unwrap();
        assert!(atomic_write_file_nofollow(&sym, b"bad", 0o644).is_err());
    }

    #[tokio::test]
    async fn acme_mtls_authority_renews_over_pq_tls13_mtls_and_uds() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempdir().unwrap();
        let ca = TestCa::new("ibitus-acme-ca");
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let (srv_cert, srv_key) = ca.sign_leaf(
            "spiffe://ibitus.internal/system/acme-ca",
            now_secs - 60,
            now_secs + 3600,
            &["localhost"],
        );
        let (cli_cert, cli_key) = ca.sign_leaf(
            "spiffe://ibitus.internal/node/node-01",
            now_secs - 60,
            now_secs + 300,
            &[],
        );

        let ca_path = dir.path().join("ca.pem");
        let cli_cert_path = dir.path().join("client.pem");
        let cli_key_path = dir.path().join("client.key");
        atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();
        atomic_write_file_nofollow(&cli_cert_path, &cli_cert, 0o644).unwrap();
        atomic_write_file_nofollow(&cli_key_path, &cli_key, 0o600).unwrap();

        // Build mandatory PQ-TLS 1.3 mTLS test ACME server.
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
        let provider = Arc::new(provider);
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&ca.ca_pem) {
            roots.add(c.unwrap()).unwrap();
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let srv_certs: Vec<_> = CertificateDer::pem_slice_iter(&srv_cert)
            .map(|c| c.unwrap())
            .collect();
        let srv_key_der = PrivateKeyDer::from_pem_slice(&srv_key).unwrap();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(srv_certs, srv_key_der)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let ca_clone = TestCa {
            ca_key: KeyPair::from_pem(&ca.ca_key.serialize_pem()).unwrap(),
            ca_params: ca.ca_params.clone(),
            ca_pem: ca.ca_pem.clone(),
        };
        let observed_quote = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_quote_srv = Arc::clone(&observed_quote);

        let tcp_srv = tokio::spawn(async move {
            loop {
                let Ok((raw, _)) = tcp_listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let ca_ref = TestCa {
                    ca_key: KeyPair::from_pem(&ca_clone.ca_key.serialize_pem()).unwrap(),
                    ca_params: ca_clone.ca_params.clone(),
                    ca_pem: ca_clone.ca_pem.clone(),
                };
                let q_lock = Arc::clone(&observed_quote_srv);
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(raw).await else {
                        return;
                    };
                    let mut req_buf = vec![0u8; 16384];
                    let mut total = 0usize;
                    while total < req_buf.len() {
                        let Ok(n) = tls.read(&mut req_buf[total..]).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        total += n;
                        if let Some(hdr_end) = find_header_end(&req_buf[..total]) {
                            let hdr_str = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
                            let cl = hdr_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if total >= hdr_end + 4 + cl {
                                break;
                            }
                        }
                    }
                    let hdr_end = find_header_end(&req_buf[..total]).unwrap();
                    let hdr_str = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
                    let first_line = hdr_str.lines().next().unwrap();
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap();
                    let path = parts.next().unwrap();

                    if method == "GET" && path == "/acme/directory" {
                        let body = br#"{"newNonce":"/acme/new-nonce","renew":"/acme/renew"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.write_all(body).await;
                    } else if method == "HEAD" && path == "/acme/new-nonce" {
                        let resp = "HTTP/1.1 204 No Content\r\nReplay-Nonce: test-nonce-123\r\nConnection: close\r\n\r\n";
                        let _ = tls.write_all(resp.as_bytes()).await;
                    } else if method == "POST" && path == "/acme/renew" {
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("x-ibitus-tpm-quote")
                            {
                                *q_lock.lock().unwrap() = Some(v.trim().to_owned());
                            }
                        }
                        let body_bytes = &req_buf[hdr_end + 4..total];
                        let req_json: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap();
                        let csr_der = STANDARD
                            .decode(req_json["csr_der_b64"].as_str().unwrap())
                            .unwrap();
                        let now_u64 = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let signed_pem =
                            ca_ref.sign_csr_der(&csr_der, now_u64 - 10, now_u64 + 7200, None, None);
                        let resp_json = serde_json::to_vec(&serde_json::json!({
                            "cert_pem": String::from_utf8(signed_pem).unwrap(),
                            "ca_pem": String::from_utf8(ca_ref.ca_pem.clone()).unwrap(),
                        }))
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_json.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.write_all(&resp_json).await;
                    } else {
                        let _ = tls
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });

        let endpoint_url = format!("https://localhost:{}/acme", tcp_addr.port());
        let authority = Arc::new(
            AcmeMtlsAuthority::new_https_from_paths(
                &endpoint_url,
                &ca_path,
                &cli_cert_path,
                &cli_key_path,
            )
            .unwrap()
            .with_tpm_quote_provider(Arc::new(|| {
                Some(("dHBtLXF1b3Rl".to_owned(), "deadbeef".to_owned()))
            })),
        );

        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/node/node-01").unwrap();
        let status_path = dir.path().join("arond-svid-status.json");
        let rotator = SvidRotator::new(
            SvidRotatorConfig {
                renew_before_secs: 600, // force renewal on 300s cert
                poll_interval: Duration::from_millis(50),
                ..SvidRotatorConfig::new(
                    spiffe.clone(),
                    &cli_cert_path,
                    &cli_key_path,
                    &ca_path,
                    &status_path,
                )
            },
            authority,
            Arc::new(FixedClockProbe {
                now: now_secs,
                offset_micros: 0,
                max_micros: 500_000,
            }),
        );

        let rotated = rotator.maybe_rotate().await.unwrap().unwrap();
        assert!(rotated.not_after_unix_ms > now_secs * 1000 + 3600 * 1000);
        assert_eq!(
            observed_quote.lock().unwrap().as_deref(),
            Some("dHBtLXF1b3Rl")
        );
        let (_, new_leaf_der) = {
            let pem = fs::read(&cli_cert_path).unwrap();
            let der = CertificateDer::pem_slice_iter(&pem)
                .next()
                .unwrap()
                .unwrap();
            let (_, parsed) = parse_x509_certificate(der.as_ref()).unwrap();
            let _x: X509Certificate<'_> = parsed;
            (pem, der)
        };
        assert!(!new_leaf_der.as_ref().is_empty());

        // Plaintext http:// TCP endpoints must be rejected.
        assert!(AcmeEndpoint::parse("http://127.0.0.1:8080/acme").is_err());

        // Verify UDS UnixStream transport as well.
        let uds_path = dir.path().join("acme.sock");
        let uds_listener = UnixListener::bind(&uds_path).unwrap();
        let uds_ca = TestCa::new("ibitus-uds-ca");
        let uds_ca_pem = uds_ca.ca_pem.clone();
        let uds_srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = uds_listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0u8; 8192];
                let n = sock.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first = req_str.lines().next().unwrap_or("");
                if first.starts_with("GET /directory") {
                    let body = br#"{"renew":"/renew"}"#;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nReplay-Nonce: uds-nonce-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    sock.write_all(body).await.unwrap();
                } else {
                    let hdr_end = find_header_end(&req_buf[..n]).unwrap();
                    let body_json: serde_json::Value =
                        serde_json::from_slice(&req_buf[hdr_end + 4..n]).unwrap();
                    let csr_der = STANDARD
                        .decode(body_json["csr_der_b64"].as_str().unwrap())
                        .unwrap();
                    let now_u64 = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let signed =
                        uds_ca.sign_csr_der(&csr_der, now_u64 - 5, now_u64 + 1800, None, None);
                    let resp_body = serde_json::to_vec(&serde_json::json!({
                        "cert_pem": String::from_utf8(signed).unwrap(),
                        "ca_pem": String::from_utf8(uds_ca_pem.clone()).unwrap(),
                    }))
                    .unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                        resp_body.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    sock.write_all(&resp_body).await.unwrap();
                    sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                }
            }
        });

        let uds_auth = AcmeMtlsAuthority::new(
            AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
            None,
        )
        .unwrap();
        let kp_uds = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p_uds = CertificateParams::new(Vec::<String>::new()).unwrap();
        p_uds.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let csr_uds = p_uds.serialize_request(&kp_uds).unwrap();
        let uds_bundle = uds_auth
            .renew_svid(csr_uds.der(), &spiffe, None)
            .await
            .unwrap();
        assert!(
            validate_renewed_bundle(
                &uds_bundle,
                &kp_uds.subject_public_key_info(),
                &spiffe,
                now_secs
            )
            .is_ok()
        );

        uds_srv.await.unwrap();
        tcp_srv.abort();
    }

    #[tokio::test]
    async fn rotate_once_refuses_symlink_cert_without_mutating_ca_key_or_status() {
        let dir = tempdir().unwrap();
        let ca = TestCa::new("ibitus-symlink-ca");
        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
        let now_secs = 1_750_000_000u64;

        let (init_cert, init_key) = ca.sign_leaf(
            &spiffe.to_string(),
            now_secs - 100,
            now_secs + 600,
            &["localhost"],
        );
        let decoy_target = dir.path().join("decoy.pem");
        atomic_write_file_nofollow(&decoy_target, &init_cert, 0o644).unwrap();

        let cert_path = dir.path().join("certs/server.pem");
        let key_path = dir.path().join("certs/server.key");
        let ca_path = dir.path().join("certs/ca.pem");
        let status_path = dir.path().join("run/arond-svid-status.json");
        fs::create_dir_all(dir.path().join("certs")).unwrap();
        std::os::unix::fs::symlink(&decoy_target, &cert_path).unwrap();
        atomic_write_file_nofollow(&key_path, &init_key, 0o600).unwrap();
        atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();

        let initial_status = SvidRuntimeStatus {
            spiffe_id: spiffe.to_string(),
            not_after_unix_ms: (now_secs + 600) * 1000,
            last_rotated_unix_ms: Some((now_secs - 100) * 1000),
            renewal_error: None,
        };
        write_svid_status(&status_path, &initial_status).unwrap();
        let initial_status_bytes = fs::read(&status_path).unwrap();

        let auth = Arc::new(StaticAuthority {
            ca: TestCa::new("ibitus-new-ca"),
            now_secs,
            ttl_secs: 3600,
            override_spiffe: None,
            extra_uri: None,
            wrong_key: false,
            fail_msg: None,
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        });
        let rotator = SvidRotator::new(
            SvidRotatorConfig::new(spiffe, &cert_path, &key_path, &ca_path, &status_path),
            auth.clone(),
            clock,
        );

        let err = rotator.rotate_once().await.unwrap_err();
        assert!(matches!(err, SvidError::Io(_)));
        assert_eq!(auth.calls.load(Ordering::SeqCst), 0);
        assert!(
            fs::symlink_metadata(&cert_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&decoy_target).unwrap(), init_cert);
        assert_eq!(fs::read(&key_path).unwrap(), *init_key);
        assert_eq!(fs::read(&ca_path).unwrap(), ca.ca_pem);
        // SvidError::Io is now recorded in renewal_error when status_path itself is healthy.
        let recorded = read_svid_status(&status_path).unwrap();
        assert!(
            recorded
                .renewal_error
                .as_deref()
                .is_some_and(|e| e.contains("symlink"))
        );

        // When status_path itself is a symlink, it must remain untouched.
        let status_decoy = dir.path().join("status-decoy.json");
        fs::write(&status_decoy, &initial_status_bytes).unwrap();
        let sym_status = dir.path().join("run/sym-status.json");
        std::os::unix::fs::symlink(&status_decoy, &sym_status).unwrap();
        let sym_rot = SvidRotator::new(
            SvidRotatorConfig::new(
                SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap(),
                &cert_path,
                &key_path,
                &ca_path,
                &sym_status,
            ),
            auth,
            Arc::new(FixedClockProbe {
                now: now_secs,
                offset_micros: 0,
                max_micros: 500_000,
            }),
        );
        assert!(matches!(sym_rot.rotate_once().await, Err(SvidError::Io(_))));
        assert_eq!(fs::read(&status_decoy).unwrap(), initial_status_bytes);

        // Also test symlink on parent directory of key_path.
        let real_certs = dir.path().join("real-certs");
        let link_certs = dir.path().join("link-certs");
        fs::create_dir_all(&real_certs).unwrap();
        std::os::unix::fs::symlink(&real_certs, &link_certs).unwrap();
        assert!(atomic_write_file_nofollow(&link_certs.join("server.key"), b"x", 0o600).is_err());
        assert!(atomic_write_file_nofollow(Path::new(""), b"x", 0o600).is_err());
    }

    #[tokio::test]
    async fn covers_acme_endpoints_http_errors_bundle_validation_and_rotator_branches() {
        let dir = tempdir().unwrap();
        let ca = TestCa::new("ibitus-edge-ca");
        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
        let now_secs = 1_750_000_000u64;

        // 1. AcmeEndpoint::parse coverage.
        assert!(matches!(
            AcmeEndpoint::parse("https://ca.internal/"),
            Ok(AcmeEndpoint::Https { port: 443, ref base_path, .. }) if base_path.is_empty()
        ));
        assert!(matches!(
            AcmeEndpoint::parse("https://[::1]:8443/acme/v1"),
            Ok(AcmeEndpoint::Https { ref host, port: 8443, ref base_path }) if host == "::1" && base_path == "/acme/v1"
        ));
        assert!(matches!(
            AcmeEndpoint::parse("https://[::1]/acme"),
            Ok(AcmeEndpoint::Https { ref host, port: 443, .. }) if host == "::1"
        ));
        assert!(matches!(
            AcmeEndpoint::parse("/run/ibitus/acme.sock"),
            Ok(AcmeEndpoint::Unix { .. })
        ));
        for bad_ep in [
            "",
            "https://ca.internal/../escape",
            "http://127.0.0.1:8080/acme",
            "https:///acme",
            "https://[::1:8443/acme",
            "https://ca.internal:notaport/acme",
            "relative.sock",
        ] {
            assert!(
                AcmeEndpoint::parse(bad_ep).is_err(),
                "expected err for {bad_ep}"
            );
        }

        // 2. AcmeMtlsAuthority constructors & inline TLS errors.
        assert!(
            AcmeMtlsAuthority::new_https_from_paths(
                "unix:///run/acme.sock",
                dir.path().join("ca.pem"),
                dir.path().join("c.pem"),
                dir.path().join("k.pem"),
            )
            .is_err()
        );
        assert!(
            AcmeMtlsAuthority::new(AcmeEndpoint::parse("https://localhost:8443").unwrap(), None)
                .is_err()
        );
        let (cli_cert, cli_key) =
            ca.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
        let inline_auth = AcmeMtlsAuthority::new(
            AcmeEndpoint::parse("https://localhost:8443").unwrap(),
            Some(AcmeTlsMaterials::Inline {
                ca_pem: ca.ca_pem.clone(),
                cert_pem: cli_cert.clone(),
                key_pem: cli_key.clone(),
            }),
        )
        .unwrap()
        .with_timeout(Duration::from_secs(2))
        .with_require_pq(false);
        assert!(inline_auth.build_client_config(None).is_ok());
        assert!(inline_auth.renew_svid(&[], &spiffe, None).await.is_err());

        for (bad_ca, bad_cert, bad_key) in [
            (Vec::new(), cli_cert.clone(), cli_key.clone()),
            (ca.ca_pem.clone(), Vec::new(), cli_key.clone()),
            (
                ca.ca_pem.clone(),
                cli_cert.clone(),
                Zeroizing::new(b"bad-key".to_vec()),
            ),
        ] {
            let bad_inline = AcmeMtlsAuthority::new(
                AcmeEndpoint::parse("https://localhost:8443").unwrap(),
                Some(AcmeTlsMaterials::Inline {
                    ca_pem: bad_ca,
                    cert_pem: bad_cert,
                    key_pem: bad_key,
                }),
            )
            .unwrap();
            assert!(bad_inline.build_client_config(None).is_err());
        }

        // 3. HTTP/1.1 & chunked parser error branches + normalize_endpoint_path.
        assert!(decode_chunked_body(b"5\r\nhe", 16).is_err());
        assert!(decode_chunked_body(b"5", 16).is_err());
        assert!(decode_chunked_body(b"zz\r\n", 16).is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert!(parse_http_headers("").is_err());
        assert!(parse_http_headers("HTTP/1.1 bad\r\n").is_err());
        assert!(
            normalize_endpoint_path("https://ca.internal/v2/renew", "/acme").unwrap()
                == "/v2/renew"
        );
        assert!(normalize_endpoint_path("sub/renew", "/acme").unwrap() == "/acme/sub/renew");
        assert!(normalize_endpoint_path("http://evil/renew", "/acme").is_err());
        assert!(normalize_endpoint_path("../escape", "/acme").is_err());

        // 4. UDS ACME error status branches (500 directory, invalid directory JSON, 500 nonce, missing nonce, 500 renew).
        let err_uds = dir.path().join("err-acme.sock");
        let err_listener = UnixListener::bind(&err_uds).unwrap();
        let err_srv = tokio::spawn(async move {
            let responses = [
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnotjson",
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "HTTP/1.1 500 Error\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nReplay-Nonce: ok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nReplay-Nonce: ok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnotjson",
                "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
            ];
            for resp in responses {
                let Ok((mut sock, _)) = err_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let err_auth = AcmeMtlsAuthority::new(
            AcmeEndpoint::parse(&format!("unix://{}", err_uds.display())).unwrap(),
            None,
        )
        .unwrap()
        .with_timeout(Duration::from_secs(2));
        for _ in 0..7 {
            assert!(err_auth.renew_svid(b"csr", &spiffe, None).await.is_err());
        }
        err_srv.await.unwrap();

        // 5. validate_renewed_bundle & read_regular_bounded edge cases.
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let spki = kp.subject_public_key_info();
        assert!(inspect_leaf_validity(b"").is_err());
        assert!(inspect_leaf_validity(b"not-pem").is_err());
        assert!(
            validate_renewed_bundle(
                &RenewedSvidBundle {
                    cert_pem: Vec::new(),
                    ca_pem: ca.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                &spki,
                &spiffe,
                now_secs
            )
            .is_err()
        );
        assert!(
            validate_renewed_bundle(
                &RenewedSvidBundle {
                    cert_pem: cli_cert.clone(),
                    ca_pem: Vec::new(),
                    expires_unix_ms: 0,
                },
                &spki,
                &spiffe,
                now_secs
            )
            .is_err()
        );
        let expired_bundle = {
            let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            let epoch = date_time_ymd(1970, 1, 1);
            p.not_before = epoch + Duration::from_secs(now_secs - 200);
            p.not_after = epoch + Duration::from_secs(now_secs - 10);
            p.subject_alt_names.push(SanType::URI(
                spiffe.to_string().as_str().try_into().unwrap(),
            ));
            let c = p.signed_by(&kp, &issuer).unwrap();
            RenewedSvidBundle {
                cert_pem: c.pem().into_bytes(),
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            }
        };
        assert!(validate_renewed_bundle(&expired_bundle, &spki, &spiffe, now_secs).is_err());
        let future_bundle = {
            let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            let epoch = date_time_ymd(1970, 1, 1);
            p.not_before = epoch + Duration::from_secs(now_secs + 600);
            p.not_after = epoch + Duration::from_secs(now_secs + 1200);
            p.subject_alt_names.push(SanType::URI(
                spiffe.to_string().as_str().try_into().unwrap(),
            ));
            let c = p.signed_by(&kp, &issuer).unwrap();
            RenewedSvidBundle {
                cert_pem: c.pem().into_bytes(),
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            }
        };
        assert!(validate_renewed_bundle(&future_bundle, &spki, &spiffe, now_secs).is_err());
        let no_san_bundle = {
            let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            let epoch = date_time_ymd(1970, 1, 1);
            p.not_before = epoch + Duration::from_secs(now_secs - 10);
            p.not_after = epoch + Duration::from_secs(now_secs + 600);
            let c = p.signed_by(&kp, &issuer).unwrap();
            RenewedSvidBundle {
                cert_pem: c.pem().into_bytes(),
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            }
        };
        assert!(validate_renewed_bundle(&no_san_bundle, &spki, &spiffe, now_secs).is_err());

        assert!(read_regular_bounded(dir.path(), 1024).is_err());
        let big_file = dir.path().join("big.txt");
        fs::write(&big_file, vec![b'a'; 64]).unwrap();
        assert!(read_regular_bounded(&big_file, 16).is_err());

        // 6. SvidRotator needs_renewal on missing/corrupt cert + Authority failure + run() loop.
        let cert_path = dir.path().join("rot/server.pem");
        let key_path = dir.path().join("rot/server.key");
        let ca_path = dir.path().join("rot/ca.pem");
        let status_path = dir.path().join("rot/status.json");
        let fail_auth = Arc::new(StaticAuthority {
            ca: TestCa::new("fail-ca"),
            now_secs,
            ttl_secs: 3600,
            override_spiffe: None,
            extra_uri: None,
            wrong_key: false,
            fail_msg: Some("upstream 503".to_owned()),
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        });
        let cfg = SvidRotatorConfig {
            poll_interval: Duration::from_millis(15),
            ..SvidRotatorConfig::new(
                spiffe.clone(),
                &cert_path,
                &key_path,
                &ca_path,
                &status_path,
            )
        };
        let fail_rot = Arc::new(SvidRotator::new(cfg.clone(), fail_auth, clock.clone()));
        assert_eq!(fail_rot.config().spiffe_id, spiffe);
        assert!(fail_rot.needs_renewal());
        assert!(matches!(
            fail_rot.rotate_once().await,
            Err(SvidError::Authority(_))
        ));
        assert!(
            read_svid_status(&status_path)
                .unwrap()
                .renewal_error
                .unwrap()
                .contains("upstream 503")
        );

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let run_task = tokio::spawn({
            let r = Arc::clone(&fail_rot);
            async move {
                r.run(async move {
                    let _ = stop_rx.await;
                })
                .await;
            }
        });
        tokio::time::sleep(Duration::from_millis(45)).await;
        let _ = stop_tx.send(());
        run_task.await.unwrap();
    }

    #[tokio::test]
    async fn enforces_ca_chain_constraints_cross_sign_peercred_key_mode_and_rollback() {
        let dir = tempdir().unwrap();
        let ca1 = TestCa::new("ibitus-root-1");
        let ca2 = TestCa::new("ibitus-root-2");
        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
        let now_secs = 1_750_000_000u64;
        let epoch = date_time_ymd(1970, 1, 1);

        let (leaf1, _) = ca1.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
        let leaf1_der = CertificateDer::pem_slice_iter(&leaf1)
            .next()
            .unwrap()
            .unwrap();
        let (_, parsed_leaf1) = parse_x509_certificate(leaf1_der.as_ref()).unwrap();
        let spki1 = parsed_leaf1.public_key().raw.to_vec();

        // Wrong CA rejected (signature chain verification).
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: leaf1.clone(),
                    ca_pem: ca2.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                &spki1,
                &spiffe,
                &[],
                None,
                now_secs,
            )
            .is_err()
        );

        // Unanchored CA replacement rejected when existing_ca_pem differs and is not cross-signed.
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: leaf1.clone(),
                    ca_pem: ca1.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                &spki1,
                &spiffe,
                &[],
                Some(&ca2.ca_pem),
                now_secs,
            )
            .is_err()
        );

        // Cross-signed CA rotation accepted.
        let ca_cross_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_cross_params = CertificateParams::default();
        ca_cross_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_cross_params
            .distinguished_name
            .push(DnType::CommonName, "ibitus-root-cross");
        ca_cross_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_cross_params.not_before = epoch + Duration::from_secs(now_secs - 100);
        ca_cross_params.not_after = epoch + Duration::from_secs(now_secs + 3600);
        let issuer1 = Issuer::from_params(&ca1.ca_params, &ca1.ca_key);
        let ca_cross_cert = ca_cross_params.signed_by(&ca_cross_key, &issuer1).unwrap();
        let ca_cross_pem = ca_cross_cert.pem().into_bytes();
        let cross_issuer = Issuer::from_params(&ca_cross_params, &ca_cross_key);
        let leaf_cross_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_cross_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_cross_p.not_before = epoch + Duration::from_secs(now_secs - 10);
        leaf_cross_p.not_after = epoch + Duration::from_secs(now_secs + 600);
        leaf_cross_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_cross_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_cross_p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let leaf_cross = leaf_cross_p
            .signed_by(&leaf_cross_key, &cross_issuer)
            .unwrap();
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: leaf_cross.pem().into_bytes(),
                    ca_pem: ca_cross_pem,
                    expires_unix_ms: 0,
                },
                &leaf_cross_key.subject_public_key_info(),
                &spiffe,
                &[],
                Some(&ca1.ca_pem),
                now_secs,
            )
            .is_ok()
        );

        // Non-CA in ca_pem rejected; CA=TRUE leaf rejected; missing KU/EKU rejected; unexpected DNS rejected.
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: leaf1.clone(),
                    ca_pem: leaf1.clone(),
                    expires_unix_ms: 0,
                },
                &spki1,
                &spiffe,
                &[],
                None,
                now_secs,
            )
            .is_err()
        );
        let (dns_leaf, _) = ca1.sign_leaf(
            &spiffe.to_string(),
            now_secs - 10,
            now_secs + 600,
            &["evil.example"],
        );
        let dns_der = CertificateDer::pem_slice_iter(&dns_leaf)
            .next()
            .unwrap()
            .unwrap();
        let (_, parsed_dns_leaf) = parse_x509_certificate(dns_der.as_ref()).unwrap();
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: dns_leaf,
                    ca_pem: ca1.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                parsed_dns_leaf.public_key().raw,
                &spiffe,
                &[],
                None,
                now_secs,
            )
            .is_err()
        );
        let ca_leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_leaf_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_leaf_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_leaf_p.not_before = epoch + Duration::from_secs(now_secs - 10);
        ca_leaf_p.not_after = epoch + Duration::from_secs(now_secs + 600);
        ca_leaf_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        ca_leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        ca_leaf_p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let ca_leaf = ca_leaf_p.signed_by(&ca_leaf_key, &issuer1).unwrap();
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: ca_leaf.pem().into_bytes(),
                    ca_pem: ca1.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                &ca_leaf_key.subject_public_key_info(),
                &spiffe,
                &[],
                None,
                now_secs,
            )
            .is_err()
        );
        let no_ku_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut no_ku_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        no_ku_p.not_before = epoch + Duration::from_secs(now_secs - 10);
        no_ku_p.not_after = epoch + Duration::from_secs(now_secs + 600);
        no_ku_p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let no_ku_cert = no_ku_p.signed_by(&no_ku_key, &issuer1).unwrap();
        assert!(
            validate_renewed_bundle_with_policy(
                &RenewedSvidBundle {
                    cert_pem: no_ku_cert.pem().into_bytes(),
                    ca_pem: ca1.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                &no_ku_key.subject_public_key_info(),
                &spiffe,
                &[],
                None,
                now_secs,
            )
            .is_err()
        );

        // Overly permissive private key rejected by build_client_config.
        let ca_p = dir.path().join("ca.pem");
        let cert_p = dir.path().join("client.pem");
        let key_p = dir.path().join("client.key");
        let (_, cli_key) = ca1.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
        atomic_write_file_nofollow(&ca_p, &ca1.ca_pem, 0o644).unwrap();
        atomic_write_file_nofollow(&cert_p, &leaf1, 0o644).unwrap();
        atomic_write_file_nofollow(&key_p, &cli_key, 0o644).unwrap();
        let bad_mode_auth = AcmeMtlsAuthority::new_https_from_paths(
            "https://localhost:8443",
            &ca_p,
            &cert_p,
            &key_p,
        )
        .unwrap();
        assert!(matches!(
            bad_mode_auth.build_client_config(None),
            Err(SvidError::Io(_))
        ));

        // SO_PEERCRED mismatch on AcmeEndpoint::Unix rejected before sending any HTTP bytes.
        let uds_path = dir.path().join("peercred.sock");
        let listener = UnixListener::bind(&uds_path).unwrap();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let deny_auth = AcmeMtlsAuthority::new(
            AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
            None,
        )
        .unwrap()
        .with_allowed_uds_peer_uids(vec![u32::MAX - 1]);
        assert!(matches!(
            deny_auth.renew_svid(b"csr", &spiffe, None).await,
            Err(SvidError::Authority(_))
        ));
        srv.await.unwrap();

        // Mid-rotation rename failure (cert_path is a directory) rolls back ca_path & key_path.
        let rb_dir = dir.path().join("rollback");
        let rb_ca = rb_dir.join("ca.pem");
        let rb_key = rb_dir.join("server.key");
        let rb_cert = rb_dir.join("server.pem");
        fs::create_dir_all(&rb_cert).unwrap();
        atomic_write_file_nofollow(&rb_ca, b"old-ca", 0o644).unwrap();
        atomic_write_file_nofollow(&rb_key, b"old-key", 0o600).unwrap();
        assert!(
            commit_rotated_files_atomic(&[
                (&rb_ca, b"new-ca", 0o644),
                (&rb_key, b"new-key", 0o600),
                (&rb_cert, b"new-cert", 0o644),
            ])
            .is_err()
        );
        assert_eq!(fs::read(&rb_ca).unwrap(), b"old-ca");
        assert_eq!(fs::read(&rb_key).unwrap(), b"old-key");
    }

    #[tokio::test]
    async fn enforces_server_auth_eku_dns_ip_sans_ipv6_framing_and_strict_chunked_http() {
        let dir = tempdir().unwrap();
        let ca = TestCa::new("ibitus-h3-m5-ca");
        let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
        let now_secs = 1_750_000_000u64;
        let epoch = date_time_ymd(1970, 1, 1);
        let req_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

        // H3: Rotation preserves requested DNS and IP SANs + ServerAuth EKU.
        let cert_path = dir.path().join("h3/server.pem");
        let key_path = dir.path().join("h3/server.key");
        let ca_path = dir.path().join("h3/ca.pem");
        let status_path = dir.path().join("h3/status.json");
        let auth = Arc::new(StaticAuthority {
            ca: TestCa {
                ca_key: KeyPair::from_pem(&ca.ca_key.serialize_pem()).unwrap(),
                ca_params: ca.ca_params.clone(),
                ca_pem: ca.ca_pem.clone(),
            },
            now_secs,
            ttl_secs: 3600,
            override_spiffe: None,
            extra_uri: None,
            wrong_key: false,
            fail_msg: None,
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        });
        let cfg = SvidRotatorConfig {
            dns_names: vec!["oquenad.ibitus.internal".to_owned()],
            ip_sans: vec![req_ip],
            ..SvidRotatorConfig::new(
                spiffe.clone(),
                &cert_path,
                &key_path,
                &ca_path,
                &status_path,
            )
        };
        let rotator = SvidRotator::new(cfg, auth, clock);
        rotator.rotate_once().await.unwrap();
        let rotated_pem = fs::read(&cert_path).unwrap();
        let rotated_der = CertificateDer::pem_slice_iter(&rotated_pem)
            .next()
            .unwrap()
            .unwrap();
        let (_, parsed) = parse_x509_certificate(rotated_der.as_ref()).unwrap();
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        assert!(san.value.general_names.iter().any(
            |gn| matches!(gn, GeneralName::DNSName(d) if d.eq_ignore_ascii_case("oquenad.ibitus.internal"))
        ));
        assert!(
            san.value
                .general_names
                .iter()
                .any(|gn| matches!(gn, GeneralName::IPAddress(b) if *b == [127, 0, 0, 1]))
        );

        // H3: clientAuth-only leaf is rejected when require_server_auth=true, allowed when false.
        let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
        let co_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut co_p = CertificateParams::new(vec!["oquenad.ibitus.internal".to_owned()]).unwrap();
        co_p.not_before = epoch + Duration::from_secs(now_secs - 10);
        co_p.not_after = epoch + Duration::from_secs(now_secs + 600);
        co_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        co_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        co_p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let co_bundle = RenewedSvidBundle {
            cert_pem: co_p.signed_by(&co_key, &issuer).unwrap().pem().into_bytes(),
            ca_pem: ca.ca_pem.clone(),
            expires_unix_ms: 0,
        };
        let co_spki = co_key.subject_public_key_info();
        assert!(
            validate_renewed_bundle_with_policy(
                &co_bundle,
                &co_spki,
                &spiffe,
                &["oquenad.ibitus.internal".to_owned()],
                None,
                now_secs,
            )
            .is_err()
        );
        assert!(
            validate_renewed_bundle_strict(
                &co_bundle,
                &co_spki,
                &spiffe,
                &["oquenad.ibitus.internal".to_owned()],
                &[],
                false,
                None,
                now_secs,
            )
            .is_ok()
        );

        // H3: Silently stripped DNS or IP SAN and unexpected IP SAN are rejected.
        let (no_san_dns_leaf, _) =
            ca.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
        let no_san_der = CertificateDer::pem_slice_iter(&no_san_dns_leaf)
            .next()
            .unwrap()
            .unwrap();
        let (_, no_san_parsed) = parse_x509_certificate(no_san_der.as_ref()).unwrap();
        assert!(
            validate_renewed_bundle_strict(
                &RenewedSvidBundle {
                    cert_pem: no_san_dns_leaf.clone(),
                    ca_pem: ca.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                no_san_parsed.public_key().raw,
                &spiffe,
                &["oquenad.ibitus.internal".to_owned()],
                &[],
                true,
                None,
                now_secs,
            )
            .is_err()
        );
        assert!(
            validate_renewed_bundle_strict(
                &RenewedSvidBundle {
                    cert_pem: no_san_dns_leaf,
                    ca_pem: ca.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                no_san_parsed.public_key().raw,
                &spiffe,
                &[],
                &[req_ip],
                true,
                None,
                now_secs,
            )
            .is_err()
        );
        assert!(
            validate_renewed_bundle_strict(
                &RenewedSvidBundle {
                    cert_pem: rotated_pem,
                    ca_pem: ca.ca_pem.clone(),
                    expires_unix_ms: 0,
                },
                parsed.public_key().raw,
                &spiffe,
                &["oquenad.ibitus.internal".to_owned()],
                &[],
                true,
                None,
                now_secs,
            )
            .is_err()
        );

        // M5: IPv6 host/port formatting, invalid endpoints, and whitespace/control rejection.
        assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
        assert_eq!(format_host_port("localhost", 8443), "localhost:8443");
        for bad_ep in [
            "https://[::1]junk/acme",
            "https://[not-ipv6]:8443/acme",
            "https://ca.internal/acme\tbad",
            "https://ca.internal/acme\n",
            "https://ca.internal/acme path",
        ] {
            assert!(
                AcmeEndpoint::parse(bad_ep).is_err(),
                "expected parse error for {bad_ep}"
            );
        }
        for bad_path in ["", "/re new", "/renew\x07", "/renew\r\n"] {
            assert!(
                normalize_endpoint_path(bad_path, "/acme").is_err(),
                "expected path error for {bad_path:?}"
            );
        }

        // M5: Chunked body containing embedded "0\r\n\r\n" + trailers + strict CRLF checks.
        let embedded = b"prefix\r\n0\r\n\r\nsuffix";
        let framed = format!("{:x}\r\n", embedded.len())
            .into_bytes()
            .into_iter()
            .chain(embedded.iter().copied())
            .chain(*b"\r\n0\r\nX-Check: ok\r\n\r\n")
            .collect::<Vec<_>>();
        assert_eq!(decode_chunked_body(&framed, 1024).unwrap(), embedded);
        assert!(decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n", 1024).is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n", 1024).is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\nextra", 1024).is_err());
        assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\nX-Bad: 1\n\r\n", 1024).is_err());

        // exchange_http1 over duplex verifies embedded 0\r\n\r\n, conflicting TE+CL, unsupported TE, and EOF CL check.
        let (mut cli, mut srv) = tokio::io::duplex(4096);
        let framed_clone = framed.clone();
        let srv_task = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            let hdr = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            srv.write_all(hdr).await.unwrap();
            srv.write_all(&framed_clone[..15]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            srv.write_all(&framed_clone[15..]).await.unwrap();
            let _ = srv.shutdown().await;
        });
        let resp = exchange_http1(
            &mut cli,
            b"GET / HTTP/1.1\r\n\r\n",
            false,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.body, embedded);
        srv_task.await.unwrap();

        for bad_raw in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe".as_slice(),
        ] {
            let (mut c, mut s) = tokio::io::duplex(1024);
            let raw_owned = bad_raw.to_vec();
            let t = tokio::spawn(async move {
                let mut req = [0u8; 64];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(&raw_owned).await;
                let _ = s.shutdown().await;
            });
            assert!(
                exchange_http1(
                    &mut c,
                    b"GET / HTTP/1.1\r\n\r\n",
                    false,
                    Duration::from_secs(2)
                )
                .await
                .is_err()
            );
            t.await.unwrap();
        }
    }
}
