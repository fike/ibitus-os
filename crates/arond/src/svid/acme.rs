// SPDX-License-Identifier: Apache-2.0
//! PQ-TLS 1.3 mTLS / UDS ACME renewal client backed by `ibitus_cotis_rt::http1`.

use super::*;
use crate::svid::reenroll::{TpmReenrollAttestation, build_tpm_reenroll_attestation};
use crate::tpm::TpmBackend;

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
        if raw.is_empty()
            || raw.chars().any(|c| c.is_control() || c.is_whitespace())
            || raw.contains("..")
        {
            return Err(SvidError::InvalidConfig(format!(
                "invalid ACME endpoint '{raw}'"
            )));
        }
        let trimmed = raw;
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
    /// Server-auth-only PQ-TLS 1.3 pinned CA path for post-expiration TPM-AK re-enrollment.
    /// Requires attaching a live TPM-AK backend via [`AcmeMtlsAuthority::with_tpm_reenroll_backend`].
    ServerAuthOnlyPath {
        /// PEM-encoded trust bundle CA path.
        ca_path: PathBuf,
    },
    /// Inline server-auth-only PQ-TLS 1.3 pinned CA bytes for post-expiration TPM-AK re-enrollment.
    /// Requires attaching a live TPM-AK backend via [`AcmeMtlsAuthority::with_tpm_reenroll_backend`].
    ServerAuthOnlyInline {
        /// PEM-encoded trust bundle CA bytes.
        ca_pem: Vec<u8>,
    },
}

/// Pure-Rust bounded HTTP/1.1 ACME-mTLS authority client over `tokio_rustls::TlsConnector`
/// (mandatory PQ-TLS 1.3 mTLS) or `tokio::net::UnixStream` (enforcing `SO_PEERCRED` UID allowlist).
#[derive(Clone)]
pub struct AcmeMtlsAuthority {
    endpoint: AcmeEndpoint,
    tls: Option<AcmeTlsMaterials>,
    require_pq: bool,
    timeout: Duration,
    tpm_quote_provider: Option<TpmQuoteHeaderProvider>,
    tpm_reenroll: Option<(Arc<dyn TpmBackend>, u32)>,
    allowed_uds_peer_uids: Vec<u32>,
}

pub(super) fn default_acme_uds_peer_uids() -> Vec<u32> {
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
            tpm_reenroll: None,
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
            tpm_reenroll: None,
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

    /// Attaches a live TPM-AK backend generating a hardware-attested [`TpmReenrollAttestation`]
    /// bound to the ACME `Replay-Nonce` and CSR DER. Mandatory for `ServerAuthOnly*` HTTPS flows.
    #[must_use]
    pub fn with_tpm_reenroll_backend(mut self, tpm: Arc<dyn TpmBackend>, pcr_mask: u32) -> Self {
        self.tpm_reenroll = Some((tpm, pcr_mask));
        self
    }

    fn is_server_auth_only(&self) -> bool {
        matches!(
            self.tls,
            Some(
                AcmeTlsMaterials::ServerAuthOnlyPath { .. }
                    | AcmeTlsMaterials::ServerAuthOnlyInline { .. }
            )
        )
    }

    pub(super) fn build_client_config(
        &self,
        override_cert_pem: Option<&[u8]>,
    ) -> Result<Arc<ClientConfig>, SvidError> {
        let Some(materials) = &self.tls else {
            return Err(SvidError::InvalidConfig(
                "missing TLS materials for HTTPS ACME authority".to_owned(),
            ));
        };
        let (ca_pem, client_auth) = match materials {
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
                (ca, Some((cert, key)))
            }
            AcmeTlsMaterials::Inline {
                ca_pem,
                cert_pem,
                key_pem,
            } => (ca_pem.clone(), Some((cert_pem.clone(), key_pem.clone()))),
            AcmeTlsMaterials::ServerAuthOnlyPath { ca_path } => {
                (read_regular_bounded(ca_path, MAX_PEM_READ_BYTES)?, None)
            }
            AcmeTlsMaterials::ServerAuthOnlyInline { ca_pem } => (ca_pem.clone(), None),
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

        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| SvidError::Crypto(format!("TLS 1.3 config error: {e}")))?
            .with_root_certificates(roots);
        let cfg = match client_auth {
            Some((cert_pem, key_pem)) => {
                let client_certs: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(&cert_pem)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| {
                            SvidError::Crypto(format!("parse client SVID cert PEM: {e}"))
                        })?;
                if client_certs.is_empty() {
                    return Err(SvidError::Crypto(
                        "client mTLS cert PEM contains zero certificates".to_owned(),
                    ));
                }
                let client_key = PrivateKeyDer::from_pem_slice(&key_pem)
                    .map_err(|e| SvidError::Crypto(format!("parse client SVID key PEM: {e}")))?;
                builder
                    .with_client_auth_cert(client_certs, client_key)
                    .map_err(|e| SvidError::Crypto(format!("configure mTLS client auth: {e}")))?
            }
            None => builder.with_no_client_auth(),
        };
        Ok(Arc::new(cfg))
    }

    async fn send_http1(
        &self,
        tls_cfg: Option<&Arc<ClientConfig>>,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Http1Response, SvidError> {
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
                exchange_http1_buffered(
                    &mut tls_stream,
                    &wire,
                    allow_empty_body,
                    MAX_HTTP_BODY_BYTES,
                    self.timeout,
                )
                .await
                .map_err(|e| SvidError::Authority(e.to_string()))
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
                exchange_http1_buffered(
                    &mut stream,
                    &wire,
                    allow_empty_body,
                    MAX_HTTP_BODY_BYTES,
                    self.timeout,
                )
                .await
                .map_err(|e| SvidError::Authority(e.to_string()))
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
pub(super) struct AcmeDirectory {
    #[serde(rename = "newNonce", default)]
    new_nonce: Option<String>,
    #[serde(default)]
    renew: Option<String>,
    #[serde(default)]
    reenroll: Option<String>,
    #[serde(rename = "newOrder", default)]
    new_order: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct AcmeRenewRequest<'a> {
    spiffe_id: &'a str,
    csr_der_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_cert_pem: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tpm_attestation: Option<TpmReenrollAttestation>,
}

#[derive(Debug, Deserialize)]
pub(super) struct AcmeRenewResponse {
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
        if self.is_server_auth_only() && self.tpm_reenroll.is_none() {
            return Err(SvidError::InvalidConfig(
                "server-auth-only HTTPS re-enrollment requires live TPM-AK attestation backend"
                    .to_owned(),
            ));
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

        let mut nonce = if let Some(n) = dir_resp.headers.get("replay-nonce")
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

        let nonce_target_fallback = directory
            .new_nonce
            .as_deref()
            .map(|raw| normalize_endpoint_path(raw, &base))
            .transpose()?
            .unwrap_or_else(|| format!("{base}/new-nonce"));

        let renew_target = if self.is_server_auth_only() {
            directory
                .reenroll
                .as_deref()
                .or(directory.renew.as_deref())
                .or(directory.new_order.as_deref())
                .map(|raw| normalize_endpoint_path(raw, &base))
                .transpose()?
                .unwrap_or_else(|| format!("{base}/reenroll"))
        } else {
            directory
                .renew
                .as_deref()
                .or(directory.new_order.as_deref())
                .map(|raw| normalize_endpoint_path(raw, &base))
                .transpose()?
                .unwrap_or_else(|| format!("{base}/renew"))
        };

        let spiffe_str = node_spiffe.to_string();
        let current_pem_str = match current_cert_pem {
            Some(bytes) => Some(std::str::from_utf8(bytes).map_err(|_| {
                SvidError::Crypto("current certificate PEM is not valid UTF-8".to_owned())
            })?),
            None => None,
        };

        let mut last_resp = None;
        for attempt in 0..2 {
            let tpm_attestation = if let Some((tpm, pcr_mask)) = &self.tpm_reenroll {
                let tpm_bg = Arc::clone(tpm);
                let mask = *pcr_mask;
                let nonce_bg = nonce.clone();
                let csr_bg = csr_der.to_vec();
                let proof = tokio::task::spawn_blocking(move || {
                    build_tpm_reenroll_attestation(tpm_bg.as_ref(), mask, &nonce_bg, &csr_bg)
                })
                .await
                .map_err(|e| {
                    SvidError::Authority(format!("TPM re-enrollment task join error: {e}"))
                })??;
                Some(proof)
            } else {
                None
            };
            let req_payload = AcmeRenewRequest {
                spiffe_id: &spiffe_str,
                csr_der_b64: STANDARD.encode(csr_der),
                current_cert_pem: current_pem_str,
                tpm_attestation: tpm_attestation.clone(),
            };
            let req_json = serde_json::to_vec(&req_payload)
                .map_err(|e| SvidError::Authority(format!("serialize ACME renew request: {e}")))?;

            let mut extra_headers_owned: Vec<(&str, String)> = vec![
                ("Replay-Nonce", nonce.clone()),
                ("X-Ibitus-Spiffe-Id", spiffe_str.clone()),
            ];
            if let Some(proof) = tpm_attestation {
                extra_headers_owned.push(("X-Ibitus-Tpm-Ak-Key-Id", proof.ak_key_id));
                extra_headers_owned.push(("X-Ibitus-Tpm-Quote", proof.tpms_attest_b64));
                extra_headers_owned.push(("X-Ibitus-Nonce", proof.qualifying_data_hex));
            } else if let Some((quote_b64, quote_nonce_hex)) = self
                .tpm_quote_provider
                .as_ref()
                .and_then(|provider| provider(&nonce))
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
            if attempt == 0 && renew_resp.status_code == 400 {
                let body_lower = String::from_utf8_lossy(&renew_resp.body).to_ascii_lowercase();
                let header_nonce = renew_resp
                    .headers
                    .get("replay-nonce")
                    .filter(|v| !v.is_empty())
                    .cloned();
                let is_bad_nonce = body_lower.contains("badnonce")
                    || body_lower.contains("bad nonce")
                    || header_nonce.is_some();
                if is_bad_nonce {
                    if let Some(fresh) = header_nonce {
                        nonce = fresh;
                        continue;
                    }
                    let nr = self
                        .send_http1(tls_cfg.as_ref(), "HEAD", &nonce_target_fallback, &[], &[])
                        .await?;
                    if (nr.status_code == 200 || nr.status_code == 204)
                        && let Some(fresh) =
                            nr.headers.get("replay-nonce").filter(|v| !v.is_empty())
                    {
                        nonce = fresh.clone();
                        continue;
                    }
                }
            }
            last_resp = Some(renew_resp);
            break;
        }
        let renew_resp = last_resp
            .ok_or_else(|| SvidError::Authority("ACME renew failed without response".to_owned()))?;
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

#[cfg(test)]
pub(super) fn parse_http_headers(
    raw: &str,
) -> Result<ibitus_cotis_rt::http1::ParsedHttp1Head, SvidError> {
    ibitus_cotis_rt::http1::parse_http1_head(raw).map_err(|e| SvidError::Authority(e.to_string()))
}

#[cfg(test)]
pub(super) async fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, SvidError> {
    ibitus_cotis_rt::http1::decode_chunked_body(raw, max_bytes)
        .await
        .map_err(|e| SvidError::Authority(e.to_string()))
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), SvidError> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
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
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| SvidError::InvalidConfig(format!("invalid port '{authority}'")))?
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
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| SvidError::InvalidConfig(format!("invalid port '{authority}'")))?;
        return Ok((h.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

pub(super) fn normalize_endpoint_path(raw: &str, base_path: &str) -> Result<String, SvidError> {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains("..")
    {
        return Err(SvidError::Authority(format!("unsafe ACME path '{raw}'")));
    }
    let trimmed = raw;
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
