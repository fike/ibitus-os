// SPDX-License-Identifier: Apache-2.0
//! Bounded TLS 1.3 HTTP/1.1 OCI client, reference parsing, and URL/host validation.

use super::*;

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

    pub(super) async fn get_parts_to_channel(
        &self,
        target: &HttpGetTarget<'_>,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Result<u64, StateError> {
        let mut sink = Http1ChunkSink::<std::io::Sink>::Channel(tx);
        self.get_parts_to_sink(target, &mut sink).await
    }

    /// Streams a bounded HTTP/1.1 `GET` response directly into `writer`.
    pub async fn get_parts_to_writer<W: Write>(
        &self,
        target: &HttpGetTarget<'_>,
        writer: &mut W,
    ) -> Result<u64, StateError> {
        let mut sink = Http1ChunkSink::Writer(writer);
        self.get_parts_to_sink(target, &mut sink).await
    }

    async fn get_parts_to_sink<W: Write>(
        &self,
        target: &HttpGetTarget<'_>,
        sink: &mut Http1ChunkSink<'_, W>,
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
            let (_, written) = exchange_http1_to_sink(
                &mut tls_stream,
                req.as_bytes(),
                Some(200),
                target.max_bytes,
                self.idle_timeout,
                self.total_timeout,
                sink,
            )
            .await
            .map_err(map_http1_error)?;
            Ok(written)
        } else {
            let mut plain = stream;
            let (_, written) = exchange_http1_to_sink(
                &mut plain,
                req.as_bytes(),
                Some(200),
                target.max_bytes,
                self.idle_timeout,
                self.total_timeout,
                sink,
            )
            .await
            .map_err(map_http1_error)?;
            Ok(written)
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

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(super) fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
}

pub(super) fn is_valid_oci_repo(repo: &str) -> bool {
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

pub(super) fn is_valid_oci_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.starts_with('.')
        && !tag.starts_with('-')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) fn validate_request_components(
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

pub(super) fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), StateError> {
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

pub(super) fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), StateError> {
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

pub(super) fn parse_nonzero_port(p_str: &str, authority: &str) -> Result<u16, StateError> {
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

pub(super) fn is_loopback_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}

pub(super) fn map_http1_error(err: Http1Error) -> StateError {
    match err {
        Http1Error::LimitExceeded(msg) => StateError::PreconditionFailed(msg),
        Http1Error::UnexpectedStatus(code) => {
            StateError::PreconditionFailed(format!("HTTP registry returned status {code}"))
        }
        Http1Error::Io(msg) | Http1Error::Timeout(msg) | Http1Error::Protocol(msg) => {
            StateError::Io(msg)
        }
    }
}

#[cfg(test)]
pub(super) fn parse_http_headers(
    raw: &str,
) -> Result<ibitus_cotis_rt::http1::ParsedHttp1Head, StateError> {
    ibitus_cotis_rt::http1::parse_http1_head(raw).map_err(map_http1_error)
}

#[cfg(test)]
pub(super) fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, StateError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| StateError::Io(e.to_string()))?;
    rt.block_on(ibitus_cotis_rt::http1::decode_chunked_body(raw, max_bytes))
        .map_err(map_http1_error)
}
