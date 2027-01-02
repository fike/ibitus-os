// SPDX-License-Identifier: Apache-2.0
//! PQ-TLS 1.3 mTLS OpenMetrics HTTPS scrape server and Cedar dynamic policy cache.

use super::*;

/// Handle controlling a background OpenMetrics PQ-TLS 1.3 mTLS HTTPS scrape listener.
#[derive(Debug)]
pub struct OpenMetricsServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<()>,
}

impl OpenMetricsServerHandle {
    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals graceful shutdown and waits for the scrape listener task to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
    }
}

/// Starts the OpenMetrics `/metrics` HTTPS listener enforcing mandatory PQ-TLS 1.3 mTLS,
/// single `spiffe://` SAN validation, and Cedar `Action::InspectRead` authorization.
pub fn spawn_openmetrics_https_server<F>(
    listener: TcpListener,
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
    shutdown: F,
) -> Result<OpenMetricsServerHandle, MetricsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let addr = listener.local_addr()?;
    let ca_path = cfg
        .telemetry
        .tls_ca_cert
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-ca-cert".to_owned()))?;
    let cert_path = cfg
        .telemetry
        .tls_cert
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-cert".to_owned()))?;
    let key_path = cfg
        .telemetry
        .tls_key
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-key".to_owned()))?;

    let ca_pem = read_bounded_pem(ca_path, "CA cert")?;
    let cert_pem = read_bounded_pem(cert_path, "server cert")?;
    let key_pem = read_bounded_secret_pem(key_path, "server key")?;

    let tls_cfg = build_pq_mtls_server_config(&ca_pem, &cert_pem, &key_pem)?;
    let initial_fp = read_tls_bundle_fingerprint(ca_path, cert_path, key_path);
    let baseline = Arc::new(
        PolicyEvaluator::for_trust_domain(&cfg.trust_domain)
            .map_err(|e| MetricsError::Policy(e.to_string()))?,
    );
    let policy_bundle_path = cfg
        .policy_bundle_path
        .clone()
        .unwrap_or_else(|| cfg.state_dir.join("oquenad/policy-bundle.json"));
    let policy_anchors_path = cfg
        .policy_trust_anchors_path
        .clone()
        .unwrap_or_else(|| cfg.state_dir.join("oquenad/policy-trust-anchors.json"));
    let policy = Arc::new(DynamicPolicyCache {
        baseline,
        bundle_path: policy_bundle_path,
        anchors_path: policy_anchors_path,
        trust_domain: cfg.trust_domain.clone(),
        node_id: cfg.node_id.clone(),
        cached: Mutex::new(None),
    });

    let tls_cache = Arc::new(TlsAcceptorCache {
        ca_path: ca_path.to_path_buf(),
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        state: RwLock::new((TlsAcceptor::from(tls_cfg), initial_fp)),
    });
    let handshake_sem = Arc::new(Semaphore::new(MAX_OPENMETRICS_HANDSHAKES));
    let active_sem = Arc::new(Semaphore::new(MAX_OPENMETRICS_CONNECTIONS));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let ctx = Arc::new(OpenMetricsConnCtx {
        tls_cache: Arc::clone(&tls_cache),
        policy,
        cfg,
        started_at,
        nvme_probe,
    });

    let join_handle = tokio::spawn(async move {
        tokio::pin!(shutdown);
        tokio::pin!(shutdown_rx);
        let mut reload_tick = tokio::time::interval(Duration::from_secs(1));
        reload_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = &mut shutdown_rx => break,
                _ = reload_tick.tick() => {
                    let cache = Arc::clone(&tls_cache);
                    let _ = tokio::task::spawn_blocking(move || cache.refresh_if_changed()).await;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let Ok(conn_permit) = Arc::clone(&active_sem).try_acquire_owned() else {
                                continue;
                            };
                            let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                                continue;
                            };
                            let ctx = Arc::clone(&ctx);
                            tokio::spawn(async move {
                                handle_openmetrics_conn(stream, ctx, hs_permit, conn_permit).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "OpenMetrics HTTPS accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(OpenMetricsServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    })
}

const POLICY_BUNDLE_DOMAIN: &[u8] = b"ibitus-policy-bundle-v2\0";
const MAX_TRUST_ANCHORS_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
pub(super) struct PersistedDynamicPolicy {
    #[serde(default)]
    revision: u64,
    policy_cedar: String,
    #[serde(default)]
    signer_key_id: String,
    #[serde(default)]
    signature_algorithm: String,
    #[serde(default)]
    signature_b64: String,
    #[serde(default)]
    issued_unix_ms: u64,
    #[serde(default)]
    expires_unix_ms: u64,
    #[serde(default)]
    break_glass_approvals: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct PolicyAnchorsWrapper {
    #[serde(default)]
    signers: BTreeMap<String, String>,
}

fn decode_b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>, MetricsError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(4) {
        return Err(MetricsError::Policy("invalid base64 length".to_owned()));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let a = decode_b64_val(chunk[0])
            .ok_or_else(|| MetricsError::Policy("invalid base64 byte".to_owned()))?;
        let b = decode_b64_val(chunk[1])
            .ok_or_else(|| MetricsError::Policy("invalid base64 byte".to_owned()))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(MetricsError::Policy("invalid base64 padding".to_owned()));
            }
            break;
        }
        let c = decode_b64_val(chunk[2])
            .ok_or_else(|| MetricsError::Policy("invalid base64 byte".to_owned()))?;
        out.push(((b & 0x0F) << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err(MetricsError::Policy("invalid base64 padding".to_owned()));
            }
            break;
        }
        let d = decode_b64_val(chunk[3])
            .ok_or_else(|| MetricsError::Policy("invalid base64 byte".to_owned()))?;
        out.push(((c & 0x03) << 6) | d);
    }
    Ok(out)
}

fn decode_ed25519_pubkey(raw: &str) -> Result<[u8; 32], MetricsError> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(32);
        let b = trimmed.as_bytes();
        for pair in b.as_chunks::<2>().0 {
            let s = std::str::from_utf8(pair)
                .map_err(|_| MetricsError::Policy("invalid pubkey hex".to_owned()))?;
            let v = u8::from_str_radix(s, 16)
                .map_err(|_| MetricsError::Policy("invalid pubkey hex".to_owned()))?;
            out.push(v);
        }
        out
    } else {
        decode_base64_standard(trimmed)?
    };
    bytes
        .try_into()
        .map_err(|_| MetricsError::Policy("Ed25519 public key must be 32 bytes".to_owned()))
}

fn push_len_prefixed(msg: &mut Vec<u8>, value: &str, label: &str) -> Result<(), MetricsError> {
    if value.is_empty() || value.contains('\0') {
        return Err(MetricsError::Policy(format!(
            "{label} must be non-empty without NUL"
        )));
    }
    let len = u32::try_from(value.len())
        .map_err(|_| MetricsError::Policy(format!("{label} exceeds u32 length")))?;
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(value.as_bytes());
    Ok(())
}

fn verify_dynamic_policy_signature(
    doc: &PersistedDynamicPolicy,
    anchors_path: &Path,
    trust_domain: &str,
    node_id: &str,
) -> Result<(), MetricsError> {
    use aws_lc_rs::digest;
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

    if doc.revision == 0 {
        return Err(MetricsError::Policy(
            "dynamic policy bundle revision must be >= 1".to_owned(),
        ));
    }
    if !doc.signature_algorithm.eq_ignore_ascii_case("ed25519") {
        return Err(MetricsError::Policy(format!(
            "unsupported dynamic policy signature_algorithm '{}'",
            doc.signature_algorithm
        )));
    }
    let fd = open(
        anchors_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        MetricsError::Policy(format!(
            "open policy trust anchors '{}' (fail-closed): {e}",
            anchors_path.display()
        ))
    })?;
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| MetricsError::Policy(format!("stat policy trust anchors: {e}")))?;
    if !meta.file_type().is_file() || meta.len() > MAX_TRUST_ANCHORS_BYTES {
        return Err(MetricsError::Policy(
            "policy trust anchors must be a regular file <= 64 KiB".to_owned(),
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_TRUST_ANCHORS_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| MetricsError::Policy(format!("read policy trust anchors: {e}")))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_TRUST_ANCHORS_BYTES {
        return Err(MetricsError::Policy(
            "policy trust anchors exceeded 64 KiB".to_owned(),
        ));
    }
    let signer_map: BTreeMap<String, String> =
        if let Ok(wrapped) = serde_json::from_slice::<PolicyAnchorsWrapper>(&raw) {
            wrapped.signers
        } else {
            serde_json::from_slice::<BTreeMap<String, String>>(&raw)
                .map_err(|e| MetricsError::Policy(format!("parse policy trust anchors: {e}")))?
        };
    let pub_raw = signer_map.get(&doc.signer_key_id).ok_or_else(|| {
        MetricsError::Policy(format!(
            "unknown dynamic policy signer_key_id '{}'",
            doc.signer_key_id
        ))
    })?;
    let pub_key = decode_ed25519_pubkey(pub_raw)?;
    let sig_bytes = decode_base64_standard(&doc.signature_b64)?;
    if sig_bytes.len() != 64 {
        return Err(MetricsError::Policy(
            "dynamic policy Ed25519 signature must be 64 bytes".to_owned(),
        ));
    }
    let cedar_hash = digest::digest(&digest::SHA256, doc.policy_cedar.as_bytes());
    let mut msg = Vec::with_capacity(
        POLICY_BUNDLE_DOMAIN.len() + 4 + trust_domain.len() + 4 + node_id.len() + 8 + 32 + 17,
    );
    msg.extend_from_slice(POLICY_BUNDLE_DOMAIN);
    push_len_prefixed(&mut msg, trust_domain, "trust_domain")?;
    push_len_prefixed(&mut msg, node_id, "node_id")?;
    msg.extend_from_slice(&doc.revision.to_be_bytes());
    msg.extend_from_slice(cedar_hash.as_ref());
    msg.extend_from_slice(&doc.issued_unix_ms.to_be_bytes());
    msg.extend_from_slice(&doc.expires_unix_ms.to_be_bytes());
    msg.push(u8::from(!doc.break_glass_approvals.is_empty()));
    UnparsedPublicKey::new(&ED25519, &pub_key)
        .verify(&msg, &sig_bytes)
        .map_err(|_| MetricsError::Policy("dynamic policy Ed25519 signature invalid".to_owned()))
}

pub(super) type PolicyFileSig = (u64, u64, u64, i64, i64);

pub(super) struct CachedPolicyBundle {
    sig: PolicyFileSig,
    anchors_sig: Option<PolicyFileSig>,
    expires_unix_ms: u64,
    evaluator: Arc<PolicyEvaluator>,
}

pub(super) struct DynamicPolicyCache {
    baseline: Arc<PolicyEvaluator>,
    bundle_path: PathBuf,
    anchors_path: PathBuf,
    trust_domain: String,
    node_id: String,
    cached: Mutex<Option<CachedPolicyBundle>>,
}

fn stat_policy_sig(path: &Path) -> Option<PolicyFileSig> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
    ))
}

impl DynamicPolicyCache {
    fn active_evaluator(&self) -> Result<Arc<PolicyEvaluator>, MetricsError> {
        let fd = match open(
            &self.bundle_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(err) if err == rustix::io::Errno::NOENT => {
                let mut guard = match self.cached.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                *guard = None;
                return Ok(Arc::clone(&self.baseline));
            }
            Err(err) => {
                return Err(MetricsError::Policy(format!(
                    "open dynamic policy bundle '{}': {err}",
                    self.bundle_path.display()
                )));
            }
        };

        let file = std::fs::File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| MetricsError::Policy(format!("stat dynamic policy bundle: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' is not a regular file",
                self.bundle_path.display()
            )));
        }
        if meta.len() > MAX_POLICY_BUNDLE_BYTES {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' exceeds {MAX_POLICY_BUNDLE_BYTES} bytes",
                self.bundle_path.display()
            )));
        }
        let sig: PolicyFileSig = (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        );
        let anchors_sig = stat_policy_sig(&self.anchors_path);
        let now_ms = now_unix_ms();

        {
            let guard = match self.cached.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(entry) = guard.as_ref()
                && entry.sig == sig
                && entry.anchors_sig == anchors_sig
            {
                if entry.expires_unix_ms != 0 && now_ms >= entry.expires_unix_ms {
                    return Ok(Arc::clone(&self.baseline));
                }
                return Ok(Arc::clone(&entry.evaluator));
            }
        }

        let mut buf = Vec::new();
        file.take(MAX_POLICY_BUNDLE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| MetricsError::Policy(format!("read dynamic policy bundle: {e}")))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_POLICY_BUNDLE_BYTES {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' exceeds {MAX_POLICY_BUNDLE_BYTES} bytes",
                self.bundle_path.display()
            )));
        }
        let doc: PersistedDynamicPolicy = serde_json::from_slice(&buf)
            .map_err(|e| MetricsError::Policy(format!("parse dynamic policy bundle: {e}")))?;
        verify_dynamic_policy_signature(
            &doc,
            &self.anchors_path,
            &self.trust_domain,
            &self.node_id,
        )?;

        let eval = if doc.expires_unix_ms != 0 && now_ms >= doc.expires_unix_ms {
            Arc::clone(&self.baseline)
        } else {
            Arc::new(
                self.baseline
                    .with_additional_policies(&doc.policy_cedar)
                    .map_err(|e| MetricsError::Policy(e.to_string()))?,
            )
        };
        let mut guard = match self.cached.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(CachedPolicyBundle {
            sig,
            anchors_sig,
            expires_unix_ms: doc.expires_unix_ms,
            evaluator: Arc::clone(&eval),
        });
        Ok(eval)
    }
}

pub(super) type TlsFileFp = (u64, u64, u64, i64, i64, i64, i64);
pub(super) type TlsBundleFingerprint = Option<(TlsFileFp, TlsFileFp, TlsFileFp)>;

fn stat_tls_file_fp(path: &Path) -> Option<TlsFileFp> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let meta = std::fs::File::from(fd).metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    ))
}

pub(super) fn read_tls_bundle_fingerprint(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> TlsBundleFingerprint {
    Some((
        stat_tls_file_fp(ca_path)?,
        stat_tls_file_fp(cert_path)?,
        stat_tls_file_fp(key_path)?,
    ))
}

pub(super) struct TlsAcceptorCache {
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    state: RwLock<(TlsAcceptor, TlsBundleFingerprint)>,
}

impl TlsAcceptorCache {
    fn current(&self) -> TlsAcceptor {
        match self.state.read() {
            Ok(g) => g.0.clone(),
            Err(poisoned) => poisoned.into_inner().0.clone(),
        }
    }

    fn refresh_if_changed(&self) {
        let Some(next_fp) =
            read_tls_bundle_fingerprint(&self.ca_path, &self.cert_path, &self.key_path)
        else {
            return;
        };
        let unchanged = match self.state.read() {
            Ok(g) => g.1 == Some(next_fp),
            Err(poisoned) => poisoned.into_inner().1 == Some(next_fp),
        };
        if unchanged {
            return;
        }
        let reloaded = (|| -> Result<TlsAcceptor, MetricsError> {
            let ca_pem = read_bounded_pem(&self.ca_path, "CA cert")?;
            let cert_pem = read_bounded_pem(&self.cert_path, "server cert")?;
            let key_pem = read_bounded_secret_pem(&self.key_path, "server key")?;
            let cfg = build_pq_mtls_server_config(&ca_pem, &cert_pem, &key_pem)?;
            Ok(TlsAcceptor::from(cfg))
        })();
        match reloaded {
            Ok(acceptor) => {
                let mut guard = match self.state.write() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                *guard = (acceptor, Some(next_fp));
            }
            Err(err) => {
                tracing::warn!(error = %err, "keeping last good OpenMetrics TLS config after reload failure");
            }
        }
    }
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

pub(super) struct OpenMetricsConnCtx {
    tls_cache: Arc<TlsAcceptorCache>,
    policy: Arc<DynamicPolicyCache>,
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
}

pub(super) async fn handle_openmetrics_conn(
    stream: tokio::net::TcpStream,
    ctx: Arc<OpenMetricsConnCtx>,
    hs_permit: OwnedSemaphorePermit,
    _conn_permit: OwnedSemaphorePermit,
) {
    let cache = Arc::clone(&ctx.tls_cache);
    let _ = tokio::task::spawn_blocking(move || cache.refresh_if_changed()).await;
    let acceptor = ctx.tls_cache.current();
    let tls_res =
        tokio::time::timeout(OPENMETRICS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
    drop(hs_permit);
    let Ok(Ok(mut tls_stream)) = tls_res else {
        return;
    };

    let peer_spiffe = match tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|leaf| extract_single_spiffe_san(leaf.as_ref()))
    {
        Some(Ok(id)) => id,
        _ => return,
    };

    let target = TargetResource::node(&ctx.cfg.node_id, &ctx.cfg.trust_domain);
    let authorized = if peer_spiffe.trust_domain() == ctx.cfg.trust_domain {
        let policy = Arc::clone(&ctx.policy);
        let peer_for_eval = peer_spiffe.clone();
        let target_for_eval = target.clone();
        match tokio::task::spawn_blocking(move || -> Result<bool, MetricsError> {
            let evaluator = policy.active_evaluator()?;
            let inspect_ok = evaluator
                .authorize_spiffe_principal(
                    &peer_for_eval,
                    Action::InspectRead,
                    &target_for_eval,
                    RequestContext::none(),
                )
                .is_ok_and(|d| d.allowed);
            let hw_ok = evaluator
                .authorize_spiffe_principal(
                    &peer_for_eval,
                    Action::HardwareRead,
                    &target_for_eval,
                    RequestContext::none(),
                )
                .is_ok_and(|d| d.allowed);
            Ok(inspect_ok && hw_ok)
        })
        .await
        {
            Ok(Ok(allowed)) => allowed,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "failing closed on OpenMetrics dynamic Cedar reload error");
                false
            }
            Err(err) => {
                tracing::warn!(error = %err, "failing closed on OpenMetrics Cedar task join error");
                false
            }
        }
    } else {
        false
    };

    if !authorized {
        let body = b"forbidden: Cedar InspectRead denied\n";
        let _ = write_http_response(
            &mut tls_stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            body,
        )
        .await;
        return;
    }

    let mut req_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let max_read = MAX_HTTP_REQUEST_BYTES.saturating_add(1);
    let read_res = tokio::time::timeout(OPENMETRICS_HTTP_READ_TIMEOUT, async {
        while req_buf.len() < max_read {
            let n = tls_stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let take_len = n.min(max_read.saturating_sub(req_buf.len()));
            req_buf.extend_from_slice(&chunk[..take_len]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;

    if !matches!(read_res, Ok(Ok(()))) || req_buf.is_empty() {
        return;
    }

    let header_end = req_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4));
    if req_buf.len() > MAX_HTTP_REQUEST_BYTES
        && header_end.is_none_or(|end| end > MAX_HTTP_REQUEST_BYTES)
    {
        let _ = write_http_response(
            &mut tls_stream,
            "431 Request Header Fields Too Large",
            "text/plain; charset=utf-8",
            b"request header fields too large\n",
        )
        .await;
        return;
    }
    let Some(end) = header_end else {
        let _ = write_http_response(
            &mut tls_stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"incomplete HTTP request\n",
        )
        .await;
        return;
    };

    let req_text = String::from_utf8_lossy(&req_buf[..end]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    if method != "GET" {
        let _ = write_http_response(
            &mut tls_stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
        )
        .await;
        return;
    }
    if path != "/metrics" {
        let _ = write_http_response(
            &mut tls_stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found\n",
        )
        .await;
        return;
    }

    let cfg_clone = Arc::clone(&ctx.cfg);
    let started_at = ctx.started_at;
    let probe_clone = ctx.nvme_probe.clone();
    let body = match tokio::task::spawn_blocking(move || {
        let snap = collect_metrics_snapshot(&cfg_clone, started_at, probe_clone.as_deref());
        encode_openmetrics(&snap)
    })
    .await
    {
        Ok(rendered) => rendered,
        Err(err) => {
            tracing::error!(error = %err, "OpenMetrics snapshot task failed");
            let _ = write_http_response(
                &mut tls_stream,
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                b"internal metrics collection error\n",
            )
            .await;
            return;
        }
    };

    let _ = write_http_response(
        &mut tls_stream,
        "200 OK",
        OPENMETRICS_CONTENT_TYPE,
        body.as_bytes(),
    )
    .await;
}

pub(super) async fn write_http_response_with_timeout<IO: tokio::io::AsyncWrite + Unpin>(
    io: &mut IO,
    status: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(timeout, async {
        io.write_all(header.as_bytes()).await?;
        io.write_all(body).await?;
        io.flush().await?;
        io.shutdown().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP response write timed out",
        )
    })?
}

pub(super) async fn write_http_response<IO: tokio::io::AsyncWrite + Unpin>(
    io: &mut IO,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_http_response_with_timeout(
        io,
        status,
        content_type,
        body,
        OPENMETRICS_HTTP_WRITE_TIMEOUT,
    )
    .await
}

pub(super) fn build_pq_mtls_server_config(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
) -> Result<Arc<ServerConfig>, MetricsError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(provider);

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| MetricsError::Tls(format!("invalid CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(MetricsError::Tls(
            "CA PEM contains no certificates".to_owned(),
        ));
    }
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| MetricsError::Tls(e.to_string()))?;
    }
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .build()
            .map_err(|e| MetricsError::Tls(e.to_string()))?;

    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MetricsError::Tls(format!("invalid server cert PEM: {e}")))?;
    let leaf = server_certs
        .first()
        .ok_or_else(|| MetricsError::Tls("server cert PEM is empty".to_owned()))?;
    validate_server_leaf_eku(leaf.as_ref())?;
    let key_der = PrivateKeyDer::from_pem_slice(server_key_pem)
        .map_err(|e| MetricsError::Tls(format!("invalid server key PEM: {e}")))?;
    let signing_key = any_supported_type(&key_der).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let certified = CertifiedKey::new(server_certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| MetricsError::Tls(format!("server cert/key mismatch: {e}")))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| MetricsError::Tls(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(Arc::new(FixedCertResolver(Arc::new(certified))));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

pub(super) fn validate_server_leaf_eku(cert_der: &[u8]) -> Result<(), MetricsError> {
    let (rem, cert) =
        parse_x509_certificate(cert_der).map_err(|e| MetricsError::Tls(e.to_string()))?;
    if !rem.is_empty() {
        return Err(MetricsError::Tls(
            "server certificate DER has trailing bytes".to_owned(),
        ));
    }
    let eku = cert
        .extended_key_usage()
        .map_err(|e| MetricsError::Tls(e.to_string()))?
        .ok_or_else(|| MetricsError::Tls("server certificate missing ServerAuth EKU".to_owned()))?;
    if !eku.value.server_auth {
        return Err(MetricsError::Tls(
            "server certificate missing ServerAuth EKU".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn read_bounded_pem(path: &Path, label: &str) -> Result<Vec<u8>, MetricsError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| MetricsError::Tls(format!("open {label} '{}': {e}", path.display())))?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_PEM_BYTES {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        )));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PEM_BYTES {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

pub(super) fn read_bounded_secret_pem(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, MetricsError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| MetricsError::Tls(format!("open {label} '{}': {e}", path.display())))?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_PEM_BYTES {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        )));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(MAX_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PEM_BYTES {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}
