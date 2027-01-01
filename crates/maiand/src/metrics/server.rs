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
    let policy = Arc::new(DynamicPolicyCache {
        baseline,
        bundle_path: policy_bundle_path,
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

#[derive(Deserialize)]
pub(super) struct PersistedDynamicPolicy {
    policy_cedar: String,
    #[serde(default)]
    expires_unix_ms: u64,
}

pub(super) type PolicyFileSig = (u64, u64, u64, i64, i64);

pub(super) struct CachedPolicyBundle {
    sig: PolicyFileSig,
    expires_unix_ms: u64,
    evaluator: Arc<PolicyEvaluator>,
}

pub(super) struct DynamicPolicyCache {
    baseline: Arc<PolicyEvaluator>,
    bundle_path: PathBuf,
    cached: Mutex<Option<CachedPolicyBundle>>,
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
        let now_ms = now_unix_ms();

        {
            let guard = match self.cached.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(entry) = guard.as_ref()
                && entry.sig == sig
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
            expires_unix_ms: doc.expires_unix_ms,
            evaluator: Arc::clone(&eval),
        });
        Ok(eval)
    }
}

type TlsFileFp = (u64, u64, u64, i64, i64, i64, i64);
type TlsBundleFingerprint = Option<(TlsFileFp, TlsFileFp, TlsFileFp)>;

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

fn read_tls_bundle_fingerprint(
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
