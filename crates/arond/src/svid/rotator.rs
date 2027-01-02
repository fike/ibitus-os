// SPDX-License-Identifier: Apache-2.0
//! Background X.509-SVID rotation scheduler and clock-skew gate enforcement.

use super::*;

/// Configuration governing [`SvidRotator`] paths, SANs, clock gate, and renewal lead time.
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
    /// Active private key PEM path (`0600` or `0640`).
    pub key_path: PathBuf,
    /// File mode applied when writing `key_path` (`0o600` default or `0o640` for shared group read).
    pub key_file_mode: u32,
    /// Active SPIFFE trust bundle CA certificate(s) PEM path (`0644`).
    pub ca_path: PathBuf,
    /// Runtime SVID status JSON path (`0644`, default `/run/ibitus/arond-svid-status.json`).
    pub status_path: PathBuf,
    /// Optional root directory enabling versioned generation-dir (`gen-*`) + atomic symlink swap
    /// (`<root>/current/{ca.pem,server.pem,server.key}`) instead of per-file renames.
    pub generation_root: Option<PathBuf>,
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
            key_file_mode: 0o600,
            ca_path: ca_path.into(),
            status_path: status_path.into(),
            generation_root: None,
            renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
            poll_interval: DEFAULT_SVID_POLL_INTERVAL,
        }
    }

    /// Builds a configuration storing rotated credentials in versioned `gen-*` subdirectories under
    /// `root_dir`, atomically swapped via the relative symlink `<root_dir>/current`.
    #[must_use]
    pub fn with_generation_root(
        spiffe_id: SpiffeId,
        root_dir: impl Into<PathBuf>,
        status_path: impl Into<PathBuf>,
    ) -> Self {
        let root = root_dir.into();
        let active = root.join("current");
        Self {
            cert_path: active.join("server.pem"),
            key_path: active.join("server.key"),
            ca_path: active.join("ca.pem"),
            generation_root: Some(root),
            ..Self::new(
                spiffe_id,
                active.join("server.pem"),
                active.join("server.key"),
                active.join("ca.pem"),
                status_path,
            )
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

        if let Some((root_dir, link_name)) = self.effective_generation_root() {
            let ca_name = self
                .config
                .ca_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| SvidError::InvalidConfig("invalid CA filename".to_owned()))?;
            let key_name = self
                .config
                .key_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| SvidError::InvalidConfig("invalid key filename".to_owned()))?;
            let cert_name = self
                .config
                .cert_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| SvidError::InvalidConfig("invalid cert filename".to_owned()))?;
            commit_generation_dir_atomic(
                &root_dir,
                &link_name,
                &[
                    (ca_name, &bundle.ca_pem, 0o644),
                    (key_name, key_pem.as_bytes(), self.config.key_file_mode),
                    (cert_name, &bundle.cert_pem, 0o644),
                ],
            )?;
        } else {
            commit_rotated_files_atomic(&[
                (&self.config.ca_path, &bundle.ca_pem, 0o644),
                (
                    &self.config.key_path,
                    key_pem.as_bytes(),
                    self.config.key_file_mode,
                ),
                (&self.config.cert_path, &bundle.cert_pem, 0o644),
            ])?;
        }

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

    fn effective_generation_root(&self) -> Option<(PathBuf, String)> {
        if let Some(root) = &self.config.generation_root {
            return Some((root.clone(), "current".to_owned()));
        }
        let ca_parent = self.config.ca_path.parent()?;
        let key_parent = self.config.key_path.parent()?;
        let cert_parent = self.config.cert_path.parent()?;
        if ca_parent != key_parent || ca_parent != cert_parent {
            return None;
        }
        if ca_parent.file_name().and_then(|n| n.to_str()) != Some("current") {
            return None;
        }
        let root = ca_parent.parent()?;
        match fs::symlink_metadata(ca_parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Some((root.to_path_buf(), "current".to_owned()))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Some((root.to_path_buf(), "current".to_owned()))
            }
            _ => None,
        }
    }

    fn validate_all_write_targets(&self) -> Result<(), SvidError> {
        validate_write_target_nofollow(&self.config.status_path)?;
        if let Some((root_dir, link_name)) = self.effective_generation_root() {
            validate_generation_root(&root_dir, &link_name)?;
            for path in [
                &self.config.ca_path,
                &self.config.key_path,
                &self.config.cert_path,
            ] {
                if let Ok(meta) = fs::symlink_metadata(path)
                    && meta.file_type().is_symlink()
                {
                    return Err(SvidError::Io(format!(
                        "refusing to overwrite symlink '{}'",
                        path.display()
                    )));
                }
            }
            return Ok(());
        }
        for path in [
            &self.config.ca_path,
            &self.config.key_path,
            &self.config.cert_path,
        ] {
            validate_write_target_nofollow(path)?;
        }
        Ok(())
    }

    /// Runs the periodic renewal loop until `shutdown` resolves, backing off with jitter on errors.
    pub async fn run<F>(self: Arc<Self>, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        let _ = self.sync_status_from_disk(None);
        let mut consecutive_failures = 0u32;
        match self.maybe_rotate().await {
            Ok(_) => {}
            Err(err) => {
                consecutive_failures = 1;
                tracing::warn!(error = %err, "initial SVID rotation check failed");
            }
        }

        tokio::pin!(shutdown);
        loop {
            let wait = if consecutive_failures == 0 {
                self.config.poll_interval
            } else {
                compute_backoff_with_jitter(consecutive_failures)
            };
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("shutting down SVID rotator loop");
                    break;
                }
                () = tokio::time::sleep(wait) => {
                    match self.maybe_rotate().await {
                        Ok(_) => consecutive_failures = 0,
                        Err(err) => {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            tracing::warn!(
                                error = %err,
                                consecutive_failures,
                                "SVID rotation attempt failed"
                            );
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn compute_backoff_with_jitter(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let base_secs = (10u64.saturating_mul(1u64 << shift)).min(300);
    let raw = generate::<[u8; 4]>(&SystemRandom::new())
        .map(|r| u32::from_le_bytes(r.expose()))
        .unwrap_or(0);
    let jitter_pct = 80u64.saturating_add(u64::from(raw % 41));
    let ms = base_secs.saturating_mul(1_000).saturating_mul(jitter_pct) / 100;
    Duration::from_millis(ms.min(300_000))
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
