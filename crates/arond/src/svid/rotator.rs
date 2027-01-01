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
