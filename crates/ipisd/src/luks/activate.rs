// SPDX-License-Identifier: Apache-2.0
//! Stdin-only `cryptsetup` LUKS2 activation and unlock orchestration.

use super::*;

/// Abstract LUKS2 device-mapper activator.
pub trait LuksActivator {
    /// Opens `device` as `/dev/mapper/<mapper_name>` passing `secret_bytes` strictly via stdin.
    fn open_luks2(
        &self,
        device: &Path,
        mapper_name: &str,
        secret_bytes: &[u8],
    ) -> Result<PathBuf, LuksError>;
}

/// Production `cryptsetup` activator forwarding key material exclusively via `Stdio::piped()`
/// with `--disable-udev`, `DM_DISABLE_UDEV=1`, `env_clear()`, bounded stderr, and timeout kill+reap.
pub struct CryptsetupActivator {
    /// Absolute path to `cryptsetup` binary.
    pub binary: PathBuf,
    /// Hard upper bound on `cryptsetup open` wall-clock runtime.
    pub timeout: Duration,
}

impl Default for CryptsetupActivator {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
            timeout: DEFAULT_CRYPTSETUP_TIMEOUT,
        }
    }
}

impl LuksActivator for CryptsetupActivator {
    fn open_luks2(
        &self,
        device: &Path,
        mapper_name: &str,
        secret_bytes: &[u8],
    ) -> Result<PathBuf, LuksError> {
        validate_mapper_name(mapper_name)?;
        let mut cmd = Command::new(&self.binary);
        cmd.args([
            "open",
            "--type",
            "luks2",
            "--disable-udev",
            "--key-file",
            "-",
            "--",
        ])
        .arg(device)
        .arg(mapper_name)
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        #[cfg(coverage)]
        if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile_file);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| LuksError::Activation(format!("spawn cryptsetup: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(secret_bytes).and_then(|()| stdin.flush()) {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(LuksError::Activation(format!(
                    "write cryptsetup stdin: {e}"
                )));
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LuksError::Activation(
                "cryptsetup stdin pipe unavailable".to_owned(),
            ));
        }

        let stderr_handle = child.stderr.take().map(|err_pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err_pipe
                    .take(u64::try_from(MAX_CRYPTSETUP_STDERR_BYTES).unwrap_or(16_384))
                    .read_to_end(&mut buf);
                buf
            })
        });
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(LuksError::Activation(format!(
                        "cryptsetup timed out after {}s",
                        self.timeout.as_secs()
                    )));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(LuksError::Activation(format!("wait cryptsetup: {e}")));
                }
            }
        };
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            return Err(LuksError::Activation(format!(
                "cryptsetup exited with {}: {}",
                status,
                stderr.trim()
            )));
        }
        Ok(PathBuf::from("/dev/mapper").join(mapper_name))
    }
}

impl CryptsetupActivator {
    /// Closes an active `/dev/mapper/<mapper_name>` device-mapper target with bounded timeout.
    pub fn close_luks2(&self, mapper_name: &str) -> Result<(), LuksError> {
        validate_mapper_name(mapper_name)?;
        let mut cmd = Command::new(&self.binary);
        cmd.args(["close", "--disable-udev", "--", mapper_name])
            .env_clear()
            .env("DM_DISABLE_UDEV", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| LuksError::Activation(format!("spawn cryptsetup close: {e}")))?;
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(LuksError::Activation(format!(
                        "cryptsetup close timed out after {}s",
                        self.timeout.as_secs()
                    )));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(LuksError::Activation(format!("wait cryptsetup close: {e}")));
                }
            }
        };
        if !status.success() {
            return Err(LuksError::Activation(format!(
                "cryptsetup close exited with {status}"
            )));
        }
        Ok(())
    }
}

/// Validates a LUKS2 header, unseals the `IBTPMv2\0` blob via `unsealer`, activates
/// `/dev/mapper/<mapper_name>` via stdin-only `activator`, and persists status JSON (`0o644`).
pub fn unlock_luks2_state_device(
    cfg: &LuksUnlockConfig,
    unsealer: &dyn TpmUnsealBackend,
    activator: &dyn LuksActivator,
) -> Result<(PathBuf, Luks2HeaderInfo), LuksError> {
    let pcr_u32: Vec<u32> = cfg.expected_pcrs.iter().map(|&p| u32::from(p)).collect();
    let outcome = (|| -> Result<(PathBuf, Luks2HeaderInfo), LuksError> {
        validate_mapper_name(&cfg.mapper_name)?;
        let expected_pcrs = canonical_pcr_list(&cfg.expected_pcrs)?;
        let header = read_luks2_header_from_path(&cfg.device)?;
        if !header.tpm2_pcrs.is_empty() && header.tpm2_pcrs != expected_pcrs {
            return Err(LuksError::InvalidHeader(format!(
                "LUKS2 ibitus-tpm2 token PCRs {:?} do not match expected {expected_pcrs:?}",
                header.tpm2_pcrs
            )));
        }
        let sealed = read_bounded_regular_file(&cfg.sealed_blob_path, MAX_SEALED_BLOB_BYTES)
            .map_err(|e| LuksError::InvalidSealedBlob(e.to_string()))?;
        let unsealed = unsealer.unseal_pcr_bound(&sealed, &expected_pcrs)?;
        let mapper_dev = activator.open_luks2(&cfg.device, &cfg.mapper_name, &unsealed)?;
        Ok((mapper_dev, header))
    })();

    match outcome {
        Ok((mapper_dev, header)) => {
            let status = StateLuksStatus {
                encrypted: true,
                tpm_pcr_sealed: true,
                luks_uuid: header.uuid.clone(),
                mapper_device: mapper_dev.display().to_string(),
                tpm_pcr_indices: pcr_u32,
                detail: "unlocked".to_owned(),
            };
            persist_luks_status(&cfg.status_path, &status);
            Ok((mapper_dev, header))
        }
        Err(err) => {
            let status = StateLuksStatus {
                encrypted: false,
                tpm_pcr_sealed: false,
                luks_uuid: String::new(),
                mapper_device: String::new(),
                tpm_pcr_indices: pcr_u32,
                detail: err.to_string(),
            };
            persist_luks_status(&cfg.status_path, &status);
            Err(err)
        }
    }
}

/// Writes non-secret `Luks2TokenMetadata` JSON (`0o600`) to `<state_mount>/pisasu/luks-tpm2.token`.
pub fn write_luks_token_metadata(
    state_mount: &Path,
    header: &Luks2HeaderInfo,
    expected_pcrs: &[u8],
    mapper_name: &str,
) -> io::Result<()> {
    let pisasu_dir = state_mount.join("pisasu");
    fs::create_dir_all(&pisasu_dir)?;
    let meta = Luks2TokenMetadata {
        version: 1,
        luks_uuid: header.uuid.clone(),
        tpm_pcr_indices: expected_pcrs.iter().map(|&p| u32::from(p)).collect(),
        mapper_name: mapper_name.to_owned(),
    };
    let encoded = serde_json::to_vec(&meta).map_err(io::Error::other)?;
    write_atomic_file(&pisasu_dir.join("luks-tpm2.token"), &encoded, 0o600)
}
