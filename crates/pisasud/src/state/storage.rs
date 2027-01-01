// SPDX-License-Identifier: Apache-2.0
//! State partition probing, recovery escrow, volumes, and OCI image registry management.

use super::*;

impl PisasuState {
    /// Queries real capacity (`statvfs`), LUKS encryption (`mountinfo` + `sysfs`), and genuine TPM-sealed state.
    pub fn probe_state_partition(&self) -> Result<StatePartitionInfo, StateError> {
        let vfs = statvfs(&self.state_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let block_size = effective_block_size(vfs.f_frsize, vfs.f_bsize);
        let total_bytes = vfs.f_blocks.saturating_mul(block_size);
        let free_bytes = vfs.f_bavail.saturating_mul(block_size);

        let mountinfo = fs::read_to_string(&self.mountinfo_path).unwrap_or_default();
        let (filesystem, encrypted) =
            detect_mount_for_path_with_sysfs(&mountinfo, &self.state_dir, &self.sys_block_root);
        let token_path = self.state_dir.join("pisasu/luks-tpm2.token");
        let tpm_pcr_sealed = encrypted && self.tpm_device_path.exists() && token_path.exists();

        let (mut tpm_pcr_indices, mut luks_uuid) = (Vec::new(), String::new());
        if encrypted {
            if let Some(status) =
                read_bounded_json::<DiskLuksStatus>(&self.run_dir.join("state-luks-status.json"))
                && status.encrypted
            {
                tpm_pcr_indices = status.tpm_pcr_indices;
                luks_uuid = status.luks_uuid;
            }
            if let Some(token) = read_bounded_json::<LuksTpm2TokenMetadata>(&token_path) {
                if tpm_pcr_indices.is_empty() {
                    tpm_pcr_indices = token.tpm_pcr_indices;
                }
                if luks_uuid.is_empty() {
                    luks_uuid = token.luks_uuid;
                }
            }
        }

        let recovery_key_escrowed = read_bounded_json::<RecoveryEscrowRecord>(
            &self.state_dir.join("pisasu/recovery-escrow.json"),
        )
        .is_some_and(|rec| !rec.key_fingerprint_sha256.is_empty());

        Ok(StatePartitionInfo {
            encrypted,
            tpm_pcr_sealed,
            total_bytes,
            free_bytes,
            filesystem,
            tpm_pcr_indices,
            recovery_key_escrowed,
            luks_uuid,
        })
    }

    /// Generates a fresh 32-byte recovery key, wraps it to the caller's EC P-256 SPKI PEM
    /// via ECIES-P256 + HKDF-SHA256 + AES-256-GCM, and records ONLY non-secret audit metadata
    /// (`pisasu/recovery-escrow.json`, `0o600`).
    pub fn escrow_recovery_key(
        &self,
        wrapping_public_key_pem: &[u8],
    ) -> Result<EscrowOutcome, StateError> {
        use aws_lc_rs::rand::SystemRandom;
        use zeroize::Zeroizing;

        if wrapping_public_key_pem.is_empty()
            || wrapping_public_key_pem.len() > crate::escrow::MAX_WRAPPING_PEM_BYTES
        {
            return Err(StateError::InvalidIdentifier(format!(
                "wrapping_public_key_pem length must be 1..={} bytes",
                crate::escrow::MAX_WRAPPING_PEM_BYTES
            )));
        }
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;

        let generated = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .map_err(|_| StateError::Io("CSPRNG failed generating recovery key".to_owned()))?;
        let recovery_material = Zeroizing::new(generated.expose());
        let wrapped = crate::escrow::wrap_recovery_key_for_escrow(
            recovery_material.as_slice(),
            wrapping_public_key_pem,
        )
        .map_err(|e| StateError::InvalidIdentifier(e.to_string()))?;

        let created_unix_ms = now_unix_ms();
        let luks_keyslot = self
            .recovery_key_enroller
            .enroll_recovery_key(recovery_material.as_slice(), 1)?;
        let record = RecoveryEscrowRecord {
            key_fingerprint_sha256: wrapped.key_fingerprint_sha256.clone(),
            luks_keyslot,
            created_unix_ms,
        };
        atomic_write_json(&self.state_dir.join("pisasu/recovery-escrow.json"), &record)?;
        Ok(EscrowOutcome {
            wrapped_recovery_key: wrapped.wrapped_bytes,
            key_fingerprint_sha256: wrapped.key_fingerprint_sha256,
            luks_keyslot,
            created_unix_ms,
        })
    }

    /// Lists all valid persisted volumes under `<state_dir>/volumes/`, warning on and skipping corrupt entries.
    pub fn list_volumes(&self) -> Result<Vec<StoredVolume>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        self.read_volumes_unlocked()
    }

    pub(super) fn read_volumes_unlocked(&self) -> Result<Vec<StoredVolume>, StateError> {
        let dir = self.state_dir.join("volumes");
        let entries = fs::read_dir(&dir).map_err(|e| StateError::Io(e.to_string()))?;
        let mut volumes = Vec::new();
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    tracing::warn!(error = %err, "skipping unreadable entry in volumes directory");
                    continue;
                }
            };
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = match fs::read_to_string(&path) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "skipping unreadable volume metadata");
                    continue;
                }
            };
            match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(mut doc) => {
                    if let Err(err) = volume_registry().migrate_to(&mut doc, VOLUME_SCHEMA_VERSION)
                    {
                        tracing::warn!(path = %path.display(), error = %err, "skipping volume metadata with invalid schema");
                        continue;
                    }
                    match serde_json::from_value::<StoredVolume>(doc) {
                        Ok(vol) => volumes.push(vol),
                        Err(err) => {
                            tracing::warn!(path = %path.display(), error = %err, "skipping corrupt volume metadata");
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "skipping corrupt volume metadata");
                }
            }
        }
        volumes.sort_by(|a, b| a.volume_id.cmp(&b.volume_id));
        Ok(volumes)
    }

    /// Creates a volume directory (`0o700`) and atomic metadata file after checking free capacity.
    pub fn create_volume(
        &self,
        volume_id: &str,
        size_bytes: u64,
    ) -> Result<StoredVolume, StateError> {
        validate_identifier(volume_id)?;
        if size_bytes == 0 {
            return Err(StateError::PreconditionFailed(
                "volume size_bytes must be strictly positive".to_owned(),
            ));
        }

        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let part_info = self.probe_state_partition()?;
        if size_bytes > part_info.free_bytes {
            return Err(StateError::PreconditionFailed(format!(
                "requested volume size ({size_bytes} bytes) exceeds available free space ({} bytes)",
                part_info.free_bytes
            )));
        }
        let existing_allocated = self
            .read_volumes_unlocked()?
            .iter()
            .fold(0u64, |acc, v| acc.saturating_add(v.size_bytes));
        if existing_allocated.saturating_add(size_bytes) > part_info.total_bytes {
            return Err(StateError::PreconditionFailed(format!(
                "total allocated volume quotas would exceed partition capacity ({} bytes)",
                part_info.total_bytes
            )));
        }
        let meta_path = self
            .state_dir
            .join("volumes")
            .join(format!("{volume_id}.json"));
        let data_dir = self.state_dir.join("volumes").join(volume_id);
        if meta_path.exists() || data_dir.exists() {
            return Err(StateError::AlreadyExists(volume_id.to_owned()));
        }

        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&data_dir)
            .map_err(|e| StateError::Io(e.to_string()))?;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| StateError::Io(e.to_string()))?;
        let volume = StoredVolume {
            schema_version: VOLUME_SCHEMA_VERSION,
            volume_id: volume_id.to_owned(),
            size_bytes,
            mount_path: data_dir.display().to_string(),
            encrypted: part_info.encrypted,
        };
        if let Err(err) = atomic_write_json(&meta_path, &volume) {
            let _ = fs::remove_dir_all(&data_dir);
            return Err(err);
        }
        Ok(volume)
    }

    /// Deletes a persisted volume metadata file first (`dirfd`-anchored + `fsync`), then removes
    /// the volume directory and `fsync`s the parent directory cleanly without wedging.
    pub fn delete_volume(&self, volume_id: &str) -> Result<bool, StateError> {
        use ibitus_cotis_rt::dirfs::{
            EntryKind, fsync_dir, open_dir_nofollow, statat_kind_nofollow, unlinkat_in_dir,
        };
        use std::ffi::OsString;
        use std::io::ErrorKind;

        validate_identifier(volume_id)?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let volumes_dir = self.state_dir.join("volumes");
        let dirfd = open_dir_nofollow(&volumes_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let meta_name = OsString::from(format!("{volume_id}.json"));
        let data_name = OsString::from(volume_id);

        let meta_kind = match statat_kind_nofollow(dirfd.as_fd(), &meta_name) {
            Ok(kind) => Some(kind),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(StateError::Io(err.to_string())),
        };
        let data_kind = match statat_kind_nofollow(dirfd.as_fd(), &data_name) {
            Ok(kind) => Some(kind),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(StateError::Io(err.to_string())),
        };
        if meta_kind.is_none() && data_kind.is_none() {
            return Err(StateError::NotFound(volume_id.to_owned()));
        }
        if let Some(kind) = meta_kind
            && kind != EntryKind::RegularFile
        {
            return Err(StateError::InvalidIdentifier(format!(
                "volume metadata '{volume_id}.json' is not a regular file"
            )));
        }
        if let Some(kind) = data_kind
            && kind != EntryKind::Directory
        {
            return Err(StateError::InvalidIdentifier(format!(
                "volume directory '{volume_id}' is not a directory"
            )));
        }

        // Crash-safe order: unlink metadata BEFORE deleting data directory and fsync parent dir.
        if meta_kind.is_some() {
            match unlinkat_in_dir(dirfd.as_fd(), &meta_name, false) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(StateError::Io(err.to_string())),
            }
            fsync_dir(dirfd.as_fd()).map_err(|e| StateError::Io(e.to_string()))?;
        }
        if data_kind.is_some() {
            match fs::remove_dir_all(volumes_dir.join(volume_id)) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(StateError::Io(err.to_string())),
            }
            fsync_dir(dirfd.as_fd()).map_err(|e| StateError::Io(e.to_string()))?;
        }
        Ok(true)
    }

    /// Registers an OCI/WASI image or hashes a confined `<state_dir>/images/` `file://` artifact
    /// with mandatory SHA-256 verification.
    pub fn pull_image(
        &self,
        image_ref: &str,
        expected_digest_sha256: &str,
    ) -> Result<ImageEntry, StateError> {
        self.pull_image_with_policy(image_ref, expected_digest_sha256, None)
    }

    /// Registers/verifies a local `file://` image (with optional `.cosign.json` sidecar) or
    /// offline metadata image reference under `cosign_policy`.
    pub fn pull_image_with_policy(
        &self,
        image_ref: &str,
        expected_digest_sha256: &str,
        cosign_policy: Option<&quatiara::v0::CosignVerificationPolicy>,
    ) -> Result<ImageEntry, StateError> {
        if image_ref.trim().is_empty() || image_ref.contains("..") {
            return Err(StateError::InvalidIdentifier(image_ref.to_owned()));
        }
        if expected_digest_sha256.trim().is_empty() {
            return Err(StateError::InvalidDigest(
                "expected_digest_sha256 is required for all images".to_owned(),
            ));
        }
        validate_prefixed_digest(expected_digest_sha256)?;

        let (digest, size_bytes, signature_verified, verified_signer) = if let Some(local_path) =
            image_ref.strip_prefix("file://")
        {
            let allowed_root = fs::canonicalize(self.state_dir.join("images"))
                .map_err(|e| StateError::Io(e.to_string()))?;
            let (d, sz) = pull_local_file_image(
                local_path,
                &allowed_root,
                expected_digest_sha256,
                MAX_LOCAL_IMAGE_BYTES,
            )?;
            let effective_policy = crate::oci::resolve_effective_cosign_policy(
                self.cosign_trust.min_policy.as_ref(),
                cosign_policy,
            )?;
            let (sig_ok, signer) = if let Some(policy) = effective_policy.as_ref()
                && policy.required
            {
                let sidecar = PathBuf::from(format!("{local_path}.cosign.json"));
                let raw = crate::ota::read_regular_bounded(&sidecar, 256 * 1024)?;
                let bundle: crate::oci::CosignSignatureBundle = serde_json::from_slice(&raw)
                    .map_err(|e| {
                        StateError::PreconditionFailed(format!("invalid Cosign sidecar JSON: {e}"))
                    })?;
                let who =
                    crate::oci::verify_cosign_policy(&d, &bundle, policy, &self.cosign_trust)?;
                (true, who)
            } else {
                (false, String::new())
            };
            (d, sz, sig_ok, signer)
        } else {
            let effective_policy = crate::oci::resolve_effective_cosign_policy(
                self.cosign_trust.min_policy.as_ref(),
                cosign_policy,
            )?;
            if effective_policy.as_ref().is_some_and(|p| p.required) {
                return Err(StateError::PreconditionFailed(
                        "Cosign policy requires a verified remote OCI pull or local .cosign.json bundle"
                            .to_owned(),
                    ));
            }
            // Remote metadata registration does not fetch layer blobs yet; do not fabricate size.
            (
                expected_digest_sha256.trim().to_ascii_lowercase(),
                0,
                false,
                String::new(),
            )
        };

        self.record_pulled_image(ImageEntry {
            image_ref: image_ref.to_owned(),
            digest_sha256: digest,
            size_bytes,
            pulled_unix_ms: now_unix_ms(),
            signature_verified,
            verified_signer,
        })
    }

    /// Persists an already-verified [`ImageEntry`] atomically inside `images/registry.json`.
    pub fn record_pulled_image(&self, entry: ImageEntry) -> Result<ImageEntry, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("images/registry.json");
        let mut reg = load_image_registry(&reg_path)?;
        if let Some(existing) = reg
            .images
            .iter_mut()
            .find(|i| i.image_ref == entry.image_ref)
        {
            *existing = entry.clone();
        } else {
            reg.images.push(entry.clone());
        }
        atomic_write_json(&reg_path, &reg)?;
        Ok(entry)
    }

    /// Lists locally indexed OCI/WASI image records.
    pub fn list_images(&self) -> Result<Vec<ImageEntry>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg = load_image_registry(&self.state_dir.join("images/registry.json"))?;
        Ok(reg.images)
    }

    /// Prunes image records (retaining images referenced by `<state_dir>/cotes/*/meta.json` when
    /// `unused_only` is true), unlinks unreferenced OCI blobs in `<state_dir>/images/blobs/sha256/`
    /// after committing the updated index, and returns `(removed_count, reclaimed_bytes)`.
    pub fn prune_images(&self, unused_only: bool) -> Result<(u32, u64), StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("images/registry.json");
        let blobs_sha256_dir = self.state_dir.join("images/blobs/sha256");
        let mut reg = load_image_registry(&reg_path)?;
        let (kept, removed): (Vec<ImageEntry>, Vec<ImageEntry>) = if unused_only {
            let referenced = collect_referenced_images(&self.state_dir.join("cotes"));
            reg.images
                .into_iter()
                .partition(|entry| referenced.contains(&entry.image_ref))
        } else {
            (Vec::new(), reg.images)
        };
        if removed.is_empty() {
            return Ok((0, 0));
        }

        let mut live_digests = HashSet::new();
        for entry in &kept {
            let (_, digests) = collect_image_blob_digests(&blobs_sha256_dir, entry);
            live_digests.extend(digests);
        }

        let mut candidate_digests = HashSet::new();
        let mut metadata_only_bytes = 0u64;
        for entry in &removed {
            let (has_manifest_blob, digests) = collect_image_blob_digests(&blobs_sha256_dir, entry);
            if has_manifest_blob {
                candidate_digests.extend(digests);
            } else {
                metadata_only_bytes = metadata_only_bytes.saturating_add(entry.size_bytes);
            }
        }

        let removed_count = u32::try_from(removed.len()).unwrap_or(u32::MAX);
        reg.images = kept;
        // Crash-safe order: persist pruned registry BEFORE unlinking blob files.
        atomic_write_json(&reg_path, &reg)?;

        let mut unlinked_bytes = 0u64;
        let mut unlinked_any = false;
        for hex in candidate_digests.difference(&live_digests) {
            if validate_verity_hash(hex).is_err() {
                continue;
            }
            let blob_path = blobs_sha256_dir.join(hex);
            let Ok(meta) = fs::symlink_metadata(&blob_path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            match fs::remove_file(&blob_path) {
                Ok(()) => {
                    unlinked_any = true;
                    unlinked_bytes = unlinked_bytes.saturating_add(meta.len());
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(StateError::Io(err.to_string())),
            }
        }
        if unlinked_any {
            let dir_fd = open(
                &blobs_sha256_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
            File::from(dir_fd)
                .sync_all()
                .map_err(|e| StateError::Io(e.to_string()))?;
        }
        Ok((
            removed_count,
            unlinked_bytes.saturating_add(metadata_only_bytes),
        ))
    }
}

pub(super) const MAX_MANIFEST_BLOB_SCAN_BYTES: u64 = 4 * 1024 * 1024;

pub(super) fn collect_image_blob_digests(
    blobs_sha256_dir: &Path,
    entry: &ImageEntry,
) -> (bool, HashSet<String>) {
    let mut digests = HashSet::new();
    let Some(raw_hex) = entry.digest_sha256.trim().strip_prefix("sha256:") else {
        return (false, digests);
    };
    let manifest_hex = raw_hex.to_ascii_lowercase();
    if validate_verity_hash(&manifest_hex).is_err() {
        return (false, digests);
    }
    let manifest_path = blobs_sha256_dir.join(&manifest_hex);
    let Ok(fd) = open(
        &manifest_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return (false, digests);
    };
    let mut file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return (false, digests);
    };
    if !meta.file_type().is_file() || meta.len() > MAX_MANIFEST_BLOB_SCAN_BYTES {
        return (false, digests);
    }
    let mut buf = Vec::new();
    if std::io::Read::by_ref(&mut file)
        .take(MAX_MANIFEST_BLOB_SCAN_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
        || u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BLOB_SCAN_BYTES
    {
        return (false, digests);
    }
    digests.insert(manifest_hex);
    if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&buf) {
        let mut add_digest = |d: Option<&str>| {
            if let Some(hex) = d
                .and_then(|s| s.trim().strip_prefix("sha256:"))
                .map(str::to_ascii_lowercase)
                && validate_verity_hash(&hex).is_ok()
            {
                digests.insert(hex);
            }
        };
        add_digest(
            doc.pointer("/config/digest")
                .and_then(serde_json::Value::as_str),
        );
        if let Some(layers) = doc.get("layers").and_then(serde_json::Value::as_array) {
            for layer in layers {
                add_digest(layer.get("digest").and_then(serde_json::Value::as_str));
            }
        }
        if let Some(manifests) = doc.get("manifests").and_then(serde_json::Value::as_array) {
            for m in manifests {
                add_digest(m.get("digest").and_then(serde_json::Value::as_str));
            }
        }
    }
    (true, digests)
}

pub(super) fn collect_referenced_images(cotes_dir: &Path) -> HashSet<String> {
    let mut used = HashSet::new();
    let Ok(entries) = fs::read_dir(cotes_dir) else {
        return used;
    };
    for entry in entries.flatten() {
        let meta_path = entry.path().join("meta.json");
        let Ok(raw) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(image_ref) = doc
            .get("spec")
            .and_then(|s| s.get("image_ref"))
            .and_then(serde_json::Value::as_str)
            && !image_ref.is_empty()
        {
            used.insert(image_ref.to_owned());
        }
    }
    used
}

pub(super) fn pull_local_file_image(
    local_path: &str,
    allowed_root: &Path,
    expected_digest_sha256: &str,
    max_bytes: u64,
) -> Result<(String, u64), StateError> {
    validate_prefixed_digest(expected_digest_sha256)?;
    let p = Path::new(local_path);
    if !p.is_absolute() || local_path.contains("..") {
        return Err(StateError::InvalidIdentifier(local_path.to_owned()));
    }
    let Some(parent) = p.parent() else {
        return Err(StateError::InvalidIdentifier(local_path.to_owned()));
    };
    let canon_parent = fs::canonicalize(parent).map_err(|e| StateError::Io(e.to_string()))?;
    if !canon_parent.starts_with(allowed_root) {
        return Err(StateError::InvalidIdentifier(format!(
            "local image '{local_path}' must reside under '{}'",
            allowed_root.display()
        )));
    }
    let Some(file_name) = p.file_name() else {
        return Err(StateError::InvalidIdentifier(local_path.to_owned()));
    };
    let confined_path = canon_parent.join(file_name);

    // Open with O_NOFOLLOW|O_CLOEXEC and inspect/hash on the exact same descriptor (no symlink/TOCTOU race).
    let fd = open(
        &confined_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            StateError::InvalidIdentifier(format!(
                "local image '{local_path}' must be a regular non-symlink file"
            ))
        } else {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        }
    })?;
    let mut f = File::from(fd);
    let meta = f.metadata().map_err(|e| StateError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(StateError::InvalidIdentifier(format!(
            "local image '{local_path}' must be a regular non-symlink file"
        )));
    }
    if meta.len() > max_bytes {
        return Err(StateError::PreconditionFailed(format!(
            "local image '{local_path}' exceeds {max_bytes} byte limit"
        )));
    }

    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > max_bytes {
            return Err(StateError::PreconditionFailed(format!(
                "local image '{local_path}' exceeded read limit"
            )));
        }
        ctx.update(&buf[..n]);
    }
    let sum = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in sum.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    let computed = format!("sha256:{hex}");
    if !computed.eq_ignore_ascii_case(expected_digest_sha256.trim()) {
        return Err(StateError::InvalidDigest(format!(
            "digest mismatch: expected '{expected_digest_sha256}', got '{computed}'"
        )));
    }
    Ok((computed, total))
}

#[must_use]
pub(super) fn effective_block_size(frsize: u64, bsize: u64) -> u64 {
    if frsize > 0 { frsize } else { bsize }
}

pub(super) fn load_image_registry(path: &Path) -> Result<ImageRegistry, StateError> {
    if !path.exists() {
        return Ok(ImageRegistry::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| StateError::Io(e.to_string()))?;
    let mut doc: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?;
    let _ = images_registry()
        .migrate_to(&mut doc, IMAGES_SCHEMA_VERSION)
        .map_err(|e| StateError::Io(e.to_string()))?;
    serde_json::from_value(doc).map_err(|e| StateError::Io(e.to_string()))
}
