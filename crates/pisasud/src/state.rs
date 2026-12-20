// SPDX-License-Identifier: Apache-2.0
//! Persistent atomic state management for A/B update slots, volumes, and OCI image metadata.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{ImageRecord, SlotId, SlotMetadata, VolumeRecord};
use rustix::fs::{Mode, OFlags, fchmod, open, statvfs};
use serde::{Deserialize, Serialize};
use tecus::{RecoveryReport, SagaError, SagaRunner, SagaStep};
use thiserror::Error;
use ulid::Ulid;

const MAX_LOCAL_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

/// Errors returned while reading, validating, or persisting `pisasud` state.
#[derive(Debug, Error)]
pub enum StateError {
    /// Invalid resource name (path traversal or illegal character).
    #[error("invalid identifier '{0}'")]
    InvalidIdentifier(String),
    /// Invalid SHA-256 verity root hash or digest format.
    #[error("invalid SHA-256 digest '{0}'")]
    InvalidDigest(String),
    /// Invalid A/B transition precondition (e.g., inactive slot not staged/bootable).
    #[error("invalid state transition: {0}")]
    PreconditionFailed(String),
    /// Resource already exists.
    #[error("resource already exists: {0}")]
    AlreadyExists(String),
    /// Resource was not found.
    #[error("resource not found: {0}")]
    NotFound(String),
    /// Underlying filesystem or serialization failure.
    #[error("state I/O error: {0}")]
    Io(String),
}

/// Persistent A/B slot entry stored inside `/var/lib/ibitus/pisasu/slots.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotEntry {
    /// Numeric `SlotId` (`1` for A, `2` for B).
    pub slot: i32,
    /// True when this slot is the active next-boot/current slot.
    pub active: bool,
    /// True when this slot carries a verifiable image.
    pub bootable: bool,
    /// Installed OS version string.
    pub os_version: String,
    /// Hex SHA-256 `dm-verity` root hash.
    pub verity_root_hash: String,
    /// Remaining bootloader retry counter before automatic fallback.
    pub boot_attempts_remaining: u32,
}

impl From<&SlotEntry> for SlotMetadata {
    fn from(entry: &SlotEntry) -> Self {
        Self {
            slot: entry.slot,
            active: entry.active,
            bootable: entry.bootable,
            os_version: entry.os_version.clone(),
            verity_root_hash: entry.verity_root_hash.clone(),
            boot_attempts_remaining: entry.boot_attempts_remaining,
        }
    }
}

/// Root persisted A/B slot table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotState {
    /// Currently booted/running `SlotId` (`1` = A, `2` = B). Never flipped before reboot.
    pub active_slot: i32,
    /// Optional target slot committed for the next reboot (`None` when not pending reboot).
    #[serde(default)]
    pub next_boot_slot: Option<i32>,
    /// True once the current boot was confirmed healthy via `ConfirmBootHealth`.
    pub boot_confirmed: bool,
    /// Slot currently staged for next commit/reboot (`0` if none staged).
    pub staged_slot: i32,
    /// Metadata for Slot A and Slot B.
    pub slots: [SlotEntry; 2],
    /// Saga identifier associated with the active `staged_slot`.
    #[serde(default)]
    pub staged_saga_id: Option<String>,
    /// Operator reason recorded by the most recent `RollbackUpdate`.
    #[serde(default)]
    pub last_rollback_reason: Option<String>,
    /// Operator notes recorded by the most recent `ConfirmBootHealth`.
    #[serde(default)]
    pub last_health_notes: Option<String>,
}

/// Persisted OCI image index stored under `<state_dir>/images/registry.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRegistry {
    /// Registered local image entries.
    pub images: Vec<ImageEntry>,
}

/// Single persisted OCI or WASI image entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageEntry {
    /// Reference string (`oci://...`, `wasi://...`, or `file:///...`).
    pub image_ref: String,
    /// SHA-256 digest (`sha256:<hex>`).
    pub digest_sha256: String,
    /// Declared or measured artifact byte size.
    pub size_bytes: u64,
    /// Pull timestamp (Unix epoch milliseconds).
    pub pulled_unix_ms: u64,
}

impl From<&ImageEntry> for ImageRecord {
    fn from(e: &ImageEntry) -> Self {
        Self {
            image_ref: e.image_ref.clone(),
            digest_sha256: e.digest_sha256.clone(),
            size_bytes: e.size_bytes,
            pulled_unix_ms: e.pulled_unix_ms,
            signature_verified: false,
            verified_signer: String::new(),
        }
    }
}

/// Persisted volume metadata saved inside `<state_dir>/volumes/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVolume {
    /// Volume identifier.
    pub volume_id: String,
    /// Requested quota size in bytes.
    pub size_bytes: u64,
    /// Absolute directory path on the state partition.
    pub mount_path: String,
    /// Whether the underlying state partition is backed by verified LUKS/`dm-crypt`.
    pub encrypted: bool,
}

impl From<&StoredVolume> for VolumeRecord {
    fn from(v: &StoredVolume) -> Self {
        Self {
            volume_id: v.volume_id.clone(),
            size_bytes: v.size_bytes,
            mount_path: v.mount_path.clone(),
            encrypted: v.encrypted,
        }
    }
}

/// Observed state partition mount and block properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePartitionInfo {
    /// Whether backed by verified `dm-crypt` / LUKS block device.
    pub encrypted: bool,
    /// Whether both LUKS encryption and TPM-sealed state metadata are present.
    pub tpm_pcr_sealed: bool,
    /// Total filesystem capacity in bytes.
    pub total_bytes: u64,
    /// Available filesystem bytes for writes.
    pub free_bytes: u64,
    /// Linux filesystem type (`ext4`, `tmpfs`, etc.).
    pub filesystem: String,
}

/// Shared state store backing both `PisasuService` and `StorageService`.
pub struct PisasuState {
    /// Base state directory (typically `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Path to `/proc/self/mountinfo` (overridable in unit tests).
    pub mountinfo_path: PathBuf,
    /// Path to `/sys/block` (overridable in unit tests).
    pub sys_block_root: PathBuf,
    /// Path to TPM 2.0 resource manager device node (`/dev/tpmrm0`).
    pub tpm_device_path: PathBuf,
    /// Optional host power request path written when `CommitUpdate { reboot_immediately: true }`.
    pub power_request_path: Option<PathBuf>,
    /// Persistent `tecus` saga runner.
    pub saga_runner: SagaRunner,
    /// Synchronized A/B slot state loaded from/written to `<state_dir>/pisasu/slots.json`.
    pub slots: Arc<Mutex<SlotState>>,
    /// Serializes multi-step A/B update RPCs (`stage`, `commit`, `rollback`, `confirm`).
    pub ab_op_lock: Arc<tokio::sync::Mutex<()>>,
    /// Synchronized volume/image registry mutations.
    pub storage_lock: Mutex<()>,
}

impl PisasuState {
    /// Initializes persistent directories and loads existing `slots.json` or seeds initial Slot A metadata.
    pub fn open(
        state_dir: impl Into<PathBuf>,
        saga_runner: SagaRunner,
        initial_os_version: &str,
        initial_verity_hash: &str,
    ) -> Result<Self, StateError> {
        let state_dir = state_dir.into();
        for sub in ["pisasu", "volumes", "images", "tecus"] {
            fs::create_dir_all(state_dir.join(sub)).map_err(|e| StateError::Io(e.to_string()))?;
        }

        let slots_path = state_dir.join("pisasu/slots.json");
        let slot_state = if slots_path.exists() {
            let raw = fs::read_to_string(&slots_path).map_err(|e| StateError::Io(e.to_string()))?;
            let loaded = serde_json::from_str::<SlotState>(&raw)
                .map_err(|e| StateError::Io(e.to_string()))?;
            validate_slot_state(&loaded)?;
            loaded
        } else {
            let seeded = SlotState {
                active_slot: SlotId::A as i32,
                next_boot_slot: None,
                boot_confirmed: false,
                staged_slot: 0,
                slots: [
                    SlotEntry {
                        slot: SlotId::A as i32,
                        active: true,
                        bootable: true,
                        os_version: initial_os_version.to_owned(),
                        verity_root_hash: initial_verity_hash.to_owned(),
                        boot_attempts_remaining: 3,
                    },
                    SlotEntry {
                        slot: SlotId::B as i32,
                        active: false,
                        bootable: false,
                        os_version: String::new(),
                        verity_root_hash: String::new(),
                        boot_attempts_remaining: 0,
                    },
                ],
                staged_saga_id: None,
                last_rollback_reason: None,
                last_health_notes: None,
            };
            atomic_write_json(&slots_path, &seeded)?;
            seeded
        };

        Ok(Self {
            state_dir,
            mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
            sys_block_root: PathBuf::from("/sys/block"),
            tpm_device_path: PathBuf::from("/dev/tpmrm0"),
            power_request_path: None,
            saga_runner,
            slots: Arc::new(Mutex::new(slot_state)),
            ab_op_lock: Arc::new(tokio::sync::Mutex::new(())),
            storage_lock: Mutex::new(()),
        })
    }

    /// Returns the filesystem path of `slots.json`.
    #[must_use]
    pub fn slots_path(&self) -> PathBuf {
        self.state_dir.join("pisasu/slots.json")
    }

    /// Replays and compensates any incomplete `tecus` slot-mutation sagas persisted before a crash.
    pub fn recover_incomplete_sagas(&self) -> Result<RecoveryReport, SagaError> {
        struct SlotRecoveryStep {
            name: &'static str,
            slots_path: PathBuf,
            slots: Arc<Mutex<SlotState>>,
        }
        impl SagaStep<()> for SlotRecoveryStep {
            fn name(&self) -> &'static str {
                self.name
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(val) = persisted_context else {
                    return Ok(());
                };
                let prev: SlotState = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted slot snapshot: {e}"))?;
                validate_slot_state(&prev).map_err(|e| e.to_string())?;
                let mut guard = self.slots.lock().map_err(|e| e.to_string())?;
                atomic_write_json(&self.slots_path, &prev).map_err(|e| e.to_string())?;
                *guard = prev;
                Ok(())
            }
        }

        struct PowerRequestRecoveryStep {
            expected_path: Option<PathBuf>,
        }
        impl SagaStep<()> for PowerRequestRecoveryStep {
            fn name(&self) -> &'static str {
                "write_power_request"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(expected) = &self.expected_path else {
                    return Ok(());
                };
                if persisted_context
                    .and_then(|v| v.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|p| Path::new(p) == expected.as_path())
                    && expected.exists()
                {
                    let _ = fs::remove_file(expected);
                }
                Ok(())
            }
        }

        let path = self.slots_path();
        let s_stage = SlotRecoveryStep {
            name: "write_staged_slot_metadata",
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_commit = SlotRecoveryStep {
            name: "switch_active_slot_next_boot",
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_rollback = SlotRecoveryStep {
            name: "rollback_active_slot",
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_confirm = SlotRecoveryStep {
            name: "mark_slot_boot_confirmed",
            slots_path: path,
            slots: Arc::clone(&self.slots),
        };
        let s_power = PowerRequestRecoveryStep {
            expected_path: self.power_request_path.clone(),
        };

        let mut registry: HashMap<&str, &dyn SagaStep<()>> = HashMap::new();
        registry.insert(s_stage.name(), &s_stage);
        registry.insert(s_commit.name(), &s_commit);
        registry.insert(s_rollback.name(), &s_rollback);
        registry.insert(s_confirm.name(), &s_confirm);
        registry.insert(s_power.name(), &s_power);

        let mut ctx = ();
        self.saga_runner
            .recover_incomplete_report(&registry, &mut ctx)
    }

    /// Queries real capacity (`statvfs`), LUKS encryption (`mountinfo` + `sysfs`), and genuine TPM-sealed state.
    pub fn probe_state_partition(&self) -> Result<StatePartitionInfo, StateError> {
        let vfs = statvfs(&self.state_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let block_size = effective_block_size(vfs.f_frsize, vfs.f_bsize);
        let total_bytes = vfs.f_blocks.saturating_mul(block_size);
        let free_bytes = vfs.f_bavail.saturating_mul(block_size);

        let mountinfo = fs::read_to_string(&self.mountinfo_path).unwrap_or_default();
        let (filesystem, encrypted) =
            detect_mount_for_path_with_sysfs(&mountinfo, &self.state_dir, &self.sys_block_root);
        let tpm_pcr_sealed = encrypted
            && self.tpm_device_path.exists()
            && self.state_dir.join("pisasu/luks-tpm2.token").exists();

        Ok(StatePartitionInfo {
            encrypted,
            tpm_pcr_sealed,
            total_bytes,
            free_bytes,
            filesystem,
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

    fn read_volumes_unlocked(&self) -> Result<Vec<StoredVolume>, StateError> {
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
            match serde_json::from_str::<StoredVolume>(&raw) {
                Ok(vol) => volumes.push(vol),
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

        let part_info = self.probe_state_partition()?;
        if size_bytes > part_info.free_bytes {
            return Err(StateError::PreconditionFailed(format!(
                "requested volume size ({size_bytes} bytes) exceeds available free space ({} bytes)",
                part_info.free_bytes
            )));
        }
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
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

    /// Deletes a persisted volume directory and metadata file cleanly without wedging.
    pub fn delete_volume(&self, volume_id: &str) -> Result<bool, StateError> {
        validate_identifier(volume_id)?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let meta_path = self
            .state_dir
            .join("volumes")
            .join(format!("{volume_id}.json"));
        let data_dir = self.state_dir.join("volumes").join(volume_id);
        if !meta_path.exists() && !data_dir.exists() {
            return Err(StateError::NotFound(volume_id.to_owned()));
        }
        if data_dir.exists() {
            fs::remove_dir_all(&data_dir).map_err(|e| StateError::Io(e.to_string()))?;
        }
        if meta_path.exists() {
            fs::remove_file(&meta_path).map_err(|e| StateError::Io(e.to_string()))?;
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
        if image_ref.trim().is_empty() || image_ref.contains("..") {
            return Err(StateError::InvalidIdentifier(image_ref.to_owned()));
        }
        if expected_digest_sha256.trim().is_empty() {
            return Err(StateError::InvalidDigest(
                "expected_digest_sha256 is required for all images".to_owned(),
            ));
        }
        validate_prefixed_digest(expected_digest_sha256)?;

        let (digest, size_bytes) = if let Some(local_path) = image_ref.strip_prefix("file://") {
            let allowed_root = fs::canonicalize(self.state_dir.join("images"))
                .map_err(|e| StateError::Io(e.to_string()))?;
            pull_local_file_image(
                local_path,
                &allowed_root,
                expected_digest_sha256,
                MAX_LOCAL_IMAGE_BYTES,
            )?
        } else {
            // Remote metadata registration does not fetch layer blobs yet; do not fabricate size.
            (expected_digest_sha256.trim().to_ascii_lowercase(), 0)
        };

        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("images/registry.json");
        let mut reg = load_image_registry(&reg_path)?;
        let entry = ImageEntry {
            image_ref: image_ref.to_owned(),
            digest_sha256: digest,
            size_bytes,
            pulled_unix_ms: now_unix_ms(),
        };
        if let Some(existing) = reg.images.iter_mut().find(|i| i.image_ref == image_ref) {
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
    /// `unused_only` is true) and returns `(removed_count, reclaimed_bytes)`.
    pub fn prune_images(&self, unused_only: bool) -> Result<(u32, u64), StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("images/registry.json");
        let mut reg = load_image_registry(&reg_path)?;
        if unused_only {
            let referenced = collect_referenced_images(&self.state_dir.join("cotes"));
            let mut kept = Vec::with_capacity(reg.images.len());
            let mut removed_count = 0u32;
            let mut reclaimed = 0u64;
            for entry in reg.images {
                if referenced.contains(&entry.image_ref) {
                    kept.push(entry);
                } else {
                    removed_count = removed_count.saturating_add(1);
                    reclaimed = reclaimed.saturating_add(entry.size_bytes);
                }
            }
            if removed_count == 0 {
                return Ok((0, 0));
            }
            reg.images = kept;
            atomic_write_json(&reg_path, &reg)?;
            return Ok((removed_count, reclaimed));
        }
        let count = u32::try_from(reg.images.len()).unwrap_or(u32::MAX);
        let bytes = reg
            .images
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        reg.images.clear();
        atomic_write_json(&reg_path, &reg)?;
        Ok((count, bytes))
    }
}

fn collect_referenced_images(cotes_dir: &Path) -> HashSet<String> {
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

fn pull_local_file_image(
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

    // Open with O_NOFOLLOW and inspect/hash on the exact same descriptor (no symlink/TOCTOU race).
    let fd = open(
        &confined_path,
        OFlags::RDONLY | OFlags::NOFOLLOW,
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
fn effective_block_size(frsize: u64, bsize: u64) -> u64 {
    if frsize > 0 { frsize } else { bsize }
}

/// Validates a 64-character lowercase/uppercase hexadecimal SHA-256 digest string.
pub fn validate_verity_hash(hash: &str) -> Result<(), StateError> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StateError::InvalidDigest(hash.to_owned()));
    }
    Ok(())
}

/// Validates a `sha256:<64 hex chars>` image digest string.
pub fn validate_prefixed_digest(digest: &str) -> Result<(), StateError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(StateError::InvalidDigest(digest.to_owned()));
    };
    validate_verity_hash(hex)
}

/// Validates safe resource identifiers (`[a-z0-9_-]{1,64}`).
pub fn validate_identifier(name: &str) -> Result<(), StateError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(StateError::InvalidIdentifier(name.to_owned()));
    }
    Ok(())
}

/// Validates persisted A/B slot state invariants fail-closed.
pub fn validate_slot_state(state: &SlotState) -> Result<(), StateError> {
    let slot_a = SlotId::A as i32;
    let slot_b = SlotId::B as i32;
    if state.active_slot != slot_a && state.active_slot != slot_b {
        return Err(StateError::PreconditionFailed(format!(
            "invalid active_slot {}",
            state.active_slot
        )));
    }
    if state.staged_slot != 0 && state.staged_slot != slot_a && state.staged_slot != slot_b {
        return Err(StateError::PreconditionFailed(format!(
            "invalid staged_slot {}",
            state.staged_slot
        )));
    }
    if state.staged_slot != 0 && state.staged_slot == state.active_slot {
        return Err(StateError::PreconditionFailed(
            "staged_slot cannot equal active_slot".to_owned(),
        ));
    }
    if let Some(next) = state.next_boot_slot
        && next != slot_a
        && next != slot_b
    {
        return Err(StateError::PreconditionFailed(format!(
            "invalid next_boot_slot {next}"
        )));
    }
    if state.slots[0].slot != slot_a || state.slots[1].slot != slot_b {
        return Err(StateError::PreconditionFailed(
            "slots table must contain Slot A at index 0 and Slot B at index 1".to_owned(),
        ));
    }
    Ok(())
}

/// Atomically writes raw bytes to `path` using a unique `O_CREAT|O_EXCL|O_NOFOLLOW` `0o600` temp
/// file, `sync_all()`, rename, and parent directory `sync_all()`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(format!(".{}.{}.tmp", std::process::id(), Ulid::generate()));
        PathBuf::from(raw)
    };
    let mode = Mode::from_raw_mode(0o600);
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW,
        mode,
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let _ = fchmod(&fd, mode);
    let mut f = File::from(fd);
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(StateError::Io(err.to_string()));
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(StateError::Io(err.to_string()));
    }
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    File::from(dir_fd)
        .sync_all()
        .map_err(|e| StateError::Io(e.to_string()))?;
    Ok(())
}

/// Atomically writes JSON to `path`, syncing file data and parent directory metadata after rename.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StateError> {
    let mut encoded =
        serde_json::to_vec_pretty(value).map_err(|e| StateError::Io(e.to_string()))?;
    encoded.push(b'\n');
    atomic_write_bytes(path, &encoded)
}

/// Parses `/proc/self/mountinfo` + `/sys/block` returning `(filesystem, luks_dm_crypt_encrypted)`.
#[must_use]
pub fn detect_mount_for_path(mountinfo: &str, target: &Path) -> (String, bool) {
    detect_mount_for_path_with_sysfs(mountinfo, target, Path::new("/sys/block"))
}

/// Parses `/proc/self/mountinfo` using custom `sys_block_root` to verify real LUKS (`CRYPT-`) backing.
#[must_use]
pub fn detect_mount_for_path_with_sysfs(
    mountinfo: &str,
    target: &Path,
    sys_block_root: &Path,
) -> (String, bool) {
    let resolved = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target_str = resolved.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fs = "unknown".to_owned();
    let mut best_enc = false;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_cols = left.split_whitespace();
        let Some(dev_id) = left_cols.nth(2) else {
            continue;
        };
        let Some(mountpoint) = left_cols.nth(1) else {
            continue;
        };
        let matches = mountpoint == "/"
            || target_str == mountpoint
            || target_str.starts_with(&format!("{mountpoint}/"));
        if !matches || mountpoint.len() < best_len {
            continue;
        }
        let mut right_cols = right.split_whitespace();
        let fstype = right_cols.next().unwrap_or("unknown");
        let source = right_cols.next().unwrap_or("");
        best_len = mountpoint.len();
        best_fs = fstype.to_owned();
        best_enc = is_encrypted_block_device(dev_id, source, sys_block_root);
    }

    (best_fs, best_enc)
}

fn is_encrypted_block_device(dev_id: &str, _source: &str, sys_block_root: &Path) -> bool {
    // Trust only kernel sysfs device-mapper UUID metadata (never spoofable path substrings).
    if let Ok(entries) = fs::read_dir(sys_block_root) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.starts_with("dm-") {
                continue;
            }
            let dir = entry.path();
            if fs::read_to_string(dir.join("dev"))
                .ok()
                .is_some_and(|v| v.trim() == dev_id)
            {
                return fs::read_to_string(dir.join("dm/uuid"))
                    .ok()
                    .is_some_and(|uuid| uuid.trim().starts_with("CRYPT-"));
            }
        }
    }
    false
}

fn load_image_registry(path: &Path) -> Result<ImageRegistry, StateError> {
    if !path.exists() {
        return Ok(ImageRegistry::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| StateError::Io(e.to_string()))?;
    serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_verity_hashes_identifiers_sysfs_luks_and_tpm_seal() {
        assert!(validate_verity_hash(&"a".repeat(64)).is_ok());
        assert!(validate_verity_hash("short").is_err());
        assert!(validate_verity_hash(&"z".repeat(64)).is_err());
        assert!(validate_prefixed_digest(&format!("sha256:{}", "b".repeat(64))).is_ok());
        assert!(validate_prefixed_digest(&"b".repeat(64)).is_err());

        assert!(validate_identifier("vol-pg_01").is_ok());
        assert!(validate_identifier(&"a".repeat(64)).is_ok());
        assert!(validate_identifier(&"a".repeat(65)).is_err());
        assert!(validate_identifier("../escape").is_err());
        assert!(validate_identifier("").is_err());
        assert!(validate_identifier("UpperCase").is_err());
        assert_eq!(effective_block_size(4096, 8192), 4096);
        assert_eq!(effective_block_size(0, 8192), 8192);

        let dir = tempdir().unwrap();
        let sys_block = dir.path().join("sys_block");
        fs::create_dir_all(sys_block.join("dm-2/dm")).unwrap();
        fs::write(sys_block.join("dm-2/dev"), "254:2\n").unwrap();
        fs::write(sys_block.join("dm-2/dm/uuid"), "CRYPT-LUKS2-abc\n").unwrap();
        fs::create_dir_all(sys_block.join("dm-3/dm")).unwrap();
        fs::write(sys_block.join("dm-3/dev"), "254:3\n").unwrap();
        fs::write(sys_block.join("dm-3/dm/uuid"), "VERITY-root\n").unwrap();

        let sample_mountinfo = "\
24 1 254:0 / / ro,relatime shared:1 - erofs /dev/dm-0 ro\n\
31 24 252:6 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/vda6 rw\n";
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                sample_mountinfo,
                Path::new("/etc/ibitus"),
                &sys_block
            ),
            ("erofs".to_owned(), false)
        );
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                sample_mountinfo,
                Path::new("/var/lib/ibitus/volumes"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );

        let luks_mountinfo =
            "32 24 254:2 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/mapper/ibitus-state rw\n";
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                luks_mountinfo,
                Path::new("/var/lib/ibitus"),
                &sys_block,
            ),
            ("ext4".to_owned(), true)
        );

        // Non-CRYPT mapper device (dm-verity / LVM / arbitrary mapper) must NOT report encrypted.
        let verity_mountinfo =
            "33 24 254:3 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/mapper/ibitus-state rw\n";
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                verity_mountinfo,
                Path::new("/var/lib/ibitus"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );
        let fallback_unencrypted =
            "34 24 254:9 / /var/lib/ibitus rw - ext4 /dev/mapper/vg-data rw\n";
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                fallback_unencrypted,
                Path::new("/var/lib/ibitus"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );
        // More-specific mount before `/` still wins longest-prefix match; spoofed mapper names must NOT report encrypted!
        let reversed_mountinfo = "\
31 24 252:6 / /var/lib/ibitus rw - ext4 /dev/mapper/crypt-data rw\n\
24 1 254:0 / / ro - erofs /dev/dm-0 ro\n";
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                reversed_mountinfo,
                Path::new("/var/lib/ibitus/sub"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                "35 24 254:99 / /var/lib/ibitus rw - ext4 /dev/mapper/luks-root rw\n",
                Path::new("/var/lib/ibitus"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );
        assert_eq!(
            detect_mount_for_path_with_sysfs(
                "36 24 254:98 / /var/lib/ibitus rw - ext4 /dev/dm-crypt-0 rw\n",
                Path::new("/var/lib/ibitus"),
                &sys_block,
            ),
            ("ext4".to_owned(), false)
        );
        let live_root = detect_mount_for_path(sample_mountinfo, Path::new("/etc/ibitus"));
        assert_eq!(live_root.0, "erofs");
        assert!(
            !detect_mount_for_path(
                "35 24 254:99 / /var/lib/ibitus rw - ext4 /dev/mapper/luks-root rw\n",
                Path::new("/var/lib/ibitus"),
            )
            .1
        );

        // Neither plaintext jwt-signer.pkcs8 nor aron/jwt-signer.sealed may report tpm_pcr_sealed: true;
        // only real LUKS sysfs CRYPT- + TPM device + pisasu/luks-tpm2.token qualifies.
        let state_root = dir.path().join("state_part");
        let mut st = PisasuState::open(
            &state_root,
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"0".repeat(64),
        )
        .unwrap();
        let mount_path = fs::canonicalize(&state_root).unwrap();
        let m_info = dir.path().join("mountinfo");
        fs::write(
            &m_info,
            format!(
                "40 1 254:2 / {} rw - ext4 /dev/mapper/ibitus-state rw\n",
                mount_path.display()
            ),
        )
        .unwrap();
        let fake_tpm = dir.path().join("tpmrm0");
        fs::write(&fake_tpm, b"").unwrap();
        st.mountinfo_path = m_info;
        st.sys_block_root = sys_block;
        st.tpm_device_path = fake_tpm;

        fs::create_dir_all(state_root.join("aron")).unwrap();
        fs::write(state_root.join("aron/jwt-signer.pkcs8"), b"raw").unwrap();
        fs::write(state_root.join("aron/jwt-signer.sealed"), b"sealed").unwrap();
        let unsealed_part = st.probe_state_partition().unwrap();
        assert!(unsealed_part.encrypted);
        assert!(!unsealed_part.tpm_pcr_sealed);

        fs::write(state_root.join("pisasu/luks-tpm2.token"), b"tpm2-token").unwrap();
        let sealed_part = st.probe_state_partition().unwrap();
        assert!(sealed_part.tpm_pcr_sealed);

        let entry = SlotEntry {
            slot: 2,
            active: true,
            bootable: true,
            os_version: "0.1.0-test".to_owned(),
            verity_root_hash: "c".repeat(64),
            boot_attempts_remaining: 3,
        };
        let meta = SlotMetadata::from(&entry);
        assert_eq!(meta.slot, 2);
        assert!(meta.active);
        assert!(meta.bootable);
        assert_eq!(meta.os_version, "0.1.0-test");
        assert_eq!(meta.verity_root_hash, "c".repeat(64));
        assert_eq!(meta.boot_attempts_remaining, 3);
    }

    #[test]
    fn persists_slots_volumes_and_real_digests_without_wedging() {
        let dir = tempdir().unwrap();
        let store = Arc::new(InMemorySagaStore::new());
        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(store.clone()),
            "0.1.0",
            &"0".repeat(64),
        )
        .unwrap();

        fs::create_dir_all(dir.path().join("volumes/orphan-dir")).unwrap();
        assert!(state.create_volume("orphan-dir", 1024).is_err());
        // Orphaned directory alone can still be cleaned up via delete_volume.
        assert!(state.delete_volume("orphan-dir").unwrap());
        assert!(!dir.path().join("volumes/orphan-dir").exists());

        // Corrupt JSON inside volumes/ is warned/skipped instead of aborting list_volumes.
        fs::write(dir.path().join("volumes/corrupt.json"), "{bad json").unwrap();
        let vol = state.create_volume("pg-data", 1024 * 1024).unwrap();
        assert_eq!(vol.volume_id, "pg-data");
        assert!(state.create_volume("pg-data", 1024).is_err());
        assert_eq!(state.list_volumes().unwrap().len(), 1);
        fs::remove_file(dir.path().join("volumes/corrupt.json")).unwrap();

        let valid_digest = format!("sha256:{}", "a".repeat(64));
        assert!(matches!(
            state.pull_image("   ", &valid_digest),
            Err(StateError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            state.pull_image("oci://repo/../escape:1", &valid_digest),
            Err(StateError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            state.pull_image("file://relative/image.img", &valid_digest),
            Err(StateError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            state.pull_image(
                &format!("file://{}/../rootfs.img", dir.path().display()),
                &valid_digest
            ),
            Err(StateError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            state.pull_image(&format!("file://{}", dir.path().display()), &valid_digest),
            Err(StateError::InvalidIdentifier(_))
        ));
        // Remote and local file:// images require expected_digest_sha256; file:// is confined to <state_dir>/images/.
        let images_root = fs::canonicalize(dir.path().join("images")).unwrap();
        assert!(matches!(
            state.pull_image("oci://example/app:1", ""),
            Err(StateError::InvalidDigest(_))
        ));
        let outside_artifact = dir.path().join("outside.img");
        fs::write(&outside_artifact, b"secret-host-bytes").unwrap();
        assert!(matches!(
            state.pull_image(
                &format!("file://{}", outside_artifact.display()),
                &valid_digest
            ),
            Err(StateError::InvalidIdentifier(_))
        ));
        let symlink_artifact = dir.path().join("images/link.img");
        std::os::unix::fs::symlink(&outside_artifact, &symlink_artifact).unwrap();
        assert!(matches!(
            state.pull_image(
                &format!("file://{}", symlink_artifact.display()),
                &valid_digest
            ),
            Err(StateError::InvalidIdentifier(_))
        ));

        let artifact = dir.path().join("images/rootfs.img");
        fs::write(&artifact, b"ibitus-real-image-payload").unwrap();
        let file_uri = format!("file://{}", artifact.display());
        let expected_art_digest = {
            let sum = digest::digest(&digest::SHA256, b"ibitus-real-image-payload");
            let mut hex = String::with_capacity(64);
            for b in sum.as_ref() {
                let _ = write!(hex, "{b:02x}");
            }
            format!("sha256:{hex}")
        };
        assert!(matches!(
            state.pull_image(&file_uri, ""),
            Err(StateError::InvalidDigest(_))
        ));
        let img1 = state.pull_image(&file_uri, &expected_art_digest).unwrap();
        assert_eq!(img1.size_bytes, 25);
        assert!(
            pull_local_file_image(
                &artifact.display().to_string(),
                &images_root,
                &expected_art_digest,
                25
            )
            .is_ok()
        );
        assert!(matches!(
            pull_local_file_image(
                &artifact.display().to_string(),
                &images_root,
                &expected_art_digest,
                24
            ),
            Err(StateError::PreconditionFailed(_))
        ));
        let medium_payload = vec![b'x'; 1_200_000];
        let medium_artifact = dir.path().join("images/medium-rootfs.img");
        fs::write(&medium_artifact, &medium_payload).unwrap();
        let medium_digest = {
            let sum = digest::digest(&digest::SHA256, &medium_payload);
            let mut hex = String::with_capacity(64);
            for b in sum.as_ref() {
                let _ = write!(hex, "{b:02x}");
            }
            format!("sha256:{hex}")
        };
        assert!(
            state
                .pull_image(
                    &format!("file://{}", medium_artifact.display()),
                    &medium_digest
                )
                .is_ok()
        );
        assert!(validate_prefixed_digest(&img1.digest_sha256).is_ok());
        assert!(matches!(
            state.pull_image(&file_uri, &format!("sha256:{}", "0".repeat(64))),
            Err(StateError::InvalidDigest(_))
        ));

        let img2 = state
            .pull_image("oci://example/app:2", &format!("sha256:{}", "f".repeat(64)))
            .unwrap();
        assert_eq!(img2.digest_sha256, format!("sha256:{}", "f".repeat(64)));
        assert_eq!(img2.size_bytes, 0);

        // Volume exceeding free space fails closed.
        assert!(matches!(
            state.create_volume("too-huge", u64::MAX),
            Err(StateError::PreconditionFailed(_))
        ));

        // Seed ocad Cotis metadata referencing img1; prune_images(true) keeps img1 and removes unused entries.
        let cotis_meta_dir = dir.path().join("cotes/app-1");
        fs::create_dir_all(&cotis_meta_dir).unwrap();
        fs::write(
            cotis_meta_dir.join("meta.json"),
            serde_json::json!({ "spec": { "image_ref": file_uri } }).to_string(),
        )
        .unwrap();

        let reopened =
            PisasuState::open(dir.path(), SagaRunner::new(store), "9.9.9", "ignored").unwrap();
        assert_eq!(reopened.list_volumes().unwrap().len(), 1);
        assert_eq!(reopened.list_images().unwrap().len(), 3);

        let (removed, reclaimed) = reopened.prune_images(true).unwrap();
        assert_eq!((removed, reclaimed), (2, 1_200_000));
        assert_eq!(reopened.list_images().unwrap()[0].image_ref, file_uri);
        assert_eq!(reopened.prune_images(true).unwrap(), (0, 0));
        let (removed_all, reclaimed_all) = reopened.prune_images(false).unwrap();
        assert_eq!((removed_all, reclaimed_all), (1, 25));
        assert!(reopened.delete_volume("pg-data").unwrap());
        assert!(reopened.delete_volume("pg-data").is_err());

        // Invalid slots.json fails closed on open().
        let bad_dir = tempdir().unwrap();
        fs::create_dir_all(bad_dir.path().join("pisasu")).unwrap();
        let mut bad_slots = reopened.slots.lock().unwrap().clone();
        bad_slots.active_slot = 99;
        fs::write(
            bad_dir.path().join("pisasu/slots.json"),
            serde_json::to_string(&bad_slots).unwrap(),
        )
        .unwrap();
        assert!(
            PisasuState::open(
                bad_dir.path(),
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
                "0.1.0",
                &"0".repeat(64)
            )
            .is_err()
        );
    }

    #[test]
    fn recovers_incomplete_slot_saga_from_persisted_context() {
        use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

        let dir = tempdir().unwrap();
        let store = Arc::new(InMemorySagaStore::new());
        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(store.clone()),
            "0.1.0",
            &"1".repeat(64),
        )
        .unwrap();
        let original = state.slots.lock().unwrap().clone();
        let snapshot = serde_json::to_value(&original).unwrap();

        // Mutate slots.json as if crashed mid-stage.
        {
            let mut guard = state.slots.lock().unwrap();
            guard.staged_slot = SlotId::B as i32;
            atomic_write_json(&state.slots_path(), &*guard).unwrap();
        }
        let saga_id = SagaId::from_string("PISASU-CRASH-1");
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "stage_update".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "write_staged_slot_metadata".to_owned(),
                    context: Some(snapshot),
                },
            ))
            .unwrap();

        let report = state.recover_incomplete_sagas().unwrap();
        assert_eq!(report.recovered, vec![saga_id]);
        assert!(report.failed.is_empty());
        assert_eq!(state.slots.lock().unwrap().staged_slot, 0);
    }
}
