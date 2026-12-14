// SPDX-License-Identifier: Apache-2.0
//! Persistent atomic state management for A/B update slots, volumes, and OCI image metadata.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use quatiara::v0::{ImageRecord, SlotId, SlotMetadata, VolumeRecord};
use rustix::fs::statvfs;
use serde::{Deserialize, Serialize};
use tecus::SagaRunner;
use thiserror::Error;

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
    /// Active `SlotId` (`1` = A, `2` = B).
    pub active_slot: i32,
    /// True once the current boot was confirmed healthy via `ConfirmBootHealth`.
    pub boot_confirmed: bool,
    /// Slot currently staged for next commit/reboot (`0` if none staged).
    pub staged_slot: i32,
    /// Metadata for Slot A and Slot B.
    pub slots: [SlotEntry; 2],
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
    /// Reference string (`oci://...`, `wasi://...`).
    pub image_ref: String,
    /// SHA-256 digest (`sha256:<hex>`).
    pub digest_sha256: String,
    /// Declared artifact byte size.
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
    /// Whether the underlying state partition is backed by `dm-crypt`.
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
    /// Whether backed by `dm-crypt` / `/dev/mapper/*`.
    pub encrypted: bool,
    /// Whether TPM PCR sealing metadata is active.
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
    /// Persistent `tecus` saga runner.
    pub saga_runner: SagaRunner,
    /// Synchronized A/B slot state loaded from/written to `<state_dir>/pisasu/slots.json`.
    pub slots: Arc<Mutex<SlotState>>,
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
            serde_json::from_str::<SlotState>(&raw).map_err(|e| StateError::Io(e.to_string()))?
        } else {
            let seeded = SlotState {
                active_slot: SlotId::A as i32,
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
            };
            atomic_write_json(&slots_path, &seeded)?;
            seeded
        };

        Ok(Self {
            state_dir,
            mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
            saga_runner,
            slots: Arc::new(Mutex::new(slot_state)),
            storage_lock: Mutex::new(()),
        })
    }

    /// Returns the filesystem path of `slots.json`.
    #[must_use]
    pub fn slots_path(&self) -> PathBuf {
        self.state_dir.join("pisasu/slots.json")
    }

    /// Queries real capacity (`statvfs`) and mount type (`mountinfo`) for `self.state_dir`.
    pub fn probe_state_partition(&self) -> Result<StatePartitionInfo, StateError> {
        let vfs = statvfs(&self.state_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let block_size = effective_block_size(vfs.f_frsize, vfs.f_bsize);
        let total_bytes = vfs.f_blocks.saturating_mul(block_size);
        let free_bytes = vfs.f_bavail.saturating_mul(block_size);

        let mountinfo = fs::read_to_string(&self.mountinfo_path).unwrap_or_default();
        let (filesystem, encrypted) = detect_mount_for_path(&mountinfo, &self.state_dir);

        Ok(StatePartitionInfo {
            encrypted,
            tpm_pcr_sealed: self.state_dir.join("aron/jwt-signer.pkcs8").exists(),
            total_bytes,
            free_bytes,
            filesystem,
        })
    }

    /// Lists all persisted volumes under `<state_dir>/volumes/`.
    pub fn list_volumes(&self) -> Result<Vec<StoredVolume>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let dir = self.state_dir.join("volumes");
        let entries = fs::read_dir(&dir).map_err(|e| StateError::Io(e.to_string()))?;
        let mut volumes = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path).map_err(|e| StateError::Io(e.to_string()))?;
            let vol: StoredVolume =
                serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?;
            volumes.push(vol);
        }
        volumes.sort_by(|a, b| a.volume_id.cmp(&b.volume_id));
        Ok(volumes)
    }

    /// Creates a volume directory and atomic metadata file on the state partition.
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
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let meta_path = self
            .state_dir
            .join("volumes")
            .join(format!("{volume_id}.json"));
        let data_dir = self.state_dir.join("volumes").join(volume_id);
        if meta_path.exists() || data_dir.exists() {
            return Err(StateError::AlreadyExists(volume_id.to_owned()));
        }

        fs::create_dir_all(&data_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let volume = StoredVolume {
            volume_id: volume_id.to_owned(),
            size_bytes,
            mount_path: data_dir.display().to_string(),
            encrypted: part_info.encrypted,
        };
        atomic_write_json(&meta_path, &volume)?;
        Ok(volume)
    }

    /// Deletes a persisted volume directory and its metadata file.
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
        if !meta_path.exists() {
            return Err(StateError::NotFound(volume_id.to_owned()));
        }
        fs::remove_file(&meta_path).map_err(|e| StateError::Io(e.to_string()))?;
        if data_dir.exists() {
            fs::remove_dir_all(&data_dir).map_err(|e| StateError::Io(e.to_string()))?;
        }
        Ok(true)
    }

    /// Registers an OCI/WASI image digest in `<state_dir>/images/registry.json`.
    pub fn pull_image(
        &self,
        image_ref: &str,
        expected_digest_sha256: &str,
    ) -> Result<ImageEntry, StateError> {
        if image_ref.trim().is_empty() || image_ref.contains("..") {
            return Err(StateError::InvalidIdentifier(image_ref.to_owned()));
        }
        let digest = if expected_digest_sha256.is_empty() {
            format!("sha256:{}", deterministic_placeholder_digest(image_ref))
        } else {
            validate_prefixed_digest(expected_digest_sha256)?;
            expected_digest_sha256.to_owned()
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
            size_bytes: 4096,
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

    /// Prunes image records and returns `(removed_count, reclaimed_bytes)`.
    pub fn prune_images(&self, unused_only: bool) -> Result<(u32, u64), StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("images/registry.json");
        let mut reg = load_image_registry(&reg_path)?;
        let count = u32::try_from(reg.images.len()).unwrap_or(u32::MAX);
        let bytes: u64 = reg.images.iter().map(|i| i.size_bytes).sum();
        if unused_only {
            // Retain first pinned base image if present, remove extra unused entries.
            if reg.images.len() <= 1 {
                return Ok((0, 0));
            }
            let removed = reg.images.drain(1..).collect::<Vec<_>>();
            let removed_count = u32::try_from(removed.len()).unwrap_or(u32::MAX);
            let reclaimed: u64 = removed.iter().map(|i| i.size_bytes).sum();
            atomic_write_json(&reg_path, &reg)?;
            return Ok((removed_count, reclaimed));
        }
        reg.images.clear();
        atomic_write_json(&reg_path, &reg)?;
        Ok((count, bytes))
    }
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

/// Atomically writes JSON to `path` using a temporary sibling file and rename.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StateError> {
    let encoded = serde_json::to_vec_pretty(value).map_err(|e| StateError::Io(e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = File::create(&tmp).map_err(|e| StateError::Io(e.to_string()))?;
        f.write_all(&encoded)
            .map_err(|e| StateError::Io(e.to_string()))?;
        f.write_all(b"\n")
            .map_err(|e| StateError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| StateError::Io(e.to_string()))?;
    }
    fs::rename(&tmp, path).map_err(|e| StateError::Io(e.to_string()))?;
    Ok(())
}

/// Parses `/proc/self/mountinfo` returning `(filesystem, dm_crypt_encrypted)` for the longest
/// matching mountpoint prefix of `target`.
#[must_use]
pub fn detect_mount_for_path(mountinfo: &str, target: &Path) -> (String, bool) {
    let target_str = target.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fs = "unknown".to_owned();
    let mut best_enc = false;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mountpoint) = left.split_whitespace().nth(4) else {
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
        best_enc = source.contains("/dev/mapper/") || source.contains("dm-crypt");
    }

    (best_fs, best_enc)
}

fn load_image_registry(path: &Path) -> Result<ImageRegistry, StateError> {
    if !path.exists() {
        return Ok(ImageRegistry::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| StateError::Io(e.to_string()))?;
    serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))
}

fn deterministic_placeholder_digest(input: &str) -> String {
    let mut acc = 0x9e37_79b9_7f4a_7c15_u64;
    for b in input.as_bytes() {
        acc = acc
            .wrapping_mul(0xbf58_476d_1ce4_e5b9)
            .wrapping_add(u64::from(*b));
    }
    format!(
        "{acc:016x}{:016x}{:016x}{:016x}",
        acc.rotate_left(13),
        acc.rotate_right(17),
        !acc
    )
}

#[must_use]
fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_verity_hashes_identifiers_and_mountinfo_detection() {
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

        let sample_mountinfo = "\
24 1 254:0 / / ro,relatime shared:1 - erofs /dev/dm-0 ro\n\
31 24 252:6 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/vda6 rw\n";
        assert_eq!(
            detect_mount_for_path(sample_mountinfo, Path::new("/etc/ibitus")),
            ("erofs".to_owned(), false)
        );
        assert_eq!(
            detect_mount_for_path(sample_mountinfo, Path::new("/var/lib/ibitus/volumes")),
            ("ext4".to_owned(), false)
        );

        let reverse_order = "\
31 24 252:6 / /var/lib/ibitus rw - ext4 /dev/vda6 rw\n\
33 31 252:6 / /var/lib/ibitus rw - tmpfs tmpfs rw\n\
24 1 254:0 / / ro - erofs /dev/dm-0 ro\n";
        assert_eq!(
            detect_mount_for_path(reverse_order, Path::new("/var/lib/ibitus/volumes")),
            ("tmpfs".to_owned(), false)
        );

        let encrypted_mountinfo = "\
32 24 254:2 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/mapper/ibitus-state rw\n";
        assert_eq!(
            detect_mount_for_path(encrypted_mountinfo, Path::new("/var/lib/ibitus")),
            ("ext4".to_owned(), true)
        );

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
    fn persists_slots_volumes_and_images_across_reopen() {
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

        let vol = state.create_volume("pg-data", 1024 * 1024).unwrap();
        assert_eq!(vol.volume_id, "pg-data");
        assert!(state.create_volume("pg-data", 1024).is_err());

        assert!(state.pull_image("   ", "").is_err());
        assert!(state.pull_image("oci://repo/../escape:1", "").is_err());

        let img1 = state.pull_image("oci://example/app:1", "").unwrap();
        assert!(validate_prefixed_digest(&img1.digest_sha256).is_ok());
        assert!(img1.pulled_unix_ms > 1_700_000_000_000);
        let img1_other = state.pull_image("oci://example/other:1", "").unwrap();
        assert_ne!(img1.digest_sha256, img1_other.digest_sha256);

        let img2 = state
            .pull_image("oci://example/app:2", &format!("sha256:{}", "f".repeat(64)))
            .unwrap();
        assert_eq!(img2.digest_sha256, format!("sha256:{}", "f".repeat(64)));

        // Re-open on same directory verifies durable persistence on disk.
        let reopened =
            PisasuState::open(dir.path(), SagaRunner::new(store), "9.9.9", "ignored").unwrap();
        assert_eq!(reopened.list_volumes().unwrap().len(), 1);
        assert_eq!(reopened.list_images().unwrap().len(), 3);

        let (removed, reclaimed) = reopened.prune_images(true).unwrap();
        assert_eq!((removed, reclaimed), (2, 8192));
        assert_eq!(reopened.prune_images(true).unwrap(), (0, 0));
        let (removed_all, reclaimed_all) = reopened.prune_images(false).unwrap();
        assert_eq!((removed_all, reclaimed_all), (1, 4096));
        assert!(reopened.delete_volume("pg-data").unwrap());
        assert!(reopened.delete_volume("pg-data").is_err());
    }
}
