// SPDX-License-Identifier: Apache-2.0
//! Persistent atomic state management for A/B update slots, volumes, and OCI image metadata.

mod image_gc;
mod recovery;
mod storage;
mod sysext_ops;
#[cfg(test)]
mod tests;
mod validation;

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{ImageRecord, SlotId, SlotMetadata, VolumeRecord};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open, statvfs};
use serde::{Deserialize, Serialize};
use tecus::{
    RecoveryReport, SagaError, SagaRunner, SagaStep, SnapshotFileEntry, StateSnapshotManifest,
    load_snapshot, save_snapshot_atomic,
};
use thiserror::Error;
use ulid::Ulid;

use crate::migrations::{
    IMAGES_SCHEMA_VERSION, RollbackMigrationReport, SLOTS_SCHEMA_VERSION, VOLUME_SCHEMA_VERSION,
    images_registry, node_config_registry, registry_for_store, slots_registry, volume_registry,
};

pub use image_gc::{ImagePruneOptions, ImagePruneOutcome, build_image_records};
pub use recovery::RollbackEspRecoveryRecord;
pub(crate) use validation::remove_regular_file_and_fsync_parent;
pub use validation::{
    atomic_write_bytes, atomic_write_json, detect_mount_for_path, detect_mount_for_path_with_sysfs,
    validate_identifier, validate_prefixed_digest, validate_slot_state, validate_snapshot_id,
    validate_verity_hash,
};

use validation::*;

pub(crate) type MigrationBackupEntry = (PathBuf, Option<Vec<u8>>);

pub(super) const MAX_LOCAL_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn default_schema_version_v1() -> u32 {
    1
}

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
    /// Security epoch of the signed OTA manifest installed in this slot.
    #[serde(default)]
    pub security_epoch: u64,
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
    /// Persisted schema version migrated via `crate::migrations::slots_registry()`.
    #[serde(default = "default_schema_version_v1")]
    pub schema_version: u32,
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
    /// Identifier of the CRC32C-verified pre-upgrade state snapshot for safe rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_snapshot_id: Option<String>,
    /// Target state schema version to downgrade to if the committed slot rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_schema_target: Option<u32>,
    /// Monotonic minimum security epoch enforced on incoming OTA manifests.
    #[serde(default)]
    pub min_security_epoch: u64,
    /// Preserved forward-schema extensions across rollback/re-upgrade cycles (`tecus`).
    #[serde(
        rename = "_ibitus_forward_extensions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forward_extensions: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Persisted OCI image index stored under `<state_dir>/images/registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRegistry {
    /// Persisted schema version migrated via `crate::migrations::images_registry()`.
    #[serde(default = "default_schema_version_v1")]
    pub schema_version: u32,
    /// Registered local image entries.
    pub images: Vec<ImageEntry>,
    /// Preserved forward-schema extensions across rollback/re-upgrade cycles (`tecus`).
    #[serde(
        rename = "_ibitus_forward_extensions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forward_extensions: Option<serde_json::Map<String, serde_json::Value>>,
}

impl Default for ImageRegistry {
    fn default() -> Self {
        Self {
            schema_version: IMAGES_SCHEMA_VERSION,
            images: Vec::new(),
            forward_extensions: None,
        }
    }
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
    /// True strictly when Cosign/Sigstore signature verification passed.
    #[serde(default)]
    pub signature_verified: bool,
    /// Verified signer identity or static-key fingerprint label.
    #[serde(default)]
    pub verified_signer: String,
    /// Ordered content-addressed layer digests (`sha256:<hex>`).
    #[serde(default)]
    pub layer_digests: Vec<String>,
    /// Last access/use timestamp in Unix epoch milliseconds (for LRU ImageGC).
    #[serde(default)]
    pub last_used_unix_ms: u64,
}

impl From<&ImageEntry> for ImageRecord {
    fn from(e: &ImageEntry) -> Self {
        Self {
            image_ref: e.image_ref.clone(),
            digest_sha256: e.digest_sha256.clone(),
            size_bytes: e.size_bytes,
            pulled_unix_ms: e.pulled_unix_ms,
            signature_verified: e.signature_verified,
            verified_signer: e.verified_signer.clone(),
            layer_digests: e.layer_digests.clone(),
            unique_size_bytes: 0,
            last_used_unix_ms: e.last_used_unix_ms,
        }
    }
}

/// Persisted volume metadata saved inside `<state_dir>/volumes/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVolume {
    /// Persisted schema version migrated via `crate::migrations::volume_registry()`.
    #[serde(default = "default_schema_version_v1")]
    pub schema_version: u32,
    /// Volume identifier.
    pub volume_id: String,
    /// Requested quota size in bytes.
    pub size_bytes: u64,
    /// Absolute directory path on the state partition.
    pub mount_path: String,
    /// Whether the underlying state partition is backed by verified LUKS/`dm-crypt`.
    pub encrypted: bool,
    /// Preserved forward-schema extensions across rollback/re-upgrade cycles (`tecus`).
    #[serde(
        rename = "_ibitus_forward_extensions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub forward_extensions: Option<serde_json::Map<String, serde_json::Value>>,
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

/// Non-secret LUKS2 TPM token metadata persisted at `<state_dir>/pisasu/luks-tpm2.token`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksTpm2TokenMetadata {
    /// Metadata schema version.
    #[serde(default)]
    pub version: u32,
    /// LUKS2 container UUID.
    #[serde(default)]
    pub luks_uuid: String,
    /// TPM 2.0 PCR indices bound to the sealed state key.
    #[serde(default)]
    pub tpm_pcr_indices: Vec<u32>,
    /// Device-mapper name (`ibitus-state`).
    #[serde(default)]
    pub mapper_name: String,
}

/// Non-secret recovery escrow audit record persisted at `<state_dir>/pisasu/recovery-escrow.json` (`0o600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEscrowRecord {
    /// Lowercase hex SHA-256 fingerprint of the recovery key material (never stores key bytes).
    pub key_fingerprint_sha256: String,
    /// LUKS2 keyslot assigned to recovery escrow.
    pub luks_keyslot: u32,
    /// Unix epoch timestamp in milliseconds when the escrow envelope was created.
    pub created_unix_ms: u64,
}

/// Result returned by [`PisasuState::escrow_recovery_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowOutcome {
    /// ECIES-P256 wrapped recovery key envelope (`IBESC1\0`).
    pub wrapped_recovery_key: Vec<u8>,
    /// Lowercase hex SHA-256 fingerprint of the recovery key material.
    pub key_fingerprint_sha256: String,
    /// LUKS2 keyslot index assigned to recovery escrow.
    pub luks_keyslot: u32,
    /// Unix epoch timestamp in milliseconds when the envelope was created.
    pub created_unix_ms: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct DiskLuksStatus {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    luks_uuid: String,
    #[serde(default)]
    tpm_pcr_indices: Vec<u32>,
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
    /// PCR indices sealing the LUKS2 state key when available.
    pub tpm_pcr_indices: Vec<u32>,
    /// Whether a non-secret recovery escrow record has been recorded.
    pub recovery_key_escrowed: bool,
    /// Verified LUKS2 UUID when available.
    pub luks_uuid: String,
}

/// Shared state store backing both `PisasuService` and `StorageService`.
pub struct PisasuState {
    /// Base state directory (typically `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Runtime status directory (typically `/run/ibitus`, overridable in tests).
    pub run_dir: PathBuf,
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
    /// Signed A/B OTA manifest verifier and slot target paths.
    pub ota_config: crate::ota::OtaConfig,
    /// Bounded HTTP/TLS client for OCI Distribution v2 and OTA downloads.
    pub http_client: crate::oci::OciHttpClient,
    /// Trusted Ed25519 keyring verifying signed immutable EROFS `sysext` extensions.
    pub sysext_anchors: crate::ota::OtaTrustAnchors,
    /// Allowed root directory confining caller-supplied `sysext` image paths.
    pub sysext_allowed_root: PathBuf,
    /// Read-only `sysext` mounter (real `losetup`+`veritysetup`+`rustix::mount` or test mock).
    pub sysext_mounter: Arc<dyn crate::sysext::SysextMounter>,
    /// LUKS2 keyslot 1 recovery key enroller (fail-closed when unconfigured).
    pub recovery_key_enroller: Arc<dyn crate::escrow::RecoveryKeyEnroller>,
    /// Daemon-pinned Fulcio CA bundle, Rekor keys, and minimum Cosign policy.
    pub cosign_trust: crate::oci::CosignTrustConfig,
    /// Ref-counted active `PullImage` refs/digests protected from concurrent `ImageGC`.
    pub in_flight_pulls: Arc<Mutex<HashMap<String, usize>>>,
    /// Per-name serialization locks preventing concurrent `MountSysext`/`UnmountSysext` races.
    sysext_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Detected kernel-booted `SlotId` (`0` = unset, `1` = Slot A, `2` = Slot B).
    booted_slot: AtomicI32,
}

/// RAII guard pinning active `PullImage` refs and digests against concurrent `ImageGC`.
pub struct InFlightPullGuard {
    map: Arc<Mutex<HashMap<String, usize>>>,
    keys: Vec<String>,
}

impl Drop for InFlightPullGuard {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in &self.keys {
            if let Some(cnt) = guard.get_mut(key) {
                if *cnt <= 1 {
                    guard.remove(key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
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
        crate::ota::sweep_orphan_ota_temps(&state_dir.join("pisasu/ota-staging"));
        let snapshots_dir = state_dir.join("pisasu/snapshots");
        if !snapshots_dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(&snapshots_dir)
                .map_err(|e| StateError::Io(e.to_string()))?;
        }
        fs::set_permissions(&snapshots_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| StateError::Io(e.to_string()))?;

        let slots_path = state_dir.join("pisasu/slots.json");
        let slot_state = if slots_path.exists() {
            let raw = fs::read_to_string(&slots_path).map_err(|e| StateError::Io(e.to_string()))?;
            let mut doc: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?;
            let outcome = slots_registry()
                .migrate_to(&mut doc, SLOTS_SCHEMA_VERSION)
                .map_err(|e| StateError::Io(e.to_string()))?;
            let loaded = serde_json::from_value::<SlotState>(doc)
                .map_err(|e| StateError::Io(e.to_string()))?;
            validate_slot_state(&loaded)?;
            if outcome.from_version != SLOTS_SCHEMA_VERSION {
                atomic_write_json(&slots_path, &loaded)?;
            }
            loaded
        } else {
            let seeded = SlotState {
                schema_version: SLOTS_SCHEMA_VERSION,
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
                        security_epoch: 0,
                    },
                    SlotEntry {
                        slot: SlotId::B as i32,
                        active: false,
                        bootable: false,
                        os_version: String::new(),
                        verity_root_hash: String::new(),
                        boot_attempts_remaining: 0,
                        security_epoch: 0,
                    },
                ],
                staged_saga_id: None,
                last_rollback_reason: None,
                last_health_notes: None,
                state_snapshot_id: None,
                rollback_schema_target: None,
                min_security_epoch: 0,
                forward_extensions: None,
            };
            atomic_write_json(&slots_path, &seeded)?;
            seeded
        };

        let sysext_allowed_root = state_dir.join("images");
        Ok(Self {
            state_dir,
            run_dir: PathBuf::from("/run/ibitus"),
            mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
            sys_block_root: PathBuf::from("/sys/block"),
            tpm_device_path: PathBuf::from("/dev/tpmrm0"),
            power_request_path: None,
            saga_runner,
            slots: Arc::new(Mutex::new(slot_state)),
            ab_op_lock: Arc::new(tokio::sync::Mutex::new(())),
            storage_lock: Mutex::new(()),
            ota_config: crate::ota::OtaConfig::default(),
            http_client: crate::oci::OciHttpClient::default(),
            sysext_anchors: crate::ota::OtaTrustAnchors::default(),
            sysext_allowed_root,
            sysext_mounter: Arc::new(crate::sysext::LinuxSysextMounter::default()),
            recovery_key_enroller: Arc::new(crate::escrow::LinuxLuksKeyslotEnroller::unconfigured()),
            cosign_trust: crate::oci::CosignTrustConfig::default(),
            in_flight_pulls: Arc::new(Mutex::new(HashMap::new())),
            sysext_locks: Mutex::new(HashMap::new()),
            booted_slot: AtomicI32::new(0),
        })
    }

    /// Pins `image_ref` and normalized `expected_digest` for the lifetime of an active pull.
    #[must_use]
    pub fn pin_in_flight_pull(&self, image_ref: &str, expected_digest: &str) -> InFlightPullGuard {
        let mut keys = Vec::new();
        let trimmed_ref = image_ref.trim();
        if !trimmed_ref.is_empty() {
            keys.push(trimmed_ref.to_owned());
        }
        let trimmed_dig = expected_digest.trim();
        if !trimmed_dig.is_empty() {
            let norm = trimmed_dig
                .strip_prefix("sha256:")
                .unwrap_or(trimmed_dig)
                .to_ascii_lowercase();
            keys.push(format!("sha256:{norm}"));
            keys.push(norm);
        }
        let mut guard = self
            .in_flight_pulls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in &keys {
            *guard.entry(key.clone()).or_insert(0) += 1;
        }
        drop(guard);
        InFlightPullGuard {
            map: Arc::clone(&self.in_flight_pulls),
            keys,
        }
    }

    pub(super) fn lock_sysext_name(&self, name: &str) -> Result<Arc<Mutex<()>>, StateError> {
        let mut guard = self
            .sysext_locks
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        Ok(Arc::clone(
            guard
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        ))
    }

    /// Configures signed OTA manifest verification and slot/ESP targets.
    #[must_use]
    pub fn with_ota_config(mut self, cfg: crate::ota::OtaConfig) -> Self {
        self.ota_config = cfg;
        self
    }

    /// Configures the bounded HTTP/TLS client for OCI Distribution v2 and OTA pulls.
    #[must_use]
    pub fn with_http_client(mut self, client: crate::oci::OciHttpClient) -> Self {
        self.http_client = client;
        self
    }

    /// Configures trusted Ed25519 public keys for `sysext` extension verification.
    #[must_use]
    pub fn with_sysext_anchors(mut self, anchors: crate::ota::OtaTrustAnchors) -> Self {
        self.sysext_anchors = anchors;
        self
    }

    /// Overrides the `sysext` mount driver (used in unit/E2E tests without `CAP_SYS_ADMIN`).
    #[must_use]
    pub fn with_sysext_mounter(mut self, mounter: Arc<dyn crate::sysext::SysextMounter>) -> Self {
        self.sysext_mounter = mounter;
        self
    }

    /// Overrides the confinement root directory allowed for caller-supplied `sysext` images.
    #[must_use]
    pub fn with_sysext_allowed_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.sysext_allowed_root = root.into();
        self
    }

    /// Overrides the LUKS2 recovery keyslot enroller (used in tests or custom deployments).
    #[must_use]
    pub fn with_recovery_key_enroller(
        mut self,
        enroller: Arc<dyn crate::escrow::RecoveryKeyEnroller>,
    ) -> Self {
        self.recovery_key_enroller = enroller;
        self
    }

    /// Configures the host power request path written for `CommitUpdate { reboot_immediately: true }`.
    #[must_use]
    pub fn with_power_request_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.power_request_path = Some(path.into());
        self
    }

    /// Configures daemon-pinned Fulcio CA bundle, Rekor log keys, and minimum Cosign policy.
    #[must_use]
    pub fn with_cosign_trust(mut self, trust: crate::oci::CosignTrustConfig) -> Self {
        self.cosign_trust = trust;
        self
    }

    /// Configures the detected kernel-booted A/B slot (`SlotId::A` or `SlotId::B`).
    #[must_use]
    pub fn with_booted_slot(self, slot: i32) -> Self {
        self.set_booted_slot(slot);
        self
    }

    /// Records the detected kernel-booted A/B slot (`SlotId::A` or `SlotId::B`).
    pub fn set_booted_slot(&self, slot: i32) {
        if slot == SlotId::A as i32 || slot == SlotId::B as i32 {
            self.booted_slot.store(slot, Ordering::SeqCst);
        }
    }

    /// Returns the detected kernel-booted A/B slot when known (`SlotId::A` or `SlotId::B`).
    #[must_use]
    pub fn booted_slot(&self) -> Option<i32> {
        match self.booted_slot.load(Ordering::SeqCst) {
            s if s == SlotId::A as i32 || s == SlotId::B as i32 => Some(s),
            _ => None,
        }
    }

    /// Returns the filesystem path of `slots.json`.
    #[must_use]
    pub fn slots_path(&self) -> PathBuf {
        self.state_dir.join("pisasu/slots.json")
    }

    /// Returns the filesystem directory storing CRC32C-verified pre-upgrade state snapshots.
    #[must_use]
    pub fn snapshots_dir(&self) -> PathBuf {
        self.state_dir.join("pisasu/snapshots")
    }

    /// Captures an atomic CRC32C-verified pre-upgrade snapshot covering `slots.json`,
    /// `images/registry.json` (if present), and `volumes/*.json`.
    pub fn capture_pre_upgrade_snapshot(&self, target_slot: i32) -> Result<String, StateError> {
        let slots_snapshot = self
            .slots
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?
            .clone();
        let source_slot = slots_snapshot.active_slot;
        let snapshot_id = format!("snap-{}", Ulid::generate());

        let mut files = Vec::new();
        let slots_doc =
            serde_json::to_value(&slots_snapshot).map_err(|e| StateError::Io(e.to_string()))?;
        files.push(
            SnapshotFileEntry::from_payload(
                "pisasu/slots.json",
                "slots",
                slots_snapshot.schema_version,
                slots_doc,
            )
            .map_err(|e| StateError::Io(e.to_string()))?,
        );

        {
            let _guard = self
                .storage_lock
                .lock()
                .map_err(|e| StateError::Io(e.to_string()))?;
            let img_path = self.state_dir.join("images/registry.json");
            if img_path.exists() {
                let raw =
                    fs::read_to_string(&img_path).map_err(|e| StateError::Io(e.to_string()))?;
                let doc: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?;
                let ver = images_registry()
                    .read_schema_version(&doc)
                    .map_err(|e| StateError::Io(e.to_string()))?;
                files.push(
                    SnapshotFileEntry::from_payload("images/registry.json", "images", ver, doc)
                        .map_err(|e| StateError::Io(e.to_string()))?,
                );
            }

            let vol_dir = self.state_dir.join("volumes");
            if vol_dir.exists() {
                let mut vol_paths = Vec::new();
                for entry_res in
                    fs::read_dir(&vol_dir).map_err(|e| StateError::Io(e.to_string()))?
                {
                    let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json") {
                        vol_paths.push(p);
                    }
                }
                vol_paths.sort();
                for p in vol_paths {
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let raw = fs::read_to_string(&p).map_err(|e| StateError::Io(e.to_string()))?;
                    let doc: serde_json::Value =
                        serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?;
                    let ver = volume_registry()
                        .read_schema_version(&doc)
                        .map_err(|e| StateError::Io(e.to_string()))?;
                    files.push(
                        SnapshotFileEntry::from_payload(
                            format!("volumes/{fname}"),
                            "volume",
                            ver,
                            doc,
                        )
                        .map_err(|e| StateError::Io(e.to_string()))?,
                    );
                }
            }

            let nc_path = self.state_dir.join("oquenad/node-config.json");
            match open(
                &nc_path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    let st = fstat(&fd).map_err(|e| {
                        StateError::Io(
                            std::io::Error::from_raw_os_error(e.raw_os_error()).to_string(),
                        )
                    })?;
                    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                        return Err(StateError::InvalidIdentifier(
                            "oquenad/node-config.json must be a regular file".to_owned(),
                        ));
                    }
                    const MAX_NODE_CONFIG_SNAPSHOT_BYTES: u64 = 512 * 1024;
                    let mut buf = Vec::new();
                    let mut file = File::from(fd);
                    Read::by_ref(&mut file)
                        .take(MAX_NODE_CONFIG_SNAPSHOT_BYTES + 1)
                        .read_to_end(&mut buf)
                        .map_err(|e| StateError::Io(e.to_string()))?;
                    if buf.len() as u64 > MAX_NODE_CONFIG_SNAPSHOT_BYTES {
                        return Err(StateError::PreconditionFailed(
                            "oquenad/node-config.json exceeds 512 KiB snapshot limit".to_owned(),
                        ));
                    }
                    let doc: serde_json::Value =
                        serde_json::from_slice(&buf).map_err(|e| StateError::Io(e.to_string()))?;
                    let ver = node_config_registry()
                        .read_schema_version(&doc)
                        .map_err(|e| StateError::Io(e.to_string()))?;
                    files.push(
                        SnapshotFileEntry::from_payload(
                            "oquenad/node-config.json",
                            "node_config",
                            ver,
                            doc,
                        )
                        .map_err(|e| StateError::Io(e.to_string()))?,
                    );
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(err @ (rustix::io::Errno::ACCESS | rustix::io::Errno::PERM)) => {
                    tracing::warn!(
                        path = %nc_path.display(),
                        error = %std::io::Error::from_raw_os_error(err.raw_os_error()),
                        "skipping unreadable oquenad/node-config.json during pre-upgrade snapshot"
                    );
                }
                Err(err) => {
                    return Err(StateError::Io(
                        std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
                    ));
                }
            }
        }

        let manifest = StateSnapshotManifest::new_sealed(
            snapshot_id.clone(),
            source_slot,
            target_slot,
            now_unix_ms(),
            files,
        )
        .map_err(|e| StateError::Io(e.to_string()))?;
        let snap_path = self.snapshots_dir().join(format!("{snapshot_id}.json"));
        save_snapshot_atomic(&snap_path, &manifest).map_err(|e| StateError::Io(e.to_string()))?;
        Ok(snapshot_id)
    }

    /// Removes a staged snapshot manifest file after validating `snapshot_id` against traversal.
    pub fn remove_snapshot(&self, snapshot_id: &str) {
        if validate_snapshot_id(snapshot_id).is_err() {
            return;
        }
        let path = self.snapshots_dir().join(format!("{snapshot_id}.json"));
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
    }

    /// Loads and CRC32C-verifies `snapshot_id`, then migrates persisted `images/registry.json`
    /// and `volumes/*.json` backward to `target_version` atomically.
    pub fn apply_backward_migration_for_rollback(
        &self,
        snapshot_id: &str,
        target_version: u32,
    ) -> Result<RollbackMigrationReport, StateError> {
        let (report, _backups) =
            self.apply_backward_migration_for_rollback_with_backups(snapshot_id, target_version)?;
        Ok(report)
    }

    pub(crate) fn apply_backward_migration_for_rollback_with_backups(
        &self,
        snapshot_id: &str,
        target_version: u32,
    ) -> Result<(RollbackMigrationReport, Vec<MigrationBackupEntry>), StateError> {
        validate_snapshot_id(snapshot_id)?;
        let snap_path = self.snapshots_dir().join(format!("{snapshot_id}.json"));
        let manifest = load_snapshot(&snap_path).map_err(|e| StateError::Io(e.to_string()))?;

        let mut downgraded_files = Vec::new();
        let mut backups: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        for entry in &manifest.files {
            if entry.store == "slots" {
                continue;
            }
            validate_snapshot_relative_path(&entry.relative_path)?;
            let Some(reg) = registry_for_store(&entry.store) else {
                continue;
            };
            let dest = self.state_dir.join(&entry.relative_path);
            let prev_bytes = if dest.exists() {
                Some(fs::read(&dest).map_err(|e| StateError::Io(e.to_string()))?)
            } else {
                None
            };
            let mut doc: serde_json::Value = if let Some(ref raw_bytes) = prev_bytes {
                let disk_doc: serde_json::Value =
                    serde_json::from_slice(raw_bytes).map_err(|e| StateError::Io(e.to_string()))?;
                let disk_ver = disk_doc
                    .get("schema_version")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1);
                if disk_ver > reg.current_version() {
                    // Rolled-back binary cannot understand a newer schema version; restore the
                    // CRC32C-verified pre-upgrade snapshot payload instead of failing closed.
                    entry.payload.clone()
                } else {
                    disk_doc
                }
            } else {
                entry.payload.clone()
            };
            let step_res = (|| -> Result<(), StateError> {
                let _ = reg
                    .migrate_to(&mut doc, target_version)
                    .map_err(|e| StateError::Io(e.to_string()))?;
                atomic_write_json(&dest, &doc)
            })();
            if let Err(err) = step_res {
                Self::restore_migration_backups_unlocked(&backups);
                return Err(err);
            }
            backups.push((dest, prev_bytes));
            downgraded_files.push(entry.relative_path.clone());
        }

        Ok((
            RollbackMigrationReport {
                snapshot_id: snapshot_id.to_owned(),
                target_schema_version: target_version,
                downgraded_files,
            },
            backups,
        ))
    }

    pub(crate) fn restore_migration_backups(
        &self,
        backups: &[(PathBuf, Option<Vec<u8>>)],
    ) -> Result<(), StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        Self::restore_migration_backups_unlocked(backups);
        Ok(())
    }

    fn restore_migration_backups_unlocked(backups: &[(PathBuf, Option<Vec<u8>>)]) {
        for (path, prev) in backups.iter().rev() {
            match prev {
                Some(bytes) => {
                    let _ = atomic_write_bytes(path, bytes);
                }
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    /// Reconciles persisted `slots.json` against the actual kernel-booted `booted_slot`.
    ///
    /// Covers both pre-first-boot fallback (`next_boot_slot == Some(other)`) and post-first-boot
    /// fallback (`next_boot_slot == None && booted_slot != active_slot`, e.g. when a newly booted
    /// unconfirmed slot later fails 3 boots and UEFI falls back to the previous slot). Automatically
    /// downgrades persisted state files (including `slots.json`) back to `rollback_schema_target`
    /// (default `1`) whenever falling back from a pending or unconfirmed boot.
    pub fn reconcile_booted_slot(
        &self,
        booted_slot: i32,
    ) -> Result<Option<RollbackMigrationReport>, StateError> {
        let slot_a = SlotId::A as i32;
        let slot_b = SlotId::B as i32;
        if booted_slot != slot_a && booted_slot != slot_b {
            return Err(StateError::PreconditionFailed(format!(
                "invalid booted_slot {booted_slot}"
            )));
        }
        self.set_booted_slot(booted_slot);

        // Hold `slots` lock continuously across migration, write, and in-memory update (acyclic: slots -> storage_lock).
        let mut guard = self
            .slots
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let (failed_slot, should_downgrade) = match guard.next_boot_slot {
            Some(expected_next) if expected_next == booted_slot => {
                guard.active_slot = booted_slot;
                guard.next_boot_slot = None;
                guard.boot_confirmed = false;
                for entry in &mut guard.slots {
                    entry.active = entry.slot == booted_slot;
                }
                atomic_write_json(&self.slots_path(), &*guard)?;
                return Ok(None);
            }
            Some(expected_next) => {
                if booted_slot != guard.active_slot {
                    return Err(StateError::PreconditionFailed(format!(
                        "booted_slot {booted_slot} matches neither active_slot {} nor next_boot_slot {expected_next}",
                        guard.active_slot
                    )));
                }
                (expected_next, true)
            }
            None if booted_slot == guard.active_slot => return Ok(None),
            None => (guard.active_slot, !guard.boot_confirmed),
        };

        let mut updated_slots = guard.clone();
        let failed_idx = usize::from(failed_slot == slot_b);
        updated_slots.slots[failed_idx].boot_attempts_remaining = 0;
        updated_slots.slots[failed_idx].active = false;
        let booted_idx = usize::from(booted_slot == slot_b);
        updated_slots.slots[booted_idx].active = true;
        updated_slots.active_slot = booted_slot;
        updated_slots.next_boot_slot = None;
        updated_slots.boot_confirmed = false;
        let snap_id_opt = updated_slots.state_snapshot_id.take();
        let target_ver = updated_slots.rollback_schema_target.take().unwrap_or(1);

        if should_downgrade && let Some(snap_id) = snap_id_opt {
            let mut report = self.apply_backward_migration_for_rollback(&snap_id, target_ver)?;
            updated_slots.state_snapshot_id = None;
            updated_slots.rollback_schema_target = None;
            let mut slots_doc =
                serde_json::to_value(&updated_slots).map_err(|e| StateError::Io(e.to_string()))?;
            let _ = slots_registry()
                .migrate_to(&mut slots_doc, target_ver)
                .map_err(|e| StateError::Io(e.to_string()))?;
            let migrated: SlotState = serde_json::from_value(slots_doc.clone())
                .map_err(|e| StateError::Io(e.to_string()))?;
            atomic_write_json(&self.slots_path(), &slots_doc)?;
            *guard = migrated;
            report.downgraded_files.push("pisasu/slots.json".to_owned());
            return Ok(Some(report));
        }

        atomic_write_json(&self.slots_path(), &updated_slots)?;
        *guard = updated_slots;
        Ok(None)
    }
}
