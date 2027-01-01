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
use tecus::{
    RecoveryReport, SagaError, SagaRunner, SagaStep, SnapshotFileEntry, StateSnapshotManifest,
    load_snapshot, save_snapshot_atomic,
};
use thiserror::Error;
use ulid::Ulid;

use crate::migrations::{
    IMAGES_SCHEMA_VERSION, RollbackMigrationReport, SLOTS_SCHEMA_VERSION, VOLUME_SCHEMA_VERSION,
    images_registry, registry_for_store, slots_registry, volume_registry,
};

const MAX_LOCAL_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

fn default_schema_version_v1() -> u32 {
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
}

/// Persisted OCI image index stored under `<state_dir>/images/registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRegistry {
    /// Persisted schema version migrated via `crate::migrations::images_registry()`.
    #[serde(default = "default_schema_version_v1")]
    pub schema_version: u32,
    /// Registered local image entries.
    pub images: Vec<ImageEntry>,
}

impl Default for ImageRegistry {
    fn default() -> Self {
        Self {
            schema_version: IMAGES_SCHEMA_VERSION,
            images: Vec::new(),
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
struct DiskLuksStatus {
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
        })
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
        validate_snapshot_id(snapshot_id)?;
        let snap_path = self.snapshots_dir().join(format!("{snapshot_id}.json"));
        let manifest = load_snapshot(&snap_path).map_err(|e| StateError::Io(e.to_string()))?;

        let mut downgraded_files = Vec::new();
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
            let mut doc: serde_json::Value = if dest.exists() {
                let raw = fs::read_to_string(&dest).map_err(|e| StateError::Io(e.to_string()))?;
                serde_json::from_str(&raw).map_err(|e| StateError::Io(e.to_string()))?
            } else {
                entry.payload.clone()
            };
            let _ = reg
                .migrate_to(&mut doc, target_version)
                .map_err(|e| StateError::Io(e.to_string()))?;
            atomic_write_json(&dest, &doc)?;
            downgraded_files.push(entry.relative_path.clone());
        }

        Ok(RollbackMigrationReport {
            snapshot_id: snapshot_id.to_owned(),
            target_schema_version: target_version,
            downgraded_files,
        })
    }

    /// Reconciles persisted `slots.json` against the actual kernel-booted `booted_slot`.
    ///
    /// When `next_boot_slot` pointed to the other slot yet the bootloader fell back to
    /// `active_slot` (e.g. after 3 failed boots), this automatically downgrades persisted state
    /// files (including `slots.json`) back to `rollback_schema_target` (default `1`).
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

        // Hold `slots` lock continuously across migration, write, and in-memory update (acyclic: slots -> storage_lock).
        let mut guard = self
            .slots
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let Some(expected_next) = guard.next_boot_slot else {
            return Ok(None);
        };
        if expected_next == booted_slot {
            guard.active_slot = booted_slot;
            guard.next_boot_slot = None;
            guard.boot_confirmed = false;
            for entry in &mut guard.slots {
                entry.active = entry.slot == booted_slot;
            }
            atomic_write_json(&self.slots_path(), &*guard)?;
            return Ok(None);
        }
        if booted_slot != guard.active_slot {
            return Err(StateError::PreconditionFailed(format!(
                "booted_slot {booted_slot} matches neither active_slot {} nor next_boot_slot {expected_next}",
                guard.active_slot
            )));
        }

        let mut updated_slots = guard.clone();
        let failed_idx = usize::from(expected_next == slot_b);
        updated_slots.slots[failed_idx].boot_attempts_remaining = 0;
        updated_slots.slots[failed_idx].active = false;
        let booted_idx = usize::from(booted_slot == slot_b);
        updated_slots.slots[booted_idx].active = true;
        updated_slots.next_boot_slot = None;
        updated_slots.boot_confirmed = false;
        let snap_id_opt = updated_slots.state_snapshot_id.take();
        let target_ver = updated_slots.rollback_schema_target.take().unwrap_or(1);

        if let Some(snap_id) = snap_id_opt {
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

        struct SnapshotRecoveryStep {
            snapshots_dir: PathBuf,
        }
        impl SagaStep<()> for SnapshotRecoveryStep {
            fn name(&self) -> &'static str {
                "stage_pre_upgrade_state_snapshot"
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
                if let Some(snap_id) = persisted_context
                    .and_then(|v| v.get("snapshot_id"))
                    .and_then(serde_json::Value::as_str)
                    && validate_snapshot_id(snap_id).is_ok()
                {
                    let p = self.snapshots_dir.join(format!("{snap_id}.json"));
                    if p.exists() {
                        let _ = fs::remove_file(&p);
                    }
                }
                Ok(())
            }
        }
        let s_snapshot = SnapshotRecoveryStep {
            snapshots_dir: self.snapshots_dir(),
        };

        struct SysextRecoveryStep<'a> {
            name: &'static str,
            state: &'a PisasuState,
        }
        impl SagaStep<()> for SysextRecoveryStep<'_> {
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
                if let Some(sysext_name) = persisted_context
                    .and_then(|v| v.get("name"))
                    .and_then(serde_json::Value::as_str)
                {
                    self.state
                        .cleanup_sysext_for_recovery(sysext_name)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
        let s_sysext_mount = SysextRecoveryStep {
            name: "mount_verified_sysext",
            state: self,
        };
        let s_sysext_unmount = SysextRecoveryStep {
            name: "unmount_sysext",
            state: self,
        };

        struct InstallEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for InstallEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "install_esp_uki"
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
                let rec: crate::ota::EspInstallRecord = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted EspInstallRecord: {e}"))?;
                crate::ota::restore_esp_uki_from_record(&self.esp_linux_dir, &rec)
                    .map_err(|e| e.to_string())
            }
        }
        let s_install_uki = InstallEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        struct RollbackEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for RollbackEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "rollback_esp_uki"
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
                let rec: RollbackEspRecoveryRecord = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted RollbackEspRecoveryRecord: {e}"))?;
                for name in &rec.restored_names {
                    if name.contains('/') || name.contains("..") {
                        return Err(format!("invalid restored UKI name '{name}'"));
                    }
                    let p = self.esp_linux_dir.join(name);
                    if p.is_file() {
                        let _ = fs::remove_file(&p);
                    }
                }
                crate::ota::restore_esp_uki_backups(&self.esp_linux_dir, &rec.removed_backups)
                    .map_err(|e| e.to_string())
            }
        }
        let s_rollback_uki = RollbackEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        struct ConfirmEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for ConfirmEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "confirm_esp_uki_healthy"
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
                let transition: crate::ota::ConfirmedUkiTransition =
                    serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid persisted ConfirmedUkiTransition: {e}"))?;
                crate::ota::revert_confirmed_slot_uki(&self.esp_linux_dir, &transition)
                    .map_err(|e| e.to_string())
            }
        }
        let s_confirm_uki = ConfirmEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        let mut registry: HashMap<&str, &dyn SagaStep<()>> = HashMap::new();
        registry.insert(s_stage.name(), &s_stage);
        registry.insert(s_commit.name(), &s_commit);
        registry.insert(s_rollback.name(), &s_rollback);
        registry.insert(s_confirm.name(), &s_confirm);
        registry.insert(s_power.name(), &s_power);
        registry.insert(s_snapshot.name(), &s_snapshot);
        registry.insert(s_sysext_mount.name(), &s_sysext_mount);
        registry.insert(s_sysext_unmount.name(), &s_sysext_unmount);
        registry.insert(s_install_uki.name(), &s_install_uki);
        registry.insert(s_rollback_uki.name(), &s_rollback_uki);
        registry.insert(s_confirm_uki.name(), &s_confirm_uki);

        let mut ctx = ();
        self.saga_runner
            .recover_incomplete_report(&registry, &mut ctx)
    }

    /// Best-effort teardown used by `tecus` crash recovery for `mount_verified_sysext` and
    /// `unmount_sysext`: unmounts any active loop/dm-verity/mountpoint, removes leftover sealed
    /// staging artifacts for `name`, and marks `sysexts.json` unmounted.
    pub fn cleanup_sysext_for_recovery(&self, name: &str) -> Result<(), StateError> {
        validate_identifier(name)?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let canonical_mount = crate::sysext::sysext_mount_path(&self.state_dir, name);
        let _ = self.sysext_mounter.unmount(name, &canonical_mount);

        let staged_dir = self.state_dir.join("pisasu/sysexts-verified");
        if let Ok(entries) = fs::read_dir(&staged_dir) {
            let prefix = format!("{name}.");
            for entry in entries.flatten() {
                let fname = entry.file_name();
                if fname.to_string_lossy().starts_with(&prefix) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        if reg_path.exists() {
            let mut list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if let Some(entry) = list.iter_mut().find(|e| e.name == name) {
                if !entry.staged_verity_path.is_empty() {
                    let _ = fs::remove_file(&entry.staged_verity_path);
                    entry.staged_verity_path.clear();
                }
                if !entry.staged_image_path.is_empty() {
                    let fallback_verity = format!("{}.verity", entry.staged_image_path);
                    let _ = fs::remove_file(&fallback_verity);
                    let _ = fs::remove_file(&entry.staged_image_path);
                    entry.staged_image_path.clear();
                }
                entry.mounted = false;
                atomic_write_json(&reg_path, &list)?;
            }
        }
        Ok(())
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

    /// Lists persisted `sysext` entries from `<state_dir>/pisasu/sysexts.json`.
    pub fn list_sysexts(&self) -> Result<Vec<crate::sysext::SysextEntry>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        Ok(read_bounded_json::<Vec<crate::sysext::SysextEntry>>(
            &self.state_dir.join("pisasu/sysexts.json"),
        )
        .unwrap_or_default())
    }

    /// Confines, verifies, seals, mounts, and persists a signed immutable EROFS `sysext` extension.
    pub fn mount_sysext_verified(
        &self,
        name: &str,
        image_path: &Path,
        expected_verity_root_hash: &str,
        signature: &[u8],
    ) -> Result<crate::sysext::SysextEntry, StateError> {
        validate_identifier(name)?;
        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        {
            let _guard = self
                .storage_lock
                .lock()
                .map_err(|e| StateError::Io(e.to_string()))?;
            let list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if list.iter().any(|e| e.name == name && e.mounted) {
                return Err(StateError::AlreadyExists(format!(
                    "sysext '{name}' is already mounted"
                )));
            }
        }

        let staged_dir = self.state_dir.join("pisasu/sysexts-verified");
        let verified =
            crate::sysext::verify_and_seal_sysext_artifact(&crate::sysext::SysextVerifyRequest {
                name,
                image_path,
                allowed_root: &self.sysext_allowed_root,
                staged_dir: &staged_dir,
                expected_verity_root_hash,
                signature,
                anchors: &self.sysext_anchors,
            })?;
        let mount_path = crate::sysext::sysext_mount_path(&self.state_dir, name);
        if let Err(err) = self.sysext_mounter.mount_erofs_ro(
            name,
            &verified.staged_image_path,
            expected_verity_root_hash,
            &mount_path,
        ) {
            if let Some(ref vp) = verified.staged_verity_path {
                let _ = fs::remove_file(vp);
            }
            let _ = fs::remove_file(&verified.staged_image_path);
            return Err(err);
        }

        let entry = crate::sysext::SysextEntry {
            name: name.to_owned(),
            version: "v1".to_owned(),
            verity_root_hash: expected_verity_root_hash.to_ascii_lowercase(),
            image_path: image_path.display().to_string(),
            staged_image_path: verified.staged_image_path.display().to_string(),
            staged_verity_path: verified
                .staged_verity_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            mount_path: mount_path.display().to_string(),
            verified: true,
            mounted: true,
        };
        let persist_res = (|| -> Result<(), StateError> {
            let _guard = self
                .storage_lock
                .lock()
                .map_err(|e| StateError::Io(e.to_string()))?;
            let mut list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if list.iter().any(|e| e.name == name && e.mounted) {
                return Err(StateError::AlreadyExists(format!(
                    "sysext '{name}' is already mounted"
                )));
            }
            if let Some(existing) = list.iter_mut().find(|e| e.name == name) {
                *existing = entry.clone();
            } else {
                list.push(entry.clone());
            }
            atomic_write_json(&reg_path, &list)
        })();
        if let Err(err) = persist_res {
            let _ = self.sysext_mounter.unmount(name, &mount_path);
            if let Some(ref vp) = verified.staged_verity_path {
                let _ = fs::remove_file(vp);
            }
            let _ = fs::remove_file(&verified.staged_image_path);
            return Err(err);
        }
        Ok(entry)
    }

    /// Unmounts a previously mounted `sysext` extension using the canonical recomputed mountpoint
    /// and cleans up its sealed staging copy.
    pub fn unmount_sysext_entry(&self, name: &str) -> Result<bool, StateError> {
        validate_identifier(name)?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        let mut list =
            read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
        let Some(entry) = list.iter_mut().find(|e| e.name == name) else {
            return Err(StateError::NotFound(name.to_owned()));
        };
        if entry.mounted {
            let canonical_mount = crate::sysext::sysext_mount_path(&self.state_dir, name);
            self.sysext_mounter.unmount(name, &canonical_mount)?;
            entry.mounted = false;
        }
        if !entry.staged_verity_path.is_empty() {
            let _ = fs::remove_file(&entry.staged_verity_path);
            entry.staged_verity_path.clear();
        }
        if !entry.staged_image_path.is_empty() {
            let fallback_verity = format!("{}.verity", entry.staged_image_path);
            let _ = fs::remove_file(&fallback_verity);
            let _ = fs::remove_file(&entry.staged_image_path);
            entry.staged_image_path.clear();
        }
        atomic_write_json(&reg_path, &list)?;
        Ok(true)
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

/// Journaled ESP UKI backup metadata used to compensate/recover `rollback_esp_uki`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackEspRecoveryRecord {
    /// Original ESP filenames backed up and removed during rollback.
    pub removed_backups: Vec<crate::ota::EspUkiBackupFile>,
    /// Prior backup filenames restored into `esp_linux_dir` during rollback.
    pub restored_names: Vec<String>,
}

const MAX_MANIFEST_BLOB_SCAN_BYTES: u64 = 4 * 1024 * 1024;

fn collect_image_blob_digests(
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
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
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
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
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

fn read_bounded_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    use std::io::Read as _;

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > 65_536 {
        return None;
    }
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(65_537)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > 65_536 {
        return None;
    }
    serde_json::from_slice(&buf).ok()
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

/// Validates safe snapshot identifiers (`[A-Za-z0-9_-]{1,64}`) blocking path traversal.
pub fn validate_snapshot_id(name: &str) -> Result<(), StateError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StateError::InvalidIdentifier(name.to_owned()));
    }
    Ok(())
}

fn validate_snapshot_relative_path(rel: &str) -> Result<(), StateError> {
    if rel == "images/registry.json" {
        return Ok(());
    }
    if let Some(rest) = rel.strip_prefix("volumes/")
        && let Some(stem) = rest.strip_suffix(".json")
        && validate_identifier(stem).is_ok()
    {
        return Ok(());
    }
    Err(StateError::InvalidIdentifier(rel.to_owned()))
}

fn load_image_registry(path: &Path) -> Result<ImageRegistry, StateError> {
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
            security_epoch: 1,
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

    #[test]
    fn simulated_ab_upgrade_and_three_fail_rollback_migrates_state_bidirectionally() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("pisasu")).unwrap();
        fs::create_dir_all(dir.path().join("images")).unwrap();
        fs::create_dir_all(dir.path().join("volumes")).unwrap();

        // Seed v1 Slot A state without schema_version fields.
        let v1_slots = serde_json::json!({
            "active_slot": SlotId::A as i32,
            "boot_confirmed": true,
            "staged_slot": 0,
            "slots": [
                {
                    "slot": SlotId::A as i32,
                    "active": true,
                    "bootable": true,
                    "os_version": "0.1.0",
                    "verity_root_hash": "a".repeat(64),
                    "boot_attempts_remaining": 3
                },
                {
                    "slot": SlotId::B as i32,
                    "active": false,
                    "bootable": false,
                    "os_version": "",
                    "verity_root_hash": "",
                    "boot_attempts_remaining": 0
                }
            ]
        });
        fs::write(
            dir.path().join("pisasu/slots.json"),
            serde_json::to_string_pretty(&v1_slots).unwrap(),
        )
        .unwrap();

        let v1_images = serde_json::json!({
            "images": [
                {
                    "image_ref": "oci://local/app:1",
                    "digest_sha256": format!("sha256:{}", "b".repeat(64)),
                    "size_bytes": 512,
                    "pulled_unix_ms": 123
                }
            ]
        });
        fs::write(
            dir.path().join("images/registry.json"),
            serde_json::to_string_pretty(&v1_images).unwrap(),
        )
        .unwrap();

        let v1_vol = serde_json::json!({
            "volume_id": "vol-01",
            "size_bytes": 4096,
            "mount_path": dir.path().join("volumes/vol-01").display().to_string(),
            "encrypted": false
        });
        fs::write(
            dir.path().join("volumes/vol-01.json"),
            serde_json::to_string_pretty(&v1_vol).unwrap(),
        )
        .unwrap();

        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"a".repeat(64),
        )
        .unwrap();
        assert_eq!(
            state.slots.lock().unwrap().schema_version,
            SLOTS_SCHEMA_VERSION
        );
        assert_eq!(state.list_images().unwrap().len(), 1);
        assert_eq!(state.list_volumes().unwrap().len(), 1);

        // Stamp v2 forward-extension metadata on images and volumes before capturing the snapshot
        // so the 3-fail rollback exercises real v2 -> v1 -> v2 preservation across all stores.
        let mut img_v2: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("images/registry.json")).unwrap(),
        )
        .unwrap();
        img_v2["schema_version"] = serde_json::json!(2);
        img_v2["policy_revision"] = serde_json::json!(7);
        fs::write(
            dir.path().join("images/registry.json"),
            serde_json::to_string_pretty(&img_v2).unwrap(),
        )
        .unwrap();
        let mut vol_v2: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("volumes/vol-01.json")).unwrap(),
        )
        .unwrap();
        vol_v2["schema_version"] = serde_json::json!(2);
        vol_v2["migration_notes"] = serde_json::json!("slot-b-canary");
        fs::write(
            dir.path().join("volumes/vol-01.json"),
            serde_json::to_string_pretty(&vol_v2).unwrap(),
        )
        .unwrap();

        // Capture pre-upgrade snapshot and commit Slot B for next boot.
        let snap_id = state
            .capture_pre_upgrade_snapshot(SlotId::B as i32)
            .unwrap();
        {
            let mut guard = state.slots.lock().unwrap();
            guard.slots[1].bootable = true;
            guard.slots[1].os_version = "0.2.0".to_owned();
            guard.slots[1].verity_root_hash = "c".repeat(64);
            guard.slots[1].boot_attempts_remaining = 3;
            guard.next_boot_slot = Some(SlotId::B as i32);
            guard.state_snapshot_id = Some(snap_id.clone());
            guard.rollback_schema_target = Some(1);
            atomic_write_json(&state.slots_path(), &*guard).unwrap();
        }

        // Simulate 3 failed boots returning to Slot A.
        let report = state
            .reconcile_booted_slot(SlotId::A as i32)
            .unwrap()
            .expect("rollback report expected");
        assert_eq!(report.snapshot_id, snap_id);
        assert_eq!(report.target_schema_version, 1);
        assert!(
            report
                .downgraded_files
                .contains(&"pisasu/slots.json".to_owned())
        );
        assert!(
            report
                .downgraded_files
                .contains(&"images/registry.json".to_owned())
        );
        assert!(
            report
                .downgraded_files
                .contains(&"volumes/vol-01.json".to_owned())
        );

        let on_disk_slots: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(state.slots_path()).unwrap()).unwrap();
        assert_eq!(on_disk_slots["schema_version"], 1);
        assert_eq!(on_disk_slots["active_slot"], SlotId::A as i32);
        assert_eq!(on_disk_slots["slots"][1]["boot_attempts_remaining"], 0);

        let on_disk_images: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("images/registry.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk_images["schema_version"], 1);
        assert!(on_disk_images.get("policy_revision").is_none());
        assert_eq!(
            on_disk_images[tecus::FORWARD_EXTENSIONS_KEY]["policy_revision"],
            7
        );

        let on_disk_vol: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("volumes/vol-01.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk_vol["schema_version"], 1);
        assert!(on_disk_vol.get("migration_notes").is_none());
        assert_eq!(
            on_disk_vol[tecus::FORWARD_EXTENSIONS_KEY]["migration_notes"],
            "slot-b-canary"
        );

        // Re-opening upgrades all downgraded files cleanly back to v2 without data loss.
        let reopened = PisasuState::open(
            dir.path(),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"a".repeat(64),
        )
        .unwrap();
        assert_eq!(
            reopened.slots.lock().unwrap().schema_version,
            SLOTS_SCHEMA_VERSION
        );
        assert_eq!(
            reopened.list_images().unwrap()[0].image_ref,
            "oci://local/app:1"
        );
        assert_eq!(reopened.list_volumes().unwrap()[0].volume_id, "vol-01");
    }

    #[test]
    fn recovers_incomplete_snapshot_staging_saga_and_removes_orphan() {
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
        let snap_id = state
            .capture_pre_upgrade_snapshot(SlotId::B as i32)
            .unwrap();
        let snap_path = state.snapshots_dir().join(format!("{snap_id}.json"));
        assert!(snap_path.exists());

        let saga_id = SagaId::from_string("PISASU-SNAP-CRASH-1");
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "commit_update".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                saga_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "stage_pre_upgrade_state_snapshot".to_owned(),
                    context: Some(serde_json::json!({ "snapshot_id": snap_id })),
                },
            ))
            .unwrap();

        let report = state.recover_incomplete_sagas().unwrap();
        assert_eq!(report.recovered, vec![saga_id]);
        assert!(report.failed.is_empty());
        assert!(!snap_path.exists());
    }

    #[test]
    fn mounts_seals_cleans_up_and_rolls_back_detached_sysext_verity() {
        use aws_lc_rs::digest;
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct VerityCheckingMounter {
            saw_verity_0400: AtomicBool,
            fail_mount: AtomicBool,
        }

        impl crate::sysext::SysextMounter for VerityCheckingMounter {
            fn mount_erofs_ro(
                &self,
                _name: &str,
                verified_image: &Path,
                _verity_root_hash: &str,
                _mount_path: &Path,
            ) -> Result<(), StateError> {
                let verity = PathBuf::from(format!("{}.verity", verified_image.display()));
                assert!(verity.is_file());
                assert_eq!(
                    fs::metadata(&verity).unwrap().permissions().mode() & 0o777,
                    0o400
                );
                self.saw_verity_0400.store(true, Ordering::SeqCst);
                if self.fail_mount.load(Ordering::SeqCst) {
                    return Err(StateError::Io("injected mount failure".to_owned()));
                }
                Ok(())
            }

            fn unmount(&self, _name: &str, _mount_path: &Path) -> Result<(), StateError> {
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        fs::create_dir_all(&allowed).unwrap();
        let mut erofs = vec![0x12u8; 4_096];
        erofs[crate::sysext::EROFS_SUPER_OFFSET..crate::sysext::EROFS_SUPER_OFFSET + 4]
            .copy_from_slice(&crate::sysext::EROFS_SUPER_MAGIC_LE);
        let img_path = allowed.join("gpu-det.erofs");
        let verity_path = allowed.join("gpu-det.verity");
        fs::write(&img_path, &erofs).unwrap();

        let rng = SystemRandom::new();
        let salt_rand: aws_lc_rs::rand::Random<[u8; 32]> = aws_lc_rs::rand::generate(&rng).unwrap();
        let salt = salt_rand.expose();
        let mut sb = vec![0u8; 4_096];
        sb[0..8].copy_from_slice(crate::sysext::DM_VERITY_SUPER_MAGIC);
        sb[8..12].copy_from_slice(&1u32.to_le_bytes());
        sb[12..16].copy_from_slice(&1u32.to_le_bytes());
        sb[32..38].copy_from_slice(b"sha256");
        sb[64..68].copy_from_slice(&4_096u32.to_le_bytes());
        sb[68..72].copy_from_slice(&4_096u32.to_le_bytes());
        sb[72..80].copy_from_slice(&1u64.to_le_bytes());
        sb[80..82].copy_from_slice(&32u16.to_le_bytes());
        sb[88..120].copy_from_slice(&salt);
        fs::write(&verity_path, &sb).unwrap();

        let mut root_ctx = digest::Context::new(&digest::SHA256);
        root_ctx.update(&salt);
        root_ctx.update(&erofs);
        let root_digest = root_ctx.finish();
        let mut root_hex = String::with_capacity(64);
        for b in root_digest.as_ref() {
            root_hex.push_str(&format!("{b:02x}"));
        }

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        signers.insert(
            "det-1".to_owned(),
            STANDARD.encode(kp.public_key().as_ref()),
        );
        let img_digest = digest::digest(&digest::SHA256, &erofs);
        let msg = crate::sysext::canonical_sysext_signing_message(
            "gpu-det",
            &root_hex,
            img_digest.as_ref(),
        );
        let sig = kp.sign(&msg);

        let mounter = Arc::new(VerityCheckingMounter {
            saw_verity_0400: AtomicBool::new(false),
            fail_mount: AtomicBool::new(true),
        });
        let state = PisasuState::open(
            dir.path().join("state"),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"1".repeat(64),
        )
        .unwrap()
        .with_sysext_anchors(crate::ota::OtaTrustAnchors { signers })
        .with_sysext_allowed_root(&allowed)
        .with_sysext_mounter(mounter.clone());

        // Rollback removes BOTH staged .erofs and .erofs.verity on mount failure.
        assert!(
            state
                .mount_sysext_verified("gpu-det", &img_path, &root_hex, sig.as_ref())
                .is_err()
        );
        assert!(mounter.saw_verity_0400.load(Ordering::SeqCst));
        let staged_dir = dir.path().join("state/pisasu/sysexts-verified");
        assert_eq!(fs::read_dir(&staged_dir).unwrap().count(), 0);

        // Successful mount persists both paths; unmount removes both files.
        mounter.fail_mount.store(false, Ordering::SeqCst);
        let entry = state
            .mount_sysext_verified("gpu-det", &img_path, &root_hex, sig.as_ref())
            .unwrap();
        assert!(Path::new(&entry.staged_image_path).is_file());
        assert!(Path::new(&entry.staged_verity_path).is_file());
        assert!(state.unmount_sysext_entry("gpu-det").unwrap());
        assert!(!Path::new(&entry.staged_image_path).exists());
        assert!(!Path::new(&entry.staged_verity_path).exists());
    }

    #[test]
    fn prune_images_unlinks_unreferenced_oci_blobs_and_preserves_shared_layers() {
        let dir = tempdir().unwrap();
        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"1".repeat(64),
        )
        .unwrap();
        let blobs = dir.path().join("images/blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let shared_hex = "1".repeat(64);
        let unique_hex = "2".repeat(64);
        let cfg_a_hex = "3".repeat(64);
        let cfg_b_hex = "4".repeat(64);
        let manifest_a = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{cfg_a_hex}") },
            "layers": [{ "digest": format!("sha256:{shared_hex}") }]
        }))
        .unwrap();
        let manifest_b = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{cfg_b_hex}") },
            "layers": [
                { "digest": format!("sha256:{shared_hex}") },
                { "digest": format!("sha256:{unique_hex}") }
            ]
        }))
        .unwrap();
        let manifest_a_hex = crate::ota::sha256_hex_lower(&manifest_a);
        let manifest_b_hex = crate::ota::sha256_hex_lower(&manifest_b);

        fs::write(blobs.join(&shared_hex), vec![7u8; 64]).unwrap();
        fs::write(blobs.join(&unique_hex), vec![8u8; 128]).unwrap();
        fs::write(blobs.join(&cfg_a_hex), vec![1u8; 16]).unwrap();
        fs::write(blobs.join(&cfg_b_hex), vec![2u8; 32]).unwrap();
        fs::write(blobs.join(&manifest_a_hex), &manifest_a).unwrap();
        fs::write(blobs.join(&manifest_b_hex), &manifest_b).unwrap();

        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://keep/app:1".to_owned(),
                digest_sha256: format!("sha256:{manifest_a_hex}"),
                size_bytes: 999,
                pulled_unix_ms: 1,
                signature_verified: false,
                verified_signer: String::new(),
            })
            .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://drop/app:2".to_owned(),
                digest_sha256: format!("sha256:{manifest_b_hex}"),
                size_bytes: 999,
                pulled_unix_ms: 2,
                signature_verified: false,
                verified_signer: String::new(),
            })
            .unwrap();

        let cotis_dir = dir.path().join("cotes/keep-01");
        fs::create_dir_all(&cotis_dir).unwrap();
        fs::write(
            cotis_dir.join("meta.json"),
            serde_json::json!({ "spec": { "image_ref": "oci://keep/app:1" } }).to_string(),
        )
        .unwrap();

        let (removed, reclaimed) = state.prune_images(true).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(reclaimed, (manifest_b.len() as u64) + 32 + 128);
        assert!(blobs.join(&shared_hex).exists());
        assert!(blobs.join(&manifest_a_hex).exists());
        assert!(blobs.join(&cfg_a_hex).exists());
        assert!(!blobs.join(&manifest_b_hex).exists());
        assert!(!blobs.join(&cfg_b_hex).exists());
        assert!(!blobs.join(&unique_hex).exists());
    }

    #[test]
    fn recovers_incomplete_sysext_mount_and_unmount_sagas() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

        struct CountingUnmounter(AtomicUsize);
        impl crate::sysext::SysextMounter for CountingUnmounter {
            fn mount_erofs_ro(
                &self,
                _name: &str,
                _verified_image: &Path,
                _verity_root_hash: &str,
                _mount_path: &Path,
            ) -> Result<(), StateError> {
                Ok(())
            }
            fn unmount(&self, _name: &str, _mount_path: &Path) -> Result<(), StateError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let store = Arc::new(InMemorySagaStore::new());
        let unmounter = Arc::new(CountingUnmounter(AtomicUsize::new(0)));
        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(store.clone()),
            "0.1.0",
            &"1".repeat(64),
        )
        .unwrap()
        .with_sysext_mounter(unmounter.clone());

        let staged_dir = dir.path().join("pisasu/sysexts-verified");
        fs::create_dir_all(&staged_dir).unwrap();
        let staged_img = staged_dir.join("gpu-ext.123.erofs");
        let staged_ver = staged_dir.join("gpu-ext.123.erofs.verity");
        fs::write(&staged_img, b"img").unwrap();
        fs::write(&staged_ver, b"ver").unwrap();

        let mount_id = SagaId::from_string("SYSEXT-MOUNT-CRASH");
        store
            .append(SagaEvent::new(
                mount_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "mount_sysext".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                mount_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "mount_verified_sysext".to_owned(),
                    context: Some(serde_json::json!({ "name": "gpu-ext" })),
                },
            ))
            .unwrap();

        let unmount_id = SagaId::from_string("SYSEXT-UNMOUNT-CRASH");
        store
            .append(SagaEvent::new(
                unmount_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "unmount_sysext".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                unmount_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "unmount_sysext".to_owned(),
                    context: Some(serde_json::json!({ "name": "gpu-ext" })),
                },
            ))
            .unwrap();

        let report = state.recover_incomplete_sagas().unwrap();
        assert_eq!(report.recovered, vec![mount_id, unmount_id]);
        assert!(report.failed.is_empty());
        assert_eq!(unmounter.0.load(Ordering::SeqCst), 2);
        assert!(!staged_img.exists());
        assert!(!staged_ver.exists());
    }
}
