// SPDX-License-Identifier: Apache-2.0
//! Signed A/B OTA manifest verification, streaming artifact staging, monotonic security epochs,
//! and atomic `systemd-boot` 3-failure UEFI boot counting for `pisasud` (`#15`, `#86`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::SlotId;
use rustix::fs::{FileType, Mode, OFlags, fstat, fsync, open};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::oci::OciHttpClient;
use crate::state::{StateError, atomic_write_bytes, validate_verity_hash};

/// Domain-separation prefix prepended to canonical JSON before Ed25519 OTA manifest signing.
pub const OTA_MANIFEST_DOMAIN: &[u8] = b"ibitus-ota-manifest-v1\0";
/// Supported signed OTA manifest schema version.
pub const OTA_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Default UEFI boot attempt count staged for a newly committed inactive A/B slot.
pub const DEFAULT_BOOT_TRIES: u32 = 3;
/// Earliest plausible wall-clock timestamp accepted for OTA expiry checks (`2024-01-01T00:00:00Z`).
pub const MIN_VALID_OTA_UNIX_MS: u64 = 1_704_067_200_000;
/// Hard upper bound on signed OTA manifest JSON (`256 KiB`).
pub const MAX_OTA_MANIFEST_BYTES: usize = 256 * 1024;
/// Hard upper bound on streamed OTA artifact size (`512 MiB`).
pub const MAX_OTA_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
/// Hard upper bound on UKI EFI image staged on ESP (`128 MiB`).
pub const MAX_UKI_BYTES: u64 = 128 * 1024 * 1024;

/// Trusted Ed25519 signer keyring (`key_id -> Base64 32-byte raw public key`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaTrustAnchors {
    /// Map of signer key identifier to standard Base64 raw Ed25519 public key.
    pub signers: BTreeMap<String, String>,
}

/// Canonical payload inside a signed TUF/OTA slot update manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaTargetManifest {
    /// Manifest schema version (must equal [`OTA_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Target immutable OS version string.
    pub target_version: String,
    /// Monotonic security epoch preventing rollback/downgrade attacks (must be `>= 1`).
    #[serde(default)]
    pub security_epoch: u64,
    /// Expiration timestamp in Unix epoch milliseconds (must be `>= MIN_VALID_OTA_UNIX_MS`).
    #[serde(default)]
    pub expires_unix_ms: u64,
    /// Expected SHA-256 hex digest of the rootfs EROFS artifact.
    pub rootfs_sha256: String,
    /// Expected SHA-256 hex digest of the `dm-verity` hash tree artifact.
    pub verity_sha256: String,
    /// Expected SHA-256 hex digest of the signed UKI EFI image.
    pub uki_sha256: String,
    /// Expected 64-hex `dm-verity` root hash embedded in the UKI.
    pub verity_root_hash: String,
    /// Artifact source URI (`file://` or `http(s)://`) for the rootfs image.
    pub rootfs_uri: String,
    /// Artifact source URI for the verity hash tree image.
    pub verity_uri: String,
    /// Artifact source URI for the signed UKI EFI binary.
    pub uki_uri: String,
    /// Optional ECDSA P-256 signed PCR 11 policy entry authorizing the target UKI for
    /// `IBTPMv3\0` `TPM2_PolicyAuthorize` continuity across A/B OTA updates (`#172`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_policy_entry: Option<ibitus_tpm2_wire::PcrPolicyBundleEntry>,
}

/// Ed25519-signed envelope carrying an [`OtaTargetManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOtaManifest {
    /// Key ID resolved against [`OtaTrustAnchors`].
    pub key_id: String,
    /// Standard Base64-encoded 64-byte raw Ed25519 signature over [`canonical_ota_signing_message`].
    pub signature_b64: String,
    /// Signed update payload.
    pub manifest: OtaTargetManifest,
}

/// Target partition and ESP paths used when streaming inactive A/B slot artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaSlotTargets {
    /// Slot A rootfs EROFS block device or staging image.
    pub root_a: PathBuf,
    /// Slot A `dm-verity` hash tree device or staging image.
    pub verity_a: PathBuf,
    /// Slot B rootfs EROFS block device or staging image.
    pub root_b: PathBuf,
    /// Slot B `dm-verity` hash tree device or staging image.
    pub verity_b: PathBuf,
    /// ESP directory storing `systemd-boot` UKIs (`ibitus-slot-{a|b}[+tries].efi`).
    pub esp_linux_dir: PathBuf,
}

impl Default for OtaSlotTargets {
    fn default() -> Self {
        Self {
            root_a: PathBuf::from("/dev/vda2"),
            verity_a: PathBuf::from("/dev/vda3"),
            root_b: PathBuf::from("/dev/vda4"),
            verity_b: PathBuf::from("/dev/vda5"),
            esp_linux_dir: PathBuf::from("/boot/efi/EFI/Linux"),
        }
    }
}

/// OTA verifier and target-path configuration attached to `PisasuState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OtaConfig {
    /// Optional path to JSON [`OtaTrustAnchors`] keyring.
    pub trust_anchors_path: Option<PathBuf>,
    /// Partition and ESP targets for Slot A and Slot B.
    pub slot_targets: OtaSlotTargets,
    /// Mandatory directory confinement root for `file://` OTA manifests and artifacts.
    pub allowed_file_root: Option<PathBuf>,
}

/// Builds the domain-separated byte sequence covered by the Ed25519 OTA manifest signature.
pub fn canonical_ota_signing_message(manifest: &OtaTargetManifest) -> Result<Vec<u8>, StateError> {
    let encoded = serde_json::to_vec(manifest).map_err(|e| StateError::Io(e.to_string()))?;
    let mut msg = Vec::with_capacity(OTA_MANIFEST_DOMAIN.len().saturating_add(encoded.len()));
    msg.extend_from_slice(OTA_MANIFEST_DOMAIN);
    msg.extend_from_slice(&encoded);
    Ok(msg)
}

/// Loads [`OtaTrustAnchors`] from `path` with `O_NOFOLLOW | O_NONBLOCK` and bounded JSON reading.
pub fn load_ota_trust_anchors(path: &Path) -> Result<OtaTrustAnchors, StateError> {
    let raw = read_regular_bounded(path, 65_536)?;
    serde_json::from_slice(&raw)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OTA trust anchors: {e}")))
}

/// Verifies schema version, Ed25519 signature, fail-closed expiration + clock floor,
/// monotonic `security_epoch`, and exact `verity_root_hash` pin.
pub fn verify_signed_ota_manifest(
    signed: &SignedOtaManifest,
    anchors: &OtaTrustAnchors,
    expected_verity_root_hash: &str,
    now_unix_ms: u64,
    min_security_epoch: u64,
) -> Result<(), StateError> {
    if signed.manifest.schema_version != OTA_MANIFEST_SCHEMA_VERSION {
        return Err(StateError::PreconditionFailed(format!(
            "unsupported OTA manifest schema version {}",
            signed.manifest.schema_version
        )));
    }
    if signed.manifest.target_version.trim().is_empty() {
        return Err(StateError::InvalidIdentifier(
            "OTA manifest target_version must not be empty".to_owned(),
        ));
    }
    validate_verity_hash(expected_verity_root_hash)?;
    validate_verity_hash(&signed.manifest.verity_root_hash)?;
    if !signed
        .manifest
        .verity_root_hash
        .eq_ignore_ascii_case(expected_verity_root_hash)
    {
        return Err(StateError::InvalidDigest(
            "OTA manifest verity_root_hash does not match requested hash".to_owned(),
        ));
    }
    for digest_hex in [
        &signed.manifest.rootfs_sha256,
        &signed.manifest.verity_sha256,
        &signed.manifest.uki_sha256,
    ] {
        validate_verity_hash(strip_sha256_prefix(digest_hex))?;
    }

    let pub_b64 = anchors.signers.get(&signed.key_id).ok_or_else(|| {
        StateError::PreconditionFailed(format!("unknown OTA signer key_id '{}'", signed.key_id))
    })?;
    let pub_bytes = Zeroizing::new(
        STANDARD
            .decode(pub_b64.trim())
            .map_err(|e| StateError::PreconditionFailed(format!("invalid OTA signer key: {e}")))?,
    );
    if pub_bytes.len() != 32 {
        return Err(StateError::PreconditionFailed(
            "OTA Ed25519 signer public key must be 32 bytes".to_owned(),
        ));
    }
    let sig_bytes = STANDARD
        .decode(signed.signature_b64.trim())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OTA signature b64: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(StateError::PreconditionFailed(
            "OTA Ed25519 signature must be 64 bytes".to_owned(),
        ));
    }

    let msg = canonical_ota_signing_message(&signed.manifest)?;
    UnparsedPublicKey::new(&ED25519, pub_bytes.as_slice())
        .verify(&msg, &sig_bytes)
        .map_err(|_| {
            StateError::PreconditionFailed("OTA manifest Ed25519 signature invalid".to_owned())
        })?;

    if now_unix_ms < MIN_VALID_OTA_UNIX_MS {
        return Err(StateError::PreconditionFailed(
            "system clock is before minimum valid OTA epoch (2024-01-01)".to_owned(),
        ));
    }
    if signed.manifest.expires_unix_ms == 0 {
        return Err(StateError::PreconditionFailed(
            "OTA manifest expires_unix_ms must be non-zero (fail-closed)".to_owned(),
        ));
    }
    if now_unix_ms > signed.manifest.expires_unix_ms {
        return Err(StateError::PreconditionFailed(format!(
            "OTA manifest expired at {}",
            signed.manifest.expires_unix_ms
        )));
    }
    if signed.manifest.security_epoch == 0 {
        return Err(StateError::PreconditionFailed(
            "OTA manifest security_epoch must be >= 1".to_owned(),
        ));
    }
    if signed.manifest.security_epoch < min_security_epoch {
        return Err(StateError::PreconditionFailed(format!(
            "OTA manifest security_epoch {} regresses below minimum {}",
            signed.manifest.security_epoch, min_security_epoch
        )));
    }
    Ok(())
}

/// Fetches a bounded byte payload from `file://` (confined, `O_NOFOLLOW`) or `http(s)://`.
pub async fn fetch_ota_uri_bytes(
    uri: &str,
    allowed_file_root: Option<&Path>,
    max_bytes: u64,
    client: &OciHttpClient,
) -> Result<Vec<u8>, StateError> {
    if let Some(raw_path) = uri.strip_prefix("file://") {
        let confined = confine_file_uri(raw_path, allowed_file_root)?;
        return tokio::task::spawn_blocking(move || read_regular_bounded(&confined, max_bytes))
            .await
            .map_err(|e| StateError::Io(e.to_string()))?;
    }
    if uri.starts_with("https://") || uri.starts_with("http://") {
        return client.get_url_bounded(uri, max_bytes, &[]).await;
    }
    Err(StateError::InvalidIdentifier(format!(
        "unsupported OTA URI scheme: '{uri}'"
    )))
}

struct StagingArtifactSpec<'a> {
    src_uri: &'a str,
    expected_sha256: &'a str,
    allowed_file_root: Option<&'a Path>,
    staging_dir: &'a Path,
    max_bytes: u64,
}

async fn stage_and_verify_uri_to_file(
    spec: &StagingArtifactSpec<'_>,
    client: &OciHttpClient,
) -> Result<PathBuf, StateError> {
    let want = strip_sha256_prefix(spec.expected_sha256).to_ascii_lowercase();
    validate_verity_hash(&want)?;
    ensure_staging_dir(spec.staging_dir)?;

    let staged_path = spec
        .staging_dir
        .join(format!("ota-{}.tmp", Ulid::generate()));
    if let Some(raw_path) = spec.src_uri.strip_prefix("file://") {
        let confined = confine_file_uri(raw_path, spec.allowed_file_root)?;
        let staged_clone = staged_path.clone();
        let max_bytes = spec.max_bytes;
        let actual = tokio::task::spawn_blocking(move || {
            stream_local_file_and_hash(&confined, &staged_clone, max_bytes)
        })
        .await
        .map_err(|e| StateError::Io(e.to_string()))??;
        if actual != want {
            let _ = fs::remove_file(&staged_path);
            return Err(StateError::InvalidDigest(format!(
                "OTA artifact SHA-256 mismatch for '{}': expected {want}, got {actual}",
                spec.src_uri
            )));
        }
        return Ok(staged_path);
    }

    if spec.src_uri.starts_with("https://") || spec.src_uri.starts_with("http://") {
        let (_bytes_written, actual) = client
            .get_url_to_hashed_file(spec.src_uri, spec.max_bytes, &[], &staged_path)
            .await?;
        if actual != want {
            let _ = fs::remove_file(&staged_path);
            return Err(StateError::InvalidDigest(format!(
                "OTA artifact SHA-256 mismatch for '{}': expected {want}, got {actual}",
                spec.src_uri
            )));
        }
        return Ok(staged_path);
    }

    Err(StateError::InvalidIdentifier(format!(
        "unsupported OTA URI scheme: '{}'",
        spec.src_uri
    )))
}

/// Removes orphaned regular `*.tmp` staging files left by crashed OTA downloads without
/// following symlinks or deleting finalized files.
pub fn sweep_orphan_ota_temps(staging_dir: &Path) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".tmp") {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Stages and SHA-256 verifies all three OTA artifacts (`rootfs`, `verity`, `uki`) into
/// `staging_dir` BEFORE writing any target slot partition or ESP UKI.
pub async fn stage_ota_bundle_to_slot(
    target_slot: i32,
    manifest: &OtaTargetManifest,
    ota_cfg: &OtaConfig,
    staging_dir: &Path,
    client: &OciHttpClient,
) -> Result<PathBuf, StateError> {
    sweep_orphan_ota_temps(staging_dir);
    let _prefix = slot_uki_prefix(target_slot)?;
    let (root_dst, verity_dst) = if target_slot == SlotId::B as i32 {
        (&ota_cfg.slot_targets.root_b, &ota_cfg.slot_targets.verity_b)
    } else {
        (&ota_cfg.slot_targets.root_a, &ota_cfg.slot_targets.verity_a)
    };
    let root_ref = ota_cfg.allowed_file_root.as_deref();

    let staged_root = stage_and_verify_uri_to_file(
        &StagingArtifactSpec {
            src_uri: &manifest.rootfs_uri,
            expected_sha256: &manifest.rootfs_sha256,
            allowed_file_root: root_ref,
            staging_dir,
            max_bytes: MAX_OTA_ARTIFACT_BYTES,
        },
        client,
    )
    .await?;

    let staged_verity = match stage_and_verify_uri_to_file(
        &StagingArtifactSpec {
            src_uri: &manifest.verity_uri,
            expected_sha256: &manifest.verity_sha256,
            allowed_file_root: root_ref,
            staging_dir,
            max_bytes: MAX_OTA_ARTIFACT_BYTES,
        },
        client,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_file(&staged_root);
            return Err(err);
        }
    };

    let staged_uki = match stage_and_verify_uri_to_file(
        &StagingArtifactSpec {
            src_uri: &manifest.uki_uri,
            expected_sha256: &manifest.uki_sha256,
            allowed_file_root: root_ref,
            staging_dir,
            max_bytes: MAX_UKI_BYTES,
        },
        client,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_file(&staged_root);
            let _ = fs::remove_file(&staged_verity);
            return Err(err);
        }
    };

    let root_dst_owned = root_dst.clone();
    let verity_dst_owned = verity_dst.clone();
    let staging_dir_owned = staging_dir.to_path_buf();
    let staged_uki_dst = staged_uki_path(staging_dir, target_slot)?;
    let esp_policy_path = esp_pcr_policy_path_for(&ota_cfg.slot_targets.esp_linux_dir);
    let staged_policy_dst = staged_pcr_policy_path(staging_dir, target_slot)?;
    let policy_entry = manifest.pcr_policy_entry.clone();
    tokio::task::spawn_blocking(move || -> Result<PathBuf, StateError> {
        let commit_res = (|| -> Result<PathBuf, StateError> {
            verify_and_stage_uki_pcr_policy(
                &staged_uki,
                policy_entry.as_ref(),
                &esp_policy_path,
                &staged_policy_dst,
            )?;
            write_verified_file_to_target(&staged_root, &root_dst_owned)?;
            write_verified_file_to_target(&staged_verity, &verity_dst_owned)?;
            // Defer ESP UKI installation to CommitUpdate so StageUpdate never mutates ESP state.
            write_verified_file_to_target(&staged_uki, &staged_uki_dst)?;
            fsync_dir_path(&staging_dir_owned)?;
            Ok(staged_uki_dst)
        })();
        let _ = fs::remove_file(&staged_root);
        let _ = fs::remove_file(&staged_verity);
        let _ = fs::remove_file(&staged_uki);
        commit_res
    })
    .await
    .map_err(|e| StateError::Io(e.to_string()))?
}

/// Persisted backup entry for a regular-file UKI moved out of `esp_linux_dir`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EspUkiBackupFile {
    /// Original filename inside `esp_linux_dir`.
    pub original_name: String,
    /// Absolute backup file path in the daemon-controlled backup directory.
    pub backup_path: String,
}

/// Journaled ESP UKI installation record captured by `CommitUpdate` for rollback/recovery.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EspInstallRecord {
    /// Target `SlotId` (`1` = A, `2` = B).
    pub slot: i32,
    /// Filename written into `esp_linux_dir` (`ibitus-slot-{a|b}+3.efi`).
    pub installed_name: String,
    /// Prior UKI files backed up before installation.
    pub backups: Vec<EspUkiBackupFile>,
    /// Optional backup path for `/boot/efi/EFI/ibitus/pcr-policy.json` before OTA merge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_policy_backup: Option<String>,
}

/// Journaled promotion record returned by `confirm_slot_uki_healthy_with_transition`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConfirmedUkiTransition {
    /// Confirmed `SlotId` (`1` = A, `2` = B).
    pub slot: i32,
    /// Original counting filename (`ibitus-slot-{a|b}+<left>(-<done>)?.efi`).
    pub original_name: String,
    /// Promoted confirmed filename (`ibitus-slot-{a|b}.efi`).
    pub confirmed_name: String,
}

/// Returns the staging directory path holding a verified UKI between `StageUpdate` and
/// `CommitUpdate`.
pub fn staged_uki_path(staging_dir: &Path, slot: i32) -> Result<PathBuf, StateError> {
    let prefix = slot_uki_prefix(slot)?;
    Ok(staging_dir.join(format!("staged-{prefix}.efi")))
}

/// Derives `<esp>/EFI/ibitus/pcr-policy.json` alongside `<esp>/EFI/Linux`.
#[must_use]
pub fn esp_pcr_policy_path_for(esp_linux_dir: &Path) -> PathBuf {
    esp_linux_dir
        .parent()
        .unwrap_or(esp_linux_dir)
        .join("ibitus/pcr-policy.json")
}

/// Returns the staging path holding a verified `PcrPolicyBundleEntry` JSON for `slot`.
pub fn staged_pcr_policy_path(staging_dir: &Path, slot: i32) -> Result<PathBuf, StateError> {
    let prefix = slot_uki_prefix(slot)?;
    Ok(staging_dir.join(format!("staged-{prefix}-pcr-policy.json")))
}

fn verify_and_stage_uki_pcr_policy(
    uki_path: &Path,
    entry_opt: Option<&ibitus_tpm2_wire::PcrPolicyBundleEntry>,
    esp_policy_path: &Path,
    staged_policy_dst: &Path,
) -> Result<(), StateError> {
    let esp_policy_exists = fs::symlink_metadata(esp_policy_path).is_ok();
    match entry_opt {
        Some(entry) => {
            if entry.authorized_pcrs != [11u8] {
                return Err(StateError::PreconditionFailed(format!(
                    "OTA pcr_policy_entry authorized_pcrs {:?} must equal [11]",
                    entry.authorized_pcrs
                )));
            }
            let uki_bytes = read_regular_bounded(uki_path, MAX_UKI_BYTES)?;
            let actual_pcr11 = ibitus_tpm2_wire::calculate_uki_pcr11_from_pe(&uki_bytes)
                .map_err(|e| StateError::PreconditionFailed(format!("UKI PCR 11 error: {e}")))?;
            let actual_digest = sha256_hex_lower(&actual_pcr11);
            if !entry.pcr_digest_hex.eq_ignore_ascii_case(&actual_digest) {
                return Err(StateError::PreconditionFailed(
                    "OTA pcr_policy_entry pcr_digest_hex does not match staged UKI PCR 11"
                        .to_owned(),
                ));
            }
            let digest_arr: [u8; 32] =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &actual_pcr11)
                    .as_ref()
                    .try_into()
                    .map_err(|_| {
                        StateError::PreconditionFailed("PCR 11 digest length".to_owned())
                    })?;
            let expected_approved =
                ibitus_tpm2_wire::compute_policy_pcr_digest(&[11u8], &digest_arr)
                    .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
            let expected_approved_hex = expected_approved
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            if !entry
                .approved_policy_hex
                .eq_ignore_ascii_case(&expected_approved_hex)
            {
                return Err(StateError::PreconditionFailed(
                    "OTA pcr_policy_entry approved_policy_hex mismatch".to_owned(),
                ));
            }
            if esp_policy_exists {
                let bundle = ibitus_tpm2_wire::PcrPolicyBundle::load_from_path(esp_policy_path)
                    .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
                let (px, py) = bundle
                    .public_coords()
                    .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
                ibitus_tpm2_wire::verify_pcr_policy_entry_signature(&px, &py, entry)
                    .map_err(|e| StateError::PreconditionFailed(format!("PCR policy sig: {e}")))?;
            }
            let mut encoded =
                serde_json::to_vec_pretty(entry).map_err(|e| StateError::Io(e.to_string()))?;
            encoded.push(b'\n');
            atomic_write_bytes(staged_policy_dst, &encoded)?;
            Ok(())
        }
        None => {
            let _ = fs::remove_file(staged_policy_dst);
            if esp_policy_exists {
                let uki_bytes = read_regular_bounded(uki_path, MAX_UKI_BYTES)?;
                let actual_pcr11 = ibitus_tpm2_wire::calculate_uki_pcr11_from_pe(&uki_bytes)
                    .map_err(|e| {
                        StateError::PreconditionFailed(format!("UKI PCR 11 error: {e}"))
                    })?;
                let digest_arr: [u8; 32] =
                    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &actual_pcr11)
                        .as_ref()
                        .try_into()
                        .map_err(|_| {
                            StateError::PreconditionFailed("PCR 11 digest length".to_owned())
                        })?;
                let bundle = ibitus_tpm2_wire::PcrPolicyBundle::load_from_path(esp_policy_path)
                    .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
                let pref = bundle
                    .policy_ref()
                    .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
                bundle
                    .select_matching_entry(&[11u8], &digest_arr, &pref)
                    .map_err(|_| {
                        StateError::PreconditionFailed(
                            "OTA UKI PCR 11 is not authorized in ESP pcr-policy.json and manifest omitted pcr_policy_entry".to_owned(),
                        )
                    })?;
            }
            Ok(())
        }
    }
}

/// Backs up `<esp>/EFI/ibitus/pcr-policy.json`, merges the staged verified entry idempotently
/// (preserving previous slot entries for rollback), and returns the backup file path if modified.
pub fn merge_staged_pcr_policy_into_esp(
    esp_linux_dir: &Path,
    staged_entry_path: &Path,
    backup_dir: &Path,
) -> Result<Option<String>, StateError> {
    let esp_policy_path = esp_pcr_policy_path_for(esp_linux_dir);
    if !staged_entry_path.exists() || !esp_policy_path.exists() {
        return Ok(None);
    }
    let mut bundle = ibitus_tpm2_wire::PcrPolicyBundle::load_from_path(&esp_policy_path)
        .map_err(|e| StateError::PreconditionFailed(e.to_string()))?;
    let raw_entry = read_regular_bounded(
        staged_entry_path,
        u64::try_from(ibitus_tpm2_wire::MAX_PCR_POLICY_JSON_BYTES).unwrap_or(262_144),
    )?;
    let entry: ibitus_tpm2_wire::PcrPolicyBundleEntry = serde_json::from_slice(&raw_entry)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid staged PCR entry: {e}")))?;
    ensure_staging_dir(backup_dir)?;
    let backup_path = backup_dir.join(format!("{}-pcr-policy.json.bak", Ulid::generate()));
    copy_file_atomic_to_regular(&esp_policy_path, &backup_path)?;
    if let Err(err) = bundle.merge_entry(entry) {
        let _ = fs::remove_file(&backup_path);
        return Err(StateError::PreconditionFailed(err.to_string()));
    }
    let mut encoded =
        serde_json::to_vec_pretty(&bundle).map_err(|e| StateError::Io(e.to_string()))?;
    encoded.push(b'\n');
    atomic_write_bytes(&esp_policy_path, &encoded)?;
    if let Some(parent) = esp_policy_path.parent() {
        fsync_dir_path(parent)?;
    }
    Ok(Some(backup_path.display().to_string()))
}

/// Returns `true` when `esp_linux_dir` contains at least one regular-file UKI for `slot`.
#[must_use]
pub fn slot_has_uki_in_esp(esp_linux_dir: &Path, slot: i32) -> bool {
    let Ok(prefix) = slot_uki_prefix(slot) else {
        return false;
    };
    let exact = format!("{prefix}.efi");
    let plus = format!("{prefix}+");
    let Ok(entries) = fs::read_dir(esp_linux_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return false;
        };
        if name == exact || (name.starts_with(&plus) && name.ends_with(".efi")) {
            fs::symlink_metadata(entry.path())
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        } else {
            false
        }
    })
}

fn backup_slot_ukis(
    esp_linux_dir: &Path,
    prefix: &str,
    backup_dir: &Path,
) -> Result<Vec<EspUkiBackupFile>, StateError> {
    let mut backups = Vec::new();
    match fs::symlink_metadata(esp_linux_dir) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(StateError::InvalidIdentifier(format!(
                "ESP directory '{}' must be a real directory",
                esp_linux_dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(backups),
        Err(err) => return Err(StateError::Io(err.to_string())),
    }
    let exact = format!("{prefix}.efi");
    let plus = format!("{prefix}+");
    let mut matching = Vec::new();
    for entry_res in fs::read_dir(esp_linux_dir).map_err(|e| StateError::Io(e.to_string()))? {
        let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == exact || (name.starts_with(&plus) && name.ends_with(".efi")) {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map_err(|e| StateError::Io(e.to_string()))?
                .file_type()
                .is_file()
            {
                matching.push((name.to_owned(), p));
            }
        }
    }
    matching.sort();
    if matching.is_empty() {
        return Ok(backups);
    }
    ensure_staging_dir(backup_dir)?;
    for (name, path) in matching {
        let dst = backup_dir.join(format!("{}-{name}.bak", Ulid::generate()));
        copy_file_atomic_to_regular(&path, &dst)?;
        backups.push(EspUkiBackupFile {
            original_name: name,
            backup_path: dst.display().to_string(),
        });
    }
    Ok(backups)
}

/// Backs up any existing regular-file UKIs for `slot` and installs `staged_uki` into
/// `esp_linux_dir` as `ibitus-slot-{a|b}+3.efi`.
pub fn install_staged_uki_to_esp(
    esp_linux_dir: &Path,
    staged_uki: &Path,
    slot: i32,
    backup_dir: &Path,
) -> Result<EspInstallRecord, StateError> {
    let prefix = slot_uki_prefix(slot)?;
    let backups = backup_slot_ukis(esp_linux_dir, prefix, backup_dir)?;
    let install_res =
        stage_uki_from_file_with_boot_tries(esp_linux_dir, slot, staged_uki, DEFAULT_BOOT_TRIES);
    let installed = match install_res {
        Ok(p) => p,
        Err(err) => {
            for b in &backups {
                let _ = fs::remove_file(&b.backup_path);
            }
            return Err(err);
        }
    };
    let installed_name = installed
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    Ok(EspInstallRecord {
        slot,
        installed_name,
        backups,
        pcr_policy_backup: None,
    })
}

/// Removes all regular-file UKIs for `slot` from `esp_linux_dir`, saving backups into `backup_dir`.
pub fn remove_slot_ukis_with_backup(
    esp_linux_dir: &Path,
    slot: i32,
    backup_dir: &Path,
) -> Result<Vec<EspUkiBackupFile>, StateError> {
    let prefix = slot_uki_prefix(slot)?;
    let backups = backup_slot_ukis(esp_linux_dir, prefix, backup_dir)?;
    if backups.is_empty() {
        return Ok(backups);
    }
    for b in &backups {
        let p = esp_linux_dir.join(&b.original_name);
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(StateError::Io(err.to_string())),
        }
    }
    fsync_dir_path(esp_linux_dir)?;
    Ok(backups)
}

/// Restores `esp_linux_dir` back to the state captured before `install_staged_uki_to_esp`
/// (removing current UKIs for `record.slot` and restoring every backed-up file).
pub fn restore_esp_uki_from_record(
    esp_linux_dir: &Path,
    record: &EspInstallRecord,
) -> Result<(), StateError> {
    let prefix = slot_uki_prefix(record.slot)?;
    if esp_linux_dir.exists() {
        let keep_none = esp_linux_dir.join(".never-match");
        remove_other_slot_ukis(esp_linux_dir, prefix, &keep_none)?;
    }
    for b in &record.backups {
        if b.original_name.contains('/') || b.original_name.contains("..") {
            return Err(StateError::InvalidIdentifier(b.original_name.clone()));
        }
        let backup_src = Path::new(&b.backup_path);
        if backup_src.is_file() {
            ensure_non_symlink_dir(esp_linux_dir)?;
            let target = esp_linux_dir.join(&b.original_name);
            copy_file_atomic_to_regular(backup_src, &target)?;
        }
    }
    if esp_linux_dir.exists() {
        fsync_dir_path(esp_linux_dir)?;
    }
    for b in &record.backups {
        let _ = fs::remove_file(&b.backup_path);
    }
    if let Some(ref bak) = record.pcr_policy_backup {
        let bak_path = Path::new(bak);
        if bak_path.is_file() {
            let esp_policy_path = esp_pcr_policy_path_for(esp_linux_dir);
            if let Some(parent) = esp_policy_path.parent() {
                ensure_non_symlink_dir(parent)?;
                copy_file_atomic_to_regular(bak_path, &esp_policy_path)?;
                fsync_dir_path(parent)?;
            }
        }
        let _ = fs::remove_file(bak_path);
    }
    Ok(())
}

/// Restores a list of backed-up UKI files into `esp_linux_dir` and deletes the backups.
pub fn restore_esp_uki_backups(
    esp_linux_dir: &Path,
    backups: &[EspUkiBackupFile],
) -> Result<(), StateError> {
    if backups.is_empty() {
        return Ok(());
    }
    ensure_non_symlink_dir(esp_linux_dir)?;
    for b in backups {
        if b.original_name.contains('/') || b.original_name.contains("..") {
            return Err(StateError::InvalidIdentifier(b.original_name.clone()));
        }
        let src = Path::new(&b.backup_path);
        if src.is_file() {
            copy_file_atomic_to_regular(src, &esp_linux_dir.join(&b.original_name))?;
        }
    }
    fsync_dir_path(esp_linux_dir)?;
    for b in backups {
        let _ = fs::remove_file(&b.backup_path);
    }
    Ok(())
}

/// Atomically writes `ibitus-slot-{a|b}+{tries}.efi` FIRST, then removes prior boot-count
/// variants for `slot` and `fsync`s the ESP directory.
pub fn stage_uki_with_boot_tries(
    esp_linux_dir: &Path,
    slot: i32,
    uki_bytes: &[u8],
    tries: u32,
) -> Result<PathBuf, StateError> {
    if tries == 0 || tries > 10 {
        return Err(StateError::InvalidIdentifier(format!(
            "boot tries must be in 1..=10, got {tries}"
        )));
    }
    let prefix = slot_uki_prefix(slot)?;
    ensure_non_symlink_dir(esp_linux_dir)?;
    let target = esp_linux_dir.join(format!("{prefix}+{tries}.efi"));
    atomic_write_bytes(&target, uki_bytes)?;
    remove_other_slot_ukis(esp_linux_dir, prefix, &target)?;
    fsync_dir_path(esp_linux_dir)?;
    Ok(target)
}

fn stage_uki_from_file_with_boot_tries(
    esp_linux_dir: &Path,
    slot: i32,
    staged_uki: &Path,
    tries: u32,
) -> Result<PathBuf, StateError> {
    if tries == 0 || tries > 10 {
        return Err(StateError::InvalidIdentifier(format!(
            "boot tries must be in 1..=10, got {tries}"
        )));
    }
    let prefix = slot_uki_prefix(slot)?;
    ensure_non_symlink_dir(esp_linux_dir)?;
    let target = esp_linux_dir.join(format!("{prefix}+{tries}.efi"));
    write_verified_file_to_target(staged_uki, &target)?;
    remove_other_slot_ukis(esp_linux_dir, prefix, &target)?;
    fsync_dir_path(esp_linux_dir)?;
    Ok(target)
}

/// Promotes regular-file `ibitus-slot-{a|b}+<left>(-<done>)?.efi` to confirmed `ibitus-slot-{a|b}.efi`,
/// removes stale duplicate counting variants, and `fsync`s `esp_linux_dir`.
pub fn confirm_slot_uki_healthy(
    esp_linux_dir: &Path,
    slot: i32,
) -> Result<Option<PathBuf>, StateError> {
    Ok(
        confirm_slot_uki_healthy_with_transition(esp_linux_dir, slot)?
            .map(|t| esp_linux_dir.join(t.confirmed_name)),
    )
}

/// Promotes a counting UKI for `slot` to `ibitus-slot-{a|b}.efi`, returning the transition record
/// so saga compensation or crash recovery can revert the rename if metadata commit fails.
pub fn confirm_slot_uki_healthy_with_transition(
    esp_linux_dir: &Path,
    slot: i32,
) -> Result<Option<ConfirmedUkiTransition>, StateError> {
    let prefix = slot_uki_prefix(slot)?;
    match fs::symlink_metadata(esp_linux_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(StateError::InvalidIdentifier(format!(
                    "ESP directory '{}' must be a real directory",
                    esp_linux_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(StateError::Io(err.to_string())),
    }
    let candidate_prefix = format!("{prefix}+");
    let mut candidates = Vec::new();
    for entry_res in fs::read_dir(esp_linux_dir).map_err(|e| StateError::Io(e.to_string()))? {
        let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !(name.starts_with(&candidate_prefix) && name.ends_with(".efi")) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| StateError::Io(e.to_string()))?;
        if meta.file_type().is_file() {
            let priority = parse_counting_uki_name(prefix, name)
                .map(|(left, done)| (left, std::cmp::Reverse(done)));
            candidates.push((priority, name.to_owned(), path));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let Some((_prio, original_name, chosen)) = candidates.pop() else {
        return Ok(None);
    };
    let confirmed_name = format!("{prefix}.efi");
    let confirmed = esp_linux_dir.join(&confirmed_name);
    if let Ok(meta) = fs::symlink_metadata(&confirmed)
        && !meta.file_type().is_file()
    {
        return Err(StateError::InvalidIdentifier(format!(
            "refusing to overwrite non-regular UKI '{}'",
            confirmed.display()
        )));
    }
    fs::rename(&chosen, &confirmed).map_err(|e| StateError::Io(e.to_string()))?;
    for (_prio, _name, stale) in candidates {
        fs::remove_file(stale).map_err(|e| StateError::Io(e.to_string()))?;
    }
    fsync_dir_path(esp_linux_dir)?;
    Ok(Some(ConfirmedUkiTransition {
        slot,
        original_name,
        confirmed_name,
    }))
}

/// Reverts a previously promoted UKI back to its original boot-counting filename.
pub fn revert_confirmed_slot_uki(
    esp_linux_dir: &Path,
    transition: &ConfirmedUkiTransition,
) -> Result<(), StateError> {
    if transition.original_name.contains('/')
        || transition.original_name.contains("..")
        || transition.confirmed_name.contains('/')
        || transition.confirmed_name.contains("..")
    {
        return Err(StateError::InvalidIdentifier(
            transition.confirmed_name.clone(),
        ));
    }
    let confirmed = esp_linux_dir.join(&transition.confirmed_name);
    let original = esp_linux_dir.join(&transition.original_name);
    if let Ok(meta) = fs::symlink_metadata(&confirmed)
        && meta.file_type().is_file()
    {
        fs::rename(&confirmed, &original).map_err(|e| StateError::Io(e.to_string()))?;
        fsync_dir_path(esp_linux_dir)?;
    }
    Ok(())
}

fn parse_counting_uki_name(prefix: &str, name: &str) -> Option<(u32, u32)> {
    let rest = name
        .strip_prefix(prefix)?
        .strip_prefix('+')?
        .strip_suffix(".efi")?;
    let parse_digits = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    if let Some((left_s, done_s)) = rest.split_once('-') {
        Some((parse_digits(left_s)?, parse_digits(done_s)?))
    } else {
        Some((parse_digits(rest)?, 0))
    }
}

/// Parses `systemd-boot` UKI filenames returning `(tries_left, tries_done)` for `slot`.
///
/// Rejects symlinked `esp_linux_dir`, skips non-regular files and symlinks, and selects
/// deterministically by highest `tries_left`, fewest `tries_done`, then lexicographic name.
#[must_use]
pub fn inspect_esp_boot_attempts(esp_linux_dir: &Path, slot: i32) -> Option<(u32, u32)> {
    let prefix = slot_uki_prefix(slot).ok()?;
    let dir_meta = fs::symlink_metadata(esp_linux_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return None;
    }
    let confirmed_name = format!("{prefix}.efi");
    let mut saw_confirmed = false;
    let mut best: Option<(u32, u32, String)> = None;
    for entry in fs::read_dir(esp_linux_dir).ok()?.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if name == confirmed_name {
            saw_confirmed = true;
            continue;
        }
        if let Some((left, done)) = parse_counting_uki_name(prefix, name) {
            let candidate = (left, done, name.to_owned());
            let replace = match &best {
                None => true,
                Some(cur) => (candidate.0, std::cmp::Reverse(candidate.1), &candidate.2)
                    .cmp(&(cur.0, std::cmp::Reverse(cur.1), &cur.2))
                    .is_gt(),
            };
            if replace {
                best = Some(candidate);
            }
        }
    }
    best.map(|(left, done, _)| (left, done))
        .or_else(|| saw_confirmed.then_some((DEFAULT_BOOT_TRIES, 0)))
}

fn slot_uki_prefix(slot: i32) -> Result<&'static str, StateError> {
    if slot == SlotId::A as i32 {
        Ok("ibitus-slot-a")
    } else if slot == SlotId::B as i32 {
        Ok("ibitus-slot-b")
    } else {
        Err(StateError::InvalidIdentifier(format!(
            "invalid SlotId {slot} (expected SlotId::A or SlotId::B)"
        )))
    }
}

fn remove_other_slot_ukis(dir: &Path, prefix: &str, keep_path: &Path) -> Result<(), StateError> {
    let exact = format!("{prefix}.efi");
    let plus = format!("{prefix}+");
    let keep_name = keep_path.file_name();
    for entry_res in fs::read_dir(dir).map_err(|e| StateError::Io(e.to_string()))? {
        let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
        let fname = entry.file_name();
        if Some(fname.as_os_str()) == keep_name {
            continue;
        }
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == exact || (name.starts_with(&plus) && name.ends_with(".efi")) {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map_err(|e| StateError::Io(e.to_string()))?
                .file_type()
                .is_file()
            {
                fs::remove_file(p).map_err(|e| StateError::Io(e.to_string()))?;
            }
        }
    }
    Ok(())
}

fn ensure_staging_dir(dir: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(StateError::InvalidIdentifier(format!(
                    "OTA staging dir '{}' must be a real directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut b = DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir).map_err(|e| StateError::Io(e.to_string()))
        }
        Err(err) => Err(StateError::Io(err.to_string())),
    }
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(StateError::InvalidIdentifier(format!(
                    "OTA target dir '{}' must be a real directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| StateError::Io(e.to_string()))
        }
        Err(err) => Err(StateError::Io(err.to_string())),
    }
}

fn fsync_dir_path(dir: &Path) -> Result<(), StateError> {
    let dir_fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    fsync(&dir_fd)
        .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))
}

fn stream_local_file_and_hash(
    src_path: &Path,
    dst_tmp: &Path,
    max_bytes: u64,
) -> Result<String, StateError> {
    let src_fd = open(
        src_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let st = fstat(&src_fd)
        .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(StateError::InvalidIdentifier(format!(
            "OTA source '{}' must be a regular file",
            src_path.display()
        )));
    }
    if st.st_size > 0 && u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_bytes {
        return Err(StateError::PreconditionFailed(format!(
            "OTA source '{}' exceeds {max_bytes} byte limit",
            src_path.display()
        )));
    }
    let dst_fd = open(
        dst_tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;

    let copy_res = (|| -> Result<String, StateError> {
        let mut src = File::from(src_fd);
        let mut dst = File::from(dst_fd);
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut buf = [0u8; 65_536];
        let mut total = 0u64;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| StateError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(n).unwrap_or(0));
            if total > max_bytes {
                return Err(StateError::PreconditionFailed(format!(
                    "OTA source '{}' exceeded {max_bytes} byte limit",
                    src_path.display()
                )));
            }
            if let Some(s) = buf.get(..n) {
                ctx.update(s);
                dst.write_all(s)
                    .map_err(|e| StateError::Io(e.to_string()))?;
            }
        }
        dst.sync_all().map_err(|e| StateError::Io(e.to_string()))?;
        let sum = ctx.finish();
        let mut hex = String::with_capacity(64);
        for b in sum.as_ref() {
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    })();
    if copy_res.is_err() {
        let _ = fs::remove_file(dst_tmp);
    }
    copy_res
}

fn write_verified_file_to_target(staged_src: &Path, dst: &Path) -> Result<(), StateError> {
    match open(
        dst,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(|e| {
                StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::BlockDevice => {
                    let mut src =
                        File::open(staged_src).map_err(|e| StateError::Io(e.to_string()))?;
                    let mut out = File::from(fd);
                    io::copy(&mut src, &mut out).map_err(|e| StateError::Io(e.to_string()))?;
                    out.sync_all().map_err(|e| StateError::Io(e.to_string()))
                }
                FileType::RegularFile => {
                    drop(fd);
                    copy_file_atomic_to_regular(staged_src, dst)
                }
                _ => Err(StateError::InvalidIdentifier(format!(
                    "refusing to write OTA artifact to special target '{}'",
                    dst.display()
                ))),
            }
        }
        Err(rustix::io::Errno::NOENT) => copy_file_atomic_to_regular(staged_src, dst),
        Err(err) => Err(StateError::InvalidIdentifier(format!(
            "refusing OTA target '{}': {}",
            dst.display(),
            io::Error::from_raw_os_error(err.raw_os_error())
        ))),
    }
}

fn copy_file_atomic_to_regular(staged_src: &Path, dst: &Path) -> Result<(), StateError> {
    let parent = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_non_symlink_dir(parent)?;
    let tmp = {
        let mut raw = dst.as_os_str().to_os_string();
        raw.push(format!(".{}.{}.tmp", std::process::id(), Ulid::generate()));
        PathBuf::from(raw)
    };
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let res = (|| -> Result<(), StateError> {
        let mut src = File::open(staged_src).map_err(|e| StateError::Io(e.to_string()))?;
        let mut out = File::from(fd);
        io::copy(&mut src, &mut out).map_err(|e| StateError::Io(e.to_string()))?;
        out.sync_all().map_err(|e| StateError::Io(e.to_string()))?;
        drop(out);
        fs::rename(&tmp, dst).map_err(|e| StateError::Io(e.to_string()))?;
        fsync_dir_path(parent)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn confine_file_uri(raw_path: &str, allowed_root: Option<&Path>) -> Result<PathBuf, StateError> {
    let root = allowed_root.ok_or_else(|| {
        StateError::PreconditionFailed(
            "OTA file:// URI rejected because allowed_file_root is not configured".to_owned(),
        )
    })?;
    let p = Path::new(raw_path);
    if !p.is_absolute() || raw_path.contains("..") || raw_path.contains('\0') {
        return Err(StateError::InvalidIdentifier(raw_path.to_owned()));
    }
    let Some(parent) = p.parent() else {
        return Err(StateError::InvalidIdentifier(raw_path.to_owned()));
    };
    let canon_parent = fs::canonicalize(parent).map_err(|e| StateError::Io(e.to_string()))?;
    let canon_root = fs::canonicalize(root).map_err(|e| StateError::Io(e.to_string()))?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(StateError::InvalidIdentifier(format!(
            "OTA file URI '{raw_path}' escapes allowed root '{}'",
            canon_root.display()
        )));
    }
    let Some(file_name) = p.file_name() else {
        return Err(StateError::InvalidIdentifier(raw_path.to_owned()));
    };
    Ok(canon_parent.join(file_name))
}

pub(crate) fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, StateError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let st = fstat(&fd)
        .map_err(|e| StateError::Io(io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(StateError::InvalidIdentifier(format!(
            "expected regular file at '{}'",
            path.display()
        )));
    }
    if st.st_size > 0 && u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_bytes {
        return Err(StateError::PreconditionFailed(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| StateError::Io(e.to_string()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(StateError::PreconditionFailed(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(buf)
}

pub(crate) fn strip_sha256_prefix(val: &str) -> &str {
    let trimmed = val.trim();
    trimmed.strip_prefix("sha256:").unwrap_or(trimmed)
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for b in sum.as_ref() {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use tempfile::tempdir;

    use super::*;

    fn test_ota_signer(key_id: &str) -> (Ed25519KeyPair, OtaTrustAnchors) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        signers.insert(key_id.to_owned(), STANDARD.encode(kp.public_key().as_ref()));
        (kp, OtaTrustAnchors { signers })
    }

    fn sign_manifest(
        key_id: &str,
        kp: &Ed25519KeyPair,
        manifest: OtaTargetManifest,
    ) -> SignedOtaManifest {
        let msg = canonical_ota_signing_message(&manifest).unwrap();
        let sig = kp.sign(&msg);
        SignedOtaManifest {
            key_id: key_id.to_owned(),
            signature_b64: STANDARD.encode(sig.as_ref()),
            manifest,
        }
    }

    #[tokio::test]
    async fn verifies_ota_epoch_expiry_confinement_slot_id_and_atomic_uki() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let staging_dir = dir.path().join("staging");
        fs::create_dir_all(&src_dir).unwrap();
        let root_src = src_dir.join("root-b.erofs");
        let verity_src = src_dir.join("verity-b.img");
        let uki_src = src_dir.join("ibitus-slot-b.efi");
        fs::write(&root_src, b"erofs-payload").unwrap();
        fs::write(&verity_src, b"verity-tree").unwrap();
        fs::write(&uki_src, b"uki-binary").unwrap();

        let verity_hash = "b".repeat(64);
        let manifest = OtaTargetManifest {
            schema_version: 1,
            target_version: "0.2.0".to_owned(),
            security_epoch: 5,
            expires_unix_ms: 1_900_000_000_000,
            rootfs_sha256: sha256_hex_lower(b"erofs-payload"),
            verity_sha256: sha256_hex_lower(b"verity-tree"),
            uki_sha256: sha256_hex_lower(b"uki-binary"),
            verity_root_hash: verity_hash.clone(),
            rootfs_uri: format!("file://{}", root_src.display()),
            verity_uri: format!("file://{}", verity_src.display()),
            uki_uri: format!("file://{}", uki_src.display()),
            pcr_policy_entry: None,
        };
        let (kp, anchors) = test_ota_signer("ota-2026");
        let signed = sign_manifest("ota-2026", &kp, manifest.clone());
        verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 1_750_000_000_000, 5).unwrap();

        // Fail closed on wrong verity hash, expiry, pre-2024 clock, zero expiry, and epoch downgrade.
        assert!(
            verify_signed_ota_manifest(&signed, &anchors, &"c".repeat(64), 1_750_000_000_000, 1)
                .is_err()
        );
        assert!(
            verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 2_000_000_000_000, 1)
                .is_err()
        );
        assert!(verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 1_000, 1).is_err());
        assert!(
            verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 1_750_000_000_000, 6)
                .is_err()
        );
        let zero_exp = sign_manifest(
            "ota-2026",
            &kp,
            OtaTargetManifest {
                expires_unix_ms: 0,
                ..manifest.clone()
            },
        );
        assert!(
            verify_signed_ota_manifest(&zero_exp, &anchors, &verity_hash, 1_750_000_000_000, 1)
                .is_err()
        );
        let zero_epoch = sign_manifest(
            "ota-2026",
            &kp,
            OtaTargetManifest {
                security_epoch: 0,
                ..manifest.clone()
            },
        );
        assert!(
            verify_signed_ota_manifest(&zero_epoch, &anchors, &verity_hash, 1_750_000_000_000, 0)
                .is_err()
        );

        // Unconfined file:// URI fails closed.
        assert!(confine_file_uri(&root_src.display().to_string(), None).is_err());
        // Invalid SlotId rejected.
        assert!(slot_uki_prefix(99).is_err());

        let esp_linux = dir.path().join("esp/EFI/Linux");
        let ota_cfg = OtaConfig {
            trust_anchors_path: None,
            slot_targets: OtaSlotTargets {
                root_a: dir.path().join("root-a.img"),
                verity_a: dir.path().join("verity-a.img"),
                root_b: dir.path().join("root-b.img"),
                verity_b: dir.path().join("verity-b.img"),
                esp_linux_dir: esp_linux.clone(),
            },
            allowed_file_root: Some(src_dir),
        };
        let uki_staged = stage_ota_bundle_to_slot(
            SlotId::B as i32,
            &manifest,
            &ota_cfg,
            &staging_dir,
            &OciHttpClient::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            uki_staged,
            staged_uki_path(&staging_dir, SlotId::B as i32).unwrap()
        );
        assert!(
            !esp_linux.join("ibitus-slot-b+3.efi").exists(),
            "stage_ota_bundle_to_slot must not mutate ESP before CommitUpdate"
        );
        let backup_dir = dir.path().join("esp-backup");
        let rec = install_staged_uki_to_esp(&esp_linux, &uki_staged, SlotId::B as i32, &backup_dir)
            .unwrap();
        let esp_uki_path = esp_linux.join(&rec.installed_name);
        assert!(esp_uki_path.ends_with("ibitus-slot-b+3.efi"));
        assert!(esp_uki_path.exists());
        let _ = fs::remove_file(&uki_staged);
        assert_eq!(fs::read_dir(&staging_dir).unwrap().count(), 0);
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((3, 0))
        );
        // Malformed counting filename must be skipped instead of aborting directory scan.
        fs::write(esp_linux.join("ibitus-slot-b+bogus.efi"), b"bad").unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((3, 0))
        );
        let _ = fs::remove_file(esp_linux.join("ibitus-slot-b+bogus.efi"));

        // Bad UKI digest fails BEFORE touching root_b or verity_b.
        fs::write(dir.path().join("root-b.img"), b"old-root").unwrap();
        let bad_uki_manifest = OtaTargetManifest {
            uki_sha256: "f".repeat(64),
            ..manifest
        };
        assert!(
            stage_ota_bundle_to_slot(
                SlotId::B as i32,
                &bad_uki_manifest,
                &ota_cfg,
                &staging_dir,
                &OciHttpClient::default(),
            )
            .await
            .is_err()
        );
        assert_eq!(
            fs::read(dir.path().join("root-b.img")).unwrap(),
            b"old-root"
        );

        // Symlink target refused cleanly without overwriting victim.
        let victim = dir.path().join("victim.bin");
        fs::write(&victim, b"untouched").unwrap();
        let sym_dst = dir.path().join("sym.img");
        std::os::unix::fs::symlink(&victim, &sym_dst).unwrap();
        assert!(write_verified_file_to_target(&root_src, &sym_dst).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");

        // Simulate systemd-boot decrementing +3 -> +0-3, add a symlink impersonator, confirm skips symlink.
        fs::rename(&esp_uki_path, esp_linux.join("ibitus-slot-b+0-3.efi")).unwrap();
        std::os::unix::fs::symlink(&victim, esp_linux.join("ibitus-slot-b+9.efi")).unwrap();
        let transition = confirm_slot_uki_healthy_with_transition(&esp_linux, SlotId::B as i32)
            .unwrap()
            .unwrap();
        let promoted = esp_linux.join(&transition.confirmed_name);
        assert!(promoted.ends_with("ibitus-slot-b.efi"));
        assert_eq!(fs::read(&promoted).unwrap(), b"uki-binary");
        revert_confirmed_slot_uki(&esp_linux, &transition).unwrap();
        assert!(esp_linux.join(&transition.original_name).exists());
        let promoted_again = confirm_slot_uki_healthy(&esp_linux, SlotId::B as i32)
            .unwrap()
            .unwrap();
        assert!(promoted_again.ends_with("ibitus-slot-b.efi"));
        restore_esp_uki_from_record(&esp_linux, &rec).unwrap();
        assert!(!promoted_again.exists());

        // Streaming HTTP(S) OTA stages directly to disk, rejects digest mismatch, and enforces split timeouts.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        let payload = b"streamed-http-ota-payload".to_vec();
        let good_sha = sha256_hex_lower(&payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_payload = payload.clone();
        let srv = tokio::spawn(async move {
            for idx in 0..3u8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf).await;
                if idx == 2 {
                    // Stall past short idle_timeout while sending headers only.
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        srv_payload.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&srv_payload).await;
                }
            }
        });
        let http_uri = format!("http://{addr}/ota.bin");
        let client = OciHttpClient::default().with_timeouts(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(120),
            std::time::Duration::from_secs(5),
        );
        let ok_staged = stage_and_verify_uri_to_file(
            &StagingArtifactSpec {
                src_uri: &http_uri,
                expected_sha256: &good_sha,
                allowed_file_root: None,
                staging_dir: &staging_dir,
                max_bytes: 1024,
            },
            &client,
        )
        .await
        .unwrap();
        assert_eq!(fs::read(&ok_staged).unwrap(), payload);
        let _ = fs::remove_file(&ok_staged);

        // Digest mismatch removes staged temp file.
        assert!(
            stage_and_verify_uri_to_file(
                &StagingArtifactSpec {
                    src_uri: &http_uri,
                    expected_sha256: &"0".repeat(64),
                    allowed_file_root: None,
                    staging_dir: &staging_dir,
                    max_bytes: 1024,
                },
                &client,
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read_dir(&staging_dir).unwrap().count(), 0);

        // Stalled body hits idle timeout cleanly and removes temp file.
        let stall_err = stage_and_verify_uri_to_file(
            &StagingArtifactSpec {
                src_uri: &http_uri,
                expected_sha256: &good_sha,
                allowed_file_root: None,
                staging_dir: &staging_dir,
                max_bytes: 1024,
            },
            &client,
        )
        .await
        .unwrap_err();
        assert!(stall_err.to_string().contains("idle timeout"));
        assert_eq!(fs::read_dir(&staging_dir).unwrap().count(), 0);
        srv.abort();
    }

    #[test]
    fn inspect_and_confirm_esp_boot_attempts_select_deterministically_and_skip_symlinks() {
        let dir = tempdir().unwrap();
        let esp_linux = dir.path().join("esp/EFI/Linux");
        fs::create_dir_all(&esp_linux).unwrap();

        let victim = dir.path().join("victim.efi");
        fs::write(&victim, b"victim").unwrap();
        fs::write(esp_linux.join("ibitus-slot-b+0-3.efi"), b"u03").unwrap();
        fs::write(esp_linux.join("ibitus-slot-b+3.efi"), b"u3").unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((3, 0))
        );

        // Numeric priority: +10 beats +3 even though "10" < "3" lexicographically.
        fs::write(esp_linux.join("ibitus-slot-b+10.efi"), b"u10").unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((10, 0))
        );

        // Fewer tries_done wins ties on tries_left.
        fs::remove_file(esp_linux.join("ibitus-slot-b+10.efi")).unwrap();
        fs::write(esp_linux.join("ibitus-slot-b+10-2.efi"), b"u10-2").unwrap();
        fs::write(esp_linux.join("ibitus-slot-b+10-1.efi"), b"u10-1").unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((10, 1))
        );

        // Symlinked counting entry is ignored.
        std::os::unix::fs::symlink(&victim, esp_linux.join("ibitus-slot-b+99.efi")).unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((10, 1))
        );

        // Malformed counting filename is ignored.
        fs::write(esp_linux.join("ibitus-slot-b+bogus.efi"), b"bogus").unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((10, 1))
        );

        // Symlinked esp_linux_dir returns None.
        let esp_link = dir.path().join("esp-link");
        std::os::unix::fs::symlink(&esp_linux, &esp_link).unwrap();
        assert_eq!(inspect_esp_boot_attempts(&esp_link, SlotId::B as i32), None);

        // Confirm promotes highest-priority regular file (+10-1 > +10-2 > +3 > +0-3 > bogus).
        let transition = confirm_slot_uki_healthy_with_transition(&esp_linux, SlotId::B as i32)
            .unwrap()
            .unwrap();
        assert_eq!(transition.original_name, "ibitus-slot-b+10-1.efi");
        assert_eq!(
            fs::read(esp_linux.join("ibitus-slot-b.efi")).unwrap(),
            b"u10-1"
        );
        assert!(!esp_linux.join("ibitus-slot-b+3.efi").exists());
        assert!(!esp_linux.join("ibitus-slot-b+10-2.efi").exists());
        assert!(!esp_linux.join("ibitus-slot-b+bogus.efi").exists());
    }

    fn synthetic_pe(cmdline: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x380];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        for (i, (name, data, ptr)) in [
            (b".linux\0\0", b"kern".as_slice(), 0x200u32),
            (b".cmdline", cmdline, 0x280u32),
        ]
        .into_iter()
        .enumerate()
        {
            let off = 0x80 + 24 + i * 40;
            pe[off..off + 8].copy_from_slice(name);
            let len = u32::try_from(data.len()).unwrap();
            pe[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
            pe[off + 16..off + 20].copy_from_slice(&len.to_le_bytes());
            pe[off + 20..off + 24].copy_from_slice(&ptr.to_le_bytes());
            let p = usize::try_from(ptr).unwrap();
            pe[p..p + data.len()].copy_from_slice(data);
        }
        pe
    }

    #[test]
    fn ota_pcr_policy_verifies_merges_and_reverts_cleanly() {
        let dir = tempdir().unwrap();
        let esp_linux = dir.path().join("esp/EFI/Linux");
        let esp_ibitus = dir.path().join("esp/EFI/ibitus");
        let staging = dir.path().join("staging");
        let backup = dir.path().join("backup");
        fs::create_dir_all(&esp_linux).unwrap();
        fs::create_dir_all(&esp_ibitus).unwrap();
        fs::create_dir_all(&staging).unwrap();

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let wrong_pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let uki_a = synthetic_pe(b"slot=a");
        let uki_b = synthetic_pe(b"slot=b");
        let uki_b_path = dir.path().join("slot-b.efi");
        fs::write(&uki_b_path, &uki_b).unwrap();
        let pcr_a = ibitus_tpm2_wire::calculate_uki_pcr11_from_pe(&uki_a).unwrap();
        let pcr_b = ibitus_tpm2_wire::calculate_uki_pcr11_from_pe(&uki_b).unwrap();

        let (entry_a, px, py) = ibitus_tpm2_wire::sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-a",
            &[11],
            &[(11, pcr_a)],
            ibitus_tpm2_wire::DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let (entry_b, _, _) = ibitus_tpm2_wire::sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-b",
            &[11],
            &[(11, pcr_b)],
            ibitus_tpm2_wire::DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let (entry_b_wrong_key, _, _) = ibitus_tpm2_wire::sign_pcr_policy_entry_ecdsa_p256(
            wrong_pkcs8.as_ref(),
            "slot-b",
            &[11],
            &[(11, pcr_b)],
            ibitus_tpm2_wire::DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let hex32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let esp_pol = esp_pcr_policy_path_for(&esp_linux);
        let init_bundle = ibitus_tpm2_wire::PcrPolicyBundle {
            version: 1,
            key_id: "ota-k1".to_owned(),
            pub_x_hex: hex32(&px),
            pub_y_hex: hex32(&py),
            entries: vec![entry_a],
        };
        fs::write(&esp_pol, serde_json::to_vec(&init_bundle).unwrap()).unwrap();

        let staged_pol = staged_pcr_policy_path(&staging, SlotId::B as i32).unwrap();
        // Missing entry when ESP has pcr-policy.json fails closed.
        assert!(verify_and_stage_uki_pcr_policy(&uki_b_path, None, &esp_pol, &staged_pol).is_err());
        // Mismatched PCR 11 fails closed.
        assert!(
            verify_and_stage_uki_pcr_policy(
                &uki_b_path,
                Some(&init_bundle.entries[0]),
                &esp_pol,
                &staged_pol
            )
            .is_err()
        );
        // Wrong signer key fails closed.
        assert!(
            verify_and_stage_uki_pcr_policy(
                &uki_b_path,
                Some(&entry_b_wrong_key),
                &esp_pol,
                &staged_pol
            )
            .is_err()
        );
        // Valid entry stages, merges preserving Slot A, and reverts on rollback restore.
        verify_and_stage_uki_pcr_policy(&uki_b_path, Some(&entry_b), &esp_pol, &staged_pol)
            .unwrap();
        let bak = merge_staged_pcr_policy_into_esp(&esp_linux, &staged_pol, &backup)
            .unwrap()
            .unwrap();
        let merged = ibitus_tpm2_wire::PcrPolicyBundle::load_from_path(&esp_pol).unwrap();
        assert_eq!(merged.entries.len(), 2);
        let rec = EspInstallRecord {
            slot: SlotId::B as i32,
            installed_name: "ibitus-slot-b+3.efi".to_owned(),
            backups: Vec::new(),
            pcr_policy_backup: Some(bak),
        };
        restore_esp_uki_from_record(&esp_linux, &rec).unwrap();
        let reverted = ibitus_tpm2_wire::PcrPolicyBundle::load_from_path(&esp_pol).unwrap();
        assert_eq!(reverted.entries.len(), 1);
        assert_eq!(reverted.entries[0].label, "slot-a");
    }

    #[test]
    fn sweep_orphan_ota_temps_removes_only_regular_tmp_files() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        let target = dir.path().join("outside.txt");
        fs::write(&target, b"keep-me").unwrap();
        let tmp_file = staging.join("ota-orphan.tmp");
        let kept_file = staging.join("staged-ibitus-slot-b.efi");
        let sym_tmp = staging.join("sym.tmp");
        fs::write(&tmp_file, b"partial").unwrap();
        fs::write(&kept_file, b"verified").unwrap();
        std::os::unix::fs::symlink(&target, &sym_tmp).unwrap();

        sweep_orphan_ota_temps(&staging);
        assert!(!tmp_file.exists());
        assert!(kept_file.exists());
        assert!(sym_tmp.symlink_metadata().is_ok());
        assert!(target.exists());
    }
}
