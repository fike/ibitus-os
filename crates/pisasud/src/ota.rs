// SPDX-License-Identifier: Apache-2.0
//! Signed A/B OTA manifest verification, streaming artifact staging, and `systemd-boot`
//! 3-failure UEFI boot counting for `pisasud` (`#15`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::SlotId;
use rustix::fs::{Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::oci::OciHttpClient;
use crate::state::{StateError, atomic_write_bytes, validate_verity_hash};

/// Domain-separation prefix prepended to canonical JSON before Ed25519 OTA manifest signing.
pub const OTA_MANIFEST_DOMAIN: &[u8] = b"ibitus-ota-manifest-v1\0";
/// Supported signed OTA manifest schema version.
pub const OTA_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Default UEFI boot attempt count staged for a newly committed inactive A/B slot.
pub const DEFAULT_BOOT_TRIES: u32 = 3;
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
    /// Expiration timestamp in Unix epoch milliseconds (`0` disables expiry check).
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
    /// Optional directory confinement root for `file://` OTA manifests and artifacts.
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

/// Loads [`OtaTrustAnchors`] from `path` with `O_NOFOLLOW` and bounded JSON reading.
pub fn load_ota_trust_anchors(path: &Path) -> Result<OtaTrustAnchors, StateError> {
    let raw = read_regular_bounded(path, 65_536)?;
    serde_json::from_slice(&raw)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OTA trust anchors: {e}")))
}

/// Verifies schema version, Ed25519 signature, expiration, and exact `verity_root_hash` pin.
pub fn verify_signed_ota_manifest(
    signed: &SignedOtaManifest,
    anchors: &OtaTrustAnchors,
    expected_verity_root_hash: &str,
    now_unix_ms: u64,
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

    if signed.manifest.expires_unix_ms > 0
        && now_unix_ms > 0
        && now_unix_ms > signed.manifest.expires_unix_ms
    {
        return Err(StateError::PreconditionFailed(format!(
            "OTA manifest expired at {}",
            signed.manifest.expires_unix_ms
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

/// Fetches an OTA artifact, verifies its SHA-256 digest before touching `dst`, and writes
/// atomically (for regular files) or streams+syncs (for block devices).
pub async fn stream_and_verify_to_target(
    src_uri: &str,
    dst: &Path,
    expected_sha256: &str,
    allowed_file_root: Option<&Path>,
    max_bytes: u64,
    client: &OciHttpClient,
) -> Result<u64, StateError> {
    let want = strip_sha256_prefix(expected_sha256).to_ascii_lowercase();
    validate_verity_hash(&want)?;
    let bytes = fetch_ota_uri_bytes(src_uri, allowed_file_root, max_bytes, client).await?;
    let actual = sha256_hex_lower(&bytes);
    if actual != want {
        return Err(StateError::InvalidDigest(format!(
            "OTA artifact SHA-256 mismatch for '{src_uri}': expected {want}, got {actual}"
        )));
    }
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let dst_owned = dst.to_path_buf();
    tokio::task::spawn_blocking(move || write_verified_target(&dst_owned, &bytes))
        .await
        .map_err(|e| StateError::Io(e.to_string()))??;
    Ok(len)
}

/// Stages a verified OTA manifest onto the inactive slot's rootfs/verity targets and writes
/// `ibitus-slot-{a|b}+<tries>.efi` on the ESP.
pub async fn stage_ota_bundle_to_slot(
    target_slot: i32,
    manifest: &OtaTargetManifest,
    ota_cfg: &OtaConfig,
    client: &OciHttpClient,
) -> Result<PathBuf, StateError> {
    let (root_dst, verity_dst) = if target_slot == SlotId::B as i32 {
        (&ota_cfg.slot_targets.root_b, &ota_cfg.slot_targets.verity_b)
    } else {
        (&ota_cfg.slot_targets.root_a, &ota_cfg.slot_targets.verity_a)
    };
    let root_ref = ota_cfg.allowed_file_root.as_deref();

    let _ = stream_and_verify_to_target(
        &manifest.rootfs_uri,
        root_dst,
        &manifest.rootfs_sha256,
        root_ref,
        MAX_OTA_ARTIFACT_BYTES,
        client,
    )
    .await?;
    let _ = stream_and_verify_to_target(
        &manifest.verity_uri,
        verity_dst,
        &manifest.verity_sha256,
        root_ref,
        MAX_OTA_ARTIFACT_BYTES,
        client,
    )
    .await?;
    let uki_bytes = fetch_ota_uri_bytes(&manifest.uki_uri, root_ref, MAX_UKI_BYTES, client).await?;
    let want_uki = strip_sha256_prefix(&manifest.uki_sha256).to_ascii_lowercase();
    let got_uki = sha256_hex_lower(&uki_bytes);
    if got_uki != want_uki {
        return Err(StateError::InvalidDigest(format!(
            "OTA UKI SHA-256 mismatch: expected {want_uki}, got {got_uki}"
        )));
    }
    stage_uki_with_boot_tries(
        &ota_cfg.slot_targets.esp_linux_dir,
        target_slot,
        &uki_bytes,
        DEFAULT_BOOT_TRIES,
    )
}

/// Atomically writes `ibitus-slot-{a|b}+{tries}.efi` and removes prior boot-count variants
/// for `slot`.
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
    fs::create_dir_all(esp_linux_dir).map_err(|e| StateError::Io(e.to_string()))?;
    let prefix = slot_uki_prefix(slot);
    remove_matching_slot_ukis(esp_linux_dir, prefix)?;
    let target = esp_linux_dir.join(format!("{prefix}+{tries}.efi"));
    atomic_write_bytes(&target, uki_bytes)?;
    Ok(target)
}

/// Promotes `ibitus-slot-{a|b}+<left>(-<done>)?.efi` to confirmed `ibitus-slot-{a|b}.efi`.
pub fn confirm_slot_uki_healthy(
    esp_linux_dir: &Path,
    slot: i32,
) -> Result<Option<PathBuf>, StateError> {
    if !esp_linux_dir.exists() {
        return Ok(None);
    }
    let prefix = slot_uki_prefix(slot);
    let candidate_prefix = format!("{prefix}+");
    let entries = fs::read_dir(esp_linux_dir).map_err(|e| StateError::Io(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with(&candidate_prefix) && name.ends_with(".efi") {
            let confirmed = esp_linux_dir.join(format!("{prefix}.efi"));
            fs::rename(entry.path(), &confirmed).map_err(|e| StateError::Io(e.to_string()))?;
            return Ok(Some(confirmed));
        }
    }
    Ok(None)
}

/// Parses `systemd-boot` UKI filenames returning `(tries_left, tries_done)` for `slot`.
#[must_use]
pub fn inspect_esp_boot_attempts(esp_linux_dir: &Path, slot: i32) -> Option<(u32, u32)> {
    let entries = fs::read_dir(esp_linux_dir).ok()?;
    let prefix = slot_uki_prefix(slot);
    let confirmed_name = format!("{prefix}.efi");
    let counting_prefix = format!("{prefix}+");
    let mut saw_confirmed = false;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == confirmed_name {
            saw_confirmed = true;
            continue;
        }
        if let Some(rest) = name
            .strip_prefix(&counting_prefix)
            .and_then(|s| s.strip_suffix(".efi"))
        {
            if let Some((left_s, done_s)) = rest.split_once('-') {
                let left = left_s.parse::<u32>().ok()?;
                let done = done_s.parse::<u32>().ok()?;
                return Some((left, done));
            }
            let left = rest.parse::<u32>().ok()?;
            return Some((left, 0));
        }
    }
    saw_confirmed.then_some((DEFAULT_BOOT_TRIES, 0))
}

fn slot_uki_prefix(slot: i32) -> &'static str {
    if slot == SlotId::B as i32 {
        "ibitus-slot-b"
    } else {
        "ibitus-slot-a"
    }
}

fn remove_matching_slot_ukis(dir: &Path, prefix: &str) -> Result<(), StateError> {
    let exact = format!("{prefix}.efi");
    let plus = format!("{prefix}+");
    for entry_res in fs::read_dir(dir).map_err(|e| StateError::Io(e.to_string()))? {
        let entry = entry_res.map_err(|e| StateError::Io(e.to_string()))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == exact || (name.starts_with(&plus) && name.ends_with(".efi")) {
            fs::remove_file(entry.path()).map_err(|e| StateError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

fn write_verified_target(dst: &Path, bytes: &[u8]) -> Result<(), StateError> {
    match fs::symlink_metadata(dst) {
        Ok(meta) if meta.file_type().is_block_device() => {
            let fd = open(
                dst,
                OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
            let mut f = File::from(fd);
            f.write_all(bytes)
                .and_then(|()| f.sync_all())
                .map_err(|e| StateError::Io(e.to_string()))?;
            Ok(())
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(StateError::InvalidIdentifier(format!(
            "refusing to write OTA artifact through symlink '{}'",
            dst.display()
        ))),
        _ => {
            if let Some(parent) = dst.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| StateError::Io(e.to_string()))?;
            }
            atomic_write_bytes(dst, bytes)
        }
    }
}

fn confine_file_uri(raw_path: &str, allowed_root: Option<&Path>) -> Result<PathBuf, StateError> {
    let p = Path::new(raw_path);
    if !p.is_absolute() || raw_path.contains("..") {
        return Err(StateError::InvalidIdentifier(raw_path.to_owned()));
    }
    let Some(parent) = p.parent() else {
        return Err(StateError::InvalidIdentifier(raw_path.to_owned()));
    };
    let canon_parent = fs::canonicalize(parent).map_err(|e| StateError::Io(e.to_string()))?;
    if let Some(root) = allowed_root {
        let canon_root = fs::canonicalize(root).map_err(|e| StateError::Io(e.to_string()))?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(StateError::InvalidIdentifier(format!(
                "OTA file URI '{raw_path}' escapes allowed root '{}'",
                canon_root.display()
            )));
        }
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
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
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
    async fn verifies_signed_ota_manifest_streams_slot_and_tracks_boot_tries() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("src");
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
            expires_unix_ms: 1_900_000_000_000,
            rootfs_sha256: sha256_hex_lower(b"erofs-payload"),
            verity_sha256: sha256_hex_lower(b"verity-tree"),
            uki_sha256: sha256_hex_lower(b"uki-binary"),
            verity_root_hash: verity_hash.clone(),
            rootfs_uri: format!("file://{}", root_src.display()),
            verity_uri: format!("file://{}", verity_src.display()),
            uki_uri: format!("file://{}", uki_src.display()),
        };
        let (kp, anchors) = test_ota_signer("ota-2026");
        let signed = sign_manifest("ota-2026", &kp, manifest.clone());
        verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 1_750_000_000_000).unwrap();

        // Tamper, wrong verity hash, and expiry fail closed.
        assert!(
            verify_signed_ota_manifest(&signed, &anchors, &"c".repeat(64), 1_750_000_000_000)
                .is_err()
        );
        assert!(
            verify_signed_ota_manifest(&signed, &anchors, &verity_hash, 2_000_000_000_000).is_err()
        );
        let mut tampered = signed;
        tampered.manifest.target_version = "9.9.9".to_owned();
        assert!(
            verify_signed_ota_manifest(&tampered, &anchors, &verity_hash, 1_750_000_000_000)
                .is_err()
        );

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
            &OciHttpClient::default(),
        )
        .await
        .unwrap();
        assert!(uki_staged.ends_with("ibitus-slot-b+3.efi"));
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((3, 0))
        );

        // Simulate systemd-boot decrementing +3 -> +0-3, then confirm healthy promotion.
        fs::rename(&uki_staged, esp_linux.join("ibitus-slot-b+0-3.efi")).unwrap();
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((0, 3))
        );
        let promoted = confirm_slot_uki_healthy(&esp_linux, SlotId::B as i32)
            .unwrap()
            .unwrap();
        assert!(promoted.ends_with("ibitus-slot-b.efi"));
        assert_eq!(
            inspect_esp_boot_attempts(&esp_linux, SlotId::B as i32),
            Some((3, 0))
        );
    }
}
