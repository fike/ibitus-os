// SPDX-License-Identifier: Apache-2.0
//! Signed immutable EROFS `sysext` verification, mounting, and persistence (`#15`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{Mode, OFlags, fstat, open};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ota::OtaTrustAnchors;
use crate::state::{StateError, validate_identifier, validate_verity_hash};

/// Domain-separation prefix signed before `name\0verity_root_hash\0sha256`.
pub const SYSEXT_SIGNING_DOMAIN: &[u8] = b"ibitus-sysext-v1\0";
/// Offset of the Linux EROFS superblock magic inside an EROFS image.
pub const EROFS_SUPER_OFFSET: usize = 1024;
/// Little-endian Linux EROFS superblock magic (`0xE0F5_E1E2`).
pub const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xE2, 0xE1, 0xF5, 0xE0];
/// Maximum `sysext` image size hashed in-process (`256 MiB`).
pub const MAX_SYSEXT_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

/// Persisted `sysext` extension metadata stored in `<state_dir>/pisasu/sysexts.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysextEntry {
    /// Extension identifier (`[a-z0-9_-]`).
    pub name: String,
    /// Optional extension version string.
    #[serde(default)]
    pub version: String,
    /// Verified 64-hex `dm-verity` root hash.
    pub verity_root_hash: String,
    /// Source EROFS image path.
    pub image_path: String,
    /// Read-only mountpoint path.
    pub mount_path: String,
    /// True strictly when Ed25519 signature verification succeeded.
    pub verified: bool,
    /// True while mounted.
    pub mounted: bool,
}

#[derive(Debug, Deserialize)]
struct NamedSysextSignature {
    key_id: String,
    signature_b64: String,
}

/// Abstract read-only EROFS `sysext` mounter enabling deterministic unit/E2E tests.
pub trait SysextMounter: Send + Sync {
    /// Mounts `image_path` read-only (`nosuid,nodev,noexec`) onto `mount_path`.
    fn mount_erofs_ro(&self, image_path: &Path, mount_path: &Path) -> Result<(), StateError>;
    /// Unmounts `mount_path`.
    fn unmount(&self, mount_path: &Path) -> Result<(), StateError>;
}

/// Production Linux `erofs` read-only mounter backed by `rustix::mount`.
#[derive(Debug, Default)]
pub struct LinuxSysextMounter;

impl SysextMounter for LinuxSysextMounter {
    fn mount_erofs_ro(&self, image_path: &Path, mount_path: &Path) -> Result<(), StateError> {
        fs::create_dir_all(mount_path).map_err(|e| StateError::Io(e.to_string()))?;
        let flags =
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        mount(image_path, mount_path, "erofs", flags, None)
            .map_err(|e| StateError::Io(format!("mount erofs sysext: {e}")))
    }

    fn unmount(&self, mount_path: &Path) -> Result<(), StateError> {
        unmount(mount_path, UnmountFlags::empty())
            .map_err(|e| StateError::Io(format!("unmount sysext: {e}")))
    }
}

/// Builds the canonical byte sequence covered by a `sysext` Ed25519 signature.
#[must_use]
pub fn canonical_sysext_signing_message(
    name: &str,
    expected_verity_root_hash: &str,
    image_sha256_bytes: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        SYSEXT_SIGNING_DOMAIN.len()
            + name.len()
            + 2
            + expected_verity_root_hash.len()
            + image_sha256_bytes.len(),
    );
    msg.extend_from_slice(SYSEXT_SIGNING_DOMAIN);
    msg.extend_from_slice(name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(expected_verity_root_hash.to_ascii_lowercase().as_bytes());
    msg.push(0);
    msg.extend_from_slice(image_sha256_bytes);
    msg
}

/// Validates EROFS magic, computes SHA-256 over the `O_NOFOLLOW`-opened regular image file, and
/// verifies the Ed25519 signature against `anchors`. Returns the verified signer key ID.
pub fn verify_sysext_artifact(
    name: &str,
    image_path: &Path,
    expected_verity_root_hash: &str,
    signature: &[u8],
    anchors: &OtaTrustAnchors,
) -> Result<String, StateError> {
    validate_identifier(name)?;
    validate_verity_hash(expected_verity_root_hash)?;
    if signature.is_empty() {
        return Err(StateError::PreconditionFailed(
            "sysext signature is required (unsigned sysext rejected)".to_owned(),
        ));
    }
    if anchors.signers.is_empty() {
        return Err(StateError::PreconditionFailed(
            "no sysext trust anchors configured (fail-closed)".to_owned(),
        ));
    }

    let fd = open(
        image_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let st = fstat(&fd).map_err(|e| {
        StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
    })?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(StateError::InvalidIdentifier(format!(
            "sysext image '{}' must be a regular non-symlink file",
            image_path.display()
        )));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(0);
    if file_len < u64::try_from(EROFS_SUPER_OFFSET + 4).unwrap_or(1028)
        || file_len > MAX_SYSEXT_IMAGE_BYTES
    {
        return Err(StateError::PreconditionFailed(format!(
            "sysext image '{}' size {file_len} outside valid EROFS bounds",
            image_path.display()
        )));
    }

    let mut file = File::from(fd);
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut magic_probe = Vec::with_capacity(EROFS_SUPER_OFFSET + 4);
    Read::by_ref(&mut file)
        .take(u64::try_from(EROFS_SUPER_OFFSET + 4).unwrap_or(1028))
        .read_to_end(&mut magic_probe)
        .map_err(|e| StateError::Io(e.to_string()))?;
    if magic_probe.get(EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4)
        != Some(EROFS_SUPER_MAGIC_LE.as_slice())
    {
        return Err(StateError::PreconditionFailed(
            "sysext image does not contain valid EROFS superblock magic".to_owned(),
        ));
    }
    ctx.update(&magic_probe);

    let mut buf = [0u8; 8_192];
    let mut total = u64::try_from(magic_probe.len()).unwrap_or(0);
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > MAX_SYSEXT_IMAGE_BYTES {
            return Err(StateError::PreconditionFailed(
                "sysext image exceeded size bound while hashing".to_owned(),
            ));
        }
        if let Some(s) = buf.get(..n) {
            ctx.update(s);
        }
    }
    let image_digest = ctx.finish();
    let msg =
        canonical_sysext_signing_message(name, expected_verity_root_hash, image_digest.as_ref());

    if let Ok(named) = serde_json::from_slice::<NamedSysextSignature>(signature) {
        let pub_b64 = anchors.signers.get(&named.key_id).ok_or_else(|| {
            StateError::PreconditionFailed(format!("unknown sysext signer '{}'", named.key_id))
        })?;
        let pub_bytes = decode_ed25519_pub(pub_b64)?;
        let sig_bytes = STANDARD
            .decode(named.signature_b64.trim())
            .map_err(|e| StateError::PreconditionFailed(format!("invalid sysext sig b64: {e}")))?;
        UnparsedPublicKey::new(&ED25519, pub_bytes.as_slice())
            .verify(&msg, &sig_bytes)
            .map_err(|_| StateError::PreconditionFailed("sysext signature invalid".to_owned()))?;
        return Ok(named.key_id);
    }

    if signature.len() == 64 {
        for (key_id, pub_b64) in &anchors.signers {
            if let Ok(pub_bytes) = decode_ed25519_pub(pub_b64)
                && UnparsedPublicKey::new(&ED25519, pub_bytes.as_slice())
                    .verify(&msg, signature)
                    .is_ok()
            {
                return Ok(key_id.clone());
            }
        }
    }

    Err(StateError::PreconditionFailed(
        "sysext Ed25519 signature rejected by trust anchors".to_owned(),
    ))
}

/// Computes the read-only mountpoint path for `name`.
#[must_use]
pub fn sysext_mount_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("pisasu/sysexts").join(name)
}

fn decode_ed25519_pub(b64: &str) -> Result<Zeroizing<Vec<u8>>, StateError> {
    let raw = Zeroizing::new(
        STANDARD
            .decode(b64.trim())
            .map_err(|e| StateError::PreconditionFailed(format!("invalid sysext key b64: {e}")))?,
    );
    if raw.len() != 32 {
        return Err(StateError::PreconditionFailed(
            "sysext Ed25519 public key must be 32 bytes".to_owned(),
        ));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    use super::*;

    fn synthetic_erofs_bytes() -> Vec<u8> {
        let mut img = vec![0x01u8; 4_096];
        img[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
        img
    }

    #[test]
    fn verifies_signed_erofs_sysext_and_rejects_unsigned_tampered_and_bad_magic() {
        let dir = tempdir().unwrap();
        let img_path = dir.path().join("gpu-fw.erofs");
        let erofs = synthetic_erofs_bytes();
        fs::write(&img_path, &erofs).unwrap();

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        signers.insert(
            "ext-1".to_owned(),
            STANDARD.encode(kp.public_key().as_ref()),
        );
        let anchors = OtaTrustAnchors { signers };

        let verity_hash = "d".repeat(64);
        let img_digest = digest::digest(&digest::SHA256, &erofs);
        let msg = canonical_sysext_signing_message("gpu-fw", &verity_hash, img_digest.as_ref());
        let raw_sig = kp.sign(&msg);

        assert_eq!(
            verify_sysext_artifact(
                "gpu-fw",
                &img_path,
                &verity_hash,
                raw_sig.as_ref(),
                &anchors
            )
            .unwrap(),
            "ext-1"
        );
        let json_sig = serde_json::to_vec(&serde_json::json!({
            "key_id": "ext-1",
            "signature_b64": STANDARD.encode(raw_sig.as_ref()),
        }))
        .unwrap();
        assert_eq!(
            verify_sysext_artifact("gpu-fw", &img_path, &verity_hash, &json_sig, &anchors).unwrap(),
            "ext-1"
        );

        // Unsigned rejected.
        assert!(verify_sysext_artifact("gpu-fw", &img_path, &verity_hash, &[], &anchors).is_err());

        // Tampered image rejected.
        let mut bad_erofs = erofs;
        bad_erofs[2048] ^= 0xFF;
        fs::write(&img_path, &bad_erofs).unwrap();
        assert!(
            verify_sysext_artifact(
                "gpu-fw",
                &img_path,
                &verity_hash,
                raw_sig.as_ref(),
                &anchors
            )
            .is_err()
        );

        // Wrong magic rejected.
        let bad_magic = dir.path().join("bad.img");
        fs::write(&bad_magic, vec![0xAAu8; 4_096]).unwrap();
        assert!(
            verify_sysext_artifact(
                "gpu-fw",
                &bad_magic,
                &verity_hash,
                raw_sig.as_ref(),
                &anchors
            )
            .is_err()
        );
    }
}
