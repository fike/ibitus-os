// SPDX-License-Identifier: Apache-2.0
//! Signed immutable EROFS `sysext` verification, sealed staging, and `dm-verity` mounting (`#15`, `#86`).

use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, fsync, open};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::ota::OtaTrustAnchors;
use crate::state::{StateError, validate_identifier, validate_verity_hash};

/// Domain-separation prefix signed before `name\0verity_root_hash\0sha256`.
pub const SYSEXT_SIGNING_DOMAIN: &[u8] = b"ibitus-sysext-v1\0";
/// Offset of the Linux EROFS superblock magic inside an EROFS image.
pub const EROFS_SUPER_OFFSET: usize = 1024;
/// Little-endian Linux EROFS superblock magic (`0xE0F5_E1E2`).
pub const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xE2, 0xE1, 0xF5, 0xE0];
/// Maximum `sysext` image size hashed and sealed in-process (`256 MiB`).
pub const MAX_SYSEXT_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

const DEFAULT_LOSETUP_BIN: &str = "/usr/sbin/losetup";
const DEFAULT_VERITYSETUP_BIN: &str = "/usr/sbin/veritysetup";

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
    /// Sealed read-only (`0o400`) copy staged before mounting to eliminate TOCTOU.
    #[serde(default)]
    pub staged_image_path: String,
    /// Canonical read-only mountpoint path.
    pub mount_path: String,
    /// True strictly when Ed25519 signature verification succeeded.
    pub verified: bool,
    /// True while mounted.
    pub mounted: bool,
}

/// Parameters passed to [`verify_and_seal_sysext_artifact`].
pub struct SysextVerifyRequest<'a> {
    /// Extension identifier (`[a-z0-9_-]`).
    pub name: &'a str,
    /// Caller-provided EROFS image path (confined within `allowed_root`).
    pub image_path: &'a Path,
    /// Mandatory confinement root directory for `sysext` image files.
    pub allowed_root: &'a Path,
    /// Private (`0o700`) staging directory storing verified read-only copies.
    pub staged_dir: &'a Path,
    /// Expected 64-hex `dm-verity` root hash bound into the signature.
    pub expected_verity_root_hash: &'a str,
    /// Raw 64-byte Ed25519 signature or named JSON signature envelope.
    pub signature: &'a [u8],
    /// Trusted Ed25519 signer keyring.
    pub anchors: &'a OtaTrustAnchors,
}

/// Verified and sealed `sysext` artifact ready for read-only loop + `dm-verity` mounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSysextArtifact {
    /// Signer key identifier from `OtaTrustAnchors`.
    pub signer_key_id: String,
    /// Sealed `0o400` copy inside `staged_dir` safe from caller mutation.
    pub staged_image_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct NamedSysextSignature {
    key_id: String,
    signature_b64: String,
}

/// Abstract read-only EROFS + `dm-verity` `sysext` mounter enabling deterministic unit/E2E tests.
pub trait SysextMounter: Send + Sync {
    /// Mounts a verified sealed EROFS image read-only (`nosuid,nodev,noexec`) backed by `dm-verity`.
    fn mount_erofs_ro(
        &self,
        name: &str,
        verified_image: &Path,
        verity_root_hash: &str,
        mount_path: &Path,
    ) -> Result<(), StateError>;
    /// Unmounts `mount_path` and tears down any `dm-verity`/loop mapping for `name`.
    fn unmount(&self, name: &str, mount_path: &Path) -> Result<(), StateError>;
}

/// Production Linux `erofs` read-only mounter backed by `losetup`, `veritysetup`, and `rustix::mount`.
#[derive(Debug, Default)]
pub struct LinuxSysextMounter;

impl SysextMounter for LinuxSysextMounter {
    fn mount_erofs_ro(
        &self,
        name: &str,
        verified_image: &Path,
        verity_root_hash: &str,
        mount_path: &Path,
    ) -> Result<(), StateError> {
        validate_identifier(name)?;
        validate_verity_hash(verity_root_hash)?;
        ensure_safe_mountpoint_dir(mount_path)?;
        if is_mountpoint_active(Path::new("/proc/self/mountinfo"), mount_path) {
            return Err(StateError::AlreadyExists(format!(
                "sysext mountpoint '{}' is already mounted",
                mount_path.display()
            )));
        }

        let loop_out = Command::new(DEFAULT_LOSETUP_BIN)
            .args(["--find", "--show", "--read-only", "--"])
            .arg(verified_image)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| StateError::Io(format!("spawn losetup: {e}")))?;
        if !loop_out.status.success() {
            return Err(StateError::Io(format!(
                "losetup failed: {}",
                String::from_utf8_lossy(&loop_out.stderr).trim()
            )));
        }
        let loop_dev = String::from_utf8_lossy(&loop_out.stdout).trim().to_owned();
        if !loop_dev.starts_with("/dev/loop") {
            return Err(StateError::Io(format!(
                "losetup returned unexpected device '{loop_dev}'"
            )));
        }

        let dm_name = format!("ibitus-sysext-{name}");
        let detached_hash = PathBuf::from(format!("{}.verity", verified_image.display()));
        let hash_dev = if detached_hash.is_file() {
            detached_hash.display().to_string()
        } else {
            loop_dev.clone()
        };
        let verity_out = Command::new(DEFAULT_VERITYSETUP_BIN)
            .args(["open", "--readonly", "--", &loop_dev, &dm_name, &hash_dev])
            .arg(verity_root_hash.to_ascii_lowercase())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match verity_out {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(StateError::PreconditionFailed(format!(
                    "veritysetup open failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Err(err) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(StateError::Io(format!("spawn veritysetup: {err}")));
            }
        }

        let mapper_dev = PathBuf::from("/dev/mapper").join(&dm_name);
        let flags =
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        if let Err(err) = mount(&mapper_dev, mount_path, "erofs", flags, None) {
            let _ = close_verity_device(&dm_name);
            let _ = detach_loop_device(&loop_dev);
            return Err(StateError::Io(format!("mount erofs sysext: {err}")));
        }
        Ok(())
    }

    fn unmount(&self, name: &str, mount_path: &Path) -> Result<(), StateError> {
        validate_identifier(name)?;
        unmount(mount_path, UnmountFlags::empty())
            .map_err(|e| StateError::Io(format!("unmount sysext: {e}")))?;
        let dm_name = format!("ibitus-sysext-{name}");
        let _ = close_verity_device(&dm_name);
        Ok(())
    }
}

fn close_verity_device(dm_name: &str) -> Result<(), StateError> {
    let status = Command::new(DEFAULT_VERITYSETUP_BIN)
        .args(["close", "--", dm_name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| StateError::Io(format!("spawn veritysetup close: {e}")))?;
    if !status.success() {
        tracing::warn!(dm = dm_name, status = %status, "veritysetup close returned non-zero");
    }
    Ok(())
}

fn detach_loop_device(loop_dev: &str) -> Result<(), StateError> {
    let status = Command::new(DEFAULT_LOSETUP_BIN)
        .args(["-d", "--", loop_dev])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| StateError::Io(format!("spawn losetup -d: {e}")))?;
    if !status.success() {
        tracing::warn!(loop_dev, status = %status, "losetup -d returned non-zero");
    }
    Ok(())
}

fn ensure_safe_mountpoint_dir(mount_path: &Path) -> Result<(), StateError> {
    if let Some(parent) = mount_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(StateError::InvalidIdentifier(format!(
                        "refusing symlinked or non-dir sysext parent '{}'",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(parent).map_err(|e| StateError::Io(e.to_string()))?;
            }
            Err(err) => return Err(StateError::Io(err.to_string())),
        }
    }
    match fs::symlink_metadata(mount_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(StateError::InvalidIdentifier(format!(
                    "refusing symlinked or non-dir sysext mountpoint '{}'",
                    mount_path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(mount_path).map_err(|e| StateError::Io(e.to_string()))
        }
        Err(err) => Err(StateError::Io(err.to_string())),
    }
}

/// Returns `true` if `mount_path` already appears as an active mountpoint in `mountinfo_path`.
#[must_use]
pub fn is_mountpoint_active(mountinfo_path: &Path, mount_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(mountinfo_path) else {
        return false;
    };
    let needle = mount_path.to_string_lossy();
    raw.lines().any(|line| {
        let Some((left, _)) = line.split_once(" - ") else {
            return false;
        };
        left.split_whitespace().nth(4) == Some(needle.as_ref())
    })
}

/// Confines a caller-supplied `sysext` image path to stay strictly inside `allowed_root`.
pub fn confine_sysext_image_path(
    image_path: &Path,
    allowed_root: &Path,
) -> Result<PathBuf, StateError> {
    let raw = image_path.to_string_lossy();
    if !image_path.is_absolute() || raw.contains("..") || raw.contains('\0') {
        return Err(StateError::InvalidIdentifier(format!(
            "sysext image path '{raw}' must be absolute without traversal"
        )));
    }
    let Some(parent) = image_path.parent() else {
        return Err(StateError::InvalidIdentifier(raw.into_owned()));
    };
    let Some(file_name) = image_path.file_name() else {
        return Err(StateError::InvalidIdentifier(raw.into_owned()));
    };
    let canon_root = fs::canonicalize(allowed_root).map_err(|e| {
        StateError::PreconditionFailed(format!(
            "sysext allowed_root '{}' unavailable: {e}",
            allowed_root.display()
        ))
    })?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| StateError::Io(e.to_string()))?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(StateError::InvalidIdentifier(format!(
            "sysext image '{}' escapes allowed root '{}'",
            image_path.display(),
            canon_root.display()
        )));
    }
    Ok(canon_parent.join(file_name))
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

/// Confines `image_path` within `allowed_root`, stream-copies the opened descriptor into a private
/// `0o400` file under `staged_dir` (eliminating verify-to-mount TOCTOU), validates EROFS magic,
/// and verifies the Ed25519 signature against `anchors`.
pub fn verify_and_seal_sysext_artifact(
    req: &SysextVerifyRequest<'_>,
) -> Result<VerifiedSysextArtifact, StateError> {
    validate_identifier(req.name)?;
    validate_verity_hash(req.expected_verity_root_hash)?;
    if req.signature.is_empty() {
        return Err(StateError::PreconditionFailed(
            "sysext signature is required (unsigned sysext rejected)".to_owned(),
        ));
    }
    if req.anchors.signers.is_empty() {
        return Err(StateError::PreconditionFailed(
            "no sysext trust anchors configured (fail-closed)".to_owned(),
        ));
    }
    let confined = confine_sysext_image_path(req.image_path, req.allowed_root)?;
    let mut src_file = open_erofs_regular_nofollow(&confined)?;

    ensure_private_staged_dir(req.staged_dir)?;
    let staged_path = req
        .staged_dir
        .join(format!("{}.{}.erofs", req.name, Ulid::generate()));
    let staged_fd = open(
        &staged_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;

    let seal_res = (|| -> Result<String, StateError> {
        let mut dst_file = File::from(staged_fd);
        let digest_bytes = hash_and_validate_erofs(&mut src_file, Some(&mut dst_file))?;
        let signer_key_id = verify_sysext_signature(
            req.name,
            req.expected_verity_root_hash,
            digest_bytes.as_ref(),
            req.signature,
            req.anchors,
        )?;
        fchmod(&dst_file, Mode::from_raw_mode(0o400)).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        dst_file
            .sync_all()
            .map_err(|e| StateError::Io(e.to_string()))?;
        drop(dst_file);
        let dir_fd = open(
            req.staged_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        fsync(&dir_fd).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        Ok(signer_key_id)
    })();

    match seal_res {
        Ok(signer_key_id) => Ok(VerifiedSysextArtifact {
            signer_key_id,
            staged_image_path: staged_path,
        }),
        Err(err) => {
            let _ = fs::remove_file(&staged_path);
            Err(err)
        }
    }
}

/// Validates EROFS magic, computes SHA-256 over the `O_NOFOLLOW | O_NONBLOCK`-opened regular file,
/// and verifies the Ed25519 signature against `anchors`. Returns the verified signer key ID.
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
    let mut file = open_erofs_regular_nofollow(image_path)?;
    let image_digest = hash_and_validate_erofs(&mut file, None)?;
    verify_sysext_signature(
        name,
        expected_verity_root_hash,
        image_digest.as_ref(),
        signature,
        anchors,
    )
}

fn ensure_private_staged_dir(dir: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(StateError::InvalidIdentifier(format!(
                    "sysext staging dir '{}' must be a real directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| StateError::Io(e.to_string()))?;
        }
        Err(err) => return Err(StateError::Io(err.to_string())),
    }
    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| {
        StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
    })
}

fn open_erofs_regular_nofollow(image_path: &Path) -> Result<File, StateError> {
    let fd = open(
        image_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let st = fstat(&fd).map_err(|e| {
        StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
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
    Ok(File::from(fd))
}

fn hash_and_validate_erofs(
    file: &mut File,
    mut copy_to: Option<&mut File>,
) -> Result<digest::Digest, StateError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut magic_probe = Vec::with_capacity(EROFS_SUPER_OFFSET + 4);
    Read::by_ref(file)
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
    if let Some(dst) = copy_to.as_deref_mut() {
        dst.write_all(&magic_probe)
            .map_err(|e| StateError::Io(e.to_string()))?;
    }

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
            if let Some(dst) = copy_to.as_deref_mut() {
                dst.write_all(s)
                    .map_err(|e| StateError::Io(e.to_string()))?;
            }
        }
    }
    Ok(ctx.finish())
}

fn verify_sysext_signature(
    name: &str,
    expected_verity_root_hash: &str,
    image_digest: &[u8],
    signature: &[u8],
    anchors: &OtaTrustAnchors,
) -> Result<String, StateError> {
    let msg = canonical_sysext_signing_message(name, expected_verity_root_hash, image_digest);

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

/// Computes the canonical read-only mountpoint path for `name`.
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
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    fn synthetic_erofs_bytes() -> Vec<u8> {
        let mut img = vec![0x01u8; 4_096];
        img[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
        img
    }

    #[test]
    fn verifies_and_seals_erofs_sysext_confines_path_and_detects_duplicates() {
        let dir = tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let staged_dir = dir.path().join("staged");
        fs::create_dir_all(&allowed).unwrap();
        let img_path = allowed.join("gpu-fw.erofs");
        let erofs = synthetic_erofs_bytes();
        fs::write(&img_path, &erofs).unwrap();

        let outside = dir.path().join("outside.erofs");
        fs::write(&outside, &erofs).unwrap();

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

        let sealed = verify_and_seal_sysext_artifact(&SysextVerifyRequest {
            name: "gpu-fw",
            image_path: &img_path,
            allowed_root: &allowed,
            staged_dir: &staged_dir,
            expected_verity_root_hash: &verity_hash,
            signature: raw_sig.as_ref(),
            anchors: &anchors,
        })
        .unwrap();
        assert_eq!(sealed.signer_key_id, "ext-1");
        assert_eq!(
            fs::metadata(&sealed.staged_image_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(fs::read(&sealed.staged_image_path).unwrap(), erofs);

        // Escape outside allowed_root rejected.
        assert!(
            verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                name: "gpu-fw",
                image_path: &outside,
                allowed_root: &allowed,
                staged_dir: &staged_dir,
                expected_verity_root_hash: &verity_hash,
                signature: raw_sig.as_ref(),
                anchors: &anchors,
            })
            .is_err()
        );

        // Tampered image rejected and leaves no orphan staged file.
        let before_count = fs::read_dir(&staged_dir).unwrap().count();
        let mut bad_erofs = erofs.clone();
        bad_erofs[2048] ^= 0xFF;
        fs::write(&img_path, &bad_erofs).unwrap();
        assert!(
            verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                name: "gpu-fw",
                image_path: &img_path,
                allowed_root: &allowed,
                staged_dir: &staged_dir,
                expected_verity_root_hash: &verity_hash,
                signature: raw_sig.as_ref(),
                anchors: &anchors,
            })
            .is_err()
        );
        assert_eq!(fs::read_dir(&staged_dir).unwrap().count(), before_count);

        // Direct verify_sysext_artifact checks.
        fs::write(&img_path, &erofs).unwrap();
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
        assert!(verify_sysext_artifact("gpu-fw", &img_path, &verity_hash, &[], &anchors).is_err());

        let bad_magic = allowed.join("bad.img");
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

        let mi = dir.path().join("mountinfo");
        fs::write(
            &mi,
            "40 1 254:9 / /var/lib/ibitus/pisasu/sysexts/gpu-fw ro - erofs /dev/dm-9 ro\n",
        )
        .unwrap();
        assert!(is_mountpoint_active(
            &mi,
            Path::new("/var/lib/ibitus/pisasu/sysexts/gpu-fw")
        ));
        assert!(!is_mountpoint_active(
            &mi,
            Path::new("/var/lib/ibitus/pisasu/sysexts/other")
        ));
    }
}
