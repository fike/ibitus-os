// SPDX-License-Identifier: Apache-2.0
//! Signed immutable EROFS `sysext` verification, sealed staging, and `dm-verity` mounting (`#15`, `#86`).

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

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
/// Maximum detached `dm-verity` hash-tree size sealed alongside a `sysext` (`64 MiB`).
pub const MAX_SYSEXT_VERITY_BYTES: u64 = 64 * 1024 * 1024;
/// Linux `dm-verity` v1 superblock magic bytes.
pub const DM_VERITY_SUPER_MAGIC: &[u8; 8] = b"verity\0\0";

const DM_VERITY_SUPERBLOCK_MIN_BYTES: u64 = 512;
const DM_VERITY_SALT_OFFSET: usize = 88;
const DM_VERITY_MAX_SALT_BYTES: usize = 256;
const SHA256_DIGEST_BYTES: usize = 32;

const DEFAULT_LOSETUP_BIN: &str = "/usr/sbin/losetup";
const DEFAULT_VERITYSETUP_BIN: &str = "/usr/sbin/veritysetup";
const MAX_HELPER_IO_BYTES: usize = 16 * 1024;
const HELPER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn run_storage_helper(
    bin: &str,
    args: &[&str],
    trailing: Option<&Path>,
    capture_stdout: bool,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), StateError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    if let Some(p) = trailing {
        cmd.arg(p);
    }
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let mut child = {
        let _spawn_guard = crate::SUBPROCESS_SPAWN_GUARD
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cmd.spawn()
            .map_err(|e| StateError::Io(format!("spawn {bin}: {e}")))?
    };
    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe
                .take(u64::try_from(MAX_HELPER_IO_BYTES).unwrap_or(16_384))
                .read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe
                .take(u64::try_from(MAX_HELPER_IO_BYTES).unwrap_or(16_384))
                .read_to_end(&mut buf);
            buf
        })
    });
    let deadline = std::time::Instant::now() + HELPER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(StateError::Io(format!("{bin} timed out")));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(StateError::Io(format!("wait {bin}: {err}")));
            }
        }
    };
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok((status, stdout_bytes, stderr_bytes))
}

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
    /// Sealed read-only (`0o400`) detached `dm-verity` copy staged alongside `staged_image_path`.
    #[serde(default)]
    pub staged_verity_path: String,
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
    /// Optional sealed `0o400` detached `dm-verity` copy (`<staged_image_path>.verity`).
    pub staged_verity_path: Option<PathBuf>,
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
pub struct LinuxSysextMounter {
    loop_devices: Mutex<HashMap<String, String>>,
}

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

        let (loop_status, loop_stdout, loop_stderr) = run_storage_helper(
            DEFAULT_LOSETUP_BIN,
            &["--find", "--show", "--read-only", "--"],
            Some(verified_image),
            true,
        )?;
        if !loop_status.success() {
            return Err(StateError::Io(format!(
                "losetup failed: {}",
                String::from_utf8_lossy(&loop_stderr).trim()
            )));
        }
        let loop_dev = String::from_utf8_lossy(&loop_stdout).trim().to_owned();
        if !is_valid_loop_device(&loop_dev) {
            return Err(StateError::Io(format!(
                "losetup returned unexpected device '{loop_dev}'"
            )));
        }

        let dm_name = format!("ibitus-sysext-{name}");
        let detached_hash = PathBuf::from(format!("{}.verity", verified_image.display()));
        let hash_dev = match fs::symlink_metadata(&detached_hash) {
            Ok(meta) if meta.file_type().is_file() => detached_hash.display().to_string(),
            Ok(_) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(StateError::InvalidIdentifier(format!(
                    "detached verity file '{}' must be a regular non-symlink file",
                    detached_hash.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => loop_dev.clone(),
            Err(err) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(StateError::Io(err.to_string()));
            }
        };
        let root_hash_lower = verity_root_hash.to_ascii_lowercase();
        let verity_out = run_storage_helper(
            DEFAULT_VERITYSETUP_BIN,
            &[
                "open",
                "--readonly",
                "--",
                &loop_dev,
                &dm_name,
                &hash_dev,
                &root_hash_lower,
            ],
            None,
            false,
        );
        match verity_out {
            Ok((status, _, _)) if status.success() => {}
            Ok((_, _, stderr)) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(StateError::PreconditionFailed(format!(
                    "veritysetup open failed: {}",
                    String::from_utf8_lossy(&stderr).trim()
                )));
            }
            Err(err) => {
                let _ = detach_loop_device(&loop_dev);
                return Err(err);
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
        let mut tracked = match self.loop_devices.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        tracked.insert(name.to_owned(), loop_dev);
        Ok(())
    }

    fn unmount(&self, name: &str, mount_path: &Path) -> Result<(), StateError> {
        validate_identifier(name)?;
        match unmount(mount_path, UnmountFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::INVAL) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(StateError::Io(format!("unmount sysext: {e}"))),
        }
        let dm_name = format!("ibitus-sysext-{name}");
        // Discover backing loop devices BEFORE closing dm-verity, which removes sysfs slaves.
        let mut loop_devs: BTreeSet<String> =
            discover_dm_loop_slaves(Path::new("/sys/block"), &dm_name)
                .into_iter()
                .collect();
        let tracked = {
            let mut guard = match self.loop_devices.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.remove(name)
        };
        if let Some(dev) = tracked
            && is_valid_loop_device(&dev)
        {
            loop_devs.insert(dev);
        }
        let _ = close_verity_device(&dm_name);
        for loop_dev in loop_devs {
            let _ = detach_loop_device(&loop_dev);
        }
        Ok(())
    }
}

fn is_valid_loop_device(dev: &str) -> bool {
    dev.strip_prefix("/dev/loop")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_loop_slave_name(name: &str) -> bool {
    name.strip_prefix("loop")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Discovers backing `/dev/loopN` slave devices attached to a `dm-verity` mapping by scanning
/// `sys_block_root` (`dm-*/dm/name` matching `dm_name` and reading `dm-*/slaves/`).
#[must_use]
pub fn discover_dm_loop_slaves(sys_block_root: &Path, dm_name: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    let Ok(entries) = fs::read_dir(sys_block_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let dir_name = entry.file_name();
        if !dir_name.to_string_lossy().starts_with("dm-") {
            continue;
        }
        let dm_dir = entry.path();
        let Ok(name_raw) = fs::read_to_string(dm_dir.join("dm/name")) else {
            continue;
        };
        if name_raw.trim() != dm_name {
            continue;
        }
        let Ok(slaves) = fs::read_dir(dm_dir.join("slaves")) else {
            continue;
        };
        for slave in slaves.flatten() {
            let slave_name = slave.file_name();
            let slave_str = slave_name.to_string_lossy();
            if is_valid_loop_slave_name(&slave_str) {
                found.insert(format!("/dev/{slave_str}"));
            }
        }
    }
    found.into_iter().collect()
}

fn close_verity_device(dm_name: &str) -> Result<(), StateError> {
    let (status, _, _) = run_storage_helper(
        DEFAULT_VERITYSETUP_BIN,
        &["close", "--", dm_name],
        None,
        false,
    )?;
    if !status.success() {
        tracing::warn!(dm = dm_name, status = %status, "veritysetup close returned non-zero");
    }
    Ok(())
}

fn detach_loop_device(loop_dev: &str) -> Result<(), StateError> {
    let (status, _, _) =
        run_storage_helper(DEFAULT_LOSETUP_BIN, &["-d", "--", loop_dev], None, false)?;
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
    let detached_verity_src = find_detached_verity_source(&confined)?;

    ensure_private_staged_dir(req.staged_dir)?;
    let staged_path = req
        .staged_dir
        .join(format!("{}.{}.erofs", req.name, Ulid::generate()));
    let staged_verity_candidate = PathBuf::from(format!("{}.verity", staged_path.display()));
    let staged_fd = open(
        &staged_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;

    let seal_res = (|| -> Result<(String, Option<PathBuf>), StateError> {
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

        let sealed_verity_path = match detached_verity_src {
            Some(ref verity_src) => {
                let confined_verity = confine_sysext_image_path(verity_src, req.allowed_root)?;
                let mut src_verity = open_verity_regular_nofollow(&confined_verity)?;
                seal_verity_copy(&mut src_verity, &staged_verity_candidate)?;
                verify_detached_verity_tree(
                    &staged_path,
                    &staged_verity_candidate,
                    req.expected_verity_root_hash,
                )?;
                Some(staged_verity_candidate.clone())
            }
            None => None,
        };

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
        Ok((signer_key_id, sealed_verity_path))
    })();

    match seal_res {
        Ok((signer_key_id, staged_verity_path)) => Ok(VerifiedSysextArtifact {
            signer_key_id,
            staged_image_path: staged_path,
            staged_verity_path,
        }),
        Err(err) => {
            let _ = fs::remove_file(&staged_verity_candidate);
            let _ = fs::remove_file(&staged_path);
            Err(err)
        }
    }
}

fn find_detached_verity_source(confined_erofs: &Path) -> Result<Option<PathBuf>, StateError> {
    let mut candidates = Vec::with_capacity(2);
    if confined_erofs.extension().is_some() {
        let with_ext = confined_erofs.with_extension("verity");
        if with_ext != confined_erofs {
            candidates.push(with_ext);
        }
    }
    candidates.push(PathBuf::from(format!(
        "{}.verity",
        confined_erofs.display()
    )));

    for cand in candidates {
        match fs::symlink_metadata(&cand) {
            Ok(_) => return Ok(Some(cand)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(StateError::Io(err.to_string())),
        }
    }
    Ok(None)
}

fn open_verity_regular_nofollow(verity_path: &Path) -> Result<File, StateError> {
    let fd = open(
        verity_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let st = fstat(&fd).map_err(|e| {
        StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(StateError::InvalidIdentifier(format!(
            "detached verity file '{}' must be a regular non-symlink file",
            verity_path.display()
        )));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(0);
    if !(DM_VERITY_SUPERBLOCK_MIN_BYTES..=MAX_SYSEXT_VERITY_BYTES).contains(&file_len) {
        return Err(StateError::PreconditionFailed(format!(
            "detached verity file '{}' size {file_len} outside valid bounds",
            verity_path.display()
        )));
    }
    Ok(File::from(fd))
}

fn seal_verity_copy(src: &mut File, dst_path: &Path) -> Result<(), StateError> {
    let dst_fd = open(
        dst_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    let mut dst = File::from(dst_fd);
    let mut buf = [0u8; 8_192];
    let mut total = 0u64;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > MAX_SYSEXT_VERITY_BYTES {
            return Err(StateError::PreconditionFailed(
                "detached verity file exceeded size bound while staging".to_owned(),
            ));
        }
        if let Some(chunk) = buf.get(..n) {
            dst.write_all(chunk)
                .map_err(|e| StateError::Io(e.to_string()))?;
        }
    }
    fchmod(&dst, Mode::from_raw_mode(0o400)).map_err(|e| {
        StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
    })?;
    dst.sync_all().map_err(|e| StateError::Io(e.to_string()))
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; SHA256_DIGEST_BYTES], StateError> {
    validate_verity_hash(hex_str)?;
    let lower = hex_str.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = [0u8; SHA256_DIGEST_BYTES];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = bytes
            .get(idx * 2..idx * 2 + 2)
            .ok_or_else(|| StateError::PreconditionFailed("invalid verity hash hex".to_owned()))?;
        let s = std::str::from_utf8(pair)
            .map_err(|_| StateError::PreconditionFailed("invalid verity hash hex".to_owned()))?;
        *slot = u8::from_str_radix(s, 16)
            .map_err(|_| StateError::PreconditionFailed("invalid verity hash hex".to_owned()))?;
    }
    Ok(out)
}

fn hash_salted_block(salt: &[u8], block: &[u8]) -> digest::Digest {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(salt);
    ctx.update(block);
    ctx.finish()
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, StateError> {
    let slice = buf.get(offset..offset + 4).ok_or_else(|| {
        StateError::PreconditionFailed("truncated dm-verity superblock".to_owned())
    })?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| StateError::PreconditionFailed("truncated dm-verity superblock".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
}

/// Verifies a detached Linux `dm-verity` v1 SHA-256 Merkle tree (`verity_path`) against
/// `erofs_path` and `expected_root_hash_hex` strictly in pure safe Rust.
pub fn verify_detached_verity_tree(
    erofs_path: &Path,
    verity_path: &Path,
    expected_root_hash_hex: &str,
) -> Result<(), StateError> {
    let expected_root = decode_sha256_hex(expected_root_hash_hex)?;
    let mut erofs = File::open(erofs_path).map_err(|e| StateError::Io(e.to_string()))?;
    let erofs_len = erofs
        .metadata()
        .map_err(|e| StateError::Io(e.to_string()))?
        .len();
    let mut verity = File::open(verity_path).map_err(|e| StateError::Io(e.to_string()))?;
    let verity_len = verity
        .metadata()
        .map_err(|e| StateError::Io(e.to_string()))?
        .len();
    if !(DM_VERITY_SUPERBLOCK_MIN_BYTES..=MAX_SYSEXT_VERITY_BYTES).contains(&verity_len) {
        return Err(StateError::PreconditionFailed(
            "detached verity file size outside valid bounds".to_owned(),
        ));
    }

    let mut sb = Vec::with_capacity(512);
    Read::by_ref(&mut verity)
        .take(512)
        .read_to_end(&mut sb)
        .map_err(|e| StateError::PreconditionFailed(format!("read dm-verity superblock: {e}")))?;
    if sb.len() != 512 {
        return Err(StateError::PreconditionFailed(
            "truncated dm-verity superblock".to_owned(),
        ));
    }
    if sb.get(0..8) != Some(DM_VERITY_SUPER_MAGIC.as_slice()) {
        return Err(StateError::PreconditionFailed(
            "detached verity file missing dm-verity superblock magic".to_owned(),
        ));
    }
    if read_u32_le(&sb, 8)? != 1 {
        return Err(StateError::PreconditionFailed(
            "unsupported dm-verity superblock version (expected 1)".to_owned(),
        ));
    }
    if read_u32_le(&sb, 12)? != 1 {
        return Err(StateError::PreconditionFailed(
            "unsupported dm-verity hash_type (expected 1)".to_owned(),
        ));
    }
    let algo_field = sb
        .get(32..64)
        .ok_or_else(|| StateError::PreconditionFailed("truncated dm-verity algo".to_owned()))?;
    let algo_end = algo_field
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(algo_field.len());
    if algo_field.get(..algo_end) != Some(b"sha256".as_slice()) {
        return Err(StateError::PreconditionFailed(
            "unsupported dm-verity hash algorithm (expected sha256)".to_owned(),
        ));
    }
    let data_block_size = u64::from(read_u32_le(&sb, 64)?);
    let hash_block_size = u64::from(read_u32_le(&sb, 68)?);
    if !data_block_size.is_power_of_two()
        || !(512..=65_536).contains(&data_block_size)
        || !hash_block_size.is_power_of_two()
        || !(512..=65_536).contains(&hash_block_size)
    {
        return Err(StateError::PreconditionFailed(
            "invalid dm-verity block sizes".to_owned(),
        ));
    }
    let data_blocks_arr: [u8; 8] = sb
        .get(72..80)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StateError::PreconditionFailed("truncated data_blocks".to_owned()))?;
    let data_blocks = u64::from_le_bytes(data_blocks_arr);
    if data_blocks == 0 {
        return Err(StateError::PreconditionFailed(
            "dm-verity data_blocks must be >= 1".to_owned(),
        ));
    }
    let salt_size_arr: [u8; 2] = sb
        .get(80..82)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StateError::PreconditionFailed("truncated salt_size".to_owned()))?;
    let salt_size = usize::from(u16::from_le_bytes(salt_size_arr));
    if salt_size > DM_VERITY_MAX_SALT_BYTES {
        return Err(StateError::PreconditionFailed(
            "dm-verity salt_size exceeds 256 bytes".to_owned(),
        ));
    }
    let salt = sb
        .get(DM_VERITY_SALT_OFFSET..DM_VERITY_SALT_OFFSET + salt_size)
        .ok_or_else(|| StateError::PreconditionFailed("truncated dm-verity salt".to_owned()))?;
    if sb.get(82..88).is_some_and(|s| s.iter().any(|&b| b != 0))
        || sb
            .get(DM_VERITY_SALT_OFFSET + salt_size..344)
            .is_some_and(|s| s.iter().any(|&b| b != 0))
        || sb.get(344..512).is_some_and(|s| s.iter().any(|&b| b != 0))
    {
        return Err(StateError::PreconditionFailed(
            "dm-verity superblock contains non-zero reserved padding".to_owned(),
        ));
    }

    let expected_erofs_len = data_blocks
        .checked_mul(data_block_size)
        .ok_or_else(|| StateError::PreconditionFailed("dm-verity data size overflow".to_owned()))?;
    if erofs_len != expected_erofs_len {
        return Err(StateError::PreconditionFailed(format!(
            "sysext EROFS size {erofs_len} does not match dm-verity data size {expected_erofs_len}"
        )));
    }

    let dbs = usize::try_from(data_block_size)
        .map_err(|_| StateError::PreconditionFailed("data_block_size overflow".to_owned()))?;
    let hbs = usize::try_from(hash_block_size)
        .map_err(|_| StateError::PreconditionFailed("hash_block_size overflow".to_owned()))?;
    if hbs > 512 && verity_len >= hash_block_size {
        let mut sb_tail = vec![0u8; hbs - 512];
        verity
            .read_exact(&mut sb_tail)
            .map_err(|e| StateError::Io(e.to_string()))?;
        if sb_tail.iter().any(|&b| b != 0) {
            return Err(StateError::PreconditionFailed(
                "dm-verity superblock block tail contains non-zero padding".to_owned(),
            ));
        }
    }
    let hashes_per_block = hbs / SHA256_DIGEST_BYTES;

    if data_blocks == 1 {
        if verity_len != hash_block_size {
            return Err(StateError::PreconditionFailed(
                "detached verity file size mismatch for single-block image".to_owned(),
            ));
        }
        let mut data_buf = vec![0u8; dbs];
        erofs
            .read_exact(&mut data_buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        let computed = hash_salted_block(salt, &data_buf);
        if computed.as_ref() != expected_root.as_slice() {
            return Err(StateError::PreconditionFailed(
                "dm-verity root hash mismatch for single-block sysext".to_owned(),
            ));
        }
        return Ok(());
    }

    let mut level_counts = Vec::new();
    let mut cur_count = data_blocks;
    let hpb_u64 = u64::try_from(hashes_per_block)
        .map_err(|_| StateError::PreconditionFailed("hashes_per_block overflow".to_owned()))?;
    while cur_count > 1 {
        let next = cur_count.div_ceil(hpb_u64);
        level_counts.push(next);
        cur_count = next;
    }
    let total_hash_blocks = level_counts
        .iter()
        .try_fold(0u64, |acc, &c| acc.checked_add(c))
        .ok_or_else(|| {
            StateError::PreconditionFailed("dm-verity hash block overflow".to_owned())
        })?;
    let expected_verity_len = total_hash_blocks
        .checked_add(1)
        .and_then(|b| b.checked_mul(hash_block_size))
        .ok_or_else(|| StateError::PreconditionFailed("dm-verity size overflow".to_owned()))?;
    if verity_len != expected_verity_len {
        return Err(StateError::PreconditionFailed(format!(
            "detached verity file size {verity_len} does not match expected {expected_verity_len}"
        )));
    }

    // Linux dm-verity stores levels top-down starting at byte offset `hash_block_size`.
    let mut level_offsets = vec![0u64; level_counts.len()];
    let mut cursor = hash_block_size;
    for lvl_idx in (0..level_counts.len()).rev() {
        let Some(slot) = level_offsets.get_mut(lvl_idx) else {
            return Err(StateError::PreconditionFailed(
                "dm-verity level offset error".to_owned(),
            ));
        };
        *slot = cursor;
        let lvl_bytes = level_counts
            .get(lvl_idx)
            .copied()
            .unwrap_or(0)
            .checked_mul(hash_block_size)
            .ok_or_else(|| {
                StateError::PreconditionFailed("dm-verity offset overflow".to_owned())
            })?;
        cursor = cursor.checked_add(lvl_bytes).ok_or_else(|| {
            StateError::PreconditionFailed("dm-verity offset overflow".to_owned())
        })?;
    }

    let mut data_buf = vec![0u8; dbs];
    let mut child_buf = vec![0u8; hbs];
    let mut hash_buf = vec![0u8; hbs];

    // Verify leaf level (level 0) against EROFS data blocks.
    let leaf_off = level_offsets.first().copied().unwrap_or(hash_block_size);
    let leaf_blocks = level_counts.first().copied().unwrap_or(0);
    verity
        .seek(SeekFrom::Start(leaf_off))
        .map_err(|e| StateError::Io(e.to_string()))?;
    let mut data_idx = 0u64;
    for _ in 0..leaf_blocks {
        verity
            .read_exact(&mut hash_buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        for slot in 0..hashes_per_block {
            let entry = hash_buf
                .get(slot * SHA256_DIGEST_BYTES..(slot + 1) * SHA256_DIGEST_BYTES)
                .ok_or_else(|| {
                    StateError::PreconditionFailed("hash block slice error".to_owned())
                })?;
            if data_idx < data_blocks {
                erofs
                    .read_exact(&mut data_buf)
                    .map_err(|e| StateError::Io(e.to_string()))?;
                let computed = hash_salted_block(salt, &data_buf);
                if computed.as_ref() != entry {
                    return Err(StateError::PreconditionFailed(
                        "dm-verity leaf hash mismatch against sysext EROFS image".to_owned(),
                    ));
                }
                data_idx = data_idx.saturating_add(1);
            } else if entry.iter().any(|&b| b != 0) {
                return Err(StateError::PreconditionFailed(
                    "dm-verity leaf hash block contains non-zero padding".to_owned(),
                ));
            }
        }
    }

    // Verify internal hash levels bottom-up.
    for lvl_idx in 1..level_counts.len() {
        let child_off = level_offsets.get(lvl_idx - 1).copied().unwrap_or(0);
        let child_count = level_counts.get(lvl_idx - 1).copied().unwrap_or(0);
        let parent_off = level_offsets.get(lvl_idx).copied().unwrap_or(0);
        let parent_count = level_counts.get(lvl_idx).copied().unwrap_or(0);
        let mut child_idx = 0u64;
        for parent_blk in 0..parent_count {
            let read_off = parent_off
                .checked_add(parent_blk.saturating_mul(hash_block_size))
                .ok_or_else(|| {
                    StateError::PreconditionFailed("dm-verity offset overflow".to_owned())
                })?;
            verity
                .seek(SeekFrom::Start(read_off))
                .map_err(|e| StateError::Io(e.to_string()))?;
            verity
                .read_exact(&mut hash_buf)
                .map_err(|e| StateError::Io(e.to_string()))?;
            for slot in 0..hashes_per_block {
                let entry = hash_buf
                    .get(slot * SHA256_DIGEST_BYTES..(slot + 1) * SHA256_DIGEST_BYTES)
                    .ok_or_else(|| {
                        StateError::PreconditionFailed("hash block slice error".to_owned())
                    })?;
                if child_idx < child_count {
                    let c_off = child_off
                        .checked_add(child_idx.saturating_mul(hash_block_size))
                        .ok_or_else(|| {
                            StateError::PreconditionFailed("dm-verity offset overflow".to_owned())
                        })?;
                    verity
                        .seek(SeekFrom::Start(c_off))
                        .map_err(|e| StateError::Io(e.to_string()))?;
                    verity
                        .read_exact(&mut child_buf)
                        .map_err(|e| StateError::Io(e.to_string()))?;
                    let computed = hash_salted_block(salt, &child_buf);
                    if computed.as_ref() != entry {
                        return Err(StateError::PreconditionFailed(
                            "dm-verity internal hash mismatch".to_owned(),
                        ));
                    }
                    child_idx = child_idx.saturating_add(1);
                } else if entry.iter().any(|&b| b != 0) {
                    return Err(StateError::PreconditionFailed(
                        "dm-verity internal hash block contains non-zero padding".to_owned(),
                    ));
                }
            }
        }
    }

    // Verify root hash block (always stored at byte offset `hash_block_size`).
    verity
        .seek(SeekFrom::Start(hash_block_size))
        .map_err(|e| StateError::Io(e.to_string()))?;
    verity
        .read_exact(&mut child_buf)
        .map_err(|e| StateError::Io(e.to_string()))?;
    let root_computed = hash_salted_block(salt, &child_buf);
    if root_computed.as_ref() != expected_root.as_slice() {
        return Err(StateError::PreconditionFailed(
            "dm-verity root hash mismatch".to_owned(),
        ));
    }
    Ok(())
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

    fn build_synthetic_verity(erofs: &[u8], salt: &[u8]) -> (Vec<u8>, String) {
        let block_size = 4_096usize;
        let data_blocks = erofs.len() / block_size;
        let per_blk = block_size / SHA256_DIGEST_BYTES;

        let mut sb = vec![0u8; block_size];
        sb[0..8].copy_from_slice(DM_VERITY_SUPER_MAGIC);
        sb[8..12].copy_from_slice(&1u32.to_le_bytes());
        sb[12..16].copy_from_slice(&1u32.to_le_bytes());
        sb[32..38].copy_from_slice(b"sha256");
        sb[64..68].copy_from_slice(&4_096u32.to_le_bytes());
        sb[68..72].copy_from_slice(&4_096u32.to_le_bytes());
        sb[72..80].copy_from_slice(&(data_blocks as u64).to_le_bytes());
        sb[80..82].copy_from_slice(&(salt.len() as u16).to_le_bytes());
        sb[DM_VERITY_SALT_OFFSET..DM_VERITY_SALT_OFFSET + salt.len()].copy_from_slice(salt);

        if data_blocks == 1 {
            let root = hash_salted_block(salt, erofs);
            let mut hex = String::with_capacity(64);
            for b in root.as_ref() {
                hex.push_str(&format!("{b:02x}"));
            }
            return (sb, hex);
        }

        let mut levels: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut cur: Vec<Vec<u8>> = (0..data_blocks)
            .map(|i| {
                hash_salted_block(salt, &erofs[i * block_size..(i + 1) * block_size])
                    .as_ref()
                    .to_vec()
            })
            .collect();
        while cur.len() > 1 {
            let mut lvl_blocks = Vec::new();
            for chunk in cur.chunks(per_blk) {
                let mut blk = vec![0u8; block_size];
                for (j, h) in chunk.iter().enumerate() {
                    blk[j * SHA256_DIGEST_BYTES..(j + 1) * SHA256_DIGEST_BYTES].copy_from_slice(h);
                }
                lvl_blocks.push(blk);
            }
            cur = lvl_blocks
                .iter()
                .map(|blk| hash_salted_block(salt, blk).as_ref().to_vec())
                .collect();
            levels.push(lvl_blocks);
        }

        let mut out = sb;
        for lvl in levels.iter().rev() {
            for blk in lvl {
                out.extend_from_slice(blk);
            }
        }
        let mut hex = String::with_capacity(64);
        for b in &cur[0] {
            hex.push_str(&format!("{b:02x}"));
        }
        (out, hex)
    }

    #[test]
    fn seals_detached_verity_verifies_merkle_tree_and_discovers_loop_slaves() {
        let dir = tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let staged_dir = dir.path().join("staged");
        fs::create_dir_all(&allowed).unwrap();

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        signers.insert(
            "ext-v".to_owned(),
            STANDARD.encode(kp.public_key().as_ref()),
        );
        let anchors = OtaTrustAnchors { signers };
        let rng = SystemRandom::new();
        let salt_rand: aws_lc_rs::rand::Random<[u8; 32]> = aws_lc_rs::rand::generate(&rng).unwrap();
        let salt = salt_rand.expose();

        // 1-block (<name>.verity build-sysext.sh layout), 2-block, and 200-block (2-level) trees.
        for (idx, nblocks) in [1usize, 2, 200].iter().enumerate() {
            let mut erofs = vec![(idx as u8).wrapping_add(7); nblocks * 4_096];
            erofs[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4]
                .copy_from_slice(&EROFS_SUPER_MAGIC_LE);
            let (verity_bytes, root_hash) = build_synthetic_verity(&erofs, &salt);
            let name = format!("ext-{nblocks}");
            let img_path = allowed.join(format!("{name}.erofs"));
            let verity_path = if idx == 0 {
                // build-sysext.sh convention: <name>.verity
                allowed.join(format!("{name}.verity"))
            } else {
                // alternate convention: <name>.erofs.verity
                allowed.join(format!("{name}.erofs.verity"))
            };
            fs::write(&img_path, &erofs).unwrap();
            fs::write(&verity_path, &verity_bytes).unwrap();
            let img_digest = digest::digest(&digest::SHA256, &erofs);
            let msg = canonical_sysext_signing_message(&name, &root_hash, img_digest.as_ref());
            let sig = kp.sign(&msg);

            let sealed = verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                name: &name,
                image_path: &img_path,
                allowed_root: &allowed,
                staged_dir: &staged_dir,
                expected_verity_root_hash: &root_hash,
                signature: sig.as_ref(),
                anchors: &anchors,
            })
            .unwrap();
            let staged_verity = sealed.staged_verity_path.unwrap();
            assert_eq!(
                staged_verity,
                PathBuf::from(format!("{}.verity", sealed.staged_image_path.display()))
            );
            assert_eq!(
                fs::metadata(&staged_verity).unwrap().permissions().mode() & 0o777,
                0o400
            );
            assert_eq!(fs::read(&staged_verity).unwrap(), verity_bytes);

            // Tampering 1 byte in detached .verity fails closed and leaves no orphan staged files.
            let before = fs::read_dir(&staged_dir).unwrap().count();
            let mut tampered = verity_bytes.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            fs::write(&verity_path, &tampered).unwrap();
            assert!(
                verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                    name: &name,
                    image_path: &img_path,
                    allowed_root: &allowed,
                    staged_dir: &staged_dir,
                    expected_verity_root_hash: &root_hash,
                    signature: sig.as_ref(),
                    anchors: &anchors,
                })
                .is_err()
            );
            assert_eq!(fs::read_dir(&staged_dir).unwrap().count(), before);

            // Wrong root hash (even with valid signature for wrong hash) fails closed.
            fs::write(&verity_path, &verity_bytes).unwrap();
            let wrong_hash = "0".repeat(64);
            let wrong_msg =
                canonical_sysext_signing_message(&name, &wrong_hash, img_digest.as_ref());
            let wrong_sig = kp.sign(&wrong_msg);
            assert!(
                verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                    name: &name,
                    image_path: &img_path,
                    allowed_root: &allowed,
                    staged_dir: &staged_dir,
                    expected_verity_root_hash: &wrong_hash,
                    signature: wrong_sig.as_ref(),
                    anchors: &anchors,
                })
                .is_err()
            );
            assert_eq!(fs::read_dir(&staged_dir).unwrap().count(), before);
        }

        // Symlinked detached .verity fails closed.
        let mut sym_erofs = synthetic_erofs_bytes();
        sym_erofs[2000] = 0x55;
        let sym_img = allowed.join("sym-ext.erofs");
        let outside_verity = dir.path().join("outside.verity");
        let (outside_vbytes, sym_root) = build_synthetic_verity(&sym_erofs, &salt);
        fs::write(&sym_img, &sym_erofs).unwrap();
        fs::write(&outside_verity, &outside_vbytes).unwrap();
        std::os::unix::fs::symlink(&outside_verity, allowed.join("sym-ext.verity")).unwrap();
        let sym_digest = digest::digest(&digest::SHA256, &sym_erofs);
        let sym_msg = canonical_sysext_signing_message("sym-ext", &sym_root, sym_digest.as_ref());
        let sym_sig = kp.sign(&sym_msg);
        assert!(
            verify_and_seal_sysext_artifact(&SysextVerifyRequest {
                name: "sym-ext",
                image_path: &sym_img,
                allowed_root: &allowed,
                staged_dir: &staged_dir,
                expected_verity_root_hash: &sym_root,
                signature: sym_sig.as_ref(),
                anchors: &anchors,
            })
            .is_err()
        );

        // Sysfs discovery returns strictly valid /dev/loop<digits> slaves.
        let sys_block = dir.path().join("sys-block");
        fs::create_dir_all(sys_block.join("dm-3/dm")).unwrap();
        fs::create_dir_all(sys_block.join("dm-3/slaves")).unwrap();
        fs::write(sys_block.join("dm-3/dm/name"), "ibitus-sysext-gpu-fw\n").unwrap();
        fs::write(sys_block.join("dm-3/slaves/loop7"), "").unwrap();
        fs::write(sys_block.join("dm-3/slaves/loop12"), "").unwrap();
        fs::write(sys_block.join("dm-3/slaves/vda1"), "").unwrap();
        fs::write(sys_block.join("dm-3/slaves/loop-bad"), "").unwrap();
        fs::create_dir_all(sys_block.join("dm-4/dm")).unwrap();
        fs::create_dir_all(sys_block.join("dm-4/slaves")).unwrap();
        fs::write(sys_block.join("dm-4/dm/name"), "other-dm\n").unwrap();
        fs::write(sys_block.join("dm-4/slaves/loop9"), "").unwrap();
        assert_eq!(
            discover_dm_loop_slaves(&sys_block, "ibitus-sysext-gpu-fw"),
            vec!["/dev/loop12".to_owned(), "/dev/loop7".to_owned()]
        );
        assert!(is_valid_loop_device("/dev/loop0"));
        assert!(!is_valid_loop_device("/dev/loop-bad"));
        assert!(!is_valid_loop_device("/dev/vda1"));

        // Cross-check against real /usr/sbin/veritysetup when available locally.
        if Path::new(DEFAULT_VERITYSETUP_BIN).exists() {
            for nblocks in [1usize, 2, 200] {
                let mut erofs = vec![0x33u8; nblocks * 4_096];
                erofs[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4]
                    .copy_from_slice(&EROFS_SUPER_MAGIC_LE);
                let real_img = dir.path().join(format!("real-{nblocks}.erofs"));
                let real_ver = dir.path().join(format!("real-{nblocks}.verity"));
                fs::write(&real_img, &erofs).unwrap();
                let out = Command::new(DEFAULT_VERITYSETUP_BIN)
                    .args([
                        "format",
                        "--data-block-size=4096",
                        "--hash-block-size=4096",
                        "--hash=sha256",
                    ])
                    .arg(&real_img)
                    .arg(&real_ver)
                    .output()
                    .unwrap();
                assert!(out.status.success());
                let stdout = String::from_utf8_lossy(&out.stdout);
                let root = stdout
                    .lines()
                    .find_map(|l| l.strip_prefix("Root hash:"))
                    .unwrap()
                    .trim()
                    .to_ascii_lowercase();
                verify_detached_verity_tree(&real_img, &real_ver, &root).unwrap();

                let mut bad_img = erofs.clone();
                bad_img[2048] ^= 0xFF;
                fs::write(&real_img, &bad_img).unwrap();
                assert!(verify_detached_verity_tree(&real_img, &real_ver, &root).is_err());
            }
        }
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

#[cfg(test)]
#[path = "sysext_tests.rs"]
mod sysext_extra_tests;
