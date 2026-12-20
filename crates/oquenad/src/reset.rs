// SPDX-License-Identifier: Apache-2.0
//! Remote cryptographic wipe and factory-reset primitives for `oquenad` (`#29`).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::rand::SystemRandom;

/// Default runtime marker instructing Day-0/boot tooling to enter Maintenance Mode.
pub const DEFAULT_MAINTENANCE_MARKER_PATH: &str = "/run/ibitus/maintenance.mode";
/// Default TPM 2.0 PCR-sealed LUKS2 blob path on the ESP.
pub const DEFAULT_TPM_SEALED_BLOB_PATH: &str = "/boot/efi/EFI/ibitus/state-luks.sealed";
/// Default persistent state directory root.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/ibitus";
/// LUKS2 primary magic bytes (`"LUKS\xba\xbe"`).
const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const MIN_LUKS2_HEADER_BYTES: u64 = 16_384;
const MAX_LUKS2_HEADER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ERASE_REGION_BYTES: u64 = 65_536;
const MAX_RANDOM_OVERWRITE_FILE_BYTES: u64 = 1024 * 1024;
const RANDOM_CHUNK_BYTES: usize = 4_096;

static MARKER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Configurable target paths for remote cryptographic wipe and factory reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetConfig {
    /// Persistent state directory root (default `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Optional raw LUKS2 block device or image path whose headers will be cryptographically erased.
    pub luks_device: Option<PathBuf>,
    /// TPM 2.0 PCR-sealed LUKS2 blob path on the ESP.
    pub tpm_sealed_blob_path: PathBuf,
    /// Maintenance-mode marker JSON path written when `reboot_to_maintenance` is requested.
    pub maintenance_marker_path: PathBuf,
}

impl Default for ResetConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            luks_device: None,
            tpm_sealed_blob_path: PathBuf::from(DEFAULT_TPM_SEALED_BLOB_PATH),
            maintenance_marker_path: PathBuf::from(DEFAULT_MAINTENANCE_MARKER_PATH),
        }
    }
}

/// Validates that `confirmation_token` strictly equals `RESET:<node_id>`.
pub fn validate_reset_confirmation(node_id: &str, token: &str) -> Result<(), String> {
    let trimmed_id = node_id.trim();
    if trimmed_id.is_empty() {
        return Err("node_id is empty; refusing factory reset".to_owned());
    }
    let expected = format!("RESET:{trimmed_id}");
    if token != expected {
        return Err(format!(
            "invalid confirmation_token (expected exact '{expected}')"
        ));
    }
    Ok(())
}

/// Cryptographically erases the primary and secondary LUKS2 header regions at `path`
/// by overwriting them with CSPRNG bytes via `O_NOFOLLOW | O_CLOEXEC`.
///
/// Returns `Ok(false)` when `path` does not exist; fails closed if `path` exists but is
/// a symlink, special non-block file, or does not start with a valid LUKS2 v2 header.
pub fn crypto_erase_luks2_header(path: &Path) -> Result<bool, String> {
    let mut file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("open LUKS2 target '{}': {err}", path.display())),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("stat LUKS2 target '{}': {e}", path.display()))?;
    let ft = meta.file_type();
    if !ft.is_file() && !ft.is_block_device() {
        return Err(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        ));
    }

    let mut hdr_prefix = Vec::with_capacity(16);
    Read::by_ref(&mut file)
        .take(16)
        .read_to_end(&mut hdr_prefix)
        .map_err(|e| format!("read LUKS2 header '{}': {e}", path.display()))?;
    if hdr_prefix.len() < 16 || hdr_prefix.get(0..6) != Some(LUKS2_MAGIC.as_slice()) {
        return Err(format!(
            "target '{}' does not contain a valid LUKS2 magic header",
            path.display()
        ));
    }
    let version = u16::from_be_bytes([
        hdr_prefix.get(6).copied().unwrap_or(0),
        hdr_prefix.get(7).copied().unwrap_or(0),
    ]);
    if version != 2 {
        return Err(format!(
            "target '{}' has unsupported LUKS version {version} (expected 2)",
            path.display()
        ));
    }
    let hdr_size = u64::from_be_bytes([
        hdr_prefix.get(8).copied().unwrap_or(0),
        hdr_prefix.get(9).copied().unwrap_or(0),
        hdr_prefix.get(10).copied().unwrap_or(0),
        hdr_prefix.get(11).copied().unwrap_or(0),
        hdr_prefix.get(12).copied().unwrap_or(0),
        hdr_prefix.get(13).copied().unwrap_or(0),
        hdr_prefix.get(14).copied().unwrap_or(0),
        hdr_prefix.get(15).copied().unwrap_or(0),
    ]);
    if !(MIN_LUKS2_HEADER_BYTES..=MAX_LUKS2_HEADER_BYTES).contains(&hdr_size)
        || !hdr_size.is_power_of_two()
    {
        return Err(format!(
            "target '{}' has invalid LUKS2 hdr_size {hdr_size}",
            path.display()
        ));
    }

    let erase_len = hdr_size.min(MAX_ERASE_REGION_BYTES);
    let rng = SystemRandom::new();
    let total_len = if ft.is_block_device() {
        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("seek LUKS2 target '{}': {e}", path.display()))?
    } else {
        meta.len()
    };

    overwrite_region_random(&mut file, 0, erase_len, &rng)?;
    if total_len >= hdr_size.saturating_add(erase_len) {
        overwrite_region_random(&mut file, hdr_size, erase_len, &rng)?;
    }
    file.sync_all()
        .map_err(|e| format!("sync LUKS2 target '{}': {e}", path.display()))?;
    Ok(true)
}

/// Overwrites and unlinks TPM-sealed blobs, Factotum keys, AK blobs, and gateway keys.
pub fn clear_tpm_seal_artifacts(
    sealed_blob_path: &Path,
    state_dir: &Path,
) -> Result<usize, String> {
    let rng = SystemRandom::new();
    let targets = [
        sealed_blob_path.to_path_buf(),
        state_dir.join("pisasu/luks-tpm2.token"),
        state_dir.join("pisasu/recovery-escrow.json"),
        state_dir.join("aron/factotum.sealed"),
        state_dir.join("aron/factotum.key"),
        state_dir.join("aron/ak.blob"),
        state_dir.join("oquenad/server.key"),
    ];
    let mut removed = 0usize;
    for path in &targets {
        if shred_and_unlink_regular_file(path, &rng)? {
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// Recursively wipes known persistent state subdirectories under `state_dir` without
/// following symlinks or deleting `state_dir` itself.
pub fn wipe_state_directory(state_dir: &Path) -> Result<usize, String> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let rng = SystemRandom::new();
    let mut removed = 0usize;
    for sub in [
        "volumes", "images", "cotes", "aron", "pisasu", "pisan", "oquenad", "ntpd-rs", "tecus",
    ] {
        let dir = state_dir.join(sub);
        let meta = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("stat '{}': {err}", dir.display())),
        };
        if meta.file_type().is_symlink() {
            fs::remove_file(&dir)
                .map_err(|e| format!("remove symlink '{}': {e}", dir.display()))?;
            removed = removed.saturating_add(1);
            continue;
        }
        if meta.file_type().is_dir() {
            removed = removed.saturating_add(wipe_dir_contents(&dir, &rng)?);
            fs::remove_dir(&dir).map_err(|e| format!("remove dir '{}': {e}", dir.display()))?;
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// Atomically writes the Maintenance Mode JSON marker (`0o644`).
pub fn write_maintenance_marker(path: &Path, reason: &str) -> Result<(), String> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)
            .map_err(|e| format!("create marker dir '{}': {e}", dir.display()))?;
    }
    let seq = MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".maintenance.mode.tmp.{}.{seq}", std::process::id());
    let tmp = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    let payload = serde_json::json!({
        "maintenance": true,
        "reason": reason,
    });
    let encoded =
        serde_json::to_vec(&payload).map_err(|e| format!("serialize maintenance marker: {e}"))?;

    let res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| format!("create marker temp '{}': {e}", tmp.display()))?;
        f.write_all(&encoded)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write marker temp '{}': {e}", tmp.display()))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| format!("rename marker '{}': {e}", path.display()))
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn overwrite_region_random(
    file: &mut fs::File,
    offset: u64,
    length: u64,
    rng: &SystemRandom,
) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek offset {offset}: {e}"))?;
    let mut remaining = length;
    while remaining > 0 {
        let chunk = aws_lc_rs::rand::generate::<[u8; RANDOM_CHUNK_BYTES]>(rng)
            .map_err(|_| "CSPRNG wipe generation failed".to_owned())?
            .expose();
        let take =
            usize::try_from(remaining.min(u64::try_from(RANDOM_CHUNK_BYTES).unwrap_or(4_096)))
                .unwrap_or(RANDOM_CHUNK_BYTES);
        let slice = chunk
            .get(..take)
            .ok_or_else(|| "random wipe slice out of bounds".to_owned())?;
        file.write_all(slice)
            .map_err(|e| format!("write random wipe bytes: {e}"))?;
        remaining = remaining.saturating_sub(u64::try_from(take).unwrap_or(0));
    }
    Ok(())
}

fn shred_and_unlink_regular_file(path: &Path, rng: &SystemRandom) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("stat '{}': {err}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink during cryptographic wipe: '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let file_len = meta.len();
    if file_len > 0 && file_len <= MAX_RANDOM_OVERWRITE_FILE_BYTES {
        let mut f = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("open '{}' for shred: {e}", path.display()))?;
        overwrite_region_random(&mut f, 0, file_len, rng)?;
        let _ = f.sync_all();
    }
    fs::remove_file(path).map_err(|e| format!("unlink '{}': {e}", path.display()))?;
    Ok(true)
}

fn wipe_dir_contents(dir: &Path, rng: &SystemRandom) -> Result<usize, String> {
    let mut count = 0usize;
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir '{}': {e}", dir.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry '{}': {e}", dir.display()))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("stat '{}': {err}", path.display())),
        };
        if meta.file_type().is_symlink() {
            fs::remove_file(&path)
                .map_err(|e| format!("unlink symlink '{}': {e}", path.display()))?;
            count = count.saturating_add(1);
        } else if meta.file_type().is_dir() {
            count = count.saturating_add(wipe_dir_contents(&path, rng)?);
            fs::remove_dir(&path).map_err(|e| format!("rmdir '{}': {e}", path.display()))?;
            count = count.saturating_add(1);
        } else if meta.file_type().is_file() {
            let _ = shred_and_unlink_regular_file(&path, rng)?;
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn synthetic_luks2_image() -> Vec<u8> {
        let mut buf = vec![0x11u8; 65_536];
        buf[0..6].copy_from_slice(LUKS2_MAGIC);
        buf[6..8].copy_from_slice(&2u16.to_be_bytes());
        buf[8..16].copy_from_slice(&16_384u64.to_be_bytes());
        buf[16_384..16_390].copy_from_slice(b"BACKUP");
        buf
    }

    #[test]
    fn validates_exact_reset_confirmation_token() {
        assert!(validate_reset_confirmation("node-01", "RESET:node-01").is_ok());
        assert!(validate_reset_confirmation("node-01", "").is_err());
        assert!(validate_reset_confirmation("node-01", "RESET:node-02").is_err());
        assert!(validate_reset_confirmation("node-01", " RESET:node-01 ").is_err());
        assert!(validate_reset_confirmation("", "RESET:").is_err());
    }

    #[test]
    fn crypto_erases_luks2_primary_and_backup_headers_and_rejects_invalid_targets() {
        let dir = tempdir().unwrap();
        assert!(!crypto_erase_luks2_header(&dir.path().join("absent.img")).unwrap());

        let luks_path = dir.path().join("vda6.luks");
        fs::write(&luks_path, synthetic_luks2_image()).unwrap();
        assert!(crypto_erase_luks2_header(&luks_path).unwrap());
        let after = fs::read(&luks_path).unwrap();
        assert_ne!(&after[0..6], LUKS2_MAGIC);
        assert_ne!(&after[16_384..16_390], b"BACKUP");

        let plain = dir.path().join("plain.img");
        fs::write(&plain, b"not-a-luks-device").unwrap();
        assert!(crypto_erase_luks2_header(&plain).is_err());

        let link = dir.path().join("luks.link");
        std::os::unix::fs::symlink(&luks_path, &link).unwrap();
        assert!(crypto_erase_luks2_header(&link).is_err());
    }

    #[test]
    fn clears_tpm_artifacts_wipes_state_dirs_and_writes_maintenance_marker() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let sealed = dir.path().join("state-luks.sealed");
        fs::write(&sealed, b"sealed-blob").unwrap();
        fs::create_dir_all(state_dir.join("pisasu")).unwrap();
        fs::create_dir_all(state_dir.join("aron")).unwrap();
        fs::create_dir_all(state_dir.join("oquenad")).unwrap();
        fs::create_dir_all(state_dir.join("volumes/vol-a")).unwrap();
        fs::write(state_dir.join("pisasu/luks-tpm2.token"), b"tok").unwrap();
        fs::write(state_dir.join("aron/factotum.sealed"), b"key").unwrap();
        fs::write(state_dir.join("oquenad/server.key"), b"srv").unwrap();
        fs::write(state_dir.join("volumes/vol-a/data.bin"), b"payload").unwrap();

        let cleared = clear_tpm_seal_artifacts(&sealed, &state_dir).unwrap();
        assert_eq!(cleared, 4);
        assert!(!sealed.exists());
        assert!(!state_dir.join("aron/factotum.sealed").exists());

        let wiped = wipe_state_directory(&state_dir).unwrap();
        assert!(wiped > 0);
        assert!(state_dir.exists());
        assert!(!state_dir.join("volumes").exists());
        assert!(!state_dir.join("pisasu").exists());

        // Symlink refusal during TPM artifact shredding.
        let victim = dir.path().join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, &sealed).unwrap();
        assert!(clear_tpm_seal_artifacts(&sealed, &state_dir).is_err());
        assert!(victim.exists());

        let marker = dir.path().join("run/maintenance.mode");
        write_maintenance_marker(&marker, "decommission").unwrap();
        let parsed: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
        assert_eq!(parsed["maintenance"], true);
        assert_eq!(parsed["reason"], "decommission");
    }
}
