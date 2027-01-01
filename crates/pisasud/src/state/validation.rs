// SPDX-License-Identifier: Apache-2.0
//! Identifier/digest/slot validators, atomic JSON writes, and mountinfo/dm-crypt probing.

use super::*;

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

pub(super) fn read_bounded_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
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

pub(super) fn is_encrypted_block_device(
    dev_id: &str,
    _source: &str,
    sys_block_root: &Path,
) -> bool {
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

/// Unlinks a regular non-symlink file anchored to its parent `dirfd` and `fsync`s the parent.
///
/// Missing parent directories or files are treated as idempotent no-ops (`Ok(())`). Non-regular
/// entries (including symlinks) fail closed without unlinking.
pub(crate) fn remove_regular_file_and_fsync_parent(path: &Path) -> Result<(), StateError> {
    use ibitus_cotis_rt::dirfs::{
        EntryKind, fsync_dir, open_dir_nofollow, statat_kind_nofollow, unlinkat_in_dir,
    };
    use std::io::ErrorKind;

    let Some(file_name) = path.file_name() else {
        return Err(StateError::InvalidIdentifier(path.display().to_string()));
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dirfd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(StateError::Io(err.to_string())),
    };
    match statat_kind_nofollow(dirfd.as_fd(), file_name) {
        Ok(EntryKind::RegularFile) => {}
        Ok(_) => {
            return Err(StateError::InvalidIdentifier(format!(
                "refusing to unlink non-regular file '{}'",
                path.display()
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(StateError::Io(err.to_string())),
    }
    match unlinkat_in_dir(dirfd.as_fd(), file_name, false) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(StateError::Io(err.to_string())),
    }
    fsync_dir(dirfd.as_fd()).map_err(|e| StateError::Io(e.to_string()))
}

pub(super) fn validate_snapshot_relative_path(rel: &str) -> Result<(), StateError> {
    if rel == "images/registry.json" || rel == "oquenad/node-config.json" {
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
