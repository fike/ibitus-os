// SPDX-License-Identifier: Apache-2.0
//! Symlink-safe bounded reads and multi-file atomic secret/status commits.

use super::*;

pub(super) static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Safely reads a private key regular non-symlink file up to `max_bytes`, requiring strict `0600`
/// permissions (no group/other bits), into zeroizing memory.
pub fn read_private_key_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, SvidError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SvidError::Io(format!("open '{}': {e}", path.display())))?;
    let st = fstat(&fd).map_err(|e| SvidError::Io(format!("fstat '{}': {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SvidError::Io(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(SvidError::Io(format!(
            "private key '{}' has overly permissive mode {:o} (must be 0600)",
            path.display(),
            st.st_mode & 0o777
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(SvidError::Io(format!(
            "'{}' exceeds maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SvidError::Io(format!("read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(SvidError::Io(format!(
            "'{}' exceeded maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Safely reads a regular non-symlink file up to `max_bytes` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SvidError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| SvidError::Io(format!("open '{}': {e}", path.display())))?;
    let st = fstat(&fd).map_err(|e| SvidError::Io(format!("fstat '{}': {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SvidError::Io(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(SvidError::Io(format!(
            "'{}' exceeds maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SvidError::Io(format!("read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(SvidError::Io(format!(
            "'{}' exceeded maximum read size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Reads and parses [`SvidRuntimeStatus`] safely via `O_NOFOLLOW` if present.
#[must_use]
pub fn read_svid_status(path: &Path) -> Option<SvidRuntimeStatus> {
    let bytes = read_regular_bounded(path, MAX_STATUS_READ_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Atomically writes [`SvidRuntimeStatus`] JSON (`0644`) to `path`.
pub fn write_svid_status(path: &Path, status: &SvidRuntimeStatus) -> Result<(), SvidError> {
    let mut payload = serde_json::to_vec_pretty(status)
        .map_err(|e| SvidError::Io(format!("serialize SVID status: {e}")))?;
    payload.push(b'\n');
    atomic_write_file_nofollow(path, &payload, 0o644)
}

pub(super) fn validate_write_target_nofollow(path: &Path) -> Result<(), SvidError> {
    if path.as_os_str().is_empty() {
        return Err(SvidError::InvalidConfig(
            "target file path must not be empty".to_owned(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SvidError::Io(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        )));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(SvidError::Io(format!(
            "refusing symlink parent directory '{}'",
            parent.display()
        )));
    }
    Ok(())
}

pub(super) fn stage_atomic_temp_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<PathBuf, SvidError> {
    validate_write_target_nofollow(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| SvidError::Io(format!("create parent '{}': {e}", parent.display())))?;

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("svid-file");
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| SvidError::Io(format!("create temp '{}': {e}", tmp_path.display())))?;

    let write_res = (|| -> Result<(), SvidError> {
        file.write_all(bytes)
            .map_err(|e| SvidError::Io(format!("write temp '{}': {e}", tmp_path.display())))?;
        fchmod(&file, Mode::from_raw_mode(mode))
            .map_err(|e| SvidError::Io(format!("fchmod temp '{}': {e}", tmp_path.display())))?;
        file.sync_all()
            .map_err(|e| SvidError::Io(format!("sync temp '{}': {e}", tmp_path.display())))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SvidError::Io(format!(
            "chmod temp '{}': {err}",
            tmp_path.display()
        )));
    }
    Ok(tmp_path)
}

pub(super) fn sync_parent_dir(path: &Path) {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(dir_fd) = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let dir_file = File::from(dir_fd);
        let _ = dir_file.sync_all();
    }
}

pub(super) fn snapshot_existing_secret(
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, SvidError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_regular_bounded(path, MAX_PEM_READ_BYTES)
            .map(Zeroizing::new)
            .map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SvidError::Io(format!(
            "snapshot '{}': {err}",
            path.display()
        ))),
    }
}

pub(super) fn commit_rotated_files_atomic(
    targets: &[(&Path, &[u8], u32)],
) -> Result<(), SvidError> {
    let mut snapshots = Vec::with_capacity(targets.len());
    for (path, _, _) in targets {
        snapshots.push(snapshot_existing_secret(path)?);
    }

    let mut staged: Vec<PathBuf> = Vec::with_capacity(targets.len());
    for (path, bytes, mode) in targets {
        match stage_atomic_temp_file(path, bytes, *mode) {
            Ok(tmp) => staged.push(tmp),
            Err(err) => {
                for leftover in staged {
                    let _ = fs::remove_file(&leftover);
                }
                return Err(err);
            }
        }
    }

    let mut committed_count = 0usize;
    for (idx, ((path, _, _), tmp)) in targets.iter().zip(staged.iter()).enumerate() {
        if let Err(err) = fs::rename(tmp, path) {
            for leftover in staged.iter().skip(idx) {
                let _ = fs::remove_file(leftover);
            }
            for back in 0..committed_count {
                let (prev_path, _, prev_mode) = targets[back];
                match &snapshots[back] {
                    Some(prev_bytes) => {
                        let _ = atomic_write_file_nofollow(prev_path, prev_bytes, prev_mode);
                    }
                    None => {
                        let _ = fs::remove_file(prev_path);
                    }
                }
                sync_parent_dir(prev_path);
            }
            return Err(SvidError::Io(format!(
                "rename '{}' -> '{}' failed (rolled back {committed_count} file(s)): {err}",
                tmp.display(),
                path.display()
            )));
        }
        committed_count = committed_count.saturating_add(1);
    }

    for (path, _, _) in targets {
        sync_parent_dir(path);
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` using an `O_NOFOLLOW | O_EXCL` temporary file in the same
/// parent directory, explicit `fchmod` (`mode`), `sync_all()`, and `rename()`.
pub fn atomic_write_file_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SvidError> {
    let tmp_path = stage_atomic_temp_file(path, bytes, mode)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SvidError::Io(format!(
            "rename '{}' -> '{}': {err}",
            tmp_path.display(),
            path.display()
        )));
    }
    sync_parent_dir(path);
    Ok(())
}
