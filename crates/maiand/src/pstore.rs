// SPDX-License-Identifier: Apache-2.0
//! Bounded kernel `pstore` / `ramoops` crash dump collector and redacted archive (`maiand`).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest;
use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow, statat_nofollow, unlinkat_in_dir};
use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::PstoreCrashEntry;
use rustix::fs::{FileType, Mode, OFlags, fchmod, open, openat};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bundle::{sanitize_text, truncate_utf8};

/// Maximum bytes read from a single `pstore` / `ramoops` entry (`4 MiB`).
pub const MAX_PSTORE_ENTRY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of `pstore` entries collected per pass and retained in `index.json`.
pub const MAX_PSTORE_ENTRIES: usize = 64;

/// Maximum cumulative bytes retained across archived `pstore` files (`16 MiB`).
pub const MAX_PSTORE_ARCHIVE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum cumulative bytes exported from archived `pstore` dumps (`16 MiB`, newest-first).
pub const MAX_PSTORE_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

const MAX_INDEX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRY_NAME_BYTES: usize = 64;
const MAX_ALLOC_ATTEMPTS: usize = 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors produced while collecting or reading archived `pstore` crash dumps.
#[derive(Debug, Error)]
pub enum PstoreError {
    /// Refused unsafe path or symlink inside `pstore_dir` or archive directory.
    #[error("unsafe pstore path: {0}")]
    UnsafePath(String),
    /// Filesystem I/O failure.
    #[error("pstore I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Index serialization/deserialization failure.
    #[error("pstore index JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PstoreIndex {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    entries: Vec<ArchivedCrashRecord>,
}

const fn default_schema_version() -> u32 {
    1
}

impl Default for PstoreIndex {
    fn default() -> Self {
        Self {
            schema_version: 1,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ArchivedCrashRecord {
    entry_name: String,
    #[serde(default)]
    source_name: String,
    collected_unix_ms: u64,
    size_bytes: u64,
    sha256_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_mtime: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_mtime_nsec: Option<u64>,
}

impl From<&ArchivedCrashRecord> for PstoreCrashEntry {
    fn from(rec: &ArchivedCrashRecord) -> Self {
        Self {
            entry_name: rec.entry_name.clone(),
            collected_unix_ms: rec.collected_unix_ms,
            size_bytes: rec.size_bytes,
            sha256_digest: rec.sha256_digest.clone(),
        }
    }
}

/// Returns the crash archive directory `<state_dir>/maiand/crashes`.
#[must_use]
pub fn crashes_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("maiand").join("crashes")
}

/// Collects regular non-symlink crash dumps from `pstore_dir`, redacts secrets, archives them
/// atomically (`0600`) under `<state_dir>/maiand/crashes`, updates `index.json` (retaining the
/// newest `MAX_PSTORE_ENTRIES`), and removes source files only after `sync_all()` succeeds when
/// `clear_after_archive` is `true`.
pub fn collect_pstore_crashes(
    pstore_dir: &Path,
    state_dir: &Path,
    clear_after_archive: bool,
) -> Result<Vec<PstoreCrashEntry>, PstoreError> {
    let pstore_dirfd = match open_dir_nofollow(pstore_dir) {
        Ok(fd) => fd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err)
            if matches!(
                err.raw_os_error().map(rustix::io::Errno::from_raw_os_error),
                Some(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
            ) =>
        {
            return Err(PstoreError::UnsafePath(pstore_dir.display().to_string()));
        }
        Err(err) => return Err(PstoreError::Io(err)),
    };

    let source_names = list_pstore_sources_by_mtime(pstore_dir, pstore_dirfd.as_fd())?;
    if source_names.is_empty() {
        return Ok(Vec::new());
    }

    let archive_dir = ensure_crashes_dir(state_dir)?;
    let arch_dirfd = open_dir_nofollow(&archive_dir).map_err(PstoreError::Io)?;
    let index_path = archive_dir.join("index.json");
    let mut index = load_index(&index_path)?;
    let mut newly_collected = Vec::new();
    sweep_orphan_archive_files(&archive_dir, arch_dirfd.as_fd(), &index);

    for source_name in source_names {
        let src_stat = statat_nofollow(pstore_dirfd.as_fd(), OsStr::new(&source_name)).ok();
        if !clear_after_archive
            && let Some(ref st) = src_stat
            && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && let Some(existing) = index.entries.iter().find(|e| {
                e.source_name == source_name
                    && e.source_dev == Some(st.st_dev)
                    && e.source_ino == Some(st.st_ino)
                    && e.source_size == Some(u64::try_from(st.st_size.max(0)).unwrap_or(u64::MAX))
                    && e.source_mtime == Some(st.st_mtime)
                    && e.source_mtime_nsec == Some(st.st_mtime_nsec)
            })
            && is_safe_entry_name(&existing.entry_name)
            && matches!(
                statat_nofollow(arch_dirfd.as_fd(), OsStr::new(&existing.entry_name)),
                Ok(arch_st) if FileType::from_raw_mode(arch_st.st_mode) == FileType::RegularFile
            )
        {
            continue;
        }
        let Some((raw_bytes, src_id)) = read_regular_at_nofollow(
            pstore_dirfd.as_fd(),
            OsStr::new(&source_name),
            MAX_PSTORE_ENTRY_BYTES,
        )?
        else {
            continue;
        };

        let raw_text = String::from_utf8_lossy(&raw_bytes);
        let sanitized = truncate_utf8(&sanitize_text(&raw_text), MAX_PSTORE_ENTRY_BYTES);
        let sanitized_bytes = sanitized.as_bytes();
        let sha256_digest = sha256_hex(sanitized_bytes);

        if let Some(dup_idx) = index
            .entries
            .iter()
            .position(|e| e.source_name == source_name && e.sha256_digest == sha256_digest)
        {
            let existing_name = index.entries[dup_idx].entry_name.clone();
            let verified = is_safe_entry_name(&existing_name)
                && matches!(
                    read_regular_at_nofollow(
                        arch_dirfd.as_fd(),
                        OsStr::new(&existing_name),
                        MAX_PSTORE_ENTRY_BYTES
                    ),
                    Ok(Some((archived, _))) if sha256_hex(&archived) == sha256_digest
                );
            if verified {
                if clear_after_archive {
                    unlink_matching_source(pstore_dirfd.as_fd(), &source_name, src_id);
                }
                continue;
            }
            // Stale index record (missing or corrupted archive file); remove and re-archive.
            index.entries.remove(dup_idx);
        }

        let collected_unix_ms = now_unix_ms();
        let entry_name = allocate_archive_filename(
            arch_dirfd.as_fd(),
            &index,
            &source_name,
            collected_unix_ms,
            &sha256_digest,
        )?;
        let dest_path = archive_dir.join(&entry_name);

        atomic_write_0600(&dest_path, sanitized_bytes)?;

        let rec = ArchivedCrashRecord {
            entry_name: entry_name.clone(),
            source_name: source_name.clone(),
            collected_unix_ms,
            size_bytes: u64::try_from(sanitized_bytes.len()).unwrap_or(u64::MAX),
            sha256_digest: sha256_digest.clone(),
            source_dev: src_stat.as_ref().map(|s| s.st_dev),
            source_ino: src_stat.as_ref().map(|s| s.st_ino),
            source_size: src_stat
                .as_ref()
                .map(|s| u64::try_from(s.st_size.max(0)).unwrap_or(u64::MAX)),
            source_mtime: src_stat.as_ref().map(|s| s.st_mtime),
            source_mtime_nsec: src_stat.as_ref().map(|s| s.st_mtime_nsec),
        };
        newly_collected.push(PstoreCrashEntry::from(&rec));
        index.entries.push(rec);

        evict_excess_entries(arch_dirfd.as_fd(), &mut index, &index_path)?;

        if clear_after_archive {
            unlink_matching_source(pstore_dirfd.as_fd(), &source_name, src_id);
        }
    }

    Ok(newly_collected)
}

fn list_pstore_sources_by_mtime(
    pstore_dir: &Path,
    pstore_dirfd: BorrowedFd<'_>,
) -> Result<Vec<String>, PstoreError> {
    let dir_entries = match fs::read_dir(pstore_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(PstoreError::Io(err)),
    };

    let mut keyed: Vec<(i64, u64, String)> = Vec::new();
    for entry_res in dir_entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(st) = statat_nofollow(pstore_dirfd, OsStr::new(&name_str)) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        keyed.push((st.st_mtime, st.st_mtime_nsec, name_str));
    }
    // Sort newest-first before truncating to MAX_PSTORE_ENTRIES, then reverse to oldest-first
    // so index eviction always discards the oldest records.
    keyed.sort_by(|a, b| (b.0, b.1, b.2.as_str()).cmp(&(a.0, a.1, a.2.as_str())));
    keyed.truncate(MAX_PSTORE_ENTRIES);
    keyed.reverse();
    Ok(keyed.into_iter().map(|(_, _, name)| name).collect())
}

fn sweep_orphan_archive_files(archive_dir: &Path, arch_dirfd: BorrowedFd<'_>, index: &PstoreIndex) {
    let referenced: HashSet<&str> = index
        .entries
        .iter()
        .map(|e| e.entry_name.as_str())
        .collect();
    let Ok(entries) = fs::read_dir(archive_dir) else {
        return;
    };
    let mut removed_any = false;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name == "index.json" || name.starts_with(".tmp-") || referenced.contains(name) {
            continue;
        }
        let Ok(st) = statat_nofollow(arch_dirfd, OsStr::new(name)) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        if unlinkat_in_dir(arch_dirfd, OsStr::new(name), false).is_ok() {
            removed_any = true;
        }
    }
    if removed_any {
        let _ = fsync_dir(arch_dirfd);
    }
}

fn evict_excess_entries(
    arch_dirfd: BorrowedFd<'_>,
    index: &mut PstoreIndex,
    index_path: &Path,
) -> Result<(), PstoreError> {
    let max_total = u64::try_from(MAX_PSTORE_ARCHIVE_TOTAL_BYTES).unwrap_or(u64::MAX);
    let mut total_bytes: u64 = index
        .entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
    let mut evicted: Vec<ArchivedCrashRecord> = Vec::new();
    while index.entries.len() > MAX_PSTORE_ENTRIES
        || (total_bytes > max_total && index.entries.len() > 1)
    {
        let old = index.entries.remove(0);
        total_bytes = total_bytes.saturating_sub(old.size_bytes);
        evicted.push(old);
    }

    // Persist updated index.json BEFORE unlinking evicted archive files.
    let index_bytes = serde_json::to_vec_pretty(index)?;
    atomic_write_0600(index_path, &index_bytes)?;

    if !evicted.is_empty() {
        for old in evicted {
            if is_safe_entry_name(&old.entry_name)
                && let Err(err) = unlinkat_in_dir(arch_dirfd, OsStr::new(&old.entry_name), false)
            {
                tracing::warn!(
                    entry = %old.entry_name,
                    error = %err,
                    "failed unlinking evicted pstore archive file"
                );
            }
        }
        if let Err(err) = fsync_dir(arch_dirfd) {
            tracing::warn!(error = %err, "failed fsyncing archive dir after eviction");
        }
    }
    Ok(())
}

/// Lists archived `pstore` crash entries from `<state_dir>/maiand/crashes/index.json`
/// (newest up to `MAX_PSTORE_ENTRIES`).
pub fn list_archived_pstore_crashes(
    state_dir: &Path,
) -> Result<Vec<PstoreCrashEntry>, PstoreError> {
    let Some(archive_dir) = validate_existing_crashes_dir(state_dir)? else {
        return Ok(Vec::new());
    };
    let index_path = archive_dir.join("index.json");
    let index = load_index(&index_path)?;
    Ok(index
        .entries
        .iter()
        .rev()
        .take(MAX_PSTORE_ENTRIES)
        .rev()
        .map(PstoreCrashEntry::from)
        .collect())
}

/// Streams archived redacted `pstore` dump payloads one file at a time (newest-first) within
/// `max_total_bytes` so support-bundle generation never buffers all dumps simultaneously in RAM.
pub fn for_each_archived_pstore_dump<F>(
    state_dir: &Path,
    max_total_bytes: usize,
    mut on_entry: F,
) -> Result<(), PstoreError>
where
    F: FnMut(&str, &[u8]) -> Result<(), PstoreError>,
{
    let Some(archive_dir) = validate_existing_crashes_dir(state_dir)? else {
        return Ok(());
    };
    let arch_dirfd = open_dir_nofollow(&archive_dir).map_err(PstoreError::Io)?;
    let entries = list_archived_pstore_crashes(state_dir)?;
    let mut remaining = max_total_bytes;
    for entry in entries.into_iter().rev() {
        if remaining == 0 {
            break;
        }
        if !is_safe_entry_name(&entry.entry_name) {
            continue;
        }
        let max_for_file = remaining.min(MAX_PSTORE_ENTRY_BYTES);
        let Ok(st) = statat_nofollow(arch_dirfd.as_fd(), OsStr::new(&entry.entry_name)) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        let file_size = usize::try_from(st.st_size.max(0)).unwrap_or(usize::MAX);
        if file_size > max_for_file {
            continue;
        }
        if let Some((bytes, _)) = read_regular_at_nofollow(
            arch_dirfd.as_fd(),
            OsStr::new(&entry.entry_name),
            max_for_file,
        )? {
            if bytes.len() > remaining {
                continue;
            }
            remaining = remaining.saturating_sub(bytes.len());
            on_entry(&entry.entry_name, &bytes)?;
        }
    }
    Ok(())
}

/// Reads archived redacted `pstore` dump payloads (newest-first, cumulatively capped at
/// [`MAX_PSTORE_BUNDLE_BYTES`]) for inclusion in `GenerateSupportBundle`.
pub fn read_archived_pstore_dumps(state_dir: &Path) -> Result<Vec<(String, Vec<u8>)>, PstoreError> {
    let mut dumps = Vec::new();
    for_each_archived_pstore_dump(state_dir, MAX_PSTORE_BUNDLE_BYTES, |name, bytes| {
        dumps.push((name.to_owned(), bytes.to_vec()));
        Ok(())
    })?;
    Ok(dumps)
}

fn validate_existing_crashes_dir(state_dir: &Path) -> Result<Option<PathBuf>, PstoreError> {
    let maiand_dir = state_dir.join("maiand");
    let crashes = maiand_dir.join("crashes");
    for dir in [&maiand_dir, &crashes] {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PstoreError::UnsafePath(dir.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PstoreError::Io(err)),
        }
    }
    Ok(Some(crashes))
}

fn ensure_crashes_dir(state_dir: &Path) -> Result<PathBuf, PstoreError> {
    let maiand_dir = state_dir.join("maiand");
    let crashes = maiand_dir.join("crashes");
    for dir in [&maiand_dir, &crashes] {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PstoreError::UnsafePath(dir.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
            }
            Err(err) => return Err(PstoreError::Io(err)),
        }
        let dir_fd = open_dir_nofollow(dir).map_err(|err| {
            if matches!(
                err.raw_os_error().map(rustix::io::Errno::from_raw_os_error),
                Some(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
            ) {
                PstoreError::UnsafePath(dir.display().to_string())
            } else {
                PstoreError::Io(err)
            }
        })?;
        let st =
            rustix::fs::fstat(&dir_fd).map_err(|e| PstoreError::Io(std::io::Error::from(e)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(PstoreError::UnsafePath(dir.display().to_string()));
        }
        if (st.st_mode & 0o777) != 0o700 {
            fchmod(&dir_fd, Mode::from_raw_mode(0o700))
                .map_err(|e| PstoreError::Io(std::io::Error::from(e)))?;
        }
    }
    Ok(crashes)
}

fn load_index(index_path: &Path) -> Result<PstoreIndex, PstoreError> {
    let max = usize::try_from(MAX_INDEX_BYTES).unwrap_or(1024 * 1024);
    let Some(bytes) = read_regular_nofollow(index_path, max)? else {
        return Ok(PstoreIndex::default());
    };
    if bytes.is_empty() {
        return Ok(PstoreIndex::default());
    }
    let idx: PstoreIndex = serde_json::from_slice(&bytes)?;
    Ok(idx)
}

type InodeId = (u64, u64);
type ReadRegularEntry = (Vec<u8>, InodeId);

fn unlink_matching_source(dirfd: BorrowedFd<'_>, name: &str, expected_id: InodeId) {
    let os_name = OsStr::new(name);
    let Ok(st) = statat_nofollow(dirfd, os_name) else {
        tracing::warn!(entry = %name, "failed statting pstore source before unlink");
        return;
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || (st.st_dev, st.st_ino) != expected_id
    {
        tracing::warn!(
            entry = %name,
            "refusing to unlink pstore source whose inode identity or file type changed"
        );
        return;
    }
    if let Err(err) = unlinkat_in_dir(dirfd, os_name, false) {
        tracing::warn!(
            entry = %name,
            error = %err,
            "archived pstore dump but failed removing volatile source file"
        );
    }
}

fn read_regular_at_nofollow(
    dirfd: BorrowedFd<'_>,
    name: &OsStr,
    max_bytes: usize,
) -> Result<Option<ReadRegularEntry>, PstoreError> {
    let fd = match openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
        Err(err) if err == rustix::io::Errno::LOOP => {
            return Err(PstoreError::UnsafePath(name.to_string_lossy().into_owned()));
        }
        Err(err) => return Err(PstoreError::Io(std::io::Error::from(err))),
    };
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PstoreError::UnsafePath(name.to_string_lossy().into_owned()));
    }
    let id = (meta.dev(), meta.ino());
    let cap = meta.len().min(u64::try_from(max_bytes).unwrap_or(u64::MAX));
    let mut buf = Vec::with_capacity(usize::try_from(cap).unwrap_or(0));
    file.take(u64::try_from(max_bytes).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)?;
    Ok(Some((buf, id)))
}

fn read_regular_nofollow(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, PstoreError> {
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
        Err(err) if err == rustix::io::Errno::LOOP => {
            return Err(PstoreError::UnsafePath(path.display().to_string()));
        }
        Err(err) => return Err(PstoreError::Io(std::io::Error::from(err))),
    };
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PstoreError::UnsafePath(path.display().to_string()));
    }
    let cap = meta.len().min(u64::try_from(max_bytes).unwrap_or(u64::MAX));
    let mut buf = Vec::with_capacity(usize::try_from(cap).unwrap_or(0));
    file.take(u64::try_from(max_bytes).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)?;
    Ok(Some(buf))
}

fn atomic_write_0600(dest: &Path, data: &[u8]) -> Result<(), PstoreError> {
    let parent = dest.parent().ok_or_else(|| {
        PstoreError::UnsafePath(format!("missing parent directory for {}", dest.display()))
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mode = Mode::from_raw_mode(0o600);
    let fd = open(
        &tmp_path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| PstoreError::Io(std::io::Error::from(e)))?;

    if let Err(err) = fchmod(&fd, mode) {
        drop(fd);
        let _ = fs::remove_file(&tmp_path);
        return Err(PstoreError::Io(std::io::Error::from(err)));
    }

    let mut file = File::from(fd);
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(PstoreError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PstoreError::Io(err));
    }

    let dir_fd = open_dir_nofollow(parent).map_err(PstoreError::Io)?;
    fsync_dir(dir_fd.as_fd()).map_err(PstoreError::Io)?;
    Ok(())
}

fn allocate_archive_filename(
    arch_dirfd: BorrowedFd<'_>,
    index: &PstoreIndex,
    source_name: &str,
    collected_unix_ms: u64,
    sha256_digest: &str,
) -> Result<String, PstoreError> {
    let existing: HashSet<&str> = index
        .entries
        .iter()
        .map(|e| e.entry_name.as_str())
        .collect();
    let is_free = |cand: &str| {
        is_safe_entry_name(cand)
            && !existing.contains(cand)
            && matches!(
                statat_nofollow(arch_dirfd, OsStr::new(cand)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
    };
    let stem = sanitize_stem(source_name);
    let base_candidate = format_txt_name(&stem, None);
    if is_free(&base_candidate) {
        return Ok(base_candidate);
    }
    let short_hash: String = sha256_digest.chars().take(8).collect();
    let suffix = format!("{collected_unix_ms}-{short_hash}");
    let unique_candidate = format_txt_name(&stem, Some(&suffix));
    if is_free(&unique_candidate) {
        return Ok(unique_candidate);
    }
    for _ in 0..MAX_ALLOC_ATTEMPTS {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let cand = format_txt_name(&stem, Some(&format!("{collected_unix_ms}-{seq}")));
        if is_free(&cand) {
            return Ok(cand);
        }
    }
    Err(PstoreError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted pstore archive filename allocation attempts",
    )))
}

fn sanitize_stem(raw: &str) -> String {
    let without_ext = raw.strip_suffix(".txt").unwrap_or(raw);
    let cleaned: String = without_ext
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "crash".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_txt_name(stem: &str, suffix: Option<&str>) -> String {
    let ext = ".txt";
    match suffix {
        None => {
            let max_stem = MAX_ENTRY_NAME_BYTES.saturating_sub(ext.len());
            let clipped: String = stem.chars().take(max_stem).collect();
            format!("{clipped}{ext}")
        }
        Some(suf) => {
            let max_stem = MAX_ENTRY_NAME_BYTES
                .saturating_sub(ext.len())
                .saturating_sub(suf.len())
                .saturating_sub(1);
            let clipped: String = stem.chars().take(max_stem.max(1)).collect();
            let full = format!("{clipped}-{suf}{ext}");
            if full.len() <= MAX_ENTRY_NAME_BYTES {
                full
            } else {
                let fallback_max = MAX_ENTRY_NAME_BYTES.saturating_sub(ext.len());
                let clipped_suf: String = suf.chars().take(fallback_max).collect();
                format!("{clipped_suf}{ext}")
            }
        }
    }
}

fn is_safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ENTRY_NAME_BYTES
        && !name.starts_with('.')
        && name != "index.json"
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for b in d.as_ref() {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rcgen::KeyPair;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn collects_redacts_archives_0600_and_clears_pstore_only_after_sync() {
        let dir = tempdir().unwrap();
        let pstore_dir = dir.path().join("pstore");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&pstore_dir).unwrap();

        let ephemeral_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .serialize_pem();
        let dump_content = format!(
            "BUG: kernel panic at 0xffffffff81001234\nAuthorization: Bearer pstore-secret-token\npassword=hunter2\n{ephemeral_key}"
        );
        fs::write(pstore_dir.join("dmesg-ramoops-0"), dump_content).unwrap();

        let collected = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].entry_name, "dmesg-ramoops-0.txt");
        assert_eq!(collected[0].sha256_digest.len(), 64);

        // Source removed because clear_after_archive = true.
        assert!(!pstore_dir.join("dmesg-ramoops-0").exists());

        // Archived file exists with 0600 permissions and redacted secrets.
        let archived_path = crashes_dir(&state_dir).join("dmesg-ramoops-0.txt");
        let meta = fs::metadata(&archived_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let archived_text = fs::read_to_string(&archived_path).unwrap();
        assert!(!archived_text.contains("pstore-secret-token"));
        assert!(!archived_text.contains("hunter2"));
        assert!(archived_text.contains("[REDACTED]"));
        assert!(archived_text.contains("[REDACTED-PEM-PRIVATE-KEY]"));
        assert!(archived_text.contains("BUG: kernel panic"));

        let listed = list_archived_pstore_crashes(&state_dir).unwrap();
        assert_eq!(listed, collected);

        let dumps = read_archived_pstore_dumps(&state_dir).unwrap();
        assert_eq!(dumps.len(), 1);
        assert_eq!(dumps[0].0, "dmesg-ramoops-0.txt");
        assert_eq!(dumps[0].1, archived_text.as_bytes());
    }

    #[test]
    fn preserves_source_when_clear_false_rejects_symlinks_and_bounds_retention() {
        let dir = tempdir().unwrap();
        let pstore_dir = dir.path().join("pstore");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&pstore_dir).unwrap();

        let outside = dir.path().join("secret.txt");
        fs::write(&outside, "outside-secret").unwrap();
        std::os::unix::fs::symlink(&outside, pstore_dir.join("sym-ramoops-0")).unwrap();

        fs::write(pstore_dir.join("console-ramoops-0"), "panic line\n").unwrap();
        let first = collect_pstore_crashes(&pstore_dir, &state_dir, false).unwrap();
        assert_eq!(first.len(), 1);
        assert!(pstore_dir.join("console-ramoops-0").exists());

        // Second pass with identical unchanged file deduplicates cleanly.
        let second = collect_pstore_crashes(&pstore_dir, &state_dir, false).unwrap();
        assert!(second.is_empty());

        // Fill beyond MAX_PSTORE_ENTRIES and verify retention caps at 64.
        for i in 0..(MAX_PSTORE_ENTRIES + 5) {
            fs::write(
                pstore_dir.join(format!("dmesg-{i:03}")),
                format!("oops {i}\n"),
            )
            .unwrap();
        }
        let batch = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert!(batch.len() == MAX_PSTORE_ENTRIES || batch.len() == MAX_PSTORE_ENTRIES - 1);
        let retained = list_archived_pstore_crashes(&state_dir).unwrap();
        assert_eq!(retained.len(), MAX_PSTORE_ENTRIES);

        // Missing pstore_dir returns Ok(empty) cleanly, and colliding names get unique filenames.
        assert!(
            collect_pstore_crashes(&dir.path().join("absent"), &state_dir, true)
                .unwrap()
                .is_empty()
        );
        let empty_state = dir.path().join("empty_state");
        assert!(
            list_archived_pstore_crashes(&empty_state)
                .unwrap()
                .is_empty()
        );
        assert!(read_archived_pstore_dumps(&empty_state).unwrap().is_empty());

        // Drain any remaining files from the >MAX_PSTORE_ENTRIES batch and test collision naming.
        let _ = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        let collide_target = retained.last().unwrap().entry_name.clone();
        let collide_source = collide_target.strip_suffix(".txt").unwrap().to_owned();
        fs::write(pstore_dir.join(&collide_source), "different crash A\n").unwrap();
        let c1 = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert_eq!(c1.len(), 1);
        assert_ne!(c1[0].entry_name, collide_target);
        assert!(c1[0].entry_name.starts_with(&format!("{collide_source}-")));

        // Symlinked crashes/ directory is rejected fail-closed by list & read helpers.
        let sym_state = dir.path().join("sym_state");
        fs::create_dir_all(sym_state.join("maiand")).unwrap();
        let target_crashes = crashes_dir(&state_dir);
        std::os::unix::fs::symlink(&target_crashes, sym_state.join("maiand/crashes")).unwrap();
        assert!(matches!(
            list_archived_pstore_crashes(&sym_state),
            Err(PstoreError::UnsafePath(_))
        ));
        assert!(matches!(
            read_archived_pstore_dumps(&sym_state),
            Err(PstoreError::UnsafePath(_))
        ));
    }

    #[test]
    fn dedup_rearchives_missing_or_corrupt_archive_caps_expansion_and_checks_inode() {
        let dir = tempdir().unwrap();
        let pstore_dir = dir.path().join("pstore");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&pstore_dir).unwrap();

        // 1. Dedup must re-archive instead of deleting source if archived file vanished/corrupted.
        let src = pstore_dir.join("dmesg-dedup");
        fs::write(&src, "oops dedup test\n").unwrap();
        let first = collect_pstore_crashes(&pstore_dir, &state_dir, false).unwrap();
        assert_eq!(first.len(), 1);
        let arch_path = crashes_dir(&state_dir).join(&first[0].entry_name);
        fs::remove_file(&arch_path).unwrap();
        let rearchived = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert_eq!(rearchived.len(), 1);
        assert!(!src.exists());
        assert!(
            crashes_dir(&state_dir)
                .join(&rearchived[0].entry_name)
                .exists()
        );

        // 2. Sanitization / invalid UTF-8 expansion is capped strictly at MAX_PSTORE_ENTRY_BYTES.
        let invalid_utf8 = vec![0xffu8; MAX_PSTORE_ENTRY_BYTES];
        fs::write(pstore_dir.join("dmesg-utf8"), &invalid_utf8).unwrap();
        let capped = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert_eq!(capped.len(), 1);
        assert!(
            usize::try_from(capped[0].size_bytes).unwrap() <= MAX_PSTORE_ENTRY_BYTES,
            "archived size {} exceeded cap",
            capped[0].size_bytes
        );

        // 3. unlink_matching_source refuses to remove a replaced file with a different inode.
        let victim = pstore_dir.join("dmesg-replaced");
        fs::write(&victim, "original\n").unwrap();
        let pstore_fd = open_dir_nofollow(&pstore_dir).unwrap();
        let stale_id = (0u64, 0u64);
        unlink_matching_source(pstore_fd.as_fd(), "dmesg-replaced", stale_id);
        assert!(victim.exists());
        fs::remove_file(&victim).unwrap();

        // 4. Symlinked pstore_dir is rejected fail-closed.
        let sym_pstore = dir.path().join("sym-pstore");
        std::os::unix::fs::symlink(&pstore_dir, &sym_pstore).unwrap();
        assert!(matches!(
            collect_pstore_crashes(&sym_pstore, &state_dir, false),
            Err(PstoreError::UnsafePath(_))
        ));

        // 5. Non-regular FIFO entry inside pstore_dir is skipped without blocking.
        rustix::fs::mkfifoat(pstore_fd.as_fd(), "dmesg-fifo", Mode::from_raw_mode(0o600)).unwrap();
        assert!(
            collect_pstore_crashes(&pstore_dir, &state_dir, false)
                .unwrap()
                .is_empty()
        );

        // 6. Hardening checks: reject index.json and leading '.', tighten permissive dir to 0700,
        // sort newest-first by mtime, and enforce cumulative byte cap newest-first.
        assert!(!is_safe_entry_name("index.json"));
        assert!(!is_safe_entry_name(".hidden"));
        assert!(is_safe_entry_name("dmesg-0.txt"));

        let perm_state = dir.path().join("perm_state");
        fs::create_dir_all(perm_state.join("maiand/crashes")).unwrap();
        fs::set_permissions(perm_state.join("maiand"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            perm_state.join("maiand/crashes"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let ensured = ensure_crashes_dir(&perm_state).unwrap();
        assert_eq!(
            fs::metadata(perm_state.join("maiand"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&ensured).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let mtime_dir = dir.path().join("mtime_pstore");
        fs::create_dir_all(&mtime_dir).unwrap();
        let base_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        // Write 65 non-empty files where "a-newest" has the newest mtime and "z-oldest" has the oldest mtime.
        for i in 0..MAX_PSTORE_ENTRIES {
            let mut f = File::create(mtime_dir.join(format!("m-{i:03}"))).unwrap();
            f.write_all(b"0123456789\n").unwrap();
            f.set_modified(base_time + std::time::Duration::from_secs(10 + i as u64))
                .unwrap();
        }
        let mut z_old = File::create(mtime_dir.join("z-oldest")).unwrap();
        z_old.write_all(b"oldest payload\n").unwrap();
        z_old.set_modified(base_time).unwrap();
        let mut a_new = File::create(mtime_dir.join("a-newest")).unwrap();
        a_new.write_all(b"newest payload\n").unwrap();
        a_new
            .set_modified(base_time + std::time::Duration::from_secs(9_999))
            .unwrap();
        let mtime_state = dir.path().join("mtime_state");
        let mtime_collected = collect_pstore_crashes(&mtime_dir, &mtime_state, false).unwrap();
        assert_eq!(mtime_collected.len(), MAX_PSTORE_ENTRIES);
        assert!(
            mtime_collected
                .iter()
                .any(|e| e.entry_name == "a-newest.txt"),
            "newest mtime entry must survive truncation"
        );
        assert!(
            !mtime_collected
                .iter()
                .any(|e| e.entry_name == "z-oldest.txt"),
            "oldest mtime entry must be dropped first"
        );

        // Cumulative byte cap streams newest-first.
        let mut streamed = Vec::new();
        for_each_archived_pstore_dump(&mtime_state, 20, |name, bytes| {
            streamed.push((name.to_owned(), bytes.len()));
            Ok(())
        })
        .unwrap();
        assert_eq!(streamed.len(), 1);
        assert_eq!(streamed[0].0, "a-newest.txt");

        // Orphan file removed; unchanged source skipped when clear_after_archive = false.
        let orphan_path = mtime_state.join("maiand/crashes/orphan-leftover.txt");
        fs::write(&orphan_path, b"stale orphan").unwrap();
        let second = collect_pstore_crashes(&mtime_dir, &mtime_state, false).unwrap();
        assert!(second.is_empty());
        assert!(!orphan_path.exists());

        // Total archive byte quota evicts oldest records beyond 16 MiB.
        let quota_pstore = dir.path().join("quota_pstore");
        fs::create_dir_all(&quota_pstore).unwrap();
        let quota_state = dir.path().join("quota_state");
        let payload = vec![b'q'; 4 * 1024 * 1024];
        for i in 0..5 {
            let mut f = File::create(quota_pstore.join(format!("big-{i}"))).unwrap();
            f.write_all(&payload).unwrap();
            f.set_modified(base_time + std::time::Duration::from_secs(100 + i as u64))
                .unwrap();
        }
        let _ = collect_pstore_crashes(&quota_pstore, &quota_state, false).unwrap();
        let archived = list_archived_pstore_crashes(&quota_state).unwrap();
        let total_retained: u64 = archived.iter().map(|e| e.size_bytes).sum();
        assert!(total_retained <= u64::try_from(MAX_PSTORE_ARCHIVE_TOTAL_BYTES).unwrap());
        assert_eq!(archived.len(), 4);
        assert!(!archived.iter().any(|e| e.entry_name == "big-0.txt"));
    }
}
