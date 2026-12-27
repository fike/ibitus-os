// SPDX-License-Identifier: Apache-2.0
//! Bounded kernel `pstore` / `ramoops` crash dump collector and redacted archive (`maiand`).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

const MAX_INDEX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRY_NAME_BYTES: usize = 64;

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

    let dir_entries = match fs::read_dir(pstore_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(PstoreError::Io(err)),
    };

    let mut source_names: Vec<String> = Vec::new();
    for entry_res in dir_entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(st) = statat_nofollow(pstore_dirfd.as_fd(), OsStr::new(&name_str)) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        source_names.push(name_str);
    }
    source_names.sort();
    source_names.truncate(MAX_PSTORE_ENTRIES);

    if source_names.is_empty() {
        return Ok(Vec::new());
    }

    let archive_dir = ensure_crashes_dir(state_dir)?;
    let index_path = archive_dir.join("index.json");
    let mut index = load_index(&index_path)?;
    let mut newly_collected = Vec::new();

    for source_name in source_names {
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
                    read_regular_nofollow(&archive_dir.join(&existing_name), MAX_PSTORE_ENTRY_BYTES),
                    Ok(Some(archived)) if sha256_hex(&archived) == sha256_digest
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
            &archive_dir,
            &index,
            &source_name,
            collected_unix_ms,
            &sha256_digest,
        );
        let dest_path = archive_dir.join(&entry_name);

        atomic_write_0600(&dest_path, sanitized_bytes)?;

        let rec = ArchivedCrashRecord {
            entry_name: entry_name.clone(),
            source_name: source_name.clone(),
            collected_unix_ms,
            size_bytes: u64::try_from(sanitized_bytes.len()).unwrap_or(u64::MAX),
            sha256_digest: sha256_digest.clone(),
        };
        newly_collected.push(PstoreCrashEntry::from(&rec));
        index.entries.push(rec);

        let evicted: Vec<ArchivedCrashRecord> = if index.entries.len() > MAX_PSTORE_ENTRIES {
            let excess = index.entries.len().saturating_sub(MAX_PSTORE_ENTRIES);
            index.entries.drain(..excess).collect()
        } else {
            Vec::new()
        };

        // Persist updated index.json BEFORE unlinking evicted archive files.
        let index_bytes = serde_json::to_vec_pretty(&index)?;
        atomic_write_0600(&index_path, &index_bytes)?;

        if !evicted.is_empty() {
            match open_dir_nofollow(&archive_dir) {
                Ok(arch_dirfd) => {
                    for old in evicted {
                        if is_safe_entry_name(&old.entry_name)
                            && let Err(err) = unlinkat_in_dir(
                                arch_dirfd.as_fd(),
                                OsStr::new(&old.entry_name),
                                false,
                            )
                        {
                            tracing::warn!(
                                entry = %old.entry_name,
                                error = %err,
                                "failed unlinking evicted pstore archive file"
                            );
                        }
                    }
                    if let Err(err) = fsync_dir(arch_dirfd.as_fd()) {
                        tracing::warn!(error = %err, "failed fsyncing archive dir after eviction");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed opening archive dir for eviction cleanup");
                }
            }
        }

        if clear_after_archive {
            unlink_matching_source(pstore_dirfd.as_fd(), &source_name, src_id);
        }
    }

    Ok(newly_collected)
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

/// Reads archived redacted `pstore` dump payloads for inclusion in `GenerateSupportBundle`
/// under `ibitus-bundle/pstore/<entry_name>`.
pub fn read_archived_pstore_dumps(state_dir: &Path) -> Result<Vec<(String, Vec<u8>)>, PstoreError> {
    let Some(archive_dir) = validate_existing_crashes_dir(state_dir)? else {
        return Ok(Vec::new());
    };
    let entries = list_archived_pstore_crashes(state_dir)?;
    let mut dumps = Vec::with_capacity(entries.len());
    for entry in entries {
        if !is_safe_entry_name(&entry.entry_name) {
            continue;
        }
        let path = archive_dir.join(&entry.entry_name);
        if let Some(bytes) = read_regular_nofollow(&path, MAX_PSTORE_ENTRY_BYTES)? {
            dumps.push((entry.entry_name, bytes));
        }
    }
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
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PstoreError::UnsafePath(dir.display().to_string()));
            }
        } else {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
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
    archive_dir: &Path,
    index: &PstoreIndex,
    source_name: &str,
    collected_unix_ms: u64,
    sha256_digest: &str,
) -> String {
    let existing: HashSet<&str> = index
        .entries
        .iter()
        .map(|e| e.entry_name.as_str())
        .collect();
    let stem = sanitize_stem(source_name);
    let base_candidate = format_txt_name(&stem, None);
    if !existing.contains(base_candidate.as_str()) && !archive_dir.join(&base_candidate).exists() {
        return base_candidate;
    }
    let short_hash: String = sha256_digest.chars().take(8).collect();
    let suffix = format!("{collected_unix_ms}-{short_hash}");
    let unique_candidate = format_txt_name(&stem, Some(&suffix));
    if !existing.contains(unique_candidate.as_str())
        && !archive_dir.join(&unique_candidate).exists()
    {
        return unique_candidate;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format_txt_name(&stem, Some(&format!("{collected_unix_ms}-{seq}")))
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
        assert_eq!(batch.len(), MAX_PSTORE_ENTRIES - 1);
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

        fs::write(pstore_dir.join("dmesg-000"), "different crash A\n").unwrap();
        let c1 = collect_pstore_crashes(&pstore_dir, &state_dir, true).unwrap();
        assert_eq!(c1.len(), 7);
        assert_ne!(c1[0].entry_name, "dmesg-000.txt");
        assert!(c1[0].entry_name.starts_with("dmesg-000-"));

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
    }
}
