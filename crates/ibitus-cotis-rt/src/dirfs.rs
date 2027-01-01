// SPDX-License-Identifier: Apache-2.0
//! Safe `dirfd`-anchored filesystem helpers (`#![forbid(unsafe_code)]`) preventing symlink
//! traversal, hardlink clobbering, and pathname TOCTOU during wipe and atomic marker writes.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RawDir, SeekFrom, Stat, fchmod, fstat, fsync, open, openat,
    renameat, seek, statat, unlinkat,
};

static MARKER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn os_err(err: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(err.raw_os_error())
}

/// Opens a directory without following symlinks (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(os_err)
}

/// Opens a child directory relative to `dirfd` without following symlinks.
pub fn openat_dir_nofollow(dirfd: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
    openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(os_err)
}

/// Calls `fstatat(..., AT_SYMLINK_NOFOLLOW)` relative to `dirfd`.
pub fn statat_nofollow(dirfd: BorrowedFd<'_>, name: &OsStr) -> io::Result<Stat> {
    statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(os_err)
}

/// Reads all child entry names inside `dirfd` (excluding `.` and `..`) via `RawDir`.
pub fn read_dir_names(dirfd: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    seek(dirfd, SeekFrom::Start(0)).map_err(os_err)?;
    let mut buf = [MaybeUninit::<u8>::uninit(); 8_192];
    let mut names = Vec::new();
    let mut raw = RawDir::new(dirfd, &mut buf);
    while let Some(entry_res) = raw.next() {
        let entry = entry_res.map_err(os_err)?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(names)
}

/// Opens a non-symlink, single-link (`st_nlink == 1`) regular file relative to `dirfd` for
/// cryptographic overwrite. If opening `O_WRONLY` returns `EACCES` (e.g. `0o444` OCI blobs),
/// opens `O_RDONLY`, validates `RegularFile` + `nlink == 1`, calls `fchmod(0o600)`, reopens
/// `O_WRONLY | O_NOFOLLOW`, and verifies `(st_dev, st_ino)` matches before returning `(File, len)`.
pub fn openat_regular_for_shred(dirfd: BorrowedFd<'_>, name: &OsStr) -> io::Result<(File, u64)> {
    let st = statat_nofollow(dirfd, name)?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Symlink {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to follow symlink during cryptographic wipe",
        ));
    }
    if ft != FileType::RegularFile {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    if st.st_nlink > 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to shred hardlinked file (nlink > 1)",
        ));
    }

    let wr_flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let wr_fd = match openat(dirfd, name, wr_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::ACCESS) => {
            let ro_fd = openat(
                dirfd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(os_err)?;
            let ro_st = fstat(&ro_fd).map_err(os_err)?;
            if FileType::from_raw_mode(ro_st.st_mode) != FileType::RegularFile {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "read-only target changed away from regular file",
                ));
            }
            if ro_st.st_nlink > 1 {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "refusing to chmod/shred hardlinked file (nlink > 1)",
                ));
            }
            fchmod(&ro_fd, Mode::from_raw_mode(0o600)).map_err(os_err)?;
            let reopened = openat(dirfd, name, wr_flags, Mode::empty()).map_err(os_err)?;
            let wr_st = fstat(&reopened).map_err(os_err)?;
            if wr_st.st_dev != ro_st.st_dev || wr_st.st_ino != ro_st.st_ino {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "file identity changed while making read-only file writable",
                ));
            }
            reopened
        }
        Err(err) => return Err(os_err(err)),
    };

    let wr_st = fstat(&wr_fd).map_err(os_err)?;
    if FileType::from_raw_mode(wr_st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "opened wipe target is not a regular file",
        ));
    }
    if wr_st.st_nlink > 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to shred hardlinked file (nlink > 1)",
        ));
    }
    let len = u64::try_from(wr_st.st_size).unwrap_or(0);
    Ok((File::from(wr_fd), len))
}

/// Unlinks a file (`is_dir == false`) or removes an empty directory (`is_dir == true`) relative to `dirfd`.
pub fn unlinkat_in_dir(dirfd: BorrowedFd<'_>, name: &OsStr, is_dir: bool) -> io::Result<()> {
    let flags = if is_dir {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    unlinkat(dirfd, name, flags).map_err(os_err)
}

/// Flushes directory metadata to durable storage.
pub fn fsync_dir(dirfd: BorrowedFd<'_>) -> io::Result<()> {
    fsync(dirfd).map_err(os_err)
}

/// File classification returned by `dirfd`-based safe open/stat helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Regular non-symlink file.
    RegularFile,
    /// Block device node.
    BlockDevice,
    /// Character device node.
    CharacterDevice,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// FIFO, socket, or other special inode.
    Other,
}

impl From<FileType> for EntryKind {
    fn from(ft: FileType) -> Self {
        match ft {
            FileType::RegularFile => Self::RegularFile,
            FileType::BlockDevice => Self::BlockDevice,
            FileType::CharacterDevice => Self::CharacterDevice,
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

/// Calls `fstatat(..., AT_SYMLINK_NOFOLLOW)` relative to `dirfd` returning its [`EntryKind`].
pub fn statat_kind_nofollow(dirfd: BorrowedFd<'_>, name: &OsStr) -> io::Result<EntryKind> {
    let st = statat_nofollow(dirfd, name)?;
    Ok(EntryKind::from(FileType::from_raw_mode(st.st_mode)))
}

/// Opens a character device (e.g. `/dev/tpmrm0`) with `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
/// Returns `Ok(None)` when `path` does not exist; fails closed if not a character device.
pub fn open_char_device_nofollow(path: &Path) -> io::Result<Option<File>> {
    let fd = match open(
        path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(os_err(err)),
    };
    let st = fstat(&fd).map_err(os_err)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("device '{}' is not a character device", path.display()),
        ));
    }
    Ok(Some(File::from(fd)))
}

/// Polls `file` until readable or `timeout_ms` elapses. Returns `Ok(true)` if readable.
pub fn poll_readable(file: &File, timeout_ms: i64) -> io::Result<bool> {
    let mut pfd = [PollFd::new(file, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: timeout_ms / 1_000,
        tv_nsec: (timeout_ms % 1_000) * 1_000_000,
    };
    let ready = poll(&mut pfd, Some(&timeout)).map_err(os_err)?;
    Ok(ready > 0)
}

/// Polls `file` until writable or `timeout_ms` elapses. Returns `Ok(true)` if writable.
pub fn poll_writable(file: &File, timeout_ms: i64) -> io::Result<bool> {
    let mut pfd = [PollFd::new(file, PollFlags::OUT)];
    let timeout = Timespec {
        tv_sec: timeout_ms / 1_000,
        tv_nsec: (timeout_ms % 1_000) * 1_000_000,
    };
    let ready = poll(&mut pfd, Some(&timeout)).map_err(os_err)?;
    Ok(ready > 0)
}

/// Opens a regular file or block device for LUKS2 erasure with `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
/// Returns `Ok(None)` when `path` does not exist.
pub fn open_file_for_luks_erase(path: &Path) -> io::Result<Option<(File, EntryKind, u64)>> {
    let fd = match open(
        path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(os_err(err)),
    };
    let st = fstat(&fd).map_err(os_err)?;
    let kind = EntryKind::from(FileType::from_raw_mode(st.st_mode));
    let len = u64::try_from(st.st_size).unwrap_or(0);
    Ok(Some((File::from(fd), kind, len)))
}

/// Atomically writes `payload` to `path` with explicit mode `mode`, rejecting symlinked parents
/// or non-regular targets, creating the temp file via `openat(CREATE|EXCL|NOFOLLOW|CLOEXEC)`,
/// enforcing `fchmod`, syncing file data, renaming via `renameat`, and `fsync`ing the parent directory.
pub fn create_marker_file_atomic(path: &Path, payload: &[u8], mode: u32) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("marker path '{}' lacks a valid filename", path.display()),
        )
    })?;
    if !matches!(path.components().next_back(), Some(Component::Normal(_))) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "marker path '{}' must end in a normal filename",
                path.display()
            ),
        ));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing symlinked or non-dir marker parent '{}'",
                        parent.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir_all(parent)?,
        Err(err) => return Err(err),
    }

    let dirfd = open_dir_nofollow(parent)?;
    match statat_nofollow(dirfd.as_fd(), file_name) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing non-regular marker target '{}'", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let seq = MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".marker.tmp.{}.{seq}", std::process::id());
    let file_mode = Mode::from_raw_mode(mode);
    let tmp_fd = openat(
        dirfd.as_fd(),
        &tmp_name,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        file_mode,
    )
    .map_err(os_err)?;
    let write_res = (|| -> io::Result<()> {
        fchmod(&tmp_fd, file_mode).map_err(os_err)?;
        let mut file = File::from(tmp_fd);
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        renameat(dirfd.as_fd(), &tmp_name, dirfd.as_fd(), file_name).map_err(os_err)?;
        fsync_dir(dirfd.as_fd())?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = unlinkat_in_dir(dirfd.as_fd(), OsStr::new(&tmp_name), false);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn dirfs_shreds_readonly_refuses_symlinks_and_hardlinks_and_writes_marker_atomic() {
        let dir = tempdir().unwrap();
        let ro_path = dir.path().join("blob");
        fs::write(&ro_path, b"readonly-data").unwrap();
        fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).unwrap();

        let dirfd = open_dir_nofollow(dir.path()).unwrap();
        let names = read_dir_names(dirfd.as_fd()).unwrap();
        assert_eq!(names, vec![OsString::from("blob")]);

        let (mut f, len) = openat_regular_for_shred(dirfd.as_fd(), OsStr::new("blob")).unwrap();
        assert_eq!(len, 13);
        f.write_all(&[0u8; 13]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        unlinkat_in_dir(dirfd.as_fd(), OsStr::new("blob"), false).unwrap();
        fsync_dir(dirfd.as_fd()).unwrap();
        assert!(!ro_path.exists());

        // Refuse hardlinked file (nlink == 2).
        let orig = dir.path().join("orig");
        let hard = dir.path().join("hard");
        fs::write(&orig, b"shared").unwrap();
        fs::hard_link(&orig, &hard).unwrap();
        assert!(openat_regular_for_shred(dirfd.as_fd(), OsStr::new("orig")).is_err());

        // Refuse symlink.
        let sym = dir.path().join("sym");
        symlink(&orig, &sym).unwrap();
        assert!(openat_regular_for_shred(dirfd.as_fd(), OsStr::new("sym")).is_err());

        // Refuse symlinked dir.
        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let sym_dir = dir.path().join("symdir");
        symlink(&real_dir, &sym_dir).unwrap();
        assert!(open_dir_nofollow(&sym_dir).is_err());
        assert!(openat_dir_nofollow(dirfd.as_fd(), OsStr::new("symdir")).is_err());

        // Atomic marker write with explicit 0o640 and symlink refusal.
        let marker = dir.path().join("run/maintenance.mode");
        create_marker_file_atomic(&marker, b"{}", 0o640).unwrap();
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let sym_marker = dir.path().join("run/sym.mode");
        symlink(&orig, &sym_marker).unwrap();
        assert!(create_marker_file_atomic(&sym_marker, b"{}", 0o640).is_err());
        assert!(create_marker_file_atomic(&sym_dir.join("m"), b"{}", 0o640).is_err());
        assert!(create_marker_file_atomic(Path::new("/"), b"{}", 0o640).is_err());
    }
}
