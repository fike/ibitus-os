// SPDX-License-Identifier: Apache-2.0
//! Shared `dirfd`-confined, symlink-safe, bounded filesystem helpers for `ibctl` (`#97.4`).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use aws_lc_rs::rand::{SystemRandom, generate};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, fsync, open, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::error::IbctlError;

fn split_parent_and_name(path: &Path) -> Result<(&Path, &OsStr), IbctlError> {
    if path.as_os_str().is_empty() {
        return Err(IbctlError::InvalidArgument(
            "file path must not be empty".to_owned(),
        ));
    }
    let name = path.file_name().ok_or_else(|| {
        IbctlError::InvalidArgument(format!(
            "path '{}' must name a regular file",
            path.display()
        ))
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, name))
}

fn open_parent_dirfd_nofollow(parent: &Path) -> Result<OwnedFd, Errno> {
    open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn map_parent_open_err(parent: &Path, err: Errno) -> IbctlError {
    match err {
        Errno::LOOP | Errno::NOTDIR => IbctlError::InvalidArgument(format!(
            "refusing symlink or non-directory parent '{}'",
            parent.display()
        )),
        other => IbctlError::Io(std::io::Error::from(other)),
    }
}

/// Reads a regular file via parent `dirfd` + `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, enforcing
/// post-open regular-file verification and a strict `max_bytes` upper bound.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, IbctlError> {
    let (parent, name) = split_parent_and_name(path)?;
    let dirfd = open_parent_dirfd_nofollow(parent).map_err(|e| match e {
        Errno::NOENT => {
            IbctlError::InvalidArgument(format!("{label} '{}' does not exist", path.display()))
        }
        other => map_parent_open_err(parent, other),
    })?;
    let fd = openat(
        &dirfd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::LOOP => {
            IbctlError::InvalidArgument(format!("refusing symlink {label} '{}'", path.display()))
        }
        Errno::NOENT => {
            IbctlError::InvalidArgument(format!("{label} '{}' does not exist", path.display()))
        }
        other => IbctlError::InvalidArgument(format!("open {label} '{}': {other}", path.display())),
    })?;
    read_file_bounded_from_fd(fd, path, max_bytes, label)
}

/// Reads an owner-only (`0600`, no group/other bits) regular file via parent `dirfd` +
/// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`. Returns `Ok(None)` if parent or file does not exist.
pub(crate) fn read_owner_0600_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, IbctlError> {
    let (parent, name) = split_parent_and_name(path)?;
    let dirfd = match open_parent_dirfd_nofollow(parent) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(map_parent_open_err(parent, err)),
    };
    let fd = match openat(
        &dirfd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(IbctlError::InvalidArgument(format!(
                "refusing symlink {label} '{}'",
                path.display()
            )));
        }
        Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
    };

    let st = fstat(&fd).map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    let euid = geteuid().as_raw();
    if st.st_uid != euid {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' must be owned by current UID {euid} (found {})",
            path.display(),
            st.st_uid
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' has overly permissive mode {:04o}; run chmod 0600 '{}'",
            path.display(),
            st.st_mode & 0o777,
            path.display()
        )));
    }
    read_file_bounded_from_fd(fd, path, max_bytes, label).map(Some)
}

fn read_file_bounded_from_fd(
    fd: OwnedFd,
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, IbctlError> {
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    let limit_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit_u64 {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(limit_u64.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(IbctlError::InvalidArgument(format!(
            "{label} '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(buf)
}

/// Validates (or creates with `0700`) the parent directory of `path` and returns `(dirfd, file_name)`.
pub(crate) fn open_or_create_parent_dirfd_0700(
    path: &Path,
    tighten_owned_parent: bool,
) -> Result<(OwnedFd, OsString), IbctlError> {
    let (parent, name) = split_parent_and_name(path)?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(IbctlError::InvalidArgument(format!(
                    "refusing symlink or non-directory parent '{}'",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            let created_fd =
                open_parent_dirfd_nofollow(parent).map_err(|e| map_parent_open_err(parent, e))?;
            let _ = fchmod(&created_fd, Mode::from_raw_mode(0o700));
            return Ok((created_fd, name.to_os_string()));
        }
        Err(err) => return Err(IbctlError::Io(err)),
    }

    let dirfd = open_parent_dirfd_nofollow(parent).map_err(|e| map_parent_open_err(parent, e))?;
    let st = fstat(&dirfd).map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
    let euid = geteuid().as_raw();
    if st.st_uid == euid {
        if tighten_owned_parent && (st.st_mode & 0o077) != 0 {
            fchmod(&dirfd, Mode::from_raw_mode(0o700))
                .map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
        }
    } else if (st.st_mode & 0o002) != 0 && (st.st_mode & 0o1000) == 0 {
        return Err(IbctlError::InvalidArgument(format!(
            "refusing world-writable parent directory '{}' without sticky bit",
            parent.display()
        )));
    }
    Ok((dirfd, name.to_os_string()))
}

/// Ensures `target_name` inside `dirfd` does not already exist as a symlink or non-regular entry.
pub(crate) fn ensure_dir_target_regular_or_absent(
    dirfd: &OwnedFd,
    target_name: &OsStr,
    full_path: &Path,
) -> Result<(), IbctlError> {
    match statat(dirfd, target_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(IbctlError::InvalidArgument(format!(
                    "refusing symlink or non-regular target '{}'",
                    full_path.display()
                )));
            }
            Ok(())
        }
        Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(IbctlError::Io(std::io::Error::from(err))),
    }
}

/// Generates a random temp filename `<tmp_prefix>-<24 hex chars>.tmp`.
pub(crate) fn random_temp_name(tmp_prefix: &str) -> Result<String, IbctlError> {
    let rng = SystemRandom::new();
    let rand_bytes = generate::<[u8; 12]>(&rng).map_err(|_| {
        IbctlError::InvalidArgument("CSPRNG failure generating temporary filename".to_owned())
    })?;
    let mut suffix = String::with_capacity(24);
    for b in rand_bytes.expose() {
        use std::fmt::Write as _;
        let _ = write!(suffix, "{b:02x}");
    }
    Ok(format!("{tmp_prefix}-{suffix}.tmp"))
}

/// Creates a new `0600` temp file inside `dirfd` via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
pub(crate) fn create_temp_file_0600_at(
    dirfd: &OwnedFd,
    tmp_prefix: &str,
    full_path: &Path,
) -> Result<(File, OsString), IbctlError> {
    for _attempt in 0..16u32 {
        let tmp_name = OsString::from(random_temp_name(tmp_prefix)?);
        match openat(
            dirfd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                fchmod(&fd, Mode::from_raw_mode(0o600))
                    .map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
                return Ok((File::from(fd), tmp_name));
            }
            Err(Errno::EXIST) => continue,
            Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
        }
    }
    Err(IbctlError::InvalidArgument(format!(
        "exhausted temporary filenames writing '{}'",
        full_path.display()
    )))
}

/// Atomically writes `data` to `path` with `0600` mode via parent `dirfd`, refusing symlinks and
/// non-regular targets, `fsync`ing both file and parent directory.
pub(crate) fn write_atomic_dirfd_0600(
    path: &Path,
    tmp_prefix: &str,
    data: &[u8],
    tighten_owned_parent: bool,
) -> Result<(), IbctlError> {
    let (dirfd, target_name) = open_or_create_parent_dirfd_0700(path, tighten_owned_parent)?;
    ensure_dir_target_regular_or_absent(&dirfd, &target_name, path)?;
    let (mut file, tmp_name) = create_temp_file_0600_at(&dirfd, tmp_prefix, path)?;

    let res = (|| -> Result<(), IbctlError> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        ensure_dir_target_regular_or_absent(&dirfd, &target_name, path)?;
        renameat(&dirfd, &tmp_name, &dirfd, &target_name)
            .map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
        fsync(&dirfd).map_err(|e| IbctlError::Io(std::io::Error::from(e)))?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = unlinkat(&dirfd, &tmp_name, AtFlags::empty());
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn enforces_dirfd_nofollow_owner_0600_0700_nonblock_and_size_caps() {
        let dir = tempdir().unwrap();

        // Write creates parent with 0700 and file with 0600.
        let nested_parent = dir.path().join("cfg");
        let target = nested_parent.join("contexts.toml");
        write_atomic_dirfd_0600(&target, ".tmp", b"ok = true\n", true).unwrap();
        assert_eq!(
            fs::metadata(&nested_parent).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_owner_0600_file_bounded(&target, 64, "contexts")
                .unwrap()
                .unwrap(),
            b"ok = true\n"
        );

        // Tightens an existing 0755 owned parent to 0700 on write.
        fs::set_permissions(&nested_parent, fs::Permissions::from_mode(0o755)).unwrap();
        write_atomic_dirfd_0600(&target, ".tmp", b"ok = false\n", true).unwrap();
        assert_eq!(
            fs::metadata(&nested_parent).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Rejects overly permissive 0644 file on owner-0600 read.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_owner_0600_file_bounded(&target, 64, "contexts").is_err());

        // Missing parent/file returns Ok(None) for owner-0600 read.
        assert!(
            read_owner_0600_file_bounded(&dir.path().join("nope/file.toml"), 64, "contexts")
                .unwrap()
                .is_none()
        );

        // Size cap enforcement.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_regular_file_bounded(&target, 4, "manifest").is_err());
        assert!(read_owner_0600_file_bounded(&target, 4, "contexts").is_err());

        // Symlink leaf and symlink parent refusal.
        let sym_leaf = nested_parent.join("sym.toml");
        symlink(&target, &sym_leaf).unwrap();
        assert!(read_regular_file_bounded(&sym_leaf, 64, "manifest").is_err());
        assert!(read_owner_0600_file_bounded(&sym_leaf, 64, "contexts").is_err());
        assert!(write_atomic_dirfd_0600(&sym_leaf, ".tmp", b"x", true).is_err());

        let sym_parent = dir.path().join("sym-dir");
        symlink(&nested_parent, &sym_parent).unwrap();
        assert!(read_regular_file_bounded(&sym_parent.join("contexts.toml"), 64, "x").is_err());
        assert!(
            write_atomic_dirfd_0600(&sym_parent.join("contexts.toml"), ".tmp", b"x", true).is_err()
        );

        // FIFO refusal without blocking (O_NONBLOCK + post-open is_file()).
        let fifo = nested_parent.join("test.fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(read_regular_file_bounded(&fifo, 64, "fifo").is_err());
        assert!(read_owner_0600_file_bounded(&fifo, 64, "fifo").is_err());
        assert!(write_atomic_dirfd_0600(&fifo, ".tmp", b"x", true).is_err());
    }
}
