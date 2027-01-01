// SPDX-License-Identifier: Apache-2.0
//! Symlink-safe bounded reads and multi-file atomic secret/status commits.

use super::*;

static GEN_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn csprng_hex16() -> Result<String, SvidError> {
    let rng = SystemRandom::new();
    let bytes =
        generate::<[u8; 16]>(&rng).map_err(|_| SvidError::Crypto("CSPRNG failure".to_owned()))?;
    let mut out = String::with_capacity(32);
    for b in bytes.expose() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn single_normal_component(name: &str) -> Result<&str, SvidError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(SvidError::InvalidConfig(format!(
            "unsafe filename component '{name}'"
        )));
    }
    Ok(name)
}

fn split_parent_and_name(path: &Path) -> Result<(&Path, &std::ffi::OsStr), SvidError> {
    if path.as_os_str().is_empty() {
        return Err(SvidError::InvalidConfig(
            "target file path must not be empty".to_owned(),
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .components()
        .next_back()
        .and_then(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .ok_or_else(|| {
            SvidError::InvalidConfig(format!(
                "target path '{}' lacks valid filename",
                path.display()
            ))
        })?;
    Ok((parent, file_name))
}

fn open_or_create_dir_nofollow(parent: &Path) -> Result<rustix::fd::OwnedFd, SvidError> {
    match open_dir_nofollow(parent) {
        Ok(fd) => Ok(fd),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|e| SvidError::Io(format!("create parent '{}': {e}", parent.display())))?;
            open_dir_nofollow(parent)
                .map_err(|e| SvidError::Io(format!("open parent '{}': {e}", parent.display())))
        }
        Err(err) => Err(SvidError::Io(format!(
            "refusing unsafe parent directory '{}': {err}",
            parent.display()
        ))),
    }
}

pub(super) fn validate_generation_root(root_dir: &Path, link_name: &str) -> Result<(), SvidError> {
    let link_name = single_normal_component(link_name)?;
    match open_dir_nofollow(root_dir) {
        Ok(root_fd) => match statat_nofollow(root_fd.as_fd(), std::ffi::OsStr::new(link_name)) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                let target = readlinkat(root_fd.as_fd(), link_name, Vec::new())
                    .map_err(|e| SvidError::Io(format!("readlink '{link_name}': {e}")))?;
                let target_str = target.to_string_lossy();
                if !is_safe_generation_dir_name(&target_str) {
                    return Err(SvidError::Io(format!(
                        "refusing unsafe generation symlink '{link_name}' -> '{target_str}'"
                    )));
                }
                Ok(())
            }
            Ok(_) => Err(SvidError::Io(format!(
                "refusing non-symlink generation link '{link_name}' under '{}'",
                root_dir.display()
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SvidError::Io(format!("stat '{link_name}': {err}"))),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SvidError::Io(format!(
            "refusing unsafe generation root '{}': {err}",
            root_dir.display()
        ))),
    }
}

pub(super) fn is_safe_generation_dir_name(name: &str) -> bool {
    name.starts_with("gen-") && !name.contains('/') && !name.contains("..") && !name.contains('\0')
}

struct StagedTempEntry {
    dir_fd: rustix::fd::OwnedFd,
    tmp_name: String,
    target_name: std::ffi::OsString,
}

fn stage_dirfd_temp_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<StagedTempEntry, SvidError> {
    let (parent, file_name) = split_parent_and_name(path)?;
    let dir_fd = open_or_create_dir_nofollow(parent)?;
    match statat_nofollow(dir_fd.as_fd(), file_name) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Err(SvidError::Io(format!(
                "refusing to overwrite non-regular/symlink '{}'",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SvidError::Io(format!(
                "stat target '{}': {err}",
                path.display()
            )));
        }
    }

    let rand_hex = csprng_hex16()?;
    let tmp_name = format!(
        ".{}.tmp.{}.{rand_hex}",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let mode_bits = Mode::from_raw_mode(mode);
    let fd = openat(
        dir_fd.as_fd(),
        tmp_name.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode_bits,
    )
    .map_err(|e| {
        SvidError::Io(format!(
            "create temp '{tmp_name}' in '{}': {e}",
            parent.display()
        ))
    })?;

    let write_res = (|| -> Result<(), SvidError> {
        fchmod(&fd, mode_bits)
            .map_err(|e| SvidError::Io(format!("fchmod temp '{tmp_name}': {e}")))?;
        let mut file = File::from(fd);
        file.write_all(bytes)
            .map_err(|e| SvidError::Io(format!("write temp '{tmp_name}': {e}")))?;
        file.sync_all()
            .map_err(|e| SvidError::Io(format!("sync temp '{tmp_name}': {e}")))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
        return Err(err);
    }
    Ok(StagedTempEntry {
        dir_fd,
        tmp_name,
        target_name: file_name.to_os_string(),
    })
}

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

    let mut staged: Vec<StagedTempEntry> = Vec::with_capacity(targets.len());
    for (path, bytes, mode) in targets {
        match stage_dirfd_temp_file(path, bytes, *mode) {
            Ok(entry) => staged.push(entry),
            Err(err) => {
                for leftover in staged {
                    let _ = unlinkat_in_dir(
                        leftover.dir_fd.as_fd(),
                        std::ffi::OsStr::new(&leftover.tmp_name),
                        false,
                    );
                }
                return Err(err);
            }
        }
    }

    let mut committed_count = 0usize;
    for (idx, ((path, _, _), entry)) in targets.iter().zip(staged.iter()).enumerate() {
        if let Err(err) = renameat(
            entry.dir_fd.as_fd(),
            entry.tmp_name.as_str(),
            entry.dir_fd.as_fd(),
            entry.target_name.as_os_str(),
        ) {
            for leftover in staged.iter().skip(idx) {
                let _ = unlinkat_in_dir(
                    leftover.dir_fd.as_fd(),
                    std::ffi::OsStr::new(&leftover.tmp_name),
                    false,
                );
            }
            for back in 0..committed_count {
                let (prev_path, _, prev_mode) = targets[back];
                match &snapshots[back] {
                    Some(prev_bytes) => {
                        let _ = atomic_write_file_nofollow(prev_path, prev_bytes, prev_mode);
                    }
                    None => {
                        let _ = unlinkat_in_dir(
                            staged[back].dir_fd.as_fd(),
                            staged[back].target_name.as_os_str(),
                            false,
                        );
                        let _ = fsync_dir(staged[back].dir_fd.as_fd());
                    }
                }
            }
            return Err(SvidError::Io(format!(
                "rename '{}' -> '{}' failed (rolled back {committed_count} file(s)): {err}",
                entry.tmp_name,
                path.display()
            )));
        }
        committed_count = committed_count.saturating_add(1);
    }

    for entry in &staged {
        fsync_dir(entry.dir_fd.as_fd())
            .map_err(|e| SvidError::Io(format!("fsync parent dir: {e}")))?;
    }
    Ok(())
}

/// Atomically rotates a full credential bundle by staging regular files inside a fresh
/// `root_dir/gen-<ms>-<seq>-<csprng>` directory, `fsync`ing the directory, atomically swapping
/// `root_dir/<link_name>` via `symlinkat` + `renameat`, `fsync`ing `root_dir`, and pruning older
/// `gen-*` directories (retaining the active and immediately preceding generation).
///
/// All leaf files remain regular non-symlink files so `O_NOFOLLOW` readers opening
/// `<root_dir>/<link_name>/<file>` succeed without torn reads.
pub fn commit_generation_dir_atomic(
    root_dir: &Path,
    link_name: &str,
    files: &[(&str, &[u8], u32)],
) -> Result<PathBuf, SvidError> {
    let link_name = single_normal_component(link_name)?;
    let root_fd = open_or_create_dir_nofollow(root_dir)?;
    let prev_gen: Option<String> =
        match statat_nofollow(root_fd.as_fd(), std::ffi::OsStr::new(link_name)) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                let target = readlinkat(root_fd.as_fd(), link_name, Vec::new())
                    .map_err(|e| SvidError::Io(format!("readlink '{link_name}': {e}")))?;
                let target_str = target.to_string_lossy().into_owned();
                if !is_safe_generation_dir_name(&target_str) {
                    return Err(SvidError::Io(format!(
                        "refusing unsafe generation symlink '{link_name}' -> '{target_str}'"
                    )));
                }
                Some(target_str)
            }
            Ok(_) => {
                return Err(SvidError::Io(format!(
                    "refusing non-symlink generation link '{link_name}' under '{}'",
                    root_dir.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(SvidError::Io(format!("stat '{link_name}': {err}"))),
        };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let seq = GEN_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_hex = csprng_hex16()?;
    let gen_name = format!("gen-{now_ms:016x}-{seq:04x}-{rand_hex}");

    mkdirat(
        root_fd.as_fd(),
        gen_name.as_str(),
        Mode::from_raw_mode(0o755),
    )
    .map_err(|e| SvidError::Io(format!("mkdirat '{gen_name}': {e}")))?;
    let gen_fd = match openat_dir_nofollow(root_fd.as_fd(), std::ffi::OsStr::new(&gen_name)) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = unlinkat_in_dir(root_fd.as_fd(), std::ffi::OsStr::new(&gen_name), true);
            return Err(SvidError::Io(format!("openat gen dir '{gen_name}': {err}")));
        }
    };

    let mut created_files: Vec<&str> = Vec::with_capacity(files.len());
    let write_res = (|| -> Result<(), SvidError> {
        for &(fname, bytes, mode) in files {
            let fname = single_normal_component(fname)?;
            let mode_bits = Mode::from_raw_mode(mode);
            let fd = openat(
                gen_fd.as_fd(),
                fname,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                mode_bits,
            )
            .map_err(|e| SvidError::Io(format!("create '{gen_name}/{fname}': {e}")))?;
            created_files.push(fname);
            fchmod(&fd, mode_bits)
                .map_err(|e| SvidError::Io(format!("fchmod '{gen_name}/{fname}': {e}")))?;
            let mut f = File::from(fd);
            f.write_all(bytes)
                .map_err(|e| SvidError::Io(format!("write '{gen_name}/{fname}': {e}")))?;
            f.sync_all()
                .map_err(|e| SvidError::Io(format!("sync '{gen_name}/{fname}': {e}")))?;
        }
        fsync_dir(gen_fd.as_fd()).map_err(|e| SvidError::Io(format!("fsync '{gen_name}': {e}")))?;
        Ok(())
    })();
    drop(gen_fd);
    if let Err(err) = write_res {
        cleanup_gen_dir(&root_fd, &gen_name, &created_files);
        return Err(err);
    }

    let tmp_link = format!(".{link_name}.tmp.{rand_hex}");
    if let Err(err) = symlinkat(gen_name.as_str(), root_fd.as_fd(), tmp_link.as_str()) {
        cleanup_gen_dir(&root_fd, &gen_name, &created_files);
        return Err(SvidError::Io(format!("symlinkat '{tmp_link}': {err}")));
    }
    if let Err(err) = renameat(
        root_fd.as_fd(),
        tmp_link.as_str(),
        root_fd.as_fd(),
        link_name,
    ) {
        let _ = unlinkat_in_dir(root_fd.as_fd(), std::ffi::OsStr::new(&tmp_link), false);
        cleanup_gen_dir(&root_fd, &gen_name, &created_files);
        return Err(SvidError::Io(format!(
            "renameat '{tmp_link}' -> '{link_name}': {err}"
        )));
    }
    fsync_dir(root_fd.as_fd()).map_err(|e| SvidError::Io(format!("fsync generation root: {e}")))?;

    prune_stale_generation_dirs(&root_fd, &gen_name, prev_gen.as_deref());
    Ok(root_dir.join(gen_name))
}

fn cleanup_gen_dir(root_fd: &rustix::fd::OwnedFd, gen_name: &str, files: &[&str]) {
    if let Ok(gfd) = openat_dir_nofollow(root_fd.as_fd(), std::ffi::OsStr::new(gen_name)) {
        for f in files {
            let _ = unlinkat_in_dir(gfd.as_fd(), std::ffi::OsStr::new(f), false);
        }
    }
    let _ = unlinkat_in_dir(root_fd.as_fd(), std::ffi::OsStr::new(gen_name), true);
}

fn prune_stale_generation_dirs(
    root_fd: &rustix::fd::OwnedFd,
    active_gen: &str,
    prev_gen: Option<&str>,
) {
    let Ok(names) = read_dir_names(root_fd.as_fd()) else {
        return;
    };
    for os_name in names {
        let name = os_name.to_string_lossy();
        if !is_safe_generation_dir_name(&name)
            || name == active_gen
            || prev_gen.is_some_and(|p| p == name.as_ref())
        {
            continue;
        }
        if let Ok(gfd) = openat_dir_nofollow(root_fd.as_fd(), os_name.as_os_str())
            && let Ok(children) = read_dir_names(gfd.as_fd())
        {
            for child in children {
                let _ = unlinkat_in_dir(gfd.as_fd(), child.as_os_str(), false);
            }
        }
        let _ = unlinkat_in_dir(root_fd.as_fd(), os_name.as_os_str(), true);
    }
    let _ = fsync_dir(root_fd.as_fd());
}

/// Atomically writes `bytes` to `path` using a `dirfd`-pinned `O_NOFOLLOW | O_EXCL` temporary file
/// with a CSPRNG suffix, explicit checked `fchmod` (`mode`), `sync_all()`, `renameat()`, and
/// checked parent `fsync_dir()`.
pub fn atomic_write_file_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SvidError> {
    let entry = stage_dirfd_temp_file(path, bytes, mode)?;
    if let Err(err) = renameat(
        entry.dir_fd.as_fd(),
        entry.tmp_name.as_str(),
        entry.dir_fd.as_fd(),
        entry.target_name.as_os_str(),
    ) {
        let _ = unlinkat_in_dir(
            entry.dir_fd.as_fd(),
            std::ffi::OsStr::new(&entry.tmp_name),
            false,
        );
        return Err(SvidError::Io(format!(
            "rename '{}' -> '{}': {err}",
            entry.tmp_name,
            path.display()
        )));
    }
    fsync_dir(entry.dir_fd.as_fd()).map_err(|e| SvidError::Io(format!("fsync parent dir: {e}")))?;
    Ok(())
}
