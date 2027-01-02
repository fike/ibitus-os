// SPDX-License-Identifier: Apache-2.0
//! Bind-mount path resolution, isolated `pivot_root` setup, and `/proc` hardening.

use super::*;

/// Extracts mount points at or nested beneath `target` from Linux `/proc/self/mountinfo` content.
#[must_use]
pub fn submounts_under_target(mountinfo: &str, target: &str) -> Vec<String> {
    let norm_target = if target == "/" {
        "/"
    } else {
        target.trim_end_matches('/')
    };
    let prefix = if norm_target == "/" {
        "/".to_owned()
    } else {
        format!("{norm_target}/")
    };
    let mut found = BTreeSet::new();
    for line in mountinfo.lines() {
        let Some(raw_mp) = line.split_whitespace().nth(4) else {
            continue;
        };
        let mp = unescape_mountinfo_field(raw_mp);
        if norm_target == "/" || mp == norm_target || mp.starts_with(&prefix) {
            found.insert(mp);
        }
    }
    found.into_iter().collect()
}

pub(super) fn unescape_mountinfo_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Splits an absolute bind source path into `(allowlisted_base_dir, relative_subpath)`.
pub fn split_allowed_bind_source<'a>(
    source: &Path,
    allowed_prefixes: &'a [&'a str],
) -> Result<(&'a Path, PathBuf), String> {
    let src_str = source
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 bind mount source '{}'", source.display()))?;
    for prefix in allowed_prefixes {
        if let Some(rel_str) = src_str.strip_prefix(prefix) {
            if rel_str.is_empty() {
                return Err(format!("bind source '{src_str}' cannot equal prefix root"));
            }
            let rel = Path::new(rel_str);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|comp| !matches!(comp, Component::Normal(_)))
            {
                return Err(format!("invalid relative bind subpath '{rel_str}'"));
            }
            return Ok((Path::new(prefix.trim_end_matches('/')), rel.to_path_buf()));
        }
    }
    Err(format!(
        "bind source '{src_str}' outside allowlisted prefixes"
    ))
}

/// Opens a bind source beneath `base_dir` via `openat2` refusing symlinks and magic links,
/// allowing only regular files or directories.
pub fn resolve_bind_source_fd(
    base_dir: &Path,
    rel_path: &Path,
) -> Result<(OwnedFd, FileType), String> {
    let base_fd = openat2(
        CWD,
        base_dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| format!("open bind base '{}': {e}", base_dir.display()))?;
    let src_fd = openat2(
        &base_fd,
        rel_path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| {
        format!(
            "open bind source '{}' beneath '{}': {e}",
            rel_path.display(),
            base_dir.display()
        )
    })?;
    let st =
        fstat(&src_fd).map_err(|e| format!("fstat bind source '{}': {e}", rel_path.display()))?;
    let ftype = FileType::from_raw_mode(st.st_mode);
    if !matches!(ftype, FileType::Directory | FileType::RegularFile) {
        return Err(format!(
            "bind source '{}' must be a regular file or directory",
            rel_path.display()
        ));
    }
    Ok((src_fd, ftype))
}

/// Creates and opens a bind target strictly beneath `rootfs_fd` using `openat2` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
pub fn prepare_and_open_bind_target_fd(
    rootfs_fd: &OwnedFd,
    rel_dst: &Path,
    is_dir: bool,
) -> Result<OwnedFd, String> {
    let mut parts = Vec::new();
    for comp in rel_dst.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg),
            _ => {
                return Err(format!(
                    "invalid bind destination component in '{}'",
                    rel_dst.display()
                ));
            }
        }
    }
    let Some((last, parents)) = parts.split_last() else {
        return Err("bind destination path is empty".to_owned());
    };

    let mut cur = openat2(
        rootfs_fd,
        ".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| format!("dup rootfs dirfd: {e}"))?;

    for seg in parents {
        match mkdirat(&cur, *seg, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => {
                return Err(format!(
                    "mkdir bind parent '{}': {e}",
                    Path::new(*seg).display()
                ));
            }
        }
        cur = openat2(
            &cur,
            *seg,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| format!("open bind parent '{}': {e}", Path::new(*seg).display()))?;
    }

    if is_dir {
        match mkdirat(&cur, *last, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => {
                return Err(format!(
                    "mkdir bind target '{}': {e}",
                    Path::new(*last).display()
                ));
            }
        }
        openat2(
            &cur,
            *last,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| format!("open bind target dir '{}': {e}", Path::new(*last).display()))
    } else {
        let fd = openat2(
            &cur,
            *last,
            OFlags::CREATE | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| {
            format!(
                "open bind target file '{}': {e}",
                Path::new(*last).display()
            )
        })?;
        let st =
            fstat(&fd).map_err(|e| format!("fstat bind target '{}': {e}", rel_dst.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(format!(
                "bind target '{}' is not a regular file",
                rel_dst.display()
            ));
        }
        Ok(fd)
    }
}

pub(crate) fn setup_isolated_debug_rootfs_and_pivot(
    rootfs: &Path,
    bin_path: &str,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<OwnedFd, String> {
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| format!("debug mount MS_PRIVATE: {e}"))?;

    fs::create_dir_all(rootfs)
        .map_err(|e| format!("create debug rootfs '{}': {e}", rootfs.display()))?;
    fs::set_permissions(rootfs, Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod debug rootfs '{}': {e}", rootfs.display()))?;
    mount(
        "tmpfs",
        rootfs,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"size=8m,mode=0755"),
    )
    .map_err(|e| {
        format!(
            "mount ephemeral debug rootfs tmpfs '{}': {e}",
            rootfs.display()
        )
    })?;

    let rootfs_fd = openat2(
        CWD,
        rootfs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| format!("open debug rootfs '{}': {e}", rootfs.display()))?;

    let proc_dir = rootfs.join("proc");
    fs::create_dir_all(&proc_dir).map_err(|e| format!("create debug /proc: {e}"))?;
    mount(
        "proc",
        &proc_dir,
        "proc",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        None::<&std::ffi::CStr>,
    )
    .map_err(|e| format!("mount debug /proc: {e}"))?;

    let tmp_dir = rootfs.join("tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create debug /tmp: {e}"))?;
    mount(
        "tmpfs",
        &tmp_dir,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        Some(c"size=16m,mode=1777"),
    )
    .map_err(|e| format!("mount debug /tmp tmpfs: {e}"))?;

    let dev_null_fd = prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("dev/null"), false)?;
    mount_bind(
        "/dev/null",
        format!("/proc/self/fd/{}", dev_null_fd.as_raw_fd()),
    )
    .map_err(|e| format!("bind debug /dev/null: {e}"))?;
    drop(dev_null_fd);

    let policy = ExecValidationPolicy::for_isolate_namespaces(true);
    let src_fd = open_and_validate_workload_exec_with_policy(bin_path, policy)?;
    let src_st = fstat(&src_fd).map_err(|e| format!("fstat debug exec target: {e}"))?;
    if src_st.st_dev != expected_dev || src_st.st_ino != expected_ino {
        return Err("debug exec target identity changed before bind mount".to_owned());
    }
    let bin_rel = Path::new(bin_path)
        .strip_prefix("/")
        .map_err(|e| format!("strip debug bin '{bin_path}': {e}"))?;
    let dst_fd = prepare_and_open_bind_target_fd(&rootfs_fd, bin_rel, false)?;
    let src_proc = format!("/proc/self/fd/{}", src_fd.as_raw_fd());
    let dst_proc = format!("/proc/self/fd/{}", dst_fd.as_raw_fd());
    mount_bind(&src_proc, &dst_proc).map_err(|e| format!("bind debug binary: {e}"))?;
    let dst_path = fs::read_link(&dst_proc)
        .map_err(|e| format!("resolve debug bind target '{bin_path}': {e}"))?;
    drop(dst_fd);
    drop(src_fd);
    mount_remount(
        &dst_path,
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )
    .map_err(|e| format!("remount debug binary read-only: {e}"))?;
    drop(rootfs_fd);

    let put_old = rootfs.join(".old_root");
    fs::create_dir_all(&put_old).map_err(|e| format!("create debug .old_root: {e}"))?;
    pivot_root(rootfs, &put_old)
        .map_err(|e| format!("debug pivot_root '{}': {e}", rootfs.display()))?;
    std::env::set_current_dir("/").map_err(|e| format!("debug chdir /: {e}"))?;
    unmount("/.old_root", UnmountFlags::DETACH)
        .map_err(|e| format!("debug umount /.old_root: {e}"))?;
    let _ = fs::remove_dir("/.old_root");

    harden_proc_mounts()?;
    mount_remount(
        "/",
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )
    .map_err(|e| format!("remount debug rootfs read-only: {e}"))?;

    let pivoted_fd = open_and_validate_workload_exec_with_policy(bin_path, policy)?;
    let pivoted_st = fstat(&pivoted_fd).map_err(|e| format!("fstat pivoted debug binary: {e}"))?;
    if pivoted_st.st_dev != expected_dev || pivoted_st.st_ino != expected_ino {
        return Err("debug exec target identity changed after pivot_root".to_owned());
    }
    Ok(pivoted_fd)
}

pub(super) fn setup_isolated_rootfs_and_pivot(cfg: &TrampolineConfig) -> Result<(), String> {
    let rootfs = cfg
        .rootfs_dir
        .as_ref()
        .ok_or_else(|| "missing rootfs_dir for Tier 1 pivot_root".to_owned())?;

    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| format!("mount MS_PRIVATE: {e}"))?;

    fs::create_dir_all(rootfs).map_err(|e| format!("create rootfs '{}': {e}", rootfs.display()))?;
    fs::set_permissions(rootfs, Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod rootfs '{}': {e}", rootfs.display()))?;
    if !cfg.overlay_lower_dirs.is_empty() {
        let upper = cfg
            .overlay_upper_dir
            .as_deref()
            .ok_or_else(|| "missing overlay_upper_dir".to_owned())?;
        let work = cfg
            .overlay_work_dir
            .as_deref()
            .ok_or_else(|| "missing overlay_work_dir".to_owned())?;
        fs::create_dir_all(upper)
            .map_err(|e| format!("create overlay upper '{}': {e}", upper.display()))?;
        fs::create_dir_all(work)
            .map_err(|e| format!("create overlay work '{}': {e}", work.display()))?;
        let opts = oci_spec::format_overlayfs_options(&cfg.overlay_lower_dirs, upper, work)?;
        mount(
            "overlay",
            rootfs,
            "overlay",
            MountFlags::NOSUID | MountFlags::NODEV,
            Some(opts.as_c_str()),
        )
        .map_err(|e| format!("mount overlayfs rootfs '{}': {e}", rootfs.display()))?;
    } else {
        mount(
            "tmpfs",
            rootfs,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV,
            Some(c"size=8m,mode=0755"),
        )
        .map_err(|e| format!("mount ephemeral rootfs tmpfs '{}': {e}", rootfs.display()))?;
    }

    let rootfs_fd = openat2(
        CWD,
        rootfs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| format!("open rootfs '{}': {e}", rootfs.display()))?;

    let proc_dir = rootfs.join("proc");
    fs::create_dir_all(&proc_dir).map_err(|e| format!("create /proc: {e}"))?;
    mount(
        "proc",
        &proc_dir,
        "proc",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        None::<&std::ffi::CStr>,
    )
    .map_err(|e| format!("mount /proc: {e}"))?;

    let tmp_dir = rootfs.join("tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create /tmp: {e}"))?;
    mount(
        "tmpfs",
        &tmp_dir,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        Some(c"size=16m,mode=1777"),
    )
    .map_err(|e| format!("mount /tmp tmpfs: {e}"))?;

    let dev_null_fd = prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("dev/null"), false)?;
    mount_bind(
        "/dev/null",
        format!("/proc/self/fd/{}", dev_null_fd.as_raw_fd()),
    )
    .map_err(|e| format!("bind /dev/null: {e}"))?;
    drop(dev_null_fd);

    for bind in &cfg.bind_mounts {
        let (base_dir, rel_src) =
            split_allowed_bind_source(&bind.source, ALLOWED_MOUNT_SOURCE_PREFIXES)?;
        let (src_fd, ftype) = resolve_bind_source_fd(base_dir, &rel_src)?;
        let rel_dst = bind
            .destination
            .strip_prefix("/")
            .map_err(|e| format!("strip bind dst '{}': {e}", bind.destination.display()))?;
        let dst_fd =
            prepare_and_open_bind_target_fd(&rootfs_fd, rel_dst, ftype == FileType::Directory)?;
        let src_proc = format!("/proc/self/fd/{}", src_fd.as_raw_fd());
        let dst_proc = format!("/proc/self/fd/{}", dst_fd.as_raw_fd());
        mount_bind_recursive(&src_proc, &dst_proc).map_err(|e| {
            format!(
                "bind mount {} -> {}: {e}",
                bind.source.display(),
                bind.destination.display()
            )
        })?;

        let remount_flags = bind_remount_flags(bind.read_only);
        let target_canonical = fs::read_link(&dst_proc)
            .map_err(|e| format!("resolve bind target '{}': {e}", bind.destination.display()))?;
        let target_str = target_canonical.to_string_lossy().into_owned();
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
        let mut submounts = submounts_under_target(&mountinfo, &target_str);
        if submounts.is_empty() {
            submounts.push(target_str);
        }
        for sub in submounts {
            mount_remount(&sub, remount_flags, "").map_err(|e| format!("remount '{sub}': {e}"))?;
        }
        let prop_flags = match quatiara::v0::MountPropagation::try_from(bind.propagation) {
            Ok(quatiara::v0::MountPropagation::Rshared) => {
                if !quatiara::validation::ALLOWED_CSI_PROPAGATION_PREFIXES
                    .iter()
                    .any(|prefix| bind.source.starts_with(prefix))
                {
                    return Err(format!(
                        "rshared propagation denied outside CSI prefix for '{}'",
                        bind.source.display()
                    ));
                }
                MountPropagationFlags::SHARED | MountPropagationFlags::REC
            }
            Ok(quatiara::v0::MountPropagation::Rslave) => {
                if !quatiara::validation::ALLOWED_CSI_PROPAGATION_PREFIXES
                    .iter()
                    .any(|prefix| bind.source.starts_with(prefix))
                {
                    return Err(format!(
                        "rslave propagation denied outside CSI prefix for '{}'",
                        bind.source.display()
                    ));
                }
                MountPropagationFlags::DOWNSTREAM | MountPropagationFlags::REC
            }
            _ => MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        };
        mount_change(&target_canonical, prop_flags).map_err(|e| {
            format!(
                "set mount propagation for '{}': {e}",
                bind.destination.display()
            )
        })?;
    }

    let Some(exec_bin) = cfg.command.first() else {
        return Err("missing workload executable in trampoline command".to_owned());
    };
    let cmd_rel = Path::new(exec_bin)
        .strip_prefix("/")
        .map_err(|e| format!("strip cmd '{exec_bin}': {e}"))?;
    let already_exists = openat2(
        &rootfs_fd,
        cmd_rel,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    );
    let needs_bind = match already_exists {
        Err(Errno::NOENT) => true,
        Ok(existing_fd) => {
            // Defense-in-depth: never execute a stale 0-byte placeholder file if a non-tmpfs
            // rootfs was somehow reused across restarts.
            let is_empty_regular = fstat(&existing_fd)
                .map(|st| {
                    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile && st.st_size == 0
                })
                .unwrap_or(false);
            drop(existing_fd);
            is_empty_regular
        }
        Err(err) => {
            return Err(format!("check cmd target '{exec_bin}' in rootfs: {err}"));
        }
    };
    if needs_bind {
        let cmd_fd = open_and_validate_workload_exec_with_policy(
            exec_bin,
            ExecValidationPolicy::for_isolate_namespaces(cfg.isolate_namespaces),
        )?;
        let dst_cmd_fd = prepare_and_open_bind_target_fd(&rootfs_fd, cmd_rel, false)?;
        let src_cmd = format!("/proc/self/fd/{}", cmd_fd.as_raw_fd());
        let dst_cmd = format!("/proc/self/fd/{}", dst_cmd_fd.as_raw_fd());
        mount_bind(&src_cmd, &dst_cmd).map_err(|e| format!("bind cmd binary: {e}"))?;
        let dst_cmd_path = fs::read_link(&dst_cmd)
            .map_err(|e| format!("resolve cmd bind target '{exec_bin}': {e}"))?;
        drop(dst_cmd_fd);
        drop(cmd_fd);
        mount_remount(
            &dst_cmd_path,
            MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
            "",
        )
        .map_err(|e| format!("remount cmd binary read-only: {e}"))?;
    }

    let put_old = rootfs.join(".old_root");
    fs::create_dir_all(&put_old).map_err(|e| format!("create .old_root: {e}"))?;
    pivot_root(rootfs, &put_old).map_err(|e| format!("pivot_root '{}': {e}", rootfs.display()))?;
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;
    unmount("/.old_root", UnmountFlags::DETACH).map_err(|e| format!("umount /.old_root: {e}"))?;
    let _ = fs::remove_dir("/.old_root");

    harden_proc_mounts()?;
    let root_flags = if cfg.root_readonly {
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV
    } else {
        MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV
    };
    mount_remount("/", root_flags, "").map_err(|e| format!("remount rootfs: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProcHardeningOp {
    ReadOnlyBind(PathBuf),
    MaskDirTmpfs(PathBuf),
    MaskFileDevNull(PathBuf),
}

/// Computes remount flags for Tier 1 bind mounts (W^X: `NOEXEC` on writable bind mounts).
pub(crate) fn bind_remount_flags(read_only: bool) -> MountFlags {
    if read_only {
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV
    } else {
        MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
    }
}

pub(super) fn plan_proc_hardening(root: &Path) -> Result<Vec<ProcHardeningOp>, String> {
    let mut ops = Vec::new();
    for &raw_path in READONLY_PROC_PATHS {
        let rel = raw_path
            .strip_prefix('/')
            .ok_or_else(|| format!("invalid readonly proc path '{raw_path}'"))?;
        let target = root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(_) => ops.push(ProcHardeningOp::ReadOnlyBind(target)),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("stat proc path '{}': {err}", target.display())),
        }
    }

    for &raw_path in MASKED_PROC_PATHS {
        let rel = raw_path
            .strip_prefix('/')
            .ok_or_else(|| format!("invalid masked proc path '{raw_path}'"))?;
        let target = root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.is_dir() => ops.push(ProcHardeningOp::MaskDirTmpfs(target)),
            Ok(_) => ops.push(ProcHardeningOp::MaskFileDevNull(target)),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "stat masked proc path '{}': {err}",
                    target.display()
                ));
            }
        }
    }
    Ok(ops)
}

pub(super) fn harden_proc_mounts() -> Result<(), String> {
    let ro_flags = MountFlags::BIND
        | MountFlags::RDONLY
        | MountFlags::NOSUID
        | MountFlags::NODEV
        | MountFlags::NOEXEC;
    for op in plan_proc_hardening(Path::new("/"))? {
        match op {
            ProcHardeningOp::ReadOnlyBind(path) => {
                mount_bind(&path, &path)
                    .map_err(|e| format!("bind readonly proc '{}': {e}", path.display()))?;
                mount_remount(&path, ro_flags, "")
                    .map_err(|e| format!("remount readonly proc '{}': {e}", path.display()))?;
            }
            ProcHardeningOp::MaskDirTmpfs(path) => {
                mount(
                    "tmpfs",
                    &path,
                    "tmpfs",
                    MountFlags::RDONLY
                        | MountFlags::NOSUID
                        | MountFlags::NODEV
                        | MountFlags::NOEXEC,
                    Some(c"size=0,mode=0000"),
                )
                .map_err(|e| format!("mask proc dir '{}': {e}", path.display()))?;
            }
            ProcHardeningOp::MaskFileDevNull(path) => {
                mount_bind("/dev/null", &path)
                    .map_err(|e| format!("mask proc file '{}': {e}", path.display()))?;
                mount_remount(&path, ro_flags, "")
                    .map_err(|e| format!("remount masked proc file '{}': {e}", path.display()))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_remount_flags_enforces_noexec_on_writable_binds() {
        let ro = bind_remount_flags(true);
        assert!(ro.contains(MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV));
        assert!(!ro.contains(MountFlags::NOEXEC));
        let rw = bind_remount_flags(false);
        assert!(!rw.contains(MountFlags::RDONLY));
        assert!(rw.contains(MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV));
    }
}
