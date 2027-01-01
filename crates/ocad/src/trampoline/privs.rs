// SPDX-License-Identifier: Apache-2.0
//! Workload executable validation, CLOEXEC FD auditing, UID/GID and capability drop.

use super::*;

/// Executable verification strictness enforced by [`open_and_validate_workload_exec_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecValidationPolicy {
    /// Require the path and resolved canonical path to start with an immutable allowlisted prefix.
    pub require_allowlisted_prefix: bool,
    /// Require the binary inode to be owned by root (`st_uid == 0`).
    pub require_root_owner: bool,
}

impl ExecValidationPolicy {
    /// Fail-closed production policy (root-owned ELF under immutable prefixes).
    pub const STRICT: Self = Self {
        require_allowlisted_prefix: true,
        require_root_owner: true,
    };

    /// Policy strictly for unprivileged non-isolated host tests (`isolate_namespaces = false`).
    pub const UNPRIVILEGED_TEST: Self = Self {
        require_allowlisted_prefix: false,
        require_root_owner: false,
    };

    /// Selects [`Self::STRICT`] for isolated production runs and [`Self::UNPRIVILEGED_TEST`] otherwise.
    #[must_use]
    pub const fn for_isolate_namespaces(isolate_namespaces: bool) -> Self {
        if isolate_namespaces {
            Self::STRICT
        } else {
            Self::UNPRIVILEGED_TEST
        }
    }
}

/// Opens and validates a Tier 1 executable under [`ExecValidationPolicy::STRICT`].
pub fn open_and_validate_workload_exec(exec_path: &str) -> Result<OwnedFd, String> {
    open_and_validate_workload_exec_with_policy(exec_path, ExecValidationPolicy::STRICT)
}

/// Opens and validates a Tier 1 executable via `openat2` (`NO_SYMLINKS | NO_MAGICLINKS`), checking
/// regular-file, executable-bit, non-writable-by-group/other, no setuid/setgid, `st_nlink == 1`,
/// optional root ownership, ELF magic header (rejecting `#!` scripts), and canonical resolved path.
pub fn open_and_validate_workload_exec_with_policy(
    exec_path: &str,
    policy: ExecValidationPolicy,
) -> Result<OwnedFd, String> {
    validate_executable_path_with_policy(exec_path, policy.require_allowlisted_prefix)
        .map_err(|e| e.to_string())?;
    let fd = openat2(
        CWD,
        exec_path,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| format!("exec target '{exec_path}' unavailable: {e}"))?;
    let st = fstat(&fd).map_err(|e| format!("fstat exec target '{exec_path}': {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("exec target '{exec_path}' is not a regular file"));
    }
    if (st.st_mode & 0o111) == 0 {
        return Err(format!("exec target '{exec_path}' is not executable"));
    }
    if (st.st_mode & 0o022) != 0 {
        return Err(format!(
            "exec target '{exec_path}' must not be group- or world-writable"
        ));
    }
    if (st.st_mode & 0o6000) != 0 {
        return Err(format!(
            "exec target '{exec_path}' must not carry setuid or setgid bits"
        ));
    }
    if st.st_nlink > 1 {
        return Err(format!(
            "exec target '{exec_path}' must not be hardlinked (nlink={})",
            st.st_nlink
        ));
    }
    if policy.require_root_owner && st.st_uid != 0 {
        return Err(format!("exec target '{exec_path}' must be owned by root"));
    }

    let mut magic = [0u8; 4];
    let mut read_total = 0usize;
    while read_total < magic.len() {
        let Some(dst) = magic.get_mut(read_total..) else {
            break;
        };
        let n = pread(&fd, dst, u64::try_from(read_total).unwrap_or(0))
            .map_err(|e| format!("read ELF header of '{exec_path}': {e}"))?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n);
    }
    if read_total < 4 || magic != [0x7f, b'E', b'L', b'F'] {
        return Err(format!(
            "exec target '{exec_path}' is not a valid ELF binary (shebang scripts rejected)"
        ));
    }

    let resolved = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map_err(|e| format!("resolve exec target '{exec_path}': {e}"))?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 resolved exec path for '{exec_path}'"))?;
    validate_executable_path_with_policy(resolved_str, policy.require_allowlisted_prefix)
        .map_err(|e| e.to_string())?;
    Ok(fd)
}

pub(super) fn read_cap_last_cap(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map_or(MAX_CAP_BIT, |v| v.min(MAX_CAP_BIT))
}

pub(super) fn iter_cap_bits(last_cap: u32) -> impl Iterator<Item = CapabilitySet> {
    (0..=last_cap.min(MAX_CAP_BIT))
        .filter_map(|bit| 1u64.checked_shl(bit).map(CapabilitySet::from_bits_retain))
}

/// Verifies every numeric file descriptor `>= 3` in `fd_dir` (except `skip_fds`) carries `O_CLOEXEC`.
pub fn audit_cloexec_fds_in(
    fd_dir: &Path,
    fdinfo_dir: &Path,
    skip_fds: &[RawFd],
) -> Result<(), String> {
    let entries =
        fs::read_dir(fd_dir).map_err(|e| format!("read fd dir '{}': {e}", fd_dir.display()))?;
    let cloexec_bit = libc::O_CLOEXEC.cast_unsigned();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("iterate fd dir '{}': {e}", fd_dir.display()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(fd_num) = name_str.parse::<RawFd>() else {
            continue;
        };
        if fd_num < 3 || skip_fds.contains(&fd_num) {
            continue;
        }
        let info_path = fdinfo_dir.join(name_str);
        let content = match fs::read_to_string(&info_path) {
            Ok(c) => c,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("read fdinfo '{}': {err}", info_path.display())),
        };
        let Some(raw_flags) = content
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .map(str::trim)
        else {
            return Err(format!("missing flags field in '{}'", info_path.display()));
        };
        let flags = u32::from_str_radix(raw_flags, 8).map_err(|e| {
            format!(
                "parse flags '{raw_flags}' in '{}': {e}",
                info_path.display()
            )
        })?;
        if (flags & cloexec_bit) == 0 {
            return Err(format!(
                "refusing exec with inheritable non-CLOEXEC fd {fd_num}"
            ));
        }
    }
    Ok(())
}

pub(super) fn drop_privileges_and_capabilities(cfg: &TrampolineConfig) -> Result<(), String> {
    drop_privileges_to_uid_gid(
        cfg.uid,
        cfg.gid,
        cfg.use_user_namespace,
        cfg.isolate_namespaces,
    )
}

pub(crate) fn drop_privileges_to_uid_gid(
    uid: u32,
    gid: u32,
    use_user_namespace: bool,
    strict_uid_drop: bool,
) -> Result<(), String> {
    if !use_user_namespace && (uid == 0 || gid == 0) {
        return Err("refusing to drop into UID/GID 0".to_owned());
    }

    let last_cap = read_cap_last_cap(Path::new(CAP_LAST_CAP_PATH));
    clear_ambient_capability_set().map_err(|e| format!("clear ambient caps: {e}"))?;

    let sets = capabilities(None).map_err(|e| format!("query capabilities: {e}"))?;
    let is_any_root = getuid().as_raw() == 0
        || geteuid().as_raw() == 0
        || getgid().as_raw() == 0
        || getegid().as_raw() == 0;
    let must_enforce_drop = strict_uid_drop || is_any_root;

    if must_enforce_drop || sets.effective.contains(CapabilitySet::SETPCAP) {
        for cap in iter_cap_bits(last_cap) {
            if capability_is_in_bounding_set(cap).map_err(|e| format!("query bounding cap: {e}"))? {
                remove_capability_from_bounding_set(cap)
                    .map_err(|e| format!("drop bounding cap: {e}"))?;
            }
        }
        let target_secbits =
            CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED;
        let cur_secbits =
            capabilities_secure_bits().map_err(|e| format!("query securebits: {e}"))?;
        if (cur_secbits & target_secbits) != target_secbits {
            set_capabilities_secure_bits(cur_secbits | target_secbits)
                .map_err(|e| format!("set securebits NO_ROOT|NO_ROOT_LOCKED: {e}"))?;
        }
    }

    if must_enforce_drop && !use_user_namespace {
        set_thread_groups(&[]).map_err(|e| format!("setgroups([]): {e}"))?;
        let target_gid = Gid::from_raw(gid);
        set_thread_res_gid(target_gid, target_gid, target_gid)
            .map_err(|e| format!("setresgid failed: {e}"))?;
        let target_uid = Uid::from_raw(uid);
        set_thread_res_uid(target_uid, target_uid, target_uid)
            .map_err(|e| format!("setresuid failed: {e}"))?;

        let (ruid, euid, rgid, egid) = (
            getuid().as_raw(),
            geteuid().as_raw(),
            getgid().as_raw(),
            getegid().as_raw(),
        );
        if ruid != uid || euid != uid || rgid != gid || egid != gid || ruid == 0 || rgid == 0 {
            return Err(
                "post-drop UID/GID verification failed: process credentials did not match target non-root identity"
                    .to_owned(),
            );
        }
    } else if !use_user_namespace {
        let (ruid, euid, rgid, egid) = (
            getuid().as_raw(),
            geteuid().as_raw(),
            getgid().as_raw(),
            getegid().as_raw(),
        );
        if ruid == 0 || euid == 0 || rgid == 0 || egid == 0 {
            return Err(
                "refusing privileged execution without privilege drop (root credential active)"
                    .to_owned(),
            );
        }
    }

    let cap_res = set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    );
    if must_enforce_drop {
        cap_res.map_err(|e| format!("clear capabilities: {e}"))?;
    } else if let Err(err) = cap_res {
        let cur = capabilities(None).map_err(|e| format!("query capabilities: {e}"))?;
        if !cur.effective.is_empty() || !cur.permitted.is_empty() || !cur.inheritable.is_empty() {
            return Err(format!("non-empty capabilities remain after drop: {err}"));
        }
    }

    let post_caps = capabilities(None).map_err(|e| format!("verify cleared capabilities: {e}"))?;
    if !post_caps.effective.is_empty()
        || !post_caps.permitted.is_empty()
        || !post_caps.inheritable.is_empty()
    {
        return Err("post-drop capabilities assertion failed: non-empty sets remain".to_owned());
    }
    Ok(())
}
