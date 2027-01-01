// SPDX-License-Identifier: Apache-2.0
//! Safe self-re-exec Tier 1 workload isolation trampoline (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, mkdirat, openat2};
use rustix::io::{Errno, pread};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::process::{
    Gid, Pid, PidfdFlags, Signal, Uid, getegid, geteuid, getgid, getuid, kill_process, pidfd_open,
    pidfd_send_signal, pivot_root, set_parent_process_death_signal,
};
use rustix::stdio::dup2_stdin;
#[allow(deprecated)]
use rustix::thread::{
    CapabilitiesSecureBits, CapabilitySet, CapabilitySets, UnshareFlags, capabilities,
    capabilities_secure_bits, capability_is_in_bounding_set, clear_ambient_capability_set,
    remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid, unshare,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};
use serde::{Deserialize, Serialize};

use crate::policy::{
    ALLOWED_MOUNT_SOURCE_PREFIXES, validate_executable_path_with_policy, validate_private_mount,
};

/// Maximum JSON config payload accepted over trampoline `stdin` (64 KiB).
pub const MAX_TRAMPOLINE_CONFIG_BYTES: usize = 65_536;

/// Linux x32 ABI syscall number bit (`>= 0x4000_0000`) rejected unconditionally in seccomp-BPF.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Linux `CLONE_NEWTIME` flag (`0x80`).
pub const CLONE_NEWTIME_FLAG: u64 = 0x0000_0080;

/// Maximum Linux seccomp-BPF instruction count.
const MAX_BPF_INSNS: usize = 4_096;

/// Kernel `cap_last_cap` sysctl path.
const CAP_LAST_CAP_PATH: &str = "/proc/sys/kernel/cap_last_cap";
const MAX_CAP_BIT: u32 = 63;

/// Subpaths beneath `/proc` remounted read-only inside Tier 1 workloads.
pub const READONLY_PROC_PATHS: &[&str] = &["/proc/sys", "/proc/bus", "/proc/fs", "/proc/irq"];

/// Sensitive `/proc` files and directories masked with `/dev/null` or empty read-only `tmpfs`.
pub const MASKED_PROC_PATHS: &[&str] = &[
    "/proc/kcore",
    "/proc/keys",
    "/proc/sysrq-trigger",
    "/proc/acpi",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/asound",
    "/proc/kmsg",
];

/// Validated private bind-mount entry forwarded to the Tier 1 trampoline over `stdin`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrampolineBindMount {
    /// Host source path inside allowlisted `/var/lib/ibitus/{volumes,images,shared}/`.
    pub source: PathBuf,
    /// Container destination path inside the pivoted rootfs.
    pub destination: PathBuf,
    /// Whether the mount and all nested submounts are remounted read-only.
    pub read_only: bool,
}

/// Structured Tier 1 isolation configuration serialized from `ocad` to `--cotis-trampoline`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrampolineConfig {
    /// Optional cgroup v2 directory whose `cgroup.procs` must accept this workload PID fail-closed.
    pub cgroup_dir: Option<PathBuf>,
    /// Dedicated container rootfs directory pivoted into `/` when `isolate_namespaces` is enabled.
    pub rootfs_dir: Option<PathBuf>,
    /// Enable full namespace (`NEWPID|NEWNET|NEWCGROUP|NEWIPC|NEWUTS|NEWNS`) + `pivot_root` isolation.
    pub isolate_namespaces: bool,
    /// Also unshare `CLONE_NEWUSER` with single-ID self mapping (rootless containers).
    pub use_user_namespace: bool,
    /// Unprivileged workload UID applied after namespace setup and before workload `exec`.
    pub uid: u32,
    /// Unprivileged workload GID applied after namespace setup and before workload `exec`.
    pub gid: u32,
    /// Private bind mounts attached inside the isolated rootfs.
    pub bind_mounts: Vec<TrampolineBindMount>,
    /// Workload environment variables applied *only* immediately before final workload `execve`.
    pub env: BTreeMap<String, String>,
    /// Validated executable path + arguments.
    pub command: Vec<String>,
}

/// Validates and parses a JSON-encoded [`TrampolineConfig`].
pub fn parse_trampoline_config_json(bytes: &[u8]) -> Result<TrampolineConfig, String> {
    if bytes.len() > MAX_TRAMPOLINE_CONFIG_BYTES {
        return Err(format!(
            "trampoline config exceeds {MAX_TRAMPOLINE_CONFIG_BYTES} bytes"
        ));
    }
    let cfg: TrampolineConfig =
        serde_json::from_slice(bytes).map_err(|e| format!("parse trampoline config JSON: {e}"))?;

    quatiara::validation::validate_workload_command(&cfg.command).map_err(|e| e.to_string())?;
    let Some(exec_bin) = cfg.command.first() else {
        return Err("missing workload executable in trampoline command".to_owned());
    };
    validate_executable_path_with_policy(exec_bin, cfg.isolate_namespaces)
        .map_err(|e| e.to_string())?;

    for mount_spec in &cfg.bind_mounts {
        let src = mount_spec
            .source
            .to_str()
            .ok_or_else(|| "non-UTF-8 bind mount source".to_owned())?;
        let dst = mount_spec
            .destination
            .to_str()
            .ok_or_else(|| "non-UTF-8 bind mount destination".to_owned())?;
        validate_private_mount(src, dst, mount_spec.read_only, false).map_err(|e| e.to_string())?;
    }

    if cfg.isolate_namespaces {
        if cfg.uid == 0 || cfg.gid == 0 {
            return Err("isolated Tier 1 workload cannot run as UID/GID 0".to_owned());
        }
        let Some(rootfs) = &cfg.rootfs_dir else {
            return Err("isolated Tier 1 workload requires rootfs_dir".to_owned());
        };
        let rootfs_str = rootfs.to_string_lossy();
        if !rootfs.is_absolute() || rootfs_str.contains("..") {
            return Err(format!("invalid rootfs_dir '{}'", rootfs.display()));
        }
    }

    quatiara::validation::validate_workload_env(
        cfg.env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )
    .map_err(|e| e.to_string())?;

    Ok(cfg)
}

/// Returns the list of high-risk Linux syscall numbers blocked with `EPERM` in Tier 1 workloads.
#[must_use]
pub fn blocked_tier1_syscalls() -> Vec<i64> {
    let mut syscalls = vec![
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_clone3,
        libc::SYS_bpf,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_syslog,
        libc::SYS_acct,
        libc::SYS_clock_settime,
        libc::SYS_settimeofday,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_mount_setattr,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_fspick,
        libc::SYS_fsconfig,
        libc::SYS_personality,
        libc::SYS_quotactl,
        libc::SYS_kcmp,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
    ];
    #[cfg(target_arch = "x86_64")]
    syscalls.extend_from_slice(&[libc::SYS_iopl, libc::SYS_ioperm, libc::SYS_modify_ldt]);
    syscalls
}

fn blocked_clone_namespace_flags() -> [u64; 8] {
    [
        u64::from(libc::CLONE_NEWNS.cast_unsigned()),
        u64::from(libc::CLONE_NEWCGROUP.cast_unsigned()),
        u64::from(libc::CLONE_NEWUTS.cast_unsigned()),
        u64::from(libc::CLONE_NEWIPC.cast_unsigned()),
        u64::from(libc::CLONE_NEWUSER.cast_unsigned()),
        u64::from(libc::CLONE_NEWPID.cast_unsigned()),
        u64::from(libc::CLONE_NEWNET.cast_unsigned()),
        CLONE_NEWTIME_FLAG,
    ]
}

fn build_x32_reject_prefix(eperm: u32) -> [sock_filter; 3] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    let ret_errno = libc::SECCOMP_RET_ERRNO | (eperm & 0x0000_FFFF);
    [
        sock_filter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        sock_filter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: ret_errno,
        },
    ]
}

/// Compiles the Tier 1 `seccomp-BPF` filter rejecting x32 ABI syscalls, `clone3`, `clone`
/// namespace creation flags (`CLONE_NEW*`), and high-risk syscalls with `EPERM`.
pub fn build_tier1_seccomp_filter() -> Result<BpfProgram, String> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|e| format!("unsupported seccomp arch '{}': {e}", std::env::consts::ARCH))?;
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in blocked_tier1_syscalls() {
        rules.insert(nr, Vec::new());
    }

    let mut clone_rules = Vec::with_capacity(8);
    for flag in blocked_clone_namespace_flags() {
        let cond = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(flag),
            flag,
        )
        .map_err(|e| format!("build clone seccomp condition: {e}"))?;
        let rule =
            SeccompRule::new(vec![cond]).map_err(|e| format!("build clone seccomp rule: {e}"))?;
        clone_rules.push(rule);
    }
    rules.insert(libc::SYS_clone, clone_rules);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(eperm),
        arch,
    )
    .map_err(|e| format!("build seccomp filter: {e}"))?;
    let body: BpfProgram = filter
        .try_into()
        .map_err(|e| format!("compile seccomp BPF program: {e}"))?;

    let prefix = build_x32_reject_prefix(eperm);
    let total_len = prefix.len().saturating_add(body.len());
    if total_len >= MAX_BPF_INSNS {
        return Err(format!("compiled seccomp BPF too large: {total_len} insns"));
    }
    let mut program = Vec::with_capacity(total_len);
    program.extend_from_slice(&prefix);
    program.extend(body);
    Ok(program)
}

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

fn unescape_mountinfo_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Computes single-ID rootless `uid_map`/`gid_map` lines for `CLONE_NEWUSER`.
#[must_use]
pub fn userns_id_maps(outer_uid: u32, outer_gid: u32, cfg: &TrampolineConfig) -> (String, String) {
    let host_uid = if outer_uid == 0 { cfg.uid } else { outer_uid };
    let host_gid = if outer_gid == 0 { cfg.gid } else { outer_gid };
    (format!("0 {host_uid} 1\n"), format!("0 {host_gid} 1\n"))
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

fn read_cap_last_cap(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map_or(MAX_CAP_BIT, |v| v.min(MAX_CAP_BIT))
}

fn iter_cap_bits(last_cap: u32) -> impl Iterator<Item = CapabilitySet> {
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

/// Stage 1 entrypoint (`ocad --cotis-trampoline --config-stdin`): refuses any leaked environment,
/// attaches to cgroup v2 fail-closed, unshares namespaces, and re-execs Stage 2 inside `NEWPID`.
pub fn run_trampoline_main(args: &[String]) -> Result<(), String> {
    ensure_clean_preisolation_env()?;
    if args != ["--config-stdin"] {
        return Err("expected '--cotis-trampoline --config-stdin'".to_owned());
    }
    let raw = read_stdin_bytes()?;
    run_trampoline_stage1_from_bytes(&raw)
}

/// Stage 2 entrypoint (`ocad --cotis-trampoline-stage2 --config-stdin`): sets `PR_SET_PDEATHSIG`,
/// pivots rootfs, drops UID/GID/caps, installs seccomp-BPF, audits FDs, then applies env and execs.
pub fn run_trampoline_stage2_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    if args != ["--config-stdin"] {
        return Err("expected '--cotis-trampoline-stage2 --config-stdin'".to_owned());
    }
    let raw = read_stdin_bytes()?;
    let cfg = parse_trampoline_config_json(&raw)?;
    execute_stage2(&cfg)
}

pub(crate) fn ensure_clean_preisolation_env() -> Result<(), String> {
    check_clean_preisolation_env(std::env::vars_os())
}

fn is_allowed_preisolation_env_var(key: &std::ffi::OsStr, value: &std::ffi::OsStr) -> bool {
    // LLVM's `-C instrument-coverage` profiler runtime constructor (`compiler-rt`
    // `InstrProfilingFile.c:truncateCurrentFile`) calls
    // `setenv("__LLVM_PROFILE_RT_INIT_ONCE", "__LLVM_PROFILE_RT_INIT_ONCE", 1)`
    // before `main()` even when spawned with `env_clear()`, and child test processes
    // need `LLVM_PROFILE_FILE` to avoid scattering `.profraw` files under crate roots.
    // Permit only those exact variables under `cfg(coverage)`; production (`not(coverage)`)
    // builds remain strictly empty-environment fail-closed, and Stage 2 still runs
    // `.env_clear()` before exec'ing isolated workloads.
    #[cfg(coverage)]
    {
        (key == "__LLVM_PROFILE_RT_INIT_ONCE" && value == "__LLVM_PROFILE_RT_INIT_ONCE")
            || key == "LLVM_PROFILE_FILE"
    }
    #[cfg(not(coverage))]
    {
        let _ = (key, value);
        false
    }
}

fn check_clean_preisolation_env<I>(vars: I) -> Result<(), String>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    if vars
        .into_iter()
        .any(|(key, value)| !is_allowed_preisolation_env_var(&key, &value))
    {
        return Err("trampoline refused non-empty pre-isolation environment".to_owned());
    }
    Ok(())
}

fn read_stdin_bytes() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_TRAMPOLINE_CONFIG_BYTES.saturating_add(1)).unwrap_or(65_537);
    std::io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read trampoline config from stdin: {e}"))?;
    Ok(buf)
}

fn wait_stage2_forwarding_signals(
    mut child: std::process::Child,
    stage2_pidfd: Option<OwnedFd>,
) -> Result<ExitStatus, String> {
    let child_pid = child.id();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("stage1 signal runtime: {e}"))?;

    rt.block_on(async move {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("register SIGTERM handler: {e}"))?;
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .map_err(|e| format!("register SIGINT handler: {e}"))?;
        let mut tick = tokio::time::interval(Duration::from_millis(20));

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    forward_signal_to_stage2(child_pid, stage2_pidfd.as_ref(), Signal::TERM);
                }
                _ = sigint.recv() => {
                    forward_signal_to_stage2(child_pid, stage2_pidfd.as_ref(), Signal::INT);
                }
                _ = tick.tick() => {
                    if let Some(status) = child.try_wait().map_err(|e| format!("wait stage2 trampoline: {e}"))? {
                        return Ok(status);
                    }
                }
            }
        }
    })
}

fn forward_signal_to_stage2(pid: u32, pidfd: Option<&OwnedFd>, sig: Signal) {
    if let Some(fd) = pidfd {
        let _ = pidfd_send_signal(fd, sig);
        return;
    }
    if let Ok(raw) = i32::try_from(pid)
        && let Some(p) = Pid::from_raw(raw)
    {
        let _ = kill_process(p, sig);
    }
}

fn run_trampoline_stage1_from_bytes(raw: &[u8]) -> Result<(), String> {
    let cfg = parse_trampoline_config_json(raw)?;

    if let Some(cg_dir) = &cfg.cgroup_dir {
        let procs = cg_dir.join("cgroup.procs");
        fs::write(&procs, format!("{}\n", std::process::id()))
            .map_err(|e| format!("attach cgroup fail-closed '{}': {e}", procs.display()))?;
    }

    if !cfg.isolate_namespaces {
        return execute_stage2(&cfg);
    }

    let outer_uid = getuid().as_raw();
    let outer_gid = getgid().as_raw();
    unshare_tier1_namespaces(cfg.use_user_namespace)?;
    finish_trampoline_stage1(raw, &cfg, outer_uid, outer_gid)
}

pub(crate) fn unshare_tier1_namespaces(use_user_namespace: bool) -> Result<(), String> {
    let mut flags = UnshareFlags::NEWPID
        | UnshareFlags::NEWNET
        | UnshareFlags::NEWCGROUP
        | UnshareFlags::NEWIPC
        | UnshareFlags::NEWUTS
        | UnshareFlags::NEWNS;
    if use_user_namespace {
        flags |= UnshareFlags::NEWUSER;
    }

    // Safe: single-threaded pre-exec trampoline before spawning any child.
    #[allow(deprecated)]
    unshare(flags).map_err(|e| format!("unshare Tier 1 namespaces: {e}"))?;
    Ok(())
}

fn finish_trampoline_stage1(
    raw: &[u8],
    cfg: &TrampolineConfig,
    outer_uid: u32,
    outer_gid: u32,
) -> Result<(), String> {
    if cfg.use_user_namespace {
        match fs::write("/proc/self/setgroups", "deny") {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("write setgroups: {err}")),
        }
        let (uid_map, gid_map) = userns_id_maps(outer_uid, outer_gid, cfg);
        fs::write("/proc/self/uid_map", uid_map).map_err(|e| format!("write uid_map: {e}"))?;
        fs::write("/proc/self/gid_map", gid_map).map_err(|e| format!("write gid_map: {e}"))?;
    }

    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut stage2_cmd = Command::new(self_exe);
    stage2_cmd
        .arg("--cotis-trampoline-stage2")
        .arg("--config-stdin")
        .env_clear()
        .stdin(Stdio::piped());
    crate::runtime::preserve_llvm_profile_env(&mut stage2_cmd);
    let mut child = stage2_cmd
        .spawn()
        .map_err(|e| format!("spawn stage2 trampoline: {e}"))?;

    if let Some(mut stdin_pipe) = child.stdin.take() {
        use std::io::Write;
        if let Err(err) = stdin_pipe.write_all(raw) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("write stage2 config: {err}"));
        }
    }
    let stage2_pidfd = i32::try_from(child.id())
        .ok()
        .and_then(Pid::from_raw)
        .and_then(|p| pidfd_open(p, PidfdFlags::NONBLOCK).ok());

    let status = wait_stage2_forwarding_signals(child, stage2_pidfd)?;
    if !status.success() {
        return Err(format!("stage2 exited with {status}"));
    }
    Ok(())
}

fn execute_stage2(cfg: &TrampolineConfig) -> Result<(), String> {
    if cfg.isolate_namespaces {
        setup_isolated_rootfs_and_pivot(cfg)?;
    }

    drop_privileges_and_capabilities(cfg)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))?;

    let dev_null = OpenOptions::new()
        .read(true)
        .open("/dev/null")
        .map_err(|e| format!("open /dev/null: {e}"))?;
    dup2_stdin(&dev_null).map_err(|e| format!("redirect stdin to /dev/null: {e}"))?;
    drop(dev_null);

    let Some(exec_bin) = cfg.command.first() else {
        return Err("missing workload executable in trampoline command".to_owned());
    };
    let rest = cfg.command.get(1..).unwrap_or(&[]);
    let exec_fd = open_and_validate_workload_exec_with_policy(
        exec_bin,
        ExecValidationPolicy::for_isolate_namespaces(cfg.isolate_namespaces),
    )?;

    // Production Tier 1 workloads always run with `isolate_namespaces = true` under `ipisd`,
    // which guarantees clean stdio-only FDs. Unprivileged host dev/test runs (`false`) may
    // inherit shell/IDE FDs lacking `O_CLOEXEC`.
    if cfg.isolate_namespaces {
        audit_cloexec_fds_in(
            Path::new("/proc/self/fd"),
            Path::new("/proc/self/fdinfo"),
            &[exec_fd.as_raw_fd()],
        )?;
    }

    let fd_path = format!("/proc/self/fd/{}", exec_fd.as_raw_fd());
    let mut exec_cmd = Command::new(fd_path);
    exec_cmd.arg0(exec_bin).args(rest).env_clear();
    if !cfg.isolate_namespaces {
        crate::runtime::preserve_llvm_profile_env(&mut exec_cmd);
    }
    let err = exec_cmd.envs(&cfg.env).exec();
    Err(format!("exec '{exec_bin}' failed: {err}"))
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

fn setup_isolated_rootfs_and_pivot(cfg: &TrampolineConfig) -> Result<(), String> {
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
    mount(
        "tmpfs",
        rootfs,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"size=8m,mode=0755"),
    )
    .map_err(|e| format!("mount ephemeral rootfs tmpfs '{}': {e}", rootfs.display()))?;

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

        let remount_flags = if bind.read_only {
            MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV
        } else {
            MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV
        };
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
    mount_remount(
        "/",
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )
    .map_err(|e| format!("remount rootfs read-only: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcHardeningOp {
    ReadOnlyBind(PathBuf),
    MaskDirTmpfs(PathBuf),
    MaskFileDevNull(PathBuf),
}

fn plan_proc_hardening(root: &Path) -> Result<Vec<ProcHardeningOp>, String> {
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

fn harden_proc_mounts() -> Result<(), String> {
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

fn drop_privileges_and_capabilities(cfg: &TrampolineConfig) -> Result<(), String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> TrampolineConfig {
        TrampolineConfig {
            cgroup_dir: Some(PathBuf::from("/sys/fs/cgroup/workloads/app-01")),
            rootfs_dir: Some(PathBuf::from("/var/lib/ibitus/cotes/app-01/rootfs")),
            isolate_namespaces: true,
            use_user_namespace: false,
            uid: 65534,
            gid: 65534,
            bind_mounts: vec![TrampolineBindMount {
                source: PathBuf::from("/var/lib/ibitus/volumes/v1"),
                destination: PathBuf::from("/data"),
                read_only: true,
            }],
            env: BTreeMap::from([("IBITUS_APP".to_owned(), "ok".to_owned())]),
            command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
        }
    }

    /// Minimal classic-BPF interpreter evaluating seccomp-BPF programs against synthetic `seccomp_data`.
    fn eval_seccomp_bpf(prog: &[sock_filter], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (i, arg) in args.iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&arg.to_le_bytes());
        }
        let load_u32 =
            |off: usize| -> u32 { u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) };

        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let insn = &prog[pc];
            match insn.code {
                0x20 => acc = load_u32(insn.k as usize), // BPF_LD | BPF_W | BPF_ABS
                0x54 => acc &= insn.k,                   // BPF_ALU | BPF_AND | BPF_K
                0x05 => {
                    pc += 1 + insn.k as usize; // BPF_JMP | BPF_JA
                    continue;
                }
                0x15 => {
                    // BPF_JMP | BPF_JEQ | BPF_K
                    pc += 1 + if acc == insn.k { insn.jt } else { insn.jf } as usize;
                    continue;
                }
                0x25 => {
                    // BPF_JMP | BPF_JGT | BPF_K
                    pc += 1 + if acc > insn.k { insn.jt } else { insn.jf } as usize;
                    continue;
                }
                0x35 => {
                    // BPF_JMP | BPF_JGE | BPF_K
                    pc += 1 + if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                    continue;
                }
                0x06 => return insn.k, // BPF_RET | BPF_K
                other => panic!("unexpected BPF opcode {other:#x} at pc={pc}"),
            }
            pc += 1;
        }
    }

    fn native_audit_arch() -> u32 {
        #[cfg(target_arch = "x86_64")]
        {
            62 | 0x8000_0000 | 0x4000_0000
        }
        #[cfg(target_arch = "aarch64")]
        {
            183 | 0x8000_0000 | 0x4000_0000
        }
        #[cfg(target_arch = "riscv64")]
        {
            243 | 0x8000_0000 | 0x4000_0000
        }
    }

    #[test]
    fn validates_trampoline_json_seccomp_vm_and_mountinfo_submounts() {
        let json = serde_json::to_vec(&valid_config()).unwrap();
        let parsed = parse_trampoline_config_json(&json).unwrap();
        assert_eq!(parsed.uid, 65534);
        assert_eq!(parsed.gid, 65534);
        assert!(parsed.isolate_namespaces);

        let mut root_cfg = valid_config();
        root_cfg.uid = 0;
        assert!(
            parse_trampoline_config_json(&serde_json::to_vec(&root_cfg).unwrap())
                .unwrap_err()
                .contains("UID/GID 0")
        );

        let mut no_rootfs = valid_config();
        no_rootfs.rootfs_dir = None;
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&no_rootfs).unwrap()).is_err());

        let mut shell_cfg = valid_config();
        shell_cfg.command = vec!["//bin/sh".to_owned()];
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&shell_cfg).unwrap()).is_err());

        let mut nul_cmd = valid_config();
        nul_cmd.command.push("bad\0arg".to_owned());
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&nul_cmd).unwrap()).is_err());

        let mut secret_mount = valid_config();
        secret_mount.bind_mounts = vec![TrampolineBindMount {
            source: PathBuf::from("/var/lib/ibitus/aron"),
            destination: PathBuf::from("/keys"),
            read_only: true,
        }];
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&secret_mount).unwrap()).is_err());

        let mut bad_env = valid_config();
        bad_env.env.insert("BAD=KEY".to_owned(), "v".to_owned());
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&bad_env).unwrap()).is_err());

        let mut nul_env = valid_config();
        nul_env.env.insert("KEY".to_owned(), "v\0x".to_owned());
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&nul_env).unwrap()).is_err());

        assert!(
            parse_trampoline_config_json(&vec![b' '; MAX_TRAMPOLINE_CONFIG_BYTES + 1]).is_err()
        );

        let mountinfo = "\
101 10 0:1 / /var/lib/ibitus/cotes/app-01/rootfs/data rw,relatime - ext4 /dev/vda rw
102 101 0:2 / /var/lib/ibitus/cotes/app-01/rootfs/data/sub\\040dir rw,relatime - tmpfs tmp rw
103 10 0:3 / /var/lib/ibitus/cotes/app-01/rootfs/data2 rw - tmpfs tmp rw
";
        let subs = submounts_under_target(mountinfo, "/var/lib/ibitus/cotes/app-01/rootfs/data");
        assert_eq!(
            subs,
            vec![
                "/var/lib/ibitus/cotes/app-01/rootfs/data",
                "/var/lib/ibitus/cotes/app-01/rootfs/data/sub dir"
            ]
        );
        assert_eq!(submounts_under_target(mountinfo, "/").len(), 3);

        // Execute compiled seccomp-BPF program in pure-Rust VM.
        let bpf = build_tier1_seccomp_filter().unwrap();
        let arch = native_audit_arch();
        let eperm_ret = libc::SECCOMP_RET_ERRNO | (u32::try_from(libc::EPERM).unwrap() & 0xFFFF);
        let allow_ret = libc::SECCOMP_RET_ALLOW;

        assert_eq!(
            eval_seccomp_bpf(
                &bpf,
                u32::try_from(libc::SYS_getpid).unwrap(),
                0xDEAD_BEEF,
                [0; 6]
            ),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        for x32_nr in [
            u32::try_from(libc::SYS_io_uring_setup).unwrap() | X32_SYSCALL_BIT,
            u32::try_from(libc::SYS_getpid).unwrap() | X32_SYSCALL_BIT,
            u32::MAX,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&bpf, x32_nr, arch, [0; 6]),
                eperm_ret,
                "x32 nr {x32_nr:#x} must return EPERM"
            );
        }
        assert_eq!(
            eval_seccomp_bpf(&bpf, u32::try_from(libc::SYS_clone3).unwrap(), arch, [0; 6]),
            eperm_ret
        );
        for flag in blocked_clone_namespace_flags() {
            assert_eq!(
                eval_seccomp_bpf(
                    &bpf,
                    u32::try_from(libc::SYS_clone).unwrap(),
                    arch,
                    [flag, 0, 0, 0, 0, 0]
                ),
                eperm_ret
            );
            assert_eq!(
                eval_seccomp_bpf(
                    &bpf,
                    u32::try_from(libc::SYS_clone).unwrap(),
                    arch,
                    [
                        flag | u64::from(libc::SIGCHLD.cast_unsigned()),
                        0,
                        0,
                        0,
                        0,
                        0
                    ]
                ),
                eperm_ret
            );
        }
        let thread_flags = u64::from(libc::CLONE_VM.cast_unsigned())
            | u64::from(libc::CLONE_FS.cast_unsigned())
            | u64::from(libc::CLONE_FILES.cast_unsigned())
            | u64::from(libc::CLONE_SIGHAND.cast_unsigned())
            | u64::from(libc::CLONE_THREAD.cast_unsigned());
        assert_eq!(
            eval_seccomp_bpf(
                &bpf,
                u32::try_from(libc::SYS_clone).unwrap(),
                arch,
                [thread_flags, 0, 0, 0, 0, 0]
            ),
            allow_ret
        );

        let mut new_blocked = vec![
            libc::SYS_personality,
            libc::SYS_pidfd_getfd,
            libc::SYS_name_to_handle_at,
            libc::SYS_quotactl,
            libc::SYS_kcmp,
            libc::SYS_sethostname,
            libc::SYS_setdomainname,
            libc::SYS_io_uring_setup,
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_unshare,
        ];
        #[cfg(target_arch = "x86_64")]
        new_blocked.extend_from_slice(&[libc::SYS_iopl, libc::SYS_ioperm, libc::SYS_modify_ldt]);
        for nr in new_blocked {
            assert_eq!(
                eval_seccomp_bpf(&bpf, u32::try_from(nr).unwrap(), arch, [0; 6]),
                eperm_ret,
                "blocked syscall {nr} must return EPERM"
            );
        }
        for allowed_nr in [libc::SYS_read, libc::SYS_write, libc::SYS_getpid] {
            assert_eq!(
                eval_seccomp_bpf(&bpf, u32::try_from(allowed_nr).unwrap(), arch, [0; 6]),
                allow_ret
            );
        }

        // Fail-closed cgroup attach: missing cgroup.procs rejects before namespaces/exec.
        let dir = tempfile::tempdir().unwrap();
        let mut missing_cg = valid_config();
        missing_cg.isolate_namespaces = false;
        missing_cg.cgroup_dir = Some(dir.path().join("nonexistent-cg"));
        let err = run_trampoline_stage1_from_bytes(&serde_json::to_vec(&missing_cg).unwrap())
            .unwrap_err();
        assert!(err.contains("attach cgroup fail-closed"));
    }

    #[test]
    fn openat2_bind_and_exec_validation_block_symlinks_traversal_and_special_files() {
        let dir = tempfile::tempdir().unwrap();
        let volumes = dir.path().join("volumes");
        let rootfs = dir.path().join("rootfs");
        fs::create_dir_all(volumes.join("v1/sub")).unwrap();
        fs::create_dir_all(&rootfs).unwrap();

        let src_file = volumes.join("v1/data.txt");
        fs::write(&src_file, b"ok").unwrap();
        let prefix = format!("{}/", volumes.display());
        let prefixes = [prefix.as_str()];
        let (base, rel) = split_allowed_bind_source(&src_file, &prefixes).unwrap();
        assert_eq!(base, volumes.as_path());
        assert_eq!(rel, PathBuf::from("v1/data.txt"));
        assert!(split_allowed_bind_source(&volumes, &[prefix.as_str()]).is_err());
        assert!(split_allowed_bind_source(&volumes.join("../escape"), &[prefix.as_str()]).is_err());
        assert!(split_allowed_bind_source(Path::new("/etc/passwd"), &[prefix.as_str()]).is_err());

        let (_fd, ftype) = resolve_bind_source_fd(base, &rel).unwrap();
        assert_eq!(ftype, FileType::RegularFile);
        let (_dfd, dft) = resolve_bind_source_fd(base, Path::new("v1/sub")).unwrap();
        assert_eq!(dft, FileType::Directory);

        let sym_src = volumes.join("v1/sym");
        std::os::unix::fs::symlink(&src_file, &sym_src).unwrap();
        assert!(resolve_bind_source_fd(base, Path::new("v1/sym")).is_err());

        let fifo_src = volumes.join("v1/fifo");
        rustix::fs::mknodat(
            CWD,
            &fifo_src,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(resolve_bind_source_fd(base, Path::new("v1/fifo")).is_err());

        let rootfs_fd = openat2(
            CWD,
            &rootfs,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .unwrap();
        assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("a/b/file"), false).is_ok());
        assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("a/c/dir"), true).is_ok());
        assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new(""), false).is_err());
        assert!(
            prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("../escape"), false).is_err()
        );

        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, rootfs.join("sym_parent")).unwrap();
        assert!(
            prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("sym_parent/x"), false).is_err()
        );
        std::os::unix::fs::symlink(&src_file, rootfs.join("sym_final")).unwrap();
        assert!(
            prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("sym_final"), false).is_err()
        );

        // Executable validation (ELF magic, no shebangs, no hardlinks, no setuid, strict prefix/root).
        let good_bin = dir.path().join("probe");
        fs::write(&good_bin, b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::set_permissions(&good_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                good_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_ok()
        );
        // STRICT mode rejects non-allowlisted prefix and (when unprivileged) non-root owner.
        assert!(open_and_validate_workload_exec(good_bin.to_str().unwrap()).is_err());

        let shebang_bin = dir.path().join("script-probe");
        fs::write(&shebang_bin, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&shebang_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                shebang_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        let non_elf = dir.path().join("plain-probe");
        fs::write(&non_elf, b"not-an-elf").unwrap();
        fs::set_permissions(&non_elf, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                non_elf.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        let hard_orig = dir.path().join("hard-orig");
        let hard_alias = dir.path().join("hard-alias");
        fs::write(&hard_orig, b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::set_permissions(&hard_orig, fs::Permissions::from_mode(0o755)).unwrap();
        fs::hard_link(&hard_orig, &hard_alias).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                hard_alias.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        let sym_bin = dir.path().join("probe-link");
        std::os::unix::fs::symlink(&good_bin, &sym_bin).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                sym_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        let noexec_bin = dir.path().join("probe-noexec");
        fs::write(&noexec_bin, b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::set_permissions(&noexec_bin, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                noexec_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        for mode in [0o775, 0o757] {
            let writable = dir.path().join(format!("probe-{mode:o}"));
            fs::write(&writable, b"\x7fELF\x02\x01\x01\x00").unwrap();
            fs::set_permissions(&writable, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                open_and_validate_workload_exec_with_policy(
                    writable.to_str().unwrap(),
                    ExecValidationPolicy::UNPRIVILEGED_TEST,
                )
                .is_err()
            );
        }

        let sh_bin = dir.path().join("sh");
        fs::write(&sh_bin, b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::set_permissions(&sh_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                sh_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );

        let dir_bin = dir.path().join("dir-bin");
        fs::create_dir_all(&dir_bin).unwrap();
        assert!(
            open_and_validate_workload_exec_with_policy(
                dir_bin.to_str().unwrap(),
                ExecValidationPolicy::UNPRIVILEGED_TEST,
            )
            .is_err()
        );
    }

    #[test]
    fn audits_cloexec_fds_userns_maps_caps_and_stage2_signal_forwarding() {
        let dir = tempfile::tempdir().unwrap();
        let fd_dir = dir.path().join("fd");
        let fdinfo_dir = dir.path().join("fdinfo");
        fs::create_dir_all(&fd_dir).unwrap();
        fs::create_dir_all(&fdinfo_dir).unwrap();
        fs::write(fd_dir.join("0"), "").unwrap();
        fs::write(fdinfo_dir.join("0"), "pos:\t0\nflags:\t0100002\n").unwrap();
        fs::write(fd_dir.join("4"), "").unwrap();
        fs::write(fdinfo_dir.join("4"), "pos:\t0\nflags:\t02100000\n").unwrap(); // O_CLOEXEC=02000000
        assert!(audit_cloexec_fds_in(&fd_dir, &fdinfo_dir, &[]).is_ok());

        fs::write(fd_dir.join("5"), "").unwrap();
        fs::write(fdinfo_dir.join("5"), "pos:\t0\nflags:\t0100002\n").unwrap();
        assert!(
            audit_cloexec_fds_in(&fd_dir, &fdinfo_dir, &[])
                .unwrap_err()
                .contains("non-CLOEXEC fd 5")
        );
        assert!(audit_cloexec_fds_in(&fd_dir, &fdinfo_dir, &[5]).is_ok());

        let cfg = valid_config();
        assert_eq!(
            userns_id_maps(0, 0, &cfg),
            ("0 65534 1\n".to_owned(), "0 65534 1\n".to_owned())
        );
        assert_eq!(
            userns_id_maps(1000, 1001, &cfg),
            ("0 1000 1\n".to_owned(), "0 1001 1\n".to_owned())
        );

        let cap_file = dir.path().join("cap_last_cap");
        assert_eq!(read_cap_last_cap(&cap_file), 63);
        fs::write(&cap_file, "41\n").unwrap();
        assert_eq!(read_cap_last_cap(&cap_file), 41);
        assert_eq!(iter_cap_bits(41).count(), 42);

        assert!(READONLY_PROC_PATHS.contains(&"/proc/sys"));
        assert!(MASKED_PROC_PATHS.contains(&"/proc/kcore"));
        assert!(MASKED_PROC_PATHS.contains(&"/proc/sched_debug"));

        assert!(run_trampoline_main(&[]).is_err());
        assert!(run_trampoline_stage2_main(&[]).is_err());

        // Real subprocess signal forwarding check (using /usr/bin/sleep or current test binary).
        let child = Command::new("/usr/bin/sleep")
            .arg("10")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let pidfd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::NONBLOCK,
        )
        .ok();
        let handle = std::thread::spawn(move || wait_stage2_forwarding_signals(child, pidfd));
        std::thread::sleep(Duration::from_millis(50));
        forward_signal_to_stage2(pid, None, Signal::TERM);
        let status = handle.join().unwrap().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn preisolation_env_guard_is_strict_and_fail_closed() {
        let vars = |pairs: &[(&str, &str)]| -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
            pairs
                .iter()
                .map(|(k, v)| (std::ffi::OsString::from(k), std::ffi::OsString::from(v)))
                .collect()
        };

        assert!(check_clean_preisolation_env(vars(&[])).is_ok());
        assert_eq!(
            check_clean_preisolation_env(vars(&[("LD_PRELOAD", "/x")])),
            Err("trampoline refused non-empty pre-isolation environment".to_owned())
        );
        assert!(
            check_clean_preisolation_env(vars(&[("__LLVM_PROFILE_RT_INIT_ONCE", "tampered")]))
                .is_err()
        );
        assert!(
            check_clean_preisolation_env(vars(&[
                ("__LLVM_PROFILE_RT_INIT_ONCE", "__LLVM_PROFILE_RT_INIT_ONCE"),
                ("EXTRA", "1"),
            ]))
            .is_err()
        );

        let sentinel_only = check_clean_preisolation_env(vars(&[(
            "__LLVM_PROFILE_RT_INIT_ONCE",
            "__LLVM_PROFILE_RT_INIT_ONCE",
        )]));
        let profile_only =
            check_clean_preisolation_env(vars(&[("LLVM_PROFILE_FILE", "/tmp/test-%p-%m.profraw")]));
        #[cfg(coverage)]
        {
            assert!(sentinel_only.is_ok());
            assert!(profile_only.is_ok());
        }
        #[cfg(not(coverage))]
        {
            assert!(sentinel_only.is_err());
            assert!(profile_only.is_err());
        }
    }

    #[test]
    fn plans_proc_hardening_drops_nonroot_caps_and_rejects_bad_configs_and_unprivileged_unshare() {
        let dir = tempfile::tempdir().unwrap();
        let fake_root = dir.path().join("root");
        fs::create_dir_all(fake_root.join("proc/sys")).unwrap();
        fs::create_dir_all(fake_root.join("proc/acpi")).unwrap();
        fs::write(fake_root.join("proc/kcore"), b"").unwrap();
        let ops = plan_proc_hardening(&fake_root).unwrap();
        assert_eq!(
            ops,
            vec![
                ProcHardeningOp::ReadOnlyBind(fake_root.join("proc/sys")),
                ProcHardeningOp::MaskFileDevNull(fake_root.join("proc/kcore")),
                ProcHardeningOp::MaskDirTmpfs(fake_root.join("proc/acpi")),
            ]
        );

        let mut cfg = valid_config();
        cfg.isolate_namespaces = false;
        assert!(drop_privileges_and_capabilities(&cfg).is_ok());
        assert!(drop_privileges_to_uid_gid(0, 65534, false, true).is_err());
        if geteuid().as_raw() != 0 {
            assert!(drop_privileges_to_uid_gid(65534, 65534, false, true).is_err());
        }

        let mut empty_cmd = valid_config();
        empty_cmd.command.clear();
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&empty_cmd).unwrap()).is_err());

        let mut rel_rootfs = valid_config();
        rel_rootfs.rootfs_dir = Some(PathBuf::from("relative/rootfs"));
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&rel_rootfs).unwrap()).is_err());

        let mut traversal_rootfs = valid_config();
        traversal_rootfs.rootfs_dir = Some(PathBuf::from("/var/lib/../escape"));
        assert!(
            parse_trampoline_config_json(&serde_json::to_vec(&traversal_rootfs).unwrap()).is_err()
        );

        let mut bad_env = valid_config();
        bad_env
            .env
            .insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&bad_env).unwrap()).is_err());

        let mut big_arg = valid_config();
        big_arg
            .command
            .push("a".repeat(quatiara::validation::MAX_ARG_BYTES + 1));
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&big_arg).unwrap()).is_err());

        // Unprivileged namespace unshare fails closed with a clear diagnostic.
        if geteuid().as_raw() != 0 {
            let mut ns_cfg = valid_config();
            ns_cfg.cgroup_dir = None;
            let err = run_trampoline_stage1_from_bytes(&serde_json::to_vec(&ns_cfg).unwrap())
                .unwrap_err();
            assert!(err.contains("unshare Tier 1 namespaces"), "got: {err}");

            let mut userns_cfg = valid_config();
            userns_cfg.cgroup_dir = None;
            userns_cfg.use_user_namespace = true;
            let err2 = run_trampoline_stage1_from_bytes(&serde_json::to_vec(&userns_cfg).unwrap())
                .unwrap_err();
            assert!(
                err2.contains("unshare") || err2.contains("uid_map") || err2.contains("setgroups"),
                "got: {err2}"
            );
        }
    }
}
