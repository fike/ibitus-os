// SPDX-License-Identifier: Apache-2.0
//! Baseline `seccomp-BPF` and Landlock LSM confinement for System Cotes (`#53`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, Scope, path_beneath_rules,
};
use rustix::thread::CapabilitySet;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch, apply_filter, sock_filter,
};

const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const MAX_BPF_INSNS: usize = 4096;

const KNOWN_SYSTEM_COTES: &[&str] = &[
    "oquenad",
    "arond",
    "pisand",
    "pisasud",
    "ocad",
    "maiand",
    "ntp-daemon",
    "ntpd-rs",
];

/// Landlock enforcement mode chosen for a System Cotis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockMode {
    /// Enforce filesystem allowlist plus abstract-UNIX and signal scoping.
    FilesystemAndScope,
    /// Enforce abstract-UNIX scoping only so `CAP_SYS_ADMIN` Cotes (`pisasud`, `ocad`) can
    /// invoke `mount`/`umount2`/`pivot_root` (blocked unconditionally by Linux 6.12 when a
    /// Landlock FS domain is attached).
    ScopeOnly,
}

/// Outcome returned after attempting to apply Landlock LSM rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockOutcome {
    /// All requested Landlock ABI v6 restrictions are active.
    FullyEnforced,
    /// Kernel enforces a subset of requested Landlock access rights (older ABI).
    PartiallyEnforced,
    /// Kernel lacks Landlock support or has it disabled at boot.
    NotEnforced,
}

/// Least-privilege Landlock profile computed before executing a System Cotis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CotisLandlockProfile {
    /// Resolved System Cotis name (from `--cgroup-procs` parent or executable basename).
    pub cotis_name: String,
    /// Enforcement mode (`FilesystemAndScope` or `ScopeOnly`).
    pub mode: LandlockMode,
    /// Paths granted `Execute | ReadFile | ReadDir`.
    pub ro_exec_paths: Vec<PathBuf>,
    /// Paths granted `ReadFile | ReadDir`.
    pub ro_paths: Vec<PathBuf>,
    /// Paths granted full Landlock ABI v6 read/write/create/ioctl access.
    pub rw_paths: Vec<PathBuf>,
}

/// Returns the list of Linux syscall numbers denied with `EPERM` for a System Cotis with
/// `desired_caps`. High-risk kernel-attack-surface syscalls are always blocked even for
/// `CAP_SYS_ADMIN` Cotes.
#[must_use]
pub fn blocked_cotis_syscalls(desired_caps: CapabilitySet) -> Vec<i64> {
    let mut syscalls = vec![
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_bpf,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_lookup_dcookie,
        libc::SYS_kcmp,
        libc::SYS_vmsplice,
        libc::SYS_memfd_secret,
        libc::SYS_fanotify_init,
        libc::SYS_fanotify_mark,
        libc::SYS_mbind,
        libc::SYS_set_mempolicy,
        libc::SYS_get_mempolicy,
        libc::SYS_migrate_pages,
        libc::SYS_move_pages,
        libc::SYS_set_mempolicy_home_node,
        libc::SYS_keyctl,
        libc::SYS_pidfd_getfd,
        libc::SYS_personality,
        libc::SYS_memfd_create,
    ];
    #[cfg(target_arch = "x86_64")]
    syscalls.extend_from_slice(&[
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_modify_ldt,
        libc::SYS_uselib,
    ]);

    if !desired_caps.contains(CapabilitySet::SYS_ADMIN) {
        syscalls.extend_from_slice(&[
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_fsopen,
            libc::SYS_fsmount,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_fspick,
            libc::SYS_fsconfig,
            libc::SYS_mount_setattr,
            libc::SYS_sethostname,
            libc::SYS_setdomainname,
        ]);
    }
    if !desired_caps.contains(CapabilitySet::SYS_TIME) {
        syscalls.extend_from_slice(&[
            libc::SYS_adjtimex,
            libc::SYS_clock_adjtime,
            libc::SYS_clock_settime,
            libc::SYS_settimeofday,
        ]);
    }
    if !desired_caps.contains(CapabilitySet::SYSLOG) {
        syscalls.push(libc::SYS_syslog);
    }
    syscalls
}

/// Returns the list of Linux syscall numbers denied with `EPERM` for the named System Cotis with
/// `desired_caps`.
///
/// For `"arond"` specifically, `SYS_adjtimex` is omitted from the seccomp denylist so its
/// read-only clock readiness probe (`adjtimex(modes = 0)`) succeeds while the kernel still
/// enforces `CAP_SYS_TIME` for any clock modification. `SYS_clock_adjtime`, `SYS_clock_settime`,
/// and `SYS_settimeofday` remain blocked with `EPERM`, and all other unprivileged Cotes retain
/// the full [`blocked_cotis_syscalls`] denylist.
#[must_use]
pub fn blocked_cotis_syscalls_for_cotis(cotis_name: &str, desired_caps: CapabilitySet) -> Vec<i64> {
    let mut syscalls = blocked_cotis_syscalls(desired_caps);
    if cotis_name == "arond" {
        syscalls.retain(|&nr| nr != libc::SYS_adjtimex);
    }
    syscalls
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

fn compile_cotis_seccomp_filter(blocked_syscalls: Vec<i64>) -> Result<BpfProgram, String> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|e| format!("unsupported seccomp arch '{}': {e}", std::env::consts::ARCH))?;
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in blocked_syscalls {
        rules.insert(nr, Vec::new());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(eperm),
        arch,
    )
    .map_err(|e| format!("build cotis seccomp filter: {e}"))?;
    let body: BpfProgram = filter
        .try_into()
        .map_err(|e| format!("compile cotis seccomp BPF program: {e}"))?;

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

/// Compiles the baseline System Cotis `seccomp-BPF` filter rejecting x32 ABI syscalls and
/// [`blocked_cotis_syscalls`] with `EPERM`.
pub fn build_cotis_seccomp_filter(desired_caps: CapabilitySet) -> Result<BpfProgram, String> {
    compile_cotis_seccomp_filter(blocked_cotis_syscalls(desired_caps))
}

/// Compiles the `seccomp-BPF` filter for the named System Cotis, rejecting x32 ABI syscalls and
/// [`blocked_cotis_syscalls_for_cotis`] with `EPERM`.
pub fn build_cotis_seccomp_filter_for_cotis(
    cotis_name: &str,
    desired_caps: CapabilitySet,
) -> Result<BpfProgram, String> {
    compile_cotis_seccomp_filter(blocked_cotis_syscalls_for_cotis(cotis_name, desired_caps))
}

/// Installs the compiled System Cotis `seccomp-BPF` filter on the current thread.
pub fn apply_cotis_seccomp(desired_caps: CapabilitySet) -> Result<(), String> {
    let program = build_cotis_seccomp_filter(desired_caps)?;
    apply_filter(&program).map_err(|e| format!("apply cotis seccomp filter: {e}"))
}

/// Installs the compiled `seccomp-BPF` filter for the named System Cotis on the current thread.
pub fn apply_cotis_seccomp_for_cotis(
    cotis_name: &str,
    desired_caps: CapabilitySet,
) -> Result<(), String> {
    let program = build_cotis_seccomp_filter_for_cotis(cotis_name, desired_caps)?;
    apply_filter(&program).map_err(|e| format!("apply cotis seccomp filter: {e}"))
}

/// Infers the System Cotis identifier from `--cgroup-procs` parent directory, falling back to the
/// executable basename.
#[must_use]
pub fn infer_cotis_name(exec_path: &str, cgroup_procs: Option<&Path>) -> String {
    if let Some(name) = cgroup_procs
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    Path::new(exec_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(exec_path)
        .to_owned()
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

/// Computes the least-privilege Landlock profile for a System Cotis executable.
#[must_use]
pub fn derive_cotis_landlock_profile(
    exec_path: &str,
    command_args: &[String],
    cgroup_procs: Option<&Path>,
    desired_caps: CapabilitySet,
    extra_ro: &[PathBuf],
    extra_rw: &[PathBuf],
) -> CotisLandlockProfile {
    let cotis_name = infer_cotis_name(exec_path, cgroup_procs);
    if desired_caps.contains(CapabilitySet::SYS_ADMIN) {
        return CotisLandlockProfile {
            cotis_name,
            mode: LandlockMode::ScopeOnly,
            ro_exec_paths: Vec::new(),
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
        };
    }

    let mut ro_exec_paths = vec![
        PathBuf::from("/usr"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
    ];
    push_unique(&mut ro_exec_paths, PathBuf::from(exec_path));

    let is_known_cotis = KNOWN_SYSTEM_COTES.contains(&cotis_name.as_str());
    if !is_known_cotis
        && let Some(parent) = Path::new(exec_path).parent()
        && !parent.as_os_str().is_empty()
    {
        push_unique(&mut ro_exec_paths, parent.to_path_buf());
    }

    let mut ro_paths = vec![
        PathBuf::from("/etc"),
        PathBuf::from("/proc"),
        PathBuf::from("/sys"),
        PathBuf::from("/sys/fs/bpf"),
        PathBuf::from("/run/ibitus"),
        PathBuf::from("/dev/urandom"),
        PathBuf::from("/dev/random"),
        PathBuf::from("/dev/zero"),
        PathBuf::from("/dev/full"),
    ];
    let mut rw_paths = vec![PathBuf::from("/dev/null")];

    match cotis_name.as_str() {
        "oquenad" => {
            push_unique(&mut ro_paths, PathBuf::from("/var/lib/ibitus/certs"));
            for p in [
                "/run/ibitus/oquenad",
                "/run/ibitus/audit",
                "/run/ibitus/power",
                "/run/ibitus/tecus",
                "/var/lib/ibitus/oquenad",
                "/var/lib/ibitus/tecus",
            ] {
                push_unique(&mut rw_paths, PathBuf::from(p));
            }
        }
        "arond" => {
            for p in [
                "/run/ibitus/arond",
                "/run/ibitus/ntpd-rs",
                "/run/ibitus/ntp-daemon",
                "/var/lib/ibitus/aron",
                "/var/lib/ibitus/arond",
                "/var/lib/ibitus/certs",
                "/dev/tpmrm0",
            ] {
                push_unique(&mut rw_paths, PathBuf::from(p));
            }
        }
        "pisand" => {
            for p in [
                "/run/ibitus/pisand",
                "/run/ibitus/cni",
                "/run/ibitus/resolv.conf",
                "/run/netns",
                "/etc/cni/net.d",
                "/var/lib/ibitus/pisan",
                "/var/lib/ibitus/cni/net.d",
                "/proc/sys/net",
            ] {
                push_unique(&mut rw_paths, PathBuf::from(p));
            }
        }
        "maiand" => {
            for p in [
                "/dev/kmsg",
                "/var/lib/ibitus/pisasu",
                "/var/lib/ibitus/certs",
                "/var/lib/ibitus/oquenad",
            ] {
                push_unique(&mut ro_paths, PathBuf::from(p));
            }
            for p in [
                "/run/ibitus/maiand",
                "/var/lib/ibitus/maiand",
                "/sys/fs/pstore",
            ] {
                push_unique(&mut rw_paths, PathBuf::from(p));
            }
        }
        "ntp-daemon" | "ntpd-rs" => {
            for p in [
                "/run/ibitus/ntp-daemon",
                "/run/ibitus/ntpd-rs",
                "/var/lib/ibitus/ntpd-rs",
            ] {
                push_unique(&mut rw_paths, PathBuf::from(p));
            }
        }
        _ => {
            for arg in command_args {
                let p = Path::new(arg);
                if p.is_absolute() && p.exists() {
                    push_unique(&mut ro_paths, p.to_path_buf());
                }
            }
        }
    }

    for p in extra_ro {
        push_unique(&mut ro_paths, p.clone());
    }
    for p in extra_rw {
        push_unique(&mut rw_paths, p.clone());
    }

    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        let profile_path = PathBuf::from(profile_file);
        if let Some(parent) = profile_path.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique(&mut rw_paths, parent.to_path_buf());
        } else if let Ok(cwd) = std::env::current_dir() {
            push_unique(&mut rw_paths, cwd);
        }
    }

    CotisLandlockProfile {
        cotis_name,
        mode: LandlockMode::FilesystemAndScope,
        ro_exec_paths,
        ro_paths,
        rw_paths,
    }
}

/// Landlock access rights granted to writable paths (W^X: strips `Execute`, `MakeChar`, `MakeBlock`).
pub(crate) fn rw_landlock_access(abi: ABI) -> landlock::BitFlags<AccessFs> {
    AccessFs::from_all(abi) & !(AccessFs::Execute | AccessFs::MakeChar | AccessFs::MakeBlock)
}

/// Applies `profile` to the current thread using Landlock ABI v6 best-effort negotiation.
pub fn apply_cotis_landlock(profile: &CotisLandlockProfile) -> Result<LandlockOutcome, String> {
    let abi = ABI::V6;
    let status = match profile.mode {
        LandlockMode::ScopeOnly => Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .scope(Scope::AbstractUnixSocket)
            .map_err(|e| format!("landlock scope: {e}"))?
            .create()
            .map_err(|e| format!("landlock create: {e}"))?
            .restrict_self()
            .map_err(|e| format!("landlock restrict_self: {e}"))?,
        LandlockMode::FilesystemAndScope => Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| format!("landlock handle_access: {e}"))?
            .scope(Scope::AbstractUnixSocket)
            .map_err(|e| format!("landlock scope unix: {e}"))?
            .scope(Scope::Signal)
            .map_err(|e| format!("landlock scope signal: {e}"))?
            .create()
            .map_err(|e| format!("landlock create: {e}"))?
            .add_rules(path_beneath_rules(
                &profile.ro_exec_paths,
                AccessFs::from_read(abi),
            ))
            .map_err(|e| format!("landlock add ro_exec rules: {e}"))?
            .add_rules(path_beneath_rules(
                &profile.ro_paths,
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))
            .map_err(|e| format!("landlock add ro rules: {e}"))?
            .add_rules(path_beneath_rules(
                &profile.rw_paths,
                rw_landlock_access(abi),
            ))
            .map_err(|e| format!("landlock add rw rules: {e}"))?
            .restrict_self()
            .map_err(|e| format!("landlock restrict_self: {e}"))?,
    };

    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockOutcome::FullyEnforced,
        RulesetStatus::PartiallyEnforced => LandlockOutcome::PartiallyEnforced,
        RulesetStatus::NotEnforced => LandlockOutcome::NotEnforced,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn builds_seccomp_filters_gated_by_declared_capabilities() {
        let unpriv = blocked_cotis_syscalls(CapabilitySet::empty());
        assert!(unpriv.contains(&libc::SYS_io_uring_setup));
        assert!(unpriv.contains(&libc::SYS_mount));
        assert!(unpriv.contains(&libc::SYS_adjtimex));
        assert!(unpriv.contains(&libc::SYS_syslog));
        assert!(unpriv.contains(&libc::SYS_keyctl));
        assert!(unpriv.contains(&libc::SYS_pidfd_getfd));
        assert!(unpriv.contains(&libc::SYS_personality));
        assert!(unpriv.contains(&libc::SYS_memfd_create));
        assert!(!unpriv.contains(&libc::SYS_clone3));

        let rw_mask = rw_landlock_access(ABI::V6);
        assert!(!rw_mask.contains(AccessFs::Execute));
        assert!(!rw_mask.contains(AccessFs::MakeChar));
        assert!(!rw_mask.contains(AccessFs::MakeBlock));
        assert!(rw_mask.contains(AccessFs::ReadFile | AccessFs::WriteFile));

        let sys_admin = blocked_cotis_syscalls(CapabilitySet::SYS_ADMIN);
        assert!(sys_admin.contains(&libc::SYS_io_uring_setup));
        assert!(sys_admin.contains(&libc::SYS_ptrace));
        assert!(!sys_admin.contains(&libc::SYS_mount));
        assert!(sys_admin.contains(&libc::SYS_adjtimex));
        assert!(sys_admin.contains(&libc::SYS_syslog));

        let sys_time = blocked_cotis_syscalls(CapabilitySet::SYS_TIME);
        assert!(!sys_time.contains(&libc::SYS_adjtimex));
        assert!(sys_time.contains(&libc::SYS_mount));

        let syslog = blocked_cotis_syscalls(CapabilitySet::SYSLOG);
        assert!(!syslog.contains(&libc::SYS_syslog));
        assert!(syslog.contains(&libc::SYS_mount));

        let prog = build_cotis_seccomp_filter(CapabilitySet::empty()).unwrap();
        assert!(prog.len() > 3);
        assert!(prog.len() < MAX_BPF_INSNS);

        let arond_blocked = blocked_cotis_syscalls_for_cotis("arond", CapabilitySet::empty());
        assert!(!arond_blocked.contains(&libc::SYS_adjtimex));
        assert!(arond_blocked.contains(&libc::SYS_clock_adjtime));
        assert!(arond_blocked.contains(&libc::SYS_clock_settime));
        assert!(arond_blocked.contains(&libc::SYS_settimeofday));
        assert!(arond_blocked.contains(&libc::SYS_mount));
        assert!(arond_blocked.contains(&libc::SYS_io_uring_setup));

        let oquenad_blocked = blocked_cotis_syscalls_for_cotis("oquenad", CapabilitySet::empty());
        assert!(oquenad_blocked.contains(&libc::SYS_adjtimex));

        let arond_prog =
            build_cotis_seccomp_filter_for_cotis("arond", CapabilitySet::empty()).unwrap();
        assert!(arond_prog.len() > 3);
        assert!(arond_prog.len() < MAX_BPF_INSNS);
    }

    #[test]
    fn derives_least_privilege_landlock_profiles_for_system_cotes() {
        let pisasud = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/pisasud",
            &[],
            Some(Path::new("/sys/fs/cgroup/system/pisasud/cgroup.procs")),
            CapabilitySet::SYS_ADMIN | CapabilitySet::MKNOD,
            &[],
            &[],
        );
        assert_eq!(pisasud.cotis_name, "pisasud");
        assert_eq!(pisasud.mode, LandlockMode::ScopeOnly);

        let ocad = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/ocad",
            &[],
            Some(Path::new("/sys/fs/cgroup/workloads/ocad/cgroup.procs")),
            CapabilitySet::SYS_ADMIN,
            &[],
            &[],
        );
        assert_eq!(ocad.cotis_name, "ocad");
        assert_eq!(ocad.mode, LandlockMode::ScopeOnly);

        let oquenad = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/oquenad",
            &[],
            None,
            CapabilitySet::empty(),
            &[],
            &[],
        );
        assert_eq!(oquenad.mode, LandlockMode::FilesystemAndScope);
        assert!(
            oquenad
                .ro_paths
                .contains(&PathBuf::from("/var/lib/ibitus/certs"))
        );
        assert!(
            oquenad
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/power"))
        );
        assert!(!oquenad.rw_paths.contains(&PathBuf::from("/dev/tpmrm0")));

        let arond = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/arond",
            &[],
            None,
            CapabilitySet::empty(),
            &[],
            &[],
        );
        assert!(arond.rw_paths.contains(&PathBuf::from("/run/ibitus/arond")));
        assert!(
            arond
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/ntpd-rs"))
        );
        assert!(
            arond
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/ntp-daemon"))
        );
        assert!(
            arond
                .rw_paths
                .contains(&PathBuf::from("/var/lib/ibitus/aron"))
        );
        assert!(
            arond
                .rw_paths
                .contains(&PathBuf::from("/var/lib/ibitus/arond"))
        );
        assert!(
            arond
                .rw_paths
                .contains(&PathBuf::from("/var/lib/ibitus/certs"))
        );
        assert!(arond.rw_paths.contains(&PathBuf::from("/dev/tpmrm0")));
        assert!(!arond.rw_paths.contains(&PathBuf::from("/run/ibitus/power")));

        let pisand = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/pisand",
            &[],
            None,
            CapabilitySet::NET_ADMIN,
            &[],
            &[],
        );
        assert!(
            pisand
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/pisand"))
        );
        assert!(pisand.rw_paths.contains(&PathBuf::from("/run/ibitus/cni")));
        assert!(
            pisand
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/resolv.conf"))
        );
        assert!(!pisand.rw_paths.contains(&PathBuf::from("/run/ibitus")));
        assert!(pisand.rw_paths.contains(&PathBuf::from("/run/netns")));
        assert!(pisand.rw_paths.contains(&PathBuf::from("/etc/cni/net.d")));
        assert!(!pisand.rw_paths.contains(&PathBuf::from("/boot/efi")));

        let maiand = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/maiand",
            &[],
            None,
            CapabilitySet::SYSLOG,
            &[],
            &[],
        );
        assert!(maiand.ro_paths.contains(&PathBuf::from("/dev/kmsg")));
        assert!(
            maiand
                .ro_paths
                .contains(&PathBuf::from("/var/lib/ibitus/pisasu"))
        );
        assert!(
            maiand
                .ro_paths
                .contains(&PathBuf::from("/var/lib/ibitus/certs"))
        );
        assert!(
            maiand
                .ro_paths
                .contains(&PathBuf::from("/var/lib/ibitus/oquenad"))
        );
        assert!(
            maiand
                .rw_paths
                .contains(&PathBuf::from("/run/ibitus/maiand"))
        );
        assert!(
            maiand
                .rw_paths
                .contains(&PathBuf::from("/var/lib/ibitus/maiand"))
        );
        assert!(maiand.rw_paths.contains(&PathBuf::from("/sys/fs/pstore")));

        let ntp = derive_cotis_landlock_profile(
            "/usr/libexec/ibitus/ntp-daemon",
            &[],
            None,
            CapabilitySet::SYS_TIME,
            &[],
            &[],
        );
        assert!(
            ntp.rw_paths
                .contains(&PathBuf::from("/var/lib/ibitus/ntpd-rs"))
        );

        let dir = tempdir().unwrap();
        let ro_arg = dir.path().join("manifest.toml");
        fs_write_test(&ro_arg);
        let extra_ro = dir.path().join("extra-ro");
        let extra_rw = dir.path().join("extra-rw");
        let generic = derive_cotis_landlock_profile(
            "/tmp/custom/bin",
            &[ro_arg.to_string_lossy().into_owned()],
            None,
            CapabilitySet::empty(),
            std::slice::from_ref(&extra_ro),
            std::slice::from_ref(&extra_rw),
        );
        assert_eq!(generic.cotis_name, "bin");
        assert!(generic.ro_paths.contains(&ro_arg));
        assert!(generic.ro_paths.contains(&extra_ro));
        assert!(generic.rw_paths.contains(&extra_rw));
    }

    fn fs_write_test(path: &Path) {
        std::fs::write(path, "schema_version = 1\n").unwrap();
    }
}
