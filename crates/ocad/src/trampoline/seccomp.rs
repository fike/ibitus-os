// SPDX-License-Identifier: Apache-2.0
//! Cross-architecture `seccomp-BPF` filters for Tier 1 workloads (hardened denylist + socket
//! domain restrictions) and Debug Cotis diagnostic binaries (default-deny minimal allowlist).

use super::*;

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
        libc::SYS_pidfd_send_signal,
        libc::SYS_mount_setattr,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_fspick,
        libc::SYS_fsconfig,
        libc::SYS_personality,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_kcmp,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        libc::SYS_vmsplice,
        libc::SYS_fanotify_init,
        libc::SYS_fanotify_mark,
        libc::SYS_lookup_dcookie,
        libc::SYS_process_madvise,
        libc::SYS_process_mrelease,
        libc::SYS_mbind,
        libc::SYS_set_mempolicy,
        libc::SYS_get_mempolicy,
        libc::SYS_migrate_pages,
        libc::SYS_move_pages,
        libc::SYS_set_mempolicy_home_node,
    ];
    #[cfg(target_arch = "x86_64")]
    syscalls.extend_from_slice(&[
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_modify_ldt,
        libc::SYS_uselib,
    ]);
    syscalls
}

fn allowed_debug_syscalls() -> Vec<i64> {
    let mut syscalls = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_close,
        libc::SYS_close_range,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_fcntl,
        libc::SYS_ioctl,
        libc::SYS_flock,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_umask,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_mincore,
        libc::SYS_mlock,
        libc::SYS_munlock,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_wait4,
        libc::SYS_waitid,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_getpgid,
        libc::SYS_getsid,
        libc::SYS_setsid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_rseq,
        libc::SYS_prctl,
        libc::SYS_prlimit64,
        libc::SYS_getrlimit,
        libc::SYS_getrusage,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_sched_getparam,
        libc::SYS_sched_getscheduler,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrandom,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigpending,
        libc::SYS_rt_sigsuspend,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_sigaltstack,
        libc::SYS_kill,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_eventfd2,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_signalfd4,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_bind,
        libc::SYS_connect,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_splice,
        libc::SYS_sendfile,
        libc::SYS_restart_syscall,
        libc::SYS_fallocate,
        libc::SYS_copy_file_range,
        libc::SYS_sync,
    ];
    #[cfg(target_arch = "x86_64")]
    syscalls.extend_from_slice(&[
        libc::SYS_arch_prctl,
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_readlink,
        libc::SYS_poll,
        libc::SYS_select,
        libc::SYS_pipe,
        libc::SYS_dup2,
        libc::SYS_epoll_create,
        libc::SYS_epoll_wait,
        libc::SYS_eventfd,
        libc::SYS_signalfd,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_chmod,
        libc::SYS_getdents,
        libc::SYS_getpgrp,
        libc::SYS_time,
        libc::SYS_alarm,
        libc::SYS_pause,
    ]);
    syscalls
}

pub(super) fn blocked_clone_namespace_flags() -> [u64; 8] {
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

pub(super) fn build_x32_reject_prefix(eperm: u32) -> [sock_filter; 3] {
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

/// Returns the minimal default-deny syscall allowlist permitted inside Tier 1 workloads.
///
/// Remains strictly disjoint from [`blocked_tier1_syscalls`] and omits `landlock_*` so
/// workloads cannot modify their parent Landlock ruleset after Stage 2 locks it in.
#[must_use]
pub fn allowed_tier1_syscalls() -> Vec<i64> {
    let mut syscalls = allowed_debug_syscalls();
    syscalls.extend_from_slice(&[
        libc::SYS_preadv2,
        libc::SYS_pwritev2,
        libc::SYS_truncate,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_utimensat,
        libc::SYS_tee,
        libc::SYS_syncfs,
        libc::SYS_sync_file_range,
        libc::SYS_fadvise64,
        libc::SYS_readahead,
        libc::SYS_getxattr,
        libc::SYS_lgetxattr,
        libc::SYS_fgetxattr,
        libc::SYS_listxattr,
        libc::SYS_llistxattr,
        libc::SYS_flistxattr,
        libc::SYS_mlock2,
        libc::SYS_msync,
        libc::SYS_setpgid,
        libc::SYS_getpriority,
        libc::SYS_setpriority,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_get_priority_max,
        libc::SYS_sched_get_priority_min,
        libc::SYS_futex_waitv,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_capget,
        libc::SYS_getitimer,
        libc::SYS_setitimer,
        libc::SYS_timer_create,
        libc::SYS_timer_settime,
        libc::SYS_timer_gettime,
        libc::SYS_timer_getoverrun,
        libc::SYS_timer_delete,
        libc::SYS_times,
        libc::SYS_inotify_init1,
        libc::SYS_inotify_add_watch,
        libc::SYS_inotify_rm_watch,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
    ]);
    #[cfg(target_arch = "x86_64")]
    syscalls.extend_from_slice(&[
        libc::SYS_inotify_init,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_utime,
        libc::SYS_utimes,
        libc::SYS_futimesat,
        libc::SYS_creat,
    ]);
    syscalls
}

/// Compiles the Tier 1 default-deny allowlist `seccomp-BPF` filter rejecting x32 ABI, compat,
/// unknown syscalls, `clone` namespace creation flags (`CLONE_NEW*`), and disallowed socket
/// domains with `EPERM`.
pub fn build_tier1_seccomp_filter() -> Result<BpfProgram, String> {
    build_allowlist_seccomp_filter(allowed_tier1_syscalls(), "tier1")
}

/// Compiles a default-deny minimal-allowlist `seccomp-BPF` filter for Debug Cotis binaries:
/// rejects x32 ABI and all unlisted syscalls with `EPERM`, allows `clone` only without
/// `CLONE_NEW*` flags, `socket()` only for `AF_UNIX`/`AF_INET`/`AF_INET6`, and `socketpair()`
/// only for `AF_UNIX`.
pub fn build_debug_seccomp_filter() -> Result<BpfProgram, String> {
    build_allowlist_seccomp_filter(allowed_debug_syscalls(), "debug")
}

fn build_allowlist_seccomp_filter(allowed: Vec<i64>, label: &str) -> Result<BpfProgram, String> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|e| format!("unsupported seccomp arch '{}': {e}", std::env::consts::ARCH))?;
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in allowed {
        rules.insert(nr, Vec::new());
    }

    let all_ns_mask = blocked_clone_namespace_flags()
        .into_iter()
        .fold(0u64, |acc, f| acc | f);
    let clone_cond = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(all_ns_mask),
        0,
    )
    .map_err(|e| format!("build {label} clone seccomp condition: {e}"))?;
    rules.insert(
        libc::SYS_clone,
        vec![
            SeccompRule::new(vec![clone_cond])
                .map_err(|e| format!("build {label} clone rule: {e}"))?,
        ],
    );

    let sock_rules = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6]
        .into_iter()
        .map(|dom| {
            let cond = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                u64::from(dom.cast_unsigned()),
            )
            .map_err(|e| format!("build {label} socket condition: {e}"))?;
            SeccompRule::new(vec![cond]).map_err(|e| format!("build {label} socket rule: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    rules.insert(libc::SYS_socket, sock_rules);

    let sp_cond = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        u64::from(libc::AF_UNIX.cast_unsigned()),
    )
    .map_err(|e| format!("build {label} socketpair condition: {e}"))?;
    rules.insert(
        libc::SYS_socketpair,
        vec![
            SeccompRule::new(vec![sp_cond])
                .map_err(|e| format!("build {label} socketpair rule: {e}"))?,
        ],
    );

    compile_with_x32_prefix(
        rules,
        SeccompAction::Errno(eperm),
        SeccompAction::Allow,
        arch,
        eperm,
    )
}

fn compile_with_x32_prefix(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    mismatch_action: SeccompAction,
    match_action: SeccompAction,
    arch: TargetArch,
    eperm: u32,
) -> Result<BpfProgram, String> {
    let filter = SeccompFilter::new(rules, mismatch_action, match_action, arch)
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
