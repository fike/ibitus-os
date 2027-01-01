// SPDX-License-Identifier: Apache-2.0
//! Tier 1 `x86_64` seccomp-BPF filter rejecting high-risk syscalls, x32 ABI, and nested namespaces.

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
