// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `ocad::trampoline` config parsing, seccomp-BPF, mounts, caps, and stages.

use super::seccomp::blocked_clone_namespace_flags;
use super::stage::{
    check_clean_preisolation_env, forward_signal_to_stage2, run_trampoline_stage1_from_bytes,
    wait_stage2_forwarding_signals,
};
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
            propagation: 0,
        }],
        env: BTreeMap::from([("IBITUS_APP".to_owned(), "ok".to_owned())]),
        landlock_tcp_bind_ports: Vec::new(),
        landlock_tcp_connect_ports: Vec::new(),
        overlay_lower_dirs: Vec::new(),
        overlay_upper_dir: None,
        overlay_work_dir: None,
        root_readonly: true,
        parent_sandbox_pid: None,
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
        propagation: 0,
    }];
    assert!(parse_trampoline_config_json(&serde_json::to_vec(&secret_mount).unwrap()).is_err());

    let mut bad_env = valid_config();
    bad_env.env.insert("BAD=KEY".to_owned(), "v".to_owned());
    assert!(parse_trampoline_config_json(&serde_json::to_vec(&bad_env).unwrap()).is_err());

    let mut nul_env = valid_config();
    nul_env.env.insert("KEY".to_owned(), "v\0x".to_owned());
    assert!(parse_trampoline_config_json(&serde_json::to_vec(&nul_env).unwrap()).is_err());

    assert!(parse_trampoline_config_json(&vec![b' '; MAX_TRAMPOLINE_CONFIG_BYTES + 1]).is_err());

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
        libc::SYS_pidfd_send_signal,
        libc::SYS_name_to_handle_at,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_kcmp,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_io_uring_setup,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_unshare,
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
    new_blocked.extend_from_slice(&[
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_modify_ldt,
        libc::SYS_uselib,
    ]);
    for nr in &new_blocked {
        assert_eq!(
            eval_seccomp_bpf(&bpf, u32::try_from(*nr).unwrap(), arch, [0; 6]),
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

    // Tier 1 is now default-deny: unknown syscalls, landlock_*, and blocked∩allowed are rejected.
    let allowed_set: BTreeSet<i64> = allowed_tier1_syscalls().into_iter().collect();
    let blocked_set: BTreeSet<i64> = blocked_tier1_syscalls().into_iter().collect();
    assert!(
        allowed_set.is_disjoint(&blocked_set),
        "allowed_tier1_syscalls must be disjoint from blocked_tier1_syscalls"
    );
    assert_eq!(eval_seccomp_bpf(&bpf, 999, arch, [0; 6]), eperm_ret);
    for nr in blocked_tier1_syscalls() {
        assert_eq!(
            eval_seccomp_bpf(&bpf, u32::try_from(nr).unwrap(), arch, [0; 6]),
            eperm_ret,
            "tier1 default-deny filter must reject blocked syscall {nr}"
        );
    }
    for nr in [
        libc::SYS_openat,
        libc::SYS_execve,
        libc::SYS_epoll_pwait,
        libc::SYS_futex,
    ] {
        assert_eq!(
            eval_seccomp_bpf(&bpf, u32::try_from(nr).unwrap(), arch, [0; 6]),
            allow_ret
        );
    }

    // Verify Landlock policy derivation and fail-closed negotiation matrix.
    let mut isolated_cfg = valid_config();
    isolated_cfg.bind_mounts.push(TrampolineBindMount {
        source: PathBuf::from("/var/lib/ibitus/volumes/v2"),
        destination: PathBuf::from("/var/data"),
        read_only: false,
        propagation: 0,
    });
    isolated_cfg.landlock_tcp_bind_ports = vec![8080];
    isolated_cfg.landlock_tcp_connect_ports = vec![443];
    let iso_ll = derive_tier1_landlock_policy(&isolated_cfg);
    assert!(iso_ll.require_enforcement);
    assert!(iso_ll.ro_paths.contains(&PathBuf::from("/data")));
    assert!(iso_ll.rw_paths.contains(&PathBuf::from("/var/data")));
    assert_eq!(iso_ll.allowed_tcp_bind_ports, vec![8080]);
    assert_eq!(iso_ll.allowed_tcp_connect_ports, vec![443]);

    let mut host_cfg = valid_config();
    host_cfg.isolate_namespaces = false;
    let host_ll = derive_tier1_landlock_policy(&host_cfg);
    assert!(!host_ll.require_enforcement);
    assert!(host_ll.ro_paths.contains(&PathBuf::from("/sys")));

    assert_eq!(
        evaluate_landlock_negotiation(LandlockEnforcementStatus::FullyEnforced, true).unwrap(),
        LandlockEnforcementStatus::FullyEnforced
    );
    assert_eq!(
        evaluate_landlock_negotiation(LandlockEnforcementStatus::PartiallyEnforced, true).unwrap(),
        LandlockEnforcementStatus::PartiallyEnforced
    );
    assert!(
        evaluate_landlock_negotiation(LandlockEnforcementStatus::NotEnforced, true)
            .unwrap_err()
            .contains("fail-closed")
    );
    assert_eq!(
        evaluate_landlock_negotiation(LandlockEnforcementStatus::NotEnforced, false).unwrap(),
        LandlockEnforcementStatus::NotEnforced
    );

    // Socket domain restrictions on both Tier 1 and Debug allowlist BPF filters.
    let dbg_bpf = build_debug_seccomp_filter().unwrap();
    for prog in [&bpf, &dbg_bpf] {
        for ok_dom in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                eval_seccomp_bpf(
                    prog,
                    u32::try_from(libc::SYS_socket).unwrap(),
                    arch,
                    [u64::from(ok_dom.cast_unsigned()), 0, 0, 0, 0, 0]
                ),
                allow_ret
            );
        }
        for bad_dom in [libc::AF_NETLINK, libc::AF_PACKET, libc::AF_VSOCK] {
            assert_eq!(
                eval_seccomp_bpf(
                    prog,
                    u32::try_from(libc::SYS_socket).unwrap(),
                    arch,
                    [u64::from(bad_dom.cast_unsigned()), 0, 0, 0, 0, 0]
                ),
                eperm_ret
            );
        }
        assert_eq!(
            eval_seccomp_bpf(
                prog,
                u32::try_from(libc::SYS_socketpair).unwrap(),
                arch,
                [u64::from(libc::AF_UNIX.cast_unsigned()), 0, 0, 0, 0, 0]
            ),
            allow_ret
        );
        assert_eq!(
            eval_seccomp_bpf(
                prog,
                u32::try_from(libc::SYS_socketpair).unwrap(),
                arch,
                [u64::from(libc::AF_INET.cast_unsigned()), 0, 0, 0, 0, 0]
            ),
            eperm_ret
        );
    }
    // Debug filter is default-deny: unknown syscalls, blocked syscalls, and CLONE_NEW* return EPERM.
    assert_eq!(eval_seccomp_bpf(&dbg_bpf, 999, arch, [0; 6]), eperm_ret);
    for nr in &new_blocked {
        assert_eq!(
            eval_seccomp_bpf(&dbg_bpf, u32::try_from(*nr).unwrap(), arch, [0; 6]),
            eperm_ret,
            "debug filter must deny syscall {nr}"
        );
    }
    assert_eq!(
        eval_seccomp_bpf(
            &dbg_bpf,
            u32::try_from(libc::SYS_clone).unwrap(),
            arch,
            [thread_flags, 0, 0, 0, 0, 0]
        ),
        allow_ret
    );
    assert_eq!(
        eval_seccomp_bpf(
            &dbg_bpf,
            u32::try_from(libc::SYS_clone).unwrap(),
            arch,
            [
                u64::from(libc::CLONE_NEWUSER.cast_unsigned()),
                0,
                0,
                0,
                0,
                0
            ]
        ),
        eperm_ret
    );
    for allowed_nr in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_openat,
        libc::SYS_execve,
    ] {
        assert_eq!(
            eval_seccomp_bpf(&dbg_bpf, u32::try_from(allowed_nr).unwrap(), arch, [0; 6]),
            allow_ret
        );
    }

    // Fail-closed cgroup attach: missing cgroup.procs rejects before namespaces/exec, and symlinks fail.
    let dir = tempfile::tempdir().unwrap();
    let mut missing_cg = valid_config();
    missing_cg.isolate_namespaces = false;
    missing_cg.cgroup_dir = Some(dir.path().join("nonexistent-cg"));
    let err =
        run_trampoline_stage1_from_bytes(&serde_json::to_vec(&missing_cg).unwrap()).unwrap_err();
    assert!(err.contains("attach cgroup fail-closed"));

    let sym_cg_dir = dir.path().join("sym-cg");
    fs::create_dir_all(&sym_cg_dir).unwrap();
    let victim = dir.path().join("victim");
    fs::write(&victim, "").unwrap();
    std::os::unix::fs::symlink(&victim, sym_cg_dir.join("cgroup.procs")).unwrap();
    let mut sym_cfg = valid_config();
    sym_cfg.isolate_namespaces = false;
    sym_cfg.cgroup_dir = Some(sym_cg_dir);
    let sym_err =
        run_trampoline_stage1_from_bytes(&serde_json::to_vec(&sym_cfg).unwrap()).unwrap_err();
    assert!(sym_err.contains("attach cgroup fail-closed"));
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
    assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("../escape"), false).is_err());

    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, rootfs.join("sym_parent")).unwrap();
    assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("sym_parent/x"), false).is_err());
    std::os::unix::fs::symlink(&src_file, rootfs.join("sym_final")).unwrap();
    assert!(prepare_and_open_bind_target_fd(&rootfs_fd, Path::new("sym_final"), false).is_err());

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
        check_clean_preisolation_env(vars(&[("__LLVM_PROFILE_RT_INIT_ONCE", "tampered")])).is_err()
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
    assert!(parse_trampoline_config_json(&serde_json::to_vec(&traversal_rootfs).unwrap()).is_err());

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
        let err =
            run_trampoline_stage1_from_bytes(&serde_json::to_vec(&ns_cfg).unwrap()).unwrap_err();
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

    // parent_sandbox_pid defaults to None, round-trips cleanly, and rejects bogus PIDs fail-closed.
    let mut raw_json: serde_json::Value = serde_json::to_value(valid_config()).unwrap();
    raw_json
        .as_object_mut()
        .unwrap()
        .remove("parent_sandbox_pid");
    let decoded_default =
        parse_trampoline_config_json(&serde_json::to_vec(&raw_json).unwrap()).unwrap();
    assert_eq!(decoded_default.parent_sandbox_pid, None);

    let mut with_parent = valid_config();
    with_parent.parent_sandbox_pid = Some(42);
    let decoded_parent =
        parse_trampoline_config_json(&serde_json::to_vec(&with_parent).unwrap()).unwrap();
    assert_eq!(decoded_parent.parent_sandbox_pid, Some(42));
    assert!(super::stage::join_parent_pod_namespaces(u32::MAX).is_err());
}
