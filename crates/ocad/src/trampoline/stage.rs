// SPDX-License-Identifier: Apache-2.0
//! Two-stage trampoline lifecycle, pre-isolation env checks, namespace unshare, and signal forwarding.

use super::*;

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

pub(super) fn is_allowed_preisolation_env_var(
    key: &std::ffi::OsStr,
    value: &std::ffi::OsStr,
) -> bool {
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

pub(super) fn check_clean_preisolation_env<I>(vars: I) -> Result<(), String>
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

pub(super) fn read_stdin_bytes() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_TRAMPOLINE_CONFIG_BYTES.saturating_add(1)).unwrap_or(65_537);
    std::io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read trampoline config from stdin: {e}"))?;
    Ok(buf)
}

pub(super) fn wait_stage2_forwarding_signals(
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

pub(super) fn forward_signal_to_stage2(pid: u32, pidfd: Option<&OwnedFd>, sig: Signal) {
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

pub(super) fn run_trampoline_stage1_from_bytes(raw: &[u8]) -> Result<(), String> {
    let cfg = parse_trampoline_config_json(raw)?;

    if let Some(cg_dir) = &cfg.cgroup_dir {
        let dir_fd = ibitus_cotis_rt::dirfs::open_dir_nofollow(cg_dir)
            .map_err(|e| format!("attach cgroup fail-closed '{}': {e}", cg_dir.display()))?;
        let mut flags = OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if !cfg.isolate_namespaces {
            flags |= OFlags::CREATE;
        }
        let procs = cg_dir.join("cgroup.procs");
        let fd = rustix::fs::openat(&dir_fd, "cgroup.procs", flags, Mode::from_raw_mode(0o644))
            .map_err(|e| format!("attach cgroup fail-closed '{}': {e}", procs.display()))?;
        let st = fstat(&fd).map_err(|e| format!("fstat cgroup '{}': {e}", procs.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(format!(
                "attach cgroup fail-closed '{}': not a regular file",
                procs.display()
            ));
        }
        use std::io::Write as _;
        std::fs::File::from(fd)
            .write_all(format!("{}\n", std::process::id()).as_bytes())
            .map_err(|e| format!("attach cgroup fail-closed '{}': {e}", procs.display()))?;
    }

    if !cfg.isolate_namespaces {
        return execute_stage2(&cfg);
    }

    let outer_uid = getuid().as_raw();
    let outer_gid = getgid().as_raw();
    if let Some(parent_pid) = cfg.parent_sandbox_pid {
        join_parent_pod_namespaces(parent_pid)?;
        unshare_tier1_namespaces_with_shared_pod(cfg.use_user_namespace, true)?;
    } else {
        unshare_tier1_namespaces(cfg.use_user_namespace)?;
    }
    finish_trampoline_stage1(raw, &cfg, outer_uid, outer_gid)
}

pub(super) fn join_parent_pod_namespaces(parent_pid: u32) -> Result<(), String> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    use std::os::fd::AsFd as _;

    let raw_pid = i32::try_from(parent_pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid parent sandbox PID {parent_pid}"))?;
    let pid =
        Pid::from_raw(raw_pid).ok_or_else(|| format!("invalid parent sandbox PID {parent_pid}"))?;
    // Pin parent task via pidfd before opening /proc/<pid>/ns/* to prevent PID-reuse races.
    let pidfd = pidfd_open(pid, PidfdFlags::empty())
        .map_err(|e| format!("pidfd_open parent sandbox {parent_pid}: {e}"))?;

    let targets = [
        (
            format!("/proc/{parent_pid}/ns/net"),
            LinkNameSpaceType::Network,
        ),
        (
            format!("/proc/{parent_pid}/ns/ipc"),
            LinkNameSpaceType::InterProcessCommunication,
        ),
    ];
    let mut opened = Vec::with_capacity(targets.len());
    for (path, ns_type) in targets {
        let fd = rustix::fs::open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("open parent namespace '{path}': {e}"))?;
        opened.push((path, fd, ns_type));
    }
    // Verify pinned parent is still alive (poll with 0ms timeout: IN means exited).
    {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let mut pfd = [PollFd::new(&pidfd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if poll(&mut pfd, Some(&zero))
            .is_ok_and(|n| n > 0 && pfd[0].revents().contains(PollFlags::IN))
        {
            return Err(format!(
                "parent sandbox PID {parent_pid} exited before joining namespaces"
            ));
        }
    }
    for (path, fd, ns_type) in opened {
        move_into_link_name_space(fd.as_fd(), Some(ns_type))
            .map_err(|e| format!("join parent namespace '{path}': {e}"))?;
    }
    Ok(())
}

pub(crate) fn unshare_tier1_namespaces(use_user_namespace: bool) -> Result<(), String> {
    unshare_tier1_namespaces_with_shared_pod(use_user_namespace, false)
}

pub(crate) fn unshare_tier1_namespaces_with_shared_pod(
    use_user_namespace: bool,
    share_pod_net_ipc: bool,
) -> Result<(), String> {
    let mut flags =
        UnshareFlags::NEWPID | UnshareFlags::NEWCGROUP | UnshareFlags::NEWUTS | UnshareFlags::NEWNS;
    if !share_pod_net_ipc {
        flags |= UnshareFlags::NEWNET | UnshareFlags::NEWIPC;
    }
    if use_user_namespace {
        flags |= UnshareFlags::NEWUSER;
    }

    // Safe: single-threaded pre-exec trampoline before spawning any child.
    #[allow(deprecated)]
    unshare(flags).map_err(|e| format!("unshare Tier 1 namespaces: {e}"))?;
    Ok(())
}

pub(super) fn finish_trampoline_stage1(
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

pub(super) fn execute_stage2(cfg: &TrampolineConfig) -> Result<(), String> {
    if cfg.isolate_namespaces {
        setup_isolated_rootfs_and_pivot(cfg)?;
    }

    drop_privileges_and_capabilities(cfg)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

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

    // Apply Landlock before installing default-deny seccomp (which blocks landlock_* syscalls).
    let landlock_policy = derive_tier1_landlock_policy(cfg);
    apply_tier1_landlock(&landlock_policy)?;

    let bpf = build_tier1_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))?;

    let fd_path = format!("/proc/self/fd/{}", exec_fd.as_raw_fd());
    let mut exec_cmd = Command::new(fd_path);
    exec_cmd.arg0(exec_bin).args(rest).env_clear();
    if !cfg.isolate_namespaces {
        crate::runtime::preserve_llvm_profile_env(&mut exec_cmd);
    }
    let err = exec_cmd.envs(&cfg.env).exec();
    Err(format!("exec '{exec_bin}' failed: {err}"))
}
