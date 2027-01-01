// SPDX-License-Identifier: Apache-2.0
//! Two-stage isolated approved diagnostic binary trampoline and stdout pump.

use super::*;

#[derive(Debug, Clone)]
pub(super) struct DebugExecArgs {
    pub(super) bin_path: String,
    pub(super) expected_dev: u64,
    pub(super) expected_ino: u64,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) cgroup_dir: Option<PathBuf>,
    pub(super) rootfs_dir: Option<PathBuf>,
    pub(super) isolate_namespaces: bool,
}

pub(super) fn parse_debug_exec_args(args: &[String]) -> Result<DebugExecArgs, String> {
    let mut bin_path: Option<String> = None;
    let mut expected_dev: Option<u64> = None;
    let mut expected_ino: Option<u64> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cgroup_dir: Option<PathBuf> = None;
    let mut rootfs_dir: Option<PathBuf> = None;
    let mut isolate_namespaces = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args
            .get(i)
            .ok_or_else(|| "missing debug exec argument".to_owned())?
            .as_str();
        match flag {
            "--bin" => {
                if bin_path.is_some() {
                    return Err("duplicate --bin argument".to_owned());
                }
                i += 1;
                bin_path = Some(
                    args.get(i)
                        .ok_or_else(|| "missing value for --bin".to_owned())?
                        .clone(),
                );
            }
            "--expected-dev" => {
                if expected_dev.is_some() {
                    return Err("duplicate --expected-dev argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --expected-dev".to_owned())?;
                expected_dev = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --expected-dev: {e}"))?,
                );
            }
            "--expected-ino" => {
                if expected_ino.is_some() {
                    return Err("duplicate --expected-ino argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --expected-ino".to_owned())?;
                expected_ino = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --expected-ino: {e}"))?,
                );
            }
            "--uid" => {
                if uid.is_some() {
                    return Err("duplicate --uid argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --uid".to_owned())?;
                uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uid: {e}"))?,
                );
            }
            "--gid" => {
                if gid.is_some() {
                    return Err("duplicate --gid argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --gid".to_owned())?;
                gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --gid: {e}"))?,
                );
            }
            "--cgroup-dir" => {
                if cgroup_dir.is_some() {
                    return Err("duplicate --cgroup-dir argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --cgroup-dir".to_owned())?;
                let pb = PathBuf::from(raw);
                if !pb.is_absolute() || raw.contains("..") || raw.contains('\0') {
                    return Err(format!("invalid --cgroup-dir '{raw}'"));
                }
                cgroup_dir = Some(pb);
            }
            "--rootfs-dir" => {
                if rootfs_dir.is_some() {
                    return Err("duplicate --rootfs-dir argument".to_owned());
                }
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --rootfs-dir".to_owned())?;
                let pb = PathBuf::from(raw);
                if !pb.is_absolute() || raw.contains("..") || raw.contains('\0') {
                    return Err(format!("invalid --rootfs-dir '{raw}'"));
                }
                rootfs_dir = Some(pb);
            }
            "--isolate-namespaces" => {
                isolate_namespaces = true;
            }
            other => {
                return Err(format!("unexpected debug exec trampoline flag '{other}'"));
            }
        }
        i += 1;
    }

    let bin_path = bin_path.ok_or_else(|| "missing required --bin".to_owned())?;
    let expected_dev = expected_dev.ok_or_else(|| "missing required --expected-dev".to_owned())?;
    let expected_ino = expected_ino.ok_or_else(|| "missing required --expected-ino".to_owned())?;
    let uid = uid.ok_or_else(|| "missing required --uid".to_owned())?;
    let gid = gid.ok_or_else(|| "missing required --gid".to_owned())?;
    if uid == 0 || gid == 0 {
        return Err("refusing to run approved diagnostic binary as UID/GID 0".to_owned());
    }
    if isolate_namespaces && rootfs_dir.is_none() {
        return Err("missing required --rootfs-dir when --isolate-namespaces is set".to_owned());
    }
    validate_executable_path_with_policy(&bin_path, isolate_namespaces)
        .map_err(|e| e.to_string())?;

    Ok(DebugExecArgs {
        bin_path,
        expected_dev,
        expected_ino,
        uid,
        gid,
        cgroup_dir,
        rootfs_dir,
        isolate_namespaces,
    })
}

pub(super) fn execute_debug_exec_stage2(parsed: &DebugExecArgs) -> Result<(), String> {
    let exec_fd = if parsed.isolate_namespaces {
        let rootfs = parsed
            .rootfs_dir
            .as_deref()
            .ok_or_else(|| "missing required --rootfs-dir for isolated debug exec".to_owned())?;
        setup_isolated_debug_rootfs_and_pivot(
            rootfs,
            &parsed.bin_path,
            parsed.expected_dev,
            parsed.expected_ino,
        )?
    } else {
        let policy = ExecValidationPolicy::for_isolate_namespaces(false);
        let fd = open_and_validate_workload_exec_with_policy(&parsed.bin_path, policy)?;
        let st = fstat(&fd).map_err(|e| format!("fstat debug exec target: {e}"))?;
        if st.st_dev != parsed.expected_dev || st.st_ino != parsed.expected_ino {
            return Err("debug exec target identity changed (dev/ino mismatch)".to_owned());
        }
        fd
    };

    drop_privileges_to_uid_gid(parsed.uid, parsed.gid, false, parsed.isolate_namespaces)?;
    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    let bpf = build_debug_seccomp_filter()?;
    seccompiler::apply_filter(&bpf).map_err(|e| format!("apply seccomp filter: {e}"))?;

    if parsed.isolate_namespaces {
        audit_cloexec_fds_in(
            Path::new("/proc/self/fd"),
            Path::new("/proc/self/fdinfo"),
            &[],
        )?;
    }

    let exec_proc_path = format!("/proc/self/fd/{}", exec_fd.as_raw_fd());
    let mut cmd = Command::new(&exec_proc_path);
    cmd.arg0(&parsed.bin_path).env_clear();
    if !parsed.isolate_namespaces {
        crate::runtime::preserve_llvm_profile_env(&mut cmd);
    }
    let err = cmd.exec();
    Err(format!("exec '{}' failed: {err}", parsed.bin_path))
}

/// Self-re-exec entrypoint (`ocad --debug-exec-trampoline ...`): refuses leaked pre-isolation
/// environment, attaches to the existing target cgroup without creating files, optionally unshares
/// namespaces into a stage-2 child, verifies `(st_dev, st_ino)`, drops privileges fail-closed,
/// enables `PR_SET_NO_NEW_PRIVS`, installs seccomp-BPF, audits `O_CLOEXEC`, and executes the binary.
pub fn run_debug_exec_trampoline_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    let parsed = parse_debug_exec_args(args)?;

    if let Some(cg_dir) = &parsed.cgroup_dir {
        let dir_fd = ibitus_cotis_rt::dirfs::open_dir_nofollow(cg_dir).map_err(|e| {
            format!(
                "attach debug child cgroup fail-closed '{}': {e}",
                cg_dir.display()
            )
        })?;
        let procs = cg_dir.join("cgroup.procs");
        let fd = rustix::fs::openat(
            &dir_fd,
            "cgroup.procs",
            OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| {
            format!(
                "attach debug child cgroup fail-closed '{}': {e}",
                procs.display()
            )
        })?;
        let st = fstat(&fd).map_err(|e| format!("fstat debug child cgroup: {e}"))?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(format!(
                "attach debug child cgroup fail-closed '{}': not a regular file",
                procs.display()
            ));
        }
        File::from(fd)
            .write_all(format!("{}\n", std::process::id()).as_bytes())
            .map_err(|e| format!("write debug child cgroup '{}': {e}", procs.display()))?;
    }

    if !parsed.isolate_namespaces {
        return execute_debug_exec_stage2(&parsed);
    }

    unshare_tier1_namespaces(false)?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| format!("debug mount MS_PRIVATE: {e}"))?;

    let rootfs = parsed
        .rootfs_dir
        .as_ref()
        .ok_or_else(|| "missing required --rootfs-dir for isolated debug exec".to_owned())?;
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut stage2_cmd = Command::new(self_exe);
    stage2_cmd
        .arg("--debug-exec-trampoline-stage2")
        .arg("--bin")
        .arg(&parsed.bin_path)
        .arg("--expected-dev")
        .arg(parsed.expected_dev.to_string())
        .arg("--expected-ino")
        .arg(parsed.expected_ino.to_string())
        .arg("--uid")
        .arg(parsed.uid.to_string())
        .arg("--gid")
        .arg(parsed.gid.to_string())
        .arg("--rootfs-dir")
        .arg(rootfs)
        .arg("--isolate-namespaces")
        .env_clear();
    crate::runtime::preserve_llvm_profile_env(&mut stage2_cmd);
    let mut child = stage2_cmd
        .spawn()
        .map_err(|e| format!("spawn debug exec stage2: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("wait debug exec stage2: {e}"))?;
    if !status.success() {
        return Err(format!("debug exec stage2 exited with {status}"));
    }
    Ok(())
}

/// Stage-2 entrypoint invoked inside isolated namespaces (`ocad --debug-exec-trampoline-stage2`).
pub fn run_debug_exec_trampoline_stage2_main(args: &[String]) -> Result<(), String> {
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    ensure_clean_preisolation_env()?;
    let parsed = parse_debug_exec_args(args)?;
    execute_debug_exec_stage2(&parsed)
}

pub(super) fn spawn_approved_diagnostic_binary(
    trampoline_bin: &Path,
    bin_path: &str,
    peer_read: File,
    peer_write: File,
    cgroup_dir: Option<&Path>,
    rootfs_dir: Option<&Path>,
    isolate_namespaces: bool,
) -> Result<Child, String> {
    let policy = ExecValidationPolicy::for_isolate_namespaces(isolate_namespaces);
    let exec_fd = open_and_validate_workload_exec_with_policy(bin_path, policy)?;
    let st =
        fstat(&exec_fd).map_err(|e| format!("fstat validated debug binary '{bin_path}': {e}"))?;
    let resolved = fs::read_link(format!("/proc/self/fd/{}", exec_fd.as_raw_fd()))
        .map_err(|e| format!("resolve validated debug binary '{bin_path}': {e}"))?;
    let resolved_bin_path = resolved
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 resolved path for '{bin_path}'"))?
        .to_owned();
    drop(exec_fd);

    let peer_err = peer_write
        .try_clone()
        .map_err(|e| format!("clone debug stderr fd: {e}"))?;

    let mut cmd = Command::new(trampoline_bin);
    cmd.arg("--debug-exec-trampoline")
        .arg("--bin")
        .arg(&resolved_bin_path)
        .arg("--expected-dev")
        .arg(st.st_dev.to_string())
        .arg("--expected-ino")
        .arg(st.st_ino.to_string())
        .arg("--uid")
        .arg("65534")
        .arg("--gid")
        .arg("65534");
    if let Some(cg) = cgroup_dir {
        cmd.arg("--cgroup-dir").arg(cg);
    }
    if let Some(rootfs) = rootfs_dir {
        cmd.arg("--rootfs-dir").arg(rootfs);
    }
    if isolate_namespaces {
        cmd.arg("--isolate-namespaces");
    }
    cmd.process_group(0)
        .env_clear()
        .stdin(Stdio::from(peer_read))
        .stdout(Stdio::from(peer_write))
        .stderr(Stdio::from(peer_err));
    crate::runtime::preserve_llvm_profile_env(&mut cmd);

    cmd.spawn().map_err(|e| {
        format!(
            "spawn approved diagnostic trampoline '{}': {e}",
            trampoline_bin.display()
        )
    })
}

pub(super) fn kill_child_process_group(child: &mut Child) {
    if let Ok(raw_pid) = i32::try_from(child.id())
        && let Some(pgid) = Pid::from_raw(raw_pid)
    {
        let _ = kill_process_group(pgid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub(super) fn wait_or_kill_approved_child(
    mut child: Child,
    cancel_read: File,
    flags: &SessionControlFlags,
) -> i32 {
    set_nonblocking(&cancel_read);
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    loop {
        if flags.ttl_expired.load(Ordering::Acquire) {
            kill_child_process_group(&mut child);
            return DEBUG_TTL_EXIT_CODE;
        }
        if flags.is_cancelled() {
            kill_child_process_group(&mut child);
            return 0;
        }
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) => {}
            Err(_) => {
                kill_child_process_group(&mut child);
                return 1;
            }
        }
        let mut fds = [PollFd::new(&cancel_read, PollFlags::IN)];
        let _ = poll(&mut fds, Some(&tick));
    }
}

pub(super) fn send_frame_bounded(
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    frame: Result<DebugSessionOutput, Status>,
    flags: &SessionControlFlags,
) -> bool {
    let mut pending = frame;
    for _ in 0..20 {
        if flags.is_reader_gone() {
            return false;
        }
        match out_tx.try_send(pending) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                flags.disconnected.store(true, Ordering::Release);
                return false;
            }
            Err(mpsc::error::TrySendError::Full(returned)) => {
                pending = returned;
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    flags.disconnected.store(true, Ordering::Release);
    false
}

pub(super) fn pump_host_stdout(
    mut host_read: File,
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    flags: &SessionControlFlags,
) {
    set_nonblocking(&host_read);
    let mut buf = [0u8; MAX_STDOUT_CHUNK_BYTES];
    let mut total_bytes = 0usize;
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    loop {
        if flags.is_reader_gone() || flags.stdout_capped.load(Ordering::Acquire) {
            break;
        }
        let mut fds = [PollFd::new(&host_read, PollFlags::IN)];
        match poll(&mut fds, Some(&tick)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
        match host_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_DEBUG_SESSION_STDOUT_BYTES.saturating_sub(total_bytes);
                if remaining == 0 {
                    flags.stdout_capped.store(true, Ordering::Release);
                    flags.close_requested.store(true, Ordering::Release);
                    let _ = out_tx.try_send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session stdout limit exceeded\n".to_vec(),
                        )),
                    }));
                    break;
                }
                let take = n.min(remaining);
                let Some(chunk) = buf.get(..take) else {
                    break;
                };
                total_bytes = total_bytes.saturating_add(take);
                if !send_frame_bounded(
                    out_tx,
                    Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stdout(chunk.to_vec())),
                    }),
                    flags,
                ) {
                    break;
                }
                if take < n || total_bytes >= MAX_DEBUG_SESSION_STDOUT_BYTES {
                    flags.stdout_capped.store(true, Ordering::Release);
                    flags.close_requested.store(true, Ordering::Release);
                    let _ = out_tx.try_send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session stdout limit exceeded\n".to_vec(),
                        )),
                    }));
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            // Linux PTY masters return EIO once all slave fds have closed.
            Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
            Err(_) => break,
        }
    }
}
