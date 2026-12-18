// SPDX-License-Identifier: Apache-2.0
//! Safe self-re-exec Tier 1 workload isolation trampoline (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::process::{Gid, Uid, geteuid, getgid, getuid, pivot_root};
use rustix::stdio::dup2_stdin;
#[allow(deprecated)]
use rustix::thread::{
    CapabilitySet, CapabilitySets, UnshareFlags, capabilities, capability_is_in_bounding_set,
    clear_ambient_capability_set, remove_capability_from_bounding_set, set_capabilities,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid, unshare,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};
use serde::{Deserialize, Serialize};

use crate::policy::{validate_executable_path, validate_private_mount};

/// Maximum JSON config payload accepted over trampoline `stdin` (64 KiB).
pub const MAX_TRAMPOLINE_CONFIG_BYTES: usize = 65_536;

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

    let Some(exec_bin) = cfg.command.first() else {
        return Err("missing workload executable in trampoline command".to_owned());
    };
    validate_executable_path(exec_bin).map_err(|e| e.to_string())?;
    if cfg.command.iter().any(|arg| arg.contains('\0')) {
        return Err("command argument contains NUL byte".to_owned());
    }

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

    for (k, v) in &cfg.env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(format!("invalid environment variable name '{k}'"));
        }
        if v.contains('\0') {
            return Err(format!("environment variable '{k}' contains NUL byte"));
        }
    }

    Ok(cfg)
}

/// Returns the list of high-risk Linux syscall numbers blocked with `EPERM` in Tier 1 workloads.
#[must_use]
pub fn blocked_tier1_syscalls() -> Vec<i64> {
    vec![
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
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_mount_setattr,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_fspick,
        libc::SYS_fsconfig,
    ]
}

/// Compiles the Tier 1 `seccomp-BPF` filter returning `EPERM` on blocked syscalls and `Allow` otherwise.
pub fn build_tier1_seccomp_filter() -> Result<BpfProgram, String> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|e| format!("unsupported seccomp arch '{}': {e}", std::env::consts::ARCH))?;
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in blocked_tier1_syscalls() {
        rules.insert(nr, Vec::new());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(eperm),
        arch,
    )
    .map_err(|e| format!("build seccomp filter: {e}"))?;
    filter
        .try_into()
        .map_err(|e| format!("compile seccomp BPF program: {e}"))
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

/// Stage 2 entrypoint (`ocad --cotis-trampoline-stage2 --config-stdin`): runs as PID 1 in the new
/// namespace, pivots rootfs, drops UID/GID/caps, installs seccomp-BPF, then applies workload env and execs.
pub fn run_trampoline_stage2_main(args: &[String]) -> Result<(), String> {
    ensure_clean_preisolation_env()?;
    if args != ["--config-stdin"] {
        return Err("expected '--cotis-trampoline-stage2 --config-stdin'".to_owned());
    }
    let raw = read_stdin_bytes()?;
    let cfg = parse_trampoline_config_json(&raw)?;
    execute_stage2(&cfg)
}

fn ensure_clean_preisolation_env() -> Result<(), String> {
    check_clean_preisolation_env(std::env::vars_os())
}

fn is_allowed_preisolation_env_var(key: &std::ffi::OsStr, value: &std::ffi::OsStr) -> bool {
    // LLVM's `-C instrument-coverage` profiler runtime constructor (`compiler-rt`
    // `InstrProfilingFile.c:truncateCurrentFile`) calls
    // `setenv("__LLVM_PROFILE_RT_INIT_ONCE", "__LLVM_PROFILE_RT_INIT_ONCE", 1)`
    // before `main()` even when spawned with `env_clear()`. Permit only that exact
    // sentinel under `cfg(coverage)`; production (`not(coverage)`) builds remain
    // strictly empty-environment fail-closed, and Stage 2 still runs `.env_clear()`
    // before exec'ing the workload.
    #[cfg(coverage)]
    {
        key == "__LLVM_PROFILE_RT_INIT_ONCE" && value == "__LLVM_PROFILE_RT_INIT_ONCE"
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
    let limit = u64::try_from(MAX_TRAMPOLINE_CONFIG_BYTES + 1).unwrap_or(65_537);
    std::io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read trampoline config from stdin: {e}"))?;
    Ok(buf)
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
    let mut flags = UnshareFlags::NEWPID
        | UnshareFlags::NEWNET
        | UnshareFlags::NEWCGROUP
        | UnshareFlags::NEWIPC
        | UnshareFlags::NEWUTS
        | UnshareFlags::NEWNS;
    if cfg.use_user_namespace {
        flags |= UnshareFlags::NEWUSER;
    }

    // Safe: single-threaded pre-exec trampoline before spawning any child.
    #[allow(deprecated)]
    unshare(flags).map_err(|e| format!("unshare Tier 1 namespaces: {e}"))?;

    if cfg.use_user_namespace {
        let _ = fs::write("/proc/self/setgroups", "deny");
        fs::write("/proc/self/uid_map", format!("0 {outer_uid} 1\n"))
            .map_err(|e| format!("write uid_map: {e}"))?;
        fs::write("/proc/self/gid_map", format!("0 {outer_gid} 1\n"))
            .map_err(|e| format!("write gid_map: {e}"))?;
    }

    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(self_exe)
        .arg("--cotis-trampoline-stage2")
        .arg("--config-stdin")
        .env_clear()
        .stdin(Stdio::piped())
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
    let status = child
        .wait()
        .map_err(|e| format!("wait stage2 trampoline: {e}"))?;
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

    let meta = fs::metadata(&cfg.command[0])
        .map_err(|e| format!("exec target '{}' unavailable: {e}", cfg.command[0]))?;
    if !meta.is_file() {
        return Err(format!(
            "exec target '{}' is not a regular file",
            cfg.command[0]
        ));
    }

    let err = Command::new(&cfg.command[0])
        .args(&cfg.command[1..])
        .env_clear()
        .envs(&cfg.env)
        .exec();
    Err(format!("exec '{}' failed: {err}", cfg.command[0]))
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
    mount_bind_recursive(rootfs, rootfs)
        .map_err(|e| format!("bind-mount rootfs self '{}': {e}", rootfs.display()))?;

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

    let dev_null = rootfs.join("dev/null");
    if let Some(parent) = dev_null.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create /dev: {e}"))?;
    }
    touch_mount_target(&dev_null, "/dev/null")?;
    mount_bind("/dev/null", &dev_null).map_err(|e| format!("bind /dev/null: {e}"))?;

    for bind in &cfg.bind_mounts {
        let rel_dst = bind
            .destination
            .strip_prefix("/")
            .map_err(|e| format!("strip bind dst '{}': {e}", bind.destination.display()))?;
        let target = rootfs.join(rel_dst);
        prepare_bind_target(&bind.source, &target)?;
        mount_bind_recursive(&bind.source, &target).map_err(|e| {
            format!(
                "bind mount {} -> {}: {e}",
                bind.source.display(),
                target.display()
            )
        })?;

        let remount_flags = if bind.read_only {
            MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV
        } else {
            MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV
        };
        let target_str = target.to_string_lossy().into_owned();
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mut submounts = submounts_under_target(&mountinfo, &target_str);
        if submounts.is_empty() {
            submounts.push(target_str);
        }
        for sub in submounts {
            mount_remount(&sub, remount_flags, "").map_err(|e| format!("remount '{sub}': {e}"))?;
        }
    }

    let cmd_rel = Path::new(&cfg.command[0])
        .strip_prefix("/")
        .map_err(|e| format!("strip cmd '{}': {e}", cfg.command[0]))?;
    let target_cmd = rootfs.join(cmd_rel);
    if !target_cmd.exists() {
        if let Some(parent) = target_cmd.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create cmd parent: {e}"))?;
        }
        touch_mount_target(&target_cmd, "cmd mountpoint")?;
        mount_bind(&cfg.command[0], &target_cmd).map_err(|e| format!("bind cmd binary: {e}"))?;
        mount_remount(
            &target_cmd,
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
    Ok(())
}

fn touch_mount_target(path: &Path, label: &str) -> Result<(), String> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map(|_| ())
        .map_err(|e| format!("touch {label} '{}': {e}", path.display()))
}

fn prepare_bind_target(source: &Path, target: &Path) -> Result<(), String> {
    let meta = fs::metadata(source)
        .map_err(|e| format!("stat bind source '{}': {e}", source.display()))?;
    if meta.is_dir() {
        fs::create_dir_all(target)
            .map_err(|e| format!("create bind dst dir '{}': {e}", target.display()))?;
    } else {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create bind dst parent '{}': {e}", parent.display()))?;
        }
        touch_mount_target(target, "bind dst file")?;
    }
    Ok(())
}

fn drop_privileges_and_capabilities(cfg: &TrampolineConfig) -> Result<(), String> {
    clear_ambient_capability_set().map_err(|e| format!("clear ambient caps: {e}"))?;

    let has_setpcap = capabilities(None)
        .map(|sets| sets.effective.contains(CapabilitySet::SETPCAP))
        .unwrap_or(false);
    if has_setpcap {
        for bit in 0u64..=40 {
            let cap = CapabilitySet::from_bits_retain(1u64 << bit);
            if capability_is_in_bounding_set(cap).unwrap_or(false) {
                remove_capability_from_bounding_set(cap)
                    .map_err(|e| format!("drop bounding cap {bit}: {e}"))?;
            }
        }
    }

    let is_root = geteuid().as_raw() == 0;
    if is_root {
        if cfg.uid == 0 || cfg.gid == 0 {
            return Err("refusing to drop into UID/GID 0".to_owned());
        }
        set_thread_groups(&[]).map_err(|e| format!("setgroups([]): {e}"))?;
        let target_gid = Gid::from_raw(cfg.gid);
        set_thread_res_gid(target_gid, target_gid, target_gid)
            .map_err(|e| format!("setresgid({}): {e}", cfg.gid))?;
        let target_uid = Uid::from_raw(cfg.uid);
        set_thread_res_uid(target_uid, target_uid, target_uid)
            .map_err(|e| format!("setresuid({}): {e}", cfg.uid))?;
    }

    let cap_res = set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    );
    if is_root {
        cap_res.map_err(|e| format!("clear capabilities: {e}"))?;
    } else if let Err(err) = cap_res {
        let cur = capabilities(None).map_err(|e| format!("query capabilities: {e}"))?;
        if !cur.effective.is_empty() || !cur.permitted.is_empty() || !cur.inheritable.is_empty() {
            return Err(format!("non-empty capabilities remain after drop: {err}"));
        }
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

    #[test]
    fn validates_trampoline_json_seccomp_and_mountinfo_submounts() {
        let json = serde_json::to_vec(&valid_config()).unwrap();
        let parsed = parse_trampoline_config_json(&json).unwrap();
        assert_eq!(parsed.uid, 65534);
        assert_eq!(parsed.gid, 65534);
        assert!(parsed.isolate_namespaces);

        // Reject root UID/GID when namespace isolation is active.
        let mut root_cfg = valid_config();
        root_cfg.uid = 0;
        assert!(
            parse_trampoline_config_json(&serde_json::to_vec(&root_cfg).unwrap())
                .unwrap_err()
                .contains("UID/GID 0")
        );

        // Reject forbidden shell bypasses and host secret mounts inside trampoline config too.
        let mut shell_cfg = valid_config();
        shell_cfg.command = vec!["//bin/sh".to_owned()];
        assert!(parse_trampoline_config_json(&serde_json::to_vec(&shell_cfg).unwrap()).is_err());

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

        assert!(
            parse_trampoline_config_json(&vec![b' '; MAX_TRAMPOLINE_CONFIG_BYTES + 1]).is_err()
        );

        // Submount extraction captures mount itself and nested submounts in deterministic order.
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

        // Tier 1 seccomp BPF filter compiles cleanly and includes io_uring + kexec + ptrace + mount.
        let blocked = blocked_tier1_syscalls();
        assert!(blocked.contains(&libc::SYS_io_uring_setup));
        assert!(blocked.contains(&libc::SYS_ptrace));
        assert!(blocked.contains(&libc::SYS_mount));
        assert!(blocked.contains(&libc::SYS_unshare));
        let bpf = build_tier1_seccomp_filter().unwrap();
        assert!(!bpf.is_empty());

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
        #[cfg(coverage)]
        assert!(sentinel_only.is_ok());
        #[cfg(not(coverage))]
        assert!(sentinel_only.is_err());
    }
}
