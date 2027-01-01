// SPDX-License-Identifier: Apache-2.0
//! Safe self-re-exec Tier 1 workload isolation trampoline (`#![forbid(unsafe_code)]`).

mod landlock;
mod mount;
pub mod oci_spec;
mod privs;
mod seccomp;
mod stage;
#[cfg(test)]
mod tests;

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
    ALLOWED_MOUNT_SOURCE_PREFIXES, validate_executable_path_with_policy,
    validate_private_mount_with_propagation,
};

pub use landlock::{
    LandlockEnforcementStatus, Tier1LandlockPolicy, apply_tier1_landlock,
    derive_tier1_landlock_policy, evaluate_landlock_negotiation,
};
pub(crate) use mount::setup_isolated_debug_rootfs_and_pivot;
pub use mount::{
    prepare_and_open_bind_target_fd, resolve_bind_source_fd, split_allowed_bind_source,
    submounts_under_target,
};
pub(crate) use privs::drop_privileges_to_uid_gid;
pub use privs::{
    ExecValidationPolicy, audit_cloexec_fds_in, open_and_validate_workload_exec,
    open_and_validate_workload_exec_with_policy,
};
pub use seccomp::{
    allowed_tier1_syscalls, blocked_tier1_syscalls, build_debug_seccomp_filter,
    build_tier1_seccomp_filter,
};
pub(crate) use stage::{ensure_clean_preisolation_env, unshare_tier1_namespaces};
pub use stage::{run_trampoline_main, run_trampoline_stage2_main};

use mount::*;
use privs::*;

/// Maximum JSON config payload accepted over trampoline `stdin` (64 KiB).
pub const MAX_TRAMPOLINE_CONFIG_BYTES: usize = 65_536;

/// Linux x32 ABI syscall number bit (`>= 0x4000_0000`) rejected unconditionally in seccomp-BPF.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Linux `CLONE_NEWTIME` flag (`0x80`).
pub const CLONE_NEWTIME_FLAG: u64 = 0x0000_0080;

/// Maximum Linux seccomp-BPF instruction count.
pub(super) const MAX_BPF_INSNS: usize = 4_096;

/// Kernel `cap_last_cap` sysctl path.
pub(super) const CAP_LAST_CAP_PATH: &str = "/proc/sys/kernel/cap_last_cap";
pub(super) const MAX_CAP_BIT: u32 = 63;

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

fn default_root_readonly() -> bool {
    true
}

/// Validated private bind-mount entry forwarded to the Tier 1 trampoline over `stdin`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrampolineBindMount {
    /// Host source path inside allowlisted `/var/lib/ibitus/{volumes,images,shared}/`.
    pub source: PathBuf,
    /// Container destination path inside the pivoted rootfs.
    pub destination: PathBuf,
    /// Whether the mount and all nested submounts are remounted read-only.
    pub read_only: bool,
    /// Mount propagation mode (`quatiara::v0::MountPropagation` numeric value).
    #[serde(default)]
    pub propagation: i32,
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
    /// Optional TCP bind port allowlist enforced via Landlock ABI v4+ (`AccessNet::BindTcp`).
    #[serde(default)]
    pub landlock_tcp_bind_ports: Vec<u16>,
    /// Optional TCP connect port allowlist enforced via Landlock ABI v4+ (`AccessNet::ConnectTcp`).
    #[serde(default)]
    pub landlock_tcp_connect_ports: Vec<u16>,
    /// Ordered read-only OCI `overlayfs` lowerdirs (upper-most first); falls back to `tmpfs` if empty.
    #[serde(default)]
    pub overlay_lower_dirs: Vec<PathBuf>,
    /// Writable `overlayfs` upperdir when `overlay_lower_dirs` is non-empty.
    #[serde(default)]
    pub overlay_upper_dir: Option<PathBuf>,
    /// Scratch `overlayfs` workdir when `overlay_lower_dirs` is non-empty.
    #[serde(default)]
    pub overlay_work_dir: Option<PathBuf>,
    /// Whether the pivoted container rootfs is remounted read-only (`true` by default).
    #[serde(default = "default_root_readonly")]
    pub root_readonly: bool,
    /// Optional parent sandbox PID whose `net` and `ipc` namespaces are joined for nested Cotes.
    #[serde(default)]
    pub parent_sandbox_pid: Option<u32>,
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
        validate_private_mount_with_propagation(
            src,
            dst,
            mount_spec.read_only,
            false,
            mount_spec.propagation,
        )
        .map_err(|e| e.to_string())?;
    }

    if !cfg.overlay_lower_dirs.is_empty() {
        let upper = cfg
            .overlay_upper_dir
            .as_deref()
            .ok_or_else(|| "overlayfs requires overlay_upper_dir".to_owned())?;
        let work = cfg
            .overlay_work_dir
            .as_deref()
            .ok_or_else(|| "overlayfs requires overlay_work_dir".to_owned())?;
        let _ = oci_spec::format_overlayfs_options(&cfg.overlay_lower_dirs, upper, work)?;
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

/// Computes single-ID rootless `uid_map`/`gid_map` lines for `CLONE_NEWUSER`.
#[must_use]
pub fn userns_id_maps(outer_uid: u32, outer_gid: u32, cfg: &TrampolineConfig) -> (String, String) {
    let host_uid = if outer_uid == 0 { cfg.uid } else { outer_uid };
    let host_gid = if outer_gid == 0 { cfg.gid } else { outer_gid };
    (format!("0 {host_uid} 1\n"), format!("0 {host_gid} 1\n"))
}
