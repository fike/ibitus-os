// SPDX-License-Identifier: Apache-2.0
//! Command-line flag parser, `--cotis-exec` privilege dropper, and PID 1 entry runner for `ipisd`.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use rustix::process::{Gid, Uid, geteuid};
use rustix::thread::{
    CapabilitySet, CapabilitySets, capabilities, capability_is_in_bounding_set,
    clear_ambient_capability_set, configure_capability_in_ambient_set,
    remove_capability_from_bounding_set, set_capabilities, set_keep_capabilities, set_no_new_privs,
    set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};

use crate::bootstrap::{
    EfivarMountOutcome, PowerAction, StateMountOutcome, apply_sysctls_to_root, check_power_request,
    ensure_runtime_dirs, execute_host_power_action, execute_mounts, is_pid_one,
    mount_efivarfs_readonly, mount_state_partition,
};
use crate::manifest::validate_exec_path;
use crate::{
    BootPlan, CgroupV2Manager, RustixProcessDriver, Supervisor, SupervisorConfig, SystemManifest,
};

const ALL_CAP_BITS: &[CapabilitySet] = &[
    CapabilitySet::CHOWN,
    CapabilitySet::DAC_OVERRIDE,
    CapabilitySet::DAC_READ_SEARCH,
    CapabilitySet::FOWNER,
    CapabilitySet::FSETID,
    CapabilitySet::KILL,
    CapabilitySet::SETGID,
    CapabilitySet::SETUID,
    CapabilitySet::SETPCAP,
    CapabilitySet::LINUX_IMMUTABLE,
    CapabilitySet::NET_BIND_SERVICE,
    CapabilitySet::NET_BROADCAST,
    CapabilitySet::NET_ADMIN,
    CapabilitySet::NET_RAW,
    CapabilitySet::IPC_LOCK,
    CapabilitySet::IPC_OWNER,
    CapabilitySet::SYS_MODULE,
    CapabilitySet::SYS_RAWIO,
    CapabilitySet::SYS_CHROOT,
    CapabilitySet::SYS_PTRACE,
    CapabilitySet::SYS_PACCT,
    CapabilitySet::SYS_ADMIN,
    CapabilitySet::SYS_BOOT,
    CapabilitySet::SYS_NICE,
    CapabilitySet::SYS_RESOURCE,
    CapabilitySet::SYS_TIME,
    CapabilitySet::SYS_TTY_CONFIG,
    CapabilitySet::MKNOD,
    CapabilitySet::LEASE,
    CapabilitySet::AUDIT_WRITE,
    CapabilitySet::AUDIT_CONTROL,
    CapabilitySet::SETFCAP,
    CapabilitySet::MAC_OVERRIDE,
    CapabilitySet::MAC_ADMIN,
    CapabilitySet::SYSLOG,
    CapabilitySet::WAKE_ALARM,
    CapabilitySet::BLOCK_SUSPEND,
    CapabilitySet::AUDIT_READ,
    CapabilitySet::PERFMON,
    CapabilitySet::BPF,
    CapabilitySet::CHECKPOINT_RESTORE,
];

#[derive(Debug, PartialEq, Eq)]
struct CotisExecConfig {
    uid: Option<u32>,
    gid: Option<u32>,
    supplementary_gids: Vec<u32>,
    desired_caps: CapabilitySet,
    command: Vec<String>,
}

/// Executes `ipisd` from command-line arguments (`--manifest`, `--state-device`, `--dry-run`, `--cotis-exec`).
pub fn run_from_args(args: &[String]) -> Result<(), String> {
    if args.get(1).map(String::as_str) == Some("--cotis-exec") {
        return run_cotis_exec_args(&args[2..]);
    }

    let mut manifest_path = "/etc/ibitus/system-cotes.toml";
    let mut state_device = "/dev/vda6";
    let mut dry_run = false;

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--dry-run" | "--validate-manifest" => dry_run = true,
            "--manifest" => {
                manifest_path = iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| "--manifest requires a file path".to_owned())?;
            }
            "--state-device" => {
                state_device = iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| "--state-device requires a block device path".to_owned())?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed reading manifest '{manifest_path}': {e}"))?;
    let manifest = SystemManifest::from_toml_str(&raw).map_err(|e| e.to_string())?;

    if dry_run {
        println!(
            "ipisd manifest valid: {} System Cotes configured",
            manifest.cotes.len()
        );
        return Ok(());
    }

    if !is_pid_one() {
        return Err("ipisd must run as PID 1 unless --dry-run is specified".to_owned());
    }

    let boot_plan = BootPlan::default();
    execute_mounts(&boot_plan).map_err(|e| e.to_string())?;
    println!("ipisd: mounts ready");
    match mount_efivarfs_readonly(Path::new("/sys/firmware/efi/efivars")) {
        Ok(EfivarMountOutcome::MountedReadOnly) => println!("ipisd: efivarfs mounted (ro)"),
        Ok(EfivarMountOutcome::Skipped) => {}
        Err(err) => eprintln!("ipisd warning: efivarfs mount failed: {err}"),
    }

    let state_path = Path::new("/var/lib/ibitus");
    match mount_state_partition(Path::new(state_device), state_path).map_err(|e| e.to_string())? {
        StateMountOutcome::Ext4 => println!("ipisd: state partition mounted (ext4)"),
        StateMountOutcome::TmpfsFallback => println!("ipisd: state partition mounted (tmpfs)"),
        StateMountOutcome::Skipped => {}
    }

    ensure_runtime_dirs(Path::new("/run"), state_path).map_err(|e| e.to_string())?;
    apply_sysctls_to_root(Path::new("/proc/sys"), &boot_plan.sysctls).map_err(|e| e.to_string())?;
    println!("ipisd: sysctls enforced");

    let cgroup = CgroupV2Manager::new("/sys/fs/cgroup");
    cgroup
        .init_root_leaf("init.scope", 1)
        .map_err(|e| e.to_string())?;
    cgroup.init_workloads_root().map_err(|e| e.to_string())?;
    println!("ipisd: cgroup v2 init.scope ready");

    let cote_count = manifest.cotes.len();
    let mut supervisor = Supervisor::new(
        RustixProcessDriver::default(),
        cgroup,
        manifest.cotes,
        SupervisorConfig::default(),
    );
    supervisor.start_all().map_err(|e| e.to_string())?;
    println!("ipisd: started {cote_count} System Cotes");

    let power_request_path = Path::new("/run/ibitus/power.request");
    loop {
        if let Some(action) = check_power_request(power_request_path) {
            let label = match action {
                PowerAction::Reboot => "reboot",
                PowerAction::PowerOff => "poweroff",
            };
            println!("ipisd: executing graceful {label}");
            let _ = supervisor.shutdown_all();
            let _ = execute_host_power_action(action, state_path);
        }
        if let Err(err) = supervisor.tick() {
            eprintln!("ipisd supervisor tick warning: {err}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn parse_cotis_exec_args(args: &[String]) -> Result<CotisExecConfig, String> {
    let mut uid = None;
    let mut gid = None;
    let mut supplementary_gids = Vec::new();
    let mut desired_caps = CapabilitySet::empty();
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--uid" => {
                idx += 1;
                let raw = args.get(idx).ok_or("--uid requires a numeric UID")?;
                uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uid '{raw}': {e}"))?,
                );
            }
            "--gid" => {
                idx += 1;
                let raw = args.get(idx).ok_or("--gid requires a numeric GID")?;
                gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --gid '{raw}': {e}"))?,
                );
            }
            "--sup-gid" => {
                idx += 1;
                let raw = args.get(idx).ok_or("--sup-gid requires a numeric GID")?;
                supplementary_gids.push(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --sup-gid '{raw}': {e}"))?,
                );
            }
            "--cap" => {
                idx += 1;
                let raw = args.get(idx).ok_or("--cap requires a capability name")?;
                desired_caps |= capability_from_name(raw)?;
            }
            "--" => {
                idx += 1;
                break;
            }
            other => return Err(format!("unknown --cotis-exec flag '{other}'")),
        }
        idx += 1;
    }

    let command = args[idx..].to_vec();
    let Some(exec_path) = command.first() else {
        return Err("missing System Cotis executable after '--'".to_owned());
    };
    validate_exec_path(exec_path).map_err(|e| e.to_string())?;

    Ok(CotisExecConfig {
        uid,
        gid,
        supplementary_gids,
        desired_caps,
        command,
    })
}

fn capability_from_name(name: &str) -> Result<CapabilitySet, String> {
    match name {
        "CAP_NET_ADMIN" => Ok(CapabilitySet::NET_ADMIN),
        "CAP_NET_BIND_SERVICE" => Ok(CapabilitySet::NET_BIND_SERVICE),
        "CAP_SYS_ADMIN" => Ok(CapabilitySet::SYS_ADMIN),
        "CAP_DAC_READ_SEARCH" => Ok(CapabilitySet::DAC_READ_SEARCH),
        "CAP_SYSLOG" => Ok(CapabilitySet::SYSLOG),
        "CAP_KILL" => Ok(CapabilitySet::KILL),
        "CAP_SETUID" => Ok(CapabilitySet::SETUID),
        "CAP_SETGID" => Ok(CapabilitySet::SETGID),
        "CAP_SETPCAP" => Ok(CapabilitySet::SETPCAP),
        "CAP_CHOWN" => Ok(CapabilitySet::CHOWN),
        "CAP_FOWNER" => Ok(CapabilitySet::FOWNER),
        other => Err(format!("unsupported capability '{other}'")),
    }
}

fn run_cotis_exec_args(args: &[String]) -> Result<(), String> {
    let cfg = parse_cotis_exec_args(args)?;

    let meta = fs::metadata(&cfg.command[0])
        .map_err(|e| format!("exec target '{}' unavailable: {e}", cfg.command[0]))?;
    if !meta.is_file() {
        return Err(format!(
            "exec target '{}' is not a regular file",
            cfg.command[0]
        ));
    }

    clear_ambient_capability_set().map_err(|e| format!("clear ambient caps: {e}"))?;

    let has_setpcap = capabilities(None)
        .map(|sets| sets.effective.contains(CapabilitySet::SETPCAP))
        .unwrap_or(false);
    if has_setpcap {
        for &bit in ALL_CAP_BITS {
            if !cfg.desired_caps.contains(bit)
                && capability_is_in_bounding_set(bit).unwrap_or(false)
            {
                remove_capability_from_bounding_set(bit)
                    .map_err(|e| format!("drop bounding cap: {e}"))?;
            }
        }
    }

    let dropping_uid_with_caps = !cfg.desired_caps.is_empty() && cfg.uid.is_some();
    if dropping_uid_with_caps {
        set_keep_capabilities(true).map_err(|e| format!("PR_SET_KEEPCAPS=1: {e}"))?;
    }

    if cfg.uid.is_some()
        || cfg.gid.is_some()
        || !cfg.supplementary_gids.is_empty()
        || geteuid().as_raw() == 0
    {
        let sup_gids: Vec<Gid> = cfg
            .supplementary_gids
            .iter()
            .map(|&g| Gid::from_raw(g))
            .collect();
        set_thread_groups(&sup_gids).map_err(|e| format!("setgroups: {e}"))?;
    }

    if let Some(g) = cfg.gid {
        let rgid = Gid::from_raw(g);
        set_thread_res_gid(rgid, rgid, rgid).map_err(|e| format!("setresgid({g}): {e}"))?;
    }
    if let Some(u) = cfg.uid {
        let ruid = Uid::from_raw(u);
        set_thread_res_uid(ruid, ruid, ruid).map_err(|e| format!("setresuid({u}): {e}"))?;
    }

    if dropping_uid_with_caps {
        set_keep_capabilities(false).map_err(|e| format!("PR_SET_KEEPCAPS=0: {e}"))?;
    }

    if geteuid().as_raw() == 0 || !cfg.desired_caps.is_empty() || cfg.uid.is_some() {
        let apply_res = set_capabilities(
            None,
            CapabilitySets {
                effective: cfg.desired_caps,
                permitted: cfg.desired_caps,
                inheritable: cfg.desired_caps,
            },
        );
        if geteuid().as_raw() == 0 || !cfg.desired_caps.is_empty() {
            apply_res.map_err(|e| format!("capset: {e}"))?;
        }
    }

    for &bit in ALL_CAP_BITS {
        if cfg.desired_caps.contains(bit) {
            configure_capability_in_ambient_set(bit, true)
                .map_err(|e| format!("raise ambient cap: {e}"))?;
        }
    }

    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let err = Command::new(&cfg.command[0]).args(&cfg.command[1..]).exec();
    Err(format!("exec '{}' failed: {err}", cfg.command[0]))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_manifest_in_dry_run_and_rejects_non_pid1() {
        let dir = tempdir().unwrap();
        let manifest_path = dir.path().join("system-cotes.toml");
        fs::write(
            &manifest_path,
            r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 67108864
pids_max = 64
"#,
        )
        .unwrap();

        let path_str = manifest_path.to_str().unwrap().to_owned();
        run_from_args(&[
            "ipisd".to_owned(),
            "--manifest".to_owned(),
            path_str.clone(),
            "--dry-run".to_owned(),
        ])
        .expect("dry-run succeeds");

        let err = run_from_args(&[
            "ipisd".to_owned(),
            "--manifest".to_owned(),
            path_str.clone(),
        ])
        .expect_err("non-pid1 refused");
        assert!(err.contains("PID 1"));

        let bad_flag = run_from_args(&["ipisd".to_owned(), "--bogus".to_owned()]).unwrap_err();
        assert!(bad_flag.contains("unknown flag"));

        let missing_dev =
            run_from_args(&["ipisd".to_owned(), "--state-device".to_owned()]).unwrap_err();
        assert!(missing_dev.contains("requires a block device path"));

        run_from_args(&[
            "ipisd".to_owned(),
            "--manifest".to_owned(),
            path_str,
            "--state-device".to_owned(),
            "/dev/vda6".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("dry-run with --state-device succeeds");
    }

    #[test]
    fn parses_cotis_exec_flags_and_rejects_forbidden_binaries_or_caps() {
        let parsed = parse_cotis_exec_args(&[
            "--uid".to_owned(),
            "1004".to_owned(),
            "--gid".to_owned(),
            "1004".to_owned(),
            "--sup-gid".to_owned(),
            "1000".to_owned(),
            "--cap".to_owned(),
            "CAP_NET_ADMIN".to_owned(),
            "--".to_owned(),
            "/usr/libexec/ibitus/pisand".to_owned(),
            "--uds".to_owned(),
            "/run/ibitus/pisand.sock".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.uid, Some(1004));
        assert_eq!(parsed.gid, Some(1004));
        assert_eq!(parsed.supplementary_gids, vec![1000]);
        assert_eq!(parsed.desired_caps, CapabilitySet::NET_ADMIN);
        assert_eq!(
            parsed.command,
            vec![
                "/usr/libexec/ibitus/pisand",
                "--uds",
                "/run/ibitus/pisand.sock"
            ]
        );

        assert!(parse_cotis_exec_args(&["--unknown".to_owned()]).is_err());
        assert!(parse_cotis_exec_args(&["--".to_owned()]).is_err());
        assert!(
            parse_cotis_exec_args(&[
                "--cap".to_owned(),
                "CAP_SYS_PTRACE".to_owned(),
                "--".to_owned(),
                "/usr/libexec/ibitus/ocad".to_owned()
            ])
            .is_err()
        );
        assert!(parse_cotis_exec_args(&["--".to_owned(), "//bin/sh".to_owned()]).is_err());
        assert!(
            run_from_args(&[
                "ipisd".to_owned(),
                "--cotis-exec".to_owned(),
                "--".to_owned(),
                "/definitely/missing/cotis".to_owned(),
            ])
            .is_err()
        );
    }
}
