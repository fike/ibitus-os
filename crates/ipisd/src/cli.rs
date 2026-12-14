// SPDX-License-Identifier: Apache-2.0
//! Command-line flag parser and entry runner for `ipisd`.

use std::fs;
use std::path::Path;

use crate::bootstrap::{
    PowerAction, StateMountOutcome, apply_sysctls_to_root, check_power_request,
    ensure_runtime_dirs, execute_host_power_action, execute_mounts, is_pid_one,
    mount_state_partition,
};
use crate::{
    BootPlan, CgroupV2Manager, RustixProcessDriver, Supervisor, SupervisorConfig, SystemManifest,
};

/// Executes `ipisd` from command-line arguments (`--manifest`, `--state-device`, `--dry-run`).
pub fn run_from_args(args: &[String]) -> Result<(), String> {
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
            std::thread::sleep(std::time::Duration::from_millis(150));
            let _ = execute_host_power_action(action, state_path);
        }
        supervisor.tick().map_err(|e| e.to_string())?;
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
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
}
