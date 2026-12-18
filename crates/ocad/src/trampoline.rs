// SPDX-License-Identifier: Apache-2.0
//! Safe self-re-exec Tier 1 workload isolation trampoline (`#![forbid(unsafe_code)]`).

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::mount::{
    MountFlags, MountPropagationFlags, mount_bind_recursive, mount_change, mount_remount,
};
#[allow(deprecated)]
use rustix::thread::{UnshareFlags, set_no_new_privs, unshare};

#[derive(Debug, PartialEq, Eq)]
struct TrampolineConfig {
    cgroup_dir: Option<PathBuf>,
    isolate_namespaces: bool,
    bind_mounts: Vec<(PathBuf, PathBuf, bool)>,
    command: Vec<String>,
}

/// Runs inside the freshly spawned child process prior to `exec()` of the Tier 1 workload.
pub fn run_trampoline_args(args: &[String]) -> Result<(), String> {
    let cfg = parse_trampoline_args(args)?;

    if let Some(cg_dir) = &cfg.cgroup_dir
        && cg_dir.exists()
    {
        let procs = cg_dir.join("cgroup.procs");
        fs::write(&procs, format!("{}\n", std::process::id()))
            .map_err(|e| format!("attach cgroup {}: {e}", procs.display()))?;
    }

    if cfg.isolate_namespaces {
        // Safe: invoked before any worker threads or async runtime are initialized.
        #[allow(deprecated)]
        unshare(UnshareFlags::NEWUTS | UnshareFlags::NEWIPC | UnshareFlags::NEWNS)
            .map_err(|e| format!("unshare namespaces: {e}"))?;
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .map_err(|e| format!("mount MS_PRIVATE: {e}"))?;

        for (src, dst, read_only) in &cfg.bind_mounts {
            if !dst.exists() {
                fs::create_dir_all(dst)
                    .map_err(|e| format!("create bind dst {}: {e}", dst.display()))?;
            }
            mount_bind_recursive(src, dst)
                .map_err(|e| format!("bind mount {} -> {}: {e}", src.display(), dst.display()))?;
            if *read_only {
                mount_remount(dst, MountFlags::BIND | MountFlags::RDONLY, "")
                    .map_err(|e| format!("remount read-only {}: {e}", dst.display()))?;
            }
        }
    }

    if !cfg.isolate_namespaces {
        let meta = fs::metadata(&cfg.command[0])
            .map_err(|e| format!("exec target '{}' unavailable: {e}", cfg.command[0]))?;
        if !meta.is_file() {
            return Err(format!(
                "exec target '{}' is not a regular file",
                cfg.command[0]
            ));
        }
    }

    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let err = Command::new(&cfg.command[0]).args(&cfg.command[1..]).exec();
    Err(format!("exec '{}' failed: {err}", cfg.command[0]))
}

fn parse_trampoline_args(args: &[String]) -> Result<TrampolineConfig, String> {
    let mut cgroup_dir = None;
    let mut isolate_namespaces = false;
    let mut bind_mounts = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--cgroup-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or("--cgroup-dir requires a value")?;
                if !val.is_empty() {
                    cgroup_dir = Some(PathBuf::from(val));
                }
            }
            "--isolate-namespaces" => {
                idx += 1;
                let val = args.get(idx).ok_or("--isolate-namespaces requires bool")?;
                isolate_namespaces = val == "true";
            }
            "--bind-ro" | "--bind-rw" => {
                let ro = args[idx] == "--bind-ro";
                idx += 1;
                let spec = args.get(idx).ok_or("bind flag requires src:dst")?;
                let (src, dst) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid bind mount '{spec}'"))?;
                if !Path::new(src).is_absolute() || !Path::new(dst).is_absolute() {
                    return Err(format!("bind mount paths must be absolute: '{spec}'"));
                }
                bind_mounts.push((PathBuf::from(src), PathBuf::from(dst), ro));
            }
            "--" => {
                idx += 1;
                break;
            }
            other => return Err(format!("unknown trampoline flag '{other}'")),
        }
        idx += 1;
    }

    let command = args[idx..].to_vec();
    if command.is_empty() {
        return Err("missing workload executable after '--'".to_owned());
    }

    Ok(TrampolineConfig {
        cgroup_dir,
        isolate_namespaces,
        bind_mounts,
        command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trampoline_flags_and_rejects_malformed_inputs() {
        let parsed = parse_trampoline_args(&[
            "--cgroup-dir".to_owned(),
            "/sys/fs/cgroup/workloads/probe".to_owned(),
            "--isolate-namespaces".to_owned(),
            "true".to_owned(),
            "--bind-ro".to_owned(),
            "/var/lib/ibitus/ro:/data".to_owned(),
            "--".to_owned(),
            "/usr/libexec/ibitus/ibitus-cotis-probe".to_owned(),
        ])
        .unwrap();
        assert!(parsed.isolate_namespaces);
        assert_eq!(parsed.bind_mounts.len(), 1);
        assert!(parsed.bind_mounts[0].2);
        assert_eq!(parsed.command[0], "/usr/libexec/ibitus/ibitus-cotis-probe");

        assert!(parse_trampoline_args(&["--unknown".to_owned()]).is_err());
        assert!(parse_trampoline_args(&["--".to_owned()]).is_err());
        assert!(
            parse_trampoline_args(&[
                "--bind-rw".to_owned(),
                "rel:/dst".to_owned(),
                "--".to_owned(),
                "/bin/app".to_owned()
            ])
            .is_err()
        );

        assert!(run_trampoline_args(&["--bogus".to_owned()]).is_err());
        let missing_exec = run_trampoline_args(&[
            "--isolate-namespaces".to_owned(),
            "false".to_owned(),
            "--".to_owned(),
            "/definitely/missing/binary".to_owned(),
        ]);
        assert!(missing_exec.is_err());
        let dir = tempfile::tempdir().unwrap();
        let fake_cg = dir.path().join("cg");
        std::fs::create_dir_all(&fake_cg).unwrap();
        let cg_write_and_iso = run_trampoline_args(&[
            "--cgroup-dir".to_owned(),
            fake_cg.display().to_string(),
            "--isolate-namespaces".to_owned(),
            "true".to_owned(),
            "--bind-ro".to_owned(),
            "/var:/data".to_owned(),
            "--".to_owned(),
            "/definitely/missing/binary".to_owned(),
        ]);
        // Writes cgroup.procs cleanly; non-root unshare returns EPERM (Err).
        let procs_content = std::fs::read_to_string(fake_cg.join("cgroup.procs")).unwrap();
        assert!(!procs_content.is_empty());
        assert!(cg_write_and_iso.is_err());
    }
}
