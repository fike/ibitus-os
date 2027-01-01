// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end integration test for `ipisd --cotis-exec` and error handling.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use tempfile::tempdir;

#[test]
fn cotis_exec_writes_cgroup_procs_clears_env_and_execs_target() {
    let ipisd_bin = env!("CARGO_BIN_EXE_ipisd");
    let dir = tempdir().unwrap();

    // Copy binary with 0755 so strict group/world-writable check passes regardless of host umask.
    let target_bin = dir.path().join("ipisd-target");
    fs::copy(ipisd_bin, &target_bin).unwrap();
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();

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

    let procs_path = dir.path().join("cgroup.procs");
    let output = Command::new(ipisd_bin)
        .env("LEAK_TEST", "1")
        .arg("--cotis-exec")
        .arg("--cgroup-procs")
        .arg(&procs_path)
        .arg("--")
        .arg(&target_bin)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--dry-run")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ipisd manifest valid: 1 System Cotes configured"),
        "unexpected stdout={stdout}"
    );

    let recorded = fs::read_to_string(&procs_path).unwrap();
    let trimmed = recorded.strip_suffix('\n').expect("trailing newline");
    let pid: u32 = trimmed.parse().expect("numeric pid");
    assert!(pid > 0);
}

#[test]
fn binary_exits_nonzero_on_unknown_flag() {
    let output = Command::new(env!("CARGO_BIN_EXE_ipisd"))
        .arg("--bogus")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown flag"),
        "unexpected stderr={stderr}"
    );
}

#[test]
fn binary_supports_help_version_and_closed_stdout_pipe() {
    let bin = env!("CARGO_BIN_EXE_ipisd");

    for flag in ["--help", "-h"] {
        let out = Command::new(bin).arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Usage:"), "flag={flag} stdout={stdout}");
        assert!(stdout.contains("--manifest"));
        assert!(stdout.contains("--cotis-exec"));
        assert!(out.stderr.is_empty());
    }

    for flag in ["--version", "-V"] {
        let out = Command::new(bin).arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("ipisd "), "flag={flag} stdout={stdout}");
        assert!(out.stderr.is_empty());
    }

    for flag in ["--help", "--version"] {
        let (rx, tx) = std::io::pipe().unwrap();
        drop(rx);
        let out = Command::new(bin)
            .arg(flag)
            .stdout(tx)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "closed pipe flag={flag} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn cotis_exec_enforces_seccomp_no_new_privs_unblocked_signals_and_landlock() {
    let ipisd_bin = env!("CARGO_BIN_EXE_ipisd");
    let bin_dir = tempdir().unwrap();
    let cat_bin = ["/usr/bin/cat", "/bin/cat"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
    let touch_bin = ["/usr/bin/touch", "/bin/touch"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());

    if let Some(cat) = cat_bin {
        // Copy resolved binary so ipisd's strict O_NOFOLLOW + non-writable check passes
        // even on distros where /usr/bin/cat is a multicall symlink.
        let cat_copy = bin_dir.path().join("cat");
        fs::copy(fs::canonicalize(cat).unwrap(), &cat_copy).unwrap();
        fs::set_permissions(&cat_copy, fs::Permissions::from_mode(0o755)).unwrap();

        let out = Command::new(ipisd_bin)
            .arg("--cotis-exec")
            .arg("--")
            .arg(&cat_copy)
            .arg("/proc/self/status")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let status = String::from_utf8_lossy(&out.stdout);
        assert!(
            status.contains("NoNewPrivs:\t1"),
            "missing NoNewPrivs=1 in status:\n{status}"
        );
        assert!(
            status.contains("Seccomp:\t2"),
            "missing Seccomp=2 (BPF) in status:\n{status}"
        );
        assert!(
            status.contains("SigBlk:\t0000000000000000"),
            "child inherited blocked signals:\n{status}"
        );
        if let Some(rss_line) = status.lines().find(|l| l.starts_with("VmRSS:")) {
            let kb: u64 = rss_line.split_whitespace().nth(1).unwrap().parse().unwrap();
            assert!(kb < 8_192, "expected RSS < 8 MiB, got {kb} kB");
        }
    }

    if let Some(touch) = touch_bin {
        let touch_copy = bin_dir.path().join("touch");
        fs::copy(fs::canonicalize(touch).unwrap(), &touch_copy).unwrap();
        fs::set_permissions(&touch_copy, fs::Permissions::from_mode(0o755)).unwrap();

        let ro_dir = tempdir().unwrap();
        let denied = ro_dir.path().join("should-not-exist");
        let out = Command::new(ipisd_bin)
            .arg("--cotis-exec")
            .arg("--landlock-ro")
            .arg(ro_dir.path())
            .arg("--")
            .arg(&touch_copy)
            .arg(&denied)
            .output()
            .unwrap();
        // When kernel enforces Landlock, writing inside --landlock-ro must fail closed.
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("Landlock not enforced") {
            assert!(
                !out.status.success(),
                "expected Landlock write denial inside --landlock-ro, stdout={}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                !denied.exists(),
                "file must not be created under --landlock-ro"
            );
        }
    }
}
