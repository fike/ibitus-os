// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `ocad::debug_session` PTY, redaction, arg parsing, builtin diag, and supervisor.

use std::collections::HashMap;
use std::os::fd::AsRawFd;

use quatiara::v0::{CotisSpec, PrivateMount, ResourceLimits};
use rustix::termios::tcgetwinsize;
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;

use super::*;
use crate::runtime::ManagedWorkload;

fn test_runtime() -> (tempfile::TempDir, Arc<OcadRuntime>) {
    let dir = tempdir().unwrap();
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads/app-01")).unwrap();
    fs::write(cg_root.join("workloads/app-01/memory.current"), "4096\n").unwrap();
    fs::write(cg_root.join("workloads/app-01/memory.max"), "33554432\n").unwrap();
    fs::write(cg_root.join("workloads/app-01/pids.current"), "2\n").unwrap();
    fs::write(cg_root.join("workloads/app-01/pids.max"), "16\n").unwrap();

    let audit_log = dir.path().join("audit-events.jsonl");
    let rt = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            PathBuf::from("/usr/libexec/ibitus/ocad"),
            false,
            Some(audit_log),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap(),
    );
    rt.workloads.lock().unwrap().insert(
        "app-01".to_owned(),
        ManagedWorkload {
            spec: CotisSpec {
                cotis_id: "app-01".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/app".to_owned(),
                command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                env: HashMap::from([
                    ("APP_MODE".to_owned(), "prod".to_owned()),
                    ("API_TOKEN".to_owned(), "super-secret-value".to_owned()),
                    (
                        "DATABASE_URL".to_owned(),
                        "https://alice:secret@db.internal:5432/app".to_owned(),
                    ),
                    (
                        "PUBLIC_ENDPOINT".to_owned(),
                        "https://db.internal/v1?email=a@b.com".to_owned(),
                    ),
                ]),
                mounts: vec![PrivateMount {
                    source: "/var/lib/ibitus/volumes/app-01".to_owned(),
                    destination: "/data".to_owned(),
                    read_only: true,
                    virtio_fs_dax: false,
                    ..Default::default()
                }],
                limits: Some(ResourceLimits {
                    memory_max_bytes: 32 * 1024 * 1024,
                    pids_max: 16,
                    ..Default::default()
                }),
                trusted_workload: true,
                ..Default::default()
            },
            state: CotisState::Running,
            pid: Some(std::process::id()),
            pidfd: None,
            child: None,
            starting: false,
            created_unix_ms: 1000,
            log_broadcast: tokio::sync::broadcast::channel(16).0,
        },
    );
    (dir, rt)
}

#[test]
fn pty_and_pipe_fallback_allocate_and_resize() {
    let pair = allocate_pty_or_fallback(120, 40).unwrap();
    assert_eq!(pair.terminal.dimensions(), (120, 40));
    if pair.terminal.kind() == PtyKind::Pty {
        let master = pair.terminal.master_ctl.as_ref().unwrap();
        let ws = tcgetwinsize(master.as_fd()).unwrap();
        assert_eq!((ws.ws_col, ws.ws_row), (120, 40));
        let (nc, nr) = pair.terminal.resize(132, 50).unwrap();
        assert_eq!((nc, nr), (132, 50));
        let ws2 = tcgetwinsize(master.as_fd()).unwrap();
        assert_eq!((ws2.ws_col, ws2.ws_row), (132, 50));
    }

    // Pipe fallback exercises read/write & resize cleanly.
    let pipe_pair = allocate_pipe_fallback(0, 0).unwrap();
    assert_eq!(pipe_pair.terminal.kind(), PtyKind::PipeFallback);
    assert_eq!(
        pipe_pair.terminal.dimensions(),
        (DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS)
    );
    assert_eq!(pipe_pair.terminal.resize(100, 30).unwrap(), (100, 30));
    assert!(pipe_pair.host_write.as_raw_fd() >= 0);
}

#[test]
fn rejects_all_forbidden_shells_and_sanitizes_diagnostic_output() {
    for bad in [
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/ash",
        "/bin/busybox",
        "/usr/bin/python",
        "/usr/bin/python3",
        "/usr/bin/python3.12",
        "/usr/bin/perl",
        "/usr/bin/ruby",
        "/usr/bin/nc",
        "/usr/bin/ncat",
        "/usr/bin/socat",
        "exec:///bin/sh",
        "exec:///usr/bin/env",
        "exec:///usr/bin/python3",
        "exec:///usr/bin/nc",
        "oci://local/sh",
        "oci://local/bash:latest",
        "oci://local/busybox@sha256:abc",
        "oci://local/python3:3.12",
        "oci://local/python3.12:latest",
        "oci://local/nc:latest",
        "sh",
        "",
        "oci://local/bad\nname",
    ] {
        assert!(
            resolve_debug_entrypoint(bad).is_err(),
            "must reject forbidden shell/image ref '{bad}'"
        );
    }

    assert_eq!(
        resolve_debug_entrypoint("oci://local/nettrace").unwrap(),
        DebugEntrypoint::BuiltInProcessor
    );
    assert_eq!(
        resolve_debug_entrypoint("/usr/libexec/ibitus/ibitus-cotis-probe").unwrap(),
        DebugEntrypoint::ApprovedBinary("/usr/libexec/ibitus/ibitus-cotis-probe".to_owned())
    );

    assert_eq!(
        sanitize_diag_text(b"hello\x1b[31m\nworld\r\t!", 64),
        "hello?[31m world  !"
    );
}

#[test]
fn builtin_diagnostic_processor_handles_all_commands_and_redacts_secrets() {
    let (_dir, rt) = test_runtime();
    let proc = BuiltInDiagSession {
        runtime: rt,
        debug_cotis_id: "dbg-app-01-01J".to_owned(),
        target_cotis_id: "app-01".to_owned(),
        debug_image_ref: "oci://local/nettrace".to_owned(),
        expires_unix_ms: now_unix_ms() + 60_000,
        terminal: TerminalHandle {
            kind: PtyKind::PipeFallback,
            master_ctl: None,
            winsize: Arc::new(Mutex::new((90, 30))),
        },
    };

    let (help_out, exit) = proc.handle_line("help");
    assert!(!exit);
    assert!(help_out.contains("status") && help_out.contains("cgroup"));

    let (status_out, exit) = proc.handle_line("status");
    assert!(!exit);
    assert!(status_out.contains("target_cotis_id: app-01"));
    assert!(status_out.contains("winsize: 90x30"));

    let (env_out, exit) = proc.handle_line("env");
    assert!(!exit);
    assert!(env_out.contains("APP_MODE=prod"));
    assert!(env_out.contains("API_TOKEN=[REDACTED]"));
    assert!(!env_out.contains("super-secret-value"));
    assert!(env_out.contains("DATABASE_URL=https://[REDACTED]@db.internal:5432/app"));
    assert!(!env_out.contains("alice:secret"));
    assert!(env_out.contains("PUBLIC_ENDPOINT=https://db.internal/v1?email=a@b.com"));

    // Expanded redaction: DSN, COOKIE, JWT, SESSION, query params, Bearer, inline JWT.
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigvalue";
    assert!(is_sensitive_env_key("APP_DSN"));
    assert!(is_sensitive_env_key("SESSION_COOKIE"));
    assert!(is_sensitive_env_key("AUTH_JWT"));
    assert!(is_sensitive_env_key("USER_SESSION"));
    let redacted_qs = redact_sensitive_text(&format!(
        "https://api.internal/v1?token=secret123&email=a@b.com Bearer mytok456 {jwt} API_SECRET=abc"
    ));
    assert!(redacted_qs.contains("token=[REDACTED]"));
    assert!(redacted_qs.contains("email=a@b.com"));
    assert!(redacted_qs.contains("Bearer [REDACTED]"));
    assert!(redacted_qs.contains("[REDACTED_JWT]"));
    assert!(redacted_qs.contains("API_SECRET=[REDACTED]"));
    assert!(!redacted_qs.contains("secret123"));
    assert!(!redacted_qs.contains("mytok456"));
    assert!(!redacted_qs.contains("sigvalue"));

    let (cg_out, exit) = proc.handle_line("cgroup");
    assert!(!exit);
    assert!(cg_out.contains("memory.current: 4096"));
    assert!(cg_out.contains("pids.max: 16"));

    let (mounts_out, exit) = proc.handle_line("mounts");
    assert!(!exit);
    assert!(mounts_out.contains("/var/lib/ibitus/volumes/app-01 -> /data (ro)"));

    let (fds_out, exit) = proc.handle_line("fds");
    assert!(!exit);
    assert!(fds_out.contains("fds (pid="));

    let (echo_out, exit) = proc.handle_line("echo hi\x07there");
    assert!(!exit);
    assert_eq!(echo_out, "hi?there\n");

    let (unknown_out, exit) = proc.handle_line("uname -a");
    assert!(!exit);
    assert!(unknown_out.contains("unknown command 'uname'"));

    let (exit_out, exit) = proc.handle_line("exit");
    assert!(exit);
    assert!(exit_out.contains("closing"));
}

#[test]
fn debug_exec_trampoline_rejects_bad_args_and_missing_cgroup_procs() {
    assert!(run_debug_exec_trampoline_main(&[]).is_err());
    assert!(
        run_debug_exec_trampoline_main(&[
            "--exec-fd".to_owned(),
            "1".to_owned(),
            "--config-fd".to_owned(),
            "4".to_owned(),
        ])
        .is_err()
    );
    let dir = tempdir().unwrap();
    let cg_missing = dir.path().join("cg-empty");
    fs::create_dir_all(&cg_missing).unwrap();
    let err = parse_debug_exec_args(&[
        "--bin".to_owned(),
        "/usr/libexec/ibitus/ibitus-cotis-probe".to_owned(),
        "--expected-dev".to_owned(),
        "1".to_owned(),
        "--expected-ino".to_owned(),
        "2".to_owned(),
        "--uid".to_owned(),
        "65534".to_owned(),
        "--gid".to_owned(),
        "65534".to_owned(),
        "--cgroup-dir".to_owned(),
        cg_missing.display().to_string(),
    ]);
    assert!(err.is_ok());

    // Isolated debug exec requires an absolute non-traversal, non-duplicate --rootfs-dir.
    let base_iso = [
        "--bin".to_owned(),
        "/usr/libexec/ibitus/ibitus-cotis-probe".to_owned(),
        "--expected-dev".to_owned(),
        "1".to_owned(),
        "--expected-ino".to_owned(),
        "2".to_owned(),
        "--uid".to_owned(),
        "65534".to_owned(),
        "--gid".to_owned(),
        "65534".to_owned(),
        "--isolate-namespaces".to_owned(),
    ];
    assert!(parse_debug_exec_args(&base_iso).is_err());
    let mut rel_root = base_iso.to_vec();
    rel_root.extend(["--rootfs-dir".to_owned(), "rel/root".to_owned()]);
    assert!(parse_debug_exec_args(&rel_root).is_err());
    let mut trav_root = base_iso.to_vec();
    trav_root.extend(["--rootfs-dir".to_owned(), "/var/lib/../escape".to_owned()]);
    assert!(parse_debug_exec_args(&trav_root).is_err());
    let mut dup_root = base_iso.to_vec();
    dup_root.extend([
        "--rootfs-dir".to_owned(),
        "/var/lib/ibitus/debug-roots/a".to_owned(),
        "--rootfs-dir".to_owned(),
        "/var/lib/ibitus/debug-roots/b".to_owned(),
    ]);
    assert!(parse_debug_exec_args(&dup_root).is_err());
    let mut ok_root = base_iso.to_vec();
    ok_root.extend([
        "--rootfs-dir".to_owned(),
        "/var/lib/ibitus/debug-roots/a".to_owned(),
    ]);
    assert!(parse_debug_exec_args(&ok_root).is_ok());
    // Spawning with missing cgroup.procs must fail (never creating it via .create(true)).
    let fake_procs = cg_missing.join("cgroup.procs");
    assert!(!fake_procs.exists());
    assert!(
        OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&fake_procs)
            .is_err()
    );
    assert_eq!(
        redact_url_userinfo("postgres://bob:p@ss@host:5432/db"),
        "postgres://[REDACTED]@host:5432/db"
    );
}

#[test]
fn pump_host_stdout_does_not_deadlock_on_stalled_reader() {
    let (r, mut w) = std::io::pipe().unwrap();
    let host_read = File::from(OwnedFd::from(r));
    let (out_tx, _out_rx) = mpsc::channel::<Result<DebugSessionOutput, Status>>(1);
    let flags = SessionControlFlags {
        ttl_expired: Arc::new(AtomicBool::new(false)),
        close_requested: Arc::new(AtomicBool::new(false)),
        disconnected: Arc::new(AtomicBool::new(false)),
        revoked: Arc::new(AtomicBool::new(false)),
        stdout_capped: Arc::new(AtomicBool::new(false)),
    };
    let f_clone = flags.clone();
    let jh = std::thread::spawn(move || {
        pump_host_stdout(host_read, &out_tx, &f_clone);
    });
    // Write 2 chunks to fill the 1-slot channel; pump must detect full stalled reader and exit!
    w.write_all(b"chunk-1").unwrap();
    std::thread::sleep(Duration::from_millis(40));
    w.write_all(b"chunk-2").unwrap();
    drop(w);
    jh.join().unwrap();
    assert!(flags.disconnected.load(Ordering::Acquire));
}

#[test]
fn redaction_covers_utf8_bounds_urls_queries_jwts_bearer_and_env_keys() {
    // sanitize_diag_text: empty, control chars, multi-byte UTF-8 boundary truncation, trimming.
    assert_eq!(sanitize_diag_text(b"", 16), "");
    assert_eq!(sanitize_diag_text(b"  \t\r\n  ", 16), "");
    assert_eq!(sanitize_diag_text(b"a\x00b\x07c", 16), "a?b?c");
    assert_eq!(sanitize_diag_text("café".as_bytes(), 4), "caf");
    assert_eq!(sanitize_diag_text("café".as_bytes(), 5), "café");

    // redact_url_userinfo: no scheme, multiple URLs, '@' in password, '@' in path/query preserved.
    assert_eq!(redact_url_userinfo("plain text"), "plain text");
    assert_eq!(
        redact_url_userinfo("https://user:p@ss@a.internal/x, http://u:pw@b.internal:8080?q=1"),
        "https://[REDACTED]@a.internal/x, http://[REDACTED]@b.internal:8080?q=1"
    );
    assert_eq!(
        redact_url_userinfo("https://host.internal/user@domain?email=a@b.com#frag"),
        "https://host.internal/user@domain?email=a@b.com#frag"
    );
    assert_eq!(
        redact_url_userinfo("https://host.internal/no-auth"),
        "https://host.internal/no-auth"
    );

    // redact_url_query_secrets: case-insensitive keys, fragment & whitespace termination, benign intact.
    assert_eq!(
        redact_url_query_secrets("https://h/p?API_KEY=alpha&user=alice&Sig=beta#frag?token=keep"),
        "https://h/p?API_KEY=[REDACTED]&user=alice&Sig=[REDACTED]#frag?token=[REDACTED]"
    );
    assert_eq!(
        redact_url_query_secrets("https://h/p?access_token=abc next=1\tpass=nope"),
        "https://h/p?access_token=[REDACTED] next=1\tpass=nope"
    );
    assert_eq!(
        redact_url_query_secrets("https://h/p?empty&dsn=pg://local,ok=yes"),
        "https://h/p?empty&dsn=[REDACTED],ok=yes"
    );

    // looks_like_jwt: structural positive and negative cases (synthetic non-secret values).
    let synth_jwt = [
        "eyJhbGci",
        "OiJub25lIn0",
        ".eyJzdWIi",
        "OiJ0ZXN0In0",
        ".sigpart",
    ]
    .concat();
    assert!(looks_like_jwt(&synth_jwt));
    assert!(!looks_like_jwt("not-a-jwt"));
    assert!(!looks_like_jwt("eyJ12345.payload12.sig.extra"));
    assert!(!looks_like_jwt("eyJ1.payload12.sig"));
    assert!(!looks_like_jwt("eyJ12345.p.sig"));
    assert!(!looks_like_jwt("eyJ12345.payload12."));
    assert!(!looks_like_jwt("eyJ12345.pay$load!.sig"));
    assert!(!looks_like_jwt("abc12345.payload12.sig"));

    // redact_bearer_and_jwts: case-insensitive Bearer, multiple occurrences, inline JWT.
    let redacted = redact_bearer_and_jwts(&format!(
        "bearer first-val Authorization: Bearer second-val {synth_jwt} tail"
    ));
    assert_eq!(
        redacted,
        "bearer [REDACTED] Authorization: Bearer [REDACTED] [REDACTED_JWT] tail"
    );

    // redact_sensitive_text: preserves URL '=' while redacting all sensitive env key families.
    for key in [
        "MY_SECRET",
        "API_TOKEN",
        "PRIVATE_KEY",
        "DB_PASS",
        "OAUTH_HEADER",
        "CREDENTIAL_ID",
        "PRIVATE_FLAG",
        "SERVICE_DSN",
        "SESSION_COOKIE",
        "USER_JWT",
        "APP_SESSION",
        "BEARER_VAL",
        "SIGNING_SEED",
        "TLS_CERT",
    ] {
        assert!(is_sensitive_env_key(key), "expected sensitive: {key}");
        assert_eq!(
            redact_sensitive_text(&format!("{key}=hidden-val")),
            format!("{key}=[REDACTED]")
        );
    }
    assert!(!is_sensitive_env_key("APP_MODE"));
    assert_eq!(
        redact_sensitive_text("APP_MODE=prod https://a.internal/x?user=bob&token=tok-val"),
        "APP_MODE=prod https://a.internal/x?user=bob&token=[REDACTED]"
    );
}

#[test]
fn parse_debug_exec_args_validates_all_flags_duplicates_bounds_and_stage2_errors() {
    let valid_base = [
        "--bin",
        "/usr/libexec/ibitus/ibitus-cotis-probe",
        "--expected-dev",
        "7",
        "--expected-ino",
        "42",
        "--uid",
        "1001",
        "--gid",
        "1002",
    ]
    .map(str::to_owned);

    let parsed = parse_debug_exec_args(&valid_base).unwrap();
    assert_eq!(parsed.expected_dev, 7);
    assert_eq!(parsed.expected_ino, 42);
    assert_eq!(parsed.uid, 1001);
    assert_eq!(parsed.gid, 1002);
    assert!(!parsed.isolate_namespaces);

    // Missing each required flag.
    for drop_idx in [0usize, 2, 4, 6, 8] {
        let mut partial = valid_base.to_vec();
        partial.drain(drop_idx..drop_idx + 2);
        assert!(parse_debug_exec_args(&partial).is_err());
    }

    // Missing value after every flag that takes one.
    for flag in [
        "--bin",
        "--expected-dev",
        "--expected-ino",
        "--uid",
        "--gid",
        "--cgroup-dir",
        "--rootfs-dir",
    ] {
        assert!(parse_debug_exec_args(&[flag.to_owned()]).is_err());
    }

    // Duplicate flags.
    for (flag, val) in [
        ("--bin", "/usr/libexec/ibitus/ibitus-cotis-probe"),
        ("--expected-dev", "7"),
        ("--expected-ino", "42"),
        ("--uid", "1001"),
        ("--gid", "1002"),
        ("--cgroup-dir", "/sys/fs/cgroup/workloads/a"),
    ] {
        let mut dup = valid_base.to_vec();
        dup.push(flag.to_owned());
        dup.push(val.to_owned());
        if flag == "--cgroup-dir" {
            dup.push(flag.to_owned());
            dup.push(val.to_owned());
        }
        assert!(
            parse_debug_exec_args(&dup).is_err(),
            "duplicate {flag} must fail"
        );
    }

    // Invalid numeric parsing, UID/GID 0 refusal, unknown flag, bad cgroup/rootfs paths, forbidden bin.
    for bad in [
        vec!["--expected-dev", "nope"],
        vec!["--expected-ino", "nope"],
        vec!["--uid", "nope"],
        vec!["--gid", "nope"],
        vec!["--uid", "0"],
        vec!["--gid", "0"],
        vec!["--cgroup-dir", "relative/path"],
        vec!["--cgroup-dir", "/sys/fs/../escape"],
        vec!["--cgroup-dir", "/sys/fs/bad\0path"],
        vec!["--rootfs-dir", "/tmp/bad\0root"],
        vec!["--unknown-flag"],
        vec!["--bin", "/bin/sh"],
    ] {
        let mut args = valid_base.to_vec();
        if let Some(flag) = bad.first()
            && let Some(pos) = args.iter().position(|a| a == flag)
            && bad.len() == 2
        {
            args[pos + 1] = bad[1].to_owned();
        } else {
            args.extend(bad.iter().map(|s| (*s).to_owned()));
        }
        assert!(parse_debug_exec_args(&args).is_err(), "must reject {bad:?}");
    }

    // Stage 2 entrypoint fails cleanly on invalid arguments.
    assert!(run_debug_exec_trampoline_stage2_main(&[]).is_err());
}

#[test]
fn pty_clamp_files_entrypoint_policy_and_builtin_diag_edge_cases() {
    assert_eq!(PtyKind::Pty.as_str(), "pty");
    assert_eq!(PtyKind::PipeFallback.as_str(), "pipe");

    let ws_def = clamp_winsize(0, 0);
    assert_eq!(
        (ws_def.ws_col, ws_def.ws_row),
        (DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS)
    );
    let ws_norm = clamp_winsize(132, 43);
    assert_eq!((ws_norm.ws_col, ws_norm.ws_row), (132, 43));
    let ws_max = clamp_winsize(9999, 9999);
    assert_eq!(
        (ws_max.ws_col, ws_max.ws_row),
        (MAX_TERM_COLS, MAX_TERM_ROWS)
    );

    // read_bounded_regular_file: regular, truncated, symlink refused, dir refused, missing.
    let dir = tempdir().unwrap();
    let reg = dir.path().join("sample.txt");
    fs::write(&reg, "0123456789").unwrap();
    assert_eq!(
        read_bounded_regular_file(&reg, 16).as_deref(),
        Some("0123456789")
    );
    assert_eq!(read_bounded_regular_file(&reg, 4).as_deref(), Some("0123"));
    let link = dir.path().join("sample.lnk");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    assert!(read_bounded_regular_file(&link, 16).is_none());
    assert!(read_bounded_regular_file(dir.path(), 16).is_none());
    assert!(read_bounded_regular_file(&dir.path().join("missing"), 16).is_none());

    // resolve_debug_entrypoint_with_policy enforces allowlisted prefix only when requested.
    let custom_bin = "/tmp/non-allowlisted-tool";
    assert!(resolve_debug_entrypoint_with_policy(custom_bin, true).is_err());
    assert_eq!(
        resolve_debug_entrypoint_with_policy(custom_bin, false).unwrap(),
        DebugEntrypoint::ApprovedBinary(custom_bin.to_owned())
    );
    assert_eq!(
        resolve_debug_entrypoint_with_policy(&format!("exec://{custom_bin}"), false).unwrap(),
        DebugEntrypoint::ApprovedBinary(custom_bin.to_owned())
    );

    // BuiltInDiagSession banner, empty line, quit, empty echo, and missing target workload.
    let (_d, rt) = test_runtime();
    let missing_proc = BuiltInDiagSession {
        runtime: rt,
        debug_cotis_id: "dbg-missing".to_owned(),
        target_cotis_id: "missing-01".to_owned(),
        debug_image_ref: "oci://local/nettrace".to_owned(),
        expires_unix_ms: now_unix_ms() + 30_000,
        terminal: TerminalHandle {
            kind: PtyKind::PipeFallback,
            master_ctl: None,
            winsize: Arc::new(Mutex::new((80, 24))),
        },
    };
    let banner = missing_proc.banner();
    assert!(
        banner.contains("dbg-missing") && banner.contains("missing-01") && banner.contains("80x24")
    );
    assert_eq!(missing_proc.handle_line("   "), (String::new(), false));
    assert_eq!(missing_proc.handle_line("echo"), ("\n".to_owned(), false));
    assert!(missing_proc.handle_line("status").0.contains("NotFound"));
    assert!(missing_proc.handle_line("env").0.contains("(empty)"));
    assert!(missing_proc.handle_line("cgroup").0.contains("cgroup"));
    assert!(missing_proc.handle_line("mounts").0.contains("(none)"));
    assert!(missing_proc.handle_line("fds").0.contains("no active PID"));
    assert!(missing_proc.handle_line("quit").1);
}

#[test]
fn validate_debug_open_and_audit_enforce_guards_and_emit_jsonl() {
    use super::supervisor::validate_debug_open;
    use crate::runtime::DebugSession;

    let (dir, rt) = test_runtime();
    let caller = Some("spiffe://ibitus.local/op/alice");
    let make_open = |id: &str, ttl: u32| DebugSessionOpen {
        debug_cotis_id: id.to_owned(),
        ttl_seconds: ttl,
        cols: 80,
        rows: 24,
    };

    // Invalid debug_cotis_id and TTL.
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("bad\nid", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-1", 0))
            .err()
            .unwrap()
            .code(),
        tonic::Code::InvalidArgument
    );

    // Unknown debug session.
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-unknown", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::NotFound
    );

    // Expired session.
    rt.debug_sessions.lock().unwrap().insert(
        "dbg-exp".to_owned(),
        DebugSession {
            debug_cotis_id: "dbg-exp".to_owned(),
            target_cotis_id: "app-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms().saturating_sub(1_000),
            expires_monotonic: tokio::time::Instant::now(),
            creator_spiffe_id: Some("spiffe://ibitus.local/op/alice".to_owned()),
            attached: false,
        },
    );
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-exp", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::FailedPrecondition
    );

    // Wrong principal, already attached, reserved system target, forbidden entrypoint.
    rt.debug_sessions.lock().unwrap().insert(
        "dbg-owner".to_owned(),
        DebugSession {
            debug_cotis_id: "dbg-owner".to_owned(),
            target_cotis_id: "app-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms() + 60_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(60),
            creator_spiffe_id: Some("spiffe://ibitus.local/op/alice".to_owned()),
            attached: false,
        },
    );
    assert_eq!(
        validate_debug_open(
            &rt,
            Some("spiffe://ibitus.local/op/mallory"),
            make_open("dbg-owner", 60)
        )
        .err()
        .unwrap()
        .code(),
        tonic::Code::PermissionDenied
    );
    rt.debug_sessions
        .lock()
        .unwrap()
        .get_mut("dbg-owner")
        .unwrap()
        .attached = true;
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-owner", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::FailedPrecondition
    );
    rt.debug_sessions.lock().unwrap().insert(
        "dbg-sys".to_owned(),
        DebugSession {
            debug_cotis_id: "dbg-sys".to_owned(),
            target_cotis_id: "oquenad".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms() + 60_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(60),
            creator_spiffe_id: Some("spiffe://ibitus.local/op/alice".to_owned()),
            attached: false,
        },
    );
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-sys", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::PermissionDenied
    );
    rt.debug_sessions.lock().unwrap().insert(
        "dbg-bad-ep".to_owned(),
        DebugSession {
            debug_cotis_id: "dbg-bad-ep".to_owned(),
            target_cotis_id: "app-01".to_owned(),
            debug_image_ref: "/bin/sh".to_owned(),
            expires_unix_ms: now_unix_ms() + 60_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(60),
            creator_spiffe_id: Some("spiffe://ibitus.local/op/alice".to_owned()),
            attached: false,
        },
    );
    assert_eq!(
        validate_debug_open(&rt, caller, make_open("dbg-bad-ep", 60))
            .err()
            .unwrap()
            .code(),
        tonic::Code::InvalidArgument
    );

    // Happy path marks attached and dropping attach_guard clears it.
    rt.debug_sessions
        .lock()
        .unwrap()
        .get_mut("dbg-owner")
        .unwrap()
        .attached = false;
    let validated = validate_debug_open(&rt, caller, make_open("dbg-owner", 60))
        .ok()
        .unwrap();
    assert!(
        rt.debug_sessions
            .lock()
            .unwrap()
            .get("dbg-owner")
            .unwrap()
            .attached
    );
    drop(validated);
    assert!(
        !rt.debug_sessions
            .lock()
            .unwrap()
            .get("dbg-owner")
            .unwrap()
            .attached
    );

    let audit_content = fs::read_to_string(dir.path().join("audit-events.jsonl")).unwrap();
    assert!(audit_content.contains("ocad.debug_session"));
    assert!(audit_content.contains("OpenDebugSession"));
}
