// SPDX-License-Identifier: Apache-2.0
//! End-to-end UDS integration tests for `ocad` interactive `OpenDebugSession`.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use ibitus_cotis_rt::now_unix_ms;
use ocad::debug_session::{DEBUG_SESSION_AUDIT_HOOK, DEBUG_TTL_EXIT_CODE};
use ocad::runtime::{DebugSession, OcadRuntime};
use ocad::server::serve_uds_with_shutdown;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, AttachDebugCotisRequest, CotisSpec, CotisTier, DebugSessionInput,
    DebugSessionOpen, DebugSessionResize, ResourceLimits, StartCotisRequest, StopCotisRequest,
    debug_session_input, debug_session_output,
};
use tecus::{JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::Endpoint;
use tower::service_fn;

async fn connect_uds(path: PathBuf) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    Endpoint::from_shared("http://localhost")?
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(&path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
}

fn open_frame(id: &str, ttl_seconds: u32, cols: u32, rows: u32) -> DebugSessionInput {
    DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(DebugSessionOpen {
            debug_cotis_id: id.to_owned(),
            ttl_seconds,
            cols,
            rows,
        })),
    }
}

fn stdin_frame(data: &[u8]) -> DebugSessionInput {
    DebugSessionInput {
        frame: Some(debug_session_input::Frame::Stdin(data.to_vec())),
    }
}

fn resize_frame(cols: u32, rows: u32) -> DebugSessionInput {
    DebugSessionInput {
        frame: Some(debug_session_input::Frame::Resize(DebugSessionResize {
            cols,
            rows,
        })),
    }
}

fn close_frame() -> DebugSessionInput {
    DebugSessionInput {
        frame: Some(debug_session_input::Frame::Close(true)),
    }
}

#[tokio::test]
async fn open_debug_session_interactive_commands_resize_audit_and_security_guards() {
    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));

    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let wal = dir.path().join("tecus/ocad.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let audit_log = dir.path().join("audit-events.jsonl");

    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            Some(audit_log.clone()),
            SagaRunner::new(store),
        )
        .unwrap(),
    );

    let uds = dir.path().join("ocad-dbg.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime.clone(), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds.clone()).await.unwrap());

    // Allocate and start a Tier 1 workload Cotis to debug.
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "app-dbg-01".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/probe".to_owned(),
                command: vec![probe_bin.display().to_string()],
                trusted_workload: true,
                limits: Some(ResourceLimits {
                    memory_max_bytes: 32 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: 16,
                    io_weight: 100,
                }),
                env: HashMap::from([
                    ("APP_ENV".to_owned(), "staging".to_owned()),
                    ("API_SECRET".to_owned(), "do-not-leak".to_owned()),
                    (
                        "DATABASE_URL".to_owned(),
                        "https://alice:secret@db.internal:5432/app".to_owned(),
                    ),
                ]),
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client
        .start_cotis(StartCotisRequest {
            cotis_id: "app-dbg-01".to_owned(),
        })
        .await
        .unwrap();

    // 1. Reject missing or non-Open first frame.
    let err_empty = client
        .open_debug_session(tokio_stream::empty::<DebugSessionInput>())
        .await
        .unwrap_err();
    assert_eq!(err_empty.code(), Code::InvalidArgument);

    let err_non_open = client
        .open_debug_session(tokio_stream::iter(vec![stdin_frame(b"help\n")]))
        .await
        .unwrap_err();
    assert_eq!(err_non_open.code(), Code::InvalidArgument);

    // 2. Reject unknown debug_cotis_id and invalid TTL bounds.
    let err_unknown = client
        .open_debug_session(tokio_stream::iter(vec![open_frame(
            "dbg-app-dbg-01-01J00000000000000000000000",
            30,
            80,
            24,
        )]))
        .await
        .unwrap_err();
    assert_eq!(err_unknown.code(), Code::NotFound);

    let attached = client
        .attach_debug_cotis(AttachDebugCotisRequest {
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            ttl_seconds: 120,
            ebpf_profiles: vec![],
        })
        .await
        .unwrap()
        .into_inner();

    for bad_ttl in [0, 901] {
        let err_ttl = client
            .open_debug_session(tokio_stream::iter(vec![open_frame(
                &attached.debug_cotis_id,
                bad_ttl,
                80,
                24,
            )]))
            .await
            .unwrap_err();
        assert_eq!(err_ttl.code(), Code::InvalidArgument);
    }

    // 3. Reject expired debug_cotis_id.
    let expired_id = "dbg-app-dbg-01-01J00000000000000000000001".to_owned();
    runtime.debug_sessions.lock().unwrap().insert(
        expired_id.clone(),
        DebugSession {
            debug_cotis_id: expired_id.clone(),
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms().saturating_sub(5000),
            expires_monotonic: tokio::time::Instant::now(),
            creator_spiffe_id: None,
            attached: false,
        },
    );
    let err_expired = client
        .open_debug_session(tokio_stream::iter(vec![open_frame(
            &expired_id,
            30,
            80,
            24,
        )]))
        .await
        .unwrap_err();
    assert_eq!(err_expired.code(), Code::FailedPrecondition);

    // 4. Reject shell and interpreter image refs (zero-shell/zero-interpreter guardrail).
    for bad_image in [
        "/bin/sh",
        "oci://local/bash",
        "/usr/bin/python3",
        "oci://local/python3",
        "/usr/bin/nc",
        "oci://local/nc",
    ] {
        let bad_id = format!("dbg-shell-{}", bad_image.len());
        runtime.debug_sessions.lock().unwrap().insert(
            bad_id.clone(),
            DebugSession {
                debug_cotis_id: bad_id.clone(),
                target_cotis_id: "app-dbg-01".to_owned(),
                debug_image_ref: bad_image.to_owned(),
                expires_unix_ms: now_unix_ms() + 60_000,
                expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(60),
                creator_spiffe_id: None,
                attached: false,
            },
        );
        let err_shell = client
            .open_debug_session(tokio_stream::iter(vec![open_frame(&bad_id, 30, 80, 24)]))
            .await
            .unwrap_err();
        assert_eq!(err_shell.code(), Code::InvalidArgument);
    }

    // 5. Happy path: interactive help/status/env/cgroup/mounts/fds/resize/exit.
    let (in_tx, in_rx) = mpsc::channel::<DebugSessionInput>(32);
    in_tx
        .send(open_frame(&attached.debug_cotis_id, 60, 100, 32))
        .await
        .unwrap();

    let mut out_stream = client
        .open_debug_session(ReceiverStream::new(in_rx))
        .await
        .unwrap()
        .into_inner();

    let first = out_stream.message().await.unwrap().unwrap();
    let audit_event_id = match first.frame {
        Some(debug_session_output::Frame::AuditEventId(id)) => id,
        other => panic!("expected AuditEventId first frame, got {other:?}"),
    };
    assert!(audit_event_id.starts_with("dbg-evt-"));

    in_tx.send(stdin_frame(b"help\n")).await.unwrap();
    in_tx.send(stdin_frame(b"status\n")).await.unwrap();
    in_tx.send(stdin_frame(b"env\n")).await.unwrap();
    in_tx.send(stdin_frame(b"cgroup\n")).await.unwrap();
    in_tx.send(stdin_frame(b"mounts\n")).await.unwrap();
    in_tx.send(stdin_frame(b"fds\n")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    in_tx.send(resize_frame(132, 48)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    in_tx.send(stdin_frame(b"status\n")).await.unwrap();
    in_tx.send(stdin_frame(b"exit\n")).await.unwrap();

    let mut stdout_all = Vec::new();
    let mut exit_code: Option<i32> = None;
    while let Some(msg) = out_stream.message().await.unwrap() {
        match msg.frame {
            Some(debug_session_output::Frame::Stdout(chunk)) => {
                stdout_all.extend_from_slice(&chunk)
            }
            Some(debug_session_output::Frame::ExitCode(code)) => {
                exit_code = Some(code);
            }
            Some(debug_session_output::Frame::Stderr(chunk)) => {
                panic!("unexpected stderr: {}", String::from_utf8_lossy(&chunk));
            }
            Some(debug_session_output::Frame::AuditEventId(_)) | None => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    let out_text = String::from_utf8_lossy(&stdout_all);
    assert!(out_text.contains("available commands: help, status"));
    assert!(out_text.contains("winsize: 100x32"));
    assert!(out_text.contains("winsize: 132x48"));
    assert!(out_text.contains("APP_ENV=staging"));
    assert!(out_text.contains("API_SECRET=[REDACTED]"));
    assert!(!out_text.contains("do-not-leak"));
    assert!(out_text.contains("DATABASE_URL=https://[REDACTED]@db.internal:5432/app"));
    assert!(!out_text.contains("alice:secret"));
    assert!(out_text.contains("memory.max: 33554432"));
    assert!(out_text.contains("fds (pid="));
    assert!(out_text.contains("closing debug session"));

    // Verify audit JSONL records open, stdin, resize, and close with hook="ocad.debug_session".
    let audit_content = fs::read_to_string(&audit_log).unwrap();
    let records: Vec<serde_json::Value> = audit_content
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(records.iter().any(|r| {
        r["hook"] == DEBUG_SESSION_AUDIT_HOOK
            && r["action"] == "OpenDebugSession"
            && r["allowed"] == true
            && r["detail"].as_str().unwrap_or("").contains(&audit_event_id)
    }));
    assert!(records.iter().any(|r| {
        r["hook"] == DEBUG_SESSION_AUDIT_HOOK
            && r["action"] == "DebugSessionStdin"
            && r["detail"].as_str().unwrap_or("").contains("status")
    }));
    assert!(records.iter().any(|r| {
        r["hook"] == DEBUG_SESSION_AUDIT_HOOK
            && r["action"] == "DebugSessionResize"
            && r["detail"]
                .as_str()
                .unwrap_or("")
                .contains("cols=132 rows=48")
    }));
    assert!(records.iter().any(|r| {
        r["hook"] == DEBUG_SESSION_AUDIT_HOOK
            && r["action"] == "DebugSessionClose"
            && r["detail"].as_str().unwrap_or("").contains("exit_code=0")
    }));

    // 6. Enforce effective_ttl = min(open.ttl, remaining_ttl, 900) deadline.
    let short_id = "dbg-app-dbg-01-01J00000000000000000000002".to_owned();
    runtime.debug_sessions.lock().unwrap().insert(
        short_id.clone(),
        DebugSession {
            debug_cotis_id: short_id.clone(),
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms() + 300,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_millis(300),
            creator_spiffe_id: None,
            attached: false,
        },
    );
    let (_ttl_in_tx, ttl_in_rx) = mpsc::channel::<DebugSessionInput>(4);
    _ttl_in_tx
        .send(open_frame(&short_id, 900, 80, 24))
        .await
        .unwrap();
    let mut ttl_stream = client
        .open_debug_session(ReceiverStream::new(ttl_in_rx))
        .await
        .unwrap()
        .into_inner();
    let mut ttl_exit: Option<i32> = None;
    let mut saw_ttl_stderr = false;
    let deadline_wait = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(msg) = ttl_stream.message().await.unwrap() {
            match msg.frame {
                Some(debug_session_output::Frame::Stderr(b)) => {
                    if String::from_utf8_lossy(&b).contains("TTL expired") {
                        saw_ttl_stderr = true;
                    }
                }
                Some(debug_session_output::Frame::ExitCode(c)) => {
                    ttl_exit = Some(c);
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(deadline_wait.is_ok(), "TTL session must exit promptly");
    assert!(saw_ttl_stderr);
    assert_eq!(ttl_exit, Some(DEBUG_TTL_EXIT_CODE));

    // 7. Approved non-shell binary runs under debug trampoline (NoNewPrivs=1, Seccomp=2,
    //    fail-closed cgroup attachment), Close(true) reaps cleanly, and stdin half-close does not spin.
    let bin_dbg_id = "dbg-app-dbg-01-01J00000000000000000000003".to_owned();
    runtime.debug_sessions.lock().unwrap().insert(
        bin_dbg_id.clone(),
        DebugSession {
            debug_cotis_id: bin_dbg_id.clone(),
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: probe_bin.display().to_string(),
            expires_unix_ms: now_unix_ms() + 30_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(30),
            creator_spiffe_id: None,
            attached: false,
        },
    );
    let (bin_tx, bin_rx) = mpsc::channel::<DebugSessionInput>(8);
    bin_tx
        .send(open_frame(&bin_dbg_id, 30, 80, 24))
        .await
        .unwrap();
    let mut bin_stream = client
        .open_debug_session(ReceiverStream::new(bin_rx))
        .await
        .unwrap()
        .into_inner();
    let mut probe_stdout = String::new();
    let mut bin_exit: Option<i32> = None;
    let mut sent_close = false;
    while let Some(msg) = bin_stream.message().await.unwrap() {
        match msg.frame {
            Some(debug_session_output::Frame::Stdout(b)) => {
                probe_stdout.push_str(&String::from_utf8_lossy(&b));
                if probe_stdout.contains("ready") && !sent_close {
                    sent_close = true;
                    let _ = bin_tx.send(close_frame()).await;
                }
            }
            Some(debug_session_output::Frame::ExitCode(c)) => {
                bin_exit = Some(c);
            }
            Some(debug_session_output::Frame::Stderr(b)) => {
                panic!(
                    "unexpected approved binary stderr: {}",
                    String::from_utf8_lossy(&b)
                );
            }
            _ => {}
        }
    }
    assert!(
        probe_stdout.contains("ibitus-cotis-probe:")
            && probe_stdout.contains("no_new_privs=1")
            && probe_stdout.contains("seccomp=2")
            && probe_stdout.contains("cap_eff=0000000000000000")
            && probe_stdout.contains("unshare_blocked=true"),
        "approved binary must inherit Tier 1 hardening: {probe_stdout}"
    );
    assert_eq!(bin_exit, Some(0));

    // Confirm fail-closed cgroup attachment recorded child PID into target workload cgroup.procs.
    let cgroup_procs =
        fs::read_to_string(cg_root.join("workloads/app-dbg-01/cgroup.procs")).unwrap();
    let pid_token = probe_stdout
        .split("pid=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap();
    assert!(
        cgroup_procs.lines().any(|l| l.trim() == pid_token),
        "expected child pid {pid_token} in cgroup.procs: {cgroup_procs}"
    );

    // Confirm half-closing stdin on ApprovedBinary waits cleanly until TTL without spinning or premature exit.
    let half_close_id = "dbg-app-dbg-01-01J00000000000000000000005".to_owned();
    runtime.debug_sessions.lock().unwrap().insert(
        half_close_id.clone(),
        DebugSession {
            debug_cotis_id: half_close_id.clone(),
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: probe_bin.display().to_string(),
            expires_unix_ms: now_unix_ms() + 350,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_millis(350),
            creator_spiffe_id: None,
            attached: false,
        },
    );
    let mut half_close_stream = client
        .open_debug_session(tokio_stream::iter(vec![open_frame(
            &half_close_id,
            60,
            80,
            24,
        )]))
        .await
        .unwrap()
        .into_inner();
    let mut half_close_exit: Option<i32> = None;
    let mut half_close_stdout = String::new();
    let hc_wait = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(msg) = half_close_stream.message().await.unwrap() {
            match msg.frame {
                Some(debug_session_output::Frame::Stdout(b)) => {
                    half_close_stdout.push_str(&String::from_utf8_lossy(&b));
                }
                Some(debug_session_output::Frame::ExitCode(c)) => {
                    half_close_exit = Some(c);
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(
        hc_wait.is_ok(),
        "half-closed ApprovedBinary must respect TTL"
    );
    assert!(half_close_stdout.contains("no_new_privs=1"));
    assert_eq!(half_close_exit, Some(DEBUG_TTL_EXIT_CODE));

    // 8. Client disconnect/drop triggers clean cleanup and audit close entry.
    let drop_id = "dbg-app-dbg-01-01J00000000000000000000004".to_owned();
    runtime.debug_sessions.lock().unwrap().insert(
        drop_id.clone(),
        DebugSession {
            debug_cotis_id: drop_id.clone(),
            target_cotis_id: "app-dbg-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            expires_unix_ms: now_unix_ms() + 30_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(30),
            creator_spiffe_id: None,
            attached: false,
        },
    );
    let mut disconnect_client = CotisServiceClient::new(connect_uds(uds).await.unwrap());
    let (drop_tx, drop_rx) = mpsc::channel::<DebugSessionInput>(4);
    drop_tx
        .send(open_frame(&drop_id, 30, 80, 24))
        .await
        .unwrap();
    let drop_stream = disconnect_client
        .open_debug_session(ReceiverStream::new(drop_rx))
        .await
        .unwrap()
        .into_inner();
    drop(drop_stream);
    drop(drop_tx);
    drop(disconnect_client);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let audit_after_drop = fs::read_to_string(&audit_log).unwrap();
    assert!(
        audit_after_drop.contains("DebugSessionClose")
            && (audit_after_drop.contains("disconnected=true")
                || audit_after_drop.contains(&drop_id)),
        "expected cleanup audit entry for disconnected session: {audit_after_drop}"
    );

    client
        .stop_cotis(StopCotisRequest {
            cotis_id: "app-dbg-01".to_owned(),
            grace_seconds: 1,
        })
        .await
        .unwrap();
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn debug_session_enforces_creator_spiffe_single_attach_revocation_and_stdin_redaction() {
    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));
    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let wal = dir.path().join("tecus/ocad.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let audit_log = dir.path().join("audit-events.jsonl");

    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            Some(audit_log.clone()),
            SagaRunner::new(store),
        )
        .unwrap(),
    );

    let uds = dir.path().join("ocad-dbg-sec.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime.clone(), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await.unwrap());

    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "app-sec-01".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/probe".to_owned(),
                command: vec![probe_bin.display().to_string()],
                trusted_workload: true,
                limits: Some(ResourceLimits {
                    memory_max_bytes: 32 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: 16,
                    io_weight: 100,
                }),
                ..Default::default()
            }),
        })
        .await
        .unwrap();

    // Attach as alice.
    let mut attach_req = tonic::Request::new(AttachDebugCotisRequest {
        target_cotis_id: "app-sec-01".to_owned(),
        debug_image_ref: "oci://local/nettrace".to_owned(),
        ttl_seconds: 60,
        ebpf_profiles: vec![],
    });
    attach_req.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/alice"
            .parse()
            .unwrap(),
    );
    let attached = client
        .attach_debug_cotis(attach_req)
        .await
        .unwrap()
        .into_inner();

    // Bob attempting to hijack alice's session must fail PermissionDenied.
    let mut hijack_req = tonic::Request::new(tokio_stream::iter(vec![open_frame(
        &attached.debug_cotis_id,
        30,
        80,
        24,
    )]));
    hijack_req.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/bob"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        client
            .open_debug_session(hijack_req)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Alice attaches cleanly.
    let (tx1, rx1) = mpsc::channel::<DebugSessionInput>(128);
    tx1.send(open_frame(&attached.debug_cotis_id, 60, 80, 24))
        .await
        .unwrap();
    let mut open1 = tonic::Request::new(ReceiverStream::new(rx1));
    open1.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/alice"
            .parse()
            .unwrap(),
    );
    let mut stream1 = client.open_debug_session(open1).await.unwrap().into_inner();
    let first = stream1.message().await.unwrap().unwrap();
    assert!(matches!(
        first.frame,
        Some(debug_session_output::Frame::AuditEventId(_))
    ));

    // Second concurrent attach by alice must fail FailedPrecondition (single-attach guard).
    let mut open2 = tonic::Request::new(tokio_stream::iter(vec![open_frame(
        &attached.debug_cotis_id,
        30,
        80,
        24,
    )]));
    open2.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/alice"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        client.open_debug_session(open2).await.unwrap_err().code(),
        Code::FailedPrecondition
    );

    // Send secret stdin + > 64 frames to verify redaction and rate limiting.
    tx1.send(stdin_frame(b"echo API_SECRET=topsecret999\n"))
        .await
        .unwrap();
    for i in 0..70 {
        tx1.send(stdin_frame(format!("echo line-{i}\n").as_bytes()))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Revoking target Cotis (as FreeCotis does) terminates the live stream promptly.
    client
        .free_cotis(quatiara::v0::FreeCotisRequest {
            cotis_id: "app-sec-01".to_owned(),
        })
        .await
        .unwrap();
    let mut saw_revoked = false;
    let wait_rev = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(msg) = stream1.message().await.unwrap() {
            if let Some(debug_session_output::Frame::Stderr(b)) = msg.frame
                && String::from_utf8_lossy(&b).contains("revoked")
            {
                saw_revoked = true;
            }
        }
    })
    .await;
    assert!(wait_rev.is_ok(), "FreeCotis must terminate active stream");
    assert!(saw_revoked);

    let audit_text = fs::read_to_string(&audit_log).unwrap();
    assert!(audit_text.contains("caller=spiffe://ibitus.internal/role/debugger/alice"));
    assert!(!audit_text.contains("topsecret999"));
    assert!(audit_text.contains("stdin_audit_rate_limited=true"));

    // #97.3: attach_debug_cotis rejects forbidden shell entrypoint BEFORE creating session.
    let mut bad_attach_req = tonic::Request::new(AttachDebugCotisRequest {
        target_cotis_id: "app-sec-01".to_owned(),
        debug_image_ref: "/bin/sh".to_owned(),
        ttl_seconds: 60,
        ebpf_profiles: vec![],
    });
    bad_attach_req.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/alice"
            .parse()
            .unwrap(),
    );
    let bad_attach = client.attach_debug_cotis(bad_attach_req).await.unwrap_err();
    assert_eq!(bad_attach.code(), Code::InvalidArgument);
    assert!(runtime.debug_sessions.lock().unwrap().is_empty());

    // #97.3: OpenDebugSession spawn failure logs allowed=false and NEVER allowed=true.
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    runtime.debug_sessions.lock().unwrap().insert(
        "dbg-missing-bin".to_owned(),
        ocad::runtime::DebugSession {
            debug_cotis_id: "dbg-missing-bin".to_owned(),
            target_cotis_id: "app-sec-01".to_owned(),
            debug_image_ref: "exec:///nonexistent/ocad-diag-missing".to_owned(),
            expires_unix_ms: now_ms + 60_000,
            expires_monotonic: tokio::time::Instant::now() + Duration::from_secs(60),
            creator_spiffe_id: Some("spiffe://ibitus.internal/role/debugger/alice".to_owned()),
            attached: false,
        },
    );
    let mut fail_open = tonic::Request::new(tokio_stream::iter(vec![open_frame(
        "dbg-missing-bin",
        60,
        80,
        24,
    )]));
    fail_open.metadata_mut().insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/debugger/alice"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        client
            .open_debug_session(fail_open)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let audit_after = fs::read_to_string(&audit_log).unwrap();
    assert!(
        audit_after
            .lines()
            .any(|l| l.contains("AttachDebugCotis") && l.contains("\"allowed\":false"))
    );
    assert!(
        audit_after
            .lines()
            .any(|l| l.contains("OpenDebugSession") && l.contains("\"allowed\":false"))
    );
    assert!(
        !audit_after
            .lines()
            .any(|l| l.contains("dbg-missing-bin") && l.contains("\"allowed\":true"))
    );

    handle.shutdown().await.unwrap();
}
