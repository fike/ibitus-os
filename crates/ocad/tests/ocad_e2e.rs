// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration test for `ocad` (`CotisService` + real trampoline child process).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use ocad::runtime::{OcadRuntime, workload_log_path};
use ocad::server::serve_uds_with_shutdown;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, AttachDebugCotisRequest, CotisSpec, CotisState, CotisTier, DiskCacheMode,
    FreeCotisRequest, FreezeCotisRequest, GetCotisRequest, HotplugResourcesRequest,
    ListCotesRequest, PrivateMount, ResourceLimits, RestoreCotisRequest, SnapshotCotisRequest,
    SpiffeId, StartCotisRequest, StopCotisRequest, ThawCotisRequest,
};
use tecus::{JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::Code;
use tonic::transport::Endpoint;
use tower::service_fn;

async fn connect_uds(path: PathBuf) -> tonic::transport::Channel {
    Endpoint::from_shared("http://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(&path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .unwrap()
}

#[tokio::test]
async fn tier1_cotis_lifecycle_and_security_guards_work_over_uds() {
    use std::os::unix::fs::PermissionsExt;

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));

    let dir = tempdir().unwrap();
    // Copy probe with 0755 so strict group/world-writable check passes regardless of host umask.
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let wal = dir.path().join("tecus/ocad.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let audit_log = dir.path().join("audit.jsonl");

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

    let uds = dir.path().join("ocad.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime.clone(), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await);

    // Reject untrusted Tier 1 OCI & ADR-0006 dirty-disk restore & shell binary.
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(CotisSpec {
                    cotis_id: "untrusted-app".to_owned(),
                    tier: CotisTier::Oci as i32,
                    image_ref: "oci://local/bad".to_owned(),
                    command: vec![probe_bin.display().to_string()],
                    trusted_workload: false,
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
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    assert_eq!(
        client
            .restore_cotis(RestoreCotisRequest {
                cotis_id: "vm-01".to_owned(),
                snapshot_id: "snap-1".to_owned(),
                allow_dirty_disk_restore: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    assert_eq!(
        client
            .restore_cotis(RestoreCotisRequest {
                cotis_id: "vm-01".to_owned(),
                snapshot_id: "snap-1".to_owned(),
                allow_dirty_disk_restore: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest { spec: None })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Reject interpreter/canonicalization bypasses and host secret mounts before spawning.
    for bypass_cmd in ["//bin/sh", "/usr/bin/env", "/bin/busybox"] {
        assert_eq!(
            client
                .allocate_cotis(AllocateCotisRequest {
                    spec: Some(CotisSpec {
                        cotis_id: "shell-bypass".to_owned(),
                        tier: CotisTier::Oci as i32,
                        image_ref: "oci://local/bad".to_owned(),
                        command: vec![bypass_cmd.to_owned()],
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
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
            "must reject {bypass_cmd}"
        );
    }
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(CotisSpec {
                    cotis_id: "secret-mount".to_owned(),
                    tier: CotisTier::Oci as i32,
                    image_ref: "oci://local/bad".to_owned(),
                    command: vec![probe_bin.display().to_string()],
                    trusted_workload: true,
                    mounts: vec![PrivateMount {
                        source: "/var/lib/ibitus/aron".to_owned(),
                        destination: "/leak".to_owned(),
                        read_only: true,
                        virtio_fs_dax: false,
                        ..Default::default()
                    }],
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
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Direct trampoline invocation with any leaked env var (LD_PRELOAD) must fail closed.
    let leaked_env = Command::new(&runtime.trampoline_bin)
        .arg("--cotis-trampoline")
        .arg("--config-stdin")
        .env("LD_PRELOAD", "/tmp/evil.so")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!leaked_env.status.success());

    // Invalid stage2 trampoline args must fail closed with diagnostic mentioning stage2.
    let mut bad_stage2_cmd = Command::new(&runtime.trampoline_bin);
    bad_stage2_cmd
        .arg("--cotis-trampoline-stage2")
        .arg("--bogus")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        bad_stage2_cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let bad_stage2 = bad_stage2_cmd.output().unwrap();
    assert!(!bad_stage2.status.success());
    assert!(
        String::from_utf8_lossy(&bad_stage2.stderr).contains("stage2"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_stage2.stderr)
    );

    // Fail-closed cgroup requirement: runtime without cgroup workloads dir must refuse spawn.
    let no_cg_rt = OcadRuntime::new(
        dir.path(),
        dir.path().join("missing-cgroup"),
        runtime.trampoline_bin.clone(),
        false,
        None,
        SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
    )
    .unwrap();
    assert!(
        no_cg_rt
            .spawn_tier1_workload(&CotisSpec {
                cotis_id: "cg-fail".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/probe".to_owned(),
                command: vec![probe_bin.display().to_string()],
                trusted_workload: true,
                limits: Some(ResourceLimits {
                    memory_max_bytes: 16 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: 8,
                    io_weight: 100,
                }),
                ..Default::default()
            })
            .is_err()
    );

    // Allocate & reject duplicate allocation or non-Tier1 start.
    let wasi_alloc = client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "wasi-01".to_owned(),
                tier: CotisTier::WasiCapability as i32,
                image_ref: "wasi://local/mod.wasm".to_owned(),
                command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                trusted_workload: true,
                limits: Some(ResourceLimits {
                    memory_max_bytes: 16 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: 8,
                    io_weight: 100,
                }),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(wasi_alloc.state, CotisState::Allocated as i32);
    assert_eq!(
        client
            .start_cotis(StartCotisRequest {
                cotis_id: "wasi-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: wasi_alloc.spec
            })
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    assert!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "wasi-01".to_owned()
            })
            .await
            .unwrap()
            .into_inner()
            .removed
    );

    // Unknown ID & invalid state transitions.
    assert_eq!(
        client
            .start_cotis(StartCotisRequest {
                cotis_id: "missing".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .freeze_cotis(FreezeCotisRequest {
                cotis_id: "missing".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .get_cotis(GetCotisRequest {
                cotis_id: "missing".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "missing".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "missing".to_owned(),
                updated_limits: Some(ResourceLimits {
                    memory_max_bytes: 1024,
                    cpu_quota_micros: 1000,
                    cpu_period_micros: 1000,
                    pids_max: 2,
                    io_weight: 100,
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "missing".to_owned(),
                updated_limits: Some(ResourceLimits {
                    memory_max_bytes: 0,
                    cpu_quota_micros: 0,
                    cpu_period_micros: 0,
                    pids_max: 0,
                    io_weight: 0,
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .thaw_cotis(ThawCotisRequest {
                cotis_id: "missing".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .stop_cotis(StopCotisRequest {
                cotis_id: "missing".to_owned(),
                grace_seconds: 1
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id: "missing".to_owned(),
                debug_image_ref: "oci://dbg".to_owned(),
                ttl_seconds: 10,
                ebpf_profiles: vec![],
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id: "oquenad".to_owned(),
                debug_image_ref: "oci://dbg".to_owned(),
                ttl_seconds: 10,
                ebpf_profiles: vec![],
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Allocate & run real Tier 1 workload via --cotis-trampoline + ibitus-cotis-probe.
    let alloc = client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "probe-01".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/probe".to_owned(),
                command: vec![probe_bin.display().to_string()],
                trusted_workload: true,
                requires_io_uring: false,
                disk_cache_mode: DiskCacheMode::Unspecified as i32,
                limits: Some(ResourceLimits {
                    memory_max_bytes: 32 * 1024 * 1024,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: 16,
                    io_weight: 100,
                }),
                env: HashMap::from([("IBITUS_SENTINEL".to_owned(), "workload-only".to_owned())]),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(alloc.state, CotisState::Allocated as i32);

    let started = client
        .start_cotis(StartCotisRequest {
            cotis_id: "probe-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(started.state, CotisState::Running as i32);
    assert!(started.pid > 0);
    assert!(
        runtime
            .workloads
            .lock()
            .unwrap()
            .get("probe-01")
            .unwrap()
            .pidfd
            .is_some(),
        "running workload must hold a pidfd"
    );
    // Duplicate start and thaw while Running must fail precondition.
    assert_eq!(
        client
            .start_cotis(StartCotisRequest {
                cotis_id: "probe-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        client
            .thaw_cotis(ThawCotisRequest {
                cotis_id: "probe-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        client
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "probe-01".to_owned(),
                updated_limits: None,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    let log_output = fs::read_to_string(workload_log_path(dir.path(), "probe-01")).unwrap();
    assert!(
        log_output.contains("no_new_privs=1")
            && log_output.contains("seccomp=2")
            && log_output.contains("cap_eff=0000000000000000")
            && log_output.contains("unshare_blocked=true")
            && log_output.contains("non_root=true")
            && log_output.contains("env_sentinel=workload-only")
            && !log_output.contains("uid=0 "),
        "unexpected workload output: {log_output}"
    );

    let listed = client
        .list_cotes(ListCotesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed.cotes.len(), 1);

    let frozen = client
        .freeze_cotis(FreezeCotisRequest {
            cotis_id: "probe-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(frozen.state, CotisState::Frozen as i32);
    assert_eq!(
        client
            .freeze_cotis(FreezeCotisRequest {
                cotis_id: "probe-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let thawed = client
        .thaw_cotis(ThawCotisRequest {
            cotis_id: "probe-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(thawed.state, CotisState::Running as i32);

    let hot = client
        .hotplug_resources(HotplugResourcesRequest {
            cotis_id: "probe-01".to_owned(),
            updated_limits: Some(ResourceLimits {
                memory_max_bytes: 64 * 1024 * 1024,
                cpu_quota_micros: 200_000,
                cpu_period_micros: 100_000,
                pids_max: 32,
                io_weight: 200,
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(hot.spec.unwrap().limits.unwrap().pids_max, 32);

    // Partial HotplugResources updates only positive fields while preserving existing limits atomically.
    let partial = client
        .hotplug_resources(HotplugResourcesRequest {
            cotis_id: "probe-01".to_owned(),
            updated_limits: Some(ResourceLimits {
                memory_max_bytes: 96 * 1024 * 1024,
                cpu_quota_micros: 0,
                cpu_period_micros: 0,
                pids_max: 0,
                io_weight: 0,
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    let partial_limits = partial.spec.unwrap().limits.unwrap();
    assert_eq!(partial_limits.memory_max_bytes, 96 * 1024 * 1024);
    assert_eq!(partial_limits.cpu_quota_micros, 200_000);
    assert_eq!(partial_limits.cpu_period_micros, 100_000);
    assert_eq!(partial_limits.pids_max, 32);
    assert_eq!(partial_limits.io_weight, 200);

    // Invalid io_weight / CPU quota rejected on both AllocateCotis and HotplugResources.
    assert_eq!(
        client
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "probe-01".to_owned(),
                updated_limits: Some(ResourceLimits {
                    memory_max_bytes: 64 * 1024 * 1024,
                    cpu_quota_micros: 500,
                    cpu_period_micros: 100_000,
                    pids_max: 32,
                    io_weight: 200,
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(CotisSpec {
                    cotis_id: "bad-io".to_owned(),
                    tier: CotisTier::Oci as i32,
                    image_ref: "oci://local/probe".to_owned(),
                    command: vec![probe_bin.display().to_string()],
                    trusted_workload: true,
                    limits: Some(ResourceLimits {
                        memory_max_bytes: 32 * 1024 * 1024,
                        cpu_quota_micros: 100_000,
                        cpu_period_micros: 100_000,
                        pids_max: 16,
                        io_weight: 10_001,
                    }),
                    ..Default::default()
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let dbg = client
        .attach_debug_cotis(AttachDebugCotisRequest {
            target_cotis_id: "probe-01".to_owned(),
            debug_image_ref: "oci://local/nettrace".to_owned(),
            ttl_seconds: 1,
            ebpf_profiles: vec!["tcp-drop".to_owned()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!dbg.debug_cotis_id.is_empty());

    assert_eq!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "probe-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let stopped = client
        .stop_cotis(StopCotisRequest {
            cotis_id: "probe-01".to_owned(),
            grace_seconds: 1,
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(stopped.state, CotisState::Stopped as i32);

    let got = client
        .get_cotis(GetCotisRequest {
            cotis_id: "probe-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(got.state, CotisState::Stopped as i32);

    // Confirm ephemeral debug TTL reaper removed session after ~1s.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(runtime.debug_sessions.lock().unwrap().is_empty());

    // Enforce per-Cotis debug session cap (4 -> 5th ResourceExhausted) and immediate revocation on FreeCotis.
    for _ in 0..4 {
        client
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id: "probe-01".to_owned(),
                debug_image_ref: "oci://local/nettrace".to_owned(),
                ttl_seconds: 60,
                ebpf_profiles: vec![],
            })
            .await
            .unwrap();
    }
    assert_eq!(
        client
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id: "probe-01".to_owned(),
                debug_image_ref: "oci://local/nettrace".to_owned(),
                ttl_seconds: 60,
                ebpf_profiles: vec![],
            })
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );

    assert!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "probe-01".to_owned()
            })
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    assert!(runtime.debug_sessions.lock().unwrap().is_empty());
    assert!(runtime.debug_reapers.lock().unwrap().is_empty());

    assert_eq!(
        client
            .snapshot_cotis(SnapshotCotisRequest {
                cotis_id: "x".to_owned(),
                snapshot_id: "s".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert!(
        fs::read_to_string(&audit_log)
            .unwrap()
            .contains("RestoreCotis")
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn ocad_rejects_duplicate_alloc_reloads_on_restart_and_isolates_debug_and_thaw_states() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::os::unix::fs::PermissionsExt;

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));

    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let wal = dir.path().join("tecus/ocad.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads/stale-orphan")).unwrap();
    let stale_kill = cg_root.join("workloads/stale-orphan/cgroup.kill");
    fs::write(&stale_kill, "0\n").unwrap();

    // Seed corrupt and policy-violating meta.json entries to verify startup rejects both.
    let corrupt_dir = dir.path().join("cotes/corrupt-01");
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join("meta.json"), b"{not valid json").unwrap();
    let tampered_dir = dir.path().join("cotes/tampered-01");
    fs::create_dir_all(&tampered_dir).unwrap();
    fs::write(
        tampered_dir.join("meta.json"),
        serde_json::json!({
            "cotis_id": "tampered-01",
            "tier": CotisTier::Oci as i32,
            "image_ref": "oci://evil",
            "command": ["/bin/sh"],
            "trusted_workload": true,
            "limits": {
                "memory_max_bytes": 1024,
                "cpu_quota_micros": 0,
                "cpu_period_micros": 0,
                "pids_max": 4,
                "io_weight": 0
            },
            "created_unix_ms": 1
        })
        .to_string(),
    )
    .unwrap();

    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin.clone(),
            false,
            None,
            SagaRunner::new(store),
        )
        .unwrap(),
    );
    assert_eq!(fs::read_to_string(&stale_kill).unwrap(), "1\n");
    assert!(
        !runtime
            .workloads
            .lock()
            .unwrap()
            .contains_key("tampered-01")
    );

    let uds = dir.path().join("ocad-restart.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime.clone(), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds.clone()).await);

    let limits = ResourceLimits {
        memory_max_bytes: 32 * 1024 * 1024,
        cpu_quota_micros: 100_000,
        cpu_period_micros: 100_000,
        pids_max: 16,
        io_weight: 100,
    };
    let spec = CotisSpec {
        cotis_id: "reload-01".to_owned(),
        tier: CotisTier::Oci as i32,
        image_ref: "oci://local/reload".to_owned(),
        command: vec![probe_bin.display().to_string()],
        trusted_workload: true,
        limits: Some(limits),
        env: HashMap::from([("APP_ENV".to_owned(), "persisted".to_owned())]),
        mounts: vec![PrivateMount {
            source: "/var/lib/ibitus/volumes/reload-01/data".to_owned(),
            destination: "/data".to_owned(),
            read_only: true,
            virtio_fs_dax: false,
            ..Default::default()
        }],
        workload_spiffe_id: Some(SpiffeId {
            trust_domain: "ibitus.internal".to_owned(),
            path: "/workload/reload-01".to_owned(),
        }),
        ..Default::default()
    };

    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(spec.clone()),
        })
        .await
        .unwrap();

    // Duplicate allocation must return AlreadyExists and leave meta.json & WAL untouched.
    let meta_before = fs::read(dir.path().join("cotes/reload-01/meta.json")).unwrap();
    let wal_len_before = fs::read_to_string(&wal).unwrap().lines().count();
    let mut dup_spec = spec.clone();
    dup_spec.image_ref = "oci://local/overwrite".to_owned();
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(dup_spec),
            })
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    assert_eq!(
        fs::read(dir.path().join("cotes/reload-01/meta.json")).unwrap(),
        meta_before
    );
    assert_eq!(
        fs::read_to_string(&wal).unwrap().lines().count(),
        wal_len_before
    );

    // Back-to-back attach_debug_cotis calls produce unique IDs & session-scoped TTL expiry.
    let dbg1 = client
        .attach_debug_cotis(AttachDebugCotisRequest {
            target_cotis_id: "reload-01".to_owned(),
            debug_image_ref: "oci://local/dbg".to_owned(),
            ttl_seconds: 1,
            ebpf_profiles: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    let dbg2 = client
        .attach_debug_cotis(AttachDebugCotisRequest {
            target_cotis_id: "reload-01".to_owned(),
            debug_image_ref: "oci://local/dbg".to_owned(),
            ttl_seconds: 10,
            ebpf_profiles: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    let dbg_extended = client
        .attach_debug_cotis(AttachDebugCotisRequest {
            target_cotis_id: "reload-01".to_owned(),
            debug_image_ref: "oci://local/dbg".to_owned(),
            ttl_seconds: 1,
            ebpf_profiles: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_ne!(dbg1.debug_cotis_id, dbg2.debug_cotis_id);
    assert_ne!(dbg1.debug_cotis_id, dbg_extended.debug_cotis_id);
    {
        // Simulate renewed expiry on dbg_extended; timer with older expires_unix_ms must not evict it.
        let mut sessions = runtime.debug_sessions.lock().unwrap();
        sessions
            .get_mut(&dbg_extended.debug_cotis_id)
            .unwrap()
            .expires_unix_ms += 60_000;
    }
    tokio::time::sleep(Duration::from_millis(1150)).await;
    {
        let sessions = runtime.debug_sessions.lock().unwrap();
        assert!(!sessions.contains_key(&dbg1.debug_cotis_id));
        assert!(sessions.contains_key(&dbg2.debug_cotis_id));
        assert!(sessions.contains_key(&dbg_extended.debug_cotis_id));
    }

    // Start, freeze, kill child externally, and confirm thaw_cotis detects exit via refresh_liveness.
    let started = client
        .start_cotis(StartCotisRequest {
            cotis_id: "reload-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    client
        .freeze_cotis(FreezeCotisRequest {
            cotis_id: "reload-01".to_owned(),
        })
        .await
        .unwrap();
    let pid = Pid::from_raw(i32::try_from(started.pid).unwrap()).unwrap();
    kill_process(pid, Signal::KILL).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        client
            .thaw_cotis(ThawCotisRequest {
                cotis_id: "reload-01".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    let dead = client
        .get_cotis(GetCotisRequest {
            cotis_id: "reload-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(dead.state, CotisState::Failed as i32);

    handle.shutdown().await.unwrap();

    // Restart OcadRuntime on same state_dir and confirm full spec is reloaded as Stopped.
    let store2 = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime2 = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            None,
            SagaRunner::new(store2),
        )
        .unwrap(),
    );
    let uds2 = dir.path().join("ocad-restart2.sock");
    let listener2 = UnixListener::bind(&uds2).unwrap();
    let handle2 = serve_uds_with_shutdown(listener2, runtime2, std::future::pending());
    let mut client2 = CotisServiceClient::new(connect_uds(uds2).await);

    let reloaded = client2
        .get_cotis(GetCotisRequest {
            cotis_id: "reload-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(reloaded.state, CotisState::Stopped as i32);
    let reloaded_spec = reloaded.spec.unwrap();
    assert_eq!(
        reloaded_spec.env.get("APP_ENV").map(String::as_str),
        Some("persisted")
    );
    assert_eq!(reloaded_spec.mounts.len(), 1);
    assert_eq!(reloaded_spec.mounts[0].destination, "/data");
    assert_eq!(
        reloaded_spec.limits.unwrap().memory_max_bytes,
        32 * 1024 * 1024
    );
    assert_eq!(
        reloaded_spec.workload_spiffe_id.unwrap().path,
        "/workload/reload-01"
    );

    handle2.shutdown().await.unwrap();
}

#[tokio::test]
async fn stop_cotis_grace_60_on_sigterm_ignoring_workload_and_cancel_never_wedges() {
    use std::os::unix::fs::PermissionsExt;

    const {
        assert!(ocad::runtime::MAX_STOP_GRACE_SECONDS < 60);
    }

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));
    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let wal = dir.path().join("tecus/ocad-cancel.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            None,
            SagaRunner::new(store),
        )
        .unwrap()
        .with_max_stop_grace(Duration::from_millis(350)),
    );

    let uds = dir.path().join("ocad-cancel.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime, std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await);

    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "ign-term".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/probe".to_owned(),
                command: vec![
                    probe_bin.display().to_string(),
                    "--ignore-sigterm".to_owned(),
                ],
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

    let started = client
        .start_cotis(StartCotisRequest {
            cotis_id: "ign-term".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    let first_pid = started.pid;
    assert!(first_pid > 0);

    // Wait until the probe has installed its SIGTERM handler before sending StopCotis.
    let log_file = workload_log_path(dir.path(), "ign-term");
    let wait_ready = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if fs::read_to_string(&log_file)
            .unwrap_or_default()
            .contains("ignore_sigterm=true ready")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_ready,
            "probe never became ready"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Cancel StopCotis(grace_seconds=60) mid-grace via a short client timeout; detached task must
    // finish killing the SIGTERM-ignoring workload and clear entry.starting.
    let mut cancel_client = client.clone();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(100),
        cancel_client.stop_cotis(StopCotisRequest {
            cotis_id: "ign-term".to_owned(),
            grace_seconds: 60,
        }),
    )
    .await;
    assert!(cancelled.is_err(), "expected client timeout mid-grace");

    tokio::time::sleep(Duration::from_millis(600)).await;
    let after_cancel = client
        .get_cotis(GetCotisRequest {
            cotis_id: "ign-term".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(after_cancel.state, CotisState::Stopped as i32);
    assert!(
        !PathBuf::from(format!("/proc/{first_pid}")).exists(),
        "orphan pid {first_pid} still alive after cancelled StopCotis"
    );

    // Restart must NOT fail with "lifecycle transition in progress", and a full
    // StopCotis(grace_seconds=60) must finish promptly via max_stop_grace.
    let restarted = client
        .start_cotis(StartCotisRequest {
            cotis_id: "ign-term".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    let second_pid = restarted.pid;
    assert!(second_pid > 0);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let stopped = tokio::time::timeout(
        Duration::from_secs(2),
        client.stop_cotis(StopCotisRequest {
            cotis_id: "ign-term".to_owned(),
            grace_seconds: 60,
        }),
    )
    .await
    .expect("StopCotis(60) exceeded bounded grace")
    .unwrap()
    .into_inner()
    .cotis
    .unwrap();
    assert_eq!(stopped.state, CotisState::Stopped as i32);
    assert!(!PathBuf::from(format!("/proc/{second_pid}")).exists());

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn tier1_allocate_start_stop_start_lifecycle_and_debug_roots_sweep() {
    use std::os::unix::fs::PermissionsExt;

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let raw_probe_bin = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));
    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::copy(&raw_probe_bin, &probe_bin).unwrap();
    fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Seed stale debug-roots entry before startup; OcadRuntime::new must sweep it.
    let stale_debug = dir.path().join("debug-roots/stale-crash-ulid");
    fs::create_dir_all(&stale_debug).unwrap();
    fs::write(stale_debug.join("marker"), b"stale").unwrap();

    // Seed a stale 0-byte placeholder file inside cotes/<id>/rootfs/<exec_bin>.
    let rel_exec = probe_bin.strip_prefix("/").unwrap();
    let stale_placeholder = dir.path().join("cotes/restart-01/rootfs").join(rel_exec);
    fs::create_dir_all(stale_placeholder.parent().unwrap()).unwrap();
    fs::write(&stale_placeholder, b"").unwrap();
    fs::set_permissions(&stale_placeholder, fs::Permissions::from_mode(0o644)).unwrap();

    let wal = dir.path().join("tecus/ocad-restart-life.jsonl");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let runtime = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            None,
            SagaRunner::new(store),
        )
        .unwrap(),
    );
    assert!(
        !stale_debug.exists(),
        "stale debug-roots directory must be swept on startup"
    );

    let uds = dir.path().join("ocad-restart-life.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, runtime, std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await);

    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "restart-01".to_owned(),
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

    // Allocate -> Start -> Stop -> Start -> Stop -> Free.
    for cycle in 1..=2 {
        let s = client
            .start_cotis(StartCotisRequest {
                cotis_id: "restart-01".to_owned(),
            })
            .await
            .unwrap()
            .into_inner()
            .cotis
            .unwrap();
        assert_eq!(s.state, CotisState::Running as i32, "cycle {cycle}");
        let log_file = workload_log_path(dir.path(), "restart-01");
        let wait_ready = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let content = fs::read_to_string(&log_file).unwrap_or_default();
            if content.contains("ready") {
                assert!(
                    content.contains("no_new_privs=1")
                        && content.contains("seccomp=2")
                        && content.contains("unshare_blocked=true")
                        && content.contains("landlock_ro_denied=true")
                        && content.contains("seccomp_default_deny=true"),
                    "cycle {cycle} probe missing confinement invariants: {content}"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_ready,
                "cycle {cycle} probe never became ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let stopped = client
            .stop_cotis(StopCotisRequest {
                cotis_id: "restart-01".to_owned(),
                grace_seconds: 1,
            })
            .await
            .unwrap()
            .into_inner()
            .cotis
            .unwrap();
        assert_eq!(stopped.state, CotisState::Stopped as i32, "cycle {cycle}");
    }

    assert!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "restart-01".to_owned(),
            })
            .await
            .unwrap()
            .into_inner()
            .removed
    );
    handle.shutdown().await.unwrap();
}

#[test]
fn tier1_trampoline_denies_writes_outside_rw_paths_via_landlock_and_default_deny_seccomp() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let touch_bin = ["/usr/bin/touch", "/bin/touch"]
        .into_iter()
        .find(|p| PathBuf::from(p).exists());
    let Some(touch) = touch_bin else {
        return;
    };

    let bin_dir = tempdir().unwrap();
    let touch_copy = bin_dir.path().join("touch");
    fs::copy(fs::canonicalize(touch).unwrap(), &touch_copy).unwrap();
    fs::set_permissions(&touch_copy, fs::Permissions::from_mode(0o755)).unwrap();

    // Place target directory under /var/tmp so Landlock's /tmp RW rule does not cover it.
    let ro_parent = if PathBuf::from("/var/tmp").is_dir() {
        tempfile::tempdir_in("/var/tmp").unwrap()
    } else {
        tempdir().unwrap()
    };
    let denied = ro_parent.path().join("escape-file");

    let cfg = ocad::trampoline::TrampolineConfig {
        cgroup_dir: None,
        rootfs_dir: None,
        isolate_namespaces: false,
        use_user_namespace: false,
        uid: 65534,
        gid: 65534,
        bind_mounts: Vec::new(),
        env: std::collections::BTreeMap::new(),
        landlock_tcp_bind_ports: Vec::new(),
        landlock_tcp_connect_ports: Vec::new(),
        overlay_lower_dirs: Vec::new(),
        overlay_upper_dir: None,
        overlay_work_dir: None,
        root_readonly: true,
        parent_sandbox_pid: None,
        command: vec![
            touch_copy.display().to_string(),
            denied.display().to_string(),
        ],
    };
    let cfg_json = serde_json::to_vec(&cfg).unwrap();

    let mut cmd = Command::new(&ocad_bin);
    cmd.args(["--cotis-trampoline", "--config-stdin"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }

    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&cfg_json).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "expected Landlock denial writing '{}', stdout={} stderr={}",
        denied.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !denied.exists(),
        "Landlock must block creating '{}'",
        denied.display()
    );
}

#[tokio::test]
async fn cri_streaming_exec_logs_attach_portforward_and_stats_e2e() {
    use quatiara::v0::{
        AttachCotisInput, ExecCotisInput, ExecCotisOpen, GetCotisStatsRequest,
        ListCotisStatsRequest, PortForwardCotisInput, PortForwardCotisOpen, StreamCotisLogsRequest,
        attach_cotis_input, exec_cotis_input, exec_cotis_output, port_forward_cotis_input,
        port_forward_cotis_output,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempdir().unwrap();
    let probe_bin = dir.path().join("ibitus-cotis-probe");
    fs::write(&probe_bin, b"#!/usr/bin/env\n").ok();
    let real_probe = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));
    let _ = fs::remove_file(&probe_bin);
    fs::copy(&real_probe, &probe_bin).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cg_root = dir.path().join("cg");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();

    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));
    let rt = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin,
            false,
            Some(dir.path().join("audit.jsonl")),
            SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
        )
        .unwrap(),
    );
    let uds = dir.path().join("ocad-cri.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&rt), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await);

    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "cri-app".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/cri".to_owned(),
                command: vec![
                    probe_bin.display().to_string(),
                    "--sleep-ms".to_owned(),
                    "2000".to_owned(),
                ],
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
    client
        .start_cotis(StartCotisRequest {
            cotis_id: "cri-app".to_owned(),
        })
        .await
        .unwrap();

    // Populate cgroup v2 stat fixture and verify GetCotisStats + ListCotisStats.
    let cg_dir = rt.workload_cgroup_dir("cri-app");
    fs::write(cg_dir.join("cpu.stat"), "usage_usec 1200\n").unwrap();
    fs::write(cg_dir.join("pids.current"), "3\n").unwrap();
    let st = client
        .get_cotis_stats(GetCotisStatsRequest {
            cotis_id: "cri-app".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .unwrap();
    assert_eq!(st.cotis_id, "cri-app");
    assert_eq!(st.cpu.unwrap().usage_nanos, 1_200_000);
    assert_eq!(st.pids_current, 3);
    assert_eq!(
        client
            .list_cotis_stats(ListCotisStatsRequest {})
            .await
            .unwrap()
            .into_inner()
            .stats
            .len(),
        1
    );

    // StreamCotisLogs returns exact historical entries from a stopped/idle workload cri.log
    // (avoiding any race with cri-app's live stdout drainer).
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "cri-hist".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/cri".to_owned(),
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
    fs::write(
        dir.path().join("cotes/cri-hist/cri.log"),
        "{\"ts\":10,\"stream\":1,\"msg_b64\":\"aGVsbG8K\",\"partial\":false}\n\
         {\"ts\":20,\"stream\":2,\"msg_b64\":\"d2Fybgo=\",\"partial\":false}\n",
    )
    .unwrap();
    let mut logs = client
        .stream_cotis_logs(StreamCotisLogsRequest {
            cotis_id: "cri-hist".to_owned(),
            follow: false,
            tail_lines: 10,
            since_unix_ms: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let first_log = logs.message().await.unwrap().unwrap();
    assert_eq!(first_log.message, b"hello\n");
    let second_log = logs.message().await.unwrap().unwrap();
    assert_eq!(second_log.message, b"warn\n");
    assert!(logs.message().await.unwrap().is_none());

    // ExecCotis executes allowed binary and rejects forbidden shell.
    let (exec_tx, exec_rx) = tokio::sync::mpsc::channel(8);
    exec_tx
        .send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "cri-app".to_owned(),
                command: vec!["/bin/sh".to_owned()],
                stdout: true,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    assert_eq!(
        client
            .exec_cotis(tokio_stream::wrappers::ReceiverStream::new(exec_rx))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let (exec_tx, exec_rx) = tokio::sync::mpsc::channel(8);
    exec_tx
        .send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "cri-app".to_owned(),
                command: vec![probe_bin.display().to_string(), "--hello".to_owned()],
                stdout: true,
                stderr: true,
                timeout_seconds: 5,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut exec_out = client
        .exec_cotis(tokio_stream::wrappers::ReceiverStream::new(exec_rx))
        .await
        .unwrap()
        .into_inner();
    let mut saw_audit = false;
    let mut saw_exit = false;
    while let Some(msg) = exec_out.message().await.unwrap() {
        match msg.frame {
            Some(exec_cotis_output::Frame::AuditEventId(id)) => {
                saw_audit = id.starts_with("exec-");
            }
            Some(exec_cotis_output::Frame::ExitCode(_)) => saw_exit = true,
            _ => {}
        }
    }
    assert!(saw_audit && saw_exit);

    // AttachCotis receives live broadcast frame and closes cleanly.
    let (att_tx, att_rx) = tokio::sync::mpsc::channel(8);
    att_tx
        .send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Open(
                quatiara::v0::AttachCotisOpen {
                    cotis_id: "cri-app".to_owned(),
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let mut att_out = client
        .attach_cotis(tokio_stream::wrappers::ReceiverStream::new(att_rx))
        .await
        .unwrap()
        .into_inner();
    let _ = att_out.message().await.unwrap().unwrap(); // audit id
    let _ = rt
        .workloads
        .lock()
        .unwrap()
        .get("cri-app")
        .unwrap()
        .log_broadcast
        .send(quatiara::v0::CotisLogEntry {
            timestamp_unix_ms: 99,
            stream: quatiara::v0::CotisLogStream::Stdout as i32,
            message: b"live-attach\n".to_vec(),
            partial: false,
        });
    let live_msg = att_out.message().await.unwrap().unwrap();
    assert!(matches!(
        live_msg.frame,
        Some(quatiara::v0::attach_cotis_output::Frame::Stdout(ref b)) if b == b"live-attach\n"
    ));
    let _ = att_tx
        .send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Close(true)),
        })
        .await;

    // PortForwardCotis echoes bytes against local loopback listener and rejects port 0.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await
                && n > 0
            {
                let _ = s.write_all(&b[..n]).await;
            }
        }
    });
    let (pf_tx, pf_rx) = tokio::sync::mpsc::channel(8);
    pf_tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "cri-app".to_owned(),
                    target_port: u32::from(echo_port),
                },
            )),
        })
        .await
        .unwrap();
    let mut pf_out = client
        .port_forward_cotis(tokio_stream::wrappers::ReceiverStream::new(pf_rx))
        .await
        .unwrap()
        .into_inner();
    let _ = pf_out.message().await.unwrap().unwrap(); // audit id
    pf_tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Data(b"ping-pf".to_vec())),
        })
        .await
        .unwrap();
    let echoed = pf_out.message().await.unwrap().unwrap();
    assert!(matches!(
        echoed.frame,
        Some(port_forward_cotis_output::Frame::Data(ref b)) if b == b"ping-pf"
    ));
    let _ = pf_tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Close(true)),
        })
        .await;
    echo_task.abort();

    let (pf_bad_tx, pf_bad_rx) = tokio::sync::mpsc::channel(4);
    pf_bad_tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "cri-app".to_owned(),
                    target_port: 0,
                },
            )),
        })
        .await
        .unwrap();
    assert_eq!(
        client
            .port_forward_cotis(tokio_stream::wrappers::ReceiverStream::new(pf_bad_rx))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    client
        .stop_cotis(StopCotisRequest {
            cotis_id: "cri-app".to_owned(),
            grace_seconds: 1,
        })
        .await
        .unwrap();
    handle.shutdown().await.unwrap();
}
