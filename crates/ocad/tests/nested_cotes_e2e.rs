// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests for hierarchical Nested Cotes via cgroup v2 delegation (`#30`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use ocad::runtime::OcadRuntime;
use ocad::server::serve_uds_with_shutdown;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, CotisSpec, CotisState, CotisTier, FreeCotisRequest, FreezeCotisRequest,
    GetCotisRequest, GetCotisStatsRequest, HotplugResourcesRequest, ListCotesRequest,
    ListCotisStatsRequest, ResourceLimits, StartCotisRequest, StopCotisRequest, ThawCotisRequest,
};
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

async fn connect_uds(uds: PathBuf) -> Result<Channel, tonic::transport::Error> {
    let ep = Endpoint::try_from("http://[::]:50051")?;
    ep.connect_with_connector(service_fn(move |_: Uri| {
        let p = uds.clone();
        async move {
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(UnixStream::connect(p).await?))
        }
    }))
    .await
}

fn prepare_probe(dir: &std::path::Path) -> std::io::Result<PathBuf> {
    let probe_src = PathBuf::from(env!("CARGO_BIN_EXE_ibitus-cotis-probe"));
    let probe_bin = dir.join("ibitus-cotis-probe");
    fs::copy(&probe_src, &probe_bin)?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&probe_bin, fs::Permissions::from_mode(0o755))?;
    }
    Ok(probe_bin)
}

fn lim(mem_mb: u64, cpu_q: u64, cpu_p: u64, pids: u32, io_weight: u64) -> ResourceLimits {
    ResourceLimits {
        memory_max_bytes: mem_mb * 1024 * 1024,
        cpu_quota_micros: cpu_q,
        cpu_period_micros: cpu_p,
        pids_max: pids,
        io_weight,
    }
}

fn make_spec(
    id: &str,
    parent: &str,
    probe_bin: &std::path::Path,
    limits: ResourceLimits,
) -> CotisSpec {
    CotisSpec {
        cotis_id: id.to_owned(),
        parent_cotis_id: parent.to_owned(),
        tier: CotisTier::Oci as i32,
        image_ref: "oci://local/probe".to_owned(),
        command: vec![probe_bin.display().to_string()],
        trusted_workload: true,
        limits: Some(limits),
        ..Default::default()
    }
}

#[tokio::test]
async fn nested_cotes_enforce_quotas_delegate_cgroup_v2_and_teardown_atomically() {
    let dir = tempdir().unwrap();
    let probe_bin = prepare_probe(dir.path()).unwrap();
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
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap(),
    );

    let uds = dir.path().join("ocad-nested.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&rt), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await.unwrap());

    // 1. Allocate & start parent sandbox pod-a.
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(make_spec(
                "pod-a",
                "",
                &probe_bin,
                lim(64, 100_000, 100_000, 24, 200),
            )),
        })
        .await
        .unwrap();
    let pod_pid = client
        .start_cotis(StartCotisRequest {
            cotis_id: "pod-a".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap()
        .pid;
    assert!(pod_pid > 0);

    // 2. Reject invalid parent references (missing, self, system, reserved).
    for (bad_parent, expected_code) in [
        ("missing-p", Code::NotFound),
        ("bad-c", Code::InvalidArgument),
        ("oquenad", Code::InvalidArgument),
        ("init.scope", Code::InvalidArgument),
    ] {
        assert_eq!(
            client
                .allocate_cotis(AllocateCotisRequest {
                    spec: Some(make_spec(
                        "bad-c",
                        bad_parent,
                        &probe_bin,
                        lim(8, 10_000, 100_000, 4, 100),
                    )),
                })
                .await
                .unwrap_err()
                .code(),
            expected_code,
            "unexpected code for parent '{bad_parent}'"
        );
    }

    // 3. Allocate & start two children consuming 100% of memory/CPU and 20/24 PIDs.
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(make_spec(
                "app",
                "pod-a",
                &probe_bin,
                lim(32, 50_000, 100_000, 10, 150),
            )),
        })
        .await
        .unwrap();
    let app_pid = client
        .start_cotis(StartCotisRequest {
            cotis_id: "app".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap()
        .pid;
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(make_spec(
                "sidecar",
                "pod-a",
                &probe_bin,
                lim(32, 50_000, 100_000, 10, 100),
            )),
        })
        .await
        .unwrap();
    let sidecar_pid = client
        .start_cotis(StartCotisRequest {
            cotis_id: "sidecar".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap()
        .pid;

    // 4. Verify cgroup v2 delegation migrated pod-a PID into sandbox.scope and wrote subtree_control.
    let pod_cg = cg_root.join("workloads/pod-a");
    let scope_procs = fs::read_to_string(pod_cg.join("sandbox.scope/cgroup.procs")).unwrap();
    assert!(
        scope_procs.lines().any(|l| l.trim() == pod_pid.to_string()),
        "expected pod PID {pod_pid} in sandbox.scope/cgroup.procs: {scope_procs}"
    );
    assert_eq!(
        fs::read_to_string(pod_cg.join("cgroup.subtree_control")).unwrap(),
        "+cpu +memory +io +pids\n"
    );
    let app_cg = pod_cg.join("app");
    let sidecar_cg = pod_cg.join("sidecar");
    assert_eq!(
        fs::read_to_string(app_cg.join("memory.max")).unwrap(),
        format!("{}\n", 32 * 1024 * 1024)
    );
    assert_eq!(
        fs::read_to_string(app_cg.join("cpu.max")).unwrap(),
        "50000 100000\n"
    );
    assert_eq!(
        fs::read_to_string(sidecar_cg.join("pids.max")).unwrap(),
        "10\n"
    );
    assert_eq!(
        fs::read_to_string(sidecar_cg.join("io.weight")).unwrap(),
        "default 100\n"
    );

    // 5. Reject 3rd child exceeding memory, CPU, PIDs, or io_weight.
    for (mem_mb, cpu_q, pids, io_w, label) in [
        (4, 1_000, 1, 50, "memory overflow"),
        (4, 10_000, 1, 50, "cpu overflow"),
        (4, 1_000, 5, 50, "pids overflow"),
        (4, 1_000, 1, 201, "io_weight overflow"),
    ] {
        assert_eq!(
            client
                .allocate_cotis(AllocateCotisRequest {
                    spec: Some(make_spec(
                        "extra",
                        "pod-a",
                        &probe_bin,
                        lim(mem_mb, cpu_q, 100_000, pids, io_w),
                    )),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
            "expected InvalidArgument for {label}"
        );
    }

    // 6. Hotplug ceiling enforcement on both parent and child.
    assert_eq!(
        client
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "pod-a".to_owned(),
                updated_limits: Some(ResourceLimits {
                    memory_max_bytes: 32 * 1024 * 1024,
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
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: "app".to_owned(),
                updated_limits: Some(ResourceLimits {
                    memory_max_bytes: 40 * 1024 * 1024,
                    ..Default::default()
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    client
        .hotplug_resources(HotplugResourcesRequest {
            cotis_id: "pod-a".to_owned(),
            updated_limits: Some(ResourceLimits {
                memory_max_bytes: 96 * 1024 * 1024,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client
        .hotplug_resources(HotplugResourcesRequest {
            cotis_id: "app".to_owned(),
            updated_limits: Some(ResourceLimits {
                memory_max_bytes: 48 * 1024 * 1024,
                ..Default::default()
            }),
        })
        .await
        .unwrap();

    // 7. Nested GetCotisStats and ListCotisStats read from nested cgroup path.
    fs::write(app_cg.join("cpu.stat"), "usage_usec 2500\n").unwrap();
    fs::write(app_cg.join("pids.current"), "2\n").unwrap();
    let app_stats = client
        .get_cotis_stats(GetCotisStatsRequest {
            cotis_id: "app".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .unwrap();
    assert_eq!(app_stats.cpu.unwrap().usage_nanos, 2_500_000);
    assert_eq!(app_stats.pids_current, 2);
    assert_eq!(
        client
            .list_cotis_stats(ListCotisStatsRequest {})
            .await
            .unwrap()
            .into_inner()
            .stats
            .len(),
        3
    );

    // 8. Freeze/thaw propagate across nested descendants.
    client
        .freeze_cotis(FreezeCotisRequest {
            cotis_id: "pod-a".to_owned(),
        })
        .await
        .unwrap();
    for id in ["pod-a", "app", "sidecar"] {
        let st = client
            .get_cotis(GetCotisRequest {
                cotis_id: id.to_owned(),
            })
            .await
            .unwrap()
            .into_inner()
            .cotis
            .unwrap()
            .state;
        assert_eq!(st, CotisState::Frozen as i32, "{id} should be Frozen");
    }
    client
        .thaw_cotis(ThawCotisRequest {
            cotis_id: "pod-a".to_owned(),
        })
        .await
        .unwrap();
    for id in ["pod-a", "app", "sidecar"] {
        let st = client
            .get_cotis(GetCotisRequest {
                cotis_id: id.to_owned(),
            })
            .await
            .unwrap()
            .into_inner()
            .cotis
            .unwrap()
            .state;
        assert_eq!(st, CotisState::Running as i32, "{id} should be Running");
    }

    // 9. FreeCotis on active parent fails precondition.
    assert_eq!(
        client
            .free_cotis(FreeCotisRequest {
                cotis_id: "pod-a".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // 10. StopCotis on parent tears down children + parent atomically with zero leaked dirs/PIDs.
    let stopped = client
        .stop_cotis(StopCotisRequest {
            cotis_id: "pod-a".to_owned(),
            grace_seconds: 1,
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(stopped.state, CotisState::Stopped as i32);
    for id in ["pod-a", "app", "sidecar"] {
        let st = client
            .get_cotis(GetCotisRequest {
                cotis_id: id.to_owned(),
            })
            .await
            .unwrap()
            .into_inner()
            .cotis
            .unwrap()
            .state;
        assert_eq!(st, CotisState::Stopped as i32, "{id} should be Stopped");
    }
    for pid in [pod_pid, app_pid, sidecar_pid] {
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "leaked PID {pid} after parent StopCotis"
        );
    }
    assert!(!pod_cg.exists(), "leaked parent cgroup dir after StopCotis");

    // 11. FreeCotis on parent removes all descendants and on-disk metadata cleanly.
    client
        .free_cotis(FreeCotisRequest {
            cotis_id: "pod-a".to_owned(),
        })
        .await
        .unwrap();
    assert!(
        client
            .list_cotes(ListCotesRequest {})
            .await
            .unwrap()
            .into_inner()
            .cotes
            .is_empty()
    );
    for id in ["pod-a", "app", "sidecar"] {
        assert!(!dir.path().join("cotes").join(id).exists());
    }

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn nested_cotes_persist_across_restart_handle_grandchildren_and_reject_depth_overflow() {
    let dir = tempdir().unwrap();
    let probe_bin = prepare_probe(dir.path()).unwrap();
    let cg_root = dir.path().join("cg");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let ocad_bin = PathBuf::from(env!("CARGO_BIN_EXE_ocad"));

    let rt = Arc::new(
        OcadRuntime::new(
            dir.path(),
            &cg_root,
            ocad_bin.clone(),
            false,
            None,
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap(),
    );
    let uds = dir.path().join("ocad-depth.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&rt), std::future::pending());
    let mut client = CotisServiceClient::new(connect_uds(uds).await.unwrap());

    // Depth 1 -> 2 -> 3 -> 4 succeeds; depth 5 fails.
    for (id, parent, mem_mb) in [
        ("root-p", "", 64),
        ("mid-c", "root-p", 32),
        ("leaf-g", "mid-c", 16),
        ("deep-4", "leaf-g", 8),
    ] {
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(make_spec(id, parent, &probe_bin, lim(mem_mb, 0, 0, 8, 0))),
            })
            .await
            .unwrap();
    }
    assert_eq!(
        client
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(make_spec(
                    "deep-5",
                    "deep-4",
                    &probe_bin,
                    lim(4, 0, 0, 4, 0),
                )),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Freeing deep-4 releases quota back to leaf-g without disturbing ancestors.
    client
        .free_cotis(FreeCotisRequest {
            cotis_id: "deep-4".to_owned(),
        })
        .await
        .unwrap();
    client
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(make_spec(
                "deep-4b",
                "leaf-g",
                &probe_bin,
                lim(16, 0, 0, 8, 0),
            )),
        })
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    // Inject orphaned persisted child with missing parent, then reload runtime.
    let orphan_dir = dir.path().join("cotes/orphan-x");
    fs::create_dir_all(&orphan_dir).unwrap();
    fs::write(
        orphan_dir.join("meta.json"),
        serde_json::json!({
            "cotis_id": "orphan-x",
            "tier": CotisTier::Oci as i32,
            "image_ref": "oci://local/probe",
            "command": [probe_bin.display().to_string()],
            "limits": {
                "memory_max_bytes": 8 * 1024 * 1024,
                "cpu_quota_micros": 0,
                "cpu_period_micros": 0,
                "pids_max": 4,
                "io_weight": 0
            },
            "trusted_workload": true,
            "parent_cotis_id": "missing-parent",
            "created_unix_ms": 1
        })
        .to_string(),
    )
    .unwrap();

    let reloaded = OcadRuntime::new(
        dir.path(),
        &cg_root,
        ocad_bin,
        false,
        None,
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap();
    assert_eq!(
        reloaded.workload_cgroup_dir("deep-4b"),
        cg_root.join("workloads/root-p/mid-c/leaf-g/deep-4b")
    );
    let map = reloaded.workloads.lock().unwrap();
    assert!(map.contains_key("root-p"));
    assert!(map.contains_key("deep-4b"));
    assert!(!map.contains_key("orphan-x"));
}
