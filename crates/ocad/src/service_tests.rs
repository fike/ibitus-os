// SPDX-License-Identifier: Apache-2.0
//! Unit tests covering `OcadServiceImpl` validation, state-guard, and error-code mappings.

use std::sync::Arc;

use quatiara::v0::cotis_service_server::CotisService;
use quatiara::v0::{
    AllocateCotisRequest, AttachDebugCotisRequest, CotisSpec, CotisState, CotisTier,
    FreeCotisRequest, FreezeCotisRequest, GetCotisRequest, GetCotisStatsRequest,
    HotplugResourcesRequest, ListCotesRequest, ListCotisStatsRequest, ResourceLimits,
    RestoreCotisRequest, SnapshotCotisRequest, StartCotisRequest, StopCotisRequest,
    ThawCotisRequest,
};
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;
use tonic::metadata::MetadataMap;
use tonic::{Code, Request};

use super::{
    MAX_DEBUG_SESSIONS_PER_COTIS, OcadServiceImpl, ensure_not_transitioning,
    extract_attested_caller,
};
use crate::runtime::{ManagedWorkload, OcadRuntime};

fn make_svc(dir: &std::path::Path) -> OcadServiceImpl {
    let rt = Arc::new(
        OcadRuntime::new(
            dir,
            dir.join("cg"),
            std::path::PathBuf::from("/usr/libexec/ibitus/ocad"),
            false,
            Some(dir.join("audit.jsonl")),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap(),
    );
    OcadServiceImpl::new(rt)
}

fn oci_spec(id: &str) -> CotisSpec {
    CotisSpec {
        cotis_id: id.to_owned(),
        tier: CotisTier::Oci as i32,
        image_ref: "oci://local/app".to_owned(),
        command: vec!["/usr/bin/true".to_owned()],
        trusted_workload: true,
        limits: Some(ResourceLimits {
            memory_max_bytes: 32 * 1024 * 1024,
            cpu_quota_micros: 50_000,
            cpu_period_micros: 100_000,
            pids_max: 16,
            io_weight: 0,
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn covers_ocad_service_error_paths_and_metadata_guards() {
    let dir = tempdir().unwrap();
    let svc = make_svc(dir.path());

    // Metadata extraction guards.
    let empty_meta = MetadataMap::new();
    assert!(
        extract_attested_caller(&empty_meta, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        extract_attested_caller(&empty_meta, true)
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let mut bad_meta = MetadataMap::new();
    bad_meta.insert("x-ibitus-attested-caller", "not-a-spiffe".parse().unwrap());
    assert_eq!(
        extract_attested_caller(&bad_meta, false)
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let mut good_meta = MetadataMap::new();
    good_meta.insert(
        "x-ibitus-attested-caller",
        "spiffe://ibitus.internal/role/operator/alice"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        extract_attested_caller(&good_meta, true)
            .unwrap()
            .as_deref(),
        Some("spiffe://ibitus.internal/role/operator/alice")
    );

    // Allocate validation errors & duplicate check.
    assert_eq!(
        svc.allocate_cotis(Request::new(AllocateCotisRequest { spec: None }))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.allocate_cotis(Request::new(AllocateCotisRequest {
            spec: Some(CotisSpec::default())
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    svc.allocate_cotis(Request::new(AllocateCotisRequest {
        spec: Some(oci_spec("svc-a")),
    }))
    .await
    .unwrap();
    assert_eq!(
        svc.allocate_cotis(Request::new(AllocateCotisRequest {
            spec: Some(oci_spec("svc-a")),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::AlreadyExists
    );

    // Unknown Cotis returns NOT_FOUND across lifecycle, stats, hotplug, debug RPCs.
    assert_eq!(
        svc.start_cotis(Request::new(StartCotisRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.stop_cotis(Request::new(StopCotisRequest {
            cotis_id: "missing".to_owned(),
            grace_seconds: 1
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.freeze_cotis(Request::new(FreezeCotisRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.thaw_cotis(Request::new(ThawCotisRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.free_cotis(Request::new(FreeCotisRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.get_cotis(Request::new(GetCotisRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.get_cotis_stats(Request::new(GetCotisStatsRequest {
            cotis_id: "missing".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    // Freeze/Thaw wrong state.
    assert_eq!(
        svc.freeze_cotis(Request::new(FreezeCotisRequest {
            cotis_id: "svc-a".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        svc.thaw_cotis(Request::new(ThawCotisRequest {
            cotis_id: "svc-a".to_owned()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );

    // Snapshot / Restore ADR-0006.
    assert_eq!(
        svc.snapshot_cotis(Request::new(SnapshotCotisRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        svc.restore_cotis(Request::new(RestoreCotisRequest {
            cotis_id: "svc-a".to_owned(),
            allow_dirty_disk_restore: true,
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        svc.restore_cotis(Request::new(RestoreCotisRequest {
            cotis_id: "svc-a".to_owned(),
            allow_dirty_disk_restore: false,
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::Unimplemented
    );

    // Hotplug validation errors + success.
    assert_eq!(
        svc.hotplug_resources(Request::new(HotplugResourcesRequest {
            cotis_id: "svc-a".to_owned(),
            updated_limits: None,
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.hotplug_resources(Request::new(HotplugResourcesRequest {
            cotis_id: "svc-a".to_owned(),
            updated_limits: Some(ResourceLimits::default()),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.hotplug_resources(Request::new(HotplugResourcesRequest {
            cotis_id: "missing".to_owned(),
            updated_limits: Some(ResourceLimits {
                memory_max_bytes: 64 * 1024 * 1024,
                ..Default::default()
            }),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    // Debug session validation, missing target, and per-Cotis cap enforcement.
    assert_eq!(
        svc.attach_debug_cotis(Request::new(AttachDebugCotisRequest {
            target_cotis_id: "".to_owned(),
            debug_image_ref: "ibitus-diag://net".to_owned(),
            ttl_seconds: 60,
            ebpf_profiles: Vec::new(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.attach_debug_cotis(Request::new(AttachDebugCotisRequest {
            target_cotis_id: "missing".to_owned(),
            debug_image_ref: "ibitus-diag://net".to_owned(),
            ttl_seconds: 60,
            ebpf_profiles: Vec::new(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    for _ in 0..MAX_DEBUG_SESSIONS_PER_COTIS {
        svc.attach_debug_cotis(Request::new(AttachDebugCotisRequest {
            target_cotis_id: "svc-a".to_owned(),
            debug_image_ref: "ibitus-diag://net".to_owned(),
            ttl_seconds: 60,
            ebpf_profiles: Vec::new(),
        }))
        .await
        .unwrap();
    }
    assert_eq!(
        svc.attach_debug_cotis(Request::new(AttachDebugCotisRequest {
            target_cotis_id: "svc-a".to_owned(),
            debug_image_ref: "ibitus-diag://net".to_owned(),
            ttl_seconds: 60,
            ebpf_profiles: Vec::new(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::ResourceExhausted
    );

    // List, Get, Stats, Free, and ensure_not_transitioning guard.
    assert_eq!(
        svc.list_cotes(Request::new(ListCotesRequest {}))
            .await
            .unwrap()
            .into_inner()
            .cotes
            .len(),
        1
    );
    assert_eq!(
        svc.get_cotis(Request::new(GetCotisRequest {
            cotis_id: "svc-a".to_owned()
        }))
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap()
        .state,
        CotisState::Allocated as i32
    );
    assert!(
        svc.get_cotis_stats(Request::new(GetCotisStatsRequest {
            cotis_id: "svc-a".to_owned()
        }))
        .await
        .unwrap()
        .into_inner()
        .stats
        .is_some()
    );
    assert_eq!(
        svc.list_cotis_stats(Request::new(ListCotisStatsRequest {}))
            .await
            .unwrap()
            .into_inner()
            .stats
            .len(),
        1
    );
    let (tx, _) = tokio::sync::broadcast::channel(1);
    let transitioning = ManagedWorkload {
        spec: oci_spec("t"),
        state: CotisState::Allocated,
        pid: None,
        pidfd: None,
        child: None,
        starting: true,
        created_unix_ms: 0,
        log_broadcast: tx,
    };
    assert_eq!(
        ensure_not_transitioning(&transitioning, "t")
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    // Free removes allocated Cotis and revokes attached debug sessions.
    assert!(
        svc.free_cotis(Request::new(FreeCotisRequest {
            cotis_id: "svc-a".to_owned()
        }))
        .await
        .unwrap()
        .into_inner()
        .removed
    );
}
