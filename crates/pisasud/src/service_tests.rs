// SPDX-License-Identifier: Apache-2.0
//! Unit tests covering `PisasudUpdateService` & `PisasudStorageService` error mappings.

use std::sync::Arc;

use quatiara::v0::pisasu_service_server::PisasuService;
use quatiara::v0::storage_service_server::StorageService;
use quatiara::v0::{
    CommitUpdateRequest, ConfirmBootHealthRequest, CreateVolumeRequest, DeleteVolumeRequest,
    EscrowRecoveryKeyRequest, GetSagaStatusRequest, GetSlotStatusRequest,
    GetStatePartitionStatusRequest, GetStorageDiskUsageRequest, ListImagesRequest,
    ListSysextsRequest, ListVolumesRequest, MountSysextRequest, PruneImagesRequest,
    RollbackUpdateRequest, SlotId, UnmountSysextRequest,
};
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;
use tonic::{Code, Request};

use super::{
    PisasudStorageService, PisasudUpdateService, map_state_err, opposite_slot, slot_index,
    validate_confirm_boot_health,
};
use crate::state::{PisasuState, StateError};

fn make_services(
    dir: &std::path::Path,
) -> (
    Arc<PisasuState>,
    PisasudUpdateService,
    PisasudStorageService,
) {
    let mut ota_cfg = crate::ota::OtaConfig::default();
    ota_cfg.slot_targets.esp_linux_dir = dir.join("esp");
    let state = Arc::new(
        PisasuState::open(
            dir,
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.2.0",
            &"a".repeat(64),
        )
        .unwrap()
        .with_ota_config(ota_cfg),
    );
    (
        Arc::clone(&state),
        PisasudUpdateService::new(Arc::clone(&state)),
        PisasudStorageService::new(state),
    )
}

#[tokio::test]
async fn covers_pisasud_update_and_storage_service_paths_and_error_maps() {
    let dir = tempdir().unwrap();
    let (state, upd, sto) = make_services(dir.path());

    // Helper mappings.
    assert_eq!(opposite_slot(SlotId::A as i32), SlotId::B as i32);
    assert_eq!(opposite_slot(SlotId::B as i32), SlotId::A as i32);
    assert_eq!(slot_index(SlotId::A as i32), 0);
    assert_eq!(slot_index(SlotId::B as i32), 1);
    assert_eq!(
        map_state_err(StateError::InvalidIdentifier("x".into())).code(),
        Code::InvalidArgument
    );
    assert_eq!(
        map_state_err(StateError::InvalidDigest("x".into())).code(),
        Code::InvalidArgument
    );
    assert_eq!(
        map_state_err(StateError::PreconditionFailed("x".into())).code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        map_state_err(StateError::AlreadyExists("x".into())).code(),
        Code::AlreadyExists
    );
    assert_eq!(
        map_state_err(StateError::NotFound("x".into())).code(),
        Code::NotFound
    );
    assert_eq!(
        map_state_err(StateError::Io("x".into())).code(),
        Code::Internal
    );

    // Slot status, commit/rollback preconditions, confirm boot health, saga status.
    let status = upd
        .get_slot_status(Request::new(GetSlotStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.active_slot, SlotId::A as i32);
    let slots = state.slots.lock().unwrap().clone();
    assert!(validate_confirm_boot_health(&state, &slots).is_ok());
    let mut pending_slots = slots.clone();
    pending_slots.next_boot_slot = Some(SlotId::B as i32);
    assert!(validate_confirm_boot_health(&state, &pending_slots).is_err());
    let mut unbootable = slots;
    unbootable.slots[0].bootable = false;
    assert!(validate_confirm_boot_health(&state, &unbootable).is_err());

    assert_eq!(
        upd.commit_update(Request::new(CommitUpdateRequest {
            saga_id: String::new(),
            reboot_immediately: false,
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        upd.commit_update(Request::new(CommitUpdateRequest {
            saga_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            reboot_immediately: false,
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        upd.rollback_update(Request::new(RollbackUpdateRequest {
            reason: "test".to_owned(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    assert!(
        upd.confirm_boot_health(Request::new(ConfirmBootHealthRequest {
            notes: "healthy".to_owned(),
        }))
        .await
        .is_ok()
    );
    assert_eq!(
        upd.get_saga_status(Request::new(GetSagaStatusRequest {
            saga_id: "nonexistent".to_owned(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert!(
        upd.list_sysexts(Request::new(ListSysextsRequest {}))
            .await
            .unwrap()
            .into_inner()
            .sysexts
            .is_empty()
    );
    assert_eq!(
        upd.mount_sysext(Request::new(MountSysextRequest {
            name: "../bad".to_owned(),
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        upd.unmount_sysext(Request::new(UnmountSysextRequest {
            name: "missing".to_owned(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );

    // Storage RPCs: state partition, images, disk usage, prune, volumes, escrow fail-closed.
    assert!(
        sto.get_state_partition_status(Request::new(GetStatePartitionStatusRequest {}))
            .await
            .is_ok()
    );
    assert!(
        sto.list_images(Request::new(ListImagesRequest {}))
            .await
            .unwrap()
            .into_inner()
            .images
            .is_empty()
    );
    assert!(
        sto.get_storage_disk_usage(Request::new(GetStorageDiskUsageRequest {}))
            .await
            .is_ok()
    );
    assert!(
        sto.prune_images(Request::new(PruneImagesRequest::default()))
            .await
            .is_ok()
    );
    assert_eq!(
        sto.create_volume(Request::new(CreateVolumeRequest {
            volume_id: "../bad".to_owned(),
            size_bytes: 4096,
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    let created = sto
        .create_volume(Request::new(CreateVolumeRequest {
            volume_id: "vol-1".to_owned(),
            size_bytes: 1024 * 1024,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.volume.unwrap().volume_id, "vol-1");
    assert_eq!(
        sto.list_volumes(Request::new(ListVolumesRequest {}))
            .await
            .unwrap()
            .into_inner()
            .volumes
            .len(),
        1
    );
    assert!(
        sto.delete_volume(Request::new(DeleteVolumeRequest {
            volume_id: "vol-1".to_owned(),
        }))
        .await
        .unwrap()
        .into_inner()
        .deleted
    );
    assert_eq!(
        sto.escrow_recovery_key(Request::new(EscrowRecoveryKeyRequest {
            wrapping_public_key_pem: Vec::new(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
}

#[tokio::test]
async fn rollback_update_compensates_state_schema_when_slot_step_fails() {
    let dir = tempdir().unwrap();
    let (state, upd, _sto) = make_services(dir.path());
    let img_path = dir.path().join("images/registry.json");
    std::fs::write(
        &img_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 2,
            "images": [{
                "image_ref": "oci://local/keep:v2",
                "digest_sha256": format!("sha256:{}", "c".repeat(64)),
                "size_bytes": 64,
                "pulled_unix_ms": 100
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let snap_id = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.slots[1].bootable = false;
        guard.next_boot_slot = None;
        guard.staged_slot = 0;
        guard.state_snapshot_id = Some(snap_id);
        guard.rollback_schema_target = Some(1);
    }

    let err = upd
        .rollback_update(Request::new(RollbackUpdateRequest {
            reason: "slot-not-bootable".to_owned(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&img_path).unwrap()).unwrap();
    assert_eq!(
        after["schema_version"], 2,
        "failed rollback_update must restore pre-rollback schema_version"
    );
}
