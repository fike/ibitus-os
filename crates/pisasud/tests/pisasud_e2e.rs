// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration tests for `pisasud` (`PisasuService` + `StorageService`).

use std::sync::Arc;

use hyper_util::rt::TokioIo;
use pisasud::server::serve_uds_with_shutdown;
use pisasud::state::PisasuState;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    CommitUpdateRequest, ConfirmBootHealthRequest, CreateVolumeRequest, DeleteVolumeRequest,
    GetSagaStatusRequest, GetSlotStatusRequest, GetStatePartitionStatusRequest, ListImagesRequest,
    ListVolumesRequest, PruneImagesRequest, PullImageRequest, RollbackUpdateRequest, SlotId,
    StageUpdateRequest,
};
use tecus::{JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::Code;
use tonic::transport::Endpoint;
use tower::service_fn;

async fn connect_uds(path: std::path::PathBuf) -> tonic::transport::Channel {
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
async fn pisasu_ab_lifecycle_and_storage_persist_over_uds() {
    let dir = tempdir().unwrap();
    let wal = dir.path().join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let state = Arc::new(
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.1.0", &"1".repeat(64)).unwrap(),
    );

    let uds = dir.path().join("pisasud.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());

    let channel = connect_uds(uds).await;
    let mut pisasu = PisasuServiceClient::new(channel.clone());
    let mut storage = StorageServiceClient::new(channel);

    // Reject invalid inputs across PisasuService and StorageService.
    assert_eq!(
        pisasu
            .stage_update(StageUpdateRequest {
                tuf_target: "   ".to_owned(),
                expected_verity_root_hash: "a".repeat(64),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        pisasu
            .stage_update(StageUpdateRequest {
                tuf_target: "0.2.0".to_owned(),
                expected_verity_root_hash: "bad-hash".to_owned(),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        pisasu
            .get_saga_status(GetSagaStatusRequest {
                saga_id: "does-not-exist".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        storage
            .create_volume(CreateVolumeRequest {
                volume_id: "../bad".to_owned(),
                size_bytes: 1024,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        storage
            .create_volume(CreateVolumeRequest {
                volume_id: "zero-vol".to_owned(),
                size_bytes: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // Reject commit/rollback before inactive slot is staged.
    let err = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: String::new(),
            reboot_immediately: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        pisasu
            .rollback_update(RollbackUpdateRequest {
                reason: "none".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // Confirm boot health + stage dry run + stage + commit + rollback + saga lookup.
    let conf = pisasu
        .confirm_boot_health(ConfirmBootHealthRequest {
            notes: "healthy".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(conf.confirmed);
    assert_eq!(conf.confirmed_slot, SlotId::A as i32);

    let saga = pisasu
        .get_saga_status(GetSagaStatusRequest {
            saga_id: conf.saga_id,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(saga.state, "completed");

    let dry = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: "0.2.0".to_owned(),
            expected_verity_root_hash: "a".repeat(64),
            dry_run: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!dry.staged);
    assert_eq!(dry.target_slot, SlotId::B as i32);

    let staged = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: "0.2.0".to_owned(),
            expected_verity_root_hash: "b".repeat(64),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(staged.staged);

    let committed = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: staged.saga_id,
            reboot_immediately: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(committed.committed);
    assert_eq!(committed.next_boot_slot, SlotId::B as i32);

    let rolled = pisasu
        .rollback_update(RollbackUpdateRequest {
            reason: "canary-failure".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rolled.rolled_back);
    assert_eq!(rolled.restored_slot, SlotId::A as i32);

    let status = pisasu
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.active_slot, SlotId::A as i32);
    assert!(status.boot_confirmed);

    // StorageService checks.
    let part = storage
        .get_state_partition_status(GetStatePartitionStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(part.total_bytes > 0);
    assert!(!part.filesystem.is_empty());

    let vol = storage
        .create_volume(CreateVolumeRequest {
            volume_id: "wal-test".to_owned(),
            size_bytes: 2048,
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(vol.volume_id, "wal-test");
    assert_eq!(
        storage
            .list_volumes(ListVolumesRequest {})
            .await
            .unwrap()
            .into_inner()
            .volumes
            .len(),
        1
    );

    let pulled = storage
        .pull_image(PullImageRequest {
            image_ref: "oci://local/test:1".to_owned(),
            expected_digest_sha256: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .image
        .unwrap();
    let _ = storage
        .pull_image(PullImageRequest {
            image_ref: "oci://local/test:2".to_owned(),
            expected_digest_sha256: format!("sha256:{}", "c".repeat(64)),
        })
        .await
        .unwrap();
    assert_eq!(pulled.image_ref, "oci://local/test:1");
    assert_eq!(
        storage
            .list_images(ListImagesRequest {})
            .await
            .unwrap()
            .into_inner()
            .images
            .len(),
        2
    );
    let pruned_unused = storage
        .prune_images(PruneImagesRequest { unused_only: true })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pruned_unused.removed_count, 1);
    let pruned = storage
        .prune_images(PruneImagesRequest { unused_only: false })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pruned.removed_count, 1);

    assert_eq!(
        storage
            .create_volume(CreateVolumeRequest {
                volume_id: "wal-test".to_owned(),
                size_bytes: 1024,
            })
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    assert!(
        storage
            .delete_volume(DeleteVolumeRequest {
                volume_id: "wal-test".to_owned()
            })
            .await
            .unwrap()
            .into_inner()
            .deleted
    );
    assert_eq!(
        storage
            .delete_volume(DeleteVolumeRequest {
                volume_id: "wal-test".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    handle.shutdown().await.unwrap();
}
