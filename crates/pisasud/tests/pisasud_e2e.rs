// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration tests for `pisasud` (`PisasuService` + `StorageService`).

use std::fs;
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
    let mut state =
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.1.0", &"1".repeat(64)).unwrap();
    let power_req = dir.path().join("run/power.request");
    state.power_request_path = Some(power_req.clone());
    let state = Arc::new(state);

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

    // Reject commit with empty saga_id, commit/rollback before staging.
    assert_eq!(
        pisasu
            .commit_update(CommitUpdateRequest {
                saga_id: String::new(),
                reboot_immediately: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let err = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: "nonexistent-saga".to_owned(),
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

    // dry_run=true must leave slots.json and WAL untouched.
    let slots_before_dry = fs::read_to_string(dir.path().join("pisasu/slots.json")).unwrap();
    let wal_before_dry = fs::read_to_string(&wal).unwrap();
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
    assert!(dry.saga_id.is_empty());
    assert_eq!(dry.target_slot, SlotId::B as i32);
    assert_eq!(
        fs::read_to_string(dir.path().join("pisasu/slots.json")).unwrap(),
        slots_before_dry
    );
    assert_eq!(fs::read_to_string(&wal).unwrap(), wal_before_dry);

    // Stage -> rollback before commit (A2.3 bug fix): discards staging and keeps active slot A.
    let pre_staged = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: "0.2.0-aborted".to_owned(),
            expected_verity_root_hash: "d".repeat(64),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(pre_staged.staged);
    let aborted = pisasu
        .rollback_update(RollbackUpdateRequest {
            reason: "abort-staging".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(aborted.rolled_back);
    assert_eq!(aborted.restored_slot, SlotId::A as i32);
    let after_abort = pisasu
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(after_abort.active_slot, SlotId::A as i32);
    assert!(!after_abort.slots[1].bootable);
    assert_eq!(
        pisasu
            .commit_update(CommitUpdateRequest {
                saga_id: "after-abort".to_owned(),
                reboot_immediately: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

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

    // Mismatched saga_id must fail commit cleanly without flipping slot.
    assert_eq!(
        pisasu
            .commit_update(CommitUpdateRequest {
                saga_id: "wrong-saga-id".to_owned(),
                reboot_immediately: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let committed = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: staged.saga_id,
            reboot_immediately: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(committed.committed);
    assert_eq!(committed.next_boot_slot, SlotId::B as i32);
    assert_eq!(fs::read_to_string(&power_req).unwrap(), "reboot\n");

    // Pre-reboot commit MUST NOT flip active_slot; a second stage_update still targets inactive Slot B!
    let pre_reboot_status = pisasu
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pre_reboot_status.active_slot, SlotId::A as i32);
    assert!(!pre_reboot_status.boot_confirmed);

    let restaged = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: "0.2.1".to_owned(),
            expected_verity_root_hash: "e".repeat(64),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(restaged.target_slot, SlotId::B as i32);
    let recommitted = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: restaged.saga_id,
            reboot_immediately: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(recommitted.next_boot_slot, SlotId::B as i32);

    // Rollback cancels pending next_boot_slot without prematurely setting boot_confirmed = true.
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
    assert!(!status.boot_confirmed);

    // Post-reboot rollback (with no staged_slot or next_boot_slot) schedules opposite slot with boot_confirmed = false.
    let post_rb = pisasu
        .rollback_update(RollbackUpdateRequest {
            reason: "post-boot-failure".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(post_rb.restored_slot, SlotId::B as i32);
    assert!(
        !pisasu
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .boot_confirmed
    );

    // StorageService checks.
    let part = storage
        .get_state_partition_status(GetStatePartitionStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(part.total_bytes > 0);
    assert!(!part.filesystem.is_empty());
    assert!(!part.recovery_key_escrowed);

    // EscrowRecoveryKey round-trip unwrap + status flag + non-secret record check.
    let (wrap_pub_pem, wrap_priv_pem) = {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        (
            kp.public_key_pem().into_bytes(),
            kp.serialize_pem().into_bytes(),
        )
    };
    let escrowed = storage
        .escrow_recovery_key(quatiara::v0::EscrowRecoveryKeyRequest {
            wrapping_public_key_pem: wrap_pub_pem,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(escrowed.luks_keyslot, 1);
    assert_eq!(escrowed.key_fingerprint_sha256.len(), 64);
    let unwrapped = pisasud::escrow::unwrap_recovery_key_from_escrow(
        &escrowed.wrapped_recovery_key,
        &wrap_priv_pem,
    )
    .unwrap();
    assert_eq!(unwrapped.len(), 32);
    let part_after = storage
        .get_state_partition_status(GetStatePartitionStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(part_after.recovery_key_escrowed);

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

    assert_eq!(
        storage
            .pull_image(PullImageRequest {
                image_ref: "oci://local/test:1".to_owned(),
                expected_digest_sha256: String::new(),
                cosign_policy: None,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let artifact = dir.path().join("images/local-art.img");
    fs::write(&artifact, b"hello-ibitus-oci").unwrap();
    let art_digest = {
        use std::fmt::Write as _;
        let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"hello-ibitus-oci");
        let mut hex = String::with_capacity(64);
        for b in sum.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        format!("sha256:{hex}")
    };
    let pulled = storage
        .pull_image(PullImageRequest {
            image_ref: format!("file://{}", artifact.display()),
            expected_digest_sha256: art_digest,
            cosign_policy: None,
        })
        .await
        .unwrap()
        .into_inner()
        .image
        .unwrap();
    assert_eq!(pulled.size_bytes, 16);
    let _ = storage
        .pull_image(PullImageRequest {
            image_ref: "oci://local/test:2".to_owned(),
            expected_digest_sha256: format!("sha256:{}", "c".repeat(64)),
            cosign_policy: None,
        })
        .await
        .unwrap();
    assert!(pulled.digest_sha256.starts_with("sha256:"));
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
    assert_eq!(pruned_unused.removed_count, 2);
    let pruned = storage
        .prune_images(PruneImagesRequest { unused_only: false })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pruned.removed_count, 0);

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
