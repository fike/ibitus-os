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

struct MockRecoveryKeyEnroller;

impl pisasud::escrow::RecoveryKeyEnroller for MockRecoveryKeyEnroller {
    fn enroll_recovery_key(
        &self,
        _recovery_key: &[u8],
        keyslot: u32,
    ) -> Result<u32, pisasud::state::StateError> {
        Ok(keyslot)
    }
}

fn setup_signed_ota_state(
    state: &mut PisasuState,
    root: &std::path::Path,
) -> (std::path::PathBuf, aws_lc_rs::signature::Ed25519KeyPair) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use pisasud::ota::{OtaConfig, OtaSlotTargets, OtaTrustAnchors};
    use std::collections::BTreeMap;

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut signers = BTreeMap::new();
    signers.insert(
        "ota-e2e".to_owned(),
        STANDARD.encode(kp.public_key().as_ref()),
    );
    let anchors_path = root.join("ota-anchors.json");
    fs::write(
        &anchors_path,
        serde_json::to_vec(&OtaTrustAnchors { signers }).unwrap(),
    )
    .unwrap();
    let ota_src = root.join("ota-src");
    fs::create_dir_all(&ota_src).unwrap();
    let esp_linux = root.join("esp/EFI/Linux");
    fs::create_dir_all(&esp_linux).unwrap();
    state.ota_config = OtaConfig {
        trust_anchors_path: Some(anchors_path),
        slot_targets: OtaSlotTargets {
            root_a: root.join("slot-a.erofs"),
            verity_a: root.join("slot-a.verity"),
            root_b: root.join("slot-b.erofs"),
            verity_b: root.join("slot-b.verity"),
            esp_linux_dir: esp_linux,
        },
        allowed_file_root: Some(ota_src.clone()),
    };
    (ota_src, kp)
}

fn write_signed_manifest(
    ota_src: &std::path::Path,
    kp: &aws_lc_rs::signature::Ed25519KeyPair,
    name: &str,
    version: &str,
    verity_hash: &str,
    epoch: u64,
) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use pisasud::ota::{
        OtaTargetManifest, SignedOtaManifest, canonical_ota_signing_message, sha256_hex_lower,
    };

    let root_src = ota_src.join(format!("{name}-root.erofs"));
    let verity_src = ota_src.join(format!("{name}-verity.img"));
    let uki_src = ota_src.join(format!("{name}-slot.efi"));
    fs::write(&root_src, b"slot-rootfs-payload").unwrap();
    fs::write(&verity_src, b"slot-verity-payload").unwrap();
    fs::write(&uki_src, b"slot-uki-payload").unwrap();
    let manifest = OtaTargetManifest {
        schema_version: 1,
        target_version: version.to_owned(),
        security_epoch: epoch,
        expires_unix_ms: 1_950_000_000_000,
        rootfs_sha256: sha256_hex_lower(b"slot-rootfs-payload"),
        verity_sha256: sha256_hex_lower(b"slot-verity-payload"),
        uki_sha256: sha256_hex_lower(b"slot-uki-payload"),
        verity_root_hash: verity_hash.to_owned(),
        rootfs_uri: format!("file://{}", root_src.display()),
        verity_uri: format!("file://{}", verity_src.display()),
        uki_uri: format!("file://{}", uki_src.display()),
        pcr_policy_entry: None,
    };
    let sig_msg = canonical_ota_signing_message(&manifest).unwrap();
    let sig = kp.sign(&sig_msg);
    let signed = SignedOtaManifest {
        key_id: "ota-e2e".to_owned(),
        signature_b64: STANDARD.encode(sig.as_ref()),
        manifest,
    };
    let path = ota_src.join(format!("{name}.json"));
    fs::write(&path, serde_json::to_vec(&signed).unwrap()).unwrap();
    format!("file://{}", path.display())
}

#[tokio::test]
async fn pisasu_ab_lifecycle_and_storage_persist_over_uds() {
    let dir = tempdir().unwrap();
    let wal = dir.path().join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let mut state =
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.1.0", &"1".repeat(64)).unwrap();
    let (ota_src, ota_kp) = setup_signed_ota_state(&mut state, dir.path());
    let power_req = dir.path().join("run/power.request");
    state.power_request_path = Some(power_req.clone());
    // Fail-closed escrow check before wiring mock enroller.
    let wrap_pub_check = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .public_key_pem()
        .into_bytes();
    assert!(state.escrow_recovery_key(&wrap_pub_check).is_err());
    assert!(!dir.path().join("pisasu/recovery-escrow.json").exists());
    state.recovery_key_enroller = Arc::new(MockRecoveryKeyEnroller);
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

    // Bare non-URI tuf_target rejected fail-closed.
    assert_eq!(
        pisasu
            .stage_update(StageUpdateRequest {
                tuf_target: "0.2.0".to_owned(),
                expected_verity_root_hash: "a".repeat(64),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let dry_uri = write_signed_manifest(&ota_src, &ota_kp, "dry", "0.2.0", &"a".repeat(64), 1);
    let aborted_uri = write_signed_manifest(
        &ota_src,
        &ota_kp,
        "aborted",
        "0.2.0-aborted",
        &"d".repeat(64),
        1,
    );
    let staged_uri = write_signed_manifest(&ota_src, &ota_kp, "v020", "0.2.0", &"b".repeat(64), 1);
    let restaged_uri =
        write_signed_manifest(&ota_src, &ota_kp, "v021", "0.2.1", &"e".repeat(64), 2);

    // dry_run=true must leave slots.json and WAL untouched.
    let slots_before_dry = fs::read_to_string(dir.path().join("pisasu/slots.json")).unwrap();
    let wal_before_dry = fs::read_to_string(&wal).unwrap();
    let dry = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: dry_uri,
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
            tuf_target: aborted_uri,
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
            tuf_target: staged_uri,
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
            tuf_target: restaged_uri,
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
        .prune_images(PruneImagesRequest {
            unused_only: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pruned_unused.removed_count, 2);
    let usage = storage
        .get_storage_disk_usage(quatiara::v0::GetStorageDiskUsageRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(usage.total_bytes > 0);
    let pruned = storage
        .prune_images(PruneImagesRequest {
            unused_only: false,
            ..Default::default()
        })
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

struct MockSysextMounter {
    mounted: std::sync::Mutex<Vec<std::path::PathBuf>>,
    unmounted: std::sync::Mutex<Vec<std::path::PathBuf>>,
}

impl pisasud::sysext::SysextMounter for MockSysextMounter {
    fn mount_erofs_ro(
        &self,
        _name: &str,
        _verified_image: &std::path::Path,
        _verity_root_hash: &str,
        mount_path: &std::path::Path,
    ) -> Result<(), pisasud::state::StateError> {
        fs::create_dir_all(mount_path)
            .map_err(|e| pisasud::state::StateError::Io(e.to_string()))?;
        self.mounted.lock().unwrap().push(mount_path.to_path_buf());
        Ok(())
    }

    fn unmount(
        &self,
        _name: &str,
        mount_path: &std::path::Path,
    ) -> Result<(), pisasud::state::StateError> {
        self.unmounted
            .lock()
            .unwrap()
            .push(mount_path.to_path_buf());
        Ok(())
    }
}

#[tokio::test]
async fn pisasud_e2e_signed_ota_oci_cosign_and_sysext() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use pisasud::ota::{
        OtaConfig, OtaSlotTargets, OtaTargetManifest, OtaTrustAnchors, SignedOtaManifest,
        canonical_ota_signing_message, sha256_hex_lower,
    };
    use pisasud::sysext::{
        EROFS_SUPER_MAGIC_LE, EROFS_SUPER_OFFSET, canonical_sysext_signing_message,
    };
    use quatiara::v0::{
        CosignVerificationPolicy, ListSysextsRequest, MountSysextRequest, UnmountSysextRequest,
    };
    use rcgen::SigningKey as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let wal = dir.path().join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let mut state =
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.1.0", &"1".repeat(64)).unwrap();

    // Configure signed OTA trust anchors + temp slot targets + ESP Linux dir.
    let ota_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let ota_kp = Ed25519KeyPair::from_pkcs8(ota_pkcs8.as_ref()).unwrap();
    let mut ota_signers = BTreeMap::new();
    ota_signers.insert(
        "ota-e2e".to_owned(),
        STANDARD.encode(ota_kp.public_key().as_ref()),
    );
    let anchors_path = dir.path().join("ota-anchors.json");
    fs::write(
        &anchors_path,
        serde_json::to_vec(&OtaTrustAnchors {
            signers: ota_signers.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    let ota_src = dir.path().join("ota-src");
    fs::create_dir_all(&ota_src).unwrap();
    let esp_linux = dir.path().join("esp/EFI/Linux");
    fs::create_dir_all(&esp_linux).unwrap();
    state.ota_config = OtaConfig {
        trust_anchors_path: Some(anchors_path),
        slot_targets: OtaSlotTargets {
            root_a: dir.path().join("slot-a.erofs"),
            verity_a: dir.path().join("slot-a.verity"),
            root_b: dir.path().join("slot-b.erofs"),
            verity_b: dir.path().join("slot-b.verity"),
            esp_linux_dir: esp_linux.clone(),
        },
        allowed_file_root: Some(ota_src.clone()),
    };

    // Configure sysext anchors + mock mounter.
    let mounter = Arc::new(MockSysextMounter {
        mounted: Mutex::new(Vec::new()),
        unmounted: Mutex::new(Vec::new()),
    });
    state.sysext_anchors = OtaTrustAnchors {
        signers: ota_signers,
    };
    state.sysext_mounter = Arc::clone(&mounter) as Arc<dyn pisasud::sysext::SysextMounter>;

    let state = Arc::new(state);
    let uds = dir.path().join("pisasud-w2c6.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let channel = connect_uds(uds).await;
    let mut pisasu = PisasuServiceClient::new(channel.clone());
    let mut storage = StorageServiceClient::new(channel);

    // 1. Signed file:// OTA stage + systemd-boot +3 counter + ConfirmBootHealth promotion.
    let root_src = ota_src.join("root-b.erofs");
    let verity_src = ota_src.join("verity-b.img");
    let uki_src = ota_src.join("ibitus-slot-b.efi");
    fs::write(&root_src, b"slot-b-rootfs").unwrap();
    fs::write(&verity_src, b"slot-b-verity").unwrap();
    fs::write(&uki_src, b"slot-b-uki").unwrap();
    let verity_hash = "b".repeat(64);
    let manifest = OtaTargetManifest {
        schema_version: 1,
        target_version: "0.2.0".to_owned(),
        security_epoch: 1,
        expires_unix_ms: 1_950_000_000_000,
        rootfs_sha256: sha256_hex_lower(b"slot-b-rootfs"),
        verity_sha256: sha256_hex_lower(b"slot-b-verity"),
        uki_sha256: sha256_hex_lower(b"slot-b-uki"),
        verity_root_hash: verity_hash.clone(),
        rootfs_uri: format!("file://{}", root_src.display()),
        verity_uri: format!("file://{}", verity_src.display()),
        uki_uri: format!("file://{}", uki_src.display()),
        pcr_policy_entry: None,
    };
    let sig_msg = canonical_ota_signing_message(&manifest).unwrap();
    let sig = ota_kp.sign(&sig_msg);
    let signed = SignedOtaManifest {
        key_id: "ota-e2e".to_owned(),
        signature_b64: STANDARD.encode(sig.as_ref()),
        manifest,
    };
    let manifest_path = ota_src.join("update.json");
    fs::write(&manifest_path, serde_json::to_vec(&signed).unwrap()).unwrap();

    // Tampered manifest fails closed.
    let mut bad_signed = signed;
    bad_signed.manifest.target_version = "9.9.9".to_owned();
    let bad_manifest_path = ota_src.join("bad-update.json");
    fs::write(&bad_manifest_path, serde_json::to_vec(&bad_signed).unwrap()).unwrap();
    assert_eq!(
        pisasu
            .stage_update(StageUpdateRequest {
                tuf_target: format!("file://{}", bad_manifest_path.display()),
                expected_verity_root_hash: verity_hash.clone(),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let staged = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: format!("file://{}", manifest_path.display()),
            expected_verity_root_hash: verity_hash.clone(),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(staged.staged);
    assert_eq!(staged.target_slot, SlotId::B as i32);
    assert_eq!(
        fs::read(dir.path().join("slot-b.erofs")).unwrap(),
        b"slot-b-rootfs"
    );
    // ESP UKI must NOT be written before CommitUpdate, and staged_saga_id is persisted atomically.
    assert!(!esp_linux.join("ibitus-slot-b+3.efi").exists());
    let slots_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("pisasu/slots.json")).unwrap())
            .unwrap();
    assert_eq!(
        slots_doc.get("staged_saga_id").and_then(|v| v.as_str()),
        Some(staged.saga_id.as_str())
    );

    // CommitUpdate atomically installs ibitus-slot-b+3.efi; pre-reboot RollbackUpdate removes it.
    let committed_b = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: staged.saga_id,
            reboot_immediately: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(committed_b.committed);
    assert!(esp_linux.join("ibitus-slot-b+3.efi").exists());
    let slot_status = pisasu
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(slot_status.slots[1].boot_attempts_remaining, 3);
    let rb_b = pisasu
        .rollback_update(RollbackUpdateRequest {
            reason: "pre-reboot-cancel".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rb_b.rolled_back);
    assert!(!esp_linux.join("ibitus-slot-b+3.efi").exists());

    // ConfirmBootHealth fails closed BEFORE updating boot_confirmed/min_security_epoch if ESP UKI
    // target is a symlink, then succeeds once replaced with a regular file.
    let victim_uki = dir.path().join("victim-uki.efi");
    fs::write(&victim_uki, b"untouched").unwrap();
    std::os::unix::fs::symlink(&victim_uki, esp_linux.join("ibitus-slot-a.efi")).unwrap();
    fs::write(esp_linux.join("ibitus-slot-a+2-1.efi"), b"slot-a-uki").unwrap();
    assert_eq!(
        pisasu
            .confirm_boot_health(ConfirmBootHealthRequest {
                notes: "must-fail".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(
        !pisasu
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .boot_confirmed
    );
    fs::remove_file(esp_linux.join("ibitus-slot-a.efi")).unwrap();

    let confirmed = pisasu
        .confirm_boot_health(ConfirmBootHealthRequest {
            notes: "e2e-ok".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(confirmed.confirmed);
    assert!(esp_linux.join("ibitus-slot-a.efi").exists());
    assert!(!esp_linux.join("ibitus-slot-a+2-1.efi").exists());

    // 2. Loopback OCI Distribution v2 + Cosign verified pull and wrong-key rejection.
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cfg_bytes = br#"{"architecture":"amd64"}"#.to_vec();
    let layer_bytes = b"e2e-layer-payload".to_vec();
    let cfg_hex = sha256_hex_lower(&cfg_bytes);
    let layer_hex = sha256_hex_lower(&layer_bytes);
    let oci_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "digest": format!("sha256:{cfg_hex}"), "size": cfg_bytes.len() },
        "layers": [{ "digest": format!("sha256:{layer_hex}"), "size": layer_bytes.len() }]
    }))
    .unwrap();
    let manifest_hex = sha256_hex_lower(&oci_manifest);
    let manifest_digest = format!("sha256:{manifest_hex}");
    let simple_signing = serde_json::to_vec(&serde_json::json!({
        "critical": {
            "identity": { "docker-reference": "127.0.0.1/ibitus/demo" },
            "image": { "docker-manifest-digest": manifest_digest },
            "type": "cosign container image signature"
        }
    }))
    .unwrap();
    let cosign_sig = kp.sign(&simple_signing).unwrap();
    let ss_hex = sha256_hex_lower(&simple_signing);
    let sig_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "digest": format!("sha256:{ss_hex}"),
            "size": simple_signing.len(),
            "annotations": {
                "dev.cosignproject.cosign/signature": STANDARD.encode(&cosign_sig)
            }
        }]
    }))
    .unwrap();

    let oci_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oci_addr = oci_listener.local_addr().unwrap();
    let srv_m = oci_manifest;
    let srv_c = cfg_bytes;
    let srv_l = layer_bytes;
    let srv_sm = sig_manifest;
    let srv_ss = simple_signing;
    let oci_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = oci_listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let first = String::from_utf8_lossy(&req_buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let path = first.split_whitespace().nth(1).unwrap_or("");
            let (code, body) = if path == "/v2/ibitus/demo/manifests/v1" {
                (200, srv_m.as_slice())
            } else if path == format!("/v2/ibitus/demo/manifests/sha256-{manifest_hex}.sig") {
                (200, srv_sm.as_slice())
            } else if path == format!("/v2/ibitus/demo/blobs/sha256:{cfg_hex}") {
                (200, srv_c.as_slice())
            } else if path == format!("/v2/ibitus/demo/blobs/sha256:{layer_hex}") {
                (200, srv_l.as_slice())
            } else if path == format!("/v2/ibitus/demo/blobs/sha256:{ss_hex}") {
                (200, srv_ss.as_slice())
            } else {
                (404, b"not found".as_slice())
            };
            let hdr = format!(
                "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });

    let img_ref = format!("http://{oci_addr}/ibitus/demo:v1");
    let pulled = storage
        .pull_image(PullImageRequest {
            image_ref: img_ref.clone(),
            expected_digest_sha256: manifest_digest.clone(),
            cosign_policy: Some(CosignVerificationPolicy {
                required: true,
                trusted_public_key_pem: kp.public_key_pem().into_bytes(),
                ..CosignVerificationPolicy::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .image
        .unwrap();
    assert!(pulled.signature_verified);
    assert!(pulled.verified_signer.starts_with("key:sha256:"));

    let wrong_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        storage
            .pull_image(PullImageRequest {
                image_ref: img_ref,
                expected_digest_sha256: manifest_digest,
                cosign_policy: Some(CosignVerificationPolicy {
                    required: true,
                    trusted_public_key_pem: wrong_kp.public_key_pem().into_bytes(),
                    ..CosignVerificationPolicy::default()
                }),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    oci_srv.abort();

    // 3. Signed immutable EROFS sysext mount -> list -> unmount + unsigned rejection.
    let mut erofs = vec![0x01u8; 4_096];
    erofs[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
    let sysext_img = dir.path().join("images/gpu-ext.erofs");
    fs::write(&sysext_img, &erofs).unwrap();
    let sysext_verity = "f".repeat(64);
    let img_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &erofs);
    let sysext_msg =
        canonical_sysext_signing_message("gpu-ext", &sysext_verity, img_digest.as_ref());
    let sysext_sig = ota_kp.sign(&sysext_msg);

    assert_eq!(
        pisasu
            .mount_sysext(MountSysextRequest {
                name: "gpu-ext".to_owned(),
                image_path: sysext_img.display().to_string(),
                expected_verity_root_hash: sysext_verity.clone(),
                signature: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let mounted = pisasu
        .mount_sysext(MountSysextRequest {
            name: "gpu-ext".to_owned(),
            image_path: sysext_img.display().to_string(),
            expected_verity_root_hash: sysext_verity.clone(),
            signature: sysext_sig.as_ref().to_vec(),
        })
        .await
        .unwrap()
        .into_inner()
        .sysext
        .unwrap();
    assert!(mounted.verified);
    assert!(mounted.mounted);
    assert_eq!(mounter.mounted.lock().unwrap().len(), 1);

    // Duplicate mount of an already-mounted sysext fails closed.
    assert_eq!(
        pisasu
            .mount_sysext(MountSysextRequest {
                name: "gpu-ext".to_owned(),
                image_path: sysext_img.display().to_string(),
                expected_verity_root_hash: sysext_verity.clone(),
                signature: sysext_sig.as_ref().to_vec(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let listed = pisasu
        .list_sysexts(ListSysextsRequest {})
        .await
        .unwrap()
        .into_inner()
        .sysexts;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "gpu-ext");

    let unmounted = pisasu
        .unmount_sysext(UnmountSysextRequest {
            name: "gpu-ext".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(unmounted.unmounted);
    assert_eq!(mounter.unmounted.lock().unwrap().len(), 1);

    let listed_after = pisasu
        .list_sysexts(ListSysextsRequest {})
        .await
        .unwrap()
        .into_inner()
        .sysexts;
    assert!(!listed_after[0].mounted);

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn sr9_confirm_boot_health_slot_validation_and_stage_failure_cleans_orphaned_uki() {
    use tecus::{SagaError, SagaEvent, SagaStore};

    let dir = tempdir().unwrap();
    let wal = dir.path().join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
    let mut state =
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.2.0", &"1".repeat(64)).unwrap();
    let (ota_src, ota_kp) = setup_signed_ota_state(&mut state, dir.path());
    let esp_linux = state.ota_config.slot_targets.esp_linux_dir.clone();
    let state = Arc::new(state);

    let uds = dir.path().join("pisasud-sr9.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&state), std::future::pending());
    let mut pisasu = PisasuServiceClient::new(connect_uds(uds).await);

    // Stage + commit Slot B (epoch 2) while active_slot is still A.
    let v_hash = "2".repeat(64);
    let uri_b = write_signed_manifest(&ota_src, &ota_kp, "sr9-b", "0.3.0", &v_hash, 2);
    let staged = pisasu
        .stage_update(StageUpdateRequest {
            tuf_target: uri_b,
            expected_verity_root_hash: v_hash,
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    let _ = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: staged.saga_id,
            reboot_immediately: false,
        })
        .await
        .unwrap();

    // ConfirmBootHealth before reboot must fail closed without touching ESP UKI or epoch.
    fs::write(esp_linux.join("ibitus-slot-a+2-1.efi"), b"slot-a-uki").unwrap();
    assert_eq!(
        pisasu
            .confirm_boot_health(ConfirmBootHealthRequest {
                notes: "too-early".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(esp_linux.join("ibitus-slot-a+2-1.efi").exists());
    assert_eq!(state.slots.lock().unwrap().min_security_epoch, 0);
    assert!(!state.slots.lock().unwrap().boot_confirmed);

    // Booted slot mismatch (active_slot=B, booted_slot=A) must fail closed without promoting epoch.
    {
        let mut guard = state.slots.lock().unwrap();
        guard.active_slot = SlotId::B as i32;
        guard.next_boot_slot = None;
        guard.slots[0].active = false;
        guard.slots[1].active = true;
        guard.slots[1].bootable = true;
        guard.slots[1].security_epoch = 3;
    }
    state.set_booted_slot(SlotId::A as i32);
    assert_eq!(
        pisasu
            .confirm_boot_health(ConfirmBootHealthRequest {
                notes: "wrong-slot".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(state.slots.lock().unwrap().min_security_epoch, 0);

    // Matching booted_slot=B succeeds and promotes min_security_epoch to 3.
    state.set_booted_slot(SlotId::B as i32);
    let ok = pisasu
        .confirm_boot_health(ConfirmBootHealthRequest {
            notes: "slot-b-healthy".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ok.confirmed);
    assert_eq!(ok.confirmed_slot, SlotId::B as i32);
    assert_eq!(state.slots.lock().unwrap().min_security_epoch, 3);
    handle.shutdown().await.unwrap();

    // Failing SagaStore during stage_update removes orphaned staged UKI cleanly.
    struct FailingSagaStore;
    impl SagaStore for FailingSagaStore {
        fn append(&self, _event: SagaEvent) -> Result<(), SagaError> {
            Err(SagaError::Io(std::io::Error::other("injected wal failure")))
        }
        fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError> {
            Ok(Vec::new())
        }
    }

    let dir2 = tempdir().unwrap();
    let mut state2 = PisasuState::open(
        dir2.path(),
        SagaRunner::new(Arc::new(FailingSagaStore)),
        "0.2.0",
        &"1".repeat(64),
    )
    .unwrap();
    let (ota_src2, ota_kp2) = setup_signed_ota_state(&mut state2, dir2.path());
    let state2 = Arc::new(state2);
    let uds2 = dir2.path().join("pisasud-sr9-fail.sock");
    let listener2 = UnixListener::bind(&uds2).unwrap();
    let handle2 = serve_uds_with_shutdown(listener2, state2, std::future::pending());
    let mut pisasu2 = PisasuServiceClient::new(connect_uds(uds2).await);

    let v_hash2 = "4".repeat(64);
    let uri_fail = write_signed_manifest(&ota_src2, &ota_kp2, "sr9-fail", "0.3.1", &v_hash2, 2);
    assert_eq!(
        pisasu2
            .stage_update(StageUpdateRequest {
                tuf_target: uri_fail,
                expected_verity_root_hash: v_hash2,
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Internal
    );
    let orphan_uki =
        pisasud::ota::staged_uki_path(&dir2.path().join("pisasu/ota-staging"), SlotId::B as i32)
            .unwrap();
    assert!(!orphan_uki.exists());
    handle2.shutdown().await.unwrap();
}
