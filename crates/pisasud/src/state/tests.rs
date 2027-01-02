// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `pisasud::state` persistence, recovery, snapshots, `sysext`, and image pruning.

use std::sync::Arc;
use tecus::InMemorySagaStore;
use tempfile::tempdir;

use super::storage::{effective_block_size, pull_local_file_image};
use super::*;

#[test]
fn validates_verity_hashes_identifiers_sysfs_luks_and_tpm_seal() {
    assert!(validate_verity_hash(&"a".repeat(64)).is_ok());
    assert!(validate_verity_hash("short").is_err());
    assert!(validate_verity_hash(&"z".repeat(64)).is_err());
    assert!(validate_prefixed_digest(&format!("sha256:{}", "b".repeat(64))).is_ok());
    assert!(validate_prefixed_digest(&"b".repeat(64)).is_err());

    assert!(validate_identifier("vol-pg_01").is_ok());
    assert!(validate_identifier(&"a".repeat(64)).is_ok());
    assert!(validate_identifier(&"a".repeat(65)).is_err());
    assert!(validate_identifier("../escape").is_err());
    assert!(validate_identifier("").is_err());
    assert!(validate_identifier("UpperCase").is_err());
    assert_eq!(effective_block_size(4096, 8192), 4096);
    assert_eq!(effective_block_size(0, 8192), 8192);

    let dir = tempdir().unwrap();
    let sys_block = dir.path().join("sys_block");
    fs::create_dir_all(sys_block.join("dm-2/dm")).unwrap();
    fs::write(sys_block.join("dm-2/dev"), "254:2\n").unwrap();
    fs::write(sys_block.join("dm-2/dm/uuid"), "CRYPT-LUKS2-abc\n").unwrap();
    fs::create_dir_all(sys_block.join("dm-3/dm")).unwrap();
    fs::write(sys_block.join("dm-3/dev"), "254:3\n").unwrap();
    fs::write(sys_block.join("dm-3/dm/uuid"), "VERITY-root\n").unwrap();

    let sample_mountinfo = "\
24 1 254:0 / / ro,relatime shared:1 - erofs /dev/dm-0 ro\n\
31 24 252:6 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/vda6 rw\n";
    assert_eq!(
        detect_mount_for_path_with_sysfs(sample_mountinfo, Path::new("/etc/ibitus"), &sys_block),
        ("erofs".to_owned(), false)
    );
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            sample_mountinfo,
            Path::new("/var/lib/ibitus/volumes"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );

    let luks_mountinfo =
        "32 24 254:2 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/mapper/ibitus-state rw\n";
    assert_eq!(
        detect_mount_for_path_with_sysfs(luks_mountinfo, Path::new("/var/lib/ibitus"), &sys_block,),
        ("ext4".to_owned(), true)
    );

    // Non-CRYPT mapper device (dm-verity / LVM / arbitrary mapper) must NOT report encrypted.
    let verity_mountinfo =
        "33 24 254:3 / /var/lib/ibitus rw,nosuid,nodev - ext4 /dev/mapper/ibitus-state rw\n";
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            verity_mountinfo,
            Path::new("/var/lib/ibitus"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );
    let fallback_unencrypted = "34 24 254:9 / /var/lib/ibitus rw - ext4 /dev/mapper/vg-data rw\n";
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            fallback_unencrypted,
            Path::new("/var/lib/ibitus"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );
    // More-specific mount before `/` still wins longest-prefix match; spoofed mapper names must NOT report encrypted!
    let reversed_mountinfo = "\
31 24 252:6 / /var/lib/ibitus rw - ext4 /dev/mapper/crypt-data rw\n\
24 1 254:0 / / ro - erofs /dev/dm-0 ro\n";
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            reversed_mountinfo,
            Path::new("/var/lib/ibitus/sub"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            "35 24 254:99 / /var/lib/ibitus rw - ext4 /dev/mapper/luks-root rw\n",
            Path::new("/var/lib/ibitus"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );
    assert_eq!(
        detect_mount_for_path_with_sysfs(
            "36 24 254:98 / /var/lib/ibitus rw - ext4 /dev/dm-crypt-0 rw\n",
            Path::new("/var/lib/ibitus"),
            &sys_block,
        ),
        ("ext4".to_owned(), false)
    );
    let live_root = detect_mount_for_path(sample_mountinfo, Path::new("/etc/ibitus"));
    assert_eq!(live_root.0, "erofs");
    assert!(
        !detect_mount_for_path(
            "35 24 254:99 / /var/lib/ibitus rw - ext4 /dev/mapper/luks-root rw\n",
            Path::new("/var/lib/ibitus"),
        )
        .1
    );

    // Neither plaintext jwt-signer.pkcs8 nor aron/jwt-signer.sealed may report tpm_pcr_sealed: true;
    // only real LUKS sysfs CRYPT- + TPM device + pisasu/luks-tpm2.token qualifies.
    let state_root = dir.path().join("state_part");
    let mut st = PisasuState::open(
        &state_root,
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.1.0",
        &"0".repeat(64),
    )
    .unwrap();
    let mount_path = fs::canonicalize(&state_root).unwrap();
    let m_info = dir.path().join("mountinfo");
    fs::write(
        &m_info,
        format!(
            "40 1 254:2 / {} rw - ext4 /dev/mapper/ibitus-state rw\n",
            mount_path.display()
        ),
    )
    .unwrap();
    let fake_tpm = dir.path().join("tpmrm0");
    fs::write(&fake_tpm, b"").unwrap();
    st.mountinfo_path = m_info;
    st.sys_block_root = sys_block;
    st.tpm_device_path = fake_tpm;

    fs::create_dir_all(state_root.join("aron")).unwrap();
    fs::write(state_root.join("aron/jwt-signer.pkcs8"), b"raw").unwrap();
    fs::write(state_root.join("aron/jwt-signer.sealed"), b"sealed").unwrap();
    let unsealed_part = st.probe_state_partition().unwrap();
    assert!(unsealed_part.encrypted);
    assert!(!unsealed_part.tpm_pcr_sealed);

    fs::write(state_root.join("pisasu/luks-tpm2.token"), b"tpm2-token").unwrap();
    let sealed_part = st.probe_state_partition().unwrap();
    assert!(sealed_part.tpm_pcr_sealed);

    let entry = SlotEntry {
        slot: 2,
        active: true,
        bootable: true,
        os_version: "0.1.0-test".to_owned(),
        verity_root_hash: "c".repeat(64),
        boot_attempts_remaining: 3,
        security_epoch: 1,
    };
    let meta = SlotMetadata::from(&entry);
    assert_eq!(meta.slot, 2);
    assert!(meta.active);
    assert!(meta.bootable);
    assert_eq!(meta.os_version, "0.1.0-test");
    assert_eq!(meta.verity_root_hash, "c".repeat(64));
    assert_eq!(meta.boot_attempts_remaining, 3);
}

#[test]
fn persists_slots_volumes_and_real_digests_without_wedging() {
    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(store.clone()),
        "0.1.0",
        &"0".repeat(64),
    )
    .unwrap();

    fs::create_dir_all(dir.path().join("volumes/orphan-dir")).unwrap();
    assert!(state.create_volume("orphan-dir", 1024).is_err());
    // Orphaned directory alone can still be cleaned up via delete_volume.
    assert!(state.delete_volume("orphan-dir").unwrap());
    assert!(!dir.path().join("volumes/orphan-dir").exists());

    // Corrupt JSON inside volumes/ is warned/skipped instead of aborting list_volumes.
    fs::write(dir.path().join("volumes/corrupt.json"), "{bad json").unwrap();
    let vol = state.create_volume("pg-data", 1024 * 1024).unwrap();
    assert_eq!(vol.volume_id, "pg-data");
    assert!(state.create_volume("pg-data", 1024).is_err());
    assert_eq!(state.list_volumes().unwrap().len(), 1);
    fs::remove_file(dir.path().join("volumes/corrupt.json")).unwrap();

    let valid_digest = format!("sha256:{}", "a".repeat(64));
    assert!(matches!(
        state.pull_image("   ", &valid_digest),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        state.pull_image("oci://repo/../escape:1", &valid_digest),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        state.pull_image("file://relative/image.img", &valid_digest),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        state.pull_image(
            &format!("file://{}/../rootfs.img", dir.path().display()),
            &valid_digest
        ),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        state.pull_image(&format!("file://{}", dir.path().display()), &valid_digest),
        Err(StateError::InvalidIdentifier(_))
    ));
    // Remote and local file:// images require expected_digest_sha256; file:// is confined to <state_dir>/images/.
    let images_root = fs::canonicalize(dir.path().join("images")).unwrap();
    assert!(matches!(
        state.pull_image("oci://example/app:1", ""),
        Err(StateError::InvalidDigest(_))
    ));
    let outside_artifact = dir.path().join("outside.img");
    fs::write(&outside_artifact, b"secret-host-bytes").unwrap();
    assert!(matches!(
        state.pull_image(
            &format!("file://{}", outside_artifact.display()),
            &valid_digest
        ),
        Err(StateError::InvalidIdentifier(_))
    ));
    let symlink_artifact = dir.path().join("images/link.img");
    std::os::unix::fs::symlink(&outside_artifact, &symlink_artifact).unwrap();
    assert!(matches!(
        state.pull_image(
            &format!("file://{}", symlink_artifact.display()),
            &valid_digest
        ),
        Err(StateError::InvalidIdentifier(_))
    ));

    let artifact = dir.path().join("images/rootfs.img");
    fs::write(&artifact, b"ibitus-real-image-payload").unwrap();
    let file_uri = format!("file://{}", artifact.display());
    let expected_art_digest = {
        let sum = digest::digest(&digest::SHA256, b"ibitus-real-image-payload");
        let mut hex = String::with_capacity(64);
        for b in sum.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        format!("sha256:{hex}")
    };
    assert!(matches!(
        state.pull_image(&file_uri, ""),
        Err(StateError::InvalidDigest(_))
    ));
    let img1 = state.pull_image(&file_uri, &expected_art_digest).unwrap();
    assert_eq!(img1.size_bytes, 25);
    assert!(
        pull_local_file_image(
            &artifact.display().to_string(),
            &images_root,
            &expected_art_digest,
            25
        )
        .is_ok()
    );
    assert!(matches!(
        pull_local_file_image(
            &artifact.display().to_string(),
            &images_root,
            &expected_art_digest,
            24
        ),
        Err(StateError::PreconditionFailed(_))
    ));
    let medium_payload = vec![b'x'; 1_200_000];
    let medium_artifact = dir.path().join("images/medium-rootfs.img");
    fs::write(&medium_artifact, &medium_payload).unwrap();
    let medium_digest = {
        let sum = digest::digest(&digest::SHA256, &medium_payload);
        let mut hex = String::with_capacity(64);
        for b in sum.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        format!("sha256:{hex}")
    };
    assert!(
        state
            .pull_image(
                &format!("file://{}", medium_artifact.display()),
                &medium_digest
            )
            .is_ok()
    );
    assert!(validate_prefixed_digest(&img1.digest_sha256).is_ok());
    assert!(matches!(
        state.pull_image(&file_uri, &format!("sha256:{}", "0".repeat(64))),
        Err(StateError::InvalidDigest(_))
    ));

    let img2 = state
        .pull_image("oci://example/app:2", &format!("sha256:{}", "f".repeat(64)))
        .unwrap();
    assert_eq!(img2.digest_sha256, format!("sha256:{}", "f".repeat(64)));
    assert_eq!(img2.size_bytes, 0);

    // Volume exceeding free space fails closed.
    assert!(matches!(
        state.create_volume("too-huge", u64::MAX),
        Err(StateError::PreconditionFailed(_))
    ));

    // Seed ocad Cotis metadata referencing img1; prune_images(true) keeps img1 and removes unused entries.
    let cotis_meta_dir = dir.path().join("cotes/app-1");
    fs::create_dir_all(&cotis_meta_dir).unwrap();
    fs::write(
        cotis_meta_dir.join("meta.json"),
        serde_json::json!({ "spec": { "image_ref": file_uri } }).to_string(),
    )
    .unwrap();

    let reopened =
        PisasuState::open(dir.path(), SagaRunner::new(store), "9.9.9", "ignored").unwrap();
    assert_eq!(reopened.list_volumes().unwrap().len(), 1);
    assert_eq!(reopened.list_images().unwrap().len(), 3);

    let (removed, reclaimed) = reopened.prune_images(true).unwrap();
    assert_eq!((removed, reclaimed), (2, 1_200_000));
    assert_eq!(reopened.list_images().unwrap()[0].image_ref, file_uri);
    assert_eq!(reopened.prune_images(true).unwrap(), (0, 0));
    let (removed_all, reclaimed_all) = reopened.prune_images(false).unwrap();
    assert_eq!((removed_all, reclaimed_all), (1, 25));
    assert!(reopened.delete_volume("pg-data").unwrap());
    assert!(reopened.delete_volume("pg-data").is_err());

    // Invalid slots.json fails closed on open().
    let bad_dir = tempdir().unwrap();
    fs::create_dir_all(bad_dir.path().join("pisasu")).unwrap();
    let mut bad_slots = reopened.slots.lock().unwrap().clone();
    bad_slots.active_slot = 99;
    fs::write(
        bad_dir.path().join("pisasu/slots.json"),
        serde_json::to_string(&bad_slots).unwrap(),
    )
    .unwrap();
    assert!(
        PisasuState::open(
            bad_dir.path(),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.1.0",
            &"0".repeat(64)
        )
        .is_err()
    );
}

#[test]
fn recovers_incomplete_slot_saga_from_persisted_context() {
    use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(store.clone()),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap();
    let original = state.slots.lock().unwrap().clone();
    let snapshot = serde_json::to_value(&original).unwrap();

    // Mutate slots.json as if crashed mid-stage.
    {
        let mut guard = state.slots.lock().unwrap();
        guard.staged_slot = SlotId::B as i32;
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }
    let saga_id = SagaId::from_string("PISASU-CRASH-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "stage_update".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "write_staged_slot_metadata".to_owned(),
                context: Some(snapshot),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert_eq!(state.slots.lock().unwrap().staged_slot, 0);
}

#[test]
fn simulated_ab_upgrade_and_three_fail_rollback_migrates_state_bidirectionally() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("pisasu")).unwrap();
    fs::create_dir_all(dir.path().join("images")).unwrap();
    fs::create_dir_all(dir.path().join("volumes")).unwrap();

    // Seed v1 Slot A state without schema_version fields.
    let v1_slots = serde_json::json!({
        "active_slot": SlotId::A as i32,
        "boot_confirmed": true,
        "staged_slot": 0,
        "slots": [
            {
                "slot": SlotId::A as i32,
                "active": true,
                "bootable": true,
                "os_version": "0.1.0",
                "verity_root_hash": "a".repeat(64),
                "boot_attempts_remaining": 3
            },
            {
                "slot": SlotId::B as i32,
                "active": false,
                "bootable": false,
                "os_version": "",
                "verity_root_hash": "",
                "boot_attempts_remaining": 0
            }
        ]
    });
    fs::write(
        dir.path().join("pisasu/slots.json"),
        serde_json::to_string_pretty(&v1_slots).unwrap(),
    )
    .unwrap();

    let v1_images = serde_json::json!({
        "images": [
            {
                "image_ref": "oci://local/app:1",
                "digest_sha256": format!("sha256:{}", "b".repeat(64)),
                "size_bytes": 512,
                "pulled_unix_ms": 123
            }
        ]
    });
    fs::write(
        dir.path().join("images/registry.json"),
        serde_json::to_string_pretty(&v1_images).unwrap(),
    )
    .unwrap();

    let v1_vol = serde_json::json!({
        "volume_id": "vol-01",
        "size_bytes": 4096,
        "mount_path": dir.path().join("volumes/vol-01").display().to_string(),
        "encrypted": false
    });
    fs::write(
        dir.path().join("volumes/vol-01.json"),
        serde_json::to_string_pretty(&v1_vol).unwrap(),
    )
    .unwrap();

    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.1.0",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        state.slots.lock().unwrap().schema_version,
        SLOTS_SCHEMA_VERSION
    );
    assert_eq!(state.list_images().unwrap().len(), 1);
    assert_eq!(state.list_volumes().unwrap().len(), 1);

    // Stamp v2 forward-extension metadata on images and volumes before capturing the snapshot
    // so the 3-fail rollback exercises real v2 -> v1 -> v2 preservation across all stores.
    let mut img_v2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("images/registry.json")).unwrap())
            .unwrap();
    img_v2["schema_version"] = serde_json::json!(2);
    img_v2["policy_revision"] = serde_json::json!(7);
    fs::write(
        dir.path().join("images/registry.json"),
        serde_json::to_string_pretty(&img_v2).unwrap(),
    )
    .unwrap();
    let mut vol_v2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("volumes/vol-01.json")).unwrap())
            .unwrap();
    vol_v2["schema_version"] = serde_json::json!(2);
    vol_v2["migration_notes"] = serde_json::json!("slot-b-canary");
    fs::write(
        dir.path().join("volumes/vol-01.json"),
        serde_json::to_string_pretty(&vol_v2).unwrap(),
    )
    .unwrap();

    // Capture pre-upgrade snapshot and commit Slot B for next boot.
    let snap_id = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.slots[1].bootable = true;
        guard.slots[1].os_version = "0.2.0".to_owned();
        guard.slots[1].verity_root_hash = "c".repeat(64);
        guard.slots[1].boot_attempts_remaining = 3;
        guard.next_boot_slot = Some(SlotId::B as i32);
        guard.state_snapshot_id = Some(snap_id.clone());
        guard.rollback_schema_target = Some(1);
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }

    // Simulate 3 failed boots returning to Slot A.
    let report = state
        .reconcile_booted_slot(SlotId::A as i32)
        .unwrap()
        .expect("rollback report expected");
    assert_eq!(report.snapshot_id, snap_id);
    assert_eq!(report.target_schema_version, 1);
    assert!(
        report
            .downgraded_files
            .contains(&"pisasu/slots.json".to_owned())
    );
    assert!(
        report
            .downgraded_files
            .contains(&"images/registry.json".to_owned())
    );
    assert!(
        report
            .downgraded_files
            .contains(&"volumes/vol-01.json".to_owned())
    );

    let on_disk_slots: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state.slots_path()).unwrap()).unwrap();
    assert_eq!(on_disk_slots["schema_version"], 1);
    assert_eq!(on_disk_slots["active_slot"], SlotId::A as i32);
    assert_eq!(on_disk_slots["slots"][1]["boot_attempts_remaining"], 0);

    let on_disk_images: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("images/registry.json")).unwrap())
            .unwrap();
    assert_eq!(on_disk_images["schema_version"], 1);
    assert!(on_disk_images.get("policy_revision").is_none());
    assert_eq!(
        on_disk_images[tecus::FORWARD_EXTENSIONS_KEY]["policy_revision"],
        7
    );

    let on_disk_vol: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("volumes/vol-01.json")).unwrap())
            .unwrap();
    assert_eq!(on_disk_vol["schema_version"], 1);
    assert!(on_disk_vol.get("migration_notes").is_none());
    assert_eq!(
        on_disk_vol[tecus::FORWARD_EXTENSIONS_KEY]["migration_notes"],
        "slot-b-canary"
    );

    // Re-opening upgrades all downgraded files cleanly back to v2 without data loss.
    let reopened = PisasuState::open(
        dir.path(),
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.1.0",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        reopened.slots.lock().unwrap().schema_version,
        SLOTS_SCHEMA_VERSION
    );
    assert_eq!(
        reopened.list_images().unwrap()[0].image_ref,
        "oci://local/app:1"
    );
    assert_eq!(reopened.list_volumes().unwrap()[0].volume_id, "vol-01");
}

#[test]
fn recovers_incomplete_snapshot_staging_saga_and_removes_orphan() {
    use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(store.clone()),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap();
    let snap_id = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    let snap_path = state.snapshots_dir().join(format!("{snap_id}.json"));
    assert!(snap_path.exists());

    let saga_id = SagaId::from_string("PISASU-SNAP-CRASH-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "commit_update".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "stage_pre_upgrade_state_snapshot".to_owned(),
                context: Some(serde_json::json!({ "snapshot_id": snap_id })),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert!(!snap_path.exists());
}

#[test]
fn mounts_seals_cleans_up_and_rolls_back_detached_sysext_verity() {
    use aws_lc_rs::digest;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct VerityCheckingMounter {
        saw_verity_0400: AtomicBool,
        fail_mount: AtomicBool,
    }

    impl crate::sysext::SysextMounter for VerityCheckingMounter {
        fn mount_erofs_ro(
            &self,
            _name: &str,
            verified_image: &Path,
            _verity_root_hash: &str,
            _mount_path: &Path,
        ) -> Result<(), StateError> {
            let verity = PathBuf::from(format!("{}.verity", verified_image.display()));
            assert!(verity.is_file());
            assert_eq!(
                fs::metadata(&verity).unwrap().permissions().mode() & 0o777,
                0o400
            );
            self.saw_verity_0400.store(true, Ordering::SeqCst);
            if self.fail_mount.load(Ordering::SeqCst) {
                return Err(StateError::Io("injected mount failure".to_owned()));
            }
            Ok(())
        }

        fn unmount(&self, _name: &str, _mount_path: &Path) -> Result<(), StateError> {
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let allowed = dir.path().join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    let mut erofs = vec![0x12u8; 4_096];
    erofs[crate::sysext::EROFS_SUPER_OFFSET..crate::sysext::EROFS_SUPER_OFFSET + 4]
        .copy_from_slice(&crate::sysext::EROFS_SUPER_MAGIC_LE);
    let img_path = allowed.join("gpu-det.erofs");
    let verity_path = allowed.join("gpu-det.verity");
    fs::write(&img_path, &erofs).unwrap();

    let rng = SystemRandom::new();
    let salt_rand: aws_lc_rs::rand::Random<[u8; 32]> = aws_lc_rs::rand::generate(&rng).unwrap();
    let salt = salt_rand.expose();
    let mut sb = vec![0u8; 4_096];
    sb[0..8].copy_from_slice(crate::sysext::DM_VERITY_SUPER_MAGIC);
    sb[8..12].copy_from_slice(&1u32.to_le_bytes());
    sb[12..16].copy_from_slice(&1u32.to_le_bytes());
    sb[32..38].copy_from_slice(b"sha256");
    sb[64..68].copy_from_slice(&4_096u32.to_le_bytes());
    sb[68..72].copy_from_slice(&4_096u32.to_le_bytes());
    sb[72..80].copy_from_slice(&1u64.to_le_bytes());
    sb[80..82].copy_from_slice(&32u16.to_le_bytes());
    sb[88..120].copy_from_slice(&salt);
    fs::write(&verity_path, &sb).unwrap();

    let mut root_ctx = digest::Context::new(&digest::SHA256);
    root_ctx.update(&salt);
    root_ctx.update(&erofs);
    let root_digest = root_ctx.finish();
    let mut root_hex = String::with_capacity(64);
    for b in root_digest.as_ref() {
        root_hex.push_str(&format!("{b:02x}"));
    }

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut signers = BTreeMap::new();
    signers.insert(
        "det-1".to_owned(),
        STANDARD.encode(kp.public_key().as_ref()),
    );
    let img_digest = digest::digest(&digest::SHA256, &erofs);
    let msg =
        crate::sysext::canonical_sysext_signing_message("gpu-det", &root_hex, img_digest.as_ref());
    let sig = kp.sign(&msg);

    let mounter = Arc::new(VerityCheckingMounter {
        saw_verity_0400: AtomicBool::new(false),
        fail_mount: AtomicBool::new(true),
    });
    let state = PisasuState::open(
        dir.path().join("state"),
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap()
    .with_sysext_anchors(crate::ota::OtaTrustAnchors { signers })
    .with_sysext_allowed_root(&allowed)
    .with_sysext_mounter(mounter.clone());

    // Rollback removes BOTH staged .erofs and .erofs.verity on mount failure.
    assert!(
        state
            .mount_sysext_verified("gpu-det", &img_path, &root_hex, sig.as_ref())
            .is_err()
    );
    assert!(mounter.saw_verity_0400.load(Ordering::SeqCst));
    let staged_dir = dir.path().join("state/pisasu/sysexts-verified");
    assert_eq!(fs::read_dir(&staged_dir).unwrap().count(), 0);

    // Successful mount persists both paths; unmount removes both files.
    mounter.fail_mount.store(false, Ordering::SeqCst);
    let entry = state
        .mount_sysext_verified("gpu-det", &img_path, &root_hex, sig.as_ref())
        .unwrap();
    assert!(Path::new(&entry.staged_image_path).is_file());
    assert!(Path::new(&entry.staged_verity_path).is_file());
    assert!(state.unmount_sysext_entry("gpu-det").unwrap());
    assert!(!Path::new(&entry.staged_image_path).exists());
    assert!(!Path::new(&entry.staged_verity_path).exists());
}

#[test]
fn prune_images_unlinks_unreferenced_oci_blobs_and_preserves_shared_layers() {
    let dir = tempdir().unwrap();
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap();
    let blobs = dir.path().join("images/blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();

    let shared_hex = "1".repeat(64);
    let unique_hex = "2".repeat(64);
    let cfg_a_hex = "3".repeat(64);
    let cfg_b_hex = "4".repeat(64);
    let manifest_a = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": { "digest": format!("sha256:{cfg_a_hex}") },
        "layers": [{ "digest": format!("sha256:{shared_hex}") }]
    }))
    .unwrap();
    let manifest_b = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": { "digest": format!("sha256:{cfg_b_hex}") },
        "layers": [
            { "digest": format!("sha256:{shared_hex}") },
            { "digest": format!("sha256:{unique_hex}") }
        ]
    }))
    .unwrap();
    let manifest_a_hex = crate::ota::sha256_hex_lower(&manifest_a);
    let manifest_b_hex = crate::ota::sha256_hex_lower(&manifest_b);

    fs::write(blobs.join(&shared_hex), vec![7u8; 64]).unwrap();
    fs::write(blobs.join(&unique_hex), vec![8u8; 128]).unwrap();
    fs::write(blobs.join(&cfg_a_hex), vec![1u8; 16]).unwrap();
    fs::write(blobs.join(&cfg_b_hex), vec![2u8; 32]).unwrap();
    fs::write(blobs.join(&manifest_a_hex), &manifest_a).unwrap();
    fs::write(blobs.join(&manifest_b_hex), &manifest_b).unwrap();

    state
        .record_pulled_image(ImageEntry {
            image_ref: "oci://keep/app:1".to_owned(),
            digest_sha256: format!("sha256:{manifest_a_hex}"),
            size_bytes: 999,
            pulled_unix_ms: 1,
            signature_verified: false,
            verified_signer: String::new(),
            layer_digests: Vec::new(),
            last_used_unix_ms: 1,
        })
        .unwrap();
    state
        .record_pulled_image(ImageEntry {
            image_ref: "oci://drop/app:2".to_owned(),
            digest_sha256: format!("sha256:{manifest_b_hex}"),
            size_bytes: 999,
            pulled_unix_ms: 2,
            signature_verified: false,
            verified_signer: String::new(),
            layer_digests: Vec::new(),
            last_used_unix_ms: 2,
        })
        .unwrap();

    let cotis_dir = dir.path().join("cotes/keep-01");
    fs::create_dir_all(&cotis_dir).unwrap();
    fs::write(
        cotis_dir.join("meta.json"),
        serde_json::json!({ "spec": { "image_ref": "oci://keep/app:1" } }).to_string(),
    )
    .unwrap();

    let (removed, reclaimed) = state.prune_images(true).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(reclaimed, (manifest_b.len() as u64) + 32 + 128);
    assert!(blobs.join(&shared_hex).exists());
    assert!(blobs.join(&manifest_a_hex).exists());
    assert!(blobs.join(&cfg_a_hex).exists());
    assert!(!blobs.join(&manifest_b_hex).exists());
    assert!(!blobs.join(&cfg_b_hex).exists());
    assert!(!blobs.join(&unique_hex).exists());
}

#[test]
fn recovers_incomplete_sysext_mount_and_unmount_sagas() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

    struct CountingUnmounter(AtomicUsize);
    impl crate::sysext::SysextMounter for CountingUnmounter {
        fn mount_erofs_ro(
            &self,
            _name: &str,
            _verified_image: &Path,
            _verity_root_hash: &str,
            _mount_path: &Path,
        ) -> Result<(), StateError> {
            Ok(())
        }
        fn unmount(&self, _name: &str, _mount_path: &Path) -> Result<(), StateError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let unmounter = Arc::new(CountingUnmounter(AtomicUsize::new(0)));
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(store.clone()),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap()
    .with_sysext_mounter(unmounter.clone());

    let staged_dir = dir.path().join("pisasu/sysexts-verified");
    fs::create_dir_all(&staged_dir).unwrap();
    let staged_img = staged_dir.join("gpu-ext.123.erofs");
    let staged_ver = staged_dir.join("gpu-ext.123.erofs.verity");
    fs::write(&staged_img, b"img").unwrap();
    fs::write(&staged_ver, b"ver").unwrap();

    let mount_id = SagaId::from_string("SYSEXT-MOUNT-CRASH");
    store
        .append(SagaEvent::new(
            mount_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "mount_sysext".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            mount_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "mount_verified_sysext".to_owned(),
                context: Some(serde_json::json!({ "name": "gpu-ext" })),
            },
        ))
        .unwrap();

    let unmount_id = SagaId::from_string("SYSEXT-UNMOUNT-CRASH");
    store
        .append(SagaEvent::new(
            unmount_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "unmount_sysext".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            unmount_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "unmount_sysext".to_owned(),
                context: Some(serde_json::json!({ "name": "gpu-ext" })),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![mount_id, unmount_id]);
    assert!(report.failed.is_empty());
    assert_eq!(unmounter.0.load(Ordering::SeqCst), 2);
    assert!(!staged_img.exists());
    assert!(!staged_ver.exists());
}

#[test]
fn delete_volume_refuses_symlinks_unlinks_meta_first_and_recovery_cleans_orphaned_staged_uki() {
    use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(store.clone()),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap();

    // Symlinked metadata JSON must be rejected without touching the volume directory or target.
    let victim = dir.path().join("victim.json");
    fs::write(&victim, b"{}").unwrap();
    fs::create_dir_all(dir.path().join("volumes/sym-meta")).unwrap();
    std::os::unix::fs::symlink(&victim, dir.path().join("volumes/sym-meta.json")).unwrap();
    assert!(matches!(
        state.delete_volume("sym-meta"),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(victim.exists());
    assert!(dir.path().join("volumes/sym-meta").is_dir());

    // Symlinked data directory must be rejected without unlinking the metadata JSON or target.
    let outside_dir = dir.path().join("outside-data");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(dir.path().join("volumes/sym-dir.json"), b"{}").unwrap();
    std::os::unix::fs::symlink(&outside_dir, dir.path().join("volumes/sym-dir")).unwrap();
    assert!(matches!(
        state.delete_volume("sym-dir"),
        Err(StateError::InvalidIdentifier(_))
    ));
    assert!(outside_dir.is_dir());
    assert!(dir.path().join("volumes/sym-dir.json").is_file());

    // Normal volume creation + deletion removes both metadata and directory cleanly.
    let vol = state.create_volume("real-vol", 4_096).unwrap();
    assert_eq!(vol.volume_id, "real-vol");
    assert!(state.delete_volume("real-vol").unwrap());
    assert!(!dir.path().join("volumes/real-vol.json").exists());
    assert!(!dir.path().join("volumes/real-vol").exists());

    // Orphaned staged UKI is deleted when recovering an incomplete write_staged_slot_metadata saga.
    let staging_dir = dir.path().join("pisasu/ota-staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let orphan_uki = crate::ota::staged_uki_path(&staging_dir, SlotId::B as i32).unwrap();
    fs::write(&orphan_uki, b"orphan-uki").unwrap();
    let orig_slots = state.slots.lock().unwrap().clone();
    let snapshot = serde_json::to_value(&orig_slots).unwrap();

    let saga_id = SagaId::from_string("PISASU-STAGE-ORPHAN-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "stage_update".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "write_staged_slot_metadata".to_owned(),
                context: Some(snapshot),
            },
        ))
        .unwrap();
    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert!(!orphan_uki.exists());
}

#[test]
fn reconciles_post_first_boot_unconfirmed_and_confirmed_fallback_to_previous_slot() {
    let dir = tempdir().unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state =
        PisasuState::open(dir.path(), SagaRunner::new(store), "0.2.0", &"a".repeat(64)).unwrap();

    // Case 1: unconfirmed post-first-boot fallback (next_boot_slot cleared on first Slot B boot,
    // then 3 failed subsequent boots cause UEFI fallback to Slot A).
    let snap_id = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.slots[1].bootable = true;
        guard.slots[1].os_version = "0.3.0".to_owned();
        guard.slots[1].verity_root_hash = "b".repeat(64);
        guard.slots[1].boot_attempts_remaining = 3;
        guard.next_boot_slot = Some(SlotId::B as i32);
        guard.state_snapshot_id = Some(snap_id.clone());
        guard.rollback_schema_target = Some(1);
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }

    assert!(
        state
            .reconcile_booted_slot(SlotId::B as i32)
            .unwrap()
            .is_none()
    );
    {
        let guard = state.slots.lock().unwrap();
        assert_eq!(guard.active_slot, SlotId::B as i32);
        assert!(guard.next_boot_slot.is_none());
        assert!(!guard.boot_confirmed);
        assert_eq!(guard.state_snapshot_id.as_deref(), Some(snap_id.as_str()));
    }

    let report = state
        .reconcile_booted_slot(SlotId::A as i32)
        .unwrap()
        .expect("unconfirmed post-first-boot fallback must run backward migration");
    assert_eq!(report.snapshot_id, snap_id);
    assert!(
        report
            .downgraded_files
            .contains(&"pisasu/slots.json".to_owned())
    );
    {
        let guard = state.slots.lock().unwrap();
        assert_eq!(guard.active_slot, SlotId::A as i32);
        assert!(guard.slots[0].active);
        assert!(!guard.slots[1].active);
        assert_eq!(guard.slots[1].boot_attempts_remaining, 0);
        assert!(!guard.boot_confirmed);
        assert!(guard.state_snapshot_id.is_none());
    }
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state.slots_path()).unwrap()).unwrap();
    assert_eq!(on_disk["active_slot"], SlotId::A as i32);
    assert_eq!(on_disk["schema_version"], 1);

    // Case 2: confirmed steady-state fallback (next_boot_slot == None, boot_confirmed == true)
    // reconciles active_slot without running backward migration.
    let snap2 = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.schema_version = SLOTS_SCHEMA_VERSION;
        guard.active_slot = SlotId::B as i32;
        guard.next_boot_slot = None;
        guard.boot_confirmed = true;
        guard.slots[0].active = false;
        guard.slots[1].active = true;
        guard.slots[1].boot_attempts_remaining = 3;
        guard.state_snapshot_id = Some(snap2);
        guard.rollback_schema_target = Some(1);
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }

    assert!(
        state
            .reconcile_booted_slot(SlotId::A as i32)
            .unwrap()
            .is_none()
    );
    {
        let guard = state.slots.lock().unwrap();
        assert_eq!(guard.active_slot, SlotId::A as i32);
        assert!(guard.slots[0].active);
        assert!(!guard.slots[1].active);
        assert_eq!(guard.slots[1].boot_attempts_remaining, 0);
        assert!(!guard.boot_confirmed);
        assert!(guard.state_snapshot_id.is_none());
        assert_eq!(guard.schema_version, SLOTS_SCHEMA_VERSION);
    }
}

#[test]
fn rollback_restores_snapshot_when_disk_schema_exceeds_supported_version_and_preserves_forward_ext()
{
    let dir = tempdir().unwrap();
    let state = PisasuState::open(
        dir.path(),
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.2.0",
        &"a".repeat(64),
    )
    .unwrap();
    let img_path = dir.path().join("images/registry.json");
    let vol_path = dir.path().join("volumes/v1.json");
    fs::write(
        &img_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 2,
            "images": [{
                "image_ref": "oci://local/app:v1",
                "digest_sha256": format!("sha256:{}", "b".repeat(64)),
                "size_bytes": 128,
                "pulled_unix_ms": 10
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &vol_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 2,
            "volume_id": "v1",
            "size_bytes": 4096,
            "mount_path": dir.path().join("volumes/v1").display().to_string(),
            "encrypted": false
        }))
        .unwrap(),
    )
    .unwrap();

    let snap_id = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();

    // Simulate a newer slot writing an unsupported schema_version = 99 > current_version (3).
    fs::write(
        &img_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 99,
            "future_field": true,
            "images": []
        }))
        .unwrap(),
    )
    .unwrap();

    let report = state
        .apply_backward_migration_for_rollback(&snap_id, 1)
        .unwrap();
    assert!(
        report
            .downgraded_files
            .contains(&"images/registry.json".to_owned())
    );
    let restored: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&img_path).unwrap()).unwrap();
    assert_eq!(restored["schema_version"], 1);
    assert_eq!(restored["images"][0]["image_ref"], "oci://local/app:v1");

    // Verify _ibitus_forward_extensions round-trips on SlotState, ImageRegistry, and StoredVolume.
    let ext = serde_json::json!({ "future_flag": "keep-me" });
    let mut slots_val = serde_json::to_value(&*state.slots.lock().unwrap()).unwrap();
    slots_val["_ibitus_forward_extensions"] = ext.clone();
    let slots_rt: SlotState = serde_json::from_value(slots_val).unwrap();
    assert_eq!(
        serde_json::to_value(&slots_rt).unwrap()["_ibitus_forward_extensions"],
        ext
    );
    let img_rt: ImageRegistry = serde_json::from_value(serde_json::json!({
        "schema_version": IMAGES_SCHEMA_VERSION,
        "images": [],
        "_ibitus_forward_extensions": ext
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(&img_rt).unwrap()["_ibitus_forward_extensions"],
        ext
    );
    let vol_rt: StoredVolume = serde_json::from_value(serde_json::json!({
        "schema_version": VOLUME_SCHEMA_VERSION,
        "volume_id": "v1",
        "size_bytes": 4096,
        "mount_path": "/tmp/v1",
        "encrypted": false,
        "_ibitus_forward_extensions": ext
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(&vol_rt).unwrap()["_ibitus_forward_extensions"],
        ext
    );
}

#[test]
fn concurrent_mount_sysext_verified_serializes_per_name_without_unmount() {
    use aws_lc_rs::digest;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::BTreeMap;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct BarrierMounter {
        entered: AtomicUsize,
        unmounted: AtomicUsize,
        ready: Barrier,
        release: Barrier,
    }

    impl crate::sysext::SysextMounter for BarrierMounter {
        fn mount_erofs_ro(
            &self,
            _name: &str,
            _verified_image: &Path,
            _verity_root_hash: &str,
            _mount_path: &Path,
        ) -> Result<(), StateError> {
            if self.entered.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = self.ready.wait();
                let _ = self.release.wait();
            }
            Ok(())
        }

        fn unmount(&self, _name: &str, _mount_path: &Path) -> Result<(), StateError> {
            self.unmounted.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let allowed = dir.path().join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    let mut erofs = vec![0x12u8; 4_096];
    erofs[crate::sysext::EROFS_SUPER_OFFSET..crate::sysext::EROFS_SUPER_OFFSET + 4]
        .copy_from_slice(&crate::sysext::EROFS_SUPER_MAGIC_LE);
    let img_path = allowed.join("race-ext.erofs");
    let verity_path = allowed.join("race-ext.verity");
    fs::write(&img_path, &erofs).unwrap();

    let rng = SystemRandom::new();
    let salt_rand: aws_lc_rs::rand::Random<[u8; 32]> = aws_lc_rs::rand::generate(&rng).unwrap();
    let salt = salt_rand.expose();
    let mut sb = vec![0u8; 4_096];
    sb[0..8].copy_from_slice(crate::sysext::DM_VERITY_SUPER_MAGIC);
    sb[8..12].copy_from_slice(&1u32.to_le_bytes());
    sb[12..16].copy_from_slice(&1u32.to_le_bytes());
    sb[32..38].copy_from_slice(b"sha256");
    sb[64..68].copy_from_slice(&4_096u32.to_le_bytes());
    sb[68..72].copy_from_slice(&4_096u32.to_le_bytes());
    sb[72..80].copy_from_slice(&1u64.to_le_bytes());
    sb[80..82].copy_from_slice(&32u16.to_le_bytes());
    sb[88..120].copy_from_slice(&salt);
    fs::write(&verity_path, &sb).unwrap();

    let mut root_ctx = digest::Context::new(&digest::SHA256);
    root_ctx.update(&salt);
    root_ctx.update(&erofs);
    let root_digest = root_ctx.finish();
    let mut root_hex = String::with_capacity(64);
    for b in root_digest.as_ref() {
        let _ = write!(root_hex, "{b:02x}");
    }

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut signers = BTreeMap::new();
    signers.insert(
        "det-1".to_owned(),
        STANDARD.encode(kp.public_key().as_ref()),
    );
    let img_digest = digest::digest(&digest::SHA256, &erofs);
    let msg =
        crate::sysext::canonical_sysext_signing_message("race-ext", &root_hex, img_digest.as_ref());
    let sig = kp.sign(&msg);

    let mounter = Arc::new(BarrierMounter {
        entered: AtomicUsize::new(0),
        unmounted: AtomicUsize::new(0),
        ready: Barrier::new(2),
        release: Barrier::new(2),
    });
    let state = Arc::new(
        PisasuState::open(
            dir.path().join("state"),
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            "0.2.0",
            &"1".repeat(64),
        )
        .unwrap()
        .with_sysext_anchors(crate::ota::OtaTrustAnchors { signers })
        .with_sysext_allowed_root(&allowed)
        .with_sysext_mounter(mounter.clone()),
    );

    let (r1, r2) = std::thread::scope(|s| {
        let st1 = Arc::clone(&state);
        let st2 = Arc::clone(&state);
        let img1 = img_path.clone();
        let img2 = img_path.clone();
        let root1 = root_hex.clone();
        let root2 = root_hex.clone();
        let sig1 = sig.as_ref().to_vec();
        let sig2 = sig.as_ref().to_vec();
        let m_rel = Arc::clone(&mounter);
        let h1 = s.spawn(move || st1.mount_sysext_verified("race-ext", &img1, &root1, &sig1));
        m_rel.ready.wait();
        let h2 = s.spawn(move || st2.mount_sysext_verified("race-ext", &img2, &root2, &sig2));
        // Give the second thread time to block on sysext_name_lock before releasing the first.
        std::thread::sleep(std::time::Duration::from_millis(50));
        m_rel.release.wait();
        (h1.join().unwrap(), h2.join().unwrap())
    });

    assert!(r1.is_ok());
    assert!(matches!(r2, Err(StateError::AlreadyExists(_))));
    assert_eq!(mounter.entered.load(Ordering::SeqCst), 1);
    assert_eq!(mounter.unmounted.load(Ordering::SeqCst), 0);
}
