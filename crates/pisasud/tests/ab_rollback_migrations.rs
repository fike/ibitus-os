// SPDX-License-Identifier: Apache-2.0
//! Bidirectional `tecus::MigrationRegistry` round-trip and A/B rollback integration tests (`#159`).

use std::fs;
use std::sync::Arc;

use pisasud::migrations::{
    IMAGES_SCHEMA_VERSION, NODE_CONFIG_SCHEMA_VERSION, SLOTS_SCHEMA_VERSION, VOLUME_SCHEMA_VERSION,
    images_registry, node_config_registry, registry_for_store, slots_registry,
    validate_all_state_registries, volume_registry,
};
use pisasud::state::{PisasuState, atomic_write_json};
use quatiara::v0::SlotId;
use serde_json::{Value, json};
use tecus::{
    FORWARD_EXTENSIONS_KEY, JsonlSagaStore, MigrationRegistry, SagaEvent, SagaEventKind, SagaId,
    SagaRunner, SagaState, SagaStore as _, SchemaMigrationStep, wal_metadata_registry,
};
use tempfile::tempdir;

struct DummyV1ToV2;
impl SchemaMigrationStep for DummyV1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }
    fn target_version(&self) -> u32 {
        2
    }
    fn description(&self) -> &'static str {
        "dummy 1->2"
    }
    fn upgrade(&self, _doc: &mut Value) -> Result<(), String> {
        Ok(())
    }
    fn downgrade(&self, _doc: &mut Value) -> Result<(), String> {
        Ok(())
    }
}

struct DummyV3ToV4;
impl SchemaMigrationStep for DummyV3ToV4 {
    fn source_version(&self) -> u32 {
        3
    }
    fn target_version(&self) -> u32 {
        4
    }
    fn description(&self) -> &'static str {
        "dummy 3->4"
    }
    fn upgrade(&self, _doc: &mut Value) -> Result<(), String> {
        Ok(())
    }
    fn downgrade(&self, _doc: &mut Value) -> Result<(), String> {
        Ok(())
    }
}

fn seed_v030_state_files(state_dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(state_dir.join("images"))?;
    fs::create_dir_all(state_dir.join("volumes"))?;
    fs::create_dir_all(state_dir.join("oquenad"))?;

    let layer_digest = format!("sha256:{}", "c".repeat(64));
    let img_doc = json!({
        "schema_version": IMAGES_SCHEMA_VERSION,
        "policy_revision": 9,
        "images": [
            {
                "image_ref": "oci://registry.ibitus.internal/app:v0.3.0",
                "digest_sha256": format!("sha256:{}", "b".repeat(64)),
                "size_bytes": 4096,
                "pulled_unix_ms": 1_765_700_000_000u64,
                "signature_verified": true,
                "verified_signer": "release@ibitus.internal",
                "layer_digests": [layer_digest],
                "last_used_unix_ms": 1_765_700_012_345u64
            }
        ]
    });
    atomic_write_json(&state_dir.join("images/registry.json"), &img_doc)?;

    let vol_doc = json!({
        "schema_version": VOLUME_SCHEMA_VERSION,
        "volume_id": "vol-dr",
        "size_bytes": 8192,
        "mount_path": state_dir.join("volumes/vol-dr").display().to_string(),
        "encrypted": true,
        "key_slot_id": 1,
        "migration_notes": "created-on-v0.3.0-slot-b"
    });
    atomic_write_json(&state_dir.join("volumes/vol-dr.json"), &vol_doc)?;

    let nc_doc = json!({
        "schema_version": NODE_CONFIG_SCHEMA_VERSION,
        "node_id": "ibitus-compat-01",
        "trust_domain": "ibitus.internal",
        "policy_bundle_revision": 12,
        "migration_metadata": {
            "origin_slot": "B",
            "applied_release": "v0.3.0"
        }
    });
    atomic_write_json(&state_dir.join("oquenad/node-config.json"), &nc_doc)?;
    Ok(())
}

#[test]
fn enforces_contiguous_migration_registries_across_all_state_stores() {
    validate_all_state_registries().unwrap();
    slots_registry().validate_completeness().unwrap();
    images_registry().validate_completeness().unwrap();
    volume_registry().validate_completeness().unwrap();
    node_config_registry().validate_completeness().unwrap();
    wal_metadata_registry().validate_completeness().unwrap();

    for store in ["slots", "images", "volume", "node_config"] {
        assert!(registry_for_store(store).is_some(), "missing store {store}");
    }
    assert!(registry_for_store("unknown").is_none());

    // Negative checks: zero version, gapped sequence, duplicate step.
    assert!(
        MigrationRegistry::new("zero", 0)
            .validate_completeness()
            .is_err()
    );
    assert!(
        MigrationRegistry::new("gap", 4)
            .register(Box::new(DummyV1ToV2))
            .register(Box::new(DummyV3ToV4))
            .validate_completeness()
            .is_err()
    );
    assert!(
        MigrationRegistry::new("dup", 2)
            .register(Box::new(DummyV1ToV2))
            .try_register(Box::new(DummyV1ToV2))
            .is_err()
    );
}

#[test]
fn v030_to_v020_and_v010_ab_rollback_preserves_forward_extensions_and_wal() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path();
    fs::create_dir_all(state_dir.join("tecus")).unwrap();
    let wal_path = state_dir.join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());
    let saga_id = SagaId::from_string("PISASU-COMPAT-0001");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            0,
            SagaEventKind::Started {
                saga_name: "stage_update".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Finished {
                final_state: SagaState::Completed,
            },
        ))
        .unwrap();

    let state = PisasuState::open(
        state_dir,
        SagaRunner::new(store.clone()),
        "0.2.0",
        &"a".repeat(64),
    )
    .unwrap();
    seed_v030_state_files(state_dir).unwrap();

    let layer_digest = format!("sha256:{}", "c".repeat(64));
    let expected_img_digest = format!("sha256:{}", "b".repeat(64));

    // ---- Scenario A: v0.3.0 -> v0.2.0 -> v0.3.0 (rollback_schema_target = 2) ----
    let snap_v2 = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.slots[1].bootable = true;
        guard.slots[1].os_version = "0.3.0".to_owned();
        guard.slots[1].verity_root_hash = "d".repeat(64);
        guard.slots[1].boot_attempts_remaining = 3;
        guard.next_boot_slot = Some(SlotId::B as i32);
        guard.state_snapshot_id = Some(snap_v2.clone());
        guard.rollback_schema_target = Some(2);
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }

    let report_v2 = state
        .reconcile_booted_slot(SlotId::A as i32)
        .unwrap()
        .expect("v2 rollback report expected");
    assert_eq!(report_v2.snapshot_id, snap_v2);
    assert_eq!(report_v2.target_schema_version, 2);
    for rel in [
        "pisasu/slots.json",
        "images/registry.json",
        "volumes/vol-dr.json",
        "oquenad/node-config.json",
    ] {
        assert!(
            report_v2.downgraded_files.contains(&rel.to_owned()),
            "missing {rel} in {:?}",
            report_v2.downgraded_files
        );
    }

    let img_at_v2: Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("images/registry.json")).unwrap())
            .unwrap();
    assert_eq!(img_at_v2["schema_version"], 2);
    assert_eq!(img_at_v2["policy_revision"], 9);
    assert_eq!(img_at_v2["images"][0]["signature_verified"], true);
    assert_eq!(
        img_at_v2["images"][0]["verified_signer"],
        "release@ibitus.internal"
    );
    assert!(img_at_v2["images"][0].get("layer_digests").is_none());
    assert!(img_at_v2["images"][0].get("last_used_unix_ms").is_none());
    assert_eq!(
        img_at_v2[FORWARD_EXTENSIONS_KEY]["entry_gc_metadata"]
            [format!("oci://registry.ibitus.internal/app:v0.3.0@{expected_img_digest}")]["layer_digests"]
            [0],
        layer_digest
    );

    // Re-upgrade images/registry.json from v2 back to v3 and confirm lossless restoration.
    let mut img_reup = img_at_v2;
    images_registry()
        .migrate_to(&mut img_reup, IMAGES_SCHEMA_VERSION)
        .unwrap();
    assert_eq!(img_reup["schema_version"], IMAGES_SCHEMA_VERSION);
    assert!(img_reup.get(FORWARD_EXTENSIONS_KEY).is_none());
    assert_eq!(img_reup["images"][0]["layer_digests"][0], layer_digest);
    assert_eq!(
        img_reup["images"][0]["last_used_unix_ms"],
        1_765_700_012_345u64
    );
    atomic_write_json(&state_dir.join("images/registry.json"), &img_reup).unwrap();

    // ---- Scenario B: v0.3.0 -> v0.1.0 -> v0.3.0 (rollback_schema_target = 1) ----
    let snap_v1 = state
        .capture_pre_upgrade_snapshot(SlotId::B as i32)
        .unwrap();
    {
        let mut guard = state.slots.lock().unwrap();
        guard.next_boot_slot = Some(SlotId::B as i32);
        guard.state_snapshot_id = Some(snap_v1.clone());
        guard.rollback_schema_target = Some(1);
        atomic_write_json(&state.slots_path(), &*guard).unwrap();
    }
    let report_v1 = state
        .reconcile_booted_slot(SlotId::A as i32)
        .unwrap()
        .expect("v1 rollback report expected");
    assert_eq!(report_v1.snapshot_id, snap_v1);
    assert_eq!(report_v1.target_schema_version, 1);

    let img_v1: Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("images/registry.json")).unwrap())
            .unwrap();
    assert_eq!(img_v1["schema_version"], 1);
    assert!(img_v1.get("policy_revision").is_none());
    assert!(img_v1["images"][0].get("layer_digests").is_none());
    assert!(img_v1["images"][0].get("signature_verified").is_none());
    assert_eq!(img_v1[FORWARD_EXTENSIONS_KEY]["policy_revision"], 9);
    assert_eq!(
        img_v1[FORWARD_EXTENSIONS_KEY]["entry_signatures"]
            [format!("oci://registry.ibitus.internal/app:v0.3.0@{expected_img_digest}")]["verified_signer"],
        "release@ibitus.internal"
    );
    assert_eq!(
        img_v1[FORWARD_EXTENSIONS_KEY]["entry_gc_metadata"]
            [format!("oci://registry.ibitus.internal/app:v0.3.0@{expected_img_digest}")]["last_used_unix_ms"],
        1_765_700_012_345u64
    );

    let vol_v1: Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("volumes/vol-dr.json")).unwrap())
            .unwrap();
    assert_eq!(vol_v1["schema_version"], 1);
    assert!(vol_v1.get("key_slot_id").is_none());
    assert_eq!(vol_v1[FORWARD_EXTENSIONS_KEY]["key_slot_id"], 1);
    assert_eq!(
        vol_v1[FORWARD_EXTENSIONS_KEY]["migration_notes"],
        "created-on-v0.3.0-slot-b"
    );

    let nc_v1: Value = serde_json::from_str(
        &fs::read_to_string(state_dir.join("oquenad/node-config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(nc_v1["schema_version"], 1);
    assert!(nc_v1.get("policy_bundle_revision").is_none());
    assert_eq!(nc_v1[FORWARD_EXTENSIONS_KEY]["policy_bundle_revision"], 12);
    assert_eq!(
        nc_v1[FORWARD_EXTENSIONS_KEY]["migration_metadata"]["applied_release"],
        "v0.3.0"
    );

    let slots_v1: Value =
        serde_json::from_str(&fs::read_to_string(state.slots_path()).unwrap()).unwrap();
    assert_eq!(slots_v1["schema_version"], 1);
    assert_eq!(slots_v1["active_slot"], SlotId::A as i32);

    // Re-open PisasuState to verify v1 -> v2/v3 automatic upgrades on all stores.
    let reopened = PisasuState::open(
        state_dir,
        SagaRunner::new(Arc::new(JsonlSagaStore::open(&wal_path).unwrap())),
        "0.2.0",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        reopened.slots.lock().unwrap().schema_version,
        SLOTS_SCHEMA_VERSION
    );
    let imgs = reopened.list_images().unwrap();
    assert_eq!(imgs.len(), 1);
    assert_eq!(imgs[0].digest_sha256, expected_img_digest);
    assert!(imgs[0].signature_verified);
    assert_eq!(imgs[0].verified_signer, "release@ibitus.internal");
    assert_eq!(imgs[0].layer_digests, vec![layer_digest.clone()]);
    assert_eq!(imgs[0].last_used_unix_ms, 1_765_700_012_345u64);
    assert_eq!(reopened.list_volumes().unwrap()[0].volume_id, "vol-dr");

    let mut nc_restored = nc_v1;
    node_config_registry()
        .migrate_to(&mut nc_restored, NODE_CONFIG_SCHEMA_VERSION)
        .unwrap();
    assert_eq!(nc_restored["schema_version"], NODE_CONFIG_SCHEMA_VERSION);
    assert_eq!(nc_restored["policy_bundle_revision"], 12);
    assert_eq!(
        nc_restored["migration_metadata"]["applied_release"],
        "v0.3.0"
    );
    assert!(nc_restored.get(FORWARD_EXTENSIONS_KEY).is_none());

    // WAL v1 CRC32C framing remains intact across downgrade/re-upgrade.
    let replayed = JsonlSagaStore::open(&wal_path)
        .unwrap()
        .load_events()
        .unwrap();
    assert_eq!(replayed.len(), 2);
}
