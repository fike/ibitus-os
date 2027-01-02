// SPDX-License-Identifier: Apache-2.0
//! Bidirectional v1 <-> v2 state schema migration registries for `pisasud` and node config (`#27`).

use serde_json::Value;
use tecus::{
    MigrationRegistry, SagaError, SchemaMigrationStep, stash_forward_extension,
    take_forward_extension,
};

/// Current persisted schema version for `pisasu/slots.json`.
pub const SLOTS_SCHEMA_VERSION: u32 = 2;
/// Current persisted schema version for `images/registry.json`.
pub const IMAGES_SCHEMA_VERSION: u32 = 3;
/// Current persisted schema version for `volumes/<id>.json`.
pub const VOLUME_SCHEMA_VERSION: u32 = 2;
/// Current persisted schema version for declarative node configuration documents.
pub const NODE_CONFIG_SCHEMA_VERSION: u32 = 2;

/// Summary produced when downgrading persisted state files for a slot rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackMigrationReport {
    /// Snapshot identifier whose CRC32C-verified manifest anchored the rollback.
    pub snapshot_id: String,
    /// Schema version reached across downgraded state files.
    pub target_schema_version: u32,
    /// Relative paths of state files migrated backward and persisted atomically.
    pub downgraded_files: Vec<String>,
}

struct SlotsV1ToV2;

impl SchemaMigrationStep for SlotsV1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }
    fn target_version(&self) -> u32 {
        2
    }
    fn description(&self) -> &'static str {
        "add optional state_snapshot_id and rollback_schema_target fields"
    }
    fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
        let restored_snap = take_forward_extension(doc, "state_snapshot_id");
        let restored_target = take_forward_extension(doc, "rollback_schema_target");
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "slots document must be a JSON object".to_owned())?;
        if let Some(v) = restored_snap {
            obj.insert("state_snapshot_id".to_owned(), v);
        }
        if let Some(v) = restored_target {
            obj.insert("rollback_schema_target".to_owned(), v);
        }
        Ok(())
    }
    fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "slots document must be a JSON object".to_owned())?;
        let snap = obj.remove("state_snapshot_id").filter(|v| !v.is_null());
        let target = obj
            .remove("rollback_schema_target")
            .filter(|v| !v.is_null());
        if let Some(v) = snap {
            stash_forward_extension(doc, "state_snapshot_id", v)?;
        }
        if let Some(v) = target {
            stash_forward_extension(doc, "rollback_schema_target", v)?;
        }
        Ok(())
    }
}

struct ImagesV1ToV2;

impl SchemaMigrationStep for ImagesV1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }
    fn target_version(&self) -> u32 {
        2
    }
    fn description(&self) -> &'static str {
        "preserve optional v2 image policy_revision and per-entry signature metadata"
    }
    fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
        let restored_policy = take_forward_extension(doc, "policy_revision");
        let restored_sigs = take_forward_extension(doc, "entry_signatures");
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "images document must be a JSON object".to_owned())?;
        if let Some(v) = restored_policy {
            obj.insert("policy_revision".to_owned(), v);
        }
        if let Some(Value::Object(sig_map)) = restored_sigs
            && let Some(Value::Array(entries)) = obj.get_mut("images")
        {
            for entry in entries {
                if let Some(entry_obj) = entry.as_object_mut()
                    && let Some(img_ref) = entry_obj.get("image_ref").and_then(Value::as_str)
                    && let Some(digest) = entry_obj
                        .get("digest_sha256")
                        .and_then(Value::as_str)
                        .filter(|d| !d.is_empty())
                    && let Some(Value::Object(meta)) = sig_map.get(&format!("{img_ref}@{digest}"))
                {
                    for (k, v) in meta {
                        let allowed = (k == "signature_verified" && v.is_boolean())
                            || (k == "verified_signer" && v.is_string());
                        if allowed {
                            entry_obj.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "images document must be a JSON object".to_owned())?;
        let policy_rev = obj.remove("policy_revision").filter(|v| !v.is_null());
        let mut sig_map = serde_json::Map::new();
        if let Some(Value::Array(entries)) = obj.get_mut("images") {
            for entry in entries {
                if let Some(entry_obj) = entry.as_object_mut() {
                    let sig_ver = entry_obj.remove("signature_verified");
                    let signer = entry_obj.remove("verified_signer");
                    let has_non_default =
                        sig_ver.as_ref().is_some_and(|v| v != &Value::Bool(false))
                            || signer
                                .as_ref()
                                .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()));
                    if has_non_default
                        && let Some(img_ref) = entry_obj
                            .get("image_ref")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        && let Some(digest) = entry_obj
                            .get("digest_sha256")
                            .and_then(Value::as_str)
                            .filter(|d| !d.is_empty())
                            .map(str::to_owned)
                    {
                        let mut meta = serde_json::Map::new();
                        if let Some(v) = sig_ver {
                            meta.insert("signature_verified".to_owned(), v);
                        }
                        if let Some(v) = signer {
                            meta.insert("verified_signer".to_owned(), v);
                        }
                        sig_map.insert(format!("{img_ref}@{digest}"), Value::Object(meta));
                    }
                }
            }
        }
        if let Some(v) = policy_rev {
            stash_forward_extension(doc, "policy_revision", v)?;
        }
        if !sig_map.is_empty() {
            stash_forward_extension(doc, "entry_signatures", Value::Object(sig_map))?;
        }
        Ok(())
    }
}

struct VolumeV1ToV2;

impl SchemaMigrationStep for VolumeV1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }
    fn target_version(&self) -> u32 {
        2
    }
    fn description(&self) -> &'static str {
        "preserve optional v2 LUKS key_slot_id and migration_notes metadata"
    }
    fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
        let restored_slot = take_forward_extension(doc, "key_slot_id");
        let restored_notes = take_forward_extension(doc, "migration_notes");
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "volume document must be a JSON object".to_owned())?;
        if let Some(v) = restored_slot {
            obj.insert("key_slot_id".to_owned(), v);
        }
        if let Some(v) = restored_notes {
            obj.insert("migration_notes".to_owned(), v);
        }
        Ok(())
    }
    fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "volume document must be a JSON object".to_owned())?;
        let key_slot = obj.remove("key_slot_id").filter(|v| !v.is_null());
        let notes = obj.remove("migration_notes").filter(|v| !v.is_null());
        if let Some(v) = key_slot {
            stash_forward_extension(doc, "key_slot_id", v)?;
        }
        if let Some(v) = notes {
            stash_forward_extension(doc, "migration_notes", v)?;
        }
        Ok(())
    }
}

struct NodeConfigV1ToV2;

impl SchemaMigrationStep for NodeConfigV1ToV2 {
    fn source_version(&self) -> u32 {
        1
    }
    fn target_version(&self) -> u32 {
        2
    }
    fn description(&self) -> &'static str {
        "preserve optional v2 policy_bundle_revision and migration_metadata fields"
    }
    fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
        let restored_rev = take_forward_extension(doc, "policy_bundle_revision");
        let restored_meta = take_forward_extension(doc, "migration_metadata");
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "node_config document must be a JSON object".to_owned())?;
        if let Some(v) = restored_rev {
            obj.insert("policy_bundle_revision".to_owned(), v);
        }
        if let Some(v) = restored_meta {
            obj.insert("migration_metadata".to_owned(), v);
        }
        Ok(())
    }
    fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "node_config document must be a JSON object".to_owned())?;
        let rev = obj
            .remove("policy_bundle_revision")
            .filter(|v| !v.is_null());
        let meta = obj.remove("migration_metadata").filter(|v| !v.is_null());
        if let Some(v) = rev {
            stash_forward_extension(doc, "policy_bundle_revision", v)?;
        }
        if let Some(v) = meta {
            stash_forward_extension(doc, "migration_metadata", v)?;
        }
        Ok(())
    }
}

struct ImagesV2ToV3;

impl SchemaMigrationStep for ImagesV2ToV3 {
    fn source_version(&self) -> u32 {
        2
    }
    fn target_version(&self) -> u32 {
        3
    }
    fn description(&self) -> &'static str {
        "preserve optional v3 per-entry layer_digests and last_used_unix_ms GC metadata"
    }
    fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
        let restored_gc = take_forward_extension(doc, "entry_gc_metadata");
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "images document must be a JSON object".to_owned())?;
        if let Some(Value::Object(gc_map)) = restored_gc
            && let Some(Value::Array(entries)) = obj.get_mut("images")
        {
            for entry in entries {
                if let Some(entry_obj) = entry.as_object_mut()
                    && let Some(img_ref) = entry_obj.get("image_ref").and_then(Value::as_str)
                    && let Some(digest) = entry_obj
                        .get("digest_sha256")
                        .and_then(Value::as_str)
                        .filter(|d| !d.is_empty())
                    && let Some(Value::Object(meta)) = gc_map.get(&format!("{img_ref}@{digest}"))
                {
                    for (k, v) in meta {
                        let allowed = (k == "layer_digests" && v.is_array())
                            || (k == "last_used_unix_ms" && v.is_u64());
                        if allowed {
                            entry_obj.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "images document must be a JSON object".to_owned())?;
        let mut gc_map = serde_json::Map::new();
        if let Some(Value::Array(entries)) = obj.get_mut("images") {
            for entry in entries {
                if let Some(entry_obj) = entry.as_object_mut() {
                    let layers = entry_obj.remove("layer_digests");
                    let last_used = entry_obj.remove("last_used_unix_ms");
                    let has_non_default = layers
                        .as_ref()
                        .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                        || last_used
                            .as_ref()
                            .is_some_and(|v| v.as_u64().is_some_and(|n| n > 0));
                    if has_non_default
                        && let Some(img_ref) = entry_obj
                            .get("image_ref")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        && let Some(digest) = entry_obj
                            .get("digest_sha256")
                            .and_then(Value::as_str)
                            .filter(|d| !d.is_empty())
                            .map(str::to_owned)
                    {
                        let mut meta = serde_json::Map::new();
                        if let Some(v) = layers {
                            meta.insert("layer_digests".to_owned(), v);
                        }
                        if let Some(v) = last_used {
                            meta.insert("last_used_unix_ms".to_owned(), v);
                        }
                        gc_map.insert(format!("{img_ref}@{digest}"), Value::Object(meta));
                    }
                }
            }
        }
        if !gc_map.is_empty() {
            stash_forward_extension(doc, "entry_gc_metadata", Value::Object(gc_map))?;
        }
        Ok(())
    }
}

/// Returns the bidirectional migration registry for `pisasu/slots.json`.
#[must_use]
pub fn slots_registry() -> MigrationRegistry {
    MigrationRegistry::new("slots", SLOTS_SCHEMA_VERSION).register(Box::new(SlotsV1ToV2))
}

/// Returns the bidirectional migration registry for `images/registry.json`.
#[must_use]
pub fn images_registry() -> MigrationRegistry {
    MigrationRegistry::new("images", IMAGES_SCHEMA_VERSION)
        .register(Box::new(ImagesV1ToV2))
        .register(Box::new(ImagesV2ToV3))
}

/// Returns the bidirectional migration registry for `volumes/<id>.json`.
#[must_use]
pub fn volume_registry() -> MigrationRegistry {
    MigrationRegistry::new("volume", VOLUME_SCHEMA_VERSION).register(Box::new(VolumeV1ToV2))
}

/// Returns the bidirectional migration registry for declarative node configuration documents.
#[must_use]
pub fn node_config_registry() -> MigrationRegistry {
    MigrationRegistry::new("node_config", NODE_CONFIG_SCHEMA_VERSION)
        .register(Box::new(NodeConfigV1ToV2))
}

/// Looks up the migration registry corresponding to a snapshot entry's logical store name.
#[must_use]
pub fn registry_for_store(store: &str) -> Option<MigrationRegistry> {
    match store {
        "slots" => Some(slots_registry()),
        "images" => Some(images_registry()),
        "volume" => Some(volume_registry()),
        "node_config" => Some(node_config_registry()),
        _ => None,
    }
}

/// Validates completeness and bidirectional round-trip equivalence across all persistent
/// state schema registries and the `tecus` WAL metadata registry.
pub fn validate_all_state_registries() -> Result<(), SagaError> {
    tecus::wal_metadata_registry().validate_completeness()?;

    slots_registry().verify_bidirectional_roundtrip(
        &serde_json::json!({
            "active_slot": 1,
            "boot_confirmed": true,
            "staged_slot": 0,
            "slots": [
                { "slot": 1, "active": true, "bootable": true, "os_version": "0.1.0", "verity_root_hash": "a".repeat(64), "boot_attempts_remaining": 3 },
                { "slot": 2, "active": false, "bootable": false, "os_version": "", "verity_root_hash": "", "boot_attempts_remaining": 0 }
            ]
        }),
        &serde_json::json!({
            "schema_version": SLOTS_SCHEMA_VERSION,
            "active_slot": 1,
            "boot_confirmed": false,
            "staged_slot": 0,
            "state_snapshot_id": "snap-01J0000",
            "rollback_schema_target": 1,
            "slots": [
                { "slot": 1, "active": true, "bootable": true, "os_version": "0.1.0", "verity_root_hash": "a".repeat(64), "boot_attempts_remaining": 3 },
                { "slot": 2, "active": false, "bootable": true, "os_version": "0.2.0", "verity_root_hash": "b".repeat(64), "boot_attempts_remaining": 3 }
            ]
        }),
    )?;

    images_registry().verify_bidirectional_roundtrip(
        &serde_json::json!({
            "images": [
                { "image_ref": "oci://local/app:1", "digest_sha256": format!("sha256:{}", "a".repeat(64)), "size_bytes": 1024, "pulled_unix_ms": 100 }
            ]
        }),
        &serde_json::json!({
            "schema_version": IMAGES_SCHEMA_VERSION,
            "policy_revision": 4,
            "images": [
                {
                    "image_ref": "oci://local/app:2",
                    "digest_sha256": format!("sha256:{}", "b".repeat(64)),
                    "size_bytes": 2048,
                    "pulled_unix_ms": 200,
                    "signature_verified": true,
                    "verified_signer": "ci@ibitus.internal",
                    "layer_digests": [format!("sha256:{}", "c".repeat(64))],
                    "last_used_unix_ms": 250
                }
            ]
        }),
    )?;

    volume_registry().verify_bidirectional_roundtrip(
        &serde_json::json!({
            "volume_id": "vol-data",
            "size_bytes": 4096,
            "mount_path": "/var/lib/ibitus/volumes/vol-data",
            "encrypted": true
        }),
        &serde_json::json!({
            "schema_version": VOLUME_SCHEMA_VERSION,
            "volume_id": "vol-data",
            "size_bytes": 4096,
            "mount_path": "/var/lib/ibitus/volumes/vol-data",
            "encrypted": true,
            "key_slot_id": 1,
            "migration_notes": "upgraded-on-slot-b"
        }),
    )?;

    node_config_registry().verify_bidirectional_roundtrip(
        &serde_json::json!({
            "node_id": "node-01",
            "trust_domain": "ibitus.internal"
        }),
        &serde_json::json!({
            "schema_version": NODE_CONFIG_SCHEMA_VERSION,
            "node_id": "node-01",
            "trust_domain": "ibitus.internal",
            "policy_bundle_revision": 7,
            "migration_metadata": { "origin": "slot-b" }
        }),
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_state_schema_registries_pass_completeness_and_bidirectional_roundtrip() {
        validate_all_state_registries().unwrap();
        assert!(registry_for_store("slots").is_some());
        assert!(registry_for_store("images").is_some());
        assert!(registry_for_store("volume").is_some());
        assert!(registry_for_store("node_config").is_some());
        assert!(registry_for_store("unknown").is_none());
    }

    #[test]
    fn images_v1_to_v2_upgrade_allowlists_only_signature_fields_and_keys_by_digest() {
        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let sig_key = format!("oci://local/app:1@{digest_a}");
        let mut doc = serde_json::json!({
            "schema_version": 1,
            "images": [
                {
                    "image_ref": "oci://local/app:1",
                    "digest_sha256": digest_a,
                    "size_bytes": 1024,
                    "pulled_unix_ms": 100
                }
            ],
            "_ibitus_forward_extensions": {
                "entry_signatures": {
                    sig_key: {
                        "signature_verified": true,
                        "verified_signer": "ci@ibitus.internal",
                        "digest_sha256": "injected",
                        "evil_field": "drop-me"
                    }
                }
            }
        });
        images_registry()
            .migrate_to(&mut doc, IMAGES_SCHEMA_VERSION)
            .unwrap();
        let entry = &doc["images"][0];
        assert_eq!(entry["signature_verified"], true);
        assert_eq!(entry["verified_signer"], "ci@ibitus.internal");
        assert_eq!(entry["digest_sha256"], digest_a);
        assert!(entry.get("evil_field").is_none());

        // Downgrading to v1, swapping digest on mutable tag, and re-upgrading must NOT inherit old signature.
        images_registry().migrate_to(&mut doc, 1).unwrap();
        doc["images"][0]["digest_sha256"] = serde_json::Value::String(digest_b.clone());
        images_registry()
            .migrate_to(&mut doc, IMAGES_SCHEMA_VERSION)
            .unwrap();
        let swapped = &doc["images"][0];
        assert_eq!(swapped["digest_sha256"], digest_b);
        assert!(swapped.get("signature_verified").is_none());
        assert!(swapped.get("verified_signer").is_none());
    }
}
