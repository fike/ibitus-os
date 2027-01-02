// SPDX-License-Identifier: Apache-2.0
//! Bidirectional forward/backward JSON state schema migration registry and atomic
//! CRC32C-verified pre-upgrade state snapshots for safe A/B rollbacks (`#27`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use ulid::Ulid;

use crate::error::SagaError;
use crate::store::{
    SCHEMA_VERSION, crc32c, create_missing_dirs_0700, open_secure_file, sync_parent_dir,
};

/// Reserved JSON object key carrying forward-version fields preserved losslessly across
/// downgrade-then-re-upgrade cycles during A/B slot rollbacks.
pub const FORWARD_EXTENSIONS_KEY: &str = "_ibitus_forward_extensions";

/// Current schema version of [`StateSnapshotManifest`] envelopes.
pub const SNAPSHOT_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Single adjacent bidirectional migration step (`N <-> N + 1`).
pub trait SchemaMigrationStep: Send + Sync {
    /// Lower schema version handled by this step.
    fn source_version(&self) -> u32;

    /// Upper schema version handled by this step (must equal `source_version() + 1`).
    fn target_version(&self) -> u32;

    /// Short human-readable description recorded in audit diagnostics.
    fn description(&self) -> &'static str;

    /// Upgrades a JSON document from `from_version()` to `to_version()`.
    fn upgrade(&self, doc: &mut Value) -> Result<(), String>;

    /// Downgrades a JSON document from `to_version()` back to `from_version()`.
    fn downgrade(&self, doc: &mut Value) -> Result<(), String>;
}

/// Result summary returned after migrating a state document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// Logical store name (for example `slots`, `images`, `volume`, `node_config`).
    pub store: String,
    /// Schema version observed before migration.
    pub from_version: u32,
    /// Schema version reached after migration.
    pub to_version: u32,
    /// Ordered step labels executed during migration.
    pub steps_applied: Vec<String>,
}

/// Ordered registry guaranteeing a complete contiguous bidirectional migration chain
/// `1 <-> 2 <-> ... <-> current_version`.
pub struct MigrationRegistry {
    store_name: String,
    current_version: u32,
    steps: BTreeMap<u32, Box<dyn SchemaMigrationStep>>,
}

impl MigrationRegistry {
    /// Creates an empty registry for `store_name` targeting `current_version`.
    #[must_use]
    pub fn new(store_name: impl Into<String>, current_version: u32) -> Self {
        Self {
            store_name: store_name.into(),
            current_version,
            steps: BTreeMap::new(),
        }
    }

    /// Registers a single adjacent migration step (`from <-> to`).
    #[must_use]
    pub fn register(mut self, step: Box<dyn SchemaMigrationStep>) -> Self {
        self.steps.insert(step.source_version(), step);
        self
    }

    /// Registers a step checking for duplicate `source_version` entries.
    pub fn try_register(mut self, step: Box<dyn SchemaMigrationStep>) -> Result<Self, SagaError> {
        let from = step.source_version();
        let to = step.target_version();
        if self.steps.contains_key(&from) {
            return Err(SagaError::Migration {
                store: self.store_name,
                from,
                to,
                message: format!("duplicate migration step starting at version {from}"),
            });
        }
        self.steps.insert(from, step);
        Ok(self)
    }

    /// Returns the logical store name.
    #[must_use]
    pub fn store_name(&self) -> &str {
        &self.store_name
    }

    /// Returns the latest supported schema version for this store.
    #[must_use]
    pub const fn current_version(&self) -> u32 {
        self.current_version
    }

    /// Extracts `"schema_version"` from a JSON object, defaulting to `1` when omitted.
    pub fn read_schema_version(&self, doc: &Value) -> Result<u32, SagaError> {
        let Some(obj) = doc.as_object() else {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: 0,
                to: self.current_version,
                message: "state document root must be a JSON object".to_owned(),
            });
        };
        let Some(raw) = obj.get("schema_version") else {
            return Ok(1);
        };
        let Some(ver_u64) = raw.as_u64() else {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: 0,
                to: self.current_version,
                message: "field 'schema_version' must be a positive integer".to_owned(),
            });
        };
        u32::try_from(ver_u64).map_err(|_| SagaError::Migration {
            store: self.store_name.clone(),
            from: 0,
            to: self.current_version,
            message: format!("schema_version {ver_u64} exceeds u32"),
        })
    }

    /// Verifies that the registry covers every adjacent version transition `1..current_version`
    /// with no gaps, overlaps, or non-contiguous jumps.
    pub fn validate_completeness(&self) -> Result<(), SagaError> {
        if self.current_version == 0 {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: 0,
                to: 0,
                message: "current_version must be >= 1".to_owned(),
            });
        }
        let expected_steps = usize::try_from(self.current_version.saturating_sub(1)).unwrap_or(0);
        if self.steps.len() != expected_steps {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: 1,
                to: self.current_version,
                message: format!(
                    "expected {expected_steps} contiguous steps for v1..=v{}, found {}",
                    self.current_version,
                    self.steps.len()
                ),
            });
        }
        for ver in 1..self.current_version {
            let Some(step) = self.steps.get(&ver) else {
                return Err(SagaError::Migration {
                    store: self.store_name.clone(),
                    from: ver,
                    to: ver.saturating_add(1),
                    message: format!("missing migration step {ver} <-> {}", ver.saturating_add(1)),
                });
            };
            let expected_to = ver.saturating_add(1);
            if step.target_version() != expected_to {
                return Err(SagaError::Migration {
                    store: self.store_name.clone(),
                    from: step.source_version(),
                    to: step.target_version(),
                    message: format!("step must be adjacent ({ver} -> {expected_to})"),
                });
            }
        }
        Ok(())
    }

    /// Migrates `doc` forward or backward to `target_version`, stamping `"schema_version"` after
    /// each step and failing closed on out-of-range versions or step errors.
    pub fn migrate_to(
        &self,
        doc: &mut Value,
        target_version: u32,
    ) -> Result<MigrationOutcome, SagaError> {
        self.validate_completeness()?;
        let from_version = self.read_schema_version(doc)?;
        if from_version == 0 || from_version > self.current_version {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: from_version,
                to: target_version,
                message: format!(
                    "source schema_version {from_version} outside supported range 1..={}",
                    self.current_version
                ),
            });
        }
        if target_version == 0 || target_version > self.current_version {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: from_version,
                to: target_version,
                message: format!(
                    "target schema_version {target_version} outside supported range 1..={}",
                    self.current_version
                ),
            });
        }

        let mut staged = doc.clone();
        let mut steps_applied = Vec::new();
        let mut cursor = from_version;

        while cursor < target_version {
            let next = cursor.saturating_add(1);
            let step = self
                .steps
                .get(&cursor)
                .ok_or_else(|| SagaError::Migration {
                    store: self.store_name.clone(),
                    from: cursor,
                    to: next,
                    message: "missing forward migration step".to_owned(),
                })?;
            step.upgrade(&mut staged)
                .map_err(|msg| SagaError::Migration {
                    store: self.store_name.clone(),
                    from: cursor,
                    to: next,
                    message: msg,
                })?;
            set_schema_version(&self.store_name, &mut staged, next)?;
            steps_applied.push(format!("v{cursor}->v{next}: {}", step.description()));
            cursor = next;
        }

        while cursor > target_version {
            let prev = cursor.saturating_sub(1);
            let step = self.steps.get(&prev).ok_or_else(|| SagaError::Migration {
                store: self.store_name.clone(),
                from: cursor,
                to: prev,
                message: "missing backward migration step".to_owned(),
            })?;
            step.downgrade(&mut staged)
                .map_err(|msg| SagaError::Migration {
                    store: self.store_name.clone(),
                    from: cursor,
                    to: prev,
                    message: msg,
                })?;
            set_schema_version(&self.store_name, &mut staged, prev)?;
            steps_applied.push(format!("v{cursor}->v{prev}: {}", step.description()));
            cursor = prev;
        }
        *doc = staged;

        if doc
            .as_object()
            .is_some_and(|obj| !obj.contains_key("schema_version"))
        {
            set_schema_version(&self.store_name, doc, target_version)?;
        }

        Ok(MigrationOutcome {
            store: self.store_name.clone(),
            from_version,
            to_version: target_version,
            steps_applied,
        })
    }

    /// Validates registry completeness and verifies both:
    /// 1. `v1 -> current -> v1` preserves every original v1 key/value (ignoring optional
    ///    `schema_version: 1` stamped on downgrade).
    /// 2. `latest -> 1 -> latest` preserves the complete latest document losslessly.
    pub fn verify_bidirectional_roundtrip(
        &self,
        sample_v1: &Value,
        sample_latest: &Value,
    ) -> Result<(), SagaError> {
        self.validate_completeness()?;

        let mut expected_v1 = sample_v1.clone();
        set_schema_version(&self.store_name, &mut expected_v1, 1)?;
        let mut up_then_down = sample_v1.clone();
        let _ = self.migrate_to(&mut up_then_down, self.current_version)?;
        let _ = self.migrate_to(&mut up_then_down, 1)?;
        if up_then_down != expected_v1 {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: 1,
                to: self.current_version,
                message: format!(
                    "v1 -> v{} -> v1 roundtrip mismatch:\nexpected: {expected_v1}\nactual:   {up_then_down}",
                    self.current_version
                ),
            });
        }

        let mut expected_latest = sample_latest.clone();
        set_schema_version(&self.store_name, &mut expected_latest, self.current_version)?;
        let mut down_then_up = sample_latest.clone();
        let _ = self.migrate_to(&mut down_then_up, 1)?;
        let _ = self.migrate_to(&mut down_then_up, self.current_version)?;
        if down_then_up != expected_latest {
            return Err(SagaError::Migration {
                store: self.store_name.clone(),
                from: self.current_version,
                to: 1,
                message: format!(
                    "v{} -> v1 -> v{} roundtrip mismatch:\nexpected: {expected_latest}\nactual:   {down_then_up}",
                    self.current_version, self.current_version
                ),
            });
        }

        Ok(())
    }
}

fn set_schema_version(store: &str, doc: &mut Value, version: u32) -> Result<(), SagaError> {
    let Some(obj) = doc.as_object_mut() else {
        return Err(SagaError::Migration {
            store: store.to_owned(),
            from: 0,
            to: version,
            message: "state document root must be a JSON object".to_owned(),
        });
    };
    obj.insert("schema_version".to_owned(), Value::from(version));
    Ok(())
}

/// Inserts or updates a field inside `doc[FORWARD_EXTENSIONS_KEY]`.
pub fn stash_forward_extension(doc: &mut Value, key: &str, value: Value) -> Result<(), String> {
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| "state document root must be a JSON object".to_owned())?;
    let entry = obj
        .entry(FORWARD_EXTENSIONS_KEY.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let ext_map = entry
        .as_object_mut()
        .ok_or_else(|| format!("'{FORWARD_EXTENSIONS_KEY}' must be a JSON object"))?;
    ext_map.insert(key.to_owned(), value);
    Ok(())
}

/// Removes and returns a field from `doc[FORWARD_EXTENSIONS_KEY]`, deleting the wrapper object
/// once empty so round-tripped documents remain byte-for-byte identical.
pub fn take_forward_extension(doc: &mut Value, key: &str) -> Option<Value> {
    let obj = doc.as_object_mut()?;
    let ext_val = obj.get_mut(FORWARD_EXTENSIONS_KEY)?;
    let ext_map = ext_val.as_object_mut()?;
    let taken = ext_map.remove(key);
    if ext_map.is_empty() {
        obj.remove(FORWARD_EXTENSIONS_KEY);
    }
    taken
}

/// Computes the deterministic Castagnoli CRC32C checksum over a JSON value.
pub fn compute_json_crc32c(value: &Value) -> Result<u32, SagaError> {
    let bytes = serde_json::to_vec(value).map_err(|e| SagaError::Migration {
        store: "snapshot".to_owned(),
        from: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        message: format!("serialize JSON for CRC32C: {e}"),
    })?;
    Ok(crc32c(&bytes))
}

/// Single state file captured inside a pre-upgrade [`StateSnapshotManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    /// Relative path under the node state directory (e.g. `pisasu/slots.json`).
    pub relative_path: String,
    /// Logical store name (`slots`, `images`, `volume`, `node_config`).
    pub store: String,
    /// Schema version of `payload` at snapshot capture time.
    pub schema_version: u32,
    /// Castagnoli CRC32C over canonical JSON serialization of `payload`.
    pub crc32c: u32,
    /// Full JSON payload captured before switching to the new slot.
    pub payload: Value,
}

impl SnapshotFileEntry {
    /// Builds a CRC32C-sealed snapshot entry for `payload`.
    pub fn from_payload(
        relative_path: impl Into<String>,
        store: impl Into<String>,
        schema_version: u32,
        payload: Value,
    ) -> Result<Self, SagaError> {
        let crc = compute_json_crc32c(&payload)?;
        Ok(Self {
            relative_path: relative_path.into(),
            store: store.into(),
            schema_version,
            crc32c: crc,
            payload,
        })
    }
}

/// Atomic CRC32C-framed pre-upgrade state snapshot manifest enabling safe rollback downgrades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshotManifest {
    /// Envelope schema version ([`SNAPSHOT_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique identifier matching the snapshot filename stem.
    pub snapshot_id: String,
    /// Slot active when the snapshot was captured (`1` = A, `2` = B).
    pub source_slot: i32,
    /// Target slot being committed for the next boot (`1` = A, `2` = B).
    pub target_slot: i32,
    /// Capture timestamp (Unix epoch milliseconds).
    pub created_unix_ms: u64,
    /// Captured state files ordered deterministically.
    pub files: Vec<SnapshotFileEntry>,
    /// Castagnoli CRC32C covering the entire manifest with `manifest_crc32c` zeroed.
    pub manifest_crc32c: u32,
}

impl StateSnapshotManifest {
    /// Creates and CRC32C-seals a new snapshot manifest.
    pub fn new_sealed(
        snapshot_id: impl Into<String>,
        source_slot: i32,
        target_slot: i32,
        created_unix_ms: u64,
        files: Vec<SnapshotFileEntry>,
    ) -> Result<Self, SagaError> {
        let mut manifest = Self {
            schema_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            snapshot_id: snapshot_id.into(),
            source_slot,
            target_slot,
            created_unix_ms,
            files,
            manifest_crc32c: 0,
        };
        manifest.manifest_crc32c = manifest.compute_manifest_crc32c()?;
        Ok(manifest)
    }

    /// Computes the outer CRC32C over the manifest with `manifest_crc32c = 0`.
    pub fn compute_manifest_crc32c(&self) -> Result<u32, SagaError> {
        let mut copy = self.clone();
        copy.manifest_crc32c = 0;
        let bytes = serde_json::to_vec(&copy).map_err(|e| SagaError::Migration {
            store: "snapshot".to_owned(),
            from: self.schema_version,
            to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            message: format!("serialize manifest for CRC32C: {e}"),
        })?;
        Ok(crc32c(&bytes))
    }

    /// Verifies both the outer manifest CRC32C and every inner file entry's CRC32C.
    pub fn verify_integrity(&self) -> Result<(), SagaError> {
        if self.schema_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION {
            return Err(SagaError::Migration {
                store: "snapshot".to_owned(),
                from: self.schema_version,
                to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
                message: format!(
                    "unsupported snapshot manifest schema_version {} (expected {SNAPSHOT_MANIFEST_SCHEMA_VERSION})",
                    self.schema_version
                ),
            });
        }
        let expected = self.compute_manifest_crc32c()?;
        if expected != self.manifest_crc32c {
            return Err(SagaError::Migration {
                store: "snapshot".to_owned(),
                from: self.schema_version,
                to: self.schema_version,
                message: format!(
                    "snapshot manifest CRC32C mismatch (expected 0x{expected:08x}, got 0x{:08x})",
                    self.manifest_crc32c
                ),
            });
        }
        for entry in &self.files {
            let entry_crc = compute_json_crc32c(&entry.payload)?;
            if entry_crc != entry.crc32c {
                return Err(SagaError::Migration {
                    store: entry.store.clone(),
                    from: entry.schema_version,
                    to: entry.schema_version,
                    message: format!(
                        "snapshot entry '{}' CRC32C mismatch (expected 0x{entry_crc:08x}, got 0x{:08x})",
                        entry.relative_path, entry.crc32c
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Atomically writes a CRC32C-verified [`StateSnapshotManifest`] to `path` with `0o600` mode,
/// `O_NOFOLLOW`, `sync_all()`, rename, and parent-directory `sync_all()`.
pub fn save_snapshot_atomic(
    path: &Path,
    manifest: &StateSnapshotManifest,
) -> Result<(), SagaError> {
    manifest.verify_integrity()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_missing_dirs_0700(parent)?;
    }

    let mut encoded = serde_json::to_vec_pretty(manifest).map_err(|e| SagaError::Migration {
        store: "snapshot".to_owned(),
        from: manifest.schema_version,
        to: manifest.schema_version,
        message: format!("serialize snapshot manifest: {e}"),
    })?;
    encoded.push(b'\n');

    let tmp_path = {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(format!(".{}.{}.tmp", std::process::id(), Ulid::generate()));
        PathBuf::from(raw)
    };
    let mut tmp_file = open_secure_file(&tmp_path, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
    if let Err(err) = tmp_file
        .write_all(&encoded)
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SagaError::Io(err));
    }
    drop(tmp_file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SagaError::Io(err));
    }
    sync_parent_dir(path)?;
    Ok(())
}

/// Maximum serialized [`StateSnapshotManifest`] size accepted by [`load_snapshot`] (`16 MiB`).
pub const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;

/// Loads and CRC32C-verifies a [`StateSnapshotManifest`] from `path`, failing closed on any
/// symlink, non-regular file, oversized payload, parse error, schema mismatch, or checksum error.
pub fn load_snapshot(path: &Path) -> Result<StateSnapshotManifest, SagaError> {
    let file = open_secure_file(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(SagaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "snapshot path must be a regular file",
        )));
    }
    if meta.len() > MAX_SNAPSHOT_BYTES {
        return Err(SagaError::Migration {
            store: "snapshot".to_owned(),
            from: 0,
            to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            message: format!(
                "snapshot size {} exceeds {MAX_SNAPSHOT_BYTES} byte limit",
                meta.len()
            ),
        });
    }
    let mut raw = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_SNAPSHOT_BYTES {
        return Err(SagaError::Migration {
            store: "snapshot".to_owned(),
            from: 0,
            to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            message: format!("snapshot exceeded {MAX_SNAPSHOT_BYTES} byte limit while reading"),
        });
    }
    let manifest: StateSnapshotManifest =
        serde_json::from_slice(&raw).map_err(|e| SagaError::Migration {
            store: "snapshot".to_owned(),
            from: 0,
            to: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            message: format!("parse snapshot manifest: {e}"),
        })?;
    manifest.verify_integrity()?;
    Ok(manifest)
}

/// Returns the migration registry for the `tecus` WAL metadata envelope (`SCHEMA_VERSION = 1`).
#[must_use]
pub fn wal_metadata_registry() -> MigrationRegistry {
    MigrationRegistry::new("tecus_wal", SCHEMA_VERSION)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    struct V1ToV2Sample;

    impl SchemaMigrationStep for V1ToV2Sample {
        fn source_version(&self) -> u32 {
            1
        }
        fn target_version(&self) -> u32 {
            2
        }
        fn description(&self) -> &'static str {
            "add optional tag preserving forward extensions"
        }
        fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
            let restored = take_forward_extension(doc, "tag");
            let obj = doc
                .as_object_mut()
                .ok_or_else(|| "expected object".to_owned())?;
            if let Some(tag) = restored {
                obj.insert("tag".to_owned(), tag);
            } else {
                obj.entry("tag".to_owned())
                    .or_insert_with(|| Value::String("default".to_owned()));
            }
            Ok(())
        }
        fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
            let obj = doc
                .as_object_mut()
                .ok_or_else(|| "expected object".to_owned())?;
            if let Some(tag) = obj.remove("tag")
                && tag != Value::String("default".to_owned())
            {
                stash_forward_extension(doc, "tag", tag)?;
            }
            Ok(())
        }
    }

    struct V2ToV3Gap;

    impl SchemaMigrationStep for V2ToV3Gap {
        fn source_version(&self) -> u32 {
            2
        }
        fn target_version(&self) -> u32 {
            4
        }
        fn description(&self) -> &'static str {
            "invalid non-contiguous step"
        }
        fn upgrade(&self, _doc: &mut Value) -> Result<(), String> {
            Ok(())
        }
        fn downgrade(&self, _doc: &mut Value) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn validates_completeness_and_rejects_gaps_duplicates_and_bad_bounds() {
        let valid = MigrationRegistry::new("sample", 2).register(Box::new(V1ToV2Sample));
        assert!(valid.validate_completeness().is_ok());
        assert_eq!(valid.store_name(), "sample");
        assert_eq!(valid.current_version(), 2);

        let wal = wal_metadata_registry();
        assert!(wal.validate_completeness().is_ok());
        assert_eq!(wal.store_name(), "tecus_wal");
        assert_eq!(wal.current_version(), SCHEMA_VERSION);

        let zero_ver = MigrationRegistry::new("bad", 0);
        assert!(zero_ver.validate_completeness().is_err());

        let gap = MigrationRegistry::new("gap", 3).register(Box::new(V1ToV2Sample));
        assert!(gap.validate_completeness().is_err());

        let non_contig = MigrationRegistry::new("non_contig", 3)
            .register(Box::new(V1ToV2Sample))
            .register(Box::new(V2ToV3Gap));
        assert!(non_contig.validate_completeness().is_err());

        let dup = MigrationRegistry::new("dup", 2)
            .register(Box::new(V1ToV2Sample))
            .try_register(Box::new(V1ToV2Sample));
        assert!(dup.is_err());

        let mut doc_zero = json!({ "schema_version": 0, "name": "x" });
        assert!(
            valid
                .migrate_to(&mut doc_zero, 2)
                .unwrap_err()
                .to_string()
                .contains("outside supported range")
        );
        let mut doc = json!({ "schema_version": 9, "name": "x" });
        assert!(
            valid
                .migrate_to(&mut doc, 2)
                .unwrap_err()
                .to_string()
                .contains("outside supported range")
        );
        let mut doc_v1 = json!({ "schema_version": 1, "name": "x" });
        assert!(
            valid
                .migrate_to(&mut doc_v1, 0)
                .unwrap_err()
                .to_string()
                .contains("outside supported range")
        );
        assert!(
            valid
                .migrate_to(&mut doc_v1, 3)
                .unwrap_err()
                .to_string()
                .contains("outside supported range")
        );
        let mut doc_no_ver_noop = json!({ "name": "x" });
        let noop = valid.migrate_to(&mut doc_no_ver_noop, 1).unwrap();
        assert_eq!(noop.steps_applied.len(), 0);
        assert_eq!(doc_no_ver_noop["schema_version"], 1);
        let mut bad_root = json!(["not", "an", "object"]);
        assert!(valid.migrate_to(&mut bad_root, 1).is_err());
    }

    struct LossyV1ToV2;

    impl SchemaMigrationStep for LossyV1ToV2 {
        fn source_version(&self) -> u32 {
            1
        }
        fn target_version(&self) -> u32 {
            2
        }
        fn description(&self) -> &'static str {
            "drops tag on downgrade without stashing"
        }
        fn upgrade(&self, doc: &mut Value) -> Result<(), String> {
            doc.as_object_mut()
                .ok_or_else(|| "expected object".to_owned())?
                .entry("tag".to_owned())
                .or_insert_with(|| Value::String("default".to_owned()));
            Ok(())
        }
        fn downgrade(&self, doc: &mut Value) -> Result<(), String> {
            doc.as_object_mut()
                .ok_or_else(|| "expected object".to_owned())?
                .remove("tag");
            Ok(())
        }
    }

    #[test]
    fn migrates_bidirectionally_and_preserves_forward_extensions() {
        let reg = MigrationRegistry::new("sample", 2).register(Box::new(V1ToV2Sample));
        let v1_no_ver = json!({ "name": "node-a" });
        let v2_full = json!({ "schema_version": 2, "name": "node-a", "tag": "canary" });

        // Roundtrip helper checks both v1->v2->v1 and v2->v1->v2.
        reg.verify_bidirectional_roundtrip(&json!({ "name": "node-a" }), &v2_full)
            .unwrap();
        // Lossy step that drops a field without stashing must fail verify_bidirectional_roundtrip.
        let lossy = MigrationRegistry::new("lossy", 2).register(Box::new(LossyV1ToV2));
        assert!(
            lossy
                .verify_bidirectional_roundtrip(&json!({ "name": "node-a" }), &v2_full)
                .is_err()
        );

        let mut doc = v1_no_ver;
        let up = reg.migrate_to(&mut doc, 2).unwrap();
        assert_eq!(up.from_version, 1);
        assert_eq!(up.to_version, 2);
        assert_eq!(up.steps_applied.len(), 1);
        assert_eq!(doc["tag"], "default");
        assert_eq!(doc["schema_version"], 2);

        let mut doc2 = v2_full.clone();
        let down = reg.migrate_to(&mut doc2, 1).unwrap();
        assert_eq!(down.from_version, 2);
        assert_eq!(down.to_version, 1);
        assert!(doc2.get("tag").is_none());
        assert_eq!(doc2[FORWARD_EXTENSIONS_KEY]["tag"], "canary");

        let _ = reg.migrate_to(&mut doc2, 2).unwrap();
        assert_eq!(doc2, v2_full);
        assert!(doc2.get(FORWARD_EXTENSIONS_KEY).is_none());
    }

    #[test]
    fn saves_loads_and_detects_tampering_on_atomic_snapshots() {
        let dir = tempdir().unwrap();
        let snap_path = dir.path().join("snapshots/snap-01.json");
        let entry = SnapshotFileEntry::from_payload(
            "pisasu/slots.json",
            "slots",
            2,
            json!({ "schema_version": 2, "active_slot": 1 }),
        )
        .unwrap();
        let manifest =
            StateSnapshotManifest::new_sealed("snap-01", 1, 2, 1_700_000_000_000, vec![entry])
                .unwrap();
        assert_ne!(manifest.manifest_crc32c, 0);
        assert_ne!(manifest.manifest_crc32c, 1);
        let mut zeroed = manifest.clone();
        zeroed.manifest_crc32c = 0;
        assert_eq!(
            manifest.manifest_crc32c,
            crc32c(&serde_json::to_vec(&zeroed).unwrap())
        );

        save_snapshot_atomic(&snap_path, &manifest).unwrap();
        let mode = fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = load_snapshot(&snap_path).unwrap();
        assert_eq!(loaded, manifest);

        // Tampering with payload must fail closed on outer and inner CRC32C checks.
        let mut tampered: Value = serde_json::from_slice(&fs::read(&snap_path).unwrap()).unwrap();
        tampered["files"][0]["payload"]["active_slot"] = Value::from(2);
        fs::write(&snap_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(load_snapshot(&snap_path).is_err());

        // Recomputing outer CRC with stale inner CRC must still fail closed.
        let mut bad_inner = manifest.clone();
        bad_inner.files[0].payload["active_slot"] = Value::from(2);
        bad_inner.manifest_crc32c = bad_inner.compute_manifest_crc32c().unwrap();
        assert!(bad_inner.verify_integrity().is_err());

        // Oversized snapshot must fail closed before reading unbounded bytes.
        let huge = dir.path().join("huge.snap");
        let f = fs::File::create(&huge).unwrap();
        f.set_len(MAX_SNAPSHOT_BYTES + 1).unwrap();
        drop(f);
        assert!(load_snapshot(&huge).is_err());
    }

    #[test]
    fn migrate_to_stages_clone_so_failing_step_leaves_doc_unchanged() {
        struct FailV2ToV3;
        impl SchemaMigrationStep for FailV2ToV3 {
            fn source_version(&self) -> u32 {
                2
            }
            fn target_version(&self) -> u32 {
                3
            }
            fn description(&self) -> &'static str {
                "always fail"
            }
            fn upgrade(&self, _doc: &mut Value) -> Result<(), String> {
                Err("injected step2 failure".to_owned())
            }
            fn downgrade(&self, _doc: &mut Value) -> Result<(), String> {
                Ok(())
            }
        }
        let reg = MigrationRegistry::new("staged-test", 3)
            .register(Box::new(V1ToV2Sample))
            .register(Box::new(FailV2ToV3));
        let original = json!({ "schema_version": 1, "name": "before" });
        let mut doc = original.clone();
        assert!(reg.migrate_to(&mut doc, 3).is_err());
        assert_eq!(doc, original);
    }
}
