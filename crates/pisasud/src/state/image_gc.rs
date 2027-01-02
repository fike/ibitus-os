// SPDX-License-Identifier: Apache-2.0
//! Content-addressed OCI layer reference counting and high/low watermark LRU `ImageGC` (`#20`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::fd::AsFd as _;
use std::path::Path;

use quatiara::v0::{GetStorageDiskUsageResponse, ImageRecord, LayerUsageRecord};
use rustix::fs::{Mode, OFlags, fsync, open, statvfs};

use super::storage::{
    collect_image_blob_digests, collect_referenced_images, effective_block_size,
    load_image_registry,
};
use super::validation::{atomic_write_json, validate_verity_hash};
use super::{ImageEntry, PisasuState, StateError, now_unix_ms};

/// Request parameters for reference-counted LRU OCI image garbage collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImagePruneOptions {
    /// When `true`, retain images referenced by `<state_dir>/cotes/*/meta.json`.
    pub unused_only: bool,
    /// Minimum age in seconds since `max(last_used_unix_ms, pulled_unix_ms)` before eviction.
    pub min_age_seconds: u64,
    /// Desired minimum bytes to reclaim (`0` = reclaim all eligible candidates).
    pub target_reclaim_bytes: u64,
    /// Trigger GC only when filesystem usage percent `>= high_threshold_percent` (`0` = always).
    pub high_threshold_percent: u32,
    /// Stop GC once projected usage drops to `<= low_threshold_percent` (`0` = ignore).
    pub low_threshold_percent: u32,
}

/// Summary returned after committing an `ImageGC` sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImagePruneOutcome {
    /// Number of image records evicted from `images/registry.json`.
    pub removed_count: u32,
    /// Total blob bytes unlinked (plus metadata-only image sizes).
    pub reclaimed_bytes: u64,
    /// Evicted image manifest digests (`sha256:<hex>`).
    pub removed_digests: Vec<String>,
}

fn normalized_hex(digest: &str) -> Option<String> {
    let hex = digest
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(digest.trim())
        .to_ascii_lowercase();
    validate_verity_hash(&hex).ok().map(|()| hex)
}

fn blob_file_size(blobs_sha256_dir: &Path, hex: &str) -> Option<u64> {
    let meta = fs::symlink_metadata(blobs_sha256_dir.join(hex)).ok()?;
    meta.file_type().is_file().then_some(meta.len())
}

fn image_layer_hexes(blobs_sha256_dir: &Path, entry: &ImageEntry) -> (bool, HashSet<String>) {
    let (has_manifest, mut digests) = collect_image_blob_digests(blobs_sha256_dir, entry);
    for layer in &entry.layer_digests {
        if let Some(hex) = normalized_hex(layer) {
            digests.insert(hex);
        }
    }
    (has_manifest, digests)
}

type BlobRefSummary = (HashMap<String, u32>, Vec<(bool, HashSet<String>)>);

fn count_blob_refs(blobs_sha256_dir: &Path, images: &[ImageEntry]) -> BlobRefSummary {
    let mut refs: HashMap<String, u32> = HashMap::new();
    let mut per_image = Vec::with_capacity(images.len());
    for entry in images {
        let (has_manifest, digests) = image_layer_hexes(blobs_sha256_dir, entry);
        for hex in &digests {
            *refs.entry(hex.clone()).or_insert(0) =
                refs.get(hex).copied().unwrap_or(0).saturating_add(1);
        }
        per_image.push((has_manifest, digests));
    }
    (refs, per_image)
}

/// Converts `ImageEntry` records into protobuf `ImageRecord`s with accurate `unique_size_bytes`
/// computed from current content-addressed blob reference counts.
#[must_use]
pub fn build_image_records(images: &[ImageEntry], blobs_sha256_dir: &Path) -> Vec<ImageRecord> {
    let (refs, per_image) = count_blob_refs(blobs_sha256_dir, images);
    images
        .iter()
        .zip(per_image.iter())
        .map(|(entry, (_, digests))| {
            let unique_size_bytes = digests
                .iter()
                .filter(|hex| refs.get(*hex).copied().unwrap_or(0) == 1)
                .fold(0u64, |acc, hex| {
                    acc.saturating_add(blob_file_size(blobs_sha256_dir, hex).unwrap_or(0))
                });
            ImageRecord {
                image_ref: entry.image_ref.clone(),
                digest_sha256: entry.digest_sha256.clone(),
                size_bytes: entry.size_bytes,
                pulled_unix_ms: entry.pulled_unix_ms,
                signature_verified: entry.signature_verified,
                verified_signer: entry.verified_signer.clone(),
                layer_digests: entry.layer_digests.clone(),
                unique_size_bytes,
                last_used_unix_ms: entry.last_used_unix_ms,
            }
        })
        .collect()
}

fn used_percent(used_bytes: u64, total_bytes: u64) -> u32 {
    if total_bytes == 0 {
        return 0;
    }
    let pct = (u128::from(used_bytes) * 100) / u128::from(total_bytes);
    u32::try_from(pct.min(100)).unwrap_or(100)
}

fn reclaim_target_for_watermarks(
    used_bytes: u64,
    total_bytes: u64,
    opts: ImagePruneOptions,
) -> Option<u64> {
    if opts.high_threshold_percent > 0
        && used_percent(used_bytes, total_bytes) < opts.high_threshold_percent
    {
        return None;
    }
    let watermark_target = if opts.high_threshold_percent > 0 && opts.low_threshold_percent > 0 {
        let low_bytes = (u128::from(total_bytes) * u128::from(opts.low_threshold_percent)) / 100;
        let low_u64 = u64::try_from(low_bytes.min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
        used_bytes.saturating_sub(low_u64)
    } else {
        0
    };
    Some(opts.target_reclaim_bytes.max(watermark_target))
}

fn snapshot_in_flight_pulls(map: &std::sync::Mutex<HashMap<String, usize>>) -> HashSet<String> {
    let guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.keys().cloned().collect()
}

fn entry_matches_set(entry: &ImageEntry, set: &HashSet<String>) -> bool {
    if set.contains(&entry.image_ref) || set.contains(&entry.digest_sha256) {
        return true;
    }
    if let Some(hex) = normalized_hex(&entry.digest_sha256) {
        return set.contains(&hex) || set.contains(&format!("sha256:{hex}"));
    }
    false
}

impl PisasuState {
    /// Returns live filesystem usage plus per-layer reference counts for `StorageService.GetStorageDiskUsage`.
    pub fn get_storage_disk_usage(&self) -> Result<GetStorageDiskUsageResponse, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let vfs = statvfs(&self.state_dir).map_err(|e| StateError::Io(e.to_string()))?;
        let block_size = effective_block_size(vfs.f_frsize, vfs.f_bsize);
        let total_bytes = vfs.f_blocks.saturating_mul(block_size);
        let free_bytes = vfs.f_bavail.saturating_mul(block_size);
        let used_bytes = total_bytes.saturating_sub(free_bytes);

        let reg = load_image_registry(&self.state_dir.join("images/registry.json"))?;
        let blobs_dir = self.state_dir.join("images/blobs/sha256");
        let (refs, _) = count_blob_refs(&blobs_dir, &reg.images);

        let mut layer_sizes: BTreeMap<String, (u64, u32)> = BTreeMap::new();
        for (hex, ref_count) in &refs {
            let sz = blob_file_size(&blobs_dir, hex).unwrap_or(0);
            layer_sizes.insert(hex.clone(), (sz, *ref_count));
        }
        if let Ok(entries) = fs::read_dir(&blobs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if validate_verity_hash(&name).is_ok()
                    && !layer_sizes.contains_key(&name)
                    && let Some(sz) = blob_file_size(&blobs_dir, &name)
                {
                    layer_sizes.insert(name, (sz, 0));
                }
            }
        }

        let mut image_store_bytes = 0u64;
        let mut unique_layer_bytes = 0u64;
        let mut layers = Vec::with_capacity(layer_sizes.len());
        for (hex, (size_bytes, ref_count)) in layer_sizes {
            image_store_bytes = image_store_bytes.saturating_add(size_bytes);
            if ref_count == 1 {
                unique_layer_bytes = unique_layer_bytes.saturating_add(size_bytes);
            }
            layers.push(LayerUsageRecord {
                digest_sha256: format!("sha256:{hex}"),
                size_bytes,
                ref_count,
            });
        }

        Ok(GetStorageDiskUsageResponse {
            total_bytes,
            used_bytes,
            free_bytes,
            image_store_bytes,
            unique_layer_bytes,
            layers,
        })
    }

    /// Lists indexed OCI images enriched with live `unique_size_bytes` from layer ref-counting.
    pub fn list_image_records(&self) -> Result<Vec<ImageRecord>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg = load_image_registry(&self.state_dir.join("images/registry.json"))?;
        Ok(build_image_records(
            &reg.images,
            &self.state_dir.join("images/blobs/sha256"),
        ))
    }

    /// Removes a single OCI image matched by exact `image_ref` or normalized `sha256:<hex>` digest,
    /// refusing deletion when referenced by an active Cotis, and unlinks only zero-ref blobs.
    pub fn remove_image(&self, image_ref: &str) -> Result<(bool, String), StateError> {
        let target = image_ref.trim();
        if target.is_empty()
            || target.contains("..")
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(StateError::InvalidIdentifier(format!(
                "invalid image reference '{image_ref}'"
            )));
        }
        let target_hex = normalized_hex(target);

        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let in_flight = snapshot_in_flight_pulls(&self.in_flight_pulls);
        if in_flight.contains(target)
            || target_hex.as_deref().is_some_and(|hex| {
                in_flight.contains(hex) || in_flight.contains(&format!("sha256:{hex}"))
            })
        {
            return Err(StateError::PreconditionFailed(format!(
                "cannot remove image '{target}' while pull is in flight"
            )));
        }
        let reg_path = self.state_dir.join("images/registry.json");
        let blobs_sha256_dir = self.state_dir.join("images/blobs/sha256");
        let mut reg = load_image_registry(&reg_path)?;

        let Some(idx) = reg.images.iter().position(|entry| {
            entry.image_ref == target
                || target_hex
                    .as_deref()
                    .is_some_and(|hex| normalized_hex(&entry.digest_sha256).as_deref() == Some(hex))
        }) else {
            return Ok((false, String::new()));
        };

        let target_entry = &reg.images[idx];
        if entry_matches_set(target_entry, &in_flight) {
            return Err(StateError::PreconditionFailed(format!(
                "cannot remove image '{}' while pull is in flight",
                target_entry.image_ref
            )));
        }
        let used = collect_referenced_images(&self.state_dir.join("cotes"))?;
        if entry_matches_set(target_entry, &used) {
            return Err(StateError::PreconditionFailed(format!(
                "cannot remove image '{}' referenced by active Cotis",
                target_entry.image_ref
            )));
        }

        let (mut refs, per_image) = count_blob_refs(&blobs_sha256_dir, &reg.images);
        let removed_digest = target_entry.digest_sha256.clone();
        for hex in &per_image[idx].1 {
            if let Some(cnt) = refs.get_mut(hex) {
                *cnt = cnt.saturating_sub(1);
            }
        }
        reg.images.remove(idx);
        atomic_write_json(&reg_path, &reg)?;

        // Defer blob unlinking while any PullImage is active so concurrent layer writes survive.
        let mut unlinked_any = false;
        if in_flight.is_empty() {
            for (hex, cnt) in refs {
                if cnt > 0 || validate_verity_hash(&hex).is_err() {
                    continue;
                }
                let blob_path = blobs_sha256_dir.join(&hex);
                let Ok(meta) = fs::symlink_metadata(&blob_path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                match fs::remove_file(&blob_path) {
                    Ok(()) => unlinked_any = true,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(StateError::Io(err.to_string())),
                }
            }
        }
        if unlinked_any {
            let dir_fd = open(
                &blobs_sha256_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
            fsync(dir_fd.as_fd()).map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
        }
        Ok((true, removed_digest))
    }

    /// Executes reference-counted LRU `ImageGC` respecting `unused_only`, `min_age_seconds`,
    /// `target_reclaim_bytes`, and high/low disk usage watermarks.
    pub fn prune_images_with_policy(
        &self,
        opts: ImagePruneOptions,
    ) -> Result<ImagePruneOutcome, StateError> {
        self.prune_images_with_policy_at(opts, now_unix_ms(), None)
    }

    pub(super) fn prune_images_with_policy_at(
        &self,
        opts: ImagePruneOptions,
        now_ms: u64,
        fs_usage_override: Option<(u64, u64)>,
    ) -> Result<ImagePruneOutcome, StateError> {
        quatiara::validation::validate_prune_thresholds(
            opts.high_threshold_percent,
            opts.low_threshold_percent,
        )
        .map_err(|e| StateError::InvalidIdentifier(e.to_string()))?;

        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;

        let (used_bytes, total_bytes) = if let Some(pair) = fs_usage_override {
            pair
        } else {
            let vfs = statvfs(&self.state_dir).map_err(|e| StateError::Io(e.to_string()))?;
            let block_size = effective_block_size(vfs.f_frsize, vfs.f_bsize);
            let total = vfs.f_blocks.saturating_mul(block_size);
            let free = vfs.f_bavail.saturating_mul(block_size);
            (total.saturating_sub(free), total)
        };
        let Some(effective_target) = reclaim_target_for_watermarks(used_bytes, total_bytes, opts)
        else {
            return Ok(ImagePruneOutcome::default());
        };

        let reg_path = self.state_dir.join("images/registry.json");
        let blobs_sha256_dir = self.state_dir.join("images/blobs/sha256");
        let mut reg = load_image_registry(&reg_path)?;
        if reg.images.is_empty() {
            return Ok(ImagePruneOutcome::default());
        }

        let in_flight = snapshot_in_flight_pulls(&self.in_flight_pulls);
        let referenced = if opts.unused_only {
            collect_referenced_images(&self.state_dir.join("cotes"))?
        } else {
            HashSet::new()
        };
        let min_age_ms = opts.min_age_seconds.saturating_mul(1_000);
        let (mut refs, per_image) = count_blob_refs(&blobs_sha256_dir, &reg.images);

        let mut eligible: Vec<(u64, u64, String, usize)> = Vec::new();
        for (idx, entry) in reg.images.iter().enumerate() {
            if entry_matches_set(entry, &in_flight) {
                continue;
            }
            if opts.unused_only && entry_matches_set(entry, &referenced) {
                continue;
            }
            let effective_used = entry.last_used_unix_ms.max(entry.pulled_unix_ms);
            if min_age_ms > 0 && now_ms.saturating_sub(effective_used) < min_age_ms {
                continue;
            }
            eligible.push((
                effective_used,
                entry.pulled_unix_ms,
                entry.image_ref.clone(),
                idx,
            ));
        }
        eligible.sort_unstable();

        let mut remove_indices = HashSet::new();
        let mut removed_digests = Vec::new();
        let mut projected_reclaimed = 0u64;
        for (_, _, _, idx) in eligible {
            if effective_target > 0 && projected_reclaimed >= effective_target {
                break;
            }
            let (has_manifest, ref digests) = per_image[idx];
            let mut freed_for_entry = if has_manifest {
                0u64
            } else {
                reg.images[idx].size_bytes
            };
            for hex in digests {
                if let Some(cnt) = refs.get_mut(hex) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        freed_for_entry = freed_for_entry
                            .saturating_add(blob_file_size(&blobs_sha256_dir, hex).unwrap_or(0));
                    }
                }
            }
            remove_indices.insert(idx);
            removed_digests.push(reg.images[idx].digest_sha256.clone());
            projected_reclaimed = projected_reclaimed.saturating_add(freed_for_entry);
        }
        if remove_indices.is_empty() {
            return Ok(ImagePruneOutcome::default());
        }

        let mut kept = Vec::with_capacity(reg.images.len().saturating_sub(remove_indices.len()));
        let mut metadata_only_bytes = 0u64;
        for (idx, entry) in reg.images.into_iter().enumerate() {
            if remove_indices.contains(&idx) {
                if !per_image[idx].0 {
                    metadata_only_bytes = metadata_only_bytes.saturating_add(entry.size_bytes);
                }
            } else {
                kept.push(entry);
            }
        }
        let removed_count = u32::try_from(remove_indices.len()).unwrap_or(u32::MAX);
        reg.images = kept;
        // Crash-safe order: commit pruned registry BEFORE unlinking zero-ref blobs.
        atomic_write_json(&reg_path, &reg)?;

        // Defer blob unlinking while any PullImage is active so concurrent layer writes survive.
        let mut unlinked_bytes = 0u64;
        let mut unlinked_any = false;
        if in_flight.is_empty() {
            for (hex, cnt) in refs {
                if cnt > 0 || validate_verity_hash(&hex).is_err() {
                    continue;
                }
                let blob_path = blobs_sha256_dir.join(&hex);
                let Ok(meta) = fs::symlink_metadata(&blob_path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                match fs::remove_file(&blob_path) {
                    Ok(()) => {
                        unlinked_any = true;
                        unlinked_bytes = unlinked_bytes.saturating_add(meta.len());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(StateError::Io(err.to_string())),
                }
            }
        }
        if unlinked_any {
            let dir_fd = open(
                &blobs_sha256_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
            fsync(dir_fd.as_fd()).map_err(|e| {
                StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
            })?;
        }

        Ok(ImagePruneOutcome {
            removed_count,
            reclaimed_bytes: unlinked_bytes.saturating_add(metadata_only_bytes),
            removed_digests,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_blob(blobs_dir: &Path, hex: &str, size: usize) {
        fs::create_dir_all(blobs_dir).unwrap();
        fs::write(blobs_dir.join(hex), vec![b'z'; size]).unwrap();
    }

    fn open_test_state(dir: &Path) -> PisasuState {
        PisasuState::open(
            dir,
            tecus::SagaRunner::new(std::sync::Arc::new(tecus::InMemorySagaStore::new())),
            "0.3.0",
            &"a".repeat(64),
        )
        .unwrap()
    }

    #[test]
    fn tracks_shared_layer_ref_counts_lru_watermarks_and_disk_usage() {
        let dir = tempdir().unwrap();
        let state = open_test_state(dir.path());
        let blobs = dir.path().join("images/blobs/sha256");

        let shared_hex = "1".repeat(64);
        let a_only_hex = "2".repeat(64);
        let b_only_hex = "3".repeat(64);
        let m_a = "a".repeat(64);
        let m_b = "b".repeat(64);
        let orphan_hex = "f".repeat(64);

        write_blob(&blobs, &shared_hex, 1_000);
        write_blob(&blobs, &a_only_hex, 400);
        write_blob(&blobs, &b_only_hex, 600);
        write_blob(&blobs, &m_a, 100);
        write_blob(&blobs, &m_b, 100);
        write_blob(&blobs, &orphan_hex, 50);

        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/a:v1".to_owned(),
                digest_sha256: format!("sha256:{m_a}"),
                size_bytes: 1_500,
                pulled_unix_ms: 1_000,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![
                    format!("sha256:{shared_hex}"),
                    format!("sha256:{a_only_hex}"),
                ],
                last_used_unix_ms: 2_000,
            })
            .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/b:v1".to_owned(),
                digest_sha256: format!("sha256:{m_b}"),
                size_bytes: 1_700,
                pulled_unix_ms: 3_000,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![
                    format!("sha256:{shared_hex}"),
                    format!("sha256:{b_only_hex}"),
                ],
                last_used_unix_ms: 5_000,
            })
            .unwrap();

        let recs = state.list_image_records().unwrap();
        assert_eq!(recs[0].unique_size_bytes, 500); // a_only (400) + m_a (100)
        assert_eq!(recs[1].unique_size_bytes, 700); // b_only (600) + m_b (100)

        let usage = state.get_storage_disk_usage().unwrap();
        assert_eq!(usage.image_store_bytes, 2_250);
        assert_eq!(usage.unique_layer_bytes, 1_200);
        let shared_layer = usage
            .layers
            .iter()
            .find(|l| l.digest_sha256 == format!("sha256:{shared_hex}"))
            .unwrap();
        assert_eq!(shared_layer.ref_count, 2);

        // Below high watermark -> no-op.
        let noop = state
            .prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: true,
                    high_threshold_percent: 85,
                    low_threshold_percent: 70,
                    ..Default::default()
                },
                10_000,
                Some((700, 1_000)),
            )
            .unwrap();
        assert_eq!(noop.removed_count, 0);

        // High watermark hit with target <= 500 -> evicts LRU image a only; keeps b and shared layer!
        let evicted_a = state
            .prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: true,
                    min_age_seconds: 5,
                    target_reclaim_bytes: 500,
                    high_threshold_percent: 85,
                    low_threshold_percent: 80,
                },
                10_000,
                Some((850, 1_000)),
            )
            .unwrap();
        assert_eq!(evicted_a.removed_count, 1);
        assert_eq!(evicted_a.removed_digests, vec![format!("sha256:{m_a}")]);
        assert!(
            blobs.join(&shared_hex).exists(),
            "shared layer must survive"
        );
        assert!(
            !blobs.join(&a_only_hex).exists(),
            "unique layer of a unlinked"
        );
        assert!(!blobs.join(&m_a).exists());
        assert!(blobs.join(&b_only_hex).exists());

        // Invalid thresholds rejected fail-closed.
        assert!(
            state
                .prune_images_with_policy(ImagePruneOptions {
                    high_threshold_percent: 50,
                    low_threshold_percent: 80,
                    ..Default::default()
                })
                .is_err()
        );
    }

    #[test]
    fn protects_images_referenced_by_cotes_and_respects_min_age() {
        let dir = tempdir().unwrap();
        let state = open_test_state(dir.path());
        fs::create_dir_all(dir.path().join("cotes/web-01")).unwrap();
        fs::write(
            dir.path().join("cotes/web-01/meta.json"),
            r#"{"spec":{"image_ref":"oci://local/pinned:1"}}"#,
        )
        .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/pinned:1".to_owned(),
                digest_sha256: format!("sha256:{}", "d".repeat(64)),
                size_bytes: 1_000,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![],
                last_used_unix_ms: 100,
            })
            .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/fresh:1".to_owned(),
                digest_sha256: format!("sha256:{}", "e".repeat(64)),
                size_bytes: 2_000,
                pulled_unix_ms: 9_500,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![],
                last_used_unix_ms: 9_500,
            })
            .unwrap();

        let res = state
            .prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: true,
                    min_age_seconds: 1,
                    ..Default::default()
                },
                10_000,
                Some((900, 1_000)),
            )
            .unwrap();
        assert_eq!(res.removed_count, 0);
        assert_eq!(state.list_images().unwrap().len(), 2);
    }

    #[test]
    fn remove_image_targets_only_matching_entry_and_protects_active_refs() {
        let dir = tempfile::tempdir().unwrap();
        let state = open_test_state(dir.path());
        let blobs = dir.path().join("images/blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        let shared = "1".repeat(64);
        let uniq_a = "2".repeat(64);
        let uniq_b = "3".repeat(64);
        for h in [&shared, &uniq_a, &uniq_b] {
            fs::write(blobs.join(h), b"layer").unwrap();
        }
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/a:1".to_owned(),
                digest_sha256: format!("sha256:{uniq_a}"),
                size_bytes: 10,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![format!("sha256:{shared}"), format!("sha256:{uniq_a}")],
                last_used_unix_ms: 100,
            })
            .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/b:1".to_owned(),
                digest_sha256: format!("sha256:{uniq_b}"),
                size_bytes: 10,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![format!("sha256:{shared}"), format!("sha256:{uniq_b}")],
                last_used_unix_ms: 100,
            })
            .unwrap();

        // Missing image is idempotent (removed=false).
        assert_eq!(
            state.remove_image("oci://local/missing:1").unwrap(),
            (false, String::new())
        );
        // Active Cotis reference blocks removal.
        let cotes = dir.path().join("cotes/pod1");
        fs::create_dir_all(&cotes).unwrap();
        fs::write(
            cotes.join("meta.json"),
            r#"{"spec":{"image_ref":"oci://local/b:1"}}"#,
        )
        .unwrap();
        assert!(matches!(
            state.remove_image("oci://local/b:1"),
            Err(StateError::PreconditionFailed(_))
        ));
        // Removing image A keeps B and shared blob intact while unlinking A's unique blob.
        let (removed, digest) = state.remove_image("oci://local/a:1").unwrap();
        assert!(removed);
        assert_eq!(digest, format!("sha256:{uniq_a}"));
        assert!(!blobs.join(&uniq_a).exists());
        assert!(blobs.join(&shared).exists());
        assert!(blobs.join(&uniq_b).exists());
        assert_eq!(state.list_images().unwrap().len(), 1);
    }

    #[test]
    fn image_gc_fails_closed_on_unreadable_cotis_metadata_and_digest_pin() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempdir().unwrap();
        let state = open_test_state(dir.path());
        let blobs = dir.path().join("images/blobs/sha256");
        let dig_hex = "7".repeat(64);
        write_blob(&blobs, &dig_hex, 128);
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/app:v2".to_owned(),
                digest_sha256: format!("sha256:{dig_hex}"),
                size_bytes: 128,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![],
                last_used_unix_ms: 100,
            })
            .unwrap();

        let pod_dir = dir.path().join("cotes/pod-pin");
        fs::create_dir_all(&pod_dir).unwrap();
        let meta_path = pod_dir.join("meta.json");
        fs::write(
            &meta_path,
            format!(r#"{{"spec":{{"image_ref":"oci://local/other@sha256:{dig_hex}"}}}}"#),
        )
        .unwrap();
        // Embedded @sha256 digest pin protects the matching image record.
        assert!(matches!(
            state.remove_image("oci://local/app:v2"),
            Err(StateError::PreconditionFailed(_))
        ));
        assert_eq!(
            state
                .prune_images_with_policy_at(
                    ImagePruneOptions {
                        unused_only: true,
                        ..Default::default()
                    },
                    10_000,
                    Some((900, 1_000)),
                )
                .unwrap()
                .removed_count,
            0
        );

        // Corrupt meta.json fails closed.
        fs::write(&meta_path, b"{not-json").unwrap();
        assert!(matches!(
            state.remove_image("oci://local/app:v2"),
            Err(StateError::Io(_))
        ));
        assert!(matches!(
            state.prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: true,
                    ..Default::default()
                },
                10_000,
                Some((900, 1_000)),
            ),
            Err(StateError::Io(_))
        ));

        // EACCES (0o000) fails closed for non-root callers (restore 0o755 before drop).
        if rustix::process::geteuid().as_raw() != 0 {
            let cotes_dir = dir.path().join("cotes");
            fs::set_permissions(&cotes_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let rm_res = state.remove_image("oci://local/app:v2");
            let prune_res = state.prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: true,
                    ..Default::default()
                },
                10_000,
                Some((900, 1_000)),
            );
            fs::set_permissions(&cotes_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(rm_res, Err(StateError::Io(_))));
            assert!(matches!(prune_res, Err(StateError::Io(_))));
        }
        assert!(blobs.join(&dig_hex).exists());
        assert_eq!(state.list_images().unwrap().len(), 1);
    }

    #[test]
    fn pin_in_flight_pull_blocks_remove_and_defers_blob_unlink() {
        let dir = tempdir().unwrap();
        let state = open_test_state(dir.path());
        let blobs = dir.path().join("images/blobs/sha256");
        let dig_a = "8".repeat(64);
        let dig_b = "9".repeat(64);
        write_blob(&blobs, &dig_a, 64);
        write_blob(&blobs, &dig_b, 64);
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/a:1".to_owned(),
                digest_sha256: format!("sha256:{dig_a}"),
                size_bytes: 64,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![],
                last_used_unix_ms: 100,
            })
            .unwrap();
        state
            .record_pulled_image(ImageEntry {
                image_ref: "oci://local/b:1".to_owned(),
                digest_sha256: format!("sha256:{dig_b}"),
                size_bytes: 64,
                pulled_unix_ms: 100,
                signature_verified: false,
                verified_signer: String::new(),
                layer_digests: vec![],
                last_used_unix_ms: 100,
            })
            .unwrap();

        let guard = state.pin_in_flight_pull("oci://local/a:1", &format!("sha256:{dig_a}"));
        assert!(matches!(
            state.remove_image("oci://local/a:1"),
            Err(StateError::PreconditionFailed(_))
        ));
        assert!(matches!(
            state.remove_image(&format!("sha256:{dig_a}")),
            Err(StateError::PreconditionFailed(_))
        ));
        // Even unused_only=false skips pinned entry and defers blob unlinking while any pull runs.
        let pruned = state
            .prune_images_with_policy_at(
                ImagePruneOptions {
                    unused_only: false,
                    ..Default::default()
                },
                10_000,
                Some((900, 1_000)),
            )
            .unwrap();
        assert_eq!(pruned.removed_count, 1);
        assert_eq!(pruned.removed_digests, vec![format!("sha256:{dig_b}")]);
        assert!(
            blobs.join(&dig_b).exists(),
            "blob unlink deferred during pull"
        );
        assert!(blobs.join(&dig_a).exists());

        drop(guard);
        let (removed, _) = state.remove_image("oci://local/a:1").unwrap();
        assert!(removed);
        assert!(!blobs.join(&dig_a).exists());
    }
}
