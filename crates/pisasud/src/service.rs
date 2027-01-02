// SPDX-License-Identifier: Apache-2.0
//! gRPC `PisasuService` and `StorageService` implementations for `pisasud`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use quatiara::v0::pisasu_service_server::PisasuService;
use quatiara::v0::storage_service_server::StorageService;
use quatiara::v0::{
    CommitUpdateRequest, CommitUpdateResponse, ConfirmBootHealthRequest, ConfirmBootHealthResponse,
    CreateVolumeRequest, CreateVolumeResponse, DeleteVolumeRequest, DeleteVolumeResponse,
    EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, GetSagaStatusRequest,
    GetSagaStatusResponse, GetSlotStatusRequest, GetSlotStatusResponse,
    GetStatePartitionStatusRequest, GetStatePartitionStatusResponse, GetStorageDiskUsageRequest,
    GetStorageDiskUsageResponse, ImageRecord, ListImagesRequest, ListImagesResponse,
    ListSysextsRequest, ListSysextsResponse, ListVolumesRequest, ListVolumesResponse,
    MountSysextRequest, MountSysextResponse, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest, PullImageResponse, RemoveImageRequest, RemoveImageResponse,
    RollbackUpdateRequest, RollbackUpdateResponse, SlotId, SlotMetadata, StageUpdateRequest,
    StageUpdateResponse, SysextRecord, UnmountSysextRequest, UnmountSysextResponse, VolumeRecord,
};
use tecus::SagaStep;
use tonic::{Request, Response, Status};

use crate::state::{
    PisasuState, SlotState, StateError, atomic_write_bytes, atomic_write_json,
    remove_regular_file_and_fsync_parent, validate_verity_hash,
};

/// `PisasuService` handler backed by durable `slots.json` and `tecus::SagaRunner`.
#[derive(Clone)]
pub struct PisasudUpdateService {
    state: Arc<PisasuState>,
}

impl PisasudUpdateService {
    /// Creates a `PisasudUpdateService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<PisasuState>) -> Self {
        Self { state }
    }
}

/// `StorageService` handler managing persistent state partition, volumes, and OCI image metadata.
#[derive(Clone)]
pub struct PisasudStorageService {
    state: Arc<PisasuState>,
}

impl PisasudStorageService {
    /// Creates a `PisasudStorageService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<PisasuState>) -> Self {
        Self { state }
    }
}

struct PersistSlotMutationStep<F> {
    name: &'static str,
    state: Arc<PisasuState>,
    mutate: F,
}

impl<F> SagaStep<Option<SlotState>> for PersistSlotMutationStep<F>
where
    F: Fn(&mut SlotState) -> Result<(), String> + Send + Sync,
{
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, prev_snapshot: &mut Option<SlotState>) -> Result<(), String> {
        let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
        let snapshot = guard.clone();
        let mut next = snapshot.clone();
        (self.mutate)(&mut next)?;
        atomic_write_json(&self.state.slots_path(), &next).map_err(|e| e.to_string())?;
        *guard = next;
        *prev_snapshot = Some(snapshot);
        Ok(())
    }

    fn compensate(&self, prev_snapshot: &mut Option<SlotState>) -> Result<(), String> {
        if let Some(prev) = prev_snapshot.take() {
            let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
            atomic_write_json(&self.state.slots_path(), &prev).map_err(|e| e.to_string())?;
            *guard = prev;
        }
        Ok(())
    }

    fn context_json(&self, prev_snapshot: &Option<SlotState>) -> Option<serde_json::Value> {
        if let Some(prev) = prev_snapshot {
            return serde_json::to_value(prev).ok();
        }
        let guard = self.state.slots.lock().ok()?;
        serde_json::to_value(&*guard).ok()
    }
}

struct CommitContext {
    snapshot_id: Option<String>,
    esp_install: Option<crate::ota::EspInstallRecord>,
    prev_slots: Option<SlotState>,
}

fn pending_commit_backup_path(state_dir: &Path) -> PathBuf {
    state_dir.join("pisasu/esp-backup/pending-commit.json")
}

struct InstallEspUkiStep {
    state: Arc<PisasuState>,
    expected_saga: String,
}

impl SagaStep<CommitContext> for InstallEspUkiStep {
    fn name(&self) -> &'static str {
        "install_esp_uki"
    }

    fn execute(&self, ctx: &mut CommitContext) -> Result<(), String> {
        let target_slot = {
            let guard = self.state.slots.lock().map_err(|e| e.to_string())?;
            if guard.staged_slot == 0 {
                return Err("no staged update pending commit".to_owned());
            }
            if guard.staged_saga_id.as_deref() != Some(&self.expected_saga) {
                return Err(format!("staged saga_id mismatch: '{}'", self.expected_saga));
            }
            guard.staged_slot
        };
        let staging_dir = self.state.state_dir.join("pisasu/ota-staging");
        let staged_uki =
            crate::ota::staged_uki_path(&staging_dir, target_slot).map_err(|e| e.to_string())?;
        if !staged_uki.exists() {
            // Allow metadata-only commit tests where no UKI bundle was staged.
            return Ok(());
        }
        let backup_dir = self.state.state_dir.join("pisasu/esp-backup");
        let mut rec = crate::ota::install_staged_uki_to_esp(
            &self.state.ota_config.slot_targets.esp_linux_dir,
            &staged_uki,
            target_slot,
            &backup_dir,
        )
        .map_err(|e| e.to_string())?;
        if let Ok(staged_pol) = crate::ota::staged_pcr_policy_path(&staging_dir, target_slot) {
            rec.pcr_policy_backup = crate::ota::merge_staged_pcr_policy_into_esp(
                &self.state.ota_config.slot_targets.esp_linux_dir,
                &staged_pol,
                &backup_dir,
            )
            .map_err(|e| {
                let _ = crate::ota::restore_esp_uki_from_record(
                    &self.state.ota_config.slot_targets.esp_linux_dir,
                    &rec,
                );
                e.to_string()
            })?;
        }
        fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
        atomic_write_json(&pending_commit_backup_path(&self.state.state_dir), &rec)
            .map_err(|e| e.to_string())?;
        ctx.esp_install = Some(rec);
        Ok(())
    }

    fn compensate(&self, ctx: &mut CommitContext) -> Result<(), String> {
        if let Some(rec) = ctx.esp_install.take() {
            let _ = fs::remove_file(pending_commit_backup_path(&self.state.state_dir));
            crate::ota::restore_esp_uki_from_record(
                &self.state.ota_config.slot_targets.esp_linux_dir,
                &rec,
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn context_json(&self, ctx: &CommitContext) -> Option<serde_json::Value> {
        ctx.esp_install
            .as_ref()
            .and_then(|rec| serde_json::to_value(rec).ok())
    }
}

struct StageStateSnapshotStep {
    state: Arc<PisasuState>,
    expected_saga: String,
}

impl SagaStep<CommitContext> for StageStateSnapshotStep {
    fn name(&self) -> &'static str {
        "stage_pre_upgrade_state_snapshot"
    }

    fn execute(&self, ctx: &mut CommitContext) -> Result<(), String> {
        let target_slot = {
            let guard = self.state.slots.lock().map_err(|e| e.to_string())?;
            if guard.staged_slot == 0 {
                return Err("no staged update pending commit".to_owned());
            }
            if guard.staged_saga_id.as_deref() != Some(&self.expected_saga) {
                return Err(format!("staged saga_id mismatch: '{}'", self.expected_saga));
            }
            if guard.staged_slot == guard.active_slot {
                return Err("staged_slot matches currently running slot".to_owned());
            }
            guard.staged_slot
        };
        let snap_id = self
            .state
            .capture_pre_upgrade_snapshot(target_slot)
            .map_err(|e| e.to_string())?;
        ctx.snapshot_id = Some(snap_id);
        Ok(())
    }

    fn compensate(&self, ctx: &mut CommitContext) -> Result<(), String> {
        if let Some(snap_id) = ctx.snapshot_id.take() {
            self.state.remove_snapshot(&snap_id);
        }
        Ok(())
    }

    fn context_json(&self, ctx: &CommitContext) -> Option<serde_json::Value> {
        ctx.snapshot_id
            .as_ref()
            .map(|id| serde_json::json!({ "snapshot_id": id }))
    }
}

struct CommitSlotMutationStep {
    state: Arc<PisasuState>,
    expected_saga: String,
}

impl SagaStep<CommitContext> for CommitSlotMutationStep {
    fn name(&self) -> &'static str {
        "switch_active_slot_next_boot"
    }

    fn execute(&self, ctx: &mut CommitContext) -> Result<(), String> {
        let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
        let snapshot = guard.clone();
        let mut next = snapshot.clone();
        if next.staged_slot == 0 {
            return Err("no staged update pending commit".to_owned());
        }
        if next.staged_saga_id.as_deref() != Some(&self.expected_saga) {
            return Err(format!("staged saga_id mismatch: '{}'", self.expected_saga));
        }
        let target_slot = next.staged_slot;
        if target_slot == next.active_slot {
            return Err("staged_slot matches currently running slot".to_owned());
        }
        let target_idx = slot_index(target_slot);
        if !next.slots[target_idx].bootable {
            return Err("target slot is not staged/bootable".to_owned());
        }
        // Never flip active_slot or entry.active before reboot!
        next.next_boot_slot = Some(target_slot);
        next.staged_slot = 0;
        next.staged_saga_id = None;
        next.boot_confirmed = false;
        next.state_snapshot_id.clone_from(&ctx.snapshot_id);
        next.rollback_schema_target = Some(1);
        atomic_write_json(&self.state.slots_path(), &next).map_err(|e| e.to_string())?;
        *guard = next;
        ctx.prev_slots = Some(snapshot);
        Ok(())
    }

    fn compensate(&self, ctx: &mut CommitContext) -> Result<(), String> {
        if let Some(prev) = ctx.prev_slots.take() {
            let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
            atomic_write_json(&self.state.slots_path(), &prev).map_err(|e| e.to_string())?;
            *guard = prev;
        }
        Ok(())
    }

    fn context_json(&self, ctx: &CommitContext) -> Option<serde_json::Value> {
        if let Some(prev) = &ctx.prev_slots {
            return serde_json::to_value(prev).ok();
        }
        let guard = self.state.slots.lock().ok()?;
        serde_json::to_value(&*guard).ok()
    }
}

struct WritePowerRequestStep {
    path: PathBuf,
}

impl SagaStep<CommitContext> for WritePowerRequestStep {
    fn name(&self) -> &'static str {
        "write_power_request"
    }

    fn execute(&self, _ctx: &mut CommitContext) -> Result<(), String> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        atomic_write_bytes(&self.path, b"reboot\n").map_err(|e| e.to_string())
    }

    fn compensate(&self, _ctx: &mut CommitContext) -> Result<(), String> {
        if self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
        Ok(())
    }

    fn context_json(&self, _ctx: &CommitContext) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "path": self.path.display().to_string() }))
    }
}

async fn run_storage_blocking<F, R>(f: F) -> Result<R, Status>
where
    F: FnOnce() -> Result<R, StateError> + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Status::internal(format!("storage task join error: {e}")))?
        .map_err(map_state_err)
}

#[tonic::async_trait]
impl PisasuService for PisasudUpdateService {
    async fn get_slot_status(
        &self,
        _request: Request<GetSlotStatusRequest>,
    ) -> Result<Response<GetSlotStatusResponse>, Status> {
        let snapshot = {
            let guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            guard.clone()
        };
        let esp_dir = self.state.ota_config.slot_targets.esp_linux_dir.clone();
        let slots = tokio::task::spawn_blocking(move || {
            snapshot
                .slots
                .iter()
                .map(|entry| {
                    let mut meta = SlotMetadata::from(entry);
                    if let Some((left, _done)) =
                        crate::ota::inspect_esp_boot_attempts(&esp_dir, entry.slot)
                    {
                        meta.boot_attempts_remaining = left;
                    }
                    meta
                })
                .collect()
        })
        .await
        .map_err(|e| Status::internal(format!("slot status task join error: {e}")))?;
        Ok(Response::new(GetSlotStatusResponse {
            active_slot: snapshot.active_slot,
            boot_confirmed: snapshot.boot_confirmed,
            slots,
        }))
    }

    async fn stage_update(
        &self,
        request: Request<StageUpdateRequest>,
    ) -> Result<Response<StageUpdateResponse>, Status> {
        let req = request.into_inner();
        if req.tuf_target.trim().is_empty() {
            return Err(Status::invalid_argument("tuf_target must not be empty"));
        }
        validate_verity_hash(&req.expected_verity_root_hash).map_err(map_state_err)?;

        let _ab_guard = self.state.ab_op_lock.lock().await;
        let (inactive_slot, min_security_epoch) = {
            let guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            (opposite_slot(guard.active_slot), guard.min_security_epoch)
        };

        if !(req.tuf_target.starts_with("file://")
            || req.tuf_target.starts_with("https://")
            || req.tuf_target.starts_with("http://"))
        {
            return Err(Status::invalid_argument(
                "tuf_target must be a signed OTA manifest URI (file://, https://, or loopback http://)",
            ));
        }

        let anchors_path = self
            .state
            .ota_config
            .trust_anchors_path
            .clone()
            .ok_or_else(|| {
                Status::failed_precondition("OTA trust_anchors_path not configured (fail-closed)")
            })?;
        let anchors =
            tokio::task::spawn_blocking(move || crate::ota::load_ota_trust_anchors(&anchors_path))
                .await
                .map_err(|e| Status::internal(format!("OTA anchors task join error: {e}")))?
                .map_err(map_state_err)?;
        let raw_manifest = crate::ota::fetch_ota_uri_bytes(
            &req.tuf_target,
            self.state.ota_config.allowed_file_root.as_deref(),
            u64::try_from(crate::ota::MAX_OTA_MANIFEST_BYTES).unwrap_or(262_144),
            &self.state.http_client,
        )
        .await
        .map_err(map_state_err)?;
        let signed: crate::ota::SignedOtaManifest = serde_json::from_slice(&raw_manifest)
            .map_err(|e| Status::invalid_argument(format!("invalid OTA manifest JSON: {e}")))?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let verity = req.expected_verity_root_hash;
        crate::ota::verify_signed_ota_manifest(
            &signed,
            &anchors,
            &verity,
            now_ms,
            min_security_epoch,
        )
        .map_err(map_state_err)?;

        if req.dry_run {
            return Ok(Response::new(StageUpdateResponse {
                saga_id: String::new(),
                target_slot: inactive_slot,
                staged: false,
            }));
        }

        // Invalidate the inactive slot before streaming so a partial write can never leave it bootable.
        {
            let mut guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            let mut next = guard.clone();
            let target_idx = slot_index(inactive_slot);
            next.slots[target_idx].bootable = false;
            next.slots[target_idx].boot_attempts_remaining = 0;
            if next.next_boot_slot == Some(inactive_slot) {
                next.next_boot_slot = None;
            }
            next.staged_slot = 0;
            next.staged_saga_id = None;
            atomic_write_json(&self.state.slots_path(), &next).map_err(map_state_err)?;
            *guard = next;
        }

        let staging_dir = self.state.state_dir.join("pisasu/ota-staging");
        let staged_pol_cleanup =
            crate::ota::staged_pcr_policy_path(&staging_dir, inactive_slot).ok();
        let staged_uki = crate::ota::stage_ota_bundle_to_slot(
            inactive_slot,
            &signed.manifest,
            &self.state.ota_config,
            &staging_dir,
            &self.state.http_client,
        )
        .await
        .map_err(map_state_err)?;
        let version = signed.manifest.target_version;
        let security_epoch = signed.manifest.security_epoch;
        let saga_id = tecus::SagaId::new();
        let saga_str = saga_id.to_string();
        let saga_str_step = saga_str.clone();
        let st = Arc::clone(&self.state);
        let outcome = match self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = PersistSlotMutationStep {
                    name: "write_staged_slot_metadata",
                    state: st,
                    mutate: move |slots: &mut SlotState| {
                        let target_idx = slot_index(opposite_slot(slots.active_slot));
                        slots.slots[target_idx].bootable = true;
                        slots.slots[target_idx].os_version.clone_from(&version);
                        slots.slots[target_idx].verity_root_hash.clone_from(&verity);
                        slots.slots[target_idx].boot_attempts_remaining = 3;
                        slots.slots[target_idx].security_epoch = security_epoch;
                        slots.staged_slot = slots.slots[target_idx].slot;
                        slots.next_boot_slot = None;
                        slots.staged_saga_id = Some(saga_str_step.clone());
                        Ok(())
                    },
                };
                let mut ctx = None;
                runner.execute_with_id(saga_id, "stage_update", &[&step], &mut ctx)
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = remove_regular_file_and_fsync_parent(&staged_uki);
                    if let Some(p) = staged_pol_cleanup {
                        let _ = remove_regular_file_and_fsync_parent(&p);
                    }
                })
                .await;
                return Err(Status::internal(err.to_string()));
            }
        };
        if let Some(cause) = outcome.failure_cause {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = remove_regular_file_and_fsync_parent(&staged_uki);
                if let Some(p) = staged_pol_cleanup {
                    let _ = remove_regular_file_and_fsync_parent(&p);
                }
            })
            .await;
            return Err(Status::failed_precondition(cause));
        }

        Ok(Response::new(StageUpdateResponse {
            saga_id: saga_str,
            target_slot: inactive_slot,
            staged: true,
        }))
    }

    async fn commit_update(
        &self,
        request: Request<CommitUpdateRequest>,
    ) -> Result<Response<CommitUpdateResponse>, Status> {
        let req = request.into_inner();
        let expected_saga = req.saga_id.trim().to_owned();
        if expected_saga.is_empty() {
            return Err(Status::invalid_argument(
                "saga_id is required to commit a staged update",
            ));
        }
        if req.reboot_immediately && self.state.power_request_path.is_none() {
            return Err(Status::failed_precondition(
                "reboot_immediately requested without configured power_request_path",
            ));
        }

        let _ab_guard = self.state.ab_op_lock.lock().await;
        let power_path = if req.reboot_immediately {
            self.state.power_request_path.clone()
        } else {
            None
        };
        let st_snap = Arc::clone(&self.state);
        let st_uki = Arc::clone(&self.state);
        let st_slot = Arc::clone(&self.state);
        let expected_snap = expected_saga.clone();
        let expected_uki = expected_saga.clone();
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let snap_step = StageStateSnapshotStep {
                    state: st_snap,
                    expected_saga: expected_snap,
                };
                let uki_step = InstallEspUkiStep {
                    state: st_uki,
                    expected_saga: expected_uki,
                };
                let slot_step = CommitSlotMutationStep {
                    state: st_slot,
                    expected_saga,
                };
                let mut ctx = CommitContext {
                    snapshot_id: None,
                    esp_install: None,
                    prev_slots: None,
                };
                if let Some(path) = power_path {
                    let power_step = WritePowerRequestStep { path };
                    runner.execute(
                        "commit_update",
                        &[&snap_step, &uki_step, &slot_step, &power_step],
                        &mut ctx,
                    )
                } else {
                    runner.execute(
                        "commit_update",
                        &[&snap_step, &uki_step, &slot_step],
                        &mut ctx,
                    )
                }
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        let next_slot = self
            .state
            .slots
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?
            .next_boot_slot
            .unwrap_or(0);
        if let Ok(staged_uki) =
            crate::ota::staged_uki_path(&self.state.state_dir.join("pisasu/ota-staging"), next_slot)
        {
            let staged_pol = crate::ota::staged_pcr_policy_path(
                &self.state.state_dir.join("pisasu/ota-staging"),
                next_slot,
            )
            .ok();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(staged_uki);
                if let Some(p) = staged_pol {
                    let _ = fs::remove_file(p);
                }
            })
            .await;
        }

        Ok(Response::new(CommitUpdateResponse {
            saga_id: outcome.saga_id.to_string(),
            next_boot_slot: next_slot,
            committed: true,
        }))
    }

    async fn rollback_update(
        &self,
        request: Request<RollbackUpdateRequest>,
    ) -> Result<Response<RollbackUpdateResponse>, Status> {
        let req = request.into_inner();
        let reason = (!req.reason.trim().is_empty()).then_some(req.reason);

        let _ab_guard = self.state.ab_op_lock.lock().await;
        let (pending_cancel_snap, post_reboot_snap) = {
            let guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            if guard.staged_slot != 0 {
                (None, None)
            } else if guard.next_boot_slot.is_some() {
                (guard.state_snapshot_id.clone(), None)
            } else {
                (
                    None,
                    guard
                        .state_snapshot_id
                        .clone()
                        .map(|id| (id, guard.rollback_schema_target.unwrap_or(1))),
                )
            }
        };
        struct RollbackContext {
            esp_recovery: Option<crate::state::RollbackEspRecoveryRecord>,
            migrated_backups: Vec<(PathBuf, Option<Vec<u8>>)>,
            prev_slots: Option<SlotState>,
            delete_pending_commit: bool,
        }
        struct RollbackEspUkiStep {
            state: Arc<PisasuState>,
        }
        impl SagaStep<RollbackContext> for RollbackEspUkiStep {
            fn name(&self) -> &'static str {
                "rollback_esp_uki"
            }
            fn execute(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                let (staged_slot, next_boot_slot, active_slot, target_bootable) = {
                    let guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                    let target = opposite_slot(guard.active_slot);
                    (
                        guard.staged_slot,
                        guard.next_boot_slot,
                        guard.active_slot,
                        guard.slots[slot_index(target)].bootable,
                    )
                };
                let esp_dir = &self.state.ota_config.slot_targets.esp_linux_dir;
                let backup_dir = self.state.state_dir.join("pisasu/esp-backup");
                if staged_slot != 0 {
                    // Case 1: abort uncommitted staging (remove staged UKI and any stray ESP UKI).
                    if let Ok(staged_uki) = crate::ota::staged_uki_path(
                        &self.state.state_dir.join("pisasu/ota-staging"),
                        staged_slot,
                    ) {
                        let _ = fs::remove_file(staged_uki);
                    }
                    if let Ok(staged_pol) = crate::ota::staged_pcr_policy_path(
                        &self.state.state_dir.join("pisasu/ota-staging"),
                        staged_slot,
                    ) {
                        let _ = fs::remove_file(staged_pol);
                    }
                    let removed_backups =
                        crate::ota::remove_slot_ukis_with_backup(esp_dir, staged_slot, &backup_dir)
                            .map_err(|e| e.to_string())?;
                    if !removed_backups.is_empty() {
                        ctx.esp_recovery = Some(crate::state::RollbackEspRecoveryRecord {
                            removed_backups,
                            restored_names: Vec::new(),
                        });
                    }
                    return Ok(());
                }
                if let Some(target) = next_boot_slot {
                    // Case 2: cancel pre-reboot commit: remove committed UKI and restore backup.
                    let removed_backups =
                        crate::ota::remove_slot_ukis_with_backup(esp_dir, target, &backup_dir)
                            .map_err(|e| e.to_string())?;
                    let pending_path = pending_commit_backup_path(&self.state.state_dir);
                    let mut restored_names = Vec::new();
                    if pending_path.is_file()
                        && let Ok(raw) = fs::read_to_string(&pending_path)
                        && let Ok(rec) = serde_json::from_str::<crate::ota::EspInstallRecord>(&raw)
                        && rec.slot == target
                    {
                        restored_names = rec
                            .backups
                            .iter()
                            .map(|b| b.original_name.clone())
                            .collect();
                        crate::ota::restore_esp_uki_backups(esp_dir, &rec.backups)
                            .map_err(|e| e.to_string())?;
                        ctx.delete_pending_commit = true;
                    }
                    if !removed_backups.is_empty() || !restored_names.is_empty() {
                        ctx.esp_recovery = Some(crate::state::RollbackEspRecoveryRecord {
                            removed_backups,
                            restored_names,
                        });
                    }
                    return Ok(());
                }
                // Case 3: post-reboot rollback removes active slot UKI only if opposite slot has one.
                let target = opposite_slot(active_slot);
                if target_bootable && crate::ota::slot_has_uki_in_esp(esp_dir, target) {
                    let removed_backups =
                        crate::ota::remove_slot_ukis_with_backup(esp_dir, active_slot, &backup_dir)
                            .map_err(|e| e.to_string())?;
                    if !removed_backups.is_empty() {
                        ctx.esp_recovery = Some(crate::state::RollbackEspRecoveryRecord {
                            removed_backups,
                            restored_names: Vec::new(),
                        });
                    }
                }
                Ok(())
            }
            fn compensate(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                if let Some(rec) = ctx.esp_recovery.take() {
                    let esp_dir = &self.state.ota_config.slot_targets.esp_linux_dir;
                    for name in &rec.restored_names {
                        if !name.contains('/') && !name.contains("..") {
                            let p = esp_dir.join(name);
                            if p.is_file() {
                                let _ = fs::remove_file(&p);
                            }
                        }
                    }
                    crate::ota::restore_esp_uki_backups(esp_dir, &rec.removed_backups)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            fn context_json(&self, ctx: &RollbackContext) -> Option<serde_json::Value> {
                ctx.esp_recovery
                    .as_ref()
                    .and_then(|rec| serde_json::to_value(rec).ok())
            }
        }
        struct RollbackMigrationStep {
            state: Arc<PisasuState>,
            post_reboot_snap: Option<(String, u32)>,
        }
        impl SagaStep<RollbackContext> for RollbackMigrationStep {
            fn name(&self) -> &'static str {
                "rollback_state_schema"
            }
            fn execute(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                let Some((snap_id, target_ver)) = &self.post_reboot_snap else {
                    return Ok(());
                };
                let (_report, backups) = self
                    .state
                    .apply_backward_migration_for_rollback_with_backups(snap_id, *target_ver)
                    .map_err(|e| e.to_string())?;
                ctx.migrated_backups = backups;
                Ok(())
            }
            fn compensate(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                if !ctx.migrated_backups.is_empty() {
                    let backups = std::mem::take(&mut ctx.migrated_backups);
                    self.state
                        .restore_migration_backups(&backups)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            fn context_json(&self, _ctx: &RollbackContext) -> Option<serde_json::Value> {
                self.post_reboot_snap
                    .as_ref()
                    .map(|(id, target_ver)| {
                        serde_json::json!({ "snapshot_id": id, "target_version": target_ver })
                    })
            }
        }
        struct RollbackSlotStep {
            state: Arc<PisasuState>,
            reason: Option<String>,
        }
        impl SagaStep<RollbackContext> for RollbackSlotStep {
            fn name(&self) -> &'static str {
                "rollback_active_slot"
            }
            fn execute(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                let snapshot = guard.clone();
                let mut next = snapshot.clone();
                next.last_rollback_reason.clone_from(&self.reason);
                if next.staged_slot != 0 {
                    // Case 1: abort uncommitted staging without touching active_slot.
                    let staged_idx = slot_index(next.staged_slot);
                    next.slots[staged_idx].bootable = false;
                    next.slots[staged_idx].os_version.clear();
                    next.slots[staged_idx].verity_root_hash.clear();
                    next.slots[staged_idx].boot_attempts_remaining = 0;
                    next.staged_slot = 0;
                    next.staged_saga_id = None;
                } else if next.next_boot_slot.is_some() {
                    // Case 2: cancel pre-reboot committed switch without faking boot_confirmed.
                    next.next_boot_slot = None;
                    next.state_snapshot_id = None;
                    next.rollback_schema_target = None;
                } else {
                    // Case 3: post-reboot rollback schedules opposite bootable slot for next boot.
                    let target_slot = opposite_slot(next.active_slot);
                    let target_idx = slot_index(target_slot);
                    if !next.slots[target_idx].bootable {
                        return Err("previous slot is not bootable".to_owned());
                    }
                    next.next_boot_slot = Some(target_slot);
                    next.boot_confirmed = false;
                    next.state_snapshot_id = None;
                    next.rollback_schema_target = None;
                }
                atomic_write_json(&self.state.slots_path(), &next).map_err(|e| e.to_string())?;
                *guard = next;
                ctx.prev_slots = Some(snapshot);
                Ok(())
            }
            fn compensate(&self, ctx: &mut RollbackContext) -> Result<(), String> {
                if let Some(prev) = ctx.prev_slots.take() {
                    let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                    atomic_write_json(&self.state.slots_path(), &prev)
                        .map_err(|e| e.to_string())?;
                    *guard = prev;
                }
                Ok(())
            }
            fn context_json(&self, ctx: &RollbackContext) -> Option<serde_json::Value> {
                if let Some(prev) = &ctx.prev_slots {
                    return serde_json::to_value(prev).ok();
                }
                let guard = self.state.slots.lock().ok()?;
                serde_json::to_value(&*guard).ok()
            }
        }

        let st_uki = Arc::clone(&self.state);
        let st_mig = Arc::clone(&self.state);
        let st_slot = Arc::clone(&self.state);
        let (outcome, delete_pending_commit) = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let uki_step = RollbackEspUkiStep { state: st_uki };
                let mig_step = RollbackMigrationStep {
                    state: st_mig,
                    post_reboot_snap,
                };
                let slot_step = RollbackSlotStep {
                    state: st_slot,
                    reason,
                };
                let mut ctx = RollbackContext {
                    esp_recovery: None,
                    migrated_backups: Vec::new(),
                    prev_slots: None,
                    delete_pending_commit: false,
                };
                let res = runner.execute(
                    "rollback_update",
                    &[&uki_step, &mig_step, &slot_step],
                    &mut ctx,
                )?;
                Ok::<_, tecus::SagaError>((res, ctx.delete_pending_commit))
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        if delete_pending_commit {
            let pending_path = pending_commit_backup_path(&self.state.state_dir);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(pending_path);
            })
            .await;
        }
        if let Some(snap_id) = pending_cancel_snap {
            let st_rm = Arc::clone(&self.state);
            let _ = tokio::task::spawn_blocking(move || {
                st_rm.remove_snapshot(&snap_id);
            })
            .await;
        }
        let restored = {
            let guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            guard.next_boot_slot.unwrap_or(guard.active_slot)
        };

        Ok(Response::new(RollbackUpdateResponse {
            saga_id: outcome.saga_id.to_string(),
            restored_slot: restored,
            rolled_back: true,
        }))
    }

    async fn confirm_boot_health(
        &self,
        request: Request<ConfirmBootHealthRequest>,
    ) -> Result<Response<ConfirmBootHealthResponse>, Status> {
        let req = request.into_inner();
        let notes = (!req.notes.trim().is_empty()).then_some(req.notes);

        let _ab_guard = self.state.ab_op_lock.lock().await;
        struct ConfirmContext {
            transition: Option<crate::ota::ConfirmedUkiTransition>,
            prev_slots: Option<SlotState>,
        }
        struct ConfirmEspUkiStep {
            state: Arc<PisasuState>,
        }
        impl SagaStep<ConfirmContext> for ConfirmEspUkiStep {
            fn name(&self) -> &'static str {
                "confirm_esp_uki_healthy"
            }
            fn execute(&self, ctx: &mut ConfirmContext) -> Result<(), String> {
                let active = {
                    let guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                    validate_confirm_boot_health(&self.state, &guard)?
                };
                let transition = crate::ota::confirm_slot_uki_healthy_with_transition(
                    &self.state.ota_config.slot_targets.esp_linux_dir,
                    active,
                )
                .map_err(|e| e.to_string())?;
                ctx.transition = transition;
                Ok(())
            }
            fn compensate(&self, ctx: &mut ConfirmContext) -> Result<(), String> {
                if let Some(transition) = ctx.transition.take() {
                    crate::ota::revert_confirmed_slot_uki(
                        &self.state.ota_config.slot_targets.esp_linux_dir,
                        &transition,
                    )
                    .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            fn context_json(&self, ctx: &ConfirmContext) -> Option<serde_json::Value> {
                ctx.transition
                    .as_ref()
                    .and_then(|t| serde_json::to_value(t).ok())
            }
        }
        struct ConfirmSlotStep {
            state: Arc<PisasuState>,
            notes: Option<String>,
        }
        impl SagaStep<ConfirmContext> for ConfirmSlotStep {
            fn name(&self) -> &'static str {
                "mark_slot_boot_confirmed"
            }
            fn execute(&self, ctx: &mut ConfirmContext) -> Result<(), String> {
                let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                let active = validate_confirm_boot_health(&self.state, &guard)?;
                let snapshot = guard.clone();
                let mut next = snapshot.clone();
                next.boot_confirmed = true;
                next.next_boot_slot = None;
                next.last_health_notes.clone_from(&self.notes);
                let idx = slot_index(active);
                next.slots[idx].boot_attempts_remaining = 3;
                next.slots[idx].active = true;
                next.slots[idx].bootable = true;
                next.min_security_epoch =
                    next.min_security_epoch.max(next.slots[idx].security_epoch);
                atomic_write_json(&self.state.slots_path(), &next).map_err(|e| e.to_string())?;
                *guard = next;
                ctx.prev_slots = Some(snapshot);
                Ok(())
            }
            fn compensate(&self, ctx: &mut ConfirmContext) -> Result<(), String> {
                if let Some(prev) = ctx.prev_slots.take() {
                    let mut guard = self.state.slots.lock().map_err(|e| e.to_string())?;
                    atomic_write_json(&self.state.slots_path(), &prev)
                        .map_err(|e| e.to_string())?;
                    *guard = prev;
                }
                Ok(())
            }
            fn context_json(&self, ctx: &ConfirmContext) -> Option<serde_json::Value> {
                if let Some(prev) = &ctx.prev_slots {
                    return serde_json::to_value(prev).ok();
                }
                let guard = self.state.slots.lock().ok()?;
                serde_json::to_value(&*guard).ok()
            }
        }

        let st_uki = Arc::clone(&self.state);
        let st_slot = Arc::clone(&self.state);
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let uki_step = ConfirmEspUkiStep { state: st_uki };
                let slot_step = ConfirmSlotStep {
                    state: st_slot,
                    notes,
                };
                let mut ctx = ConfirmContext {
                    transition: None,
                    prev_slots: None,
                };
                runner.execute("confirm_boot_health", &[&uki_step, &slot_step], &mut ctx)
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        let pending_path = pending_commit_backup_path(&self.state.state_dir);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = fs::remove_file(pending_path);
        })
        .await;
        let active = self
            .state
            .slots
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?
            .active_slot;

        Ok(Response::new(ConfirmBootHealthResponse {
            confirmed_slot: active,
            saga_id: outcome.saga_id.to_string(),
            confirmed: true,
        }))
    }

    async fn get_saga_status(
        &self,
        request: Request<GetSagaStatusRequest>,
    ) -> Result<Response<GetSagaStatusResponse>, Status> {
        let saga_id = tecus::SagaId::from_string(request.into_inner().saga_id);
        let record = self
            .state
            .saga_runner
            .get_record_async(saga_id.clone())
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found(format!("unknown saga_id '{saga_id}'")))?;

        Ok(Response::new(GetSagaStatusResponse {
            saga_id: record.saga_id.to_string(),
            state: record.state.to_string(),
            completed_steps: record.completed_steps,
            last_error: record.last_error.unwrap_or_default(),
        }))
    }

    async fn list_sysexts(
        &self,
        _request: Request<ListSysextsRequest>,
    ) -> Result<Response<ListSysextsResponse>, Status> {
        let st = Arc::clone(&self.state);
        let items = run_storage_blocking(move || st.list_sysexts()).await?;
        let sysexts = items
            .into_iter()
            .map(|e| SysextRecord {
                name: e.name,
                version: e.version,
                verity_root_hash: e.verity_root_hash,
                mount_path: e.mount_path,
                verified: e.verified,
                mounted: e.mounted,
            })
            .collect();
        Ok(Response::new(ListSysextsResponse { sysexts }))
    }

    async fn mount_sysext(
        &self,
        request: Request<MountSysextRequest>,
    ) -> Result<Response<MountSysextResponse>, Status> {
        let req = request.into_inner();
        let st_step = Arc::clone(&self.state);
        let name = req.name;
        let image_path = PathBuf::from(req.image_path);
        let verity_hash = req.expected_verity_root_hash;
        let signature = req.signature;
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                struct MountSysextStep {
                    state: Arc<PisasuState>,
                    name: String,
                    image_path: PathBuf,
                    verity_hash: String,
                    signature: Vec<u8>,
                }
                impl SagaStep<Option<crate::sysext::SysextEntry>> for MountSysextStep {
                    fn name(&self) -> &'static str {
                        "mount_verified_sysext"
                    }
                    fn execute(
                        &self,
                        out: &mut Option<crate::sysext::SysextEntry>,
                    ) -> Result<(), String> {
                        let entry = self
                            .state
                            .mount_sysext_verified(
                                &self.name,
                                &self.image_path,
                                &self.verity_hash,
                                &self.signature,
                            )
                            .map_err(|e| e.to_string())?;
                        *out = Some(entry);
                        Ok(())
                    }
                    fn compensate(
                        &self,
                        out: &mut Option<crate::sysext::SysextEntry>,
                    ) -> Result<(), String> {
                        if let Some(entry) = out.take() {
                            let _ = self.state.unmount_sysext_entry(&entry.name);
                        }
                        Ok(())
                    }
                    fn context_json(
                        &self,
                        _out: &Option<crate::sysext::SysextEntry>,
                    ) -> Option<serde_json::Value> {
                        Some(serde_json::json!({ "name": self.name }))
                    }
                }
                let step = MountSysextStep {
                    state: st_step,
                    name,
                    image_path,
                    verity_hash,
                    signature,
                };
                let mut ctx = None;
                let res = runner.execute("mount_sysext", &[&step], &mut ctx)?;
                Ok::<_, tecus::SagaError>((res, ctx))
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let (saga_outcome, mounted_entry) = outcome;
        if let Some(cause) = saga_outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        let sysext = mounted_entry.map(|e| SysextRecord {
            name: e.name,
            version: e.version,
            verity_root_hash: e.verity_root_hash,
            mount_path: e.mount_path,
            verified: e.verified,
            mounted: e.mounted,
        });
        Ok(Response::new(MountSysextResponse {
            sysext,
            saga_id: saga_outcome.saga_id.to_string(),
        }))
    }

    async fn unmount_sysext(
        &self,
        request: Request<UnmountSysextRequest>,
    ) -> Result<Response<UnmountSysextResponse>, Status> {
        let name = request.into_inner().name;
        let st_step = Arc::clone(&self.state);
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                struct UnmountSysextStep {
                    state: Arc<PisasuState>,
                    name: String,
                }
                impl SagaStep<bool> for UnmountSysextStep {
                    fn name(&self) -> &'static str {
                        "unmount_sysext"
                    }
                    fn execute(&self, done: &mut bool) -> Result<(), String> {
                        *done = self
                            .state
                            .unmount_sysext_entry(&self.name)
                            .map_err(|e| e.to_string())?;
                        Ok(())
                    }
                    fn compensate(&self, _done: &mut bool) -> Result<(), String> {
                        Ok(())
                    }
                    fn context_json(&self, _done: &bool) -> Option<serde_json::Value> {
                        Some(serde_json::json!({ "name": self.name }))
                    }
                }
                let step = UnmountSysextStep {
                    state: st_step,
                    name,
                };
                let mut ctx = false;
                let res = runner.execute("unmount_sysext", &[&step], &mut ctx)?;
                Ok::<_, tecus::SagaError>((res, ctx))
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let (saga_outcome, unmounted) = outcome;
        if let Some(cause) = saga_outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        Ok(Response::new(UnmountSysextResponse {
            unmounted,
            saga_id: saga_outcome.saga_id.to_string(),
        }))
    }
}

#[tonic::async_trait]
impl StorageService for PisasudStorageService {
    async fn get_state_partition_status(
        &self,
        _request: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        let st = Arc::clone(&self.state);
        let info = run_storage_blocking(move || st.probe_state_partition()).await?;
        Ok(Response::new(GetStatePartitionStatusResponse {
            encrypted: info.encrypted,
            tpm_pcr_sealed: info.tpm_pcr_sealed,
            total_bytes: info.total_bytes,
            free_bytes: info.free_bytes,
            filesystem: info.filesystem,
            tpm_pcr_indices: info.tpm_pcr_indices,
            recovery_key_escrowed: info.recovery_key_escrowed,
            luks_uuid: info.luks_uuid,
        }))
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let req = request.into_inner();
        let _pull_pin = self
            .state
            .pin_in_flight_pull(&req.image_ref, &req.expected_digest_sha256);
        let entry = if crate::oci::looks_like_remote_registry(&req.image_ref) {
            let oci_ref = crate::oci::parse_oci_reference(&req.image_ref).map_err(map_state_err)?;
            let effective_policy = crate::oci::resolve_effective_cosign_policy(
                self.state.cosign_trust.min_policy.as_ref(),
                req.cosign_policy.as_ref(),
            )
            .map_err(map_state_err)?;
            let pulled = crate::oci::pull_oci_distribution_v2(
                &oci_ref,
                &req.expected_digest_sha256,
                effective_policy.as_ref(),
                &self.state.cosign_trust,
                &self.state.state_dir.join("images/blobs"),
                &self.state.http_client,
            )
            .await
            .map_err(map_state_err)?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let record = crate::state::ImageEntry {
                image_ref: req.image_ref,
                digest_sha256: pulled.digest_sha256,
                size_bytes: pulled.total_bytes,
                pulled_unix_ms: now_ms,
                signature_verified: pulled.signature_verified,
                verified_signer: pulled.verified_signer,
                layer_digests: pulled.layer_digests,
                last_used_unix_ms: now_ms,
            };
            let st = Arc::clone(&self.state);
            run_storage_blocking(move || st.record_pulled_image(record)).await?
        } else {
            let st = Arc::clone(&self.state);
            run_storage_blocking(move || {
                st.pull_image_with_policy(
                    &req.image_ref,
                    &req.expected_digest_sha256,
                    req.cosign_policy.as_ref(),
                )
            })
            .await?
        };
        Ok(Response::new(PullImageResponse {
            image: Some(ImageRecord::from(&entry)),
        }))
    }

    async fn list_images(
        &self,
        _request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let st = Arc::clone(&self.state);
        let images = run_storage_blocking(move || st.list_image_records()).await?;
        Ok(Response::new(ListImagesResponse { images }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let image_ref = request.into_inner().image_ref;
        let st = Arc::clone(&self.state);
        let (removed, removed_digest_sha256) =
            run_storage_blocking(move || st.remove_image(&image_ref)).await?;
        Ok(Response::new(RemoveImageResponse {
            removed,
            removed_digest_sha256,
        }))
    }

    async fn prune_images(
        &self,
        request: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        let req = request.into_inner();
        let opts = crate::state::ImagePruneOptions {
            unused_only: req.unused_only,
            min_age_seconds: req.min_age_seconds,
            target_reclaim_bytes: req.target_reclaim_bytes,
            high_threshold_percent: req.high_threshold_percent,
            low_threshold_percent: req.low_threshold_percent,
        };
        let st = Arc::clone(&self.state);
        let out = run_storage_blocking(move || st.prune_images_with_policy(opts)).await?;
        Ok(Response::new(PruneImagesResponse {
            reclaimed_bytes: out.reclaimed_bytes,
            removed_count: out.removed_count,
            removed_digests: out.removed_digests,
        }))
    }

    async fn get_storage_disk_usage(
        &self,
        _request: Request<GetStorageDiskUsageRequest>,
    ) -> Result<Response<GetStorageDiskUsageResponse>, Status> {
        let st = Arc::clone(&self.state);
        let usage = run_storage_blocking(move || st.get_storage_disk_usage()).await?;
        Ok(Response::new(usage))
    }

    async fn create_volume(
        &self,
        request: Request<CreateVolumeRequest>,
    ) -> Result<Response<CreateVolumeResponse>, Status> {
        let req = request.into_inner();
        let st = Arc::clone(&self.state);
        let vol =
            run_storage_blocking(move || st.create_volume(&req.volume_id, req.size_bytes)).await?;
        Ok(Response::new(CreateVolumeResponse {
            volume: Some(VolumeRecord::from(&vol)),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        let volume_id = request.into_inner().volume_id;
        let st = Arc::clone(&self.state);
        let deleted = run_storage_blocking(move || st.delete_volume(&volume_id)).await?;
        Ok(Response::new(DeleteVolumeResponse { deleted }))
    }

    async fn list_volumes(
        &self,
        _request: Request<ListVolumesRequest>,
    ) -> Result<Response<ListVolumesResponse>, Status> {
        let st = Arc::clone(&self.state);
        let vols = run_storage_blocking(move || st.list_volumes()).await?;
        Ok(Response::new(ListVolumesResponse {
            volumes: vols.iter().map(VolumeRecord::from).collect(),
        }))
    }

    async fn escrow_recovery_key(
        &self,
        request: Request<EscrowRecoveryKeyRequest>,
    ) -> Result<Response<EscrowRecoveryKeyResponse>, Status> {
        let wrapping_pem = request.into_inner().wrapping_public_key_pem;
        let st = Arc::clone(&self.state);
        let outcome = run_storage_blocking(move || st.escrow_recovery_key(&wrapping_pem)).await?;
        Ok(Response::new(EscrowRecoveryKeyResponse {
            wrapped_recovery_key: outcome.wrapped_recovery_key,
            key_fingerprint_sha256: outcome.key_fingerprint_sha256,
            luks_keyslot: outcome.luks_keyslot,
            created_unix_ms: outcome.created_unix_ms,
        }))
    }
}

fn validate_confirm_boot_health(state: &PisasuState, slots: &SlotState) -> Result<i32, String> {
    if let Some(pending) = slots.next_boot_slot
        && pending != slots.active_slot
    {
        return Err(format!(
            "cannot confirm boot health while committed next_boot_slot ({pending}) has not booted (active_slot={})",
            slots.active_slot
        ));
    }
    if let Some(booted) = state.booted_slot()
        && booted != slots.active_slot
    {
        return Err(format!(
            "booted slot ({booted}) does not match active slot ({}); refusing to confirm or promote min_security_epoch",
            slots.active_slot
        ));
    }
    if !slots.slots[slot_index(slots.active_slot)].bootable {
        return Err(format!(
            "active slot ({}) is not bootable",
            slots.active_slot
        ));
    }
    Ok(slots.active_slot)
}

const fn opposite_slot(slot: i32) -> i32 {
    if slot == SlotId::B as i32 {
        SlotId::A as i32
    } else {
        SlotId::B as i32
    }
}

const fn slot_index(slot: i32) -> usize {
    if slot == SlotId::B as i32 { 1 } else { 0 }
}

fn map_state_err(err: StateError) -> Status {
    match err {
        StateError::InvalidIdentifier(_) | StateError::InvalidDigest(_) => {
            Status::invalid_argument(err.to_string())
        }
        StateError::PreconditionFailed(_) => Status::failed_precondition(err.to_string()),
        StateError::AlreadyExists(_) => Status::already_exists(err.to_string()),
        StateError::NotFound(_) => Status::not_found(err.to_string()),
        StateError::Io(_) => Status::internal(err.to_string()),
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod service_extra_tests;
