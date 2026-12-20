// SPDX-License-Identifier: Apache-2.0
//! gRPC `PisasuService` and `StorageService` implementations for `pisasud`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use quatiara::v0::pisasu_service_server::PisasuService;
use quatiara::v0::storage_service_server::StorageService;
use quatiara::v0::{
    CommitUpdateRequest, CommitUpdateResponse, ConfirmBootHealthRequest, ConfirmBootHealthResponse,
    CreateVolumeRequest, CreateVolumeResponse, DeleteVolumeRequest, DeleteVolumeResponse,
    EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, GetSagaStatusRequest,
    GetSagaStatusResponse, GetSlotStatusRequest, GetSlotStatusResponse,
    GetStatePartitionStatusRequest, GetStatePartitionStatusResponse, ImageRecord,
    ListImagesRequest, ListImagesResponse, ListSysextsRequest, ListSysextsResponse,
    ListVolumesRequest, ListVolumesResponse, MountSysextRequest, MountSysextResponse,
    PruneImagesRequest, PruneImagesResponse, PullImageRequest, PullImageResponse,
    RollbackUpdateRequest, RollbackUpdateResponse, SlotId, SlotMetadata, StageUpdateRequest,
    StageUpdateResponse, UnmountSysextRequest, UnmountSysextResponse, VolumeRecord,
};
use tecus::SagaStep;
use tonic::{Request, Response, Status};

use crate::state::{
    PisasuState, SlotState, StateError, atomic_write_bytes, atomic_write_json, validate_verity_hash,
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
    prev_slots: Option<SlotState>,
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
        let guard = self
            .state
            .slots
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(GetSlotStatusResponse {
            active_slot: guard.active_slot,
            boot_confirmed: guard.boot_confirmed,
            slots: guard.slots.iter().map(SlotMetadata::from).collect(),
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
        let inactive_slot = {
            let guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            opposite_slot(guard.active_slot)
        };

        if req.dry_run {
            return Ok(Response::new(StageUpdateResponse {
                saga_id: String::new(),
                target_slot: inactive_slot,
                staged: false,
            }));
        }

        let verity = req.expected_verity_root_hash;
        let version = req.tuf_target;
        let st = Arc::clone(&self.state);
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = PersistSlotMutationStep {
                    name: "write_staged_slot_metadata",
                    state: st,
                    mutate: move |slots: &mut SlotState| {
                        // Always stage onto the non-booted inactive slot and clear any stale pending reboot.
                        let target_idx = slot_index(opposite_slot(slots.active_slot));
                        slots.slots[target_idx].bootable = true;
                        slots.slots[target_idx].os_version.clone_from(&version);
                        slots.slots[target_idx].verity_root_hash.clone_from(&verity);
                        slots.slots[target_idx].boot_attempts_remaining = 3;
                        slots.staged_slot = slots.slots[target_idx].slot;
                        slots.next_boot_slot = None;
                        slots.staged_saga_id = None;
                        Ok(())
                    },
                };
                let mut ctx = None;
                runner.execute("stage_update", &[&step], &mut ctx)
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }

        let saga_str = outcome.saga_id.to_string();
        {
            let mut guard = self
                .state
                .slots
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            guard.staged_saga_id = Some(saga_str.clone());
            atomic_write_json(&self.state.slots_path(), &*guard)
                .map_err(|e| Status::internal(e.to_string()))?;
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
        let st_slot = Arc::clone(&self.state);
        let expected_snap = expected_saga.clone();
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let snap_step = StageStateSnapshotStep {
                    state: st_snap,
                    expected_saga: expected_snap,
                };
                let slot_step = CommitSlotMutationStep {
                    state: st_slot,
                    expected_saga,
                };
                let mut ctx = CommitContext {
                    snapshot_id: None,
                    prev_slots: None,
                };
                if let Some(path) = power_path {
                    let power_step = WritePowerRequestStep { path };
                    runner.execute(
                        "commit_update",
                        &[&snap_step, &slot_step, &power_step],
                        &mut ctx,
                    )
                } else {
                    runner.execute("commit_update", &[&snap_step, &slot_step], &mut ctx)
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
        if let Some((ref snap_id, target_ver)) = post_reboot_snap {
            let st_mig = Arc::clone(&self.state);
            let snap_id_owned = snap_id.clone();
            let _ = run_storage_blocking(move || {
                st_mig.apply_backward_migration_for_rollback(&snap_id_owned, target_ver)
            })
            .await?;
        }
        let st = Arc::clone(&self.state);
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = PersistSlotMutationStep {
                    name: "rollback_active_slot",
                    state: st,
                    mutate: move |slots: &mut SlotState| {
                        slots.last_rollback_reason.clone_from(&reason);
                        if slots.staged_slot != 0 {
                            // Case 1: abort uncommitted staging without touching active_slot.
                            let staged_idx = slot_index(slots.staged_slot);
                            slots.slots[staged_idx].bootable = false;
                            slots.slots[staged_idx].os_version.clear();
                            slots.slots[staged_idx].verity_root_hash.clear();
                            slots.slots[staged_idx].boot_attempts_remaining = 0;
                            slots.staged_slot = 0;
                            slots.staged_saga_id = None;
                            return Ok(());
                        }
                        if slots.next_boot_slot.is_some() {
                            // Case 2: cancel pre-reboot committed switch without faking boot_confirmed.
                            slots.next_boot_slot = None;
                            slots.state_snapshot_id = None;
                            slots.rollback_schema_target = None;
                            return Ok(());
                        }

                        // Case 3: post-reboot rollback schedules opposite bootable slot for next boot.
                        let target_slot = opposite_slot(slots.active_slot);
                        let target_idx = slot_index(target_slot);
                        if !slots.slots[target_idx].bootable {
                            return Err("previous slot is not bootable".to_owned());
                        }
                        slots.next_boot_slot = Some(target_slot);
                        slots.boot_confirmed = false;
                        slots.state_snapshot_id = None;
                        slots.rollback_schema_target = None;
                        Ok(())
                    },
                };
                let mut ctx = None;
                runner.execute("rollback_update", &[&step], &mut ctx)
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
        if let Some(snap_id) = pending_cancel_snap {
            self.state.remove_snapshot(&snap_id);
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
        let st = Arc::clone(&self.state);
        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = PersistSlotMutationStep {
                    name: "mark_slot_boot_confirmed",
                    state: st,
                    mutate: move |slots: &mut SlotState| {
                        slots.boot_confirmed = true;
                        slots.next_boot_slot = None;
                        slots.last_health_notes.clone_from(&notes);
                        let idx = slot_index(slots.active_slot);
                        slots.slots[idx].boot_attempts_remaining = 3;
                        slots.slots[idx].active = true;
                        slots.slots[idx].bootable = true;
                        Ok(())
                    },
                };
                let mut ctx = None;
                runner.execute("confirm_boot_health", &[&step], &mut ctx)
            })
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }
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
        Err(Status::unimplemented("ListSysexts is not yet implemented"))
    }

    async fn mount_sysext(
        &self,
        _request: Request<MountSysextRequest>,
    ) -> Result<Response<MountSysextResponse>, Status> {
        Err(Status::unimplemented("MountSysext is not yet implemented"))
    }

    async fn unmount_sysext(
        &self,
        _request: Request<UnmountSysextRequest>,
    ) -> Result<Response<UnmountSysextResponse>, Status> {
        Err(Status::unimplemented(
            "UnmountSysext is not yet implemented",
        ))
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
        let st = Arc::clone(&self.state);
        let entry = run_storage_blocking(move || {
            st.pull_image(&req.image_ref, &req.expected_digest_sha256)
        })
        .await?;
        Ok(Response::new(PullImageResponse {
            image: Some(ImageRecord::from(&entry)),
        }))
    }

    async fn list_images(
        &self,
        _request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let st = Arc::clone(&self.state);
        let images = run_storage_blocking(move || st.list_images()).await?;
        Ok(Response::new(ListImagesResponse {
            images: images.iter().map(ImageRecord::from).collect(),
        }))
    }

    async fn prune_images(
        &self,
        request: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        let unused_only = request.into_inner().unused_only;
        let st = Arc::clone(&self.state);
        let (removed_count, reclaimed_bytes) =
            run_storage_blocking(move || st.prune_images(unused_only)).await?;
        Ok(Response::new(PruneImagesResponse {
            reclaimed_bytes,
            removed_count,
        }))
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
