// SPDX-License-Identifier: Apache-2.0
//! gRPC `CotisService` implementation enforcing multi-tier isolation, cgroup v2 controls, and ADR-0006.

use std::sync::Arc;
use std::time::Duration;

use quatiara::v0::cotis_service_server::CotisService;
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CotisState, CotisTier, FreeCotisRequest, FreeCotisResponse, FreezeCotisRequest,
    FreezeCotisResponse, GetCotisRequest, GetCotisResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ListCotesRequest, ListCotesResponse, RestoreCotisRequest,
    RestoreCotisResponse, SnapshotCotisRequest, SnapshotCotisResponse, StartCotisRequest,
    StartCotisResponse, StopCotisRequest, StopCotisResponse, ThawCotisRequest, ThawCotisResponse,
};
use tecus::SagaStep;
use tonic::{Request, Response, Status};

use ibitus_cotis_rt::now_unix_ms as current_unix_ms;

use crate::policy::{append_audit_event, validate_cotis_spec, validate_debug_request};
use crate::runtime::{DebugSession, ManagedWorkload, OcadRuntime};

/// `CotisService` gRPC server handler backed by `OcadRuntime` and `tecus`.
#[derive(Clone)]
pub struct OcadServiceImpl {
    runtime: Arc<OcadRuntime>,
}

impl OcadServiceImpl {
    /// Creates an `OcadServiceImpl` sharing `runtime`.
    #[must_use]
    pub fn new(runtime: Arc<OcadRuntime>) -> Self {
        Self { runtime }
    }

    async fn record_lifecycle_saga(
        &self,
        saga_name: &'static str,
        step_name: &'static str,
    ) -> Result<(), Status> {
        struct RecordLifecycleStep(&'static str);
        impl SagaStep<()> for RecordLifecycleStep {
            fn name(&self) -> &'static str {
                self.0
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
        }
        self.runtime
            .saga_runner
            .execute_blocking(move |runner| {
                let step = RecordLifecycleStep(step_name);
                let mut ctx = ();
                runner.execute(saga_name, &[&step], &mut ctx)
            })
            .await
            .map(|_| ())
            .map_err(|e| Status::internal(e.to_string()))
    }

    fn clear_starting(&self, cotis_id: &str) {
        if let Ok(mut map) = self.runtime.workloads.lock()
            && let Some(entry) = map.get_mut(cotis_id)
        {
            entry.starting = false;
        }
    }

    fn rollback_failed_allocation(&self, cotis_id: &str) {
        if let Ok(mut map) = self.runtime.workloads.lock() {
            map.remove(cotis_id);
        }
        self.runtime.cleanup_disk_artifacts(cotis_id);
    }
}

fn ensure_not_transitioning(entry: &ManagedWorkload, cotis_id: &str) -> Result<(), Status> {
    if entry.starting {
        return Err(Status::failed_precondition(format!(
            "Cotis '{cotis_id}' has a lifecycle transition in progress"
        )));
    }
    Ok(())
}

#[tonic::async_trait]
impl CotisService for OcadServiceImpl {
    async fn allocate_cotis(
        &self,
        request: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let Some(spec) = request.into_inner().spec else {
            return Err(Status::invalid_argument("missing CotisSpec payload"));
        };

        if let Err(err) = validate_cotis_spec(&spec) {
            append_audit_event(
                self.runtime.audit_log_path.as_deref(),
                &spec.cotis_id,
                "ocad.policy",
                "AllocateCotis",
                false,
                &err.to_string(),
            );
            return Err(Status::invalid_argument(err.to_string()));
        }

        let created = current_unix_ms();
        let cotis_id = spec.cotis_id.clone();

        {
            let mut map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            if map.contains_key(&cotis_id) {
                return Err(Status::already_exists(format!(
                    "Cotis '{cotis_id}' is already allocated"
                )));
            }
            map.insert(
                cotis_id.clone(),
                ManagedWorkload {
                    spec: spec.clone(),
                    state: CotisState::Allocated,
                    pid: None,
                    child: None,
                    starting: true,
                    created_unix_ms: created,
                },
            );
        }

        if let Err(err) = self.runtime.persist_meta(&spec, created) {
            self.rollback_failed_allocation(&cotis_id);
            return Err(Status::internal(err));
        }
        if let Err(status) = self
            .record_lifecycle_saga("allocate_cotis", "validate_and_persist_spec")
            .await
        {
            self.rollback_failed_allocation(&cotis_id);
            return Err(status);
        }

        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some(entry) = map.get_mut(&cotis_id) else {
            drop(map);
            self.runtime.cleanup_disk_artifacts(&cotis_id);
            return Err(Status::not_found(format!("unknown Cotis '{cotis_id}'")));
        };
        entry.starting = false;
        let proto = entry.to_proto();

        Ok(Response::new(AllocateCotisResponse { cotis: Some(proto) }))
    }

    async fn start_cotis(
        &self,
        request: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let spec = {
            let mut map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            let entry = map
                .get_mut(&cotis_id)
                .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
            OcadRuntime::refresh_liveness(entry);
            ensure_not_transitioning(entry, &cotis_id)?;
            if matches!(entry.state, CotisState::Running | CotisState::Frozen) {
                return Err(Status::failed_precondition(format!(
                    "Cotis '{cotis_id}' is already active"
                )));
            }
            let tier = CotisTier::try_from(entry.spec.tier).unwrap_or(CotisTier::Unspecified);
            if tier != CotisTier::Oci {
                return Err(Status::unimplemented(format!(
                    "Tier '{tier:?}' execution requires Phase 3 Firecracker/Cloud Hypervisor/Wasmtime backend"
                )));
            }
            entry.starting = true;
            entry.spec.clone()
        };

        let mut child = match self.runtime.spawn_tier1_workload(&spec) {
            Ok(ch) => ch,
            Err(err) => {
                self.clear_starting(&cotis_id);
                return Err(Status::internal(err));
            }
        };
        let pid = child.id();
        if let Err(status) = self
            .record_lifecycle_saga("start_cotis", "spawn_tier1_trampoline")
            .await
        {
            let _ = child.kill();
            let _ = tokio::task::spawn_blocking(move || child.wait()).await;
            self.clear_starting(&cotis_id);
            return Err(status);
        }

        let res = {
            let mut map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            if let Some(entry) = map.get_mut(&cotis_id) {
                entry.pid = Some(pid);
                entry.child = Some(child);
                entry.state = CotisState::Running;
                entry.starting = false;
                Ok(entry.to_proto())
            } else {
                Err(child)
            }
        };
        match res {
            Ok(proto) => Ok(Response::new(StartCotisResponse { cotis: Some(proto) })),
            Err(mut orphan) => {
                let _ = orphan.kill();
                let _ = tokio::task::spawn_blocking(move || orphan.wait()).await;
                Err(Status::not_found(format!("unknown Cotis '{cotis_id}'")))
            }
        }
    }

    async fn stop_cotis(
        &self,
        request: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        let req = request.into_inner();
        let cotis_id = req.cotis_id;
        let grace_seconds = req.grace_seconds;
        let (pid, child) = {
            let mut map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            let entry = map
                .get_mut(&cotis_id)
                .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
            OcadRuntime::refresh_liveness(entry);
            ensure_not_transitioning(entry, &cotis_id)?;
            entry.starting = true;
            (entry.pid.take(), entry.child.take())
        };

        let stop_res = self
            .runtime
            .stop_workload_async(&cotis_id, pid, child, grace_seconds)
            .await;

        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
        entry.starting = false;
        if let Err(err) = stop_res {
            return Err(Status::internal(err));
        }
        entry.pid = None;
        entry.child = None;
        entry.state = CotisState::Stopped;
        Ok(Response::new(StopCotisResponse {
            cotis: Some(entry.to_proto()),
        }))
    }

    async fn freeze_cotis(
        &self,
        request: Request<FreezeCotisRequest>,
    ) -> Result<Response<FreezeCotisResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
        OcadRuntime::refresh_liveness(entry);
        ensure_not_transitioning(entry, &cotis_id)?;
        if entry.state != CotisState::Running {
            return Err(Status::failed_precondition(format!(
                "Cotis '{cotis_id}' must be Running before freezing"
            )));
        }
        self.runtime
            .set_frozen(&cotis_id, entry.pid, true)
            .map_err(Status::internal)?;
        entry.state = CotisState::Frozen;
        Ok(Response::new(FreezeCotisResponse {
            cotis: Some(entry.to_proto()),
        }))
    }

    async fn thaw_cotis(
        &self,
        request: Request<ThawCotisRequest>,
    ) -> Result<Response<ThawCotisResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
        OcadRuntime::refresh_liveness(entry);
        ensure_not_transitioning(entry, &cotis_id)?;
        if entry.state != CotisState::Frozen {
            return Err(Status::failed_precondition(format!(
                "Cotis '{cotis_id}' must be Frozen before thawing"
            )));
        }
        self.runtime
            .set_frozen(&cotis_id, entry.pid, false)
            .map_err(Status::internal)?;
        entry.state = CotisState::Running;
        Ok(Response::new(ThawCotisResponse {
            cotis: Some(entry.to_proto()),
        }))
    }

    async fn free_cotis(
        &self,
        request: Request<FreeCotisRequest>,
    ) -> Result<Response<FreeCotisResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
        OcadRuntime::refresh_liveness(entry);
        ensure_not_transitioning(entry, &cotis_id)?;
        if matches!(entry.state, CotisState::Running | CotisState::Frozen) {
            return Err(Status::failed_precondition(format!(
                "cannot free active Cotis '{cotis_id}'; call StopCotis first"
            )));
        }
        map.remove(&cotis_id);
        self.runtime.cleanup_disk_artifacts(&cotis_id);
        Ok(Response::new(FreeCotisResponse { removed: true }))
    }

    async fn get_cotis(
        &self,
        request: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{cotis_id}'")))?;
        OcadRuntime::refresh_liveness(entry);
        Ok(Response::new(GetCotisResponse {
            cotis: Some(entry.to_proto()),
        }))
    }

    async fn list_cotes(
        &self,
        _request: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut items = Vec::with_capacity(map.len());
        for entry in map.values_mut() {
            OcadRuntime::refresh_liveness(entry);
            items.push(entry.to_proto());
        }
        items.sort_by(|a, b| {
            let ka = a.spec.as_ref().map(|s| s.cotis_id.as_str()).unwrap_or("");
            let kb = b.spec.as_ref().map(|s| s.cotis_id.as_str()).unwrap_or("");
            ka.cmp(kb)
        });
        Ok(Response::new(ListCotesResponse { cotes: items }))
    }

    async fn snapshot_cotis(
        &self,
        _request: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        Err(Status::unimplemented(
            "MicroVM memory snapshots require Phase 3 Firecracker/Cloud Hypervisor VMM backend",
        ))
    }

    async fn restore_cotis(
        &self,
        request: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        let req = request.into_inner();
        if req.allow_dirty_disk_restore {
            append_audit_event(
                self.runtime.audit_log_path.as_deref(),
                &req.cotis_id,
                "ocad.adr0006",
                "RestoreCotis",
                false,
                "refused allow_dirty_disk_restore=true",
            );
            return Err(Status::failed_precondition(
                "ADR-0006 forbids restoring a snapshot with allow_dirty_disk_restore=true",
            ));
        }
        Err(Status::unimplemented(
            "MicroVM snapshot restore requires Phase 3 Firecracker/Cloud Hypervisor VMM backend",
        ))
    }

    async fn hotplug_resources(
        &self,
        request: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        let req = request.into_inner();
        let Some(limits) = req.updated_limits else {
            return Err(Status::invalid_argument("missing updated_limits"));
        };
        if limits.memory_max_bytes == 0 || limits.pids_max == 0 {
            return Err(Status::invalid_argument(
                "updated memory_max_bytes and pids_max must be positive",
            ));
        }

        let mut map = self
            .runtime
            .workloads
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let entry = map
            .get_mut(&req.cotis_id)
            .ok_or_else(|| Status::not_found(format!("unknown Cotis '{}'", req.cotis_id)))?;
        OcadRuntime::refresh_liveness(entry);
        ensure_not_transitioning(entry, &req.cotis_id)?;
        self.runtime
            .apply_cgroup_limits(&req.cotis_id, &limits)
            .map_err(Status::internal)?;
        let mut updated_spec = entry.spec.clone();
        updated_spec.limits = Some(limits);
        self.runtime
            .persist_meta(&updated_spec, entry.created_unix_ms)
            .map_err(Status::internal)?;
        entry.spec = updated_spec;
        Ok(Response::new(HotplugResourcesResponse {
            cotis: Some(entry.to_proto()),
        }))
    }

    async fn attach_debug_cotis(
        &self,
        request: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        let req = request.into_inner();
        if let Err(err) =
            validate_debug_request(&req.target_cotis_id, &req.debug_image_ref, req.ttl_seconds)
        {
            append_audit_event(
                self.runtime.audit_log_path.as_deref(),
                &req.target_cotis_id,
                "ocad.policy",
                "AttachDebugCotis",
                false,
                &err.to_string(),
            );
            return Err(Status::invalid_argument(err.to_string()));
        }

        {
            let map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            if !map.contains_key(&req.target_cotis_id) {
                return Err(Status::not_found(format!(
                    "target Cotis '{}' is not allocated",
                    req.target_cotis_id
                )));
            }
        }

        let now = current_unix_ms();
        let debug_id = format!("dbg-{}-{}", req.target_cotis_id, ulid::Ulid::generate());
        let expires_unix_ms = now.saturating_add(u64::from(req.ttl_seconds).saturating_mul(1000));
        let session = DebugSession {
            debug_cotis_id: debug_id.clone(),
            target_cotis_id: req.target_cotis_id,
            debug_image_ref: req.debug_image_ref,
            expires_unix_ms,
        };

        {
            let mut sessions = self
                .runtime
                .debug_sessions
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            sessions.insert(debug_id.clone(), session);
        }

        // Enforce strict automatic TTL revocation scoped to this exact session expiration.
        let sessions_ref = Arc::clone(&self.runtime.debug_sessions);
        let expired_id = debug_id.clone();
        let ttl = Duration::from_secs(u64::from(req.ttl_seconds));
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            if let Ok(mut guard) = sessions_ref.lock()
                && guard
                    .get(&expired_id)
                    .is_some_and(|s| s.expires_unix_ms == expires_unix_ms)
            {
                guard.remove(&expired_id);
            }
        });

        Ok(Response::new(AttachDebugCotisResponse {
            debug_cotis_id: debug_id,
            expires_unix_ms,
        }))
    }
}
