// SPDX-License-Identifier: Apache-2.0
//! gRPC `CotisService` implementation enforcing multi-tier isolation, cgroup v2 controls, and ADR-0006.

use std::sync::Arc;
use std::time::Duration;

use quatiara::v0::cotis_service_server::CotisService;
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CotisState, CotisTier, DebugSessionInput, FreeCotisRequest, FreeCotisResponse,
    FreezeCotisRequest, FreezeCotisResponse, GetCotisRequest, GetCotisResponse,
    HotplugResourcesRequest, HotplugResourcesResponse, ListCotesRequest, ListCotesResponse,
    ResourceLimits, RestoreCotisRequest, RestoreCotisResponse, SnapshotCotisRequest,
    SnapshotCotisResponse, StartCotisRequest, StartCotisResponse, StopCotisRequest,
    StopCotisResponse, ThawCotisRequest, ThawCotisResponse,
};
use tecus::SagaStep;
use tonic::{Request, Response, Status, Streaming};

use ibitus_cotis_rt::now_unix_ms as current_unix_ms;

use crate::debug_session::{
    DebugSessionOutputStream, handle_open_debug_session, record_debug_audit,
};
use crate::policy::{
    append_audit_event, validate_cotis_spec_with_trust, validate_debug_request,
    validate_resource_limits,
};
use crate::runtime::{DebugSession, ManagedWorkload, OcadRuntime, open_pidfd};

/// Hard global cap on concurrent ephemeral `AttachDebugCotis` sessions and timers.
pub const MAX_ACTIVE_DEBUG_SESSIONS: usize = 32;

/// Hard per-Cotis cap on concurrent ephemeral `AttachDebugCotis` sessions.
pub const MAX_DEBUG_SESSIONS_PER_COTIS: usize = 4;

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

fn extract_attested_caller(
    metadata: &tonic::metadata::MetadataMap,
    required: bool,
) -> Result<Option<String>, Status> {
    let Some(val) = metadata.get("x-ibitus-attested-caller") else {
        if required {
            return Err(Status::unauthenticated(
                "missing x-ibitus-attested-caller metadata",
            ));
        }
        return Ok(None);
    };
    let raw = val
        .to_str()
        .map_err(|_| Status::invalid_argument("invalid x-ibitus-attested-caller header"))?;
    let parsed = quatiara::spiffe::SpiffeId::parse(raw).map_err(|e| {
        Status::invalid_argument(format!("invalid x-ibitus-attested-caller SPIFFE ID: {e}"))
    })?;
    Ok(Some(parsed.to_string()))
}

type DebugSessionStream = DebugSessionOutputStream;

#[tonic::async_trait]
impl CotisService for OcadServiceImpl {
    type OpenDebugSessionStream = DebugSessionStream;
    async fn allocate_cotis(
        &self,
        request: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let Some(spec) = request.into_inner().spec else {
            return Err(Status::invalid_argument("missing CotisSpec payload"));
        };

        if let Err(err) = validate_cotis_spec_with_trust(
            &spec,
            self.runtime.isolate_namespaces,
            &self.runtime.trust_attestation_policy,
        ) {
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
                    pidfd: None,
                    child: None,
                    starting: true,
                    created_unix_ms: created,
                },
            );
        }

        struct PersistMetaStep {
            runtime: Arc<OcadRuntime>,
            spec: quatiara::v0::CotisSpec,
            created_unix_ms: u64,
        }
        impl SagaStep<()> for PersistMetaStep {
            fn name(&self) -> &'static str {
                "persist_cotis_meta"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                self.runtime.persist_meta(&self.spec, self.created_unix_ms)
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                self.runtime.cleanup_disk_artifacts(&self.spec.cotis_id);
                Ok(())
            }
            fn context_json(&self, _ctx: &()) -> Option<serde_json::Value> {
                Some(serde_json::json!({ "cotis_id": self.spec.cotis_id }))
            }
        }

        let rt_step = Arc::clone(&self.runtime);
        let spec_step = spec.clone();
        let saga_res = self
            .runtime
            .saga_runner
            .execute_blocking(move |runner| {
                let step = PersistMetaStep {
                    runtime: rt_step,
                    spec: spec_step,
                    created_unix_ms: created,
                };
                let mut ctx = ();
                runner.execute("allocate_cotis", &[&step], &mut ctx)
            })
            .await;
        if let Err(err) = saga_res {
            self.rollback_failed_allocation(&cotis_id);
            return Err(Status::internal(err.to_string()));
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

        struct StartTier1Step {
            runtime: Arc<OcadRuntime>,
            spec: quatiara::v0::CotisSpec,
        }
        impl SagaStep<Option<std::process::Child>> for StartTier1Step {
            fn name(&self) -> &'static str {
                "spawn_tier1_trampoline"
            }
            fn execute(&self, ctx: &mut Option<std::process::Child>) -> Result<(), String> {
                let child = self.runtime.spawn_tier1_workload(&self.spec)?;
                *ctx = Some(child);
                Ok(())
            }
            fn compensate(&self, ctx: &mut Option<std::process::Child>) -> Result<(), String> {
                self.runtime.kill_workload_cgroup(&self.spec.cotis_id);
                if let Some(mut ch) = ctx.take() {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
                let _ = std::fs::remove_dir(self.runtime.workload_cgroup_dir(&self.spec.cotis_id));
                Ok(())
            }
            fn context_json(
                &self,
                _ctx: &Option<std::process::Child>,
            ) -> Option<serde_json::Value> {
                Some(serde_json::json!({ "cotis_id": self.spec.cotis_id }))
            }
        }

        let rt_step = Arc::clone(&self.runtime);
        let spec_step = spec.clone();
        let spawn_res = self
            .runtime
            .saga_runner
            .execute_blocking(move |runner| {
                let step = StartTier1Step {
                    runtime: rt_step,
                    spec: spec_step,
                };
                let mut spawned: Option<std::process::Child> = None;
                runner
                    .execute("start_cotis", &[&step], &mut spawned)
                    .map(|_| spawned)
            })
            .await;
        let child = match spawn_res {
            Ok(Some(ch)) => ch,
            Ok(None) => {
                self.clear_starting(&cotis_id);
                return Err(Status::internal(
                    "start_cotis saga produced no child handle",
                ));
            }
            Err(err) => {
                self.clear_starting(&cotis_id);
                return Err(Status::internal(err.to_string()));
            }
        };
        let pid = child.id();
        let pidfd = open_pidfd(pid);

        let res = {
            let mut map = self
                .runtime
                .workloads
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            if let Some(entry) = map.get_mut(&cotis_id) {
                entry.pid = Some(pid);
                entry.pidfd = pidfd;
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
                self.runtime.kill_workload_cgroup(&cotis_id);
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
        let (pid, pidfd, child) = {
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
            (entry.pid.take(), entry.pidfd.take(), entry.child.take())
        };

        let stop_res = self
            .runtime
            .stop_workload_async(&cotis_id, pid, pidfd, child, grace_seconds)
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
        entry.pidfd = None;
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
            .set_frozen(&cotis_id, entry.pid, entry.pidfd.as_ref(), true)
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
            .set_frozen(&cotis_id, entry.pid, entry.pidfd.as_ref(), false)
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
        drop(map);
        self.runtime.revoke_debug_sessions_for(&cotis_id);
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
        let Some(patch) = req.updated_limits else {
            return Err(Status::invalid_argument("missing updated_limits"));
        };
        if patch.memory_max_bytes == 0
            && patch.cpu_quota_micros == 0
            && patch.cpu_period_micros == 0
            && patch.pids_max == 0
            && patch.io_weight == 0
        {
            return Err(Status::invalid_argument(
                "updated_limits must specify at least one positive field",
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
        let base = entry.spec.limits.unwrap_or_default();
        let merged = ResourceLimits {
            memory_max_bytes: if patch.memory_max_bytes > 0 {
                patch.memory_max_bytes
            } else {
                base.memory_max_bytes
            },
            cpu_quota_micros: if patch.cpu_quota_micros > 0 {
                patch.cpu_quota_micros
            } else {
                base.cpu_quota_micros
            },
            cpu_period_micros: if patch.cpu_period_micros > 0 {
                patch.cpu_period_micros
            } else {
                base.cpu_period_micros
            },
            pids_max: if patch.pids_max > 0 {
                patch.pids_max
            } else {
                base.pids_max
            },
            io_weight: if patch.io_weight > 0 {
                patch.io_weight
            } else {
                base.io_weight
            },
        };
        validate_resource_limits(&merged).map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.runtime
            .apply_cgroup_limits(&req.cotis_id, &merged)
            .map_err(Status::internal)?;
        let mut updated_spec = entry.spec.clone();
        updated_spec.limits = Some(merged);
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
        let caller_spiffe =
            extract_attested_caller(request.metadata(), self.runtime.isolate_namespaces)?;
        let req = request.into_inner();
        if let Err(err) =
            validate_debug_request(&req.target_cotis_id, &req.debug_image_ref, req.ttl_seconds)
        {
            record_debug_audit(
                self.runtime.audit_log_path.as_deref(),
                &req.target_cotis_id,
                caller_spiffe.as_deref(),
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
            target_cotis_id: req.target_cotis_id.clone(),
            debug_image_ref: req.debug_image_ref.clone(),
            expires_unix_ms,
            creator_spiffe_id: caller_spiffe.clone(),
            attached: false,
        };

        {
            let mut sessions = self
                .runtime
                .debug_sessions
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            let mut reapers = self
                .runtime
                .debug_reapers
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;

            // Purge any already-expired debug sessions before enforcing caps.
            let expired: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| s.expires_unix_ms <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                sessions.remove(&id);
                if let Some(handle) = reapers.remove(&id) {
                    handle.abort();
                }
                if let Ok(mut cancels) = self.runtime.active_debug_cancels.lock()
                    && let Some(tx) = cancels.remove(&id)
                {
                    let _ = tx.send(true);
                }
            }

            if sessions.len() >= MAX_ACTIVE_DEBUG_SESSIONS {
                return Err(Status::resource_exhausted(
                    "maximum active debug sessions reached",
                ));
            }
            let per_cotis = sessions
                .values()
                .filter(|s| s.target_cotis_id == req.target_cotis_id)
                .count();
            if per_cotis >= MAX_DEBUG_SESSIONS_PER_COTIS {
                return Err(Status::resource_exhausted(format!(
                    "maximum debug sessions reached for Cotis '{}'",
                    req.target_cotis_id
                )));
            }

            sessions.insert(debug_id.clone(), session);

            // Enforce strict automatic TTL revocation scoped to this exact session expiration.
            let sessions_ref = Arc::clone(&self.runtime.debug_sessions);
            let reapers_ref = Arc::clone(&self.runtime.debug_reapers);
            let cancels_ref = Arc::clone(&self.runtime.active_debug_cancels);
            let expired_id = debug_id.clone();
            let ttl = Duration::from_secs(u64::from(req.ttl_seconds));
            let handle = tokio::spawn(async move {
                tokio::time::sleep(ttl).await;
                if let Ok(mut guard) = sessions_ref.lock()
                    && guard
                        .get(&expired_id)
                        .is_some_and(|s| s.expires_unix_ms == expires_unix_ms)
                {
                    guard.remove(&expired_id);
                    drop(guard);
                    if let Ok(mut rguard) = reapers_ref.lock() {
                        rguard.remove(&expired_id);
                    }
                    if let Ok(mut cguard) = cancels_ref.lock()
                        && let Some(tx) = cguard.remove(&expired_id)
                    {
                        let _ = tx.send(true);
                    }
                }
            });
            reapers.insert(debug_id.clone(), handle);
        }

        record_debug_audit(
            self.runtime.audit_log_path.as_deref(),
            &req.target_cotis_id,
            caller_spiffe.as_deref(),
            "AttachDebugCotis",
            true,
            &format!(
                "debug_cotis_id={debug_id} image={} ttl_seconds={}",
                req.debug_image_ref, req.ttl_seconds
            ),
        );

        Ok(Response::new(AttachDebugCotisResponse {
            debug_cotis_id: debug_id,
            expires_unix_ms,
        }))
    }

    async fn open_debug_session(
        &self,
        request: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        let caller_spiffe =
            extract_attested_caller(request.metadata(), self.runtime.isolate_namespaces)?;
        let stream = handle_open_debug_session(
            Arc::clone(&self.runtime),
            caller_spiffe,
            request.into_inner(),
        )
        .await?;
        Ok(Response::new(stream))
    }
}
