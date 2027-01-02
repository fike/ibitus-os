// SPDX-License-Identifier: Apache-2.0
//! `OquenadPisasuService` gRPC handlers and boot-confirmation saga step.

use super::*;

/// `PisasuService` gRPC facade forwarding A/B update, storage, and `sysext` calls to `pisasud`.
#[derive(Clone)]
pub struct OquenadPisasuService {
    state: Arc<NodeState>,
}

impl OquenadPisasuService {
    /// Creates a new `OquenadPisasuService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }
}

pub(super) struct MarkBootConfirmedStep {
    pub(super) state: Arc<NodeState>,
    pub(super) previous: bool,
}

impl SagaStep<()> for MarkBootConfirmedStep {
    fn name(&self) -> &'static str {
        "mark_slot_boot_confirmed"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        self.state.boot_confirmed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        self.state
            .boot_confirmed
            .store(self.previous, Ordering::SeqCst);
        Ok(())
    }

    fn context_json(&self, _ctx: &()) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "previous": self.previous }))
    }
}

#[tonic::async_trait]
impl PisasuService for OquenadPisasuService {
    async fn get_slot_status(
        &self,
        request: Request<GetSlotStatusRequest>,
    ) -> Result<Response<GetSlotStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;

        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .get_slot_status(crate::backend::with_rpc_timeout(
                    request.into_inner(),
                    crate::backend::FAST_RPC_TIMEOUT,
                ))
                .await;
        }

        let confirmed = self.state.boot_confirmed.load(Ordering::SeqCst);
        Ok(Response::new(GetSlotStatusResponse {
            active_slot: self.state.active_slot as i32,
            boot_confirmed: confirmed,
            slots: vec![
                SlotMetadata {
                    slot: SlotId::A as i32,
                    active: true,
                    bootable: true,
                    os_version: self.state.os_version.clone(),
                    verity_root_hash: "pending-monangar-manifest".to_owned(),
                    boot_attempts_remaining: if confirmed { 3 } else { 2 },
                },
                SlotMetadata {
                    slot: SlotId::B as i32,
                    active: false,
                    bootable: false,
                    os_version: String::new(),
                    verity_root_hash: String::new(),
                    boot_attempts_remaining: 0,
                },
            ],
        }))
    }

    async fn stage_update(
        &self,
        request: Request<StageUpdateRequest>,
    ) -> Result<Response<StageUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        let req = request.into_inner();
        let target = req.tuf_target.trim();
        if target.is_empty()
            || target.len() > 2_048
            || req.tuf_target != target
            || target
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Status::invalid_argument(
                "tuf_target must be a non-empty URI/target without whitespace or control chars (<= 2048 B)",
            ));
        }
        if !req.expected_verity_root_hash.is_empty() {
            quatiara::validation::validate_sha256_hex(&req.expected_verity_root_hash)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .stage_update(crate::backend::with_rpc_timeout(
                    req,
                    crate::backend::LONG_RPC_TIMEOUT,
                ))
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn commit_update(
        &self,
        request: Request<CommitUpdateRequest>,
    ) -> Result<Response<CommitUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if request.get_ref().reboot_immediately {
            self.state
                .authorize_node(request.extensions(), Action::NodeAdmin)?;
            if !self.state.backends.allow_host_reboot {
                return Err(Status::failed_precondition(
                    "host reboot via CommitUpdate is disabled (--allow-host-reboot=false)",
                ));
            }
        }
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .commit_update(crate::backend::with_rpc_timeout(
                    request.into_inner(),
                    crate::backend::FAST_RPC_TIMEOUT,
                ))
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn rollback_update(
        &self,
        request: Request<RollbackUpdateRequest>,
    ) -> Result<Response<RollbackUpdateResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .rollback_update(crate::backend::with_rpc_timeout(
                    request.into_inner(),
                    crate::backend::FAST_RPC_TIMEOUT,
                ))
                .await;
        }
        Err(Status::unimplemented(
            "Phase 1 fallback: pisasud UDS endpoint not configured",
        ))
    }

    async fn confirm_boot_health(
        &self,
        request: Request<ConfirmBootHealthRequest>,
    ) -> Result<Response<ConfirmBootHealthResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuUpdate)?;
        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .confirm_boot_health(crate::backend::with_rpc_timeout(
                    request.into_inner(),
                    crate::backend::FAST_RPC_TIMEOUT,
                ))
                .await;
        }

        let previous = self.state.boot_confirmed.load(Ordering::SeqCst);
        let node_state = Arc::clone(&self.state);

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = MarkBootConfirmedStep {
                    state: node_state,
                    previous,
                };
                let mut ctx = ();
                runner.execute("confirm_boot_health", &[&step], &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "confirm_boot_health saga failed");
                Status::internal("failed recording boot health confirmation")
            })?;

        Ok(Response::new(ConfirmBootHealthResponse {
            confirmed_slot: self.state.active_slot as i32,
            saga_id: outcome.saga_id.to_string(),
            confirmed: true,
        }))
    }

    async fn get_saga_status(
        &self,
        request: Request<GetSagaStatusRequest>,
    ) -> Result<Response<GetSagaStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;
        let can_read_all_sagas = crate::auth::authorize_request(
            &self.state.active_evaluator(),
            request.extensions(),
            Action::NodeAdmin,
            &TargetResource::node(&self.state.node_id, &self.state.trust_domain),
        )
        .is_ok();
        let req = request.into_inner();
        let saga_id = tecus::SagaId::from_string(req.saga_id.clone());
        if let Some(record) = self
            .state
            .saga_runner
            .get_record_async(saga_id.clone())
            .await
            .map_err(|err| {
                tracing::error!(saga_id = %saga_id, error = %err, "saga lookup failed");
                Status::internal("failed querying saga status")
            })?
        {
            let is_pisasu_op = matches!(
                record.saga_name.as_str(),
                "confirm_boot_health" | "stage_update" | "commit_update" | "rollback_update"
            );
            if !is_pisasu_op && !can_read_all_sagas {
                return Err(Status::not_found(format!("unknown saga_id '{saga_id}'")));
            }
            let last_error = match record.last_error {
                Some(err) if can_read_all_sagas => err,
                Some(_) => "saga failed".to_owned(),
                None => String::new(),
            };
            return Ok(Response::new(GetSagaStatusResponse {
                saga_id: record.saga_id.to_string(),
                state: record.state.to_string(),
                completed_steps: record.completed_steps,
                last_error,
            }));
        }

        if self.state.backends.pisasud.is_some() {
            let ch = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")?;
            return PisasuServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .get_saga_status(crate::backend::with_rpc_timeout(
                    req,
                    crate::backend::FAST_RPC_TIMEOUT,
                ))
                .await;
        }

        Err(Status::not_found(format!("unknown saga_id '{saga_id}'")))
    }

    async fn list_sysexts(
        &self,
        request: Request<ListSysextsRequest>,
    ) -> Result<Response<ListSysextsResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuRead)?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .list_sysexts(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn mount_sysext(
        &self,
        request: Request<MountSysextRequest>,
    ) -> Result<Response<MountSysextResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuSysextManage)?;
        let req = request.into_inner();
        if req.name.is_empty()
            || req.name.len() > 64
            || req.name.contains("..")
            || !req
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Status::invalid_argument(
                "sysext name must be 1..=64 ASCII [A-Za-z0-9._-] without '..'",
            ));
        }
        if !req.image_path.starts_with('/')
            || req.image_path.len() > 1_024
            || req.image_path.contains("..")
            || req.image_path.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Status::invalid_argument(
                "sysext image_path must be an absolute path <= 1024 B without '..' or control chars",
            ));
        }
        quatiara::validation::validate_sha256_hex(&req.expected_verity_root_hash)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .mount_sysext(crate::backend::with_rpc_timeout(
                req,
                crate::backend::LONG_RPC_TIMEOUT,
            ))
            .await
    }

    async fn unmount_sysext(
        &self,
        request: Request<UnmountSysextRequest>,
    ) -> Result<Response<UnmountSysextResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PisasuSysextManage)?;
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        PisasuServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .unmount_sysext(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }
}
