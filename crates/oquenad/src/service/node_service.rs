// SPDX-License-Identifier: Apache-2.0
//! `OquenadNodeService` gRPC handlers, lifecycle/reset saga steps, and power requests.

use super::*;

/// gRPC implementation of `ibitus.v0.NodeService`.
#[derive(Clone)]
pub struct OquenadNodeService {
    state: Arc<NodeState>,
}

impl OquenadNodeService {
    /// Creates a new `OquenadNodeService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn record_power_transition(
        &self,
        saga_name: &'static str,
        step_name: &'static str,
        power_cmd: &'static str,
    ) -> Result<String, Status> {
        if !self.state.backends.allow_host_reboot {
            return Err(Status::failed_precondition(
                "host reboot/shutdown is disabled (--allow-host-reboot=false)",
            ));
        }

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let step = LifecycleIntentStep { name: step_name };
                let mut ctx = ();
                runner.execute(saga_name, &[&step], &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(saga = %saga_name, error = %err, "failed recording power transition saga");
                Status::internal("failed recording host power transition")
            })?;
        schedule_host_power_request(&self.state.backends, power_cmd);
        Ok(outcome.saga_id.to_string())
    }
}

pub(super) struct LifecycleIntentStep {
    pub(super) name: &'static str,
}

impl SagaStep<()> for LifecycleIntentStep {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn context_json(&self, _ctx: &()) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "step": self.name }))
    }
}

#[tonic::async_trait]
impl NodeService for OquenadNodeService {
    async fn get_node_info(
        &self,
        request: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let (boot_telemetry, tpm_ready) = self.state.node_info_telemetry_async().await;
        let active_slot = if self.state.backends.pisasud.is_some()
            && let Ok(ch) = self
                .state
                .backend_pool
                .channel(&self.state.backends.pisasud, "pisasud")
        {
            match tokio::time::timeout(
                Duration::from_millis(500),
                PisasuServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .get_slot_status(GetSlotStatusRequest {}),
            )
            .await
            {
                Ok(Ok(resp)) => resp.into_inner().active_slot,
                _ => self.state.active_slot as i32,
            }
        } else {
            self.state.active_slot as i32
        };

        Ok(Response::new(GetNodeInfoResponse {
            node_id: self.state.node_id.clone(),
            trust_domain: self.state.trust_domain.clone(),
            architecture: std::env::consts::ARCH.to_owned(),
            kernel_release: boot_telemetry.kernel_release,
            os_version: self.state.os_version.clone(),
            active_slot,
            uptime_seconds: self.state.started_at.elapsed().as_secs(),
            secure_boot_enabled: boot_telemetry.secure_boot_enabled,
            tpm_ready,
        }))
    }

    async fn get_health(
        &self,
        request: Request<GetHealthRequest>,
    ) -> Result<Response<GetHealthResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let telemetry = self.state.telemetry_async().await;
        let clock_synchronized = if self.state.backends.arond.is_some() {
            match self
                .state
                .backend_pool
                .channel(&self.state.backends.arond, "arond")
            {
                Ok(ch) => match tokio::time::timeout(
                    Duration::from_millis(500),
                    AronServiceClient::new(ch)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .get_clock_readiness(GetClockReadinessRequest {}),
                )
                .await
                {
                    Ok(Ok(r)) => r.into_inner().synchronized,
                    _ => false,
                },
                _ => false,
            }
        } else {
            // Fail closed when arond clock attestation backend is unavailable.
            false
        };

        let (overall_state, overall_msg) = match (clock_synchronized, telemetry.dm_verity_enforced)
        {
            (true, true) => (HealthState::Healthy, "node control plane operational"),
            (false, false) => (
                HealthState::Unhealthy,
                "clock unsynchronized and dm-verity unverified",
            ),
            (false, true) => (HealthState::Degraded, "clock synchronization unhealthy"),
            (true, false) => (
                HealthState::Degraded,
                "root dm-verity integrity not enforced",
            ),
        };

        Ok(Response::new(GetHealthResponse {
            overall: Some(HealthStatus {
                state: overall_state as i32,
                message: overall_msg.to_owned(),
            }),
            clock_synchronized,
            dm_verity_enforced: telemetry.dm_verity_enforced,
            ipisd_rss_bytes: telemetry.ipisd_rss_bytes,
            watchdog_healthy: telemetry.watchdog_healthy,
            watchdog_last_pet_unix_ms: telemetry.watchdog_last_pet_unix_ms,
        }))
    }

    async fn list_system_cotes(
        &self,
        request: Request<ListSystemCotesRequest>,
    ) -> Result<Response<ListSystemCotesResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;

        let system_cotes = match self.state.telemetry_mode {
            #[cfg(any(test, feature = "synthetic-telemetry"))]
            TelemetryMode::Synthetic => self.state.system_cotes.clone(),
            TelemetryMode::Live => {
                let root = self.state.telemetry_sysroot.clone();
                tokio::task::spawn_blocking(move || probe_system_cotes_from_sysroot(&root))
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "system cotis probe task failed");
                        Status::internal("failed probing system cotes")
                    })?
            }
        };

        Ok(Response::new(ListSystemCotesResponse { system_cotes }))
    }

    async fn reboot(
        &self,
        request: Request<RebootRequest>,
    ) -> Result<Response<RebootResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeAdmin)?;

        let saga_id = self
            .record_power_transition("node_reboot", "record_reboot_intent", "reboot")
            .await?;

        Ok(Response::new(RebootResponse {
            accepted: true,
            saga_id,
        }))
    }

    async fn shutdown(
        &self,
        request: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeAdmin)?;

        let saga_id = self
            .record_power_transition("node_shutdown", "record_shutdown_intent", "poweroff")
            .await?;

        Ok(Response::new(ShutdownResponse {
            accepted: true,
            saga_id,
        }))
    }

    async fn get_day0_seed_status(
        &self,
        request: Request<GetDay0SeedStatusRequest>,
    ) -> Result<Response<GetDay0SeedStatusResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;
        let root = self.state.telemetry_sysroot.clone();
        let resp = tokio::task::spawn_blocking(move || read_day0_seed_status_from_sysroot(&root))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "day-0 status read task failed");
                Status::internal("failed reading day-0 seed status")
            })?;
        Ok(Response::new(resp))
    }

    async fn diff_node_config(
        &self,
        request: Request<DiffNodeConfigRequest>,
    ) -> Result<Response<DiffNodeConfigResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;
        if let Some(desired) = request.get_ref().desired.as_ref() {
            if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::PisanRead)?;
            }
            if !desired.volumes.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::StorageRead)?;
            }
        }
        let (_meta, ext, req) = request.into_parts();
        let resp = crate::node_config::diff_node_config(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn apply_node_config(
        &self,
        request: Request<ApplyNodeConfigRequest>,
    ) -> Result<Response<ApplyNodeConfigResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeConfigApply)?;
        if let Some(desired) = request.get_ref().desired.as_ref() {
            if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::PisanManage)?;
            }
            if !desired.volumes.is_empty() {
                self.state
                    .authorize_node(request.extensions(), Action::StorageManage)?;
            }
            if desired.policy_bundle.is_some() {
                self.state
                    .authorize_node(request.extensions(), Action::PolicyBundleInstall)?;
            }
        }
        let (meta, ext, req) = request.into_parts();
        let _ = meta;
        let resp = crate::node_config::apply_node_config(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn install_policy_bundle(
        &self,
        request: Request<InstallPolicyBundleRequest>,
    ) -> Result<Response<InstallPolicyBundleResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::PolicyBundleInstall)?;
        let (meta, ext, req) = request.into_parts();
        let _ = meta;
        let resp = crate::node_config::install_policy_bundle(&self.state, &ext, req).await?;
        Ok(Response::new(resp))
    }

    async fn reset_node(
        &self,
        request: Request<ResetNodeRequest>,
    ) -> Result<Response<ResetNodeResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeReset)?;
        let req = request.into_inner();
        if !req.wipe_state_partition && !req.clear_tpm_seal && !req.reboot_to_maintenance {
            return Err(Status::invalid_argument(
                "ResetNode requires at least one of wipe_state_partition, clear_tpm_seal, or reboot_to_maintenance",
            ));
        }
        validate_reset_confirmation(&self.state.node_id, &req.confirmation_token)
            .map_err(Status::invalid_argument)?;
        if !self.state.backends.allow_host_reboot {
            return Err(Status::failed_precondition(
                "host reset/reboot is disabled (--allow-host-reboot=false)",
            ));
        }

        let cfg = self.state.reset_config.clone();
        let reason = req.reason;
        let wipe_state = req.wipe_state_partition;
        let clear_tpm = req.clear_tpm_seal;
        let maintenance = req.reboot_to_maintenance;
        if wipe_state
            && cfg.luks_device.is_none()
            && state_partition_requires_luks_device(
                &cfg.state_dir,
                Path::new("/proc/self/mountinfo"),
                Path::new("/sys/block"),
            )
        {
            return Err(Status::failed_precondition(
                "encrypted state partition requires --luks-device for factory reset",
            ));
        }

        if let Some(reset_path) = self.state.backends.reset_request_path.clone() {
            let reason_intent = reason.clone();
            let outcome = self
                .state
                .saga_runner
                .execute_blocking(move |runner| {
                    let s_intent = ResetIntentStep {
                        wipe_state,
                        clear_tpm,
                        maintenance,
                        reason: reason_intent,
                    };
                    let mut ctx = ResetSagaContext::default();
                    runner.execute("node_factory_reset", &[&s_intent], &mut ctx)
                })
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "failed recording delegated reset intent saga");
                    Status::internal("failed executing factory reset")
                })?;
            if let Some(cause) = outcome.failure_cause {
                return Err(Status::failed_precondition(cause));
            }
            let payload = serde_json::json!({
                "schema_version": 1,
                "saga_id": outcome.saga_id.to_string(),
                "wipe_state_partition": wipe_state,
                "clear_tpm_seal": clear_tpm,
                "reboot_to_maintenance": maintenance,
                "reason": reason,
            });
            let encoded = serde_json::to_vec(&payload)
                .map_err(|_| Status::internal("failed serializing reset request"))?;
            schedule_privileged_reset_request(reset_path, encoded);
            return Ok(Response::new(ResetNodeResponse {
                accepted: true,
                saga_id: outcome.saga_id.to_string(),
            }));
        }

        let outcome = self
            .state
            .saga_runner
            .execute_blocking(move |runner| {
                let s_intent = ResetIntentStep {
                    wipe_state,
                    clear_tpm,
                    maintenance,
                    reason: reason.clone(),
                };
                let s_maint = WriteMaintenanceModeStep {
                    cfg: cfg.clone(),
                    reason,
                };
                let s_tpm = ClearTpmSealStep { cfg: cfg.clone() };
                let s_wipe = CryptoEraseStateStep { cfg };
                let mut steps: Vec<&dyn SagaStep<ResetSagaContext>> = vec![&s_intent];
                if maintenance {
                    steps.push(&s_maint);
                }
                if clear_tpm {
                    steps.push(&s_tpm);
                }
                if wipe_state {
                    steps.push(&s_wipe);
                }
                let mut ctx = ResetSagaContext::default();
                runner.execute("node_factory_reset", &steps, &mut ctx)
            })
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "failed executing node_factory_reset saga");
                Status::internal("failed executing factory reset")
            })?;
        if let Some(cause) = outcome.failure_cause {
            return Err(Status::failed_precondition(cause));
        }

        let power_cmd = if maintenance {
            "reboot-maintenance"
        } else {
            "poweroff"
        };
        schedule_host_power_request(&self.state.backends, power_cmd);

        Ok(Response::new(ResetNodeResponse {
            accepted: true,
            saga_id: outcome.saga_id.to_string(),
        }))
    }

    async fn get_hardware_inventory(
        &self,
        request: Request<quatiara::v0::GetHardwareInventoryRequest>,
    ) -> Result<Response<quatiara::v0::GetHardwareInventoryResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::HardwareRead)?;
        let root = self.state.telemetry_sysroot.clone();
        let resp =
            tokio::task::spawn_blocking(move || crate::hardware::probe_hardware_inventory(&root))
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "hardware inventory probe task failed");
                    Status::internal("failed probing hardware inventory")
                })?;
        Ok(Response::new(resp))
    }

    async fn get_topology(
        &self,
        request: Request<quatiara::v0::GetTopologyRequest>,
    ) -> Result<Response<quatiara::v0::GetTopologyResponse>, Status> {
        self.state
            .authorize_node(request.extensions(), Action::NodeRead)?;
        let root = self.state.telemetry_sysroot.clone();
        let resp = tokio::task::spawn_blocking(move || crate::hardware::probe_numa_topology(&root))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "NUMA topology probe task failed");
                Status::internal("failed probing NUMA topology")
            })?;
        Ok(Response::new(resp))
    }
}

#[derive(Default)]
pub(super) struct ResetSagaContext {
    marker_written: bool,
    destructive_started: bool,
}

pub(super) struct ResetIntentStep {
    wipe_state: bool,
    clear_tpm: bool,
    maintenance: bool,
    reason: String,
}

impl SagaStep<ResetSagaContext> for ResetIntentStep {
    fn name(&self) -> &'static str {
        "record_reset_intent"
    }
    fn execute(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
    fn context_json(&self, _ctx: &ResetSagaContext) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "wipe_state_partition": self.wipe_state,
            "clear_tpm_seal": self.clear_tpm,
            "reboot_to_maintenance": self.maintenance,
            "reason": self.reason,
        }))
    }
}

pub(super) struct ClearTpmSealStep {
    cfg: ResetConfig,
}

impl SagaStep<ResetSagaContext> for ClearTpmSealStep {
    fn name(&self) -> &'static str {
        "clear_tpm_seal"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        ctx.destructive_started = true;
        let mut errors = Vec::new();
        if let Err(err) =
            clear_tpm_seal_artifacts(&self.cfg.tpm_sealed_blob_path, &self.cfg.state_dir)
        {
            errors.push(err);
        }
        if let Err(err) = clear_tpm_device_if_configured(self.cfg.tpm_device.as_deref()) {
            errors.push(err);
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
}

pub(super) struct CryptoEraseStateStep {
    cfg: ResetConfig,
}

impl SagaStep<ResetSagaContext> for CryptoEraseStateStep {
    fn name(&self) -> &'static str {
        "crypto_erase_state"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        ctx.destructive_started = true;
        if let Some(ref luks_dev) = self.cfg.luks_device
            && !crypto_erase_luks2_header(luks_dev)?
        {
            return Err(format!(
                "configured LUKS2 device '{}' does not exist",
                luks_dev.display()
            ));
        }
        let _ = wipe_state_directory(&self.cfg.state_dir)?;
        Ok(())
    }
    fn compensate(&self, _ctx: &mut ResetSagaContext) -> Result<(), String> {
        Ok(())
    }
}

pub(super) struct WriteMaintenanceModeStep {
    cfg: ResetConfig,
    reason: String,
}

impl SagaStep<ResetSagaContext> for WriteMaintenanceModeStep {
    fn name(&self) -> &'static str {
        "write_maintenance_mode"
    }
    fn execute(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        write_maintenance_marker(&self.cfg.maintenance_marker_path, &self.reason)?;
        ctx.marker_written = true;
        Ok(())
    }
    fn compensate(&self, ctx: &mut ResetSagaContext) -> Result<(), String> {
        if ctx.marker_written && !ctx.destructive_started {
            match fs::remove_file(&self.cfg.maintenance_marker_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "remove maintenance marker '{}': {err}",
                        self.cfg.maintenance_marker_path.display()
                    ));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn schedule_host_power_request(backends: &BackendEndpoints, cmd: &'static str) {
    if !backends.allow_host_reboot {
        return;
    }
    let path = backends.power_request_path.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let write_res =
            tokio::task::spawn_blocking(move || write_power_request_atomic(&path, cmd)).await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(error = %err, cmd, "failed writing host power request"),
            Err(err) => tracing::error!(error = %err, cmd, "host power request task failed"),
        }
    });
}

pub(super) fn schedule_privileged_reset_request(path: PathBuf, payload: Vec<u8>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let write_res = tokio::task::spawn_blocking(move || {
            let raw = std::str::from_utf8(&payload)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            write_power_request_atomic(&path, raw)
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(error = %err, "failed writing delegated reset request");
            }
            Err(err) => tracing::error!(error = %err, "delegated reset request task failed"),
        }
    });
}

pub(super) fn write_power_request_atomic(path: &Path, cmd: &str) -> std::io::Result<()> {
    ibitus_cotis_rt::dirfs::create_marker_file_atomic(path, format!("{cmd}\n").as_bytes(), 0o600)
}
