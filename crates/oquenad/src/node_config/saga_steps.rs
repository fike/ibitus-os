// SPDX-License-Identifier: Apache-2.0
//! `tecus` forward apply and crash-recovery saga steps for `NodeConfig` and policy bundles.

use super::*;

#[derive(Default)]
pub(super) struct ApplySagaCtx {
    applied_sysctls: Vec<(String, String)>,
    previous_ifaces: Vec<ConfigureInterfaceRequest>,
    added_wg_peers: Vec<(String, String)>,
    restored_wg_peers: Vec<ConfigureWireGuardPeerRequest>,
    created_volumes: Vec<String>,
    policy_step_mutated: bool,
    node_config_mutated: bool,
}

pub(super) struct ApplySysctlsStep {
    pub(super) sysroot: PathBuf,
    pub(super) entries: Vec<(String, String, String)>,
}

impl SagaStep<ApplySagaCtx> for ApplySysctlsStep {
    fn name(&self) -> &'static str {
        "apply_sysctls"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for (key, prev, desired) in &self.entries {
            if prev == "<missing>" {
                let _ = self.compensate(ctx);
                return Err(format!("sysctl '{key}' missing under sysroot"));
            }
            if let Err(err) = write_sysctl_value(&self.sysroot, key, desired) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            ctx.applied_sysctls.push((key.clone(), prev.clone()));
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for (key, prev) in ctx.applied_sysctls.iter().rev() {
            if let Err(err) = write_sysctl_value(&self.sysroot, key, prev)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.applied_sysctls.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let items: Vec<serde_json::Value> = self
            .entries
            .iter()
            .filter(|(_, prev, _)| prev != "<missing>")
            .map(|(k, prev, _)| serde_json::json!({ "key": k, "previous": prev }))
            .collect();
        Some(serde_json::json!({
            "sysroot": self.sysroot.display().to_string(),
            "applied": items,
        }))
    }
}

pub(super) struct ReconcileInterfacesStep {
    pub(super) bridge: Arc<BackendBridge>,
    pub(super) desired: Vec<NodeConfigInterface>,
    pub(super) live_map: HashMap<String, NetworkInterface>,
}

impl SagaStep<ApplySagaCtx> for ReconcileInterfacesStep {
    fn name(&self) -> &'static str {
        "reconcile_interfaces"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for iface in &self.desired {
            let prev_req = self
                .live_map
                .get(&iface.name)
                .map(|prev| ConfigureInterfaceRequest {
                    name: prev.name.clone(),
                    mtu: prev.mtu,
                    cidr_addrs: prev.cidr_addrs.clone(),
                    vlan_id: 0,
                    dhcp_v4: false,
                    slaac_v6: false,
                    dns_servers: Vec::new(),
                    static_routes: Vec::new(),
                });
            if let Err(err) = self.bridge.call(BackendRpcOp::ConfigureInterface(
                ConfigureInterfaceRequest {
                    name: iface.name.clone(),
                    mtu: iface.mtu,
                    cidr_addrs: iface.cidr_addrs.clone(),
                    vlan_id: iface.vlan_id,
                    dhcp_v4: iface.dhcp_v4,
                    slaac_v6: iface.slaac_v6,
                    dns_servers: iface.dns_servers.clone(),
                    static_routes: Vec::new(),
                },
            )) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            if let Some(prev) = prev_req {
                ctx.previous_ifaces.push(prev);
            }
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for prev in ctx.previous_ifaces.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureInterface(prev.clone()))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.previous_ifaces.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

pub(super) struct ReconcileWireGuardPeersStep {
    pub(super) bridge: Arc<BackendBridge>,
    pub(super) desired: Vec<NodeConfigWireGuardPeer>,
    pub(super) previous: Vec<PersistedWgPeer>,
}

impl SagaStep<ApplySagaCtx> for ReconcileWireGuardPeersStep {
    fn name(&self) -> &'static str {
        "reconcile_wireguard_peers"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut prev_map: BTreeMap<(&str, &str), &PersistedWgPeer> = BTreeMap::new();
        for p in &self.previous {
            prev_map.insert(
                (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
                p,
            );
        }
        let mut des_keys: BTreeSet<(&str, &str)> = BTreeSet::new();

        for des in &self.desired {
            let key = (
                des.interface_name.as_str(),
                des.peer_public_key_b64.as_str(),
            );
            des_keys.insert(key);
            let undo_update = if let Some(prev) = prev_map.get(&key) {
                if prev.endpoint == des.endpoint
                    && prev.allowed_ips == des.allowed_ips
                    && prev.persistent_keepalive_secs == des.persistent_keepalive_secs
                {
                    continue;
                }
                Some(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                })
            } else {
                None
            };
            if let Err(err) = self.bridge.call(BackendRpcOp::ConfigureWireGuardPeer(
                ConfigureWireGuardPeerRequest {
                    interface_name: des.interface_name.clone(),
                    peer_public_key_b64: des.peer_public_key_b64.clone(),
                    endpoint: des.endpoint.clone(),
                    allowed_ips: des.allowed_ips.clone(),
                    persistent_keepalive_secs: des.persistent_keepalive_secs,
                },
            )) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            if let Some(prev_req) = undo_update {
                ctx.restored_wg_peers.push(prev_req);
            } else {
                ctx.added_wg_peers
                    .push((des.interface_name.clone(), des.peer_public_key_b64.clone()));
            }
        }

        for (key, prev) in &prev_map {
            if !des_keys.contains(key) {
                if let Err(err) = self.bridge.call(BackendRpcOp::RemoveWireGuardPeer(
                    RemoveWireGuardPeerRequest {
                        interface_name: prev.interface_name.clone(),
                        peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    },
                )) {
                    let _ = self.compensate(ctx);
                    return Err(err);
                }
                ctx.restored_wg_peers.push(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                });
            }
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for (iface, pubkey) in ctx.added_wg_peers.iter().rev() {
            if let Err(err) = self.bridge.call(BackendRpcOp::RemoveWireGuardPeer(
                RemoveWireGuardPeerRequest {
                    interface_name: iface.clone(),
                    peer_public_key_b64: pubkey.clone(),
                },
            )) && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        for prev in ctx.restored_wg_peers.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureWireGuardPeer(prev.clone()))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.added_wg_peers.clear();
        ctx.restored_wg_peers.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

pub(super) struct ReconcileVolumesStep {
    pub(super) bridge: Arc<BackendBridge>,
    pub(super) to_create: Vec<NodeConfigVolume>,
}

impl SagaStep<ApplySagaCtx> for ReconcileVolumesStep {
    fn name(&self) -> &'static str {
        "reconcile_volumes"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for vol in &self.to_create {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::CreateVolume(CreateVolumeRequest {
                    volume_id: vol.volume_id.clone(),
                    size_bytes: vol.size_bytes,
                }))
            {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            ctx.created_volumes.push(vol.volume_id.clone());
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for vol_id in ctx.created_volumes.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::DeleteVolume(DeleteVolumeRequest {
                    volume_id: vol_id.clone(),
                }))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.created_volumes.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

pub(super) struct InstallPolicyBundleStep {
    state: Arc<NodeState>,
    bundle: SignedPolicyBundle,
    compiled: Arc<PolicyEvaluator>,
    verified_break_glass: Vec<VerifiedBreakGlassApproval>,
    prev_policy_file: Option<Vec<u8>>,
    prev_policy_eval: Arc<PolicyEvaluator>,
    prev_policy_rev: u64,
    prev_policy_expires_ms: u64,
    prev_revision_floor: u64,
}

impl InstallPolicyBundleStep {
    pub(super) fn prepare(
        state: Arc<NodeState>,
        bundle: SignedPolicyBundle,
        compiled: Arc<PolicyEvaluator>,
        verified_break_glass: Vec<VerifiedBreakGlassApproval>,
    ) -> Result<Self, String> {
        let path = policy_bundle_path(&state.state_dir);
        let prev_policy_file = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)?;
        let prev_revision_floor = load_policy_revision_floor(&state.state_dir)?;
        let prev_policy_eval = state.active_evaluator();
        let prev_policy_rev = state.active_policy_revision.load(Ordering::SeqCst);
        let prev_policy_expires_ms = state.active_policy_expires_unix_ms.load(Ordering::SeqCst);
        Ok(Self {
            state,
            bundle,
            compiled,
            verified_break_glass,
            prev_policy_file,
            prev_policy_eval,
            prev_policy_rev,
            prev_policy_expires_ms,
            prev_revision_floor,
        })
    }
}

impl SagaStep<ApplySagaCtx> for InstallPolicyBundleStep {
    fn name(&self) -> &'static str {
        "install_policy_bundle"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let current_rev = self.state.active_policy_revision.load(Ordering::SeqCst);
        let persisted_floor = load_policy_revision_floor(&self.state.state_dir)?;
        let min_rev = current_rev.max(persisted_floor);
        if self.bundle.revision == 0 || self.bundle.revision <= min_rev {
            return Err(format!(
                "policy bundle revision {} must be strictly greater than active revision {min_rev}",
                self.bundle.revision
            ));
        }

        let path = policy_bundle_path(&self.state.state_dir);
        let persisted = PersistedPolicyBundle::from(&self.bundle);
        let mut encoded =
            serde_json::to_vec_pretty(&persisted).map_err(|e| format!("serialize bundle: {e}"))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_PERSISTED_CONFIG_BYTES {
            return Err(format!(
                "serialized policy bundle ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                encoded.len()
            ));
        }

        if !self.verified_break_glass.is_empty() {
            record_break_glass_replay(
                &self.state.state_dir,
                &self.verified_break_glass,
                self.bundle.revision,
                self.bundle.expires_unix_ms,
                now_unix_ms(),
            )?;
        }

        atomic_write_bytes_0600(&path, &encoded)?;
        let next_rev =
            persist_policy_revision_floor(&self.state.state_dir, self.bundle.revision, false)?;
        swap_evaluator(
            &self.state,
            Arc::clone(&self.compiled),
            next_rev,
            self.bundle.expires_unix_ms,
        )?;
        ctx.policy_step_mutated = true;
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        if !ctx.policy_step_mutated {
            return Ok(());
        }
        let path = policy_bundle_path(&self.state.state_dir);
        match &self.prev_policy_file {
            Some(bytes) => atomic_write_bytes_0600(&path, bytes)?,
            None => remove_file_if_exists(&path)?,
        }
        persist_policy_revision_floor(&self.state.state_dir, self.prev_revision_floor, true)?;
        swap_evaluator(
            &self.state,
            Arc::clone(&self.prev_policy_eval),
            self.prev_policy_rev,
            self.prev_policy_expires_ms,
        )?;
        ctx.policy_step_mutated = false;
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let path = policy_bundle_path(&self.state.state_dir);
        let prev_str = self
            .prev_policy_file
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        Some(serde_json::json!({
            "bundle_path": path.display().to_string(),
            "previous_revision": self.prev_policy_rev,
            "previous_revision_floor": self.prev_revision_floor,
            "previous_json": prev_str,
        }))
    }
}

pub(super) struct PersistNodeConfigStep {
    state_dir: PathBuf,
    next: PersistedNodeConfig,
    prev_node_config_file: Option<Vec<u8>>,
}

impl PersistNodeConfigStep {
    pub(super) fn prepare(state_dir: PathBuf, next: PersistedNodeConfig) -> Result<Self, String> {
        let path = node_config_path(&state_dir);
        let prev_node_config_file =
            read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)?;
        Ok(Self {
            state_dir,
            next,
            prev_node_config_file,
        })
    }
}

impl SagaStep<ApplySagaCtx> for PersistNodeConfigStep {
    fn name(&self) -> &'static str {
        "persist_node_config"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let path = node_config_path(&self.state_dir);
        let mut encoded = serde_json::to_vec_pretty(&self.next)
            .map_err(|e| format!("serialize node-config: {e}"))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_PERSISTED_CONFIG_BYTES {
            return Err(format!(
                "serialized node-config ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                encoded.len()
            ));
        }
        atomic_write_bytes_0600(&path, &encoded)?;
        ctx.node_config_mutated = true;
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        if !ctx.node_config_mutated {
            return Ok(());
        }
        let path = node_config_path(&self.state_dir);
        match &self.prev_node_config_file {
            Some(bytes) => atomic_write_bytes_0600(&path, bytes)?,
            None => remove_file_if_exists(&path)?,
        }
        ctx.node_config_mutated = false;
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let path = node_config_path(&self.state_dir);
        let prev_str = self
            .prev_node_config_file
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        Some(serde_json::json!({
            "config_path": path.display().to_string(),
            "previous_json": prev_str,
        }))
    }
}

/// Recovery step restoring sysctls during `NodeState::recover_incomplete_sagas`.
pub(crate) struct SysctlRecoveryStep<'a> {
    pub sysroot: &'a Path,
}

impl SagaStep<()> for SysctlRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "apply_sysctls"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        if let Some(sysroot_str) = ctx.get("sysroot").and_then(serde_json::Value::as_str)
            && Path::new(sysroot_str) != self.sysroot
        {
            return Err(format!(
                "refused mismatched WAL sysroot '{sysroot_str}' (expected '{}')",
                self.sysroot.display()
            ));
        }
        if let Some(applied) = ctx.get("applied").and_then(serde_json::Value::as_array) {
            for item in applied.iter().rev() {
                if let (Some(key), Some(prev)) = (
                    item.get("key").and_then(serde_json::Value::as_str),
                    item.get("previous").and_then(serde_json::Value::as_str),
                ) {
                    write_sysctl_value(self.sysroot, key, prev)?;
                }
            }
        }
        Ok(())
    }
}

/// No-op/best-effort recovery marker for backend reconciliation steps recorded in WAL.
pub(crate) struct BackendStepRecovery {
    pub step_name: &'static str,
}

impl SagaStep<()> for BackendStepRecovery {
    fn name(&self) -> &'static str {
        self.step_name
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }
}

/// Recovery step restoring `policy-bundle.json` and `NodeState::evaluator` on startup.
pub(crate) struct PolicyBundleRecoveryStep<'a> {
    pub state: &'a NodeState,
}

impl SagaStep<()> for PolicyBundleRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "install_policy_bundle"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        let canonical_path = policy_bundle_path(&self.state.state_dir);
        if let Some(wal_path) = ctx.get("bundle_path").and_then(serde_json::Value::as_str)
            && Path::new(wal_path) != canonical_path.as_path()
        {
            return Err(format!(
                "refused mismatched WAL bundle_path '{wal_path}' (expected '{}')",
                canonical_path.display()
            ));
        }
        let persisted_floor = load_policy_revision_floor(&self.state.state_dir)?;
        let current_rev = self.state.active_policy_revision.load(Ordering::SeqCst);
        let explicit_prev_floor = ctx
            .get("previous_revision_floor")
            .and_then(serde_json::Value::as_u64);
        let wal_prev_rev = ctx
            .get("previous_revision")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);

        match ctx.get("previous_json").and_then(serde_json::Value::as_str) {
            Some(prev_json) => {
                if prev_json.len() > MAX_PERSISTED_CONFIG_BYTES {
                    return Err(format!(
                        "recovered policy bundle ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                        prev_json.len()
                    ));
                }
                let persisted: PersistedPolicyBundle = serde_json::from_str(prev_json)
                    .map_err(|e| format!("parse recovered policy bundle: {e}"))?;
                let proto = persisted.to_proto()?;
                let now_ms = now_unix_ms();
                let compiled_status = verify_policy_bundle_signature_and_compile(
                    &proto,
                    &self.state.policy_trust_anchors,
                    &self.state.trust_domain,
                    &self.state.node_id,
                    now_ms,
                )
                .map_err(|s| {
                    format!(
                        "recovered policy bundle failed verification: {}",
                        s.message()
                    )
                })?;
                let (floor_target, allow_decrease) = match explicit_prev_floor {
                    Some(prev_floor) => (prev_floor.max(proto.revision), true),
                    None => (
                        proto
                            .revision
                            .max(wal_prev_rev)
                            .max(persisted_floor)
                            .max(current_rev),
                        false,
                    ),
                };
                match compiled_status {
                    CompiledBundleStatus::Active(restored) => {
                        verify_persisted_break_glass_if_present(
                            &proto,
                            &self.state.policy_trust_anchors,
                            &self.state.trust_domain,
                            &self.state.node_id,
                            now_ms,
                        )?;
                        atomic_write_bytes_0600(&canonical_path, prev_json.as_bytes())?;
                        let next_rev = persist_policy_revision_floor(
                            &self.state.state_dir,
                            floor_target,
                            allow_decrease,
                        )?;
                        swap_evaluator(self.state, restored, next_rev, proto.expires_unix_ms)?;
                    }
                    CompiledBundleStatus::Expired => {
                        remove_file_if_exists(&canonical_path)?;
                        let next_rev = persist_policy_revision_floor(
                            &self.state.state_dir,
                            floor_target,
                            allow_decrease,
                        )?;
                        swap_evaluator(
                            self.state,
                            Arc::clone(&self.state.baseline_evaluator),
                            next_rev,
                            0,
                        )?;
                    }
                }
            }
            None => {
                remove_file_if_exists(&canonical_path)?;
                let restored_floor =
                    explicit_prev_floor.unwrap_or_else(|| persisted_floor.max(current_rev));
                if explicit_prev_floor.is_some() {
                    persist_policy_revision_floor(&self.state.state_dir, restored_floor, true)?;
                } else {
                    persist_policy_revision_floor(&self.state.state_dir, restored_floor, false)?;
                }
                swap_evaluator(
                    self.state,
                    Arc::clone(&self.state.baseline_evaluator),
                    restored_floor,
                    0,
                )?;
            }
        }
        Ok(())
    }
}

/// Recovery step restoring `node-config.json` on startup.
pub(crate) struct PersistNodeConfigRecoveryStep<'a> {
    pub state_dir: &'a Path,
}

impl SagaStep<()> for PersistNodeConfigRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "persist_node_config"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        let canonical_path = node_config_path(self.state_dir);
        if let Some(wal_path) = ctx.get("config_path").and_then(serde_json::Value::as_str)
            && Path::new(wal_path) != canonical_path.as_path()
        {
            return Err(format!(
                "refused mismatched WAL config_path '{wal_path}' (expected '{}')",
                canonical_path.display()
            ));
        }
        match ctx.get("previous_json").and_then(serde_json::Value::as_str) {
            Some(prev_json) => {
                if prev_json.len() > MAX_PERSISTED_CONFIG_BYTES {
                    return Err(format!(
                        "recovered node-config ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                        prev_json.len()
                    ));
                }
                let _: serde_json::Value = serde_json::from_str(prev_json)
                    .map_err(|e| format!("parse recovered node-config JSON: {e}"))?;
                atomic_write_bytes_0600(&canonical_path, prev_json.as_bytes())
            }
            None => remove_file_if_exists(&canonical_path),
        }
    }
}
