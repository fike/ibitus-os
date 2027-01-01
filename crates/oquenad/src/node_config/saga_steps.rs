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
    pub(super) policy_step_mutated: bool,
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
                let msg = format!("sysctl '{key}' missing under sysroot");
                return Err(merge_rollback_err(msg, self.compensate(ctx)));
            }
            if let Err(err) = write_sysctl_value(&self.sysroot, key, desired) {
                return Err(merge_rollback_err(err, self.compensate(ctx)));
            }
            ctx.applied_sysctls.push((key.clone(), prev.clone()));
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut errors = Vec::new();
        for (key, prev) in ctx.applied_sysctls.iter().rev() {
            if let Err(err) = write_sysctl_value(&self.sysroot, key, prev) {
                errors.push(err);
            }
        }
        ctx.applied_sysctls.clear();
        join_errors(errors)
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

fn merge_rollback_err(err: String, comp_res: Result<(), String>) -> String {
    match comp_res {
        Ok(()) => err,
        Err(comp_err) => {
            tracing::error!(error = %comp_err, primary = %err, "partial saga step rollback failed");
            format!("{err}; partial rollback failed: {comp_err}")
        }
    }
}

fn join_errors(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn serialize_iface_undo(req: &ConfigureInterfaceRequest) -> serde_json::Value {
    serde_json::json!({
        "name": req.name,
        "mtu": req.mtu,
        "cidr_addrs": req.cidr_addrs,
        "vlan_id": req.vlan_id,
        "dhcp_v4": req.dhcp_v4,
        "slaac_v6": req.slaac_v6,
        "dns_servers": req.dns_servers,
    })
}

fn serialize_wg_peer_undo(req: &ConfigureWireGuardPeerRequest) -> serde_json::Value {
    serde_json::json!({
        "interface_name": req.interface_name,
        "peer_public_key_b64": req.peer_public_key_b64,
        "endpoint": req.endpoint,
        "allowed_ips": req.allowed_ips,
        "persistent_keepalive_secs": req.persistent_keepalive_secs,
    })
}

pub(super) struct ReconcileInterfacesStep {
    pub(super) bridge: Arc<BackendBridge>,
    pub(super) desired: Vec<NodeConfigInterface>,
    pub(super) live_map: HashMap<String, NetworkInterface>,
    pub(super) prev_persisted: Vec<PersistedInterface>,
}

impl ReconcileInterfacesStep {
    fn build_undo_request(&self, iface: &NodeConfigInterface) -> Option<ConfigureInterfaceRequest> {
        let lookup_name = live_interface_lookup_name(&iface.name, iface.vlan_id);
        let live = self.live_map.get(&lookup_name);
        let prev = self
            .prev_persisted
            .iter()
            .find(|p| p.name == iface.name && p.vlan_id == iface.vlan_id);
        match (live, prev) {
            (Some(l), Some(p)) => Some(ConfigureInterfaceRequest {
                name: iface.name.clone(),
                mtu: l.mtu,
                cidr_addrs: l.cidr_addrs.clone(),
                vlan_id: p.vlan_id,
                dhcp_v4: p.dhcp_v4,
                slaac_v6: p.slaac_v6,
                dns_servers: p.dns_servers.clone(),
                static_routes: Vec::new(),
                ..Default::default()
            }),
            (Some(l), None) => Some(ConfigureInterfaceRequest {
                name: iface.name.clone(),
                mtu: l.mtu,
                cidr_addrs: l.cidr_addrs.clone(),
                vlan_id: iface.vlan_id,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
                ..Default::default()
            }),
            (None, Some(p)) => Some(ConfigureInterfaceRequest {
                name: p.name.clone(),
                mtu: p.mtu,
                cidr_addrs: p.cidr_addrs.clone(),
                vlan_id: p.vlan_id,
                dhcp_v4: p.dhcp_v4,
                slaac_v6: p.slaac_v6,
                dns_servers: p.dns_servers.clone(),
                static_routes: Vec::new(),
                ..Default::default()
            }),
            (None, None) if iface.vlan_id != 0 => {
                // `pisand` does not yet expose DeleteInterface/RTM_DELLINK; clear dynamic state.
                Some(ConfigureInterfaceRequest {
                    name: iface.name.clone(),
                    mtu: 0,
                    cidr_addrs: Vec::new(),
                    vlan_id: iface.vlan_id,
                    dhcp_v4: false,
                    slaac_v6: false,
                    dns_servers: Vec::new(),
                    static_routes: Vec::new(),
                    ..Default::default()
                })
            }
            (None, None) => None,
        }
    }
}

impl SagaStep<ApplySagaCtx> for ReconcileInterfacesStep {
    fn name(&self) -> &'static str {
        "reconcile_interfaces"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for iface in &self.desired {
            let prev_req = self.build_undo_request(iface);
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
                    ..Default::default()
                },
            )) {
                return Err(merge_rollback_err(err, self.compensate(ctx)));
            }
            if let Some(prev) = prev_req {
                if iface.vlan_id != 0
                    && !self
                        .live_map
                        .contains_key(&live_interface_lookup_name(&iface.name, iface.vlan_id))
                    && !self
                        .prev_persisted
                        .iter()
                        .any(|p| p.name == iface.name && p.vlan_id == iface.vlan_id)
                {
                    tracing::warn!(
                        iface = %iface.name,
                        vlan_id = iface.vlan_id,
                        "new VLAN undo clears dynamic DHCP/SLAAC/DNS state; link deletion awaits DeleteInterface RPC"
                    );
                }
                ctx.previous_ifaces.push(prev);
            }
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut errors = Vec::new();
        for prev in ctx.previous_ifaces.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureInterface(prev.clone()))
            {
                errors.push(err);
            }
        }
        ctx.previous_ifaces.clear();
        join_errors(errors)
    }

    fn context_json(&self, ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let items: Vec<serde_json::Value> = if !ctx.previous_ifaces.is_empty() {
            ctx.previous_ifaces
                .iter()
                .map(serialize_iface_undo)
                .collect()
        } else {
            self.desired
                .iter()
                .filter_map(|iface| self.build_undo_request(iface))
                .map(|req| serialize_iface_undo(&req))
                .collect()
        };
        Some(serde_json::json!({ "restore_interfaces": items }))
    }
}

pub(super) struct ReconcileWireGuardPeersStep {
    pub(super) bridge: Arc<BackendBridge>,
    pub(super) desired: Vec<NodeConfigWireGuardPeer>,
    pub(super) previous: Vec<PersistedWgPeer>,
}

impl ReconcileWireGuardPeersStep {
    fn plan_undo(&self) -> (Vec<(String, String)>, Vec<ConfigureWireGuardPeerRequest>) {
        let mut prev_map: BTreeMap<(&str, &str), &PersistedWgPeer> = BTreeMap::new();
        for p in &self.previous {
            prev_map.insert(
                (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
                p,
            );
        }
        let mut des_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut remove_peers = Vec::new();
        let mut restore_peers = Vec::new();
        for des in &self.desired {
            let key = (
                des.interface_name.as_str(),
                des.peer_public_key_b64.as_str(),
            );
            des_keys.insert(key);
            if let Some(prev) = prev_map.get(&key) {
                if prev.endpoint == des.endpoint
                    && prev.allowed_ips == des.allowed_ips
                    && prev.persistent_keepalive_secs == des.persistent_keepalive_secs
                {
                    continue;
                }
                restore_peers.push(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                });
            } else {
                remove_peers.push((des.interface_name.clone(), des.peer_public_key_b64.clone()));
            }
        }
        for (key, prev) in &prev_map {
            if !des_keys.contains(key) {
                restore_peers.push(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                });
            }
        }
        (remove_peers, restore_peers)
    }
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
                return Err(merge_rollback_err(err, self.compensate(ctx)));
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
                    return Err(merge_rollback_err(err, self.compensate(ctx)));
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
        let mut errors = Vec::new();
        for (iface, pubkey) in ctx.added_wg_peers.iter().rev() {
            if let Err(err) = self.bridge.call(BackendRpcOp::RemoveWireGuardPeer(
                RemoveWireGuardPeerRequest {
                    interface_name: iface.clone(),
                    peer_public_key_b64: pubkey.clone(),
                },
            )) {
                errors.push(err);
            }
        }
        for prev in ctx.restored_wg_peers.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureWireGuardPeer(prev.clone()))
            {
                errors.push(err);
            }
        }
        ctx.added_wg_peers.clear();
        ctx.restored_wg_peers.clear();
        join_errors(errors)
    }

    fn context_json(&self, ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let (planned_rm, planned_restore);
        let (remove_slice, restore_slice): (&[(String, String)], &[ConfigureWireGuardPeerRequest]) =
            if !ctx.added_wg_peers.is_empty() || !ctx.restored_wg_peers.is_empty() {
                (&ctx.added_wg_peers, &ctx.restored_wg_peers)
            } else {
                let planned = self.plan_undo();
                planned_rm = planned.0;
                planned_restore = planned.1;
                (&planned_rm, &planned_restore)
            };
        let remove_json: Vec<serde_json::Value> = remove_slice
            .iter()
            .map(|(iface, pubkey)| {
                serde_json::json!({
                    "interface_name": iface,
                    "peer_public_key_b64": pubkey,
                })
            })
            .collect();
        let restore_json: Vec<serde_json::Value> =
            restore_slice.iter().map(serialize_wg_peer_undo).collect();
        Some(serde_json::json!({
            "remove_peers": remove_json,
            "restore_peers": restore_json,
        }))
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
                return Err(merge_rollback_err(err, self.compensate(ctx)));
            }
            ctx.created_volumes.push(vol.volume_id.clone());
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut errors = Vec::new();
        for vol_id in ctx.created_volumes.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::DeleteVolume(DeleteVolumeRequest {
                    volume_id: vol_id.clone(),
                }))
            {
                errors.push(err);
            }
        }
        ctx.created_volumes.clear();
        join_errors(errors)
    }

    fn context_json(&self, ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let vols: Vec<String> = if !ctx.created_volumes.is_empty() {
            ctx.created_volumes.clone()
        } else {
            self.to_create.iter().map(|v| v.volume_id.clone()).collect()
        };
        Some(serde_json::json!({ "delete_volumes": vols }))
    }
}

pub(super) struct InstallPolicyBundleStep {
    pub(super) state: Arc<NodeState>,
    pub(super) bundle: SignedPolicyBundle,
    pub(super) compiled: Arc<PolicyEvaluator>,
    pub(super) verified_break_glass: Vec<VerifiedBreakGlassApproval>,
    pub(super) prev_policy_file: Option<Vec<u8>>,
    pub(super) prev_policy_eval: Arc<PolicyEvaluator>,
    pub(super) prev_policy_rev: u64,
    pub(super) prev_policy_expires_ms: u64,
    pub(super) prev_revision_floor: u64,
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
        ctx.policy_step_mutated = true;
        let next_rev =
            match persist_policy_revision_floor(&self.state.state_dir, self.bundle.revision, false)
            {
                Ok(rev) => rev,
                Err(err) => return Err(merge_rollback_err(err, self.compensate(ctx))),
            };
        if let Err(err) = swap_evaluator(
            &self.state,
            Arc::clone(&self.compiled),
            next_rev,
            self.bundle.expires_unix_ms,
        ) {
            return Err(merge_rollback_err(err, self.compensate(ctx)));
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        if !ctx.policy_step_mutated {
            return Ok(());
        }
        let path = policy_bundle_path(&self.state.state_dir);
        let mut errors = Vec::new();
        let file_res = match &self.prev_policy_file {
            Some(bytes) => atomic_write_bytes_0600(&path, bytes),
            None => remove_file_if_exists(&path),
        };
        if let Err(err) = file_res {
            errors.push(err);
        }
        if let Err(err) =
            persist_policy_revision_floor(&self.state.state_dir, self.prev_revision_floor, true)
        {
            errors.push(err);
        }
        if let Err(err) = swap_evaluator(
            &self.state,
            Arc::clone(&self.prev_policy_eval),
            self.prev_policy_rev,
            self.prev_policy_expires_ms,
        ) {
            errors.push(err);
        }
        ctx.policy_step_mutated = false;
        join_errors(errors)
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
            let mut errors = Vec::new();
            for item in applied.iter().rev() {
                if let (Some(key), Some(prev)) = (
                    item.get("key").and_then(serde_json::Value::as_str),
                    item.get("previous").and_then(serde_json::Value::as_str),
                ) && let Err(err) = write_sysctl_value(self.sysroot, key, prev)
                {
                    errors.push(err);
                }
            }
            join_errors(errors)?;
        }
        Ok(())
    }
}

/// Runs async recovery RPC calls on a dedicated short-lived `current_thread` Tokio runtime so
/// `NodeState::recover_incomplete_sagas()` never panics regardless of caller runtime context.
fn run_recovery_rpc_block<F, Fut>(f: F) -> Result<(), String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + 'static,
{
    std::thread::Builder::new()
        .name("oquenad-wal-recover".to_owned())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("build recovery tokio runtime: {e}"))?;
            rt.block_on(f())
        })
        .map_err(|e| format!("spawn recovery thread: {e}"))?
        .join()
        .map_err(|_| "recovery RPC thread panicked".to_owned())?
}

fn parse_string_vec(val: Option<&serde_json::Value>, field: &str) -> Result<Vec<String>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| format!("invalid WAL array field '{field}'"))?;
    arr.iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("non-string entry in WAL field '{field}'"))
        })
        .collect()
}

/// Recovery step restoring interfaces recorded in WAL during `NodeState::recover_incomplete_sagas`.
pub(crate) struct InterfaceRecoveryStep<'a> {
    pub backends: &'a BackendEndpoints,
}

impl SagaStep<()> for InterfaceRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "reconcile_interfaces"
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
        let Some(items) = persisted_context
            .and_then(|c| c.get("restore_interfaces"))
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(());
        };
        if items.is_empty() {
            return Ok(());
        }
        if items.len() > MAX_NODE_CONFIG_INTERFACES {
            return Err(format!(
                "WAL restore_interfaces count {} exceeds maximum {MAX_NODE_CONFIG_INTERFACES}",
                items.len()
            ));
        }
        let mut reqs = Vec::with_capacity(items.len());
        for item in items.iter().rev() {
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "WAL restore_interfaces entry missing name".to_owned())?;
            validate_iface_name(name)?;
            let vlan_id = u32::try_from(
                item.get("vlan_id")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            )
            .map_err(|_| format!("WAL vlan_id out of range for '{name}'"))?;
            if vlan_id != 0 {
                validate_vlan_id(vlan_id).map_err(|e| e.to_string())?;
            }
            let mtu = u32::try_from(
                item.get("mtu")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            )
            .map_err(|_| format!("WAL mtu out of range for '{name}'"))?;
            if mtu != 0 {
                validate_mtu(mtu).map_err(|e| e.to_string())?;
            }
            let cidr_addrs = parse_string_vec(item.get("cidr_addrs"), "cidr_addrs")?;
            if cidr_addrs.len() > MAX_NODE_CONFIG_CIDRS_PER_IFACE {
                return Err(format!("WAL cidr_addrs exceeds cap on '{name}'"));
            }
            for cidr in &cidr_addrs {
                validate_cidr(cidr)?;
            }
            let dns_servers = parse_string_vec(item.get("dns_servers"), "dns_servers")?;
            if dns_servers.len() > MAX_NODE_CONFIG_DNS_PER_IFACE {
                return Err(format!("WAL dns_servers exceeds cap on '{name}'"));
            }
            for dns in &dns_servers {
                dns.parse::<IpAddr>()
                    .map_err(|_| format!("invalid WAL DNS IP '{dns}' on '{name}'"))?;
            }
            reqs.push(ConfigureInterfaceRequest {
                name: name.to_owned(),
                mtu,
                cidr_addrs,
                vlan_id,
                dhcp_v4: item
                    .get("dhcp_v4")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                slaac_v6: item
                    .get("slaac_v6")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                dns_servers,
                static_routes: Vec::new(),
                ..Default::default()
            });
        }
        let endpoints = self.backends.clone();
        run_recovery_rpc_block(move || async move {
            let pool = BackendPool::new();
            let mut errors = Vec::new();
            for req in reqs {
                if let Err(err) =
                    dispatch_backend_op(&endpoints, &pool, BackendRpcOp::ConfigureInterface(req))
                        .await
                {
                    errors.push(err);
                }
            }
            join_errors(errors)
        })
    }
}

/// Recovery step restoring/removing WireGuard peers recorded in WAL during crash recovery.
pub(crate) struct WireGuardRecoveryStep<'a> {
    pub backends: &'a BackendEndpoints,
}

impl SagaStep<()> for WireGuardRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "reconcile_wireguard_peers"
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
        let empty = Vec::new();
        let rm_items = ctx
            .get("remove_peers")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty);
        let restore_items = ctx
            .get("restore_peers")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty);
        if rm_items.is_empty() && restore_items.is_empty() {
            return Ok(());
        }
        if rm_items.len().saturating_add(restore_items.len()) > MAX_NODE_CONFIG_WG_PEERS {
            return Err(format!(
                "WAL wireguard recovery count exceeds maximum {MAX_NODE_CONFIG_WG_PEERS}"
            ));
        }
        let mut rm_reqs = Vec::with_capacity(rm_items.len());
        for item in rm_items.iter().rev() {
            let iface = item
                .get("interface_name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "WAL remove_peers entry missing interface_name".to_owned())?;
            let pubkey = item
                .get("peer_public_key_b64")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "WAL remove_peers entry missing peer_public_key_b64".to_owned())?;
            validate_iface_name(iface)?;
            let key_bytes = decode_base64_standard(pubkey)?;
            if key_bytes.len() != 32 {
                return Err(format!("invalid WAL WG pubkey length on '{iface}'"));
            }
            rm_reqs.push(RemoveWireGuardPeerRequest {
                interface_name: iface.to_owned(),
                peer_public_key_b64: pubkey.to_owned(),
            });
        }
        let mut restore_reqs = Vec::with_capacity(restore_items.len());
        for item in restore_items.iter().rev() {
            let iface = item
                .get("interface_name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "WAL restore_peers entry missing interface_name".to_owned())?;
            let pubkey = item
                .get("peer_public_key_b64")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "WAL restore_peers entry missing peer_public_key_b64".to_owned())?;
            validate_iface_name(iface)?;
            let key_bytes = decode_base64_standard(pubkey)?;
            if key_bytes.len() != 32 {
                return Err(format!("invalid WAL WG pubkey length on '{iface}'"));
            }
            let allowed_ips = parse_string_vec(item.get("allowed_ips"), "allowed_ips")?;
            if allowed_ips.len() > MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER {
                return Err(format!("WAL allowed_ips exceeds cap on '{iface}'"));
            }
            for cidr in &allowed_ips {
                validate_cidr(cidr)?;
            }
            let endpoint = item
                .get("endpoint")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let keepalive = u32::try_from(
                item.get("persistent_keepalive_secs")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            )
            .map_err(|_| format!("WAL persistent_keepalive_secs out of range on '{iface}'"))?;
            restore_reqs.push(ConfigureWireGuardPeerRequest {
                interface_name: iface.to_owned(),
                peer_public_key_b64: pubkey.to_owned(),
                endpoint,
                allowed_ips,
                persistent_keepalive_secs: keepalive,
            });
        }
        let endpoints = self.backends.clone();
        run_recovery_rpc_block(move || async move {
            let pool = BackendPool::new();
            let mut errors = Vec::new();
            for req in rm_reqs {
                if let Err(err) =
                    dispatch_backend_op(&endpoints, &pool, BackendRpcOp::RemoveWireGuardPeer(req))
                        .await
                {
                    errors.push(err);
                }
            }
            for req in restore_reqs {
                if let Err(err) = dispatch_backend_op(
                    &endpoints,
                    &pool,
                    BackendRpcOp::ConfigureWireGuardPeer(req),
                )
                .await
                {
                    errors.push(err);
                }
            }
            join_errors(errors)
        })
    }
}

/// Recovery step deleting volumes recorded in WAL during crash recovery (treating `NotFound`
/// as idempotent success for mid-step crashes before creation completed).
pub(crate) struct VolumeRecoveryStep<'a> {
    pub backends: &'a BackendEndpoints,
}

impl SagaStep<()> for VolumeRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "reconcile_volumes"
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
        let Some(items) = persisted_context
            .and_then(|c| c.get("delete_volumes"))
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(());
        };
        if items.is_empty() {
            return Ok(());
        }
        if items.len() > MAX_NODE_CONFIG_VOLUMES {
            return Err(format!(
                "WAL delete_volumes count {} exceeds maximum {MAX_NODE_CONFIG_VOLUMES}",
                items.len()
            ));
        }
        let mut vol_ids = Vec::with_capacity(items.len());
        for item in items.iter().rev() {
            let vol_id = item
                .as_str()
                .ok_or_else(|| "non-string volume_id in WAL delete_volumes".to_owned())?;
            if vol_id.is_empty()
                || vol_id.len() > 128
                || vol_id.contains('/')
                || vol_id.contains("..")
                || vol_id.contains('\\')
            {
                return Err(format!("invalid WAL volume_id '{vol_id}'"));
            }
            vol_ids.push(vol_id.to_owned());
        }
        let endpoints = self.backends.clone();
        run_recovery_rpc_block(move || async move {
            let pool = BackendPool::new();
            let mut errors = Vec::new();
            for vol_id in vol_ids {
                let ch = match pool.channel(&endpoints.pisasud, "pisasud") {
                    Ok(c) => c,
                    Err(s) => {
                        errors.push(s.message().to_owned());
                        continue;
                    }
                };
                match tokio::time::timeout(
                    BACKEND_RPC_TIMEOUT,
                    StorageServiceClient::new(ch)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .delete_volume(DeleteVolumeRequest { volume_id: vol_id }),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(s)) if s.code() == tonic::Code::NotFound => {}
                    Ok(Err(s)) => errors.push(format!("DeleteVolume: {}", s.message())),
                    Err(_) => errors.push("pisasud DeleteVolume timed out".to_owned()),
                }
            }
            join_errors(errors)
        })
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
