// SPDX-License-Identifier: Apache-2.0
//! Declarative `NodeConfig` validation, drift calculation, backend RPC bridge, and apply/install orchestration.

use super::*;

/// Validates a declarative `NodeConfig` against schema, node identity, sysctl allowlist,
/// network interface parameters, WireGuard peer parameters, and volume specs.
pub fn validate_node_config(cfg: &NodeConfig, state: &NodeState) -> Result<(), Status> {
    if cfg.schema_version != NODE_CONFIG_SCHEMA_VERSION {
        return Err(Status::invalid_argument(format!(
            "unsupported NodeConfig schema_version {} (expected {NODE_CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        )));
    }
    if cfg.node_id != state.node_id {
        return Err(Status::invalid_argument(format!(
            "NodeConfig node_id '{}' does not match sovereign node '{}'",
            cfg.node_id, state.node_id
        )));
    }
    if cfg.trust_domain != state.trust_domain {
        return Err(Status::invalid_argument(format!(
            "NodeConfig trust_domain '{}' does not match node trust_domain '{}'",
            cfg.trust_domain, state.trust_domain
        )));
    }

    if cfg.sysctls.len() > MAX_NODE_CONFIG_SYSCTLS {
        return Err(Status::invalid_argument(format!(
            "sysctls count {} exceeds maximum {MAX_NODE_CONFIG_SYSCTLS}",
            cfg.sysctls.len()
        )));
    }
    if cfg.interfaces.len() > MAX_NODE_CONFIG_INTERFACES {
        return Err(Status::invalid_argument(format!(
            "interfaces count {} exceeds maximum {MAX_NODE_CONFIG_INTERFACES}",
            cfg.interfaces.len()
        )));
    }
    if cfg.wireguard_peers.len() > MAX_NODE_CONFIG_WG_PEERS {
        return Err(Status::invalid_argument(format!(
            "wireguard_peers count {} exceeds maximum {MAX_NODE_CONFIG_WG_PEERS}",
            cfg.wireguard_peers.len()
        )));
    }
    if cfg.volumes.len() > MAX_NODE_CONFIG_VOLUMES {
        return Err(Status::invalid_argument(format!(
            "volumes count {} exceeds maximum {MAX_NODE_CONFIG_VOLUMES}",
            cfg.volumes.len()
        )));
    }

    let mut seen_sysctls = HashSet::with_capacity(cfg.sysctls.len());
    for entry in &cfg.sysctls {
        validate_sysctl_entry(&entry.key, &entry.value).map_err(Status::invalid_argument)?;
        if !seen_sysctls.insert(entry.key.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate sysctl key '{}'",
                entry.key
            )));
        }
    }

    let mut seen_ifaces = HashSet::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        validate_iface_name(&iface.name).map_err(Status::invalid_argument)?;
        if !seen_ifaces.insert(iface.name.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate interface '{}'",
                iface.name
            )));
        }
        validate_mtu(iface.mtu).map_err(|e| Status::invalid_argument(e.to_string()))?;
        validate_vlan_id(iface.vlan_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        if iface.cidr_addrs.len() > MAX_NODE_CONFIG_CIDRS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "cidr_addrs count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_CIDRS_PER_IFACE}",
                iface.cidr_addrs.len(),
                iface.name
            )));
        }
        if iface.dns_servers.len() > MAX_NODE_CONFIG_DNS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "dns_servers count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_DNS_PER_IFACE}",
                iface.dns_servers.len(),
                iface.name
            )));
        }
        for cidr in &iface.cidr_addrs {
            validate_cidr(cidr).map_err(Status::invalid_argument)?;
        }
        for dns in &iface.dns_servers {
            dns.parse::<IpAddr>().map_err(|_| {
                Status::invalid_argument(format!(
                    "invalid DNS server IP '{dns}' on interface '{}'",
                    iface.name
                ))
            })?;
        }
    }

    let mut seen_peers = HashSet::with_capacity(cfg.wireguard_peers.len());
    for peer in &cfg.wireguard_peers {
        validate_iface_name(&peer.interface_name).map_err(Status::invalid_argument)?;
        validate_wg_pubkey_b64(&peer.peer_public_key_b64).map_err(Status::invalid_argument)?;
        if !peer.endpoint.is_empty() {
            validate_endpoint(&peer.endpoint).map_err(Status::invalid_argument)?;
        }
        if peer.allowed_ips.len() > MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER {
            return Err(Status::invalid_argument(format!(
                "allowed_ips count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER}",
                peer.allowed_ips.len(),
                peer.interface_name
            )));
        }
        for cidr in &peer.allowed_ips {
            validate_cidr(cidr).map_err(Status::invalid_argument)?;
        }
        if peer.persistent_keepalive_secs > u32::from(u16::MAX) {
            return Err(Status::invalid_argument(format!(
                "persistent_keepalive_secs {} exceeds {}",
                peer.persistent_keepalive_secs,
                u16::MAX
            )));
        }
        if !seen_peers.insert((
            peer.interface_name.as_str(),
            peer.peer_public_key_b64.as_str(),
        )) {
            return Err(Status::invalid_argument(format!(
                "duplicate WireGuard peer '{}' on '{}'",
                peer.peer_public_key_b64, peer.interface_name
            )));
        }
    }

    let mut seen_vols = HashSet::with_capacity(cfg.volumes.len());
    for vol in &cfg.volumes {
        validate_volume_id(&vol.volume_id).map_err(Status::invalid_argument)?;
        if vol.size_bytes == 0 {
            return Err(Status::invalid_argument(format!(
                "volume '{}' size_bytes must be strictly positive",
                vol.volume_id
            )));
        }
        if !seen_vols.insert(vol.volume_id.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate volume_id '{}'",
                vol.volume_id
            )));
        }
    }

    Ok(())
}

/// Computes drift between `desired` and live node state (`DiffNodeConfig`).
pub(crate) async fn diff_node_config(
    state: &NodeState,
    ext: &tonic::Extensions,
    req: DiffNodeConfigRequest,
) -> Result<DiffNodeConfigResponse, Status> {
    let desired = req
        .desired
        .ok_or_else(|| Status::invalid_argument("DiffNodeConfigRequest.desired is required"))?;
    validate_node_config(&desired, state)?;
    let (drifts, _) = compute_drifts(state, ext, &desired, Action::PisanRead).await?;
    Ok(DiffNodeConfigResponse {
        in_sync: drifts.is_empty(),
        drifts,
    })
}

pub(super) type SysctlChange = (String, String, String);

pub(super) struct DriftSnapshot {
    sysctls_to_apply: Vec<SysctlChange>,
    live_interfaces: Vec<NetworkInterface>,
    previous_persisted: Option<PersistedNodeConfig>,
    live_volumes: Vec<VolumeRecord>,
}

pub(super) async fn compute_drifts(
    state: &NodeState,
    ext: &tonic::Extensions,
    desired: &NodeConfig,
    wg_authz_action: Action,
) -> Result<(Vec<ConfigDriftItem>, DriftSnapshot), Status> {
    let mut drifts = Vec::new();

    let sysroot = state.telemetry_sysroot.clone();
    let sysctl_entries = desired.sysctls.clone();
    let (sysctl_drifts, sysctls_to_apply) =
        tokio::task::spawn_blocking(move || compute_sysctl_drifts(&sysroot, &sysctl_entries))
            .await
            .map_err(|e| Status::internal(format!("sysctl diff task failed: {e}")))?
            .map_err(Status::invalid_argument)?;
    drifts.extend(sysctl_drifts);

    let state_dir_clone = state.state_dir.clone();
    let previous_persisted =
        tokio::task::spawn_blocking(move || load_persisted_node_config(&state_dir_clone))
            .await
            .map_err(|e| Status::internal(format!("node-config load task failed: {e}")))??;

    if desired.interfaces.is_empty()
        && desired.wireguard_peers.is_empty()
        && previous_persisted
            .as_ref()
            .is_some_and(|p| !p.wireguard_peers.is_empty())
    {
        state.authorize_node(ext, wg_authz_action)?;
    }

    let live_interfaces = if !desired.interfaces.is_empty() {
        let ch = state
            .backend_pool
            .channel(&state.backends.pisand, "pisand")?;
        let resp = tokio::time::timeout(
            BACKEND_RPC_TIMEOUT,
            PisanServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .list_interfaces(ListInterfacesRequest {}),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("pisand ListInterfaces timed out"))?
        .map_err(|e| Status::new(e.code(), e.message().to_owned()))?;
        resp.into_inner().interfaces
    } else {
        Vec::new()
    };

    compute_interface_drifts(
        &desired.interfaces,
        &live_interfaces,
        previous_persisted.as_ref(),
        &mut drifts,
    );

    compute_wireguard_drifts(
        &desired.wireguard_peers,
        previous_persisted.as_ref(),
        &mut drifts,
    );

    let live_volumes = if !desired.volumes.is_empty() {
        let ch = state
            .backend_pool
            .channel(&state.backends.pisasud, "pisasud")?;
        let resp = tokio::time::timeout(
            BACKEND_RPC_TIMEOUT,
            StorageServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .list_volumes(ListVolumesRequest {}),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("pisasud ListVolumes timed out"))?
        .map_err(|e| Status::new(e.code(), e.message().to_owned()))?;
        resp.into_inner().volumes
    } else {
        Vec::new()
    };

    compute_volume_drifts(&desired.volumes, &live_volumes, &mut drifts);

    if let Some(bundle) = desired.policy_bundle.as_ref() {
        let active_rev = state.active_policy_revision.load(Ordering::SeqCst);
        if bundle.revision != active_rev {
            let action = if bundle.revision > active_rev {
                "install"
            } else {
                "reject_rollback"
            };
            drifts.push(ConfigDriftItem {
                field_path: "policy_bundle.revision".to_owned(),
                current_value: active_rev.to_string(),
                desired_value: bundle.revision.to_string(),
                action: action.to_owned(),
            });
        }
    }

    Ok((
        drifts,
        DriftSnapshot {
            sysctls_to_apply,
            live_interfaces,
            previous_persisted,
            live_volumes,
        },
    ))
}

pub(super) fn compute_sysctl_drifts(
    sysroot: &Path,
    desired: &[SysctlEntry],
) -> Result<(Vec<ConfigDriftItem>, Vec<SysctlChange>), String> {
    let mut drifts = Vec::new();
    let mut to_apply = Vec::new();
    for entry in desired {
        let current = read_sysctl_value(sysroot, &entry.key)?;
        let current_str = current.unwrap_or_else(|| "<missing>".to_owned());
        if current_str != entry.value {
            drifts.push(ConfigDriftItem {
                field_path: format!("sysctls.{}", entry.key),
                current_value: current_str.clone(),
                desired_value: entry.value.clone(),
                action: "update".to_owned(),
            });
            to_apply.push((entry.key.clone(), current_str, entry.value.clone()));
        }
    }
    Ok((drifts, to_apply))
}

pub(super) fn live_interface_lookup_name(name: &str, vlan_id: u32) -> String {
    if vlan_id != 0 {
        format!("{name}.{vlan_id}")
    } else {
        name.to_owned()
    }
}

pub(super) fn compute_interface_drifts(
    desired: &[NodeConfigInterface],
    live: &[NetworkInterface],
    previous: Option<&PersistedNodeConfig>,
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let live_map: HashMap<&str, &NetworkInterface> =
        live.iter().map(|i| (i.name.as_str(), i)).collect();
    let prev_map: HashMap<(&str, u32), &PersistedInterface> = previous
        .map(|p| {
            p.interfaces
                .iter()
                .map(|i| ((i.name.as_str(), i.vlan_id), i))
                .collect()
        })
        .unwrap_or_default();

    for iface in desired {
        let lookup_name = live_interface_lookup_name(&iface.name, iface.vlan_id);
        let Some(cur) = live_map.get(lookup_name.as_str()) else {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{}", iface.name),
                current_value: "<missing>".to_owned(),
                desired_value: format!("mtu={} vlan={}", iface.mtu, iface.vlan_id),
                action: "create".to_owned(),
            });
            continue;
        };
        if iface.mtu != 0 && cur.mtu != iface.mtu {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{lookup_name}.mtu"),
                current_value: cur.mtu.to_string(),
                desired_value: iface.mtu.to_string(),
                action: "update".to_owned(),
            });
        }
        if !iface.cidr_addrs.is_empty() {
            let cur_set: BTreeSet<&str> = cur.cidr_addrs.iter().map(String::as_str).collect();
            let des_set: BTreeSet<&str> = iface.cidr_addrs.iter().map(String::as_str).collect();
            if cur_set != des_set {
                drifts.push(ConfigDriftItem {
                    field_path: format!("interfaces.{lookup_name}.cidr_addrs"),
                    current_value: cur.cidr_addrs.join(","),
                    desired_value: iface.cidr_addrs.join(","),
                    action: "update".to_owned(),
                });
            }
        }
        let prev = prev_map.get(&(iface.name.as_str(), iface.vlan_id));
        let prev_dhcp = prev.is_some_and(|p| p.dhcp_v4);
        let prev_slaac = prev.is_some_and(|p| p.slaac_v6);
        let prev_dns: Vec<&str> = prev
            .map(|p| p.dns_servers.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let des_dns: Vec<&str> = iface.dns_servers.iter().map(String::as_str).collect();
        let dynamic_changed = if prev.is_some() {
            prev_dhcp != iface.dhcp_v4 || prev_slaac != iface.slaac_v6 || prev_dns != des_dns
        } else {
            iface.dhcp_v4 || iface.slaac_v6 || !des_dns.is_empty()
        };
        if dynamic_changed {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{lookup_name}.dynamic"),
                current_value: format!(
                    "dhcp_v4={prev_dhcp},slaac_v6={prev_slaac},dns={}",
                    prev_dns.join(",")
                ),
                desired_value: format!(
                    "dhcp_v4={},slaac_v6={},dns={}",
                    iface.dhcp_v4,
                    iface.slaac_v6,
                    des_dns.join(",")
                ),
                action: "update".to_owned(),
            });
        }
    }
}

pub(super) fn compute_wireguard_drifts(
    desired: &[NodeConfigWireGuardPeer],
    previous: Option<&PersistedNodeConfig>,
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let mut prev_map: BTreeMap<(&str, &str), &PersistedWgPeer> = BTreeMap::new();
    if let Some(prev) = previous {
        for p in &prev.wireguard_peers {
            prev_map.insert(
                (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
                p,
            );
        }
    }
    let mut des_map: BTreeMap<(&str, &str), &NodeConfigWireGuardPeer> = BTreeMap::new();
    for p in desired {
        des_map.insert(
            (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
            p,
        );
    }

    for (key, des) in &des_map {
        let field_path = format!("wireguard_peers.{}.{}", key.0, key.1);
        match prev_map.get(key) {
            None => drifts.push(ConfigDriftItem {
                field_path,
                current_value: "<absent>".to_owned(),
                desired_value: format!(
                    "endpoint={},allowed_ips={},keepalive={}",
                    des.endpoint,
                    des.allowed_ips.join(","),
                    des.persistent_keepalive_secs
                ),
                action: "add".to_owned(),
            }),
            Some(cur)
                if cur.endpoint != des.endpoint
                    || cur.allowed_ips != des.allowed_ips
                    || cur.persistent_keepalive_secs != des.persistent_keepalive_secs =>
            {
                drifts.push(ConfigDriftItem {
                    field_path,
                    current_value: format!(
                        "endpoint={},allowed_ips={},keepalive={}",
                        cur.endpoint,
                        cur.allowed_ips.join(","),
                        cur.persistent_keepalive_secs
                    ),
                    desired_value: format!(
                        "endpoint={},allowed_ips={},keepalive={}",
                        des.endpoint,
                        des.allowed_ips.join(","),
                        des.persistent_keepalive_secs
                    ),
                    action: "update".to_owned(),
                });
            }
            Some(_) => {}
        }
    }

    for (key, cur) in &prev_map {
        if !des_map.contains_key(key) {
            drifts.push(ConfigDriftItem {
                field_path: format!("wireguard_peers.{}.{}", key.0, key.1),
                current_value: format!("endpoint={}", cur.endpoint),
                desired_value: "<absent>".to_owned(),
                action: "remove".to_owned(),
            });
        }
    }
}

pub(super) fn compute_volume_drifts(
    desired: &[NodeConfigVolume],
    live: &[VolumeRecord],
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let live_map: HashMap<&str, &VolumeRecord> =
        live.iter().map(|v| (v.volume_id.as_str(), v)).collect();
    for vol in desired {
        match live_map.get(vol.volume_id.as_str()) {
            None => drifts.push(ConfigDriftItem {
                field_path: format!("volumes.{}", vol.volume_id),
                current_value: "<missing>".to_owned(),
                desired_value: vol.size_bytes.to_string(),
                action: "create".to_owned(),
            }),
            Some(cur) if cur.size_bytes != vol.size_bytes => drifts.push(ConfigDriftItem {
                field_path: format!("volumes.{}.size_bytes", vol.volume_id),
                current_value: cur.size_bytes.to_string(),
                desired_value: vol.size_bytes.to_string(),
                action: "mismatch".to_owned(),
            }),
            Some(_) => {}
        }
    }
}

pub(super) enum BackendRpcOp {
    ConfigureInterface(ConfigureInterfaceRequest),
    ConfigureWireGuardPeer(ConfigureWireGuardPeerRequest),
    RemoveWireGuardPeer(RemoveWireGuardPeerRequest),
    CreateVolume(CreateVolumeRequest),
    DeleteVolume(DeleteVolumeRequest),
}

pub(super) struct BackendBridge {
    tx: tokio::sync::mpsc::Sender<(
        BackendRpcOp,
        tokio::sync::oneshot::Sender<Result<(), String>>,
    )>,
}

impl BackendBridge {
    pub(super) fn spawn(endpoints: BackendEndpoints, pool: Arc<BackendPool>) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            BackendRpcOp,
            tokio::sync::oneshot::Sender<Result<(), String>>,
        )>(16);
        tokio::spawn(async move {
            while let Some((op, reply)) = rx.recv().await {
                let res = dispatch_backend_op(&endpoints, &pool, op).await;
                let _ = reply.send(res);
            }
        });
        Self { tx }
    }

    pub(super) fn call(&self, op: BackendRpcOp) -> Result<(), String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .blocking_send((op, reply_tx))
            .map_err(|_| "backend RPC bridge task terminated".to_owned())?;
        reply_rx
            .blocking_recv()
            .map_err(|_| "backend RPC bridge dropped response".to_owned())?
    }
}

pub(super) async fn dispatch_backend_op(
    endpoints: &BackendEndpoints,
    pool: &BackendPool,
    op: BackendRpcOp,
) -> Result<(), String> {
    match op {
        BackendRpcOp::ConfigureInterface(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .configure_interface(req),
            )
            .await
            .map_err(|_| "pisand ConfigureInterface timed out".to_owned())?
            .map_err(|s| format!("ConfigureInterface: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::ConfigureWireGuardPeer(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .configure_wire_guard_peer(req),
            )
            .await
            .map_err(|_| "pisand ConfigureWireGuardPeer timed out".to_owned())?
            .map_err(|s| format!("ConfigureWireGuardPeer: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::RemoveWireGuardPeer(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .remove_wire_guard_peer(req),
            )
            .await
            .map_err(|_| "pisand RemoveWireGuardPeer timed out".to_owned())?
            .map_err(|s| format!("RemoveWireGuardPeer: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::CreateVolume(req) => {
            let ch = pool
                .channel(&endpoints.pisasud, "pisasud")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                StorageServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .create_volume(req),
            )
            .await
            .map_err(|_| "pisasud CreateVolume timed out".to_owned())?
            .map_err(|s| format!("CreateVolume: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::DeleteVolume(req) => {
            let ch = pool
                .channel(&endpoints.pisasud, "pisasud")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                StorageServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .delete_volume(req),
            )
            .await
            .map_err(|_| "pisasud DeleteVolume timed out".to_owned())?
            .map_err(|s| format!("DeleteVolume: {}", s.message()))?;
            Ok(())
        }
    }
}

pub(crate) async fn apply_node_config(
    state: &Arc<NodeState>,
    ext: &tonic::Extensions,
    req: ApplyNodeConfigRequest,
) -> Result<ApplyNodeConfigResponse, Status> {
    let desired = req
        .desired
        .ok_or_else(|| Status::invalid_argument("ApplyNodeConfigRequest.desired is required"))?;
    validate_node_config(&desired, state)?;

    let _mutation_guard = state.config_mutation_lock.lock().await;

    // Re-evaluate Cedar authorization under config_mutation_lock to eliminate authz-before-lock TOCTOU.
    state.authorize_node(ext, Action::NodeConfigApply)?;
    if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
        state.authorize_node(ext, Action::PisanManage)?;
    }
    if !desired.volumes.is_empty() {
        state.authorize_node(ext, Action::StorageManage)?;
    }
    if desired.policy_bundle.is_some() {
        state.authorize_node(ext, Action::PolicyBundleInstall)?;
    }

    let (drifts, snapshot) = compute_drifts(state, ext, &desired, Action::PisanManage).await?;

    let compiled_policy = if let Some(bundle) = desired.policy_bundle.as_ref() {
        let (compiled, verified_bg) =
            verify_and_compile_policy_for_rpc(state, ext, bundle, req.dry_run).await?;
        Some((bundle.clone(), compiled, verified_bg))
    } else {
        None
    };

    if req.dry_run {
        return Ok(ApplyNodeConfigResponse {
            applied: false,
            saga_id: String::new(),
            drifts,
        });
    }

    // Fail fast before running saga if any requested volume already exists with a mismatched size.
    let live_vol_map: HashMap<&str, &VolumeRecord> = snapshot
        .live_volumes
        .iter()
        .map(|v| (v.volume_id.as_str(), v))
        .collect();
    for vol in &desired.volumes {
        if let Some(cur) = live_vol_map.get(vol.volume_id.as_str())
            && cur.size_bytes != vol.size_bytes
        {
            return Err(Status::failed_precondition(format!(
                "cannot resize existing volume '{}' ({} -> {} bytes)",
                vol.volume_id, cur.size_bytes, vol.size_bytes
            )));
        }
    }

    let bridge = Arc::new(BackendBridge::spawn(
        state.backends.clone(),
        Arc::clone(&state.backend_pool),
    ));

    let sysctl_step = ApplySysctlsStep {
        sysroot: state.telemetry_sysroot.clone(),
        entries: snapshot.sysctls_to_apply,
    };

    let live_iface_map: HashMap<String, NetworkInterface> = snapshot
        .live_interfaces
        .into_iter()
        .map(|i| (i.name.clone(), i))
        .collect();
    let prev_ifaces = snapshot
        .previous_persisted
        .as_ref()
        .map(|p| p.interfaces.clone())
        .unwrap_or_default();
    let iface_step = ReconcileInterfacesStep {
        bridge: Arc::clone(&bridge),
        desired: desired.interfaces.clone(),
        live_map: live_iface_map,
        prev_persisted: prev_ifaces,
    };

    let prev_wg = snapshot
        .previous_persisted
        .as_ref()
        .map(|p| p.wireguard_peers.clone())
        .unwrap_or_default();
    let wg_step = ReconcileWireGuardPeersStep {
        bridge: Arc::clone(&bridge),
        desired: desired.wireguard_peers.clone(),
        previous: prev_wg,
    };

    let missing_volumes: Vec<NodeConfigVolume> = desired
        .volumes
        .iter()
        .filter(|v| !live_vol_map.contains_key(v.volume_id.as_str()))
        .cloned()
        .collect();
    let vol_step = ReconcileVolumesStep {
        bridge: Arc::clone(&bridge),
        to_create: missing_volumes,
    };

    let active_rev_snapshot = state.active_policy_revision.load(Ordering::SeqCst);
    let state_clone = Arc::clone(state);
    let state_dir_clone = state.state_dir.clone();
    let (policy_step, persist_step) = tokio::task::spawn_blocking(move || {
        let policy_step = if let Some((bundle, compiled, verified_bg)) = compiled_policy {
            Some(
                InstallPolicyBundleStep::prepare(
                    Arc::clone(&state_clone),
                    bundle,
                    compiled,
                    verified_bg,
                )
                .map_err(Status::internal)?,
            )
        } else {
            None
        };
        let persist_step = PersistNodeConfigStep::prepare(
            state_dir_clone,
            PersistedNodeConfig::from_proto(&desired, active_rev_snapshot),
        )
        .map_err(Status::internal)?;
        Ok::<_, Status>((policy_step, persist_step))
    })
    .await
    .map_err(|e| Status::internal(format!("saga preparation task failed: {e}")))??;

    let outcome = state
        .saga_runner
        .execute_blocking(move |runner| {
            let mut steps: Vec<&dyn SagaStep<ApplySagaCtx>> =
                vec![&sysctl_step, &iface_step, &wg_step, &vol_step];
            if let Some(ref p_step) = policy_step {
                steps.push(p_step);
            }
            steps.push(&persist_step);
            let mut ctx = ApplySagaCtx::default();
            runner.execute("apply_node_config", &steps, &mut ctx)
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "apply_node_config saga execution error");
            Status::internal(format!("apply_node_config failed: {err}"))
        })?;

    if let Some(cause) = outcome.failure_cause {
        return Err(Status::failed_precondition(cause));
    }

    Ok(ApplyNodeConfigResponse {
        applied: true,
        saga_id: outcome.saga_id.to_string(),
        drifts,
    })
}

/// Executes `InstallPolicyBundle` via `tecus` saga `install_policy_bundle`.
pub(crate) async fn install_policy_bundle(
    state: &Arc<NodeState>,
    ext: &tonic::Extensions,
    req: InstallPolicyBundleRequest,
) -> Result<InstallPolicyBundleResponse, Status> {
    let bundle = req
        .bundle
        .ok_or_else(|| Status::invalid_argument("InstallPolicyBundleRequest.bundle is required"))?;

    let _mutation_guard = state.config_mutation_lock.lock().await;

    // Re-evaluate Cedar authorization under config_mutation_lock to eliminate authz-before-lock TOCTOU.
    state.authorize_node(ext, Action::PolicyBundleInstall)?;

    let (compiled, verified_bg) =
        verify_and_compile_policy_for_rpc(state, ext, &bundle, req.dry_run).await?;

    if req.dry_run {
        return Ok(InstallPolicyBundleResponse {
            installed: false,
            active_revision: state.active_policy_revision.load(Ordering::SeqCst),
            saga_id: String::new(),
        });
    }

    let state_clone = Arc::clone(state);
    let bundle_clone = bundle.clone();
    let step = tokio::task::spawn_blocking(move || {
        InstallPolicyBundleStep::prepare(state_clone, bundle_clone, compiled, verified_bg)
            .map_err(Status::internal)
    })
    .await
    .map_err(|e| Status::internal(format!("policy saga preparation failed: {e}")))??;

    let outcome = state
        .saga_runner
        .execute_blocking(move |runner| {
            let mut ctx = ApplySagaCtx::default();
            runner.execute("install_policy_bundle", &[&step], &mut ctx)
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "install_policy_bundle saga failed");
            Status::internal(format!("install_policy_bundle failed: {err}"))
        })?;

    if let Some(cause) = outcome.failure_cause {
        return Err(Status::failed_precondition(cause));
    }

    Ok(InstallPolicyBundleResponse {
        installed: true,
        active_revision: state.active_policy_revision.load(Ordering::SeqCst),
        saga_id: outcome.saga_id.to_string(),
    })
}
