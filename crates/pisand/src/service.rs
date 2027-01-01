// SPDX-License-Identifier: Apache-2.0
//! gRPC `PisanService` implementation managing interfaces, VLANs, routes, DHCPv4, SLAAC, DNS,
//! and live WireGuard `NETLINK_GENERIC` mesh programming.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quatiara::v0::pisan_service_server::PisanService;
use quatiara::v0::{
    ConfigureInterfaceRequest, ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest,
    ConfigureWireGuardPeerResponse, GetDatapathStatsRequest, GetDatapathStatsResponse,
    GetMeshStatusRequest, GetMeshStatusResponse, ListInterfacesRequest, ListInterfacesResponse,
    NetworkInterface, RemoveWireGuardPeerRequest, RemoveWireGuardPeerResponse,
};
use rustix::fs::{Mode, OFlags, fchmod, open};
use serde::{Deserialize, Serialize};
use tonic::{Request, Response, Status};
use ulid::Ulid;

use crate::dhcp::{
    DEFAULT_DHCP_INITIAL_TIMEOUT, DhcpManager, DhcpStartConfig, DhcpTransport, UdpDhcpTransport,
    read_interface_mac,
};
use crate::dns::{DEFAULT_RESOLV_CONF_PATH, DnsManager, parse_dns_servers};
use crate::netlink::NetlinkDriver;
use crate::slaac::{
    DEFAULT_SLAAC_INITIAL_TIMEOUT, Icmpv6SlaacTransport, SlaacManager, SlaacStartConfig,
    SlaacTransport,
};
use crate::sysfs::{
    NetworkValidationError, is_wireguard_interface, parse_cidr, probe_raicus_bpf_loaded,
    read_dropped_packets, read_interfaces_from_sysfs, validate_endpoint, validate_iface_name,
    validate_mtu, validate_wg_pubkey,
};
use crate::wg_netlink::{
    LinuxWireGuardDriver, WireGuardAllowedIp, WireGuardDriver, WireGuardPeerConfig,
    ensure_private_pisan_dir, load_or_generate_wg_private_key, resolve_wg_endpoint,
};

/// Persisted WireGuard peer configuration saved by `pisand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWireGuardPeer {
    /// Target WireGuard interface (e.g. `wg0`).
    pub interface_name: String,
    /// Peer Base64 Curve25519 public key.
    pub peer_public_key_b64: String,
    /// Peer remote UDP `host:port` endpoint.
    pub endpoint: String,
    /// Routed CIDR ranges permitted for this peer.
    pub allowed_ips: Vec<String>,
    /// Persistent keepalive interval in seconds (`0..=65535`).
    pub persistent_keepalive_secs: u32,
}

/// Shared networking state owned by `pisand`.
pub struct PisanState {
    /// State root (e.g. `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// `/sys/class/net` path (overridable in unit tests).
    pub sys_net_root: PathBuf,
    /// `/proc/net/dev` path (overridable in unit tests).
    pub proc_net_dev: PathBuf,
    /// `/sys/fs/bpf` path (overridable in unit tests).
    pub bpf_root: PathBuf,
    /// Path to `asoium` runtime socket if running.
    pub asoium_uds: PathBuf,
    /// Netlink route driver (live Linux socket or test mock).
    pub netlink: Arc<dyn NetlinkDriver>,
    /// WireGuard Generic Netlink driver (live Linux `NETLINK_GENERIC` or test mock).
    pub wg_driver: Arc<dyn WireGuardDriver>,
    /// DHCPv4 transport (UDP or test mock).
    pub dhcp_transport: Arc<dyn DhcpTransport>,
    /// IPv6 SLAAC ICMPv6 transport (raw ICMPv6 or test mock).
    pub slaac_transport: Arc<dyn SlaacTransport>,
    /// Per-interface DNS resolver manager & atomic `resolv.conf` writer.
    pub dns: Arc<DnsManager>,
    /// Background DHCPv4 lease/renewal task manager.
    pub dhcp_manager: Arc<DhcpManager>,
    /// Background IPv6 SLAAC RS/RA task manager.
    pub slaac_manager: Arc<SlaacManager>,
    /// Bounded initial DHCPv4 discovery timeout.
    pub dhcp_initial_timeout: Duration,
    /// Bounded initial SLAAC RS/RA timeout.
    pub slaac_initial_timeout: Duration,
    /// Synchronized persistence lock for `/var/lib/ibitus/pisan/` and netlink mutations.
    pub lock: Mutex<()>,
    /// Async serializer across `configure_interface` RPCs (including DHCP/SLAAC lifecycle).
    config_lock: tokio::sync::Mutex<()>,
    /// Dynamically created/discovered WireGuard `(iface_name -> ifindex)` cache.
    wg_ifaces: Mutex<HashMap<String, u32>>,
}

impl PisanState {
    /// Creates `PisanState` rooted at `state_dir`, loading `/sys/class/net`, `NETLINK_ROUTE`,
    /// `NETLINK_GENERIC`, DHCPv4, SLAAC, and DNS defaults.
    pub fn new(
        state_dir: impl Into<PathBuf>,
        netlink: Arc<dyn NetlinkDriver>,
    ) -> Result<Self, String> {
        let state_dir = state_dir.into();
        ensure_private_pisan_dir(&state_dir.join("pisan"))?;
        let dhcp_manager = Arc::new(DhcpManager::new(&state_dir));
        Ok(Self {
            state_dir,
            sys_net_root: PathBuf::from("/sys/class/net"),
            proc_net_dev: PathBuf::from("/proc/net/dev"),
            bpf_root: PathBuf::from("/sys/fs/bpf"),
            asoium_uds: PathBuf::from("/run/ibitus/asoium.sock"),
            netlink,
            wg_driver: Arc::new(LinuxWireGuardDriver),
            dhcp_transport: Arc::new(UdpDhcpTransport::default()),
            slaac_transport: Arc::new(Icmpv6SlaacTransport),
            dns: Arc::new(DnsManager::new(DEFAULT_RESOLV_CONF_PATH)),
            dhcp_manager,
            slaac_manager: Arc::new(SlaacManager::default()),
            dhcp_initial_timeout: DEFAULT_DHCP_INITIAL_TIMEOUT,
            slaac_initial_timeout: DEFAULT_SLAAC_INITIAL_TIMEOUT,
            lock: Mutex::new(()),
            config_lock: tokio::sync::Mutex::new(()),
            wg_ifaces: Mutex::new(HashMap::new()),
        })
    }

    /// Overrides the target `resolv.conf` path (primarily for unit/integration tests).
    pub fn set_resolv_conf_path(&self, path: impl Into<PathBuf>) {
        self.dns.set_resolv_conf_path(path);
    }

    /// Aborts any active DHCPv4 and SLAAC background loops owned by this state.
    pub async fn shutdown_background_tasks(&self) {
        self.dhcp_manager.shutdown_all().await;
        self.slaac_manager.shutdown_all().await;
    }

    fn peers_path(&self) -> PathBuf {
        self.state_dir.join("pisan/wireguard.json")
    }

    fn load_peers(&self) -> Result<Vec<StoredWireGuardPeer>, Status> {
        let p = self.peers_path();
        if !p.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&p).map_err(|e| Status::internal(e.to_string()))?;
        serde_json::from_str(&raw).map_err(|e| Status::internal(e.to_string()))
    }

    fn save_peers(&self, peers: &[StoredWireGuardPeer]) -> Result<(), Status> {
        let mut encoded =
            serde_json::to_vec_pretty(peers).map_err(|e| Status::internal(e.to_string()))?;
        encoded.push(b'\n');
        let p = self.peers_path();
        let parent = match p.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let tmp = {
            let mut raw = p.as_os_str().to_os_string();
            raw.push(format!(".{}.{}.tmp", std::process::id(), Ulid::generate()));
            PathBuf::from(raw)
        };
        let mode = Mode::from_raw_mode(0o600);
        let fd = open(
            &tmp,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|e| {
            Status::internal(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        if let Err(err) = fchmod(&fd, mode) {
            drop(fd);
            let _ = fs::remove_file(&tmp);
            return Err(Status::internal(
                std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
            ));
        }
        let mut file = File::from(fd);
        if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(Status::internal(err.to_string()));
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp, &p) {
            let _ = fs::remove_file(&tmp);
            return Err(Status::internal(err.to_string()));
        }
        let dir_fd = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            Status::internal(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        File::from(dir_fd)
            .sync_all()
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(())
    }

    fn current_interfaces(&self) -> Result<Vec<NetworkInterface>, Status> {
        let addrs = self
            .netlink
            .dump_addrs()
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut interfaces = read_interfaces_from_sysfs(&self.sys_net_root, &addrs);
        for iface in &mut interfaces {
            if let Some(mtu) = self.netlink.reported_mtu(iface.ifindex) {
                iface.mtu = mtu;
            }
        }
        Ok(interfaces)
    }

    fn ensure_not_non_wg_interface(&self, iface_name: &str) -> Result<(), Status> {
        let sys_dir = self.sys_net_root.join(iface_name);
        if sys_dir.exists() && !is_wireguard_interface(&self.sys_net_root, iface_name) {
            return Err(Status::failed_precondition(format!(
                "interface '{iface_name}' exists and is not a WireGuard device"
            )));
        }
        if let Some((_, Some(kind))) = self
            .netlink
            .get_link_info(iface_name)
            .map_err(|e| Status::internal(e.to_string()))?
            && kind != "wireguard"
        {
            return Err(Status::failed_precondition(format!(
                "interface '{iface_name}' has link kind '{kind}', expected 'wireguard'"
            )));
        }
        Ok(())
    }

    fn evict_wg_iface(&self, iface_name: &str) {
        if let Ok(mut cache) = self.wg_ifaces.lock() {
            cache.remove(iface_name);
        }
    }

    fn cache_wg_iface(&self, iface_name: &str, ifindex: u32) {
        if let Ok(mut cache) = self.wg_ifaces.lock() {
            cache.insert(iface_name.to_owned(), ifindex);
        }
    }

    fn resolve_existing_wg_ifindex(&self, iface_name: &str) -> Result<Option<u32>, Status> {
        let current = self.current_interfaces()?;
        if let Some(existing) = current.into_iter().find(|i| i.name == iface_name) {
            if !is_wireguard_interface(&self.sys_net_root, iface_name) {
                self.evict_wg_iface(iface_name);
                return Err(Status::failed_precondition(format!(
                    "interface '{iface_name}' exists and is not a WireGuard device"
                )));
            }
            self.cache_wg_iface(iface_name, existing.ifindex);
            return Ok(Some(existing.ifindex));
        }
        if let Some((idx, kind)) = self
            .netlink
            .get_link_info(iface_name)
            .map_err(|e| Status::internal(e.to_string()))?
        {
            if kind.as_deref() != Some("wireguard") {
                self.evict_wg_iface(iface_name);
                return Err(Status::failed_precondition(format!(
                    "interface '{iface_name}' is not a WireGuard device"
                )));
            }
            self.cache_wg_iface(iface_name, idx);
            return Ok(Some(idx));
        }
        let cached = self
            .wg_ifaces
            .lock()
            .ok()
            .and_then(|g| g.get(iface_name).copied());
        if let Some(cached_idx) = cached {
            if self.wg_driver.get_device(cached_idx).is_ok() {
                return Ok(Some(cached_idx));
            }
            self.evict_wg_iface(iface_name);
        }
        Ok(None)
    }
}

/// `PisanService` gRPC server handler.
#[derive(Clone)]
pub struct PisandServiceImpl {
    state: Arc<PisanState>,
}

impl PisandServiceImpl {
    /// Creates a `PisandServiceImpl` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<PisanState>) -> Self {
        Self { state }
    }
}

async fn run_blocking<F, R>(f: F) -> Result<R, Status>
where
    F: FnOnce() -> Result<R, Status> + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Status::internal(format!("pisand worker join error: {e}")))?
}

fn validate_static_routes(
    routes: &[quatiara::v0::StaticRoute],
) -> Result<Vec<(IpAddr, u8, IpAddr, u32)>, Status> {
    let mut out = Vec::with_capacity(routes.len());
    for route in routes {
        let (dst_ip, dst_prefix) = parse_cidr(&route.destination_cidr).map_err(map_val_err)?;
        if route.gateway.is_empty()
            || route.gateway != route.gateway.trim()
            || route
                .gateway
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Status::invalid_argument(format!(
                "invalid route gateway '{}'",
                route.gateway
            )));
        }
        let gw: IpAddr = route.gateway.parse().map_err(|_| {
            Status::invalid_argument(format!("invalid route gateway '{}'", route.gateway))
        })?;
        if gw.is_unspecified() || gw.is_multicast() {
            return Err(Status::invalid_argument(format!(
                "route gateway '{}' cannot be unspecified or multicast",
                route.gateway
            )));
        }
        let same_family = matches!(
            (dst_ip, gw),
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
        );
        if !same_family {
            return Err(Status::invalid_argument(format!(
                "route destination '{}' and gateway '{}' IP families must match",
                route.destination_cidr, route.gateway
            )));
        }
        out.push((dst_ip, dst_prefix, gw, route.metric));
    }
    Ok(out)
}

#[tonic::async_trait]
impl PisanService for PisandServiceImpl {
    async fn list_interfaces(
        &self,
        _request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        let st = Arc::clone(&self.state);
        let interfaces = run_blocking(move || st.current_interfaces()).await?;
        Ok(Response::new(ListInterfacesResponse { interfaces }))
    }

    async fn configure_interface(
        &self,
        request: Request<ConfigureInterfaceRequest>,
    ) -> Result<Response<ConfigureInterfaceResponse>, Status> {
        let req = request.into_inner();
        validate_iface_name(&req.name).map_err(map_val_err)?;
        validate_mtu(req.mtu).map_err(map_val_err)?;
        if req.vlan_id > 4094 {
            return Err(Status::invalid_argument(format!(
                "invalid VLAN ID {} (must be 0 or 1..=4094)",
                req.vlan_id
            )));
        }
        let vlan_id = u16::try_from(req.vlan_id)
            .map_err(|_| Status::invalid_argument("VLAN ID exceeds u16"))?;

        let mut parsed_cidrs = Vec::with_capacity(req.cidr_addrs.len());
        for c in &req.cidr_addrs {
            parsed_cidrs.push(parse_cidr(c).map_err(map_val_err)?);
        }
        let parsed_routes = validate_static_routes(&req.static_routes)?;
        let parsed_dns = parse_dns_servers(&req.dns_servers)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let vlan_iface_name = if vlan_id != 0 {
            let candidate = format!("{}.{vlan_id}", req.name);
            validate_iface_name(&candidate).map_err(|_| {
                Status::invalid_argument(format!(
                    "VLAN interface name '{candidate}' exceeds Linux 15-character IFNAMSIZ limit"
                ))
            })?;
            Some(candidate)
        } else {
            None
        };

        let _cfg_guard = self.state.config_lock.lock().await;
        let st = Arc::clone(&self.state);
        let cidrs_for_nl = parsed_cidrs.clone();
        let routes_for_nl = parsed_routes.clone();
        let req_name = req.name.clone();
        let req_mtu = req.mtu;
        let req_slaac_v6 = req.slaac_v6;
        let req_dhcp_v4 = req.dhcp_v4;

        let (target_name, target_ifindex, target_mac, base_up, existing_cidrs) =
            run_blocking(move || {
                let _guard = st
                    .lock
                    .lock()
                    .map_err(|e| Status::internal(e.to_string()))?;
                let current = st.current_interfaces()?;
                let parent = current
                    .iter()
                    .find(|i| i.name == req_name)
                    .cloned()
                    .ok_or_else(|| {
                        Status::not_found(format!("network interface '{req_name}' not found"))
                    })?;

                let (target_name, target_ifindex, existing) =
                    if let Some(vlan_name) = vlan_iface_name {
                        let existing_vlan = current.iter().find(|i| i.name == vlan_name).cloned();
                        let vlan_ifindex = st
                            .netlink
                            .create_vlan_link(parent.ifindex, vlan_id, &vlan_name)
                            .map_err(|e| Status::internal(e.to_string()))?;
                        (vlan_name, vlan_ifindex, existing_vlan)
                    } else {
                        (parent.name.clone(), parent.ifindex, Some(parent.clone()))
                    };

                let existing_cidrs = existing
                    .as_ref()
                    .map(|i| i.cidr_addrs.clone())
                    .unwrap_or_default();
                let has_ipv6 = req_slaac_v6
                    || cidrs_for_nl
                        .iter()
                        .any(|(ip, _)| matches!(ip, IpAddr::V6(_)))
                    || routes_for_nl
                        .iter()
                        .any(|(ip, _, _, _)| matches!(ip, IpAddr::V6(_)))
                    || existing_cidrs
                        .iter()
                        .any(|c| parse_cidr(c).is_ok_and(|(ip, _)| matches!(ip, IpAddr::V6(_))));
                if req_mtu != 0 && req_mtu < 1280 && has_ipv6 {
                    return Err(Status::invalid_argument(
                        "IPv6 requires MTU >= 1280 (RFC 8200)",
                    ));
                }

                let existing_up = existing.as_ref().is_some_and(|i| i.up);
                let set_up = if existing_up
                    || vlan_id != 0
                    || !cidrs_for_nl.is_empty()
                    || req_dhcp_v4
                    || req_slaac_v6
                {
                    Some(true)
                } else {
                    None
                };

                st.netlink
                    .apply_interface(target_ifindex, req_mtu, set_up, &cidrs_for_nl)
                    .map_err(|e| Status::internal(e.to_string()))?;

                if !routes_for_nl.is_empty() {
                    st.netlink
                        .apply_static_routes(target_ifindex, &routes_for_nl)
                        .map_err(|e| Status::internal(e.to_string()))?;
                }

                st.dns
                    .set_static(&target_name, &parsed_dns)
                    .map_err(|e| Status::internal(e.to_string()))?;

                let mac = read_interface_mac(&st.sys_net_root, &target_name);
                Ok((
                    target_name,
                    target_ifindex,
                    mac,
                    set_up.unwrap_or(existing_up),
                    existing_cidrs,
                ))
            })
            .await?;

        // Reconcile DHCPv4 (cancelling prior task if reconfigured or disabled).
        if req_dhcp_v4 {
            self.state
                .dhcp_manager
                .start_or_reconfigure(DhcpStartConfig {
                    iface: target_name.clone(),
                    ifindex: target_ifindex,
                    mac: target_mac,
                    initial_timeout: self.state.dhcp_initial_timeout,
                    transport: Arc::clone(&self.state.dhcp_transport),
                    netlink: Arc::clone(&self.state.netlink),
                    dns: Arc::clone(&self.state.dns),
                })
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
        } else {
            self.state
                .dhcp_manager
                .stop_interface(&target_name, &self.state.dns)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
        }

        // Reconcile IPv6 SLAAC (cancelling prior task if reconfigured or disabled).
        if req_slaac_v6 {
            self.state
                .slaac_manager
                .start_or_reconfigure(SlaacStartConfig {
                    iface: target_name.clone(),
                    ifindex: target_ifindex,
                    mac: target_mac,
                    initial_timeout: self.state.slaac_initial_timeout,
                    transport: Arc::clone(&self.state.slaac_transport),
                    netlink: Arc::clone(&self.state.netlink),
                    dns: Arc::clone(&self.state.dns),
                })
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
        } else {
            self.state
                .slaac_manager
                .stop_interface(&target_name, &self.state.dns)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
        }

        let st = Arc::clone(&self.state);
        let updated = run_blocking(move || {
            let current = st.current_interfaces()?;
            if let Some(found) = current.into_iter().find(|i| i.name == target_name) {
                return Ok(found);
            }
            // Synthesize VLAN view when running under a mock netlink driver without sysfs VLAN dirs.
            let addrs = st
                .netlink
                .dump_addrs()
                .map_err(|e| Status::internal(e.to_string()))?;
            let cidr_addrs = addrs
                .get(&target_ifindex)
                .cloned()
                .unwrap_or(existing_cidrs);
            let mtu = st.netlink.reported_mtu(target_ifindex).unwrap_or(req_mtu);
            Ok(NetworkInterface {
                name: target_name,
                ifindex: target_ifindex,
                up: base_up,
                mtu,
                cidr_addrs,
            })
        })
        .await?;

        Ok(Response::new(ConfigureInterfaceResponse {
            interface: Some(updated),
        }))
    }

    async fn configure_wire_guard_peer(
        &self,
        request: Request<ConfigureWireGuardPeerRequest>,
    ) -> Result<Response<ConfigureWireGuardPeerResponse>, Status> {
        let req = request.into_inner();
        validate_iface_name(&req.interface_name).map_err(map_val_err)?;
        let peer_pubkey = validate_wg_pubkey(&req.peer_public_key_b64).map_err(map_val_err)?;
        if !req.endpoint.is_empty() {
            validate_endpoint(&req.endpoint).map_err(map_val_err)?;
        }
        let mut allowed_ips = Vec::with_capacity(req.allowed_ips.len());
        for cidr in &req.allowed_ips {
            let (ip, prefix) = parse_cidr(cidr).map_err(map_val_err)?;
            allowed_ips.push(WireGuardAllowedIp { ip, cidr: prefix });
        }
        let keepalive = u16::try_from(req.persistent_keepalive_secs).map_err(|_| {
            Status::invalid_argument(format!(
                "persistent_keepalive_secs {} exceeds maximum {}",
                req.persistent_keepalive_secs,
                u16::MAX
            ))
        })?;

        let st = Arc::clone(&self.state);
        run_blocking(move || {
            let endpoint_addr =
                resolve_wg_endpoint(&req.endpoint).map_err(Status::invalid_argument)?;

            let _guard = st
                .lock
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;

            // Fail closed if targeting an existing non-WireGuard interface (e.g. eth0).
            st.ensure_not_non_wg_interface(&req.interface_name)?;

            let ifindex = match st.resolve_existing_wg_ifindex(&req.interface_name)? {
                Some(idx) => idx,
                None => {
                    let idx = st
                        .netlink
                        .create_wireguard_link(&req.interface_name)
                        .map_err(|e| Status::internal(e.to_string()))?;
                    st.netlink
                        .apply_interface(idx, 0, Some(true), &[])
                        .map_err(|e| Status::internal(e.to_string()))?;
                    idx
                }
            };
            if let Ok(mut cache) = st.wg_ifaces.lock() {
                cache.insert(req.interface_name.clone(), ifindex);
            }

            let priv_key = load_or_generate_wg_private_key(&st.state_dir, &req.interface_name)
                .map_err(Status::internal)?;
            st.wg_driver
                .ensure_device(&req.interface_name, ifindex, None, &priv_key)
                .map_err(|e| Status::internal(e.to_string()))?;

            let peer_cfg = WireGuardPeerConfig {
                public_key: peer_pubkey,
                endpoint: endpoint_addr,
                allowed_ips,
                persistent_keepalive_secs: keepalive,
            };
            st.wg_driver
                .set_peer(ifindex, &peer_cfg)
                .map_err(|e| Status::internal(e.to_string()))?;

            let mut peers = st.load_peers()?;
            let next = StoredWireGuardPeer {
                interface_name: req.interface_name,
                peer_public_key_b64: req.peer_public_key_b64,
                endpoint: req.endpoint,
                allowed_ips: req.allowed_ips,
                persistent_keepalive_secs: req.persistent_keepalive_secs,
            };
            if let Some(existing) = peers.iter_mut().find(|p| {
                p.interface_name == next.interface_name
                    && p.peer_public_key_b64 == next.peer_public_key_b64
            }) {
                *existing = next;
            } else {
                peers.push(next);
            }
            st.save_peers(&peers)?;
            Ok(())
        })
        .await?;

        Ok(Response::new(ConfigureWireGuardPeerResponse {
            configured: true,
        }))
    }

    async fn remove_wire_guard_peer(
        &self,
        request: Request<RemoveWireGuardPeerRequest>,
    ) -> Result<Response<RemoveWireGuardPeerResponse>, Status> {
        let req = request.into_inner();
        validate_iface_name(&req.interface_name).map_err(map_val_err)?;
        let peer_pubkey = validate_wg_pubkey(&req.peer_public_key_b64).map_err(map_val_err)?;

        let st = Arc::clone(&self.state);
        let removed = run_blocking(move || {
            let _guard = st
                .lock
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;

            st.ensure_not_non_wg_interface(&req.interface_name)?;

            let mut removed_from_kernel = false;
            if let Some(ifindex) = st.resolve_existing_wg_ifindex(&req.interface_name)? {
                let dev = st
                    .wg_driver
                    .get_device(ifindex)
                    .map_err(|e| Status::internal(e.to_string()))?;
                if dev.peers.iter().any(|p| p.public_key == peer_pubkey) {
                    removed_from_kernel = true;
                }
                st.wg_driver
                    .remove_peer(ifindex, &peer_pubkey)
                    .map_err(|e| Status::internal(e.to_string()))?;
            }

            let mut peers = st.load_peers()?;
            let before = peers.len();
            peers.retain(|p| {
                !(p.interface_name == req.interface_name
                    && p.peer_public_key_b64 == req.peer_public_key_b64)
            });
            let removed_from_store = peers.len() < before;
            if removed_from_store {
                st.save_peers(&peers)?;
            }
            Ok(removed_from_kernel || removed_from_store)
        })
        .await?;

        Ok(Response::new(RemoveWireGuardPeerResponse { removed }))
    }

    async fn get_mesh_status(
        &self,
        _request: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        let st = Arc::clone(&self.state);
        let status = run_blocking(move || {
            let ifaces = st.current_interfaces()?;
            let mut active_wg: BTreeMap<String, u32> = BTreeMap::new();
            let mut known_sysfs_names = std::collections::HashSet::new();
            for iface in &ifaces {
                known_sysfs_names.insert(iface.name.clone());
                if iface.up && is_wireguard_interface(&st.sys_net_root, &iface.name) {
                    active_wg.insert(iface.name.clone(), iface.ifindex);
                }
            }
            let cached_entries: Vec<(String, u32)> = st
                .wg_ifaces
                .lock()
                .map(|cache| {
                    cache
                        .iter()
                        .filter(|(name, _)| !known_sysfs_names.contains(*name))
                        .map(|(name, idx)| (name.clone(), *idx))
                        .collect()
                })
                .unwrap_or_default();

            let mut active_peers = 0u32;
            for ifindex in active_wg.values() {
                let info = st
                    .wg_driver
                    .get_device(*ifindex)
                    .map_err(|e| Status::internal(e.to_string()))?;
                let count = u32::try_from(info.peers.len()).unwrap_or(u32::MAX);
                active_peers = active_peers.saturating_add(count);
            }

            let mut cache_wg_live = false;
            for (name, cached_idx) in cached_entries {
                let resolved_idx = match st
                    .netlink
                    .get_link_info(&name)
                    .map_err(|e| Status::internal(e.to_string()))?
                {
                    Some((live_idx, Some(ref kind))) if kind == "wireguard" => {
                        st.cache_wg_iface(&name, live_idx);
                        live_idx
                    }
                    Some((_, _)) => {
                        st.evict_wg_iface(&name);
                        continue;
                    }
                    None => cached_idx,
                };
                match st.wg_driver.get_device(resolved_idx) {
                    Ok(info) => {
                        cache_wg_live = true;
                        let count = u32::try_from(info.peers.len()).unwrap_or(u32::MAX);
                        active_peers = active_peers.saturating_add(count);
                    }
                    Err(_) => {
                        st.evict_wg_iface(&name);
                    }
                }
            }

            Ok(GetMeshStatusResponse {
                wireguard_active: !active_wg.is_empty() || cache_wg_live,
                asoium_l4_mtls_active: Path::new(&st.asoium_uds).exists(),
                raicus_sockmap_loaded: probe_raicus_bpf_loaded(&st.bpf_root),
                active_peers,
            })
        })
        .await?;
        Ok(Response::new(status))
    }

    async fn get_datapath_stats(
        &self,
        _request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        let proc_net_dev = self.state.proc_net_dev.clone();
        let dropped_packets = run_blocking(move || Ok(read_dropped_packets(&proc_net_dev))).await?;
        Ok(Response::new(GetDatapathStatsResponse {
            sockmap_bypassed_packets: 0,
            asoium_mtls_connections: 0,
            lsm_denied_connects: 0,
            dropped_packets,
        }))
    }
}

fn map_val_err(err: NetworkValidationError) -> Status {
    Status::invalid_argument(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::RecordingNetlinkDriver;
    use crate::wg_netlink::{MockWireGuardDriver, WireGuardDeviceInfo};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::tempdir;

    struct FailingGetDeviceWg {
        fail_ifindex: u32,
        inner: MockWireGuardDriver,
    }

    impl WireGuardDriver for FailingGetDeviceWg {
        fn ensure_device(
            &self,
            iface: &str,
            ifindex: u32,
            listen_port: Option<u16>,
            private_key: &[u8; 32],
        ) -> Result<(), crate::netlink::NetlinkError> {
            self.inner
                .ensure_device(iface, ifindex, listen_port, private_key)
        }

        fn set_peer(
            &self,
            ifindex: u32,
            peer: &WireGuardPeerConfig,
        ) -> Result<(), crate::netlink::NetlinkError> {
            self.inner.set_peer(ifindex, peer)
        }

        fn remove_peer(
            &self,
            ifindex: u32,
            peer_pubkey: &[u8; 32],
        ) -> Result<(), crate::netlink::NetlinkError> {
            self.inner.remove_peer(ifindex, peer_pubkey)
        }

        fn get_device(
            &self,
            ifindex: u32,
        ) -> Result<WireGuardDeviceInfo, crate::netlink::NetlinkError> {
            if ifindex == self.fail_ifindex {
                return Err(crate::netlink::NetlinkError::KernelErrno(-19));
            }
            self.inner.get_device(ifindex)
        }
    }

    struct NonWgLinkNetlink {
        inner: RecordingNetlinkDriver,
        override_non_wg: AtomicBool,
    }

    impl NetlinkDriver for NonWgLinkNetlink {
        fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, crate::netlink::NetlinkError> {
            self.inner.dump_addrs()
        }

        fn apply_interface(
            &self,
            ifindex: u32,
            mtu: u32,
            admin_up: Option<bool>,
            cidrs: &[(IpAddr, u8)],
        ) -> Result<(), crate::netlink::NetlinkError> {
            self.inner.apply_interface(ifindex, mtu, admin_up, cidrs)
        }

        fn create_vlan_link(
            &self,
            parent_ifindex: u32,
            vlan_id: u16,
            vlan_iface_name: &str,
        ) -> Result<u32, crate::netlink::NetlinkError> {
            self.inner
                .create_vlan_link(parent_ifindex, vlan_id, vlan_iface_name)
        }

        fn apply_static_routes(
            &self,
            ifindex: u32,
            routes: &[(IpAddr, u8, IpAddr, u32)],
        ) -> Result<(), crate::netlink::NetlinkError> {
            self.inner.apply_static_routes(ifindex, routes)
        }

        fn create_wireguard_link(
            &self,
            iface_name: &str,
        ) -> Result<u32, crate::netlink::NetlinkError> {
            self.inner.create_wireguard_link(iface_name)
        }

        fn get_link_info(
            &self,
            iface_name: &str,
        ) -> Result<Option<(u32, Option<String>)>, crate::netlink::NetlinkError> {
            if self.override_non_wg.load(Ordering::SeqCst) && iface_name == "wgstale" {
                return Ok(Some((999, Some("veth".to_owned()))));
            }
            self.inner.get_link_info(iface_name)
        }
    }

    #[tokio::test]
    async fn evicts_stale_wg_cache_entries_and_serializes_configure_interface() {
        let dir = tempdir().unwrap();
        let sys_net = dir.path().join("sys_net");
        let eth0 = sys_net.join("eth0");
        fs::create_dir_all(&eth0).unwrap();
        fs::write(eth0.join("ifindex"), "2\n").unwrap();
        fs::write(eth0.join("mtu"), "1500\n").unwrap();
        fs::write(eth0.join("operstate"), "up\n").unwrap();
        fs::write(eth0.join("flags"), "0x1003\n").unwrap();

        let nl = Arc::new(NonWgLinkNetlink {
            inner: RecordingNetlinkDriver::default(),
            override_non_wg: AtomicBool::new(false),
        });
        let wg = Arc::new(FailingGetDeviceWg {
            fail_ifindex: 777,
            inner: MockWireGuardDriver::default(),
        });

        let mut state = PisanState::new(dir.path(), nl.clone()).unwrap();
        state.sys_net_root = sys_net;
        state.bpf_root = dir.path().join("bpf");
        state.wg_driver = wg;
        state.set_resolv_conf_path(dir.path().join("resolv.conf"));
        state.cache_wg_iface("wgdead", 777);
        state.cache_wg_iface("wgstale", 888);

        let state = Arc::new(state);
        let svc = PisandServiceImpl::new(Arc::clone(&state));

        // Disappeared WG device (get_device fails) is evicted by resolve_existing_wg_ifindex.
        assert_eq!(state.resolve_existing_wg_ifindex("wgdead").unwrap(), None);
        assert!(!state.wg_ifaces.lock().unwrap().contains_key("wgdead"));

        // Re-seed disappeared WG device and verify get_mesh_status evicts both dead and non-WG entries.
        state.cache_wg_iface("wgdead", 777);
        nl.override_non_wg.store(true, Ordering::SeqCst);
        let mesh = svc
            .get_mesh_status(Request::new(GetMeshStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(!mesh.wireguard_active);
        assert_eq!(mesh.active_peers, 0);
        assert!(!state.wg_ifaces.lock().unwrap().contains_key("wgdead"));
        assert!(!state.wg_ifaces.lock().unwrap().contains_key("wgstale"));

        // Concurrent configure_interface calls complete cleanly under config_lock + state.lock.
        let s1 = svc.clone();
        let s2 = svc.clone();
        let r1 = tokio::spawn(async move {
            s1.configure_interface(Request::new(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1420,
                cidr_addrs: vec!["10.50.0.1/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["1.1.1.1".to_owned()],
                static_routes: vec![],
            }))
            .await
        });
        let r2 = tokio::spawn(async move {
            s2.configure_interface(Request::new(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1400,
                cidr_addrs: vec!["10.50.0.2/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["9.9.9.9".to_owned()],
                static_routes: vec![],
            }))
            .await
        });
        assert!(r1.await.unwrap().is_ok());
        assert!(r2.await.unwrap().is_ok());
    }
}
