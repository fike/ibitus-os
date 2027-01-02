// SPDX-License-Identifier: Apache-2.0
//! gRPC `PisanService` implementation managing interfaces, VLANs, routes, DHCPv4, SLAAC, DNS,
//! and live WireGuard `NETLINK_GENERIC` mesh programming.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::{SystemRandom, generate};
use ibitus_cotis_rt::PeerAuthPolicy;
use ibitus_cotis_rt::PeerCredentials;
use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow, unlinkat_in_dir};
use quatiara::v0::pisan_service_server::PisanService;
use quatiara::v0::{
    BondMode as ProtoBondMode, BondXmitHashPolicy as ProtoBondHashPolicy,
    ConfigureInterfaceRequest, ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest,
    ConfigureWireGuardPeerResponse, GetDatapathStatsRequest, GetDatapathStatsResponse,
    GetMeshStatusRequest, GetMeshStatusResponse, LinkKind as ProtoLinkKind, ListInterfacesRequest,
    ListInterfacesResponse, NetworkInterface, RemoveWireGuardPeerRequest,
    RemoveWireGuardPeerResponse,
};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat, renameat};
use serde::{Deserialize, Serialize};
use tonic::{Request, Response, Status};

use crate::cni::CniRuntimePaths;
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
    ensure_private_pisan_dir, load_or_generate_wg_private_key, resolve_wg_endpoint_async,
};

const MAX_STATE_JSON_BYTES: usize = 1024 * 1024;
const MAX_CIDRS_PER_IFACE: usize = 32;
const MAX_STATIC_ROUTES_PER_IFACE: usize = 64;
const MAX_DNS_PER_IFACE: usize = 16;
const MAX_WG_ALLOWED_IPS_PER_PEER: usize = 64;
const MAX_WG_PEERS: usize = 256;
const MAX_WG_INTERFACES: usize = 32;
const MAX_CONCURRENT_WG_DNS_LOOKUPS: usize = 8;
const WG_DNS_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Managed CNI and kubelet runtime path policy (`#21`).
    pub cni_paths: CniRuntimePaths,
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
    /// Per-RPC peer authorization policy for read-only RPCs.
    read_policy: PeerAuthPolicy,
    /// Per-RPC peer authorization policy for mutating RPCs.
    mutate_policy: PeerAuthPolicy,
    /// Bounded concurrency guard for async WireGuard endpoint DNS resolution.
    wg_dns_semaphore: Arc<tokio::sync::Semaphore>,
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
        let slaac_manager = Arc::new(SlaacManager::new(&state_dir)?);
        let cni_paths = CniRuntimePaths::from_state_dir(&state_dir);
        let default_policy = PeerAuthPolicy::allow_current_uid();
        Ok(Self {
            state_dir,
            sys_net_root: PathBuf::from("/sys/class/net"),
            proc_net_dev: PathBuf::from("/proc/net/dev"),
            bpf_root: PathBuf::from("/sys/fs/bpf"),
            cni_paths,
            asoium_uds: PathBuf::from("/run/ibitus/asoium.sock"),
            netlink,
            wg_driver: Arc::new(LinuxWireGuardDriver),
            dhcp_transport: Arc::new(UdpDhcpTransport::default()),
            slaac_transport: Arc::new(Icmpv6SlaacTransport),
            dns: Arc::new(DnsManager::new(DEFAULT_RESOLV_CONF_PATH)),
            dhcp_manager,
            slaac_manager,
            dhcp_initial_timeout: DEFAULT_DHCP_INITIAL_TIMEOUT,
            slaac_initial_timeout: DEFAULT_SLAAC_INITIAL_TIMEOUT,
            lock: Mutex::new(()),
            config_lock: tokio::sync::Mutex::new(()),
            wg_ifaces: Mutex::new(HashMap::new()),
            read_policy: default_policy.clone(),
            mutate_policy: default_policy,
            wg_dns_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_WG_DNS_LOOKUPS)),
        })
    }

    /// Configures per-RPC `SO_PEERCRED` policies for read-only and mutating RPCs.
    #[must_use]
    pub fn with_peer_policies(
        mut self,
        read_policy: PeerAuthPolicy,
        mutate_policy: PeerAuthPolicy,
    ) -> Self {
        self.read_policy = read_policy;
        self.mutate_policy = mutate_policy;
        self
    }

    /// Returns `true` when either per-RPC peer policy requires verified cgroup lookup.
    #[must_use]
    pub fn requires_peer_cgroup_lookup(&self) -> bool {
        self.read_policy.requires_cgroup() || self.mutate_policy.requires_cgroup()
    }

    fn authorize_peer<T>(
        &self,
        request: &Request<T>,
        policy: &PeerAuthPolicy,
    ) -> Result<(), Status> {
        let creds = request
            .extensions()
            .get::<PeerCredentials>()
            .ok_or_else(|| Status::unauthenticated("missing verified UDS peer credentials"))?;
        if !policy.authorize(creds) {
            return Err(Status::permission_denied(format!(
                "UDS peer uid={} cgroup={:?} denied by pisand policy",
                creds.uid, creds.cgroup_path
            )));
        }
        Ok(())
    }

    /// Overrides the target `resolv.conf` path (primarily for unit/integration tests).
    pub fn set_resolv_conf_path(&self, path: impl Into<PathBuf>) {
        self.dns.set_resolv_conf_path(path);
    }

    /// Resumes background DHCPv4 renewal loops for leases persisted in `dhcp-leases.json`.
    pub async fn resume_persisted_dhcp_leases(&self) -> Result<usize, String> {
        self.dhcp_manager
            .resume_persisted_leases(
                &self.sys_net_root,
                &self.dhcp_transport,
                &self.netlink,
                &self.dns,
                self.dhcp_initial_timeout,
            )
            .await
            .map_err(|e| e.to_string())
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
        let parent = match p.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let file_name = p
            .components()
            .next_back()
            .and_then(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .ok_or_else(|| Status::internal("invalid wireguard state path"))?;
        let dir_fd = match open_dir_nofollow(parent) {
            Ok(fd) => fd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(Status::internal(err.to_string())),
        };
        let fd = match openat(
            &dir_fd,
            file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
            Err(err) => {
                return Err(Status::internal(
                    std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
                ));
            }
        };
        let st = fstat(&fd).map_err(|e| {
            Status::internal(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(Status::internal("wireguard.json is not a regular file"));
        }
        let max_u64 = u64::try_from(MAX_STATE_JSON_BYTES).unwrap_or(u64::MAX);
        if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
            return Err(Status::internal(format!(
                "wireguard.json exceeds {MAX_STATE_JSON_BYTES} bytes"
            )));
        }
        let mut raw = Vec::new();
        File::from(fd)
            .take(max_u64.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| Status::internal(e.to_string()))?;
        if raw.len() > MAX_STATE_JSON_BYTES {
            return Err(Status::internal(format!(
                "wireguard.json exceeds {MAX_STATE_JSON_BYTES} bytes"
            )));
        }
        serde_json::from_slice(&raw).map_err(|e| Status::internal(e.to_string()))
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
        let file_name = p
            .components()
            .next_back()
            .and_then(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .ok_or_else(|| Status::internal("invalid wireguard state path"))?;
        ensure_private_pisan_dir(parent).map_err(Status::internal)?;
        let dir_fd = open_dir_nofollow(parent).map_err(|e| Status::internal(e.to_string()))?;
        let rand_suffix = random_hex8()?;
        let tmp_name = format!(
            ".{}.{}.{rand_suffix}.tmp",
            file_name.to_string_lossy(),
            std::process::id()
        );
        let mode = Mode::from_raw_mode(0o600);
        let fd = openat(
            &dir_fd,
            tmp_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|e| {
            Status::internal(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        if let Err(err) = fchmod(&fd, mode) {
            drop(fd);
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(Status::internal(
                std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
            ));
        }
        let mut file = File::from(fd);
        if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(Status::internal(err.to_string()));
        }
        drop(file);
        if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, file_name) {
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(Status::internal(
                std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
            ));
        }
        fsync_dir(dir_fd.as_fd()).map_err(|e| Status::internal(e.to_string()))?;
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
        if let Ok(mut cache) = self.wg_ifaces.lock()
            && (cache.contains_key(iface_name) || cache.len() < MAX_WG_INTERFACES)
        {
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
        request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        self.state
            .authorize_peer(&request, &self.state.read_policy)?;
        let st = Arc::clone(&self.state);
        let interfaces = run_blocking(move || st.current_interfaces()).await?;
        Ok(Response::new(ListInterfacesResponse { interfaces }))
    }

    async fn configure_interface(
        &self,
        request: Request<ConfigureInterfaceRequest>,
    ) -> Result<Response<ConfigureInterfaceResponse>, Status> {
        self.state
            .authorize_peer(&request, &self.state.mutate_policy)?;
        let req = request.into_inner();
        validate_iface_name(&req.name).map_err(map_val_err)?;
        validate_mtu(req.mtu).map_err(map_val_err)?;
        if req.cidr_addrs.len() > MAX_CIDRS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "too many CIDR addresses ({} > {MAX_CIDRS_PER_IFACE})",
                req.cidr_addrs.len()
            )));
        }
        if req.static_routes.len() > MAX_STATIC_ROUTES_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "too many static routes ({} > {MAX_STATIC_ROUTES_PER_IFACE})",
                req.static_routes.len()
            )));
        }
        if req.dns_servers.len() > MAX_DNS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "too many DNS servers ({} > {MAX_DNS_PER_IFACE})",
                req.dns_servers.len()
            )));
        }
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

        if let Some(dc_spec) = build_datacenter_link_spec(&req, &parsed_cidrs)? {
            let st_dc = Arc::clone(&self.state);
            let _cfg_guard = self.state.config_lock.lock().await;
            let dc_name = dc_spec.name.clone();
            let dc_mtu = dc_spec.mtu;
            let dc_up = dc_spec.admin_up;
            let dc_cidrs = req.cidr_addrs.clone();
            let applied = run_blocking(move || {
                let (link, created) =
                    crate::datacenter::apply_datacenter_link_with_created(&st_dc, &dc_spec)
                        .map_err(Status::invalid_argument)?;
                if !parsed_routes.is_empty()
                    && let Err(e) = st_dc
                        .netlink
                        .apply_static_routes(link.ifindex, &parsed_routes)
                {
                    if created {
                        let _ = st_dc.netlink.delete_link(link.ifindex);
                    }
                    return Err(Status::internal(e.to_string()));
                }
                if let Err(e) = st_dc.dns.set_static(&dc_name, &parsed_dns) {
                    if created {
                        let _ = st_dc.netlink.delete_link(link.ifindex);
                    }
                    return Err(Status::internal(e.to_string()));
                }
                let current = st_dc.current_interfaces()?;
                if let Some(found) = current.into_iter().find(|i| i.name == link.name) {
                    return Ok(found);
                }
                let addrs = st_dc
                    .netlink
                    .dump_addrs()
                    .map_err(|e| Status::internal(e.to_string()))?;
                Ok(NetworkInterface {
                    name: link.name,
                    ifindex: link.ifindex,
                    up: dc_up,
                    mtu: st_dc.netlink.reported_mtu(link.ifindex).unwrap_or(dc_mtu),
                    cidr_addrs: addrs.get(&link.ifindex).cloned().unwrap_or(dc_cidrs),
                })
            })
            .await?;
            return Ok(Response::new(ConfigureInterfaceResponse {
                interface: Some(applied),
            }));
        }

        let master_iface = if req.master_interface.trim().is_empty() {
            None
        } else {
            validate_iface_name(&req.master_interface).map_err(map_val_err)?;
            Some(req.master_interface.clone())
        };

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

                let (target_name, target_ifindex, existing, vlan_created) =
                    if let Some(vlan_name) = vlan_iface_name {
                        let existing_vlan = current.iter().find(|i| i.name == vlan_name).cloned();
                        let created = existing_vlan.is_none();
                        let vlan_ifindex = st
                            .netlink
                            .create_vlan_link(parent.ifindex, vlan_id, &vlan_name)
                            .map_err(|e| Status::internal(e.to_string()))?;
                        (vlan_name, vlan_ifindex, existing_vlan, created)
                    } else {
                        (
                            parent.name.clone(),
                            parent.ifindex,
                            Some(parent.clone()),
                            false,
                        )
                    };

                let cleanup_vlan = |created: bool| {
                    if vlan_id != 0 && created {
                        let _ = st.netlink.delete_link(target_ifindex);
                    }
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
                    cleanup_vlan(vlan_created);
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

                if let Err(e) =
                    st.netlink
                        .apply_interface(target_ifindex, req_mtu, set_up, &cidrs_for_nl)
                {
                    cleanup_vlan(vlan_created);
                    return Err(Status::internal(e.to_string()));
                }

                if let Some(ref master_name) = master_iface {
                    let Some(master_ifindex) = current
                        .iter()
                        .find(|i| i.name == *master_name)
                        .map(|i| i.ifindex)
                        .or_else(|| {
                            st.netlink
                                .get_link_info(master_name)
                                .ok()
                                .flatten()
                                .map(|(idx, _)| idx)
                        })
                    else {
                        cleanup_vlan(vlan_created);
                        return Err(Status::not_found(format!(
                            "master interface '{master_name}' not found"
                        )));
                    };
                    if let Err(e) = st
                        .netlink
                        .enslave_link(target_ifindex, master_ifindex, false)
                    {
                        cleanup_vlan(vlan_created);
                        return Err(Status::internal(e.to_string()));
                    }
                }

                if !routes_for_nl.is_empty()
                    && let Err(e) = st
                        .netlink
                        .apply_static_routes(target_ifindex, &routes_for_nl)
                {
                    cleanup_vlan(vlan_created);
                    return Err(Status::internal(e.to_string()));
                }

                if let Err(e) = st.dns.set_static(&target_name, &parsed_dns) {
                    cleanup_vlan(vlan_created);
                    return Err(Status::internal(e.to_string()));
                }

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
        self.state
            .authorize_peer(&request, &self.state.mutate_policy)?;
        let req = request.into_inner();
        validate_iface_name(&req.interface_name).map_err(map_val_err)?;
        let peer_pubkey = validate_wg_pubkey(&req.peer_public_key_b64).map_err(map_val_err)?;
        if !req.endpoint.is_empty() {
            validate_endpoint(&req.endpoint).map_err(map_val_err)?;
        }
        if req.allowed_ips.len() > MAX_WG_ALLOWED_IPS_PER_PEER {
            return Err(Status::invalid_argument(format!(
                "too many WireGuard allowed_ips ({} > {MAX_WG_ALLOWED_IPS_PER_PEER})",
                req.allowed_ips.len()
            )));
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

        let _dns_permit = self
            .state
            .wg_dns_semaphore
            .acquire()
            .await
            .map_err(|_| Status::resource_exhausted("WireGuard DNS limiter closed"))?;
        let endpoint_addr = resolve_wg_endpoint_async(&req.endpoint, WG_DNS_TIMEOUT)
            .await
            .map_err(Status::invalid_argument)?;
        drop(_dns_permit);

        let st = Arc::clone(&self.state);
        run_blocking(move || {
            let _guard = st
                .lock
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;

            // Fail closed if targeting an existing non-WireGuard interface (e.g. eth0).
            st.ensure_not_non_wg_interface(&req.interface_name)?;

            let mut peers = st.load_peers()?;
            let is_existing_peer = peers.iter().any(|p| {
                p.interface_name == req.interface_name
                    && p.peer_public_key_b64 == req.peer_public_key_b64
            });
            if !is_existing_peer && peers.len() >= MAX_WG_PEERS {
                return Err(Status::resource_exhausted(format!(
                    "maximum WireGuard peer limit ({MAX_WG_PEERS}) reached"
                )));
            }

            let ifindex = match st.resolve_existing_wg_ifindex(&req.interface_name)? {
                Some(idx) => idx,
                None => {
                    if let Ok(cache) = st.wg_ifaces.lock()
                        && !cache.contains_key(&req.interface_name)
                        && cache.len() >= MAX_WG_INTERFACES
                    {
                        return Err(Status::resource_exhausted(format!(
                            "maximum WireGuard interface limit ({MAX_WG_INTERFACES}) reached"
                        )));
                    }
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
            st.cache_wg_iface(&req.interface_name, ifindex);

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
        self.state
            .authorize_peer(&request, &self.state.mutate_policy)?;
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
        request: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        self.state
            .authorize_peer(&request, &self.state.read_policy)?;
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
                asoium_l4_mtls_active: fs::symlink_metadata(&st.asoium_uds)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_socket()),
                raicus_sockmap_loaded: probe_raicus_bpf_loaded(&st.bpf_root),
                active_peers,
            })
        })
        .await?;
        Ok(Response::new(status))
    }

    async fn get_datapath_stats(
        &self,
        request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        self.state
            .authorize_peer(&request, &self.state.read_policy)?;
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

fn random_hex8() -> Result<String, Status> {
    let rng = SystemRandom::new();
    let bytes = generate::<[u8; 8]>(&rng).map_err(|_| Status::internal("CSPRNG failure"))?;
    let mut out = String::with_capacity(16);
    for b in bytes.expose() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn map_val_err(err: NetworkValidationError) -> Status {
    Status::invalid_argument(err.to_string())
}

const MAX_SLAVE_INTERFACES: usize = 32;

fn build_datacenter_link_spec(
    req: &ConfigureInterfaceRequest,
    parsed_cidrs: &[(IpAddr, u8)],
) -> Result<Option<crate::datacenter::DatacenterLinkSpec>, Status> {
    use crate::datacenter::{
        BondConfig, BondMode, BondXmitHashPolicy, BridgeConfig, DatacenterLinkKind,
        DatacenterLinkSpec, VrfConfig,
    };

    if req.slave_interfaces.len() > MAX_SLAVE_INTERFACES {
        return Err(Status::invalid_argument(format!(
            "too many slave_interfaces ({} > {MAX_SLAVE_INTERFACES})",
            req.slave_interfaces.len()
        )));
    }
    for slave in &req.slave_interfaces {
        validate_iface_name(slave).map_err(map_val_err)?;
    }
    let master = if req.master_interface.trim().is_empty() {
        None
    } else {
        validate_iface_name(&req.master_interface).map_err(map_val_err)?;
        Some(req.master_interface.clone())
    };

    let link_kind = ProtoLinkKind::try_from(req.link_kind)
        .map_err(|_| Status::invalid_argument(format!("invalid link_kind {}", req.link_kind)))?;
    let has_dc_cfg = req.bond.is_some() || req.bridge.is_some() || req.vrf.is_some();
    let kind = match link_kind {
        ProtoLinkKind::Bond => {
            if req.bridge.is_some() || req.vrf.is_some() {
                return Err(Status::invalid_argument(
                    "bond link_kind cannot include bridge or vrf config",
                ));
            }
            let b = req.bond.as_ref().ok_or_else(|| {
                Status::invalid_argument("bond link_kind requires bond configuration")
            })?;
            let mode = match ProtoBondMode::try_from(b.mode) {
                Ok(ProtoBondMode::ActiveBackup) => BondMode::ActiveBackup,
                Ok(ProtoBondMode::BalanceXor) => BondMode::BalanceXor,
                Ok(ProtoBondMode::Ieee8023ad) | Ok(ProtoBondMode::Unspecified) => {
                    BondMode::Ieee8023ad
                }
                Err(_) => return Err(Status::invalid_argument("invalid bond mode")),
            };
            let xmit_hash_policy = match ProtoBondHashPolicy::try_from(b.xmit_hash_policy) {
                Ok(ProtoBondHashPolicy::Layer2) => BondXmitHashPolicy::Layer2,
                Ok(ProtoBondHashPolicy::Layer23) => BondXmitHashPolicy::Layer23,
                Ok(ProtoBondHashPolicy::Layer34) | Ok(ProtoBondHashPolicy::Unspecified) => {
                    BondXmitHashPolicy::Layer34
                }
                Err(_) => {
                    return Err(Status::invalid_argument("invalid bond xmit_hash_policy"));
                }
            };
            DatacenterLinkKind::Bond(BondConfig {
                mode,
                miimon_ms: if b.miimon_ms == 0 { 100 } else { b.miimon_ms },
                xmit_hash_policy,
                lacp_rate_fast: b.lacp_rate_fast,
                min_links: b.min_links,
            })
        }
        ProtoLinkKind::Bridge => {
            if req.bond.is_some() || req.vrf.is_some() {
                return Err(Status::invalid_argument(
                    "bridge link_kind cannot include bond or vrf config",
                ));
            }
            let br = req.bridge.as_ref();
            DatacenterLinkKind::Bridge(BridgeConfig {
                stp_enabled: br.is_some_and(|c| c.stp_enabled),
                vlan_filtering: br.is_none_or(|c| c.vlan_filtering),
            })
        }
        ProtoLinkKind::Vrf => {
            if req.bond.is_some() || req.bridge.is_some() {
                return Err(Status::invalid_argument(
                    "vrf link_kind cannot include bond or bridge config",
                ));
            }
            let v = req.vrf.as_ref().ok_or_else(|| {
                Status::invalid_argument("vrf link_kind requires vrf configuration")
            })?;
            DatacenterLinkKind::Vrf(VrfConfig {
                table_id: v.table_id,
            })
        }
        ProtoLinkKind::Unspecified | ProtoLinkKind::Physical | ProtoLinkKind::Vlan => {
            if has_dc_cfg {
                return Err(Status::invalid_argument(
                    "bond/bridge/vrf config requires matching link_kind",
                ));
            }
            return Ok(None);
        }
    };

    if req.vlan_id != 0 {
        return Err(Status::invalid_argument(
            "vlan_id cannot be combined directly with bond/bridge/vrf creation",
        ));
    }
    Ok(Some(DatacenterLinkSpec {
        name: req.name.clone(),
        mtu: req.mtu,
        admin_up: true,
        kind,
        slaves: req.slave_interfaces.clone(),
        master,
        cidrs: parsed_cidrs.to_vec(),
    }))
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
        let current_creds = PeerCredentials {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            pid: Some(std::process::id() as i32),
            cgroup_path: None,
        };
        let with_creds = |mut req: Request<_>| {
            req.extensions_mut().insert(current_creds.clone());
            req
        };
        state.cache_wg_iface("wgdead", 777);
        nl.override_non_wg.store(true, Ordering::SeqCst);
        let mesh = svc
            .get_mesh_status(with_creds(Request::new(GetMeshStatusRequest {})))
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
        let c1 = current_creds.clone();
        let c2 = current_creds;
        let r1 = tokio::spawn(async move {
            let mut req = Request::new(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1420,
                cidr_addrs: vec!["10.50.0.1/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["1.1.1.1".to_owned()],
                static_routes: vec![],
                ..Default::default()
            });
            req.extensions_mut().insert(c1);
            s1.configure_interface(req).await
        });
        let r2 = tokio::spawn(async move {
            let mut req = Request::new(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1400,
                cidr_addrs: vec!["10.50.0.2/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["9.9.9.9".to_owned()],
                static_routes: vec![],
                ..Default::default()
            });
            req.extensions_mut().insert(c2);
            s2.configure_interface(req).await
        });
        assert!(r1.await.unwrap().is_ok());
        assert!(r2.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn enforces_read_vs_mutate_peercred_caps_socket_check_and_safe_wireguard_json() {
        let dir = tempdir().unwrap();
        let sys_net = dir.path().join("sys_net");
        let eth0 = sys_net.join("eth0");
        fs::create_dir_all(&eth0).unwrap();
        fs::write(eth0.join("ifindex"), "2\n").unwrap();
        fs::write(eth0.join("mtu"), "1500\n").unwrap();
        fs::write(eth0.join("operstate"), "up\n").unwrap();
        fs::write(eth0.join("flags"), "0x1003\n").unwrap();

        let uid = rustix::process::geteuid().as_raw();
        let read_only_uid = uid.saturating_add(1);
        let nl = Arc::new(RecordingNetlinkDriver::default());
        let mut state = PisanState::new(dir.path(), nl).unwrap().with_peer_policies(
            PeerAuthPolicy::allow_uids(vec![uid, read_only_uid]),
            PeerAuthPolicy::allow_uids(vec![uid]),
        );
        state.sys_net_root = sys_net;
        state.bpf_root = dir.path().join("bpf");
        let regular_asoium = dir.path().join("asoium-regular");
        fs::write(&regular_asoium, b"not-a-socket").unwrap();
        state.asoium_uds = regular_asoium.clone();
        state.set_resolv_conf_path(dir.path().join("resolv.conf"));
        let state = Arc::new(state);
        let svc = PisandServiceImpl::new(Arc::clone(&state));

        // Missing PeerCredentials fails closed with UNAUTHENTICATED.
        assert_eq!(
            svc.list_interfaces(Request::new(ListInterfacesRequest {}))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        // Read-only peer can read but cannot mutate.
        let mut read_req = Request::new(GetMeshStatusRequest {});
        read_req.extensions_mut().insert(PeerCredentials {
            uid: read_only_uid,
            gid: 0,
            pid: Some(123),
            cgroup_path: None,
        });
        let mesh = svc.get_mesh_status(read_req).await.unwrap().into_inner();
        assert!(
            !mesh.asoium_l4_mtls_active,
            "regular file must not report asoium UDS active"
        );

        let mut deny_mutate = Request::new(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            ..Default::default()
        });
        deny_mutate.extensions_mut().insert(PeerCredentials {
            uid: read_only_uid,
            gid: 0,
            pid: Some(123),
            cgroup_path: None,
        });
        assert_eq!(
            svc.configure_interface(deny_mutate)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        // Cardinality cap rejects excessive CIDRs.
        let mut too_many = Request::new(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: (1..=33).map(|i| format!("10.0.0.{i}/32")).collect(),
            ..Default::default()
        });
        too_many.extensions_mut().insert(PeerCredentials {
            uid,
            gid: 0,
            pid: Some(123),
            cgroup_path: None,
        });
        assert_eq!(
            svc.configure_interface(too_many).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Symlinked wireguard.json must be rejected cleanly by load_peers.
        let wg_json = state.peers_path();
        let victim = dir.path().join("victim.json");
        fs::write(&victim, b"[]").unwrap();
        std::os::unix::fs::symlink(&victim, &wg_json).unwrap();
        assert!(state.load_peers().is_err());

        // Oversized wireguard.json must be rejected cleanly by load_peers.
        fs::remove_file(&wg_json).unwrap();
        fs::write(&wg_json, vec![b' '; MAX_STATE_JSON_BYTES + 1]).unwrap();
        assert!(state.load_peers().is_err());
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod service_extra_tests;
