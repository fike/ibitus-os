// SPDX-License-Identifier: Apache-2.0
//! gRPC `PisanService` implementation managing interfaces, WireGuard peer config, and stats.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use quatiara::v0::pisan_service_server::PisanService;
use quatiara::v0::{
    ConfigureInterfaceRequest, ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest,
    ConfigureWireGuardPeerResponse, GetDatapathStatsRequest, GetDatapathStatsResponse,
    GetMeshStatusRequest, GetMeshStatusResponse, ListInterfacesRequest, ListInterfacesResponse,
};
use serde::{Deserialize, Serialize};
use tonic::{Request, Response, Status};

use crate::netlink::NetlinkDriver;
use crate::sysfs::{
    NetworkValidationError, is_wireguard_interface, parse_cidr, probe_raicus_bpf_loaded,
    read_dropped_packets, read_interfaces_from_sysfs, validate_endpoint, validate_iface_name,
    validate_mtu, validate_wg_pubkey,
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
    /// Persistent keepalive interval in seconds.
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
    /// Netlink driver (live Linux socket or test mock).
    pub netlink: Arc<dyn NetlinkDriver>,
    /// Synchronized persistence lock for `/var/lib/ibitus/pisan/`.
    pub lock: Mutex<()>,
}

impl PisanState {
    /// Creates `PisanState` rooted at `state_dir`, loading `/sys/class/net` and `NETLINK_ROUTE`.
    pub fn new(
        state_dir: impl Into<PathBuf>,
        netlink: Arc<dyn NetlinkDriver>,
    ) -> Result<Self, String> {
        let state_dir = state_dir.into();
        fs::create_dir_all(state_dir.join("pisan")).map_err(|e| e.to_string())?;
        Ok(Self {
            state_dir,
            sys_net_root: PathBuf::from("/sys/class/net"),
            proc_net_dev: PathBuf::from("/proc/net/dev"),
            bpf_root: PathBuf::from("/sys/fs/bpf"),
            asoium_uds: PathBuf::from("/run/ibitus/asoium.sock"),
            netlink,
            lock: Mutex::new(()),
        })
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
        let encoded =
            serde_json::to_vec_pretty(peers).map_err(|e| Status::internal(e.to_string()))?;
        let p = self.peers_path();
        let tmp = p.with_extension("json.tmp");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| Status::internal(e.to_string()))?;
            file.write_all(&encoded)
                .map_err(|e| Status::internal(e.to_string()))?;
            file.sync_all()
                .map_err(|e| Status::internal(e.to_string()))?;
        }
        fs::rename(&tmp, &p).map_err(|e| Status::internal(e.to_string()))?;
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = fs::File::open(parent).map_err(|e| Status::internal(e.to_string()))?;
            dir.sync_all()
                .map_err(|e| Status::internal(e.to_string()))?;
        }
        Ok(())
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

    fn current_interfaces(&self) -> Result<Vec<quatiara::v0::NetworkInterface>, Status> {
        let addrs = self
            .state
            .netlink
            .dump_addrs()
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut interfaces = read_interfaces_from_sysfs(&self.state.sys_net_root, &addrs);
        for iface in &mut interfaces {
            if let Some(mtu) = self.state.netlink.reported_mtu(iface.ifindex) {
                iface.mtu = mtu;
            }
        }
        Ok(interfaces)
    }
}

#[tonic::async_trait]
impl PisanService for PisandServiceImpl {
    async fn list_interfaces(
        &self,
        _request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        Ok(Response::new(ListInterfacesResponse {
            interfaces: self.current_interfaces()?,
        }))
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
        if req.vlan_id != 0 {
            return Err(Status::unimplemented(
                "VLAN sub-interface creation is not yet supported by NETLINK_ROUTE driver",
            ));
        }

        let mut parsed_cidrs = Vec::with_capacity(req.cidr_addrs.len());
        for c in &req.cidr_addrs {
            parsed_cidrs.push(parse_cidr(c).map_err(map_val_err)?);
        }

        let current = self.current_interfaces()?;
        let target = current
            .into_iter()
            .find(|i| i.name == req.name)
            .ok_or_else(|| {
                Status::not_found(format!("network interface '{}' not found", req.name))
            })?;

        let admin_up = target.up || !parsed_cidrs.is_empty();
        self.state
            .netlink
            .apply_interface(target.ifindex, req.mtu, admin_up, &parsed_cidrs)
            .map_err(|e| Status::internal(e.to_string()))?;

        let updated = self
            .current_interfaces()?
            .into_iter()
            .find(|i| i.name == req.name)
            .unwrap_or(target);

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
        let _ = validate_wg_pubkey(&req.peer_public_key_b64).map_err(map_val_err)?;
        if !req.endpoint.is_empty() {
            validate_endpoint(&req.endpoint).map_err(map_val_err)?;
        }
        for cidr in &req.allowed_ips {
            let _ = parse_cidr(cidr).map_err(map_val_err)?;
        }

        let iface_name = req.interface_name.clone();
        let _guard = self
            .state
            .lock
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut peers = self.state.load_peers()?;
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
        self.state.save_peers(&peers)?;

        let kernel_wg_present = self.state.sys_net_root.join(&iface_name).is_dir()
            && is_wireguard_interface(&self.state.sys_net_root, &iface_name);

        Ok(Response::new(ConfigureWireGuardPeerResponse {
            configured: kernel_wg_present,
        }))
    }

    async fn get_mesh_status(
        &self,
        _request: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        let peers = {
            let _guard = self
                .state
                .lock
                .lock()
                .map_err(|e| Status::internal(e.to_string()))?;
            self.state.load_peers()?
        };
        let ifaces = self.current_interfaces()?;
        let active_wg_ifaces: HashSet<&str> = ifaces
            .iter()
            .filter(|i| i.up && is_wireguard_interface(&self.state.sys_net_root, &i.name))
            .map(|i| i.name.as_str())
            .collect();
        let active_peers = peers
            .iter()
            .filter(|p| active_wg_ifaces.contains(p.interface_name.as_str()))
            .count();

        Ok(Response::new(GetMeshStatusResponse {
            wireguard_active: !active_wg_ifaces.is_empty(),
            asoium_l4_mtls_active: Path::new(&self.state.asoium_uds).exists(),
            raicus_sockmap_loaded: probe_raicus_bpf_loaded(&self.state.bpf_root),
            active_peers: u32::try_from(active_peers).unwrap_or(u32::MAX),
        }))
    }

    async fn get_datapath_stats(
        &self,
        _request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        let dropped_packets = read_dropped_packets(&self.state.proc_net_dev);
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
