// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Linux `NETLINK_ROUTE` message encoder, decoder, and safe `rustix` transport.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrAny, SocketFlags, SocketType, bind, recvfrom,
    send, socket_with,
};
use thiserror::Error;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
pub(crate) const NLM_F_EXCL: u16 = 0x0200;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_DUMP: u16 = 0x0300;
const NLA_F_NESTED: u16 = 0x8000;

pub(crate) const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
pub(crate) const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;

pub(crate) const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
pub(crate) const IFLA_LINKINFO: u16 = 18;
pub(crate) const IFLA_INFO_KIND: u16 = 1;
pub(crate) const IFLA_INFO_DATA: u16 = 2;
const IFLA_VLAN_ID: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFF_UP: u32 = 1;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

pub(crate) const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const NETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SKIPPED_FRAMES: usize = 64;
const MAX_DUMP_FRAMES: usize = 4096;
const MAX_NETLINK_DATAGRAM_BYTES: usize = 1024 * 1024;

/// Errors raised while encoding, exchanging, or decoding `NETLINK_ROUTE` frames.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetlinkError {
    /// Failed creating, binding, sending, or receiving on the netlink socket.
    #[error("netlink socket error: {0}")]
    Socket(String),
    /// Kernel netlink reply reported a negative `errno`.
    #[error("netlink kernel error code {0}")]
    KernelErrno(i32),
    /// Received malformed or truncated netlink payload.
    #[error("malformed netlink message: {0}")]
    Malformed(String),
}

/// Detailed link metadata decoded from an `RTM_NEWLINK` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkDetails {
    /// Kernel interface index.
    pub ifindex: u32,
    /// Optional `IFLA_INFO_KIND` string (e.g. `"vlan"`, `"wireguard"`).
    pub kind: Option<String>,
    /// Optional parent `IFLA_LINK` interface index (e.g. for 802.1Q VLANs).
    pub parent_ifindex: Option<u32>,
    /// Optional 802.1Q `IFLA_VLAN_ID`.
    pub vlan_id: Option<u16>,
}

/// Abstract route netlink interface enabling deterministic offline tests.
pub trait NetlinkDriver: Send + Sync {
    /// Returns mapped `ifindex -> ["ip/prefix", ...]` from `RTM_GETADDR`.
    fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, NetlinkError>;

    /// Applies MTU, optional `IFF_UP` transition (`None` leaves `IFF_UP` unchanged), and CIDRs.
    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: Option<bool>,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError>;

    /// Removes IP addresses `(ip, prefix)` from `ifindex` (ignoring absent entries).
    fn remove_addrs(&self, _ifindex: u32, _cidrs: &[(IpAddr, u8)]) -> Result<(), NetlinkError> {
        Ok(())
    }

    /// Creates (or ensures) an 802.1Q VLAN sub-interface and returns its kernel `ifindex`.
    fn create_vlan_link(
        &self,
        parent_ifindex: u32,
        vlan_id: u16,
        vlan_iface_name: &str,
    ) -> Result<u32, NetlinkError>;

    /// Applies static routes `(dst_ip, dst_prefix, gateway, metric)` bound to `ifindex`.
    fn apply_static_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError>;

    /// Removes routes `(dst_ip, dst_prefix, gateway, metric)` bound to `ifindex` (ignoring absent entries).
    fn remove_routes(
        &self,
        _ifindex: u32,
        _routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        Ok(())
    }

    /// Creates (or ensures) a WireGuard link named `iface_name` and returns its kernel `ifindex`.
    fn create_wireguard_link(&self, iface_name: &str) -> Result<u32, NetlinkError>;

    /// Creates (or ensures) a Linux `bonding` link and returns its kernel `ifindex`.
    fn create_bond_link(
        &self,
        _name: &str,
        _config: &crate::datacenter::BondConfig,
    ) -> Result<u32, NetlinkError> {
        Err(NetlinkError::Malformed(
            "bond link creation not supported by this netlink driver".to_owned(),
        ))
    }

    /// Creates (or ensures) a Linux `bridge` link and returns its kernel `ifindex`.
    fn create_bridge_link(
        &self,
        _name: &str,
        _config: &crate::datacenter::BridgeConfig,
    ) -> Result<u32, NetlinkError> {
        Err(NetlinkError::Malformed(
            "bridge link creation not supported by this netlink driver".to_owned(),
        ))
    }

    /// Creates (or ensures) a Linux `vrf` link and returns its kernel `ifindex`.
    fn create_vrf_link(
        &self,
        _name: &str,
        _config: &crate::datacenter::VrfConfig,
    ) -> Result<u32, NetlinkError> {
        Err(NetlinkError::Malformed(
            "VRF link creation not supported by this netlink driver".to_owned(),
        ))
    }

    /// Enslaves `slave_ifindex` to `master_ifindex` (or unenslaves when `master_ifindex == 0`).
    fn enslave_link(
        &self,
        _slave_ifindex: u32,
        _master_ifindex: u32,
        _down_before_enslave: bool,
    ) -> Result<(), NetlinkError> {
        Err(NetlinkError::Malformed(
            "link enslavement not supported by this netlink driver".to_owned(),
        ))
    }

    /// Deletes the link identified by `ifindex` (ignoring `ENODEV`).
    fn delete_link(&self, _ifindex: u32) -> Result<(), NetlinkError> {
        Err(NetlinkError::Malformed(
            "link deletion not supported by this netlink driver".to_owned(),
        ))
    }

    /// Queries a link by `iface_name` via `RTM_GETLINK`, returning `(ifindex, IFLA_INFO_KIND)`.
    fn get_link_info(
        &self,
        iface_name: &str,
    ) -> Result<Option<(u32, Option<String>)>, NetlinkError> {
        let _ = iface_name;
        Ok(None)
    }

    /// Queries extended link metadata (`ifindex`, `kind`, `IFLA_LINK`, `IFLA_VLAN_ID`).
    fn get_link_details(&self, iface_name: &str) -> Result<Option<LinkDetails>, NetlinkError> {
        Ok(self
            .get_link_info(iface_name)?
            .map(|(ifindex, kind)| LinkDetails {
                ifindex,
                kind,
                parent_ifindex: None,
                vlan_id: None,
            }))
    }

    /// Optional driver-reported MTU override (`None` on Linux where kernel sysfs is authoritative).
    fn reported_mtu(&self, _ifindex: u32) -> Option<u32> {
        None
    }
}

/// Production `NETLINK_ROUTE` driver over safe `rustix::net` sockets.
#[derive(Debug, Default)]
pub struct LinuxNetlinkDriver;

impl NetlinkDriver for LinuxNetlinkDriver {
    fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, NetlinkError> {
        let fd = open_route_socket()?;
        let dump_seq = 1u32;
        let req = build_rtm_getaddr_request(dump_seq);
        send(&fd, &req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;

        let mut result: HashMap<u32, Vec<String>> = HashMap::new();
        let mut skipped = 0usize;
        for _ in 0..MAX_DUMP_FRAMES {
            let Some(filled) = recv_kernel_netlink_datagram(&fd)? else {
                skipped = skipped.saturating_add(1);
                if skipped > MAX_SKIPPED_FRAMES {
                    return Err(NetlinkError::Malformed(
                        "exceeded non-kernel netlink frame limit during dump".to_owned(),
                    ));
                }
                continue;
            };
            if filled.len() >= 16 {
                let first_seq = u32::from_ne_bytes([filled[8], filled[9], filled[10], filled[11]]);
                if first_seq != dump_seq {
                    skipped = skipped.saturating_add(1);
                    if skipped > MAX_DUMP_FRAMES {
                        return Err(NetlinkError::Malformed(
                            "exceeded mismatched netlink sequence frames during dump".to_owned(),
                        ));
                    }
                    continue;
                }
            }
            let done = parse_rtm_getaddr_chunk_for_seq(&filled, Some(dump_seq), &mut result)?;
            if done {
                return Ok(result);
            }
        }
        Err(NetlinkError::Malformed(
            "exceeded maximum netlink dump frame limit".to_owned(),
        ))
    }

    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: Option<bool>,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError> {
        let fd = open_route_socket()?;
        let link_seq = 2u32;
        let link_req = build_rtm_setlink_request(link_seq, ifindex, mtu, admin_up)?;
        send_and_expect_ack(&fd, &link_req, link_seq)?;

        let eexist = Errno::EXIST.raw_os_error().saturating_neg();
        for (idx, (ip, prefix)) in cidrs.iter().enumerate() {
            let seq = u32::try_from(idx.saturating_add(3)).unwrap_or(u32::MAX);
            let addr_req = build_rtm_newaddr_request(seq, ifindex, *ip, *prefix)?;
            if let Err(err) = send_and_expect_ack(&fd, &addr_req, seq)
                && !matches!(err, NetlinkError::KernelErrno(code) if code == eexist)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    fn remove_addrs(&self, ifindex: u32, cidrs: &[(IpAddr, u8)]) -> Result<(), NetlinkError> {
        if cidrs.is_empty() {
            return Ok(());
        }
        let fd = open_route_socket()?;
        let eaddrnotavail = Errno::ADDRNOTAVAIL.raw_os_error().saturating_neg();
        let enoent = Errno::NOENT.raw_os_error().saturating_neg();
        for (idx, (ip, prefix)) in cidrs.iter().enumerate() {
            let seq = u32::try_from(idx.saturating_add(50)).unwrap_or(u32::MAX);
            let req = build_rtm_deladdr_request(seq, ifindex, *ip, *prefix)?;
            if let Err(err) = send_and_expect_ack(&fd, &req, seq)
                && !matches!(err, NetlinkError::KernelErrno(code) if code == eaddrnotavail || code == enoent)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    fn create_vlan_link(
        &self,
        parent_ifindex: u32,
        vlan_id: u16,
        vlan_iface_name: &str,
    ) -> Result<u32, NetlinkError> {
        let fd = open_route_socket()?;
        let seq = 10u32;
        let req = build_rtm_newlink_vlan_request(seq, parent_ifindex, vlan_id, vlan_iface_name)?;
        let eexist = Errno::EXIST.raw_os_error().saturating_neg();
        if let Err(err) = send_and_expect_ack(&fd, &req, seq)
            && !matches!(err, NetlinkError::KernelErrno(code) if code == eexist)
        {
            return Err(err);
        }
        let details = self.get_link_details(vlan_iface_name)?.ok_or_else(|| {
            NetlinkError::Malformed(format!(
                "VLAN link '{vlan_iface_name}' missing after RTM_NEWLINK"
            ))
        })?;
        if details.kind.as_deref() != Some("vlan") {
            return Err(NetlinkError::Malformed(format!(
                "existing interface '{vlan_iface_name}' has link kind '{}', expected 'vlan'",
                details.kind.unwrap_or_else(|| "none".to_owned())
            )));
        }
        if details.parent_ifindex != Some(parent_ifindex) || details.vlan_id != Some(vlan_id) {
            return Err(NetlinkError::Malformed(format!(
                "existing VLAN interface '{vlan_iface_name}' mismatches parent/vlan_id (got parent={:?}, vlan_id={:?}; expected parent={parent_ifindex}, vlan_id={vlan_id})",
                details.parent_ifindex, details.vlan_id
            )));
        }
        Ok(details.ifindex)
    }

    fn apply_static_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        let fd = open_route_socket()?;
        for (idx, (dst_ip, dst_prefix, gateway, metric)) in routes.iter().enumerate() {
            let seq = u32::try_from(idx.saturating_add(20)).unwrap_or(u32::MAX);
            let req =
                build_rtm_newroute_request(seq, ifindex, *dst_ip, *dst_prefix, *gateway, *metric)?;
            send_and_expect_ack(&fd, &req, seq)?;
        }
        Ok(())
    }

    fn remove_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        if routes.is_empty() {
            return Ok(());
        }
        let fd = open_route_socket()?;
        let esrch = Errno::SRCH.raw_os_error().saturating_neg();
        let enoent = Errno::NOENT.raw_os_error().saturating_neg();
        for (idx, (dst_ip, dst_prefix, gateway, metric)) in routes.iter().enumerate() {
            let seq = u32::try_from(idx.saturating_add(70)).unwrap_or(u32::MAX);
            let req =
                build_rtm_delroute_request(seq, ifindex, *dst_ip, *dst_prefix, *gateway, *metric)?;
            if let Err(err) = send_and_expect_ack(&fd, &req, seq)
                && !matches!(err, NetlinkError::KernelErrno(code) if code == esrch || code == enoent)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    fn create_wireguard_link(&self, iface_name: &str) -> Result<u32, NetlinkError> {
        let fd = open_route_socket()?;
        let seq = 30u32;
        let req = build_rtm_newlink_wireguard_request(seq, iface_name)?;
        let eexist = Errno::EXIST.raw_os_error().saturating_neg();
        if let Err(err) = send_and_expect_ack(&fd, &req, seq)
            && !matches!(err, NetlinkError::KernelErrno(code) if code == eexist)
        {
            return Err(err);
        }
        let (ifindex, kind) = self.get_link_info(iface_name)?.ok_or_else(|| {
            NetlinkError::Malformed(format!(
                "WireGuard link '{iface_name}' missing after RTM_NEWLINK"
            ))
        })?;
        if kind.as_deref() != Some("wireguard") {
            return Err(NetlinkError::Malformed(format!(
                "interface '{iface_name}' has link kind '{}', expected 'wireguard'",
                kind.unwrap_or_else(|| "none".to_owned())
            )));
        }
        Ok(ifindex)
    }

    fn create_bond_link(
        &self,
        name: &str,
        config: &crate::datacenter::BondConfig,
    ) -> Result<u32, NetlinkError> {
        crate::datacenter::linux_create_bond_link(self, name, config)
    }

    fn create_bridge_link(
        &self,
        name: &str,
        config: &crate::datacenter::BridgeConfig,
    ) -> Result<u32, NetlinkError> {
        crate::datacenter::linux_create_bridge_link(self, name, config)
    }

    fn create_vrf_link(
        &self,
        name: &str,
        config: &crate::datacenter::VrfConfig,
    ) -> Result<u32, NetlinkError> {
        crate::datacenter::linux_create_vrf_link(self, name, config)
    }

    fn enslave_link(
        &self,
        slave_ifindex: u32,
        master_ifindex: u32,
        down_before_enslave: bool,
    ) -> Result<(), NetlinkError> {
        crate::datacenter::linux_enslave_link(slave_ifindex, master_ifindex, down_before_enslave)
    }

    fn delete_link(&self, ifindex: u32) -> Result<(), NetlinkError> {
        crate::datacenter::linux_delete_link(ifindex)
    }

    fn get_link_info(
        &self,
        iface_name: &str,
    ) -> Result<Option<(u32, Option<String>)>, NetlinkError> {
        Ok(self
            .get_link_details(iface_name)?
            .map(|d| (d.ifindex, d.kind)))
    }

    fn get_link_details(&self, iface_name: &str) -> Result<Option<LinkDetails>, NetlinkError> {
        let fd = open_route_socket()?;
        let seq = 40u32;
        let req = build_rtm_getlink_by_name_request(seq, iface_name)?;
        send(&fd, &req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let enodev = Errno::NODEV.raw_os_error().saturating_neg();
        for _ in 0..MAX_SKIPPED_FRAMES {
            let Some(pkt) = recv_kernel_netlink_datagram(&fd)? else {
                continue;
            };
            if pkt.len() >= 12 {
                let msg_seq = u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                if msg_seq != seq {
                    continue;
                }
            }
            match parse_rtm_link_details_for_seq(&pkt, Some(seq)) {
                Ok(details) => return Ok(Some(details)),
                Err(NetlinkError::KernelErrno(code)) if code == enodev => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        Err(NetlinkError::Malformed(
            "exceeded non-matching frames waiting for RTM_GETLINK reply".to_owned(),
        ))
    }
}

/// Thread-safe in-memory netlink mock recording applied link/address mutations.
#[derive(Debug, Default)]
pub struct MockNetlinkDriver {
    /// Initial/applied addresses per `ifindex`.
    pub addrs: Mutex<HashMap<u32, Vec<String>>>,
    /// Last configured MTU per `ifindex`.
    pub mtus: Mutex<HashMap<u32, u32>>,
    /// Last `admin_up` argument passed to `apply_interface` per `ifindex`.
    pub admin_up_calls: Mutex<HashMap<u32, Option<bool>>>,
}

impl NetlinkDriver for MockNetlinkDriver {
    fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, NetlinkError> {
        self.addrs
            .lock()
            .map(|g| g.clone())
            .map_err(|e| NetlinkError::Socket(e.to_string()))
    }

    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: Option<bool>,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError> {
        if let Ok(mut u) = self.admin_up_calls.lock() {
            u.insert(ifindex, admin_up);
        }
        if let Ok(mut m) = self.mtus.lock()
            && mtu > 0
        {
            m.insert(ifindex, mtu);
        }
        if let Ok(mut a) = self.addrs.lock() {
            let list = a.entry(ifindex).or_default();
            for (ip, p) in cidrs {
                let cidr = format!("{ip}/{p}");
                if !list.contains(&cidr) {
                    list.push(cidr);
                }
            }
        }
        Ok(())
    }

    fn create_vlan_link(
        &self,
        parent_ifindex: u32,
        vlan_id: u16,
        vlan_iface_name: &str,
    ) -> Result<u32, NetlinkError> {
        let _ = validate_ifindex(parent_ifindex)?;
        validate_vlan_params(vlan_id, vlan_iface_name)?;
        let mut guard = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let candidate = 1000u32.saturating_add(u32::from(vlan_id));
        let ifindex = if guard.contains_key(&candidate) {
            guard
                .keys()
                .copied()
                .max()
                .unwrap_or(1000)
                .saturating_add(1)
        } else {
            candidate
        };
        guard.entry(ifindex).or_default();
        Ok(ifindex)
    }

    fn apply_static_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(ifindex)?;
        for (dst_ip, dst_prefix, gateway, _metric) in routes {
            validate_route_params(*dst_ip, *dst_prefix, *gateway)?;
        }
        Ok(())
    }

    fn create_wireguard_link(&self, iface_name: &str) -> Result<u32, NetlinkError> {
        validate_netlink_ifname(iface_name)?;
        let mut guard = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let next_idx = guard
            .keys()
            .copied()
            .max()
            .unwrap_or(2000)
            .max(2000)
            .saturating_add(1);
        guard.entry(next_idx).or_default();
        Ok(next_idx)
    }

    fn reported_mtu(&self, ifindex: u32) -> Option<u32> {
        self.mtus.lock().ok().and_then(|m| m.get(&ifindex).copied())
    }
}

/// Recorded VLAN link metadata captured by [`RecordingNetlinkDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedVlanLink {
    /// Parent interface index.
    pub parent_ifindex: u32,
    /// IEEE 802.1Q VLAN ID (`1..=4094`).
    pub vlan_id: u16,
    /// Assigned VLAN interface name (e.g. `eth0.100`).
    pub vlan_iface_name: String,
    /// Allocated interface index for the VLAN link.
    pub ifindex: u32,
}

/// Recorded static route captured by [`RecordingNetlinkDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRoute {
    /// Outbound interface index (`RTA_OIF`).
    pub ifindex: u32,
    /// Destination network address.
    pub dst_ip: IpAddr,
    /// Destination prefix length.
    pub dst_prefix: u8,
    /// Next-hop gateway IP.
    pub gateway: IpAddr,
    /// Route metric / priority (`RTA_PRIORITY`).
    pub metric: u32,
}

/// Extended in-memory netlink mock that also records VLAN links, static routes, and WireGuard links.
#[derive(Debug, Default)]
pub struct RecordingNetlinkDriver {
    /// Initial/applied addresses per `ifindex`.
    pub addrs: Mutex<HashMap<u32, Vec<String>>>,
    /// Last configured MTU per `ifindex`.
    pub mtus: Mutex<HashMap<u32, u32>>,
    /// Last `admin_up` argument passed to `apply_interface` per `ifindex`.
    pub admin_up_calls: Mutex<HashMap<u32, Option<bool>>>,
    /// Recorded VLAN sub-interface creations.
    pub vlans: Mutex<Vec<RecordedVlanLink>>,
    /// Recorded static route installations.
    pub routes: Mutex<Vec<RecordedRoute>>,
    /// Created WireGuard links (`iface_name -> ifindex`).
    pub wg_links: Mutex<HashMap<String, u32>>,
    /// Created bond links (`iface_name -> (ifindex, config)`).
    pub bonds: Mutex<HashMap<String, (u32, crate::datacenter::BondConfig)>>,
    /// Created bridge links (`iface_name -> (ifindex, config)`).
    pub bridges: Mutex<HashMap<String, (u32, crate::datacenter::BridgeConfig)>>,
    /// Created VRF links (`iface_name -> (ifindex, config)`).
    pub vrfs: Mutex<HashMap<String, (u32, crate::datacenter::VrfConfig)>>,
    /// Recorded `(slave_ifindex, master_ifindex, down_before_enslave)` calls.
    pub enslavements: Mutex<Vec<(u32, u32, bool)>>,
    /// Recorded `delete_link(ifindex)` calls.
    pub deleted_links: Mutex<Vec<u32>>,
}

impl NetlinkDriver for RecordingNetlinkDriver {
    fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, NetlinkError> {
        self.addrs
            .lock()
            .map(|g| g.clone())
            .map_err(|e| NetlinkError::Socket(e.to_string()))
    }

    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: Option<bool>,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(ifindex)?;
        if let Ok(mut u) = self.admin_up_calls.lock() {
            u.insert(ifindex, admin_up);
        }
        if let Ok(mut m) = self.mtus.lock()
            && mtu > 0
        {
            m.insert(ifindex, mtu);
        }
        if let Ok(mut a) = self.addrs.lock() {
            let list = a.entry(ifindex).or_default();
            for (ip, p) in cidrs {
                let cidr = format!("{ip}/{p}");
                if !list.contains(&cidr) {
                    list.push(cidr);
                }
            }
        }
        Ok(())
    }

    fn remove_addrs(&self, ifindex: u32, cidrs: &[(IpAddr, u8)]) -> Result<(), NetlinkError> {
        if let Ok(mut a) = self.addrs.lock()
            && let Some(list) = a.get_mut(&ifindex)
        {
            for (ip, p) in cidrs {
                let cidr = format!("{ip}/{p}");
                list.retain(|entry| entry != &cidr);
            }
        }
        Ok(())
    }

    fn create_vlan_link(
        &self,
        parent_ifindex: u32,
        vlan_id: u16,
        vlan_iface_name: &str,
    ) -> Result<u32, NetlinkError> {
        let _ = validate_ifindex(parent_ifindex)?;
        validate_vlan_params(vlan_id, vlan_iface_name)?;
        let mut vlans = self
            .vlans
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        if let Some(existing) = vlans.iter().find(|v| v.vlan_iface_name == vlan_iface_name) {
            if existing.parent_ifindex != parent_ifindex || existing.vlan_id != vlan_id {
                return Err(NetlinkError::Malformed(format!(
                    "existing VLAN interface '{vlan_iface_name}' mismatches parent/vlan_id"
                )));
            }
            return Ok(existing.ifindex);
        }
        let mut addrs = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let candidate = 1000u32.saturating_add(u32::from(vlan_id));
        let ifindex = if addrs.contains_key(&candidate) {
            addrs
                .keys()
                .copied()
                .max()
                .unwrap_or(1000)
                .saturating_add(1)
        } else {
            candidate
        };
        addrs.entry(ifindex).or_default();
        vlans.push(RecordedVlanLink {
            parent_ifindex,
            vlan_id,
            vlan_iface_name: vlan_iface_name.to_owned(),
            ifindex,
        });
        Ok(ifindex)
    }

    fn apply_static_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(ifindex)?;
        let mut recorded = self
            .routes
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        for (dst_ip, dst_prefix, gateway, metric) in routes {
            validate_route_params(*dst_ip, *dst_prefix, *gateway)?;
            recorded.push(RecordedRoute {
                ifindex,
                dst_ip: *dst_ip,
                dst_prefix: *dst_prefix,
                gateway: *gateway,
                metric: *metric,
            });
        }
        Ok(())
    }

    fn remove_routes(
        &self,
        ifindex: u32,
        routes: &[(IpAddr, u8, IpAddr, u32)],
    ) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(ifindex)?;
        let mut recorded = self
            .routes
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        for (dst_ip, dst_prefix, gateway, _metric) in routes {
            validate_route_params(*dst_ip, *dst_prefix, *gateway)?;
            recorded.retain(|r| {
                !(r.ifindex == ifindex
                    && r.dst_ip == *dst_ip
                    && r.dst_prefix == *dst_prefix
                    && r.gateway == *gateway)
            });
        }
        Ok(())
    }

    fn create_wireguard_link(&self, iface_name: &str) -> Result<u32, NetlinkError> {
        validate_netlink_ifname(iface_name)?;
        let mut wg_links = self
            .wg_links
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        if let Some(idx) = wg_links.get(iface_name) {
            return Ok(*idx);
        }
        let mut addrs = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let next_idx = addrs
            .keys()
            .copied()
            .max()
            .unwrap_or(2000)
            .max(2000)
            .saturating_add(1);
        addrs.entry(next_idx).or_default();
        wg_links.insert(iface_name.to_owned(), next_idx);
        Ok(next_idx)
    }

    fn create_bond_link(
        &self,
        name: &str,
        config: &crate::datacenter::BondConfig,
    ) -> Result<u32, NetlinkError> {
        validate_netlink_ifname(name)?;
        config.validate()?;
        let mut bonds = self
            .bonds
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        if let Some((idx, _)) = bonds.get(name) {
            return Ok(*idx);
        }
        let mut addrs = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let next_idx = addrs
            .keys()
            .copied()
            .max()
            .unwrap_or(3000)
            .max(3000)
            .saturating_add(1);
        addrs.entry(next_idx).or_default();
        bonds.insert(name.to_owned(), (next_idx, config.clone()));
        Ok(next_idx)
    }

    fn create_bridge_link(
        &self,
        name: &str,
        config: &crate::datacenter::BridgeConfig,
    ) -> Result<u32, NetlinkError> {
        validate_netlink_ifname(name)?;
        let mut bridges = self
            .bridges
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        if let Some((idx, _)) = bridges.get(name) {
            return Ok(*idx);
        }
        let mut addrs = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let next_idx = addrs
            .keys()
            .copied()
            .max()
            .unwrap_or(4000)
            .max(4000)
            .saturating_add(1);
        addrs.entry(next_idx).or_default();
        bridges.insert(name.to_owned(), (next_idx, config.clone()));
        Ok(next_idx)
    }

    fn create_vrf_link(
        &self,
        name: &str,
        config: &crate::datacenter::VrfConfig,
    ) -> Result<u32, NetlinkError> {
        validate_netlink_ifname(name)?;
        config.validate()?;
        let mut vrfs = self
            .vrfs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        if let Some((idx, _)) = vrfs.get(name) {
            return Ok(*idx);
        }
        let mut addrs = self
            .addrs
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let next_idx = addrs
            .keys()
            .copied()
            .max()
            .unwrap_or(5000)
            .max(5000)
            .saturating_add(1);
        addrs.entry(next_idx).or_default();
        vrfs.insert(name.to_owned(), (next_idx, config.clone()));
        Ok(next_idx)
    }

    fn enslave_link(
        &self,
        slave_ifindex: u32,
        master_ifindex: u32,
        down_before_enslave: bool,
    ) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(slave_ifindex)?;
        if master_ifindex != 0 {
            let _ = validate_ifindex(master_ifindex)?;
            if slave_ifindex == master_ifindex {
                return Err(NetlinkError::Malformed(format!(
                    "ifindex {slave_ifindex} cannot be its own master"
                )));
            }
        }
        self.enslavements
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?
            .push((slave_ifindex, master_ifindex, down_before_enslave));
        Ok(())
    }

    fn delete_link(&self, ifindex: u32) -> Result<(), NetlinkError> {
        let _ = validate_ifindex(ifindex)?;
        if let Ok(mut deleted) = self.deleted_links.lock() {
            deleted.push(ifindex);
        }
        if let Ok(mut bonds) = self.bonds.lock() {
            bonds.retain(|_, (idx, _)| *idx != ifindex);
        }
        if let Ok(mut bridges) = self.bridges.lock() {
            bridges.retain(|_, (idx, _)| *idx != ifindex);
        }
        if let Ok(mut vrfs) = self.vrfs.lock() {
            vrfs.retain(|_, (idx, _)| *idx != ifindex);
        }
        if let Ok(mut vlans) = self.vlans.lock() {
            vlans.retain(|v| v.ifindex != ifindex);
        }
        Ok(())
    }

    fn get_link_info(
        &self,
        iface_name: &str,
    ) -> Result<Option<(u32, Option<String>)>, NetlinkError> {
        if let Ok(vlans) = self.vlans.lock()
            && let Some(v) = vlans.iter().find(|v| v.vlan_iface_name == iface_name)
        {
            return Ok(Some((v.ifindex, Some("vlan".to_owned()))));
        }
        if let Ok(wg) = self.wg_links.lock()
            && let Some(idx) = wg.get(iface_name)
        {
            return Ok(Some((*idx, Some("wireguard".to_owned()))));
        }
        if let Ok(bonds) = self.bonds.lock()
            && let Some((idx, _)) = bonds.get(iface_name)
        {
            return Ok(Some((*idx, Some("bond".to_owned()))));
        }
        if let Ok(bridges) = self.bridges.lock()
            && let Some((idx, _)) = bridges.get(iface_name)
        {
            return Ok(Some((*idx, Some("bridge".to_owned()))));
        }
        if let Ok(vrfs) = self.vrfs.lock()
            && let Some((idx, _)) = vrfs.get(iface_name)
        {
            return Ok(Some((*idx, Some("vrf".to_owned()))));
        }
        Ok(None)
    }

    fn get_link_details(&self, iface_name: &str) -> Result<Option<LinkDetails>, NetlinkError> {
        if let Ok(vlans) = self.vlans.lock()
            && let Some(v) = vlans.iter().find(|v| v.vlan_iface_name == iface_name)
        {
            return Ok(Some(LinkDetails {
                ifindex: v.ifindex,
                kind: Some("vlan".to_owned()),
                parent_ifindex: Some(v.parent_ifindex),
                vlan_id: Some(v.vlan_id),
            }));
        }
        if let Ok(wg) = self.wg_links.lock()
            && let Some(idx) = wg.get(iface_name)
        {
            return Ok(Some(LinkDetails {
                ifindex: *idx,
                kind: Some("wireguard".to_owned()),
                parent_ifindex: None,
                vlan_id: None,
            }));
        }
        if let Some((ifindex, kind)) = self.get_link_info(iface_name)? {
            return Ok(Some(LinkDetails {
                ifindex,
                kind,
                parent_ifindex: None,
                vlan_id: None,
            }));
        }
        Ok(None)
    }

    fn reported_mtu(&self, ifindex: u32) -> Option<u32> {
        self.mtus.lock().ok().and_then(|m| m.get(&ifindex).copied())
    }
}

pub(crate) fn open_route_socket() -> Result<rustix::fd::OwnedFd, NetlinkError> {
    // Per `rustix::net::netlink` docs (1.1+), `None` selects `NETLINK_ROUTE` (protocol 0).
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    set_socket_timeout(&fd, Timeout::Recv, Some(NETLINK_RECV_TIMEOUT))
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    Ok(fd)
}

fn recv_kernel_netlink_datagram(fd: &rustix::fd::OwnedFd) -> Result<Option<Vec<u8>>, NetlinkError> {
    let mut peek_buf = [0u8; 4];
    let (peek_n, real_len, peek_addr) =
        recvfrom(fd, &mut peek_buf[..], RecvFlags::PEEK | RecvFlags::TRUNC)
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    if !is_kernel_netlink_sender(peek_addr) {
        let mut drain = [0u8; 1];
        let _ = recvfrom(fd, &mut drain[..], RecvFlags::TRUNC);
        return Ok(None);
    }
    let alloc_len = real_len.max(peek_n);
    if alloc_len == 0 {
        return Err(NetlinkError::Malformed(
            "received empty netlink datagram".to_owned(),
        ));
    }
    if alloc_len > MAX_NETLINK_DATAGRAM_BYTES {
        return Err(NetlinkError::Malformed(format!(
            "netlink datagram size {alloc_len} exceeds limit {MAX_NETLINK_DATAGRAM_BYTES}"
        )));
    }
    let mut buf = vec![0u8; alloc_len];
    let (n, _, addr) = recvfrom(fd, &mut buf[..], RecvFlags::empty())
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    if !is_kernel_netlink_sender(addr) {
        return Ok(None);
    }
    if n == 0 {
        return Err(NetlinkError::Malformed(
            "received empty netlink datagram".to_owned(),
        ));
    }
    buf.truncate(n.min(buf.len()));
    Ok(Some(buf))
}

fn is_kernel_netlink_sender(addr: Option<SocketAddrAny>) -> bool {
    addr.and_then(|a| SocketAddrNetlink::try_from(a).ok())
        .is_some_and(|nl| nl.pid() == 0)
}

pub(crate) fn send_and_expect_ack(
    fd: &rustix::fd::OwnedFd,
    req: &[u8],
    expected_seq: u32,
) -> Result<(), NetlinkError> {
    send(fd, req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    for _ in 0..MAX_SKIPPED_FRAMES {
        let Some(pkt) = recv_kernel_netlink_datagram(fd)? else {
            continue;
        };
        if pkt.len() >= 12 {
            let msg_seq = u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
            if msg_seq != expected_seq {
                continue;
            }
        }
        return parse_netlink_ack_for_seq(&pkt, Some(expected_seq));
    }
    Err(NetlinkError::Malformed(
        "exceeded non-matching frames waiting for kernel netlink ACK".to_owned(),
    ))
}

pub(crate) fn validate_ifindex(ifindex: u32) -> Result<i32, NetlinkError> {
    if ifindex == 0 {
        return Err(NetlinkError::Malformed(
            "ifindex must be strictly positive".to_owned(),
        ));
    }
    i32::try_from(ifindex)
        .map_err(|_| NetlinkError::Malformed(format!("ifindex {ifindex} exceeds i32::MAX")))
}

pub(crate) fn validate_netlink_ifname(name: &str) -> Result<(), NetlinkError> {
    if name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(NetlinkError::Malformed(format!(
            "invalid interface name '{name}'"
        )));
    }
    Ok(())
}

fn validate_vlan_params(vlan_id: u16, vlan_iface_name: &str) -> Result<(), NetlinkError> {
    if !(1..=4094).contains(&vlan_id) {
        return Err(NetlinkError::Malformed(format!(
            "invalid VLAN ID {vlan_id} (must be 1..=4094)"
        )));
    }
    validate_netlink_ifname(vlan_iface_name)
}

fn validate_route_params(
    dst_ip: IpAddr,
    dst_prefix: u8,
    gateway: IpAddr,
) -> Result<(), NetlinkError> {
    match (dst_ip, gateway) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            if dst_prefix > 32 {
                return Err(NetlinkError::Malformed(format!(
                    "invalid IPv4 route prefix /{dst_prefix}"
                )));
            }
            Ok(())
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            if dst_prefix > 128 {
                return Err(NetlinkError::Malformed(format!(
                    "invalid IPv6 route prefix /{dst_prefix}"
                )));
            }
            Ok(())
        }
        _ => Err(NetlinkError::Malformed(
            "route destination and gateway IP families must match".to_owned(),
        )),
    }
}

fn mask_ip_prefix(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX
                    .checked_shl(u32::from(32u8.saturating_sub(prefix)))
                    .unwrap_or(0)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX
                    .checked_shl(u32::from(128u8.saturating_sub(prefix)))
                    .unwrap_or(0)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Builds an `RTM_GETADDR` (`AF_UNSPEC`, `NLM_F_DUMP`) request message.
#[must_use]
pub fn build_rtm_getaddr_request(seq: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(24);
    push_nlmsghdr(&mut pkt, 24, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt
}

/// Builds an `RTM_SETLINK` request updating optional `IFF_UP` (`None` preserves existing state)
/// and optional `IFLA_MTU`.
pub fn build_rtm_setlink_request(
    seq: u32,
    ifindex: u32,
    mtu: u32,
    admin_up: Option<bool>,
) -> Result<Vec<u8>, NetlinkError> {
    let ifindex_i32 = validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(48);
    push_nlmsghdr(&mut pkt, 0, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    let (flags, change) = match admin_up {
        Some(true) => (IFF_UP, IFF_UP),
        Some(false) => (0, IFF_UP),
        None => (0, 0),
    };
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&ifindex_i32.to_ne_bytes());
    pkt.extend_from_slice(&flags.to_ne_bytes());
    pkt.extend_from_slice(&change.to_ne_bytes());

    if mtu > 0 {
        push_rtattr(&mut pkt, IFLA_MTU, &mtu.to_ne_bytes())?;
    }
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

fn build_addr_request(
    msg_type: u16,
    flags: u16,
    seq: u32,
    ifindex: u32,
    ip: IpAddr,
    prefix: u8,
) -> Result<Vec<u8>, NetlinkError> {
    let _ = validate_ifindex(ifindex)?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix == 0 || prefix > max_prefix {
        return Err(NetlinkError::Malformed(format!(
            "invalid interface address prefix /{prefix} for {ip} (must be 1..={max_prefix})"
        )));
    }
    let mut pkt = Vec::with_capacity(64);
    push_nlmsghdr(&mut pkt, 0, msg_type, flags, seq);

    let family = match ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    pkt.extend_from_slice(&[family, prefix, 0, 0]);
    pkt.extend_from_slice(&ifindex.to_ne_bytes());

    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            push_rtattr(&mut pkt, IFA_LOCAL, &octets)?;
            push_rtattr(&mut pkt, IFA_ADDRESS, &octets)?;
        }
        IpAddr::V6(v6) => {
            push_rtattr(&mut pkt, IFA_ADDRESS, &v6.octets())?;
        }
    }
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_NEWADDR` request attaching `ip/prefix` to `ifindex`.
pub fn build_rtm_newaddr_request(
    seq: u32,
    ifindex: u32,
    ip: IpAddr,
    prefix: u8,
) -> Result<Vec<u8>, NetlinkError> {
    build_addr_request(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        ifindex,
        ip,
        prefix,
    )
}

/// Builds an `RTM_DELADDR` request removing `ip/prefix` from `ifindex`.
pub fn build_rtm_deladdr_request(
    seq: u32,
    ifindex: u32,
    ip: IpAddr,
    prefix: u8,
) -> Result<Vec<u8>, NetlinkError> {
    build_addr_request(
        RTM_DELADDR,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        ifindex,
        ip,
        prefix,
    )
}

/// Builds an `RTM_NEWLINK` request creating an 802.1Q VLAN link (`IFLA_LINKINFO -> "vlan"`).
pub fn build_rtm_newlink_vlan_request(
    seq: u32,
    parent_ifindex: u32,
    vlan_id: u16,
    vlan_iface_name: &str,
) -> Result<Vec<u8>, NetlinkError> {
    let parent_i32 = validate_ifindex(parent_ifindex)?;
    validate_vlan_params(vlan_id, vlan_iface_name)?;
    let mut pkt = Vec::with_capacity(96);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    push_nlmsghdr(&mut pkt, 0, RTM_NEWLINK, flags, seq);
    // ifinfomsg: family=AF_UNSPEC, pad=0, type=0, index=0, flags=0, change=0
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());

    let mut name_bytes = vlan_iface_name.as_bytes().to_vec();
    name_bytes.push(0);
    push_rtattr(&mut pkt, IFLA_IFNAME, &name_bytes)?;
    push_rtattr(&mut pkt, IFLA_LINK, &parent_i32.to_ne_bytes())?;
    push_rtattr_nested(&mut pkt, IFLA_LINKINFO, |nested| {
        push_rtattr(nested, IFLA_INFO_KIND, b"vlan\0")?;
        push_rtattr_nested(nested, IFLA_INFO_DATA, |data| {
            push_rtattr(data, IFLA_VLAN_ID, &vlan_id.to_ne_bytes())
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_NEWLINK` request creating a WireGuard link (`IFLA_INFO_KIND="wireguard"`).
pub fn build_rtm_newlink_wireguard_request(
    seq: u32,
    iface_name: &str,
) -> Result<Vec<u8>, NetlinkError> {
    validate_netlink_ifname(iface_name)?;
    let mut pkt = Vec::with_capacity(80);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    push_nlmsghdr(&mut pkt, 0, RTM_NEWLINK, flags, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());

    let mut name_bytes = iface_name.as_bytes().to_vec();
    name_bytes.push(0);
    push_rtattr(&mut pkt, IFLA_IFNAME, &name_bytes)?;
    push_rtattr_nested(&mut pkt, IFLA_LINKINFO, |nested| {
        push_rtattr(nested, IFLA_INFO_KIND, b"wireguard\0")
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_GETLINK` request querying a single interface by `IFLA_IFNAME`.
pub fn build_rtm_getlink_by_name_request(
    seq: u32,
    iface_name: &str,
) -> Result<Vec<u8>, NetlinkError> {
    validate_netlink_ifname(iface_name)?;
    let mut pkt = Vec::with_capacity(64);
    push_nlmsghdr(&mut pkt, 0, RTM_GETLINK, NLM_F_REQUEST, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());

    let mut name_bytes = iface_name.as_bytes().to_vec();
    name_bytes.push(0);
    push_rtattr(&mut pkt, IFLA_IFNAME, &name_bytes)?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

struct RouteRequestParams {
    msg_type: u16,
    flags: u16,
    seq: u32,
    ifindex: u32,
    dst_ip: IpAddr,
    dst_prefix: u8,
    gateway: IpAddr,
    metric: u32,
}

fn build_route_request(params: RouteRequestParams) -> Result<Vec<u8>, NetlinkError> {
    let RouteRequestParams {
        msg_type,
        flags,
        seq,
        ifindex,
        dst_ip,
        dst_prefix,
        gateway,
        metric,
    } = params;
    let _ = validate_ifindex(ifindex)?;
    validate_route_params(dst_ip, dst_prefix, gateway)?;
    let masked_dst = mask_ip_prefix(dst_ip, dst_prefix);

    let mut pkt = Vec::with_capacity(96);
    push_nlmsghdr(&mut pkt, 0, msg_type, flags, seq);

    let family = match masked_dst {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    // rtmsg (12 bytes): family, dst_len, src_len, tos, table, protocol, scope, type, flags(u32)
    pkt.extend_from_slice(&[
        family,
        dst_prefix,
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    ]);
    pkt.extend_from_slice(&0u32.to_ne_bytes());

    match (masked_dst, gateway) {
        (IpAddr::V4(d), IpAddr::V4(gw)) => {
            if dst_prefix > 0 {
                push_rtattr(&mut pkt, RTA_DST, &d.octets())?;
            }
            push_rtattr(&mut pkt, RTA_GATEWAY, &gw.octets())?;
        }
        (IpAddr::V6(d), IpAddr::V6(gw)) => {
            if dst_prefix > 0 {
                push_rtattr(&mut pkt, RTA_DST, &d.octets())?;
            }
            push_rtattr(&mut pkt, RTA_GATEWAY, &gw.octets())?;
        }
        _ => {
            return Err(NetlinkError::Malformed(
                "route destination and gateway IP families must match".to_owned(),
            ));
        }
    }
    push_rtattr(&mut pkt, RTA_OIF, &ifindex.to_ne_bytes())?;
    if metric > 0 {
        push_rtattr(&mut pkt, RTA_PRIORITY, &metric.to_ne_bytes())?;
    }
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_NEWROUTE` (`NLM_F_CREATE | NLM_F_REPLACE`) request for a unicast route.
pub fn build_rtm_newroute_request(
    seq: u32,
    ifindex: u32,
    dst_ip: IpAddr,
    dst_prefix: u8,
    gateway: IpAddr,
    metric: u32,
) -> Result<Vec<u8>, NetlinkError> {
    build_route_request(RouteRequestParams {
        msg_type: RTM_NEWROUTE,
        flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        ifindex,
        dst_ip,
        dst_prefix,
        gateway,
        metric,
    })
}

/// Builds an `RTM_DELROUTE` request removing a unicast route.
pub fn build_rtm_delroute_request(
    seq: u32,
    ifindex: u32,
    dst_ip: IpAddr,
    dst_prefix: u8,
    gateway: IpAddr,
    metric: u32,
) -> Result<Vec<u8>, NetlinkError> {
    build_route_request(RouteRequestParams {
        msg_type: RTM_DELROUTE,
        flags: NLM_F_REQUEST | NLM_F_ACK,
        seq,
        ifindex,
        dst_ip,
        dst_prefix,
        gateway,
        metric,
    })
}

/// Parses an `RTM_NEWLINK` (reply to `RTM_GETLINK`) or `NLMSG_ERROR` response, returning
/// `(ifindex, optional IFLA_INFO_KIND)`.
pub fn parse_rtm_link_info_for_seq(
    buf: &[u8],
    expected_seq: Option<u32>,
) -> Result<(u32, Option<String>), NetlinkError> {
    let details = parse_rtm_link_details_for_seq(buf, expected_seq)?;
    Ok((details.ifindex, details.kind))
}

/// Parses an `RTM_NEWLINK` (reply to `RTM_GETLINK`) or `NLMSG_ERROR` response into [`LinkDetails`].
pub fn parse_rtm_link_details_for_seq(
    buf: &[u8],
    expected_seq: Option<u32>,
) -> Result<LinkDetails, NetlinkError> {
    if buf.len() < 16 {
        return Err(NetlinkError::Malformed(
            "RTM_GETLINK reply truncated".to_owned(),
        ));
    }
    let len = usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    let msg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if let Some(expected) = expected_seq
        && msg_seq != expected
    {
        return Err(NetlinkError::Malformed(format!(
            "RTM_GETLINK reply seq mismatch: got {msg_seq}, expected {expected}"
        )));
    }
    if len < 16 || len > buf.len() {
        return Err(NetlinkError::Malformed(format!("invalid nlmsg_len={len}")));
    }
    let body = &buf[16..len];
    if msg_type == NLMSG_ERROR {
        if body.len() >= 4 {
            let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
            return Err(NetlinkError::KernelErrno(errno));
        }
        return Err(NetlinkError::Malformed(
            "truncated NLMSG_ERROR in RTM_GETLINK reply".to_owned(),
        ));
    }
    if msg_type != RTM_NEWLINK || body.len() < 16 {
        return Err(NetlinkError::Malformed(format!(
            "expected RTM_NEWLINK, got msg_type={msg_type}"
        )));
    }
    let raw_idx = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let ifindex = u32::try_from(raw_idx)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| NetlinkError::Malformed(format!("invalid ifindex {raw_idx}")))?;
    let (kind, parent_ifindex, vlan_id) = parse_link_details_attrs(&body[16..]);
    Ok(LinkDetails {
        ifindex,
        kind,
        parent_ifindex,
        vlan_id,
    })
}

fn parse_link_details_attrs(mut attrs: &[u8]) -> (Option<String>, Option<u32>, Option<u16>) {
    let mut kind = None;
    let mut parent_ifindex = None;
    let mut vlan_id = None;
    while attrs.len() >= 4 {
        let rta_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let rta_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3FFF;
        if rta_len < 4 || rta_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..rta_len];
        if rta_type == IFLA_LINK && payload.len() >= 4 {
            let raw = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            parent_ifindex = u32::try_from(raw).ok().filter(|&v| v > 0);
        } else if rta_type == IFLA_LINKINFO {
            let (parsed_kind, parsed_vlan) = parse_linkinfo_nested(payload);
            if parsed_kind.is_some() {
                kind = parsed_kind;
            }
            if parsed_vlan.is_some() {
                vlan_id = parsed_vlan;
            }
        }
        let Some(step) = align4(rta_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    (kind, parent_ifindex, vlan_id)
}

fn parse_linkinfo_nested(mut inner: &[u8]) -> (Option<String>, Option<u16>) {
    let mut kind = None;
    let mut vlan_id = None;
    while inner.len() >= 4 {
        let ilen = usize::from(u16::from_ne_bytes([inner[0], inner[1]]));
        let itype = u16::from_ne_bytes([inner[2], inner[3]]) & 0x3FFF;
        if ilen < 4 || ilen > inner.len() {
            break;
        }
        let payload = &inner[4..ilen];
        if itype == IFLA_INFO_KIND {
            let s = payload.split(|&b| b == 0).next().unwrap_or(&[]);
            kind = String::from_utf8(s.to_vec()).ok();
        } else if itype == IFLA_INFO_DATA {
            vlan_id = parse_vlan_id_from_info_data(payload);
        }
        let Some(step) = align4(ilen) else {
            break;
        };
        if step >= inner.len() {
            break;
        }
        inner = &inner[step..];
    }
    (kind, vlan_id)
}

fn parse_vlan_id_from_info_data(mut data: &[u8]) -> Option<u16> {
    while data.len() >= 4 {
        let dlen = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        let dtype = u16::from_ne_bytes([data[2], data[3]]) & 0x3FFF;
        if dlen < 4 || dlen > data.len() {
            break;
        }
        if dtype == IFLA_VLAN_ID && dlen >= 6 {
            return Some(u16::from_ne_bytes([data[4], data[5]]));
        }
        let Some(step) = align4(dlen) else {
            break;
        };
        if step >= data.len() {
            break;
        }
        data = &data[step..];
    }
    None
}

/// Parses an `NLMSG_ERROR` acknowledgement packet (`errno == 0` => `Ok(())`).
pub fn parse_netlink_ack(buf: &[u8]) -> Result<(), NetlinkError> {
    parse_netlink_ack_for_seq(buf, None)
}

/// Parses an `NLMSG_ERROR` acknowledgement packet and verifies `nlmsg_seq` when `expected_seq` is set.
pub fn parse_netlink_ack_for_seq(
    buf: &[u8],
    expected_seq: Option<u32>,
) -> Result<(), NetlinkError> {
    if buf.len() < 20 {
        return Err(NetlinkError::Malformed("netlink ACK truncated".to_owned()));
    }
    let nlmsg_len =
        usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    if nlmsg_len < 20 || nlmsg_len > buf.len() {
        return Err(NetlinkError::Malformed(format!(
            "invalid netlink ACK nlmsg_len={nlmsg_len}"
        )));
    }
    let msg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if let Some(expected) = expected_seq
        && msg_seq != expected
    {
        return Err(NetlinkError::Malformed(format!(
            "netlink ACK seq mismatch: got {msg_seq}, expected {expected}"
        )));
    }
    let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if msg_type != NLMSG_ERROR {
        return Err(NetlinkError::Malformed(format!(
            "expected NLMSG_ERROR, got type {msg_type}"
        )));
    }
    let errno = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if errno == 0 {
        Ok(())
    } else {
        Err(NetlinkError::KernelErrno(errno))
    }
}

/// Parses a chunk of `RTM_GETADDR` multipart netlink messages into `out`, returning `true` on `NLMSG_DONE`.
pub fn parse_rtm_getaddr_chunk(
    buf: &[u8],
    out: &mut HashMap<u32, Vec<String>>,
) -> Result<bool, NetlinkError> {
    parse_rtm_getaddr_chunk_for_seq(buf, None, out)
}

/// Parses a chunk of `RTM_GETADDR` multipart netlink messages, validating `nlmsg_seq` on every
/// message in the datagram when `expected_seq` is set.
pub fn parse_rtm_getaddr_chunk_for_seq(
    mut buf: &[u8],
    expected_seq: Option<u32>,
    out: &mut HashMap<u32, Vec<String>>,
) -> Result<bool, NetlinkError> {
    while buf.len() >= 16 {
        let len =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        let msg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if let Some(expected) = expected_seq
            && msg_seq != expected
        {
            return Err(NetlinkError::Malformed(format!(
                "netlink multipart seq mismatch: got {msg_seq}, expected {expected}"
            )));
        }
        if len < 16 || len > buf.len() {
            return Err(NetlinkError::Malformed(format!("invalid nlmsg_len={len}")));
        }

        let msg_body = &buf[16..len];
        match msg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                if msg_body.len() >= 4 {
                    let errno =
                        i32::from_ne_bytes([msg_body[0], msg_body[1], msg_body[2], msg_body[3]]);
                    return Err(NetlinkError::KernelErrno(errno));
                }
                return Err(NetlinkError::Malformed(
                    "unexpected error in dump".to_owned(),
                ));
            }
            RTM_NEWADDR if msg_body.len() >= 8 => {
                let family = msg_body[0];
                let prefix = msg_body[1];
                let ifindex =
                    u32::from_ne_bytes([msg_body[4], msg_body[5], msg_body[6], msg_body[7]]);
                if let Some(cidr) = parse_ifaddrmsg_attrs(family, prefix, &msg_body[8..]) {
                    let list = out.entry(ifindex).or_default();
                    if !list.contains(&cidr) {
                        list.push(cidr);
                    }
                }
            }
            _ => {}
        }

        let aligned = align4(len)
            .ok_or_else(|| NetlinkError::Malformed("nlmsg_len alignment overflow".to_owned()))?;
        if aligned >= buf.len() {
            buf = &[];
            break;
        }
        buf = &buf[aligned..];
    }
    if !buf.is_empty() {
        return Err(NetlinkError::Malformed(format!(
            "truncated trailing netlink header ({} bytes)",
            buf.len()
        )));
    }
    Ok(false)
}

fn parse_ifaddrmsg_attrs(family: u8, prefix: u8, mut attrs: &[u8]) -> Option<String> {
    let mut fallback_addr: Option<IpAddr> = None;
    let mut local_addr: Option<IpAddr> = None;

    while attrs.len() >= 4 {
        let rta_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let rta_type = u16::from_ne_bytes([attrs[2], attrs[3]]);
        if rta_len < 4 || rta_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..rta_len];
        let parsed_ip = match (family, payload.len()) {
            (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                payload[0], payload[1], payload[2], payload[3],
            ))),
            (AF_INET6, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(payload);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        };
        if let Some(ip) = parsed_ip {
            if rta_type == IFA_LOCAL {
                local_addr = Some(ip);
            } else if rta_type == IFA_ADDRESS {
                fallback_addr = Some(ip);
            }
        }
        let Some(step) = align4(rta_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }

    local_addr
        .or(fallback_addr)
        .map(|ip| format!("{ip}/{prefix}"))
}

pub(crate) fn push_nlmsghdr(pkt: &mut Vec<u8>, len: u32, msg_type: u16, flags: u16, seq: u32) {
    pkt.extend_from_slice(&len.to_ne_bytes());
    pkt.extend_from_slice(&msg_type.to_ne_bytes());
    pkt.extend_from_slice(&flags.to_ne_bytes());
    pkt.extend_from_slice(&seq.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
}

pub(crate) fn patch_nlmsg_len(pkt: &mut [u8]) -> Result<(), NetlinkError> {
    let len = u32::try_from(pkt.len())
        .map_err(|_| NetlinkError::Malformed("netlink message length overflow".to_owned()))?;
    pkt[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

pub(crate) fn push_rtattr(
    pkt: &mut Vec<u8>,
    attr_type: u16,
    payload: &[u8],
) -> Result<(), NetlinkError> {
    let raw_len = 4usize
        .checked_add(payload.len())
        .ok_or_else(|| NetlinkError::Malformed("rtattr length overflow".to_owned()))?;
    let rta_len = u16::try_from(raw_len)
        .map_err(|_| NetlinkError::Malformed("rtattr exceeds u16::MAX".to_owned()))?;
    pkt.extend_from_slice(&rta_len.to_ne_bytes());
    pkt.extend_from_slice(&attr_type.to_ne_bytes());
    pkt.extend_from_slice(payload);
    let aligned = align4(raw_len)
        .ok_or_else(|| NetlinkError::Malformed("rtattr alignment overflow".to_owned()))?;
    let pad = aligned.saturating_sub(raw_len);
    pkt.resize(pkt.len().saturating_add(pad), 0);
    Ok(())
}

pub(crate) fn push_rtattr_nested<F>(
    pkt: &mut Vec<u8>,
    attr_type: u16,
    build: F,
) -> Result<(), NetlinkError>
where
    F: FnOnce(&mut Vec<u8>) -> Result<(), NetlinkError>,
{
    let start = pkt.len();
    pkt.extend_from_slice(&0u16.to_ne_bytes());
    pkt.extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
    build(pkt)?;
    let raw_len = pkt.len().saturating_sub(start);
    let rta_len = u16::try_from(raw_len)
        .map_err(|_| NetlinkError::Malformed("nested rtattr exceeds u16::MAX".to_owned()))?;
    pkt[start..start + 2].copy_from_slice(&rta_len.to_ne_bytes());
    let aligned = align4(raw_len)
        .ok_or_else(|| NetlinkError::Malformed("nested rtattr alignment overflow".to_owned()))?;
    let pad = aligned.saturating_sub(raw_len);
    pkt.resize(pkt.len().saturating_add(pad), 0);
    Ok(())
}

const fn align4(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_netlink_addr_and_ack_frames() {
        let get = build_rtm_getaddr_request(7);
        assert_eq!(get.len(), 24);

        let setlink = build_rtm_setlink_request(8, 2, 1500, Some(true)).unwrap();
        assert!(setlink.len() >= 40);
        assert_eq!(
            u32::from_ne_bytes([setlink[24], setlink[25], setlink[26], setlink[27]]),
            IFF_UP
        );
        assert_eq!(
            u32::from_ne_bytes([setlink[28], setlink[29], setlink[30], setlink[31]]),
            IFF_UP
        );

        let down_link = build_rtm_setlink_request(8, 2, 0, Some(false)).unwrap();
        assert_eq!(
            u32::from_ne_bytes([down_link[24], down_link[25], down_link[26], down_link[27]]),
            0
        );
        assert_eq!(
            u32::from_ne_bytes([down_link[28], down_link[29], down_link[30], down_link[31]]),
            IFF_UP
        );

        // None preserves existing IFF_UP flag (`ifi_change == 0`).
        let keep_link = build_rtm_setlink_request(8, 2, 1400, None).unwrap();
        assert_eq!(
            u32::from_ne_bytes([keep_link[28], keep_link[29], keep_link[30], keep_link[31]]),
            0
        );

        // Invalid ifindex (0 or > i32::MAX) fails closed; align4 overflow returns None.
        assert!(matches!(
            build_rtm_setlink_request(1, 0, 1500, None),
            Err(NetlinkError::Malformed(_))
        ));
        assert!(matches!(
            build_rtm_setlink_request(1, u32::MAX, 1500, None),
            Err(NetlinkError::Malformed(_))
        ));
        assert_eq!(align4(usize::MAX), None);
        assert_eq!(align4(5), Some(8));

        let mut newaddr =
            build_rtm_newaddr_request(9, 2, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 24).unwrap();
        let done_offset = newaddr.len();
        push_nlmsghdr(&mut newaddr, 16, NLMSG_DONE, 0, 9);
        assert_eq!(newaddr.len(), done_offset.saturating_add(16));

        let mut map = HashMap::new();
        let done = parse_rtm_getaddr_chunk_for_seq(&newaddr, Some(9), &mut map).unwrap();
        assert!(done);
        assert_eq!(map.get(&2).unwrap(), &vec!["10.0.2.15/24".to_owned()]);

        // Multipart sequence mismatch on SECOND message inside datagram is rejected.
        let mut mixed_seq =
            build_rtm_newaddr_request(9, 2, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 16)), 24).unwrap();
        push_nlmsghdr(&mut mixed_seq, 16, NLMSG_DONE, 0, 99);
        assert!(matches!(
            parse_rtm_getaddr_chunk_for_seq(&mixed_seq, Some(9), &mut map),
            Err(NetlinkError::Malformed(_))
        ));

        let mut ipv6_pkt =
            build_rtm_newaddr_request(10, 3, IpAddr::V6(Ipv6Addr::LOCALHOST), 128).unwrap();
        push_nlmsghdr(&mut ipv6_pkt, 16, NLMSG_DONE, 0, 10);
        let done6 = parse_rtm_getaddr_chunk(&ipv6_pkt, &mut map).unwrap();
        assert!(done6);
        assert_eq!(map.get(&3).unwrap(), &vec!["::1/128".to_owned()]);

        let mut ack = Vec::new();
        push_nlmsghdr(&mut ack, 20, NLMSG_ERROR, 0, 1);
        ack.extend_from_slice(&0i32.to_ne_bytes());
        assert!(parse_netlink_ack(&ack).is_ok());

        ack[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(parse_netlink_ack(&ack), Err(NetlinkError::KernelErrno(-1)));
        assert!(matches!(
            parse_netlink_ack(&[0u8; 8]),
            Err(NetlinkError::Malformed(_))
        ));
        let mut bad_ack = Vec::new();
        push_nlmsghdr(&mut bad_ack, 20, NLMSG_DONE, 0, 1);
        bad_ack.extend_from_slice(&0i32.to_ne_bytes());
        assert!(matches!(
            parse_netlink_ack(&bad_ack),
            Err(NetlinkError::Malformed(_))
        ));

        let mut noop_then_done = Vec::new();
        push_nlmsghdr(&mut noop_then_done, 16, NLMSG_NOOP, 0, 1);
        push_nlmsghdr(&mut noop_then_done, 16, NLMSG_DONE, 0, 1);
        assert!(parse_rtm_getaddr_chunk(&noop_then_done, &mut map).unwrap());

        let mut err_dump = Vec::new();
        push_nlmsghdr(&mut err_dump, 16, NLMSG_ERROR, 0, 1);
        assert!(matches!(
            parse_rtm_getaddr_chunk(&err_dump, &mut map),
            Err(NetlinkError::Malformed(_))
        ));

        let bad_len = vec![4u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_rtm_getaddr_chunk(&bad_len, &mut map),
            Err(NetlinkError::Malformed(_))
        ));

        assert!(matches!(
            parse_rtm_getaddr_chunk(&[1u8, 2, 3, 4, 5], &mut map),
            Err(NetlinkError::Malformed(_))
        ));
        assert!(matches!(
            parse_netlink_ack_for_seq(&ack, Some(99)),
            Err(NetlinkError::Malformed(_))
        ));
        assert!(matches!(
            parse_netlink_ack_for_seq(&ack, Some(1)),
            Err(NetlinkError::KernelErrno(-1))
        ));

        let mock = MockNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            mtus: Mutex::new(HashMap::new()),
            admin_up_calls: Mutex::new(HashMap::new()),
        };
        mock.apply_interface(
            2,
            1420,
            Some(true),
            &[(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 10)), 24)],
        )
        .unwrap();
        assert_eq!(
            mock.dump_addrs().unwrap().get(&2).unwrap(),
            &vec!["10.0.2.15/24".to_owned(), "10.42.0.10/24".to_owned()]
        );
        assert_eq!(mock.reported_mtu(2), Some(1420));
    }

    #[test]
    fn encodes_vlan_wireguard_and_static_route_netlink_frames() {
        let vlan_pkt = build_rtm_newlink_vlan_request(11, 2, 100, "eth0.100").unwrap();
        assert_eq!(u16::from_ne_bytes([vlan_pkt[4], vlan_pkt[5]]), RTM_NEWLINK);
        assert_eq!(
            u32::from_ne_bytes([vlan_pkt[0], vlan_pkt[1], vlan_pkt[2], vlan_pkt[3]]) as usize,
            vlan_pkt.len()
        );
        assert!(vlan_pkt.windows(5).any(|w| w == b"vlan\0"));
        assert!(vlan_pkt.windows(9).any(|w| w == b"eth0.100\0"));

        assert!(build_rtm_newlink_vlan_request(11, 2, 0, "eth0.0").is_err());
        assert!(build_rtm_newlink_vlan_request(11, 2, 4095, "eth0.4095").is_err());
        assert!(build_rtm_newlink_vlan_request(11, 0, 100, "eth0.100").is_err());

        let wg_pkt = build_rtm_newlink_wireguard_request(12, "wg0").unwrap();
        assert!(wg_pkt.windows(10).any(|w| w == b"wireguard\0"));
        assert!(wg_pkt.windows(4).any(|w| w == b"wg0\0"));

        let getlink = build_rtm_getlink_by_name_request(13, "wg0").unwrap();
        assert_eq!(u16::from_ne_bytes([getlink[4], getlink[5]]), RTM_GETLINK);

        // Synthetic RTM_NEWLINK reply with IFLA_LINKINFO -> "wireguard"
        let mut fake_reply = Vec::new();
        push_nlmsghdr(&mut fake_reply, 0, RTM_NEWLINK, 0, 13);
        fake_reply.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
        fake_reply.extend_from_slice(&7i32.to_ne_bytes());
        fake_reply.extend_from_slice(&0u32.to_ne_bytes());
        fake_reply.extend_from_slice(&0u32.to_ne_bytes());
        push_rtattr_nested(&mut fake_reply, IFLA_LINKINFO, |n| {
            push_rtattr(n, IFLA_INFO_KIND, b"wireguard\0")
        })
        .unwrap();
        patch_nlmsg_len(&mut fake_reply).unwrap();
        let (idx, kind) = parse_rtm_link_info_for_seq(&fake_reply, Some(13)).unwrap();
        assert_eq!(idx, 7);
        assert_eq!(kind.as_deref(), Some("wireguard"));

        let route_v4 = build_rtm_newroute_request(
            14,
            2,
            IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5)),
            16,
            IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
            100,
        )
        .unwrap();
        assert_eq!(u16::from_ne_bytes([route_v4[4], route_v4[5]]), RTM_NEWROUTE);
        assert_eq!(route_v4[16], AF_INET);
        assert_eq!(route_v4[17], 16);

        let route_v6_default = build_rtm_newroute_request(
            15,
            2,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
            IpAddr::V6("fe80::1".parse().unwrap()),
            0,
        )
        .unwrap();
        assert_eq!(route_v6_default[16], AF_INET6);
        assert_eq!(route_v6_default[17], 0);

        // IP family mismatch fails closed.
        assert!(
            build_rtm_newroute_request(
                16,
                2,
                IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)),
                16,
                IpAddr::V6("fe80::1".parse().unwrap()),
                10,
            )
            .is_err()
        );

        let rec = RecordingNetlinkDriver::default();
        let vlan_idx = rec.create_vlan_link(2, 100, "eth0.100").unwrap();
        assert!(vlan_idx > 0);
        // Idempotent VLAN creation returns same ifindex.
        assert_eq!(rec.create_vlan_link(2, 100, "eth0.100").unwrap(), vlan_idx);
        assert_eq!(
            rec.get_link_info("eth0.100").unwrap(),
            Some((vlan_idx, Some("vlan".to_owned())))
        );
        let wg_idx = rec.create_wireguard_link("wg0").unwrap();
        assert_eq!(rec.create_wireguard_link("wg0").unwrap(), wg_idx);
        assert_eq!(
            rec.get_link_info("wg0").unwrap(),
            Some((wg_idx, Some("wireguard".to_owned())))
        );
        assert_eq!(rec.get_link_info("missing0").unwrap(), None);
        rec.apply_interface(
            vlan_idx,
            1450,
            Some(true),
            &[(IpAddr::V4(Ipv4Addr::new(10, 0, 100, 2)), 24)],
        )
        .unwrap();
        assert_eq!(rec.reported_mtu(vlan_idx), Some(1450));
        rec.apply_static_routes(
            vlan_idx,
            &[(
                IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)),
                24,
                IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
                50,
            )],
        )
        .unwrap();
        assert_eq!(rec.vlans.lock().unwrap().len(), 1);
        assert_eq!(rec.routes.lock().unwrap().len(), 1);

        // MockNetlinkDriver VLAN/route/WG methods
        let mock2 = MockNetlinkDriver::default();
        let mv = mock2.create_vlan_link(2, 200, "eth0.200").unwrap();
        assert!(mv > 0);
        mock2
            .apply_static_routes(
                mv,
                &[(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                    8,
                    IpAddr::V4(Ipv4Addr::new(10, 0, 200, 1)),
                    10,
                )],
            )
            .unwrap();
        assert!(mock2.create_wireguard_link("wg0").unwrap() > 2000);
        assert_eq!(mock2.get_link_info("wg0").unwrap(), None);

        // Short nlmsg_len in parse_netlink_ack_for_seq & parse_rtm_link_info_for_seq error paths.
        let mut short_nl_ack = Vec::new();
        push_nlmsghdr(&mut short_nl_ack, 16, NLMSG_ERROR, 0, 1);
        short_nl_ack.extend_from_slice(&0i32.to_ne_bytes());
        assert!(matches!(
            parse_netlink_ack_for_seq(&short_nl_ack, Some(1)),
            Err(NetlinkError::Malformed(_))
        ));
        assert!(parse_rtm_link_info_for_seq(&[0u8; 8], None).is_err());
        assert!(parse_rtm_link_info_for_seq(&fake_reply, Some(999)).is_err());
        let mut link_err = Vec::new();
        push_nlmsghdr(&mut link_err, 20, NLMSG_ERROR, 0, 13);
        link_err.extend_from_slice(&(-19i32).to_ne_bytes());
        assert_eq!(
            parse_rtm_link_info_for_seq(&link_err, Some(13)),
            Err(NetlinkError::KernelErrno(-19))
        );

        // Prefix masking & invalid prefix bounds
        assert_eq!(
            mask_ip_prefix(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)), 16),
            IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0))
        );
        assert_eq!(
            mask_ip_prefix(IpAddr::V6("2001:db8:1:2::5".parse().unwrap()), 64),
            IpAddr::V6("2001:db8:1:2::".parse().unwrap())
        );
        assert!(
            validate_route_params(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                33,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
            )
            .is_err()
        );
        assert!(
            validate_route_params(
                IpAddr::V6("fd00::".parse().unwrap()),
                129,
                IpAddr::V6("fe80::1".parse().unwrap())
            )
            .is_err()
        );

        // Unprivileged live RTM_GETLINK check on loopback `lo`.
        let lo_info = LinuxNetlinkDriver.get_link_info("lo").unwrap();
        assert!(lo_info.is_some());
        assert!(
            LinuxNetlinkDriver
                .get_link_info("nonexistent0")
                .unwrap()
                .is_none()
        );

        // Live LinuxNetlinkDriver validation & kernel error paths (safe whether root or unprivileged).
        assert!(LinuxNetlinkDriver.apply_interface(0, 0, None, &[]).is_err());
        assert!(
            LinuxNetlinkDriver
                .create_vlan_link(0, 100, "eth0.100")
                .is_err()
        );
        assert!(
            LinuxNetlinkDriver
                .apply_static_routes(
                    0,
                    &[(
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                        8,
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                        10,
                    )],
                )
                .is_err()
        );
        assert!(LinuxNetlinkDriver.create_wireguard_link("").is_err());
        let lo_idx = lo_info.unwrap().0;
        let _ = LinuxNetlinkDriver.apply_interface(lo_idx, 0, None, &[]);
        // Creating a VLAN named "lo" hits EEXIST (or EPERM) and MUST reject "lo" (kind == None != "vlan").
        assert!(
            LinuxNetlinkDriver
                .create_vlan_link(lo_idx, 100, "lo")
                .is_err()
        );
        assert!(LinuxNetlinkDriver.create_wireguard_link("lo").is_err());
        assert_eq!(LinuxNetlinkDriver.reported_mtu(lo_idx), None);

        // Additional parse_rtm_getaddr_chunk_for_seq & parse_ifaddrmsg_attrs error paths.
        let mut chunk_err = Vec::new();
        push_nlmsghdr(&mut chunk_err, 20, NLMSG_ERROR, 0, 5);
        chunk_err.extend_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(
            parse_rtm_getaddr_chunk_for_seq(&chunk_err, Some(5), &mut HashMap::new()),
            Err(NetlinkError::KernelErrno(-1))
        );
        assert!(parse_rtm_getaddr_chunk_for_seq(&[0u8; 17], None, &mut HashMap::new()).is_err());

        // Additional parse_rtm_link_info_for_seq & parse_ifaddrmsg_attrs branches.
        let mut wrong_type = Vec::new();
        push_nlmsghdr(&mut wrong_type, 32, RTM_GETADDR, 0, 1);
        wrong_type.extend_from_slice(&[0u8; 16]);
        assert!(parse_rtm_link_info_for_seq(&wrong_type, Some(1)).is_err());

        let mut zero_idx = Vec::new();
        push_nlmsghdr(&mut zero_idx, 32, RTM_NEWLINK, 0, 1);
        zero_idx.extend_from_slice(&[0u8; 16]);
        assert!(parse_rtm_link_info_for_seq(&zero_idx, Some(1)).is_err());

        let mut trunc_err_reply = Vec::new();
        push_nlmsghdr(&mut trunc_err_reply, 16, NLMSG_ERROR, 0, 1);
        assert!(parse_rtm_link_info_for_seq(&trunc_err_reply, Some(1)).is_err());

        let mut non_nested_link = Vec::new();
        push_nlmsghdr(&mut non_nested_link, 0, RTM_NEWLINK, 0, 1);
        non_nested_link.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
        non_nested_link.extend_from_slice(&7i32.to_ne_bytes());
        non_nested_link.extend_from_slice(&[0u8; 8]);
        push_rtattr(&mut non_nested_link, IFLA_MTU, &1500u32.to_ne_bytes()).unwrap();
        push_rtattr_nested(&mut non_nested_link, IFLA_LINKINFO, |n| {
            push_rtattr(n, IFLA_INFO_DATA, &[0, 0, 0, 0])
        })
        .unwrap();
        patch_nlmsg_len(&mut non_nested_link).unwrap();
        assert_eq!(
            parse_rtm_link_info_for_seq(&non_nested_link, Some(1)).unwrap(),
            (7, None)
        );
    }

    #[test]
    fn validates_vlan_details_prefix_bounds_and_del_requests() {
        let mut vlan_reply = Vec::new();
        push_nlmsghdr(&mut vlan_reply, 0, RTM_NEWLINK, 0, 42);
        vlan_reply.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
        vlan_reply.extend_from_slice(&100i32.to_ne_bytes());
        vlan_reply.extend_from_slice(&[0u8; 8]);
        push_rtattr(&mut vlan_reply, IFLA_LINK, &2i32.to_ne_bytes()).unwrap();
        push_rtattr_nested(&mut vlan_reply, IFLA_LINKINFO, |n| {
            push_rtattr(n, IFLA_INFO_KIND, b"vlan\0")?;
            push_rtattr_nested(n, IFLA_INFO_DATA, |d| {
                push_rtattr(d, IFLA_VLAN_ID, &100u16.to_ne_bytes())
            })
        })
        .unwrap();
        patch_nlmsg_len(&mut vlan_reply).unwrap();
        let details = parse_rtm_link_details_for_seq(&vlan_reply, Some(42)).unwrap();
        assert_eq!(details.ifindex, 100);
        assert_eq!(details.kind.as_deref(), Some("vlan"));
        assert_eq!(details.parent_ifindex, Some(2));
        assert_eq!(details.vlan_id, Some(100));

        let rec = RecordingNetlinkDriver::default();
        assert_eq!(rec.create_vlan_link(2, 100, "eth0.100").unwrap(), 1100);
        assert_eq!(rec.create_vlan_link(2, 100, "eth0.100").unwrap(), 1100);
        assert!(rec.create_vlan_link(3, 100, "eth0.100").is_err());
        assert!(rec.create_vlan_link(2, 101, "eth0.100").is_err());

        // Reject /0 and out-of-range interface prefixes.
        assert!(
            build_rtm_newaddr_request(1, 2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 0).is_err()
        );
        assert!(
            build_rtm_newaddr_request(1, 2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 33).is_err()
        );
        assert!(
            build_rtm_newaddr_request(1, 2, IpAddr::V6("2001:db8::1".parse().unwrap()), 0).is_err()
        );
        assert!(
            build_rtm_newaddr_request(1, 2, IpAddr::V6("2001:db8::1".parse().unwrap()), 129)
                .is_err()
        );

        let del_addr =
            build_rtm_deladdr_request(9, 2, IpAddr::V6("fd00::1".parse().unwrap()), 64).unwrap();
        assert_eq!(u16::from_ne_bytes([del_addr[4], del_addr[5]]), RTM_DELADDR);
        let del_route = build_rtm_delroute_request(
            10,
            2,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
            IpAddr::V6("fe80::1".parse().unwrap()),
            100,
        )
        .unwrap();
        assert_eq!(
            u16::from_ne_bytes([del_route[4], del_route[5]]),
            RTM_DELROUTE
        );
    }
}
