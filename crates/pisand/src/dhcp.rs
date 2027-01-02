// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust RFC 2131/2132 DHCPv4 codec, UDP/mock transport, lease persistence, and renewal loop.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SystemRandom, generate};
use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow, unlinkat_in_dir};
use ibitus_cotis_rt::now_unix_ms;
use nix::sys::socket::setsockopt;
use nix::sys::socket::sockopt::BindToDevice;
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat, renameat};
use rustix::net::sockopt::{set_socket_broadcast, set_socket_reuseaddr};
use rustix::net::{AddressFamily, SocketFlags, SocketType, bind, socket_with};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::dns::DnsManager;
use crate::netlink::NetlinkDriver;
use crate::wg_netlink::ensure_private_pisan_dir;

/// DHCPv4 wire magic cookie (RFC 2132).
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_FIXED_HEADER_LEN: usize = 236;
const DHCP_MIN_PACKET_LEN: usize = DHCP_FIXED_HEADER_LEN + 4;
const MAX_DHCP_PACKET_BYTES: usize = 4096;

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;
const FLAG_BROADCAST: u16 = 0x8000;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_RENEWAL_T1: u8 = 58;
const OPT_REBINDING_T2: u8 = 59;
const OPT_END: u8 = 255;

/// Default initial DHCPv4 discovery timeout during `ConfigureInterface`.
pub const DEFAULT_DHCP_INITIAL_TIMEOUT: Duration = Duration::from_millis(750);
const DEFAULT_LEASE_SECS: u32 = 3600;
const MIN_LEASE_SECS: u32 = 3;
const MIN_RENEW_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ACTIVE_DHCP_TASKS: usize = 64;
const MAX_STATE_JSON_BYTES: usize = 1024 * 1024;

fn is_valid_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
        && ip.octets()[0] < 240
}

fn is_valid_dns_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
}

fn server_id_matches(expected: Option<Ipv4Addr>, actual: Option<Ipv4Addr>) -> bool {
    match (expected, actual) {
        (Some(exp), Some(got)) => exp == got,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Errors raised during DHCPv4 encoding, decoding, transport, or persistence.
#[derive(Debug, Error)]
pub enum DhcpError {
    /// Malformed or truncated DHCPv4 packet.
    #[error("malformed DHCPv4 message: {0}")]
    Malformed(String),
    /// Socket or I/O error.
    #[error("DHCPv4 transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Lease persistence or netlink programming error.
    #[error("DHCPv4 application error: {0}")]
    Apply(String),
}

/// RFC 2132 option 53 DHCPv4 message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DhcpMessageType {
    /// Client broadcast to locate available servers.
    Discover = 1,
    /// Server response offering configuration parameters.
    Offer = 2,
    /// Client request accepting offered parameters or renewing a lease.
    Request = 3,
    /// Client notice that offered address is already in use.
    Decline = 4,
    /// Server confirmation committing the lease.
    Ack = 5,
    /// Server rejection of client's lease request.
    Nak = 6,
    /// Client relinquishing its lease.
    Release = 7,
}

impl DhcpMessageType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            _ => None,
        }
    }
}

/// Parsed RFC 2131/2132 DHCPv4 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    /// BOOTP opcode (`1` = request, `2` = reply).
    pub op: u8,
    /// Transaction identifier.
    pub xid: u32,
    /// BOOTP flags (`0x8000` broadcast).
    pub flags: u16,
    /// Client IP address (`ciaddr`).
    pub ciaddr: Ipv4Addr,
    /// Offered/assigned client IP address (`yiaddr`).
    pub yiaddr: Ipv4Addr,
    /// Client Ethernet MAC address (`chaddr[0..6]`).
    pub mac: [u8; 6],
    /// DHCP message type (option 53).
    pub msg_type: DhcpMessageType,
    /// Subnet mask (option 1).
    pub subnet_mask: Option<Ipv4Addr>,
    /// Default routers / gateways (option 3).
    pub routers: Vec<Ipv4Addr>,
    /// DNS resolvers (option 6).
    pub dns_servers: Vec<Ipv4Addr>,
    /// Requested IP address (option 50).
    pub requested_ip: Option<Ipv4Addr>,
    /// Lease duration in seconds (option 51).
    pub lease_time_secs: Option<u32>,
    /// Server identifier IP (option 54).
    pub server_id: Option<Ipv4Addr>,
    /// T1 renewal time in seconds (option 58).
    pub t1_secs: Option<u32>,
    /// T2 rebinding time in seconds (option 59).
    pub t2_secs: Option<u32>,
}

impl DhcpMessage {
    /// Constructs a DHCPv4 `DISCOVER` packet for `mac` and `xid`.
    #[must_use]
    pub fn discover(mac: [u8; 6], xid: u32) -> Self {
        Self {
            op: BOOTREQUEST,
            xid,
            flags: FLAG_BROADCAST,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            mac,
            msg_type: DhcpMessageType::Discover,
            subnet_mask: None,
            routers: Vec::new(),
            dns_servers: Vec::new(),
            requested_ip: None,
            lease_time_secs: None,
            server_id: None,
            t1_secs: None,
            t2_secs: None,
        }
    }

    /// Constructs a DHCPv4 `REQUEST` (selecting an `OFFER` or `RENEW`ing when `ciaddr != 0.0.0.0`).
    #[must_use]
    pub fn request(
        mac: [u8; 6],
        xid: u32,
        requested_ip: Ipv4Addr,
        server_id: Option<Ipv4Addr>,
        ciaddr: Ipv4Addr,
    ) -> Self {
        let is_renew = !ciaddr.is_unspecified();
        Self {
            op: BOOTREQUEST,
            xid,
            flags: if is_renew { 0 } else { FLAG_BROADCAST },
            ciaddr,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            mac,
            msg_type: DhcpMessageType::Request,
            subnet_mask: None,
            routers: Vec::new(),
            dns_servers: Vec::new(),
            requested_ip: if is_renew { None } else { Some(requested_ip) },
            lease_time_secs: None,
            server_id: if is_renew { None } else { server_id },
            t1_secs: None,
            t2_secs: None,
        }
    }

    /// Serializes this message into a wire-format RFC 2131/2132 UDP payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; DHCP_FIXED_HEADER_LEN];
        buf[0] = self.op;
        buf[1] = HTYPE_ETHERNET;
        buf[2] = HLEN_ETHERNET;
        buf[3] = 0;
        buf[4..8].copy_from_slice(&self.xid.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf[12..16].copy_from_slice(&self.ciaddr.octets());
        buf[16..20].copy_from_slice(&self.yiaddr.octets());
        buf[28..34].copy_from_slice(&self.mac);
        buf.extend_from_slice(&DHCP_MAGIC_COOKIE);

        buf.extend_from_slice(&[OPT_MSG_TYPE, 1, self.msg_type as u8]);
        if let Some(req_ip) = self.requested_ip {
            buf.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
            buf.extend_from_slice(&req_ip.octets());
        }
        if let Some(sid) = self.server_id {
            buf.extend_from_slice(&[OPT_SERVER_ID, 4]);
            buf.extend_from_slice(&sid.octets());
        }
        if let Some(mask) = self.subnet_mask {
            buf.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
            buf.extend_from_slice(&mask.octets());
        }
        if !self.routers.is_empty() {
            let count = self.routers.len().min(63);
            buf.push(OPT_ROUTER);
            buf.push(u8::try_from(count * 4).unwrap_or(4));
            for r in self.routers.iter().take(count) {
                buf.extend_from_slice(&r.octets());
            }
        }
        if !self.dns_servers.is_empty() {
            let count = self.dns_servers.len().min(63);
            buf.push(OPT_DNS);
            buf.push(u8::try_from(count * 4).unwrap_or(4));
            for d in self.dns_servers.iter().take(count) {
                buf.extend_from_slice(&d.octets());
            }
        }
        if let Some(lease) = self.lease_time_secs {
            buf.extend_from_slice(&[OPT_LEASE_TIME, 4]);
            buf.extend_from_slice(&lease.to_be_bytes());
        }
        if let Some(t1) = self.t1_secs {
            buf.extend_from_slice(&[OPT_RENEWAL_T1, 4]);
            buf.extend_from_slice(&t1.to_be_bytes());
        }
        if let Some(t2) = self.t2_secs {
            buf.extend_from_slice(&[OPT_REBINDING_T2, 4]);
            buf.extend_from_slice(&t2.to_be_bytes());
        }
        if self.op == BOOTREQUEST {
            buf.extend_from_slice(&[
                OPT_PARAM_REQ_LIST,
                6,
                OPT_SUBNET_MASK,
                OPT_ROUTER,
                OPT_DNS,
                OPT_LEASE_TIME,
                OPT_RENEWAL_T1,
                OPT_REBINDING_T2,
            ]);
        }
        buf.push(OPT_END);
        buf
    }

    /// Strictly parses a bounded RFC 2131/2132 DHCPv4 packet.
    pub fn decode(raw: &[u8]) -> Result<Self, DhcpError> {
        if raw.len() < DHCP_MIN_PACKET_LEN || raw.len() > MAX_DHCP_PACKET_BYTES {
            return Err(DhcpError::Malformed(format!(
                "DHCPv4 packet length {} out of bounds ({DHCP_MIN_PACKET_LEN}..={MAX_DHCP_PACKET_BYTES})",
                raw.len()
            )));
        }
        if raw[236..240] != DHCP_MAGIC_COOKIE {
            return Err(DhcpError::Malformed(
                "missing RFC 2132 DHCPv4 magic cookie".to_owned(),
            ));
        }
        let op = raw[0];
        if op != BOOTREQUEST && op != BOOTREPLY {
            return Err(DhcpError::Malformed(format!("invalid BOOTP op {op}")));
        }
        let xid = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let flags = u16::from_be_bytes([raw[10], raw[11]]);
        let ciaddr = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let yiaddr = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
        let mac = [raw[28], raw[29], raw[30], raw[31], raw[32], raw[33]];

        let mut msg_type: Option<DhcpMessageType> = None;
        let mut subnet_mask: Option<Ipv4Addr> = None;
        let mut routers = Vec::new();
        let mut dns_servers = Vec::new();
        let mut requested_ip: Option<Ipv4Addr> = None;
        let mut lease_time_secs: Option<u32> = None;
        let mut server_id: Option<Ipv4Addr> = None;
        let mut t1_secs: Option<u32> = None;
        let mut t2_secs: Option<u32> = None;

        let opts = &raw[240..];
        let mut idx = 0usize;
        while idx < opts.len() {
            let code = opts[idx];
            idx = idx.saturating_add(1);
            if code == OPT_PAD {
                continue;
            }
            if code == OPT_END {
                break;
            }
            if idx >= opts.len() {
                return Err(DhcpError::Malformed(
                    "truncated DHCPv4 option length".to_owned(),
                ));
            }
            let len = usize::from(opts[idx]);
            idx = idx.saturating_add(1);
            if idx.saturating_add(len) > opts.len() {
                return Err(DhcpError::Malformed(format!(
                    "DHCPv4 option {code} length {len} exceeds packet bounds"
                )));
            }
            let val = &opts[idx..idx + len];
            idx = idx.saturating_add(len);

            match code {
                OPT_MSG_TYPE => {
                    if len != 1 {
                        return Err(DhcpError::Malformed(
                            "DHCP option 53 must be 1 byte".to_owned(),
                        ));
                    }
                    msg_type = DhcpMessageType::from_u8(val[0]);
                }
                OPT_SUBNET_MASK if len == 4 => {
                    subnet_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_ROUTER if len >= 4 && len.is_multiple_of(4) => {
                    for chunk in val.as_chunks::<4>().0 {
                        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                        if is_valid_unicast_ipv4(ip) && !routers.contains(&ip) {
                            routers.push(ip);
                        }
                    }
                }
                OPT_DNS if len >= 4 && len.is_multiple_of(4) => {
                    for chunk in val.as_chunks::<4>().0 {
                        let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                        if is_valid_dns_ipv4(ip) && !dns_servers.contains(&ip) {
                            dns_servers.push(ip);
                        }
                    }
                }
                OPT_REQUESTED_IP if len == 4 => {
                    requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_LEASE_TIME if len == 4 => {
                    lease_time_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                OPT_SERVER_ID if len == 4 => {
                    server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_RENEWAL_T1 if len == 4 => {
                    t1_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                OPT_REBINDING_T2 if len == 4 => {
                    t2_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                _ => {}
            }
        }

        let msg_type = msg_type.ok_or_else(|| {
            DhcpError::Malformed("missing DHCP option 53 message type".to_owned())
        })?;
        Ok(Self {
            op,
            xid,
            flags,
            ciaddr,
            yiaddr,
            mac,
            msg_type,
            subnet_mask,
            routers,
            dns_servers,
            requested_ip,
            lease_time_secs,
            server_id,
            t1_secs,
            t2_secs,
        })
    }
}

/// Active DHCPv4 lease acquired for an interface and persisted to `dhcp-leases.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpLease {
    /// Interface name (e.g. `eth0`).
    pub interface_name: String,
    /// Assigned IPv4 address.
    pub ipv4_addr: Ipv4Addr,
    /// Subnet prefix length derived from option 1 (`0..=32`).
    pub prefix_len: u8,
    /// Default gateway from option 3 if provided.
    pub gateway: Option<Ipv4Addr>,
    /// DNS resolvers from option 6.
    pub dns_servers: Vec<Ipv4Addr>,
    /// DHCP server identifier (option 54).
    pub server_id: Option<Ipv4Addr>,
    /// Lease lifetime in seconds.
    pub lease_secs: u32,
    /// T1 renewal interval in seconds.
    pub t1_secs: u32,
    /// T2 rebinding interval in seconds.
    pub t2_secs: u32,
    /// Unix epoch timestamp in milliseconds when the lease was acquired/renewed.
    pub acquired_unix_ms: u64,
}

/// Parameters for a DHCPv4 `REQUEST` / `RENEW` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpRequestParams {
    /// Client Ethernet MAC address.
    pub mac: [u8; 6],
    /// Transaction identifier.
    pub xid: u32,
    /// Requested IPv4 address (option 50 when selecting an OFFER).
    pub requested_ip: Ipv4Addr,
    /// Server identifier IP (option 54 when selecting an OFFER).
    pub server_id: Option<Ipv4Addr>,
    /// Client IP address (`ciaddr`, non-zero during `RENEW`).
    pub ciaddr: Ipv4Addr,
    /// Exchange timeout.
    pub timeout: Duration,
}

/// Abstract DHCPv4 transport enabling live UDP sockets and deterministic mock/loopback tests.
#[tonic::async_trait]
pub trait DhcpTransport: Send + Sync {
    /// Sends `DISCOVER` and waits up to `timeout` for a matching `OFFER`.
    async fn discover(
        &self,
        iface: &str,
        mac: [u8; 6],
        xid: u32,
        timeout: Duration,
    ) -> Result<Option<DhcpMessage>, DhcpError>;

    /// Sends `REQUEST` (selecting an `OFFER` or renewing when `ciaddr != 0.0.0.0`) and waits up to
    /// `timeout` for a matching `ACK`/`NAK`.
    async fn request(
        &self,
        iface: &str,
        params: &DhcpRequestParams,
    ) -> Result<Option<DhcpMessage>, DhcpError>;
}

/// Pure-Rust UDP DHCPv4 transport (`0.0.0.0:68` -> `255.255.255.255:67` in production, or
/// configurable bind/target socket addresses for loopback integration testing).
#[derive(Debug, Clone)]
pub struct UdpDhcpTransport {
    bind_addr: SocketAddr,
    server_addr: SocketAddr,
    broadcast: bool,
    bind_to_device: bool,
}

impl Default for UdpDhcpTransport {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)),
            server_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 67)),
            broadcast: true,
            bind_to_device: true,
        }
    }
}

impl UdpDhcpTransport {
    /// Creates a loopback-friendly UDP transport binding `127.0.0.1:0` and targeting `server_addr`.
    #[must_use]
    pub fn with_loopback_server(server_addr: SocketAddr) -> Self {
        Self {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            server_addr,
            broadcast: false,
            bind_to_device: false,
        }
    }

    async fn exchange(
        &self,
        iface: &str,
        pkt: &DhcpMessage,
        expected: &[DhcpMessageType],
        timeout: Duration,
    ) -> Result<Option<DhcpMessage>, DhcpError> {
        let fd = socket_with(
            AddressFamily::INET,
            SocketType::DGRAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        set_socket_reuseaddr(&fd, true)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        if self.bind_to_device {
            setsockopt(&fd, BindToDevice, &OsString::from(iface))
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
        }
        if self.broadcast {
            set_socket_broadcast(&fd, true)
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        }
        bind(&fd, &self.bind_addr)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        let sock = UdpSocket::from_std(std::net::UdpSocket::from(fd))?;
        let encoded = pkt.encode();
        sock.send_to(&encoded, self.server_addr).await?;

        let expected_port = self.server_addr.port();
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = vec![0u8; MAX_DHCP_PACKET_BYTES];
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(now);
            let recv_res = tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await;
            let Ok(Ok((n, peer))) = recv_res else {
                return Ok(None);
            };
            if peer.port() != expected_port {
                continue;
            }
            let Ok(reply) = DhcpMessage::decode(&buf[..n]) else {
                continue;
            };
            if reply.op == BOOTREPLY
                && reply.xid == pkt.xid
                && reply.mac == pkt.mac
                && expected.contains(&reply.msg_type)
            {
                return Ok(Some(reply));
            }
        }
    }
}

#[tonic::async_trait]
impl DhcpTransport for UdpDhcpTransport {
    async fn discover(
        &self,
        iface: &str,
        mac: [u8; 6],
        xid: u32,
        timeout: Duration,
    ) -> Result<Option<DhcpMessage>, DhcpError> {
        let msg = DhcpMessage::discover(mac, xid);
        self.exchange(iface, &msg, &[DhcpMessageType::Offer], timeout)
            .await
    }

    async fn request(
        &self,
        iface: &str,
        params: &DhcpRequestParams,
    ) -> Result<Option<DhcpMessage>, DhcpError> {
        let msg = DhcpMessage::request(
            params.mac,
            params.xid,
            params.requested_ip,
            params.server_id,
            params.ciaddr,
        );
        self.exchange(
            iface,
            &msg,
            &[DhcpMessageType::Ack, DhcpMessageType::Nak],
            params.timeout,
        )
        .await
    }
}

/// Deterministic in-memory DHCPv4 server mock for unit and UDS integration tests.
#[derive(Debug)]
pub struct MockDhcpTransport {
    /// Offered IPv4 address.
    pub offered_ip: Ipv4Addr,
    /// Subnet mask (option 1).
    pub subnet_mask: Ipv4Addr,
    /// Default gateway (option 3).
    pub gateway: Option<Ipv4Addr>,
    /// DNS servers (option 6).
    pub dns_servers: Vec<Ipv4Addr>,
    /// Server identifier (option 54).
    pub server_id: Ipv4Addr,
    /// Lease lifetime in seconds.
    pub lease_secs: u32,
    /// Optional T1 override for renewal testing.
    pub t1_secs: Option<u32>,
    /// Count of `REQUEST` packets handled.
    pub request_calls: Mutex<u32>,
}

impl Default for MockDhcpTransport {
    fn default() -> Self {
        Self {
            offered_ip: Ipv4Addr::new(10, 88, 0, 50),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Some(Ipv4Addr::new(10, 88, 0, 1)),
            dns_servers: vec![Ipv4Addr::new(10, 88, 0, 2)],
            server_id: Ipv4Addr::new(10, 88, 0, 1),
            lease_secs: 3600,
            t1_secs: None,
            request_calls: Mutex::new(0),
        }
    }
}

#[tonic::async_trait]
impl DhcpTransport for MockDhcpTransport {
    async fn discover(
        &self,
        _iface: &str,
        mac: [u8; 6],
        xid: u32,
        _timeout: Duration,
    ) -> Result<Option<DhcpMessage>, DhcpError> {
        Ok(Some(DhcpMessage {
            op: BOOTREPLY,
            xid,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: self.offered_ip,
            mac,
            msg_type: DhcpMessageType::Offer,
            subnet_mask: Some(self.subnet_mask),
            routers: self.gateway.into_iter().collect(),
            dns_servers: self.dns_servers.clone(),
            requested_ip: None,
            lease_time_secs: Some(self.lease_secs),
            server_id: Some(self.server_id),
            t1_secs: self.t1_secs,
            t2_secs: None,
        }))
    }

    async fn request(
        &self,
        _iface: &str,
        params: &DhcpRequestParams,
    ) -> Result<Option<DhcpMessage>, DhcpError> {
        if let Ok(mut g) = self.request_calls.lock() {
            *g = g.saturating_add(1);
        }
        Ok(Some(DhcpMessage {
            op: BOOTREPLY,
            xid: params.xid,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: self.offered_ip,
            mac: params.mac,
            msg_type: DhcpMessageType::Ack,
            subnet_mask: Some(self.subnet_mask),
            routers: self.gateway.into_iter().collect(),
            dns_servers: self.dns_servers.clone(),
            requested_ip: None,
            lease_time_secs: Some(self.lease_secs),
            server_id: Some(self.server_id),
            t1_secs: self.t1_secs,
            t2_secs: None,
        }))
    }
}

#[derive(Clone)]
struct AppliedDhcpState {
    ifindex: u32,
    ipv4_addr: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    netlink: Arc<dyn NetlinkDriver>,
}

/// Manages bounded initial DHCPv4 acquisition and cancellable background renewal tasks per
/// interface, persisting active leases in `<state_dir>/pisan/dhcp-leases.json`.
#[derive(Debug)]
pub struct DhcpManager {
    state_dir: PathBuf,
    tasks: Mutex<HashMap<String, JoinHandle<()>>>,
    iface_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    applied: Arc<Mutex<HashMap<String, AppliedDhcpState>>>,
    lease_lock: Mutex<()>,
}

impl Drop for DhcpManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tasks.lock() {
            for (_, handle) in guard.drain() {
                handle.abort();
            }
        }
    }
}

/// Configuration bundle passed to [`DhcpManager::start_or_reconfigure`].
pub struct DhcpStartConfig {
    /// Target interface name.
    pub iface: String,
    /// Target kernel interface index.
    pub ifindex: u32,
    /// Interface Ethernet MAC address.
    pub mac: [u8; 6],
    /// Bounded initial discovery timeout.
    pub initial_timeout: Duration,
    /// DHCPv4 transport.
    pub transport: Arc<dyn DhcpTransport>,
    /// Netlink driver.
    pub netlink: Arc<dyn NetlinkDriver>,
    /// Per-interface DNS manager.
    pub dns: Arc<DnsManager>,
}

impl DhcpManager {
    /// Creates a `DhcpManager` persisting leases under `<state_dir>/pisan/dhcp-leases.json`.
    #[must_use]
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            tasks: Mutex::new(HashMap::new()),
            iface_locks: Mutex::new(HashMap::new()),
            applied: Arc::new(Mutex::new(HashMap::new())),
            lease_lock: Mutex::new(()),
        }
    }

    fn interface_lock(&self, iface: &str) -> Arc<tokio::sync::Mutex<()>> {
        if let Ok(mut guard) = self.iface_locks.lock() {
            return Arc::clone(
                guard
                    .entry(iface.to_owned())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            );
        }
        Arc::new(tokio::sync::Mutex::new(()))
    }

    /// Returns the path to `dhcp-leases.json`.
    #[must_use]
    pub fn leases_path(&self) -> PathBuf {
        self.state_dir.join("pisan/dhcp-leases.json")
    }

    /// Loads persisted DHCPv4 leases keyed by interface name.
    pub fn load_leases(&self) -> Result<BTreeMap<String, DhcpLease>, DhcpError> {
        let _guard = self
            .lease_lock
            .lock()
            .map_err(|_| DhcpError::Apply("DHCP lease lock poisoned".to_owned()))?;
        self.read_leases_unlocked()
    }

    /// Returns the number of currently tracked background DHCPv4 tasks.
    #[must_use]
    pub fn active_task_count(&self) -> usize {
        self.tasks.lock().map_or(0, |g| g.len())
    }

    /// Cancels any existing DHCPv4 task for `cfg.iface`, performs one bounded discovery attempt,
    /// applies any acquired lease, and spawns the background renewal/retry loop.
    pub async fn start_or_reconfigure(
        self: &Arc<Self>,
        cfg: DhcpStartConfig,
    ) -> Result<Option<DhcpLease>, DhcpError> {
        let DhcpStartConfig {
            iface,
            ifindex,
            mac,
            initial_timeout,
            transport,
            netlink,
            dns,
        } = cfg;
        let iface_mutex = self.interface_lock(&iface);
        let _iface_guard = iface_mutex.lock().await;
        if let Ok(guard) = self.tasks.lock()
            && !guard.contains_key(&iface)
            && guard.len() >= MAX_ACTIVE_DHCP_TASKS
        {
            return Err(DhcpError::Apply(format!(
                "maximum active DHCPv4 task limit ({MAX_ACTIVE_DHCP_TASKS}) reached"
            )));
        }
        self.cancel_task(&iface).await;

        let acquired = acquire_once(
            &iface,
            ifindex,
            mac,
            initial_timeout,
            &*transport,
            &netlink,
            &dns,
        )
        .await?;
        let prev_applied = self.applied.lock().ok().and_then(|mut g| g.remove(&iface));
        if let Some(ref next_lease) = acquired {
            if let Some(ref old) = prev_applied {
                remove_stale_dhcp_delta(old, Some(next_lease)).await;
            }
            if let Ok(mut g) = self.applied.lock() {
                g.insert(
                    iface.clone(),
                    AppliedDhcpState {
                        ifindex,
                        ipv4_addr: next_lease.ipv4_addr,
                        prefix_len: next_lease.prefix_len,
                        gateway: next_lease.gateway,
                        netlink: Arc::clone(&netlink),
                    },
                );
            }
        } else if let Some(ref old) = prev_applied {
            remove_stale_dhcp_delta(old, None).await;
        }
        if let Some(lease_to_save) = acquired.clone() {
            let mgr_save = Arc::clone(self);
            tokio::task::spawn_blocking(move || mgr_save.upsert_lease(&lease_to_save))
                .await
                .map_err(|e| DhcpError::Apply(format!("DHCP lease save join error: {e}")))??;
        }

        let mgr = Arc::clone(self);
        let iface_bg = iface.clone();
        let mut current_lease = acquired.clone();
        let handle = tokio::spawn(async move {
            let mut backoff_secs = 2u64;
            loop {
                let wait_dur = match current_lease.as_ref() {
                    Some(l) => Duration::from_secs(u64::from(l.t1_secs)).max(MIN_RENEW_INTERVAL),
                    None => Duration::from_secs(backoff_secs),
                };
                tokio::time::sleep(wait_dur).await;

                if let Some(existing) = current_lease.as_ref() {
                    let expires_ms = existing
                        .acquired_unix_ms
                        .saturating_add(u64::from(existing.lease_secs).saturating_mul(1_000));
                    if now_unix_ms() >= expires_ms {
                        clear_lease_and_netlink(&mgr, &iface_bg, &dns).await;
                        current_lease = None;
                    }
                }

                if let Some(existing) = current_lease.as_ref() {
                    let xid = next_xid();
                    let req_params = DhcpRequestParams {
                        mac,
                        xid,
                        requested_ip: existing.ipv4_addr,
                        server_id: existing.server_id,
                        ciaddr: existing.ipv4_addr,
                        timeout: initial_timeout,
                    };
                    match transport.request(&iface_bg, &req_params).await {
                        Ok(Some(ack)) if ack.msg_type == DhcpMessageType::Ack => {
                            if ack.yiaddr == existing.ipv4_addr
                                && server_id_matches(existing.server_id, ack.server_id)
                                && let Ok(next_lease) = lease_from_ack(&iface_bg, &ack)
                                && apply_lease_to_system(&next_lease, ifindex, &netlink, &dns)
                                    .await
                                    .is_ok()
                            {
                                let prev = mgr
                                    .applied
                                    .lock()
                                    .ok()
                                    .and_then(|mut g| g.remove(&iface_bg));
                                if let Some(ref old) = prev {
                                    remove_stale_dhcp_delta(old, Some(&next_lease)).await;
                                }
                                if let Ok(mut g) = mgr.applied.lock() {
                                    g.insert(
                                        iface_bg.clone(),
                                        AppliedDhcpState {
                                            ifindex,
                                            ipv4_addr: next_lease.ipv4_addr,
                                            prefix_len: next_lease.prefix_len,
                                            gateway: next_lease.gateway,
                                            netlink: Arc::clone(&netlink),
                                        },
                                    );
                                }
                                let mgr_save = Arc::clone(&mgr);
                                let lease_save = next_lease.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    mgr_save.upsert_lease(&lease_save)
                                })
                                .await;
                                current_lease = Some(next_lease);
                                backoff_secs = 2;
                                continue;
                            }
                        }
                        Ok(Some(nak)) if nak.msg_type == DhcpMessageType::Nak => {
                            clear_lease_and_netlink(&mgr, &iface_bg, &dns).await;
                            current_lease = None;
                        }
                        _ => {}
                    }
                }

                match acquire_once(
                    &iface_bg,
                    ifindex,
                    mac,
                    initial_timeout,
                    &*transport,
                    &netlink,
                    &dns,
                )
                .await
                {
                    Ok(Some(next_lease)) => {
                        let prev = mgr
                            .applied
                            .lock()
                            .ok()
                            .and_then(|mut g| g.remove(&iface_bg));
                        if let Some(ref old) = prev {
                            remove_stale_dhcp_delta(old, Some(&next_lease)).await;
                        }
                        if let Ok(mut g) = mgr.applied.lock() {
                            g.insert(
                                iface_bg.clone(),
                                AppliedDhcpState {
                                    ifindex,
                                    ipv4_addr: next_lease.ipv4_addr,
                                    prefix_len: next_lease.prefix_len,
                                    gateway: next_lease.gateway,
                                    netlink: Arc::clone(&netlink),
                                },
                            );
                        }
                        let mgr_save = Arc::clone(&mgr);
                        let lease_save = next_lease.clone();
                        let _ =
                            tokio::task::spawn_blocking(move || mgr_save.upsert_lease(&lease_save))
                                .await;
                        current_lease = Some(next_lease);
                        backoff_secs = 2;
                    }
                    _ => {
                        backoff_secs = (backoff_secs.saturating_mul(2)).min(60);
                    }
                }
            }
        });

        if let Ok(mut guard) = self.tasks.lock() {
            if let Some(prev) = guard.insert(iface, handle) {
                prev.abort();
            }
        } else {
            handle.abort();
        }
        Ok(acquired)
    }

    /// Resumes background renewal loops for persisted DHCPv4 leases after daemon restart.
    pub async fn resume_persisted_leases(
        self: &Arc<Self>,
        sys_net_root: &Path,
        transport: &Arc<dyn DhcpTransport>,
        netlink: &Arc<dyn NetlinkDriver>,
        dns: &Arc<DnsManager>,
        initial_timeout: Duration,
    ) -> Result<usize, DhcpError> {
        let leases = self.load_leases()?;
        let mut resumed = 0usize;
        for (iface, lease) in leases {
            let nl = Arc::clone(netlink);
            let iface_lookup = iface.clone();
            let link_info = tokio::task::spawn_blocking(move || nl.get_link_info(&iface_lookup))
                .await
                .map_err(|e| {
                    DhcpError::Apply(format!("DHCP resume link lookup join error: {e}"))
                })?;
            let ifindex = match link_info {
                Ok(Some((idx, _))) => idx,
                Ok(None) => {
                    let sysfs_ifindex = sys_net_root.join(&iface).join("ifindex");
                    let Ok(raw) = fs::read_to_string(&sysfs_ifindex) else {
                        continue;
                    };
                    let Ok(parsed) = raw.trim().parse::<u32>() else {
                        continue;
                    };
                    if parsed == 0 {
                        continue;
                    }
                    parsed
                }
                Err(_) => continue,
            };
            let expires_ms = lease
                .acquired_unix_ms
                .saturating_add(u64::from(lease.lease_secs).saturating_mul(1_000));
            if let Ok(mut g) = self.applied.lock() {
                g.insert(
                    iface.clone(),
                    AppliedDhcpState {
                        ifindex,
                        ipv4_addr: lease.ipv4_addr,
                        prefix_len: lease.prefix_len,
                        gateway: lease.gateway,
                        netlink: Arc::clone(netlink),
                    },
                );
            }
            if now_unix_ms() >= expires_ms {
                clear_lease_and_netlink(self, &iface, dns).await;
            }
            let mac = read_interface_mac(sys_net_root, &iface);
            let _ = self
                .start_or_reconfigure(DhcpStartConfig {
                    iface,
                    ifindex,
                    mac,
                    initial_timeout,
                    transport: Arc::clone(transport),
                    netlink: Arc::clone(netlink),
                    dns: Arc::clone(dns),
                })
                .await?;
            resumed = resumed.saturating_add(1);
        }
        Ok(resumed)
    }

    /// Cancels any active DHCPv4 task for `iface`, removes its tracked address/default route,
    /// clears its dynamic DNS resolvers, and removes its persisted lease entry off the Tokio reactor.
    pub async fn stop_interface(
        self: &Arc<Self>,
        iface: &str,
        dns: &Arc<DnsManager>,
    ) -> Result<(), DhcpError> {
        let iface_mutex = self.interface_lock(iface);
        let _iface_guard = iface_mutex.lock().await;
        self.cancel_task(iface).await;
        clear_lease_and_netlink(self, iface, dns).await;
        drop(_iface_guard);
        if let Ok(mut guard) = self.iface_locks.lock()
            && guard
                .get(iface)
                .is_some_and(|entry| Arc::strong_count(entry) == 2)
        {
            guard.remove(iface);
        }
        Ok(())
    }

    /// Aborts all active background DHCPv4 tasks (used on daemon shutdown).
    pub async fn shutdown_all(&self) {
        let handles: Vec<JoinHandle<()>> = {
            let Ok(mut guard) = self.tasks.lock() else {
                return;
            };
            guard.drain().map(|(_, h)| h).collect()
        };
        for h in handles {
            h.abort();
            let _ = h.await;
        }
    }

    async fn cancel_task(&self, iface: &str) {
        let existing = self.tasks.lock().ok().and_then(|mut g| g.remove(iface));
        if let Some(handle) = existing {
            handle.abort();
            let _ = handle.await;
        }
    }

    fn upsert_lease(&self, lease: &DhcpLease) -> Result<(), DhcpError> {
        let _guard = self
            .lease_lock
            .lock()
            .map_err(|_| DhcpError::Apply("DHCP lease lock poisoned".to_owned()))?;
        let mut map = self.read_leases_unlocked()?;
        map.insert(lease.interface_name.clone(), lease.clone());
        self.write_leases_unlocked(&map)
    }

    fn remove_lease(&self, iface: &str) -> Result<(), DhcpError> {
        let _guard = self
            .lease_lock
            .lock()
            .map_err(|_| DhcpError::Apply("DHCP lease lock poisoned".to_owned()))?;
        let mut map = self.read_leases_unlocked()?;
        if map.remove(iface).is_some() {
            self.write_leases_unlocked(&map)?;
        }
        Ok(())
    }

    fn read_leases_unlocked(&self) -> Result<BTreeMap<String, DhcpLease>, DhcpError> {
        let path = self.leases_path();
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let file_name = path
            .components()
            .next_back()
            .and_then(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .ok_or_else(|| DhcpError::Apply("invalid DHCP leases path".to_owned()))?;
        let dir_fd = match open_dir_nofollow(parent) {
            Ok(fd) => fd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeMap::new());
            }
            Err(err) => return Err(DhcpError::Io(err)),
        };
        let fd = match openat(
            &dir_fd,
            file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(DhcpError::Io(std::io::Error::from_raw_os_error(
                    err.raw_os_error(),
                )));
            }
        };
        let st = fstat(&fd).map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(DhcpError::Apply(
                "DHCP leases file is not a regular file".to_owned(),
            ));
        }
        let max_u64 = u64::try_from(MAX_STATE_JSON_BYTES).unwrap_or(u64::MAX);
        if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
            return Err(DhcpError::Apply(format!(
                "DHCP leases file exceeds {MAX_STATE_JSON_BYTES} bytes"
            )));
        }
        let mut raw = Vec::new();
        File::from(fd)
            .take(max_u64.saturating_add(1))
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_STATE_JSON_BYTES {
            return Err(DhcpError::Apply(format!(
                "DHCP leases file exceeds {MAX_STATE_JSON_BYTES} bytes"
            )));
        }
        serde_json::from_slice(&raw).map_err(|e| DhcpError::Apply(e.to_string()))
    }

    fn write_leases_unlocked(&self, map: &BTreeMap<String, DhcpLease>) -> Result<(), DhcpError> {
        let path = self.leases_path();
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let file_name = path
            .components()
            .next_back()
            .and_then(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .ok_or_else(|| DhcpError::Apply("invalid DHCP leases path".to_owned()))?;
        ensure_private_pisan_dir(parent).map_err(DhcpError::Apply)?;
        let dir_fd = open_dir_nofollow(parent)?;
        let mut encoded =
            serde_json::to_vec_pretty(map).map_err(|e| DhcpError::Apply(e.to_string()))?;
        encoded.push(b'\n');

        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id(),
            random_hex8()?
        );
        let mode = Mode::from_raw_mode(0o600);
        let fd = openat(
            &dir_fd,
            tmp_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        if let Err(err) = fchmod(&fd, mode) {
            drop(fd);
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(DhcpError::Io(std::io::Error::from_raw_os_error(
                err.raw_os_error(),
            )));
        }
        let mut file = File::from(fd);
        if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(DhcpError::Io(err));
        }
        drop(file);
        if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, file_name) {
            let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
            return Err(DhcpError::Io(std::io::Error::from_raw_os_error(
                err.raw_os_error(),
            )));
        }
        fsync_dir(dir_fd.as_fd())?;
        Ok(())
    }
}

impl std::fmt::Debug for AppliedDhcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppliedDhcpState")
            .field("ifindex", &self.ifindex)
            .field("ipv4_addr", &self.ipv4_addr)
            .field("prefix_len", &self.prefix_len)
            .field("gateway", &self.gateway)
            .finish()
    }
}

async fn remove_stale_dhcp_delta(old: &AppliedDhcpState, next: Option<&DhcpLease>) {
    let remove_gw = match (old.gateway, next.and_then(|l| l.gateway)) {
        (Some(old_gw), Some(new_gw)) if old_gw == new_gw => None,
        (Some(old_gw), _) => Some(old_gw),
        (None, _) => None,
    };
    let remove_addr = match next {
        Some(n) if n.ipv4_addr == old.ipv4_addr && n.prefix_len == old.prefix_len => None,
        _ => Some((IpAddr::V4(old.ipv4_addr), old.prefix_len)),
    };
    if remove_gw.is_none() && remove_addr.is_none() {
        return;
    }
    let nl = Arc::clone(&old.netlink);
    let ifindex = old.ifindex;
    let _ = tokio::task::spawn_blocking(move || {
        if let Some(gw) = remove_gw {
            let _ = nl.remove_routes(
                ifindex,
                &[(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, IpAddr::V4(gw), 100)],
            );
        }
        if let Some(addr) = remove_addr {
            let _ = nl.remove_addrs(ifindex, &[addr]);
        }
    })
    .await;
}

async fn clear_lease_and_netlink(mgr: &Arc<DhcpManager>, iface: &str, dns: &Arc<DnsManager>) {
    let prev = mgr.applied.lock().ok().and_then(|mut g| g.remove(iface));
    if let Some(ref old) = prev {
        remove_stale_dhcp_delta(old, None).await;
    }
    let dns_clear = Arc::clone(dns);
    let mgr_clear = Arc::clone(mgr);
    let iface_clear = iface.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = dns_clear.set_dhcp_v4(&iface_clear, &[]);
        let _ = mgr_clear.remove_lease(&iface_clear);
    })
    .await;
}

async fn acquire_once(
    iface: &str,
    ifindex: u32,
    mac: [u8; 6],
    timeout: Duration,
    transport: &dyn DhcpTransport,
    netlink: &Arc<dyn NetlinkDriver>,
    dns: &Arc<DnsManager>,
) -> Result<Option<DhcpLease>, DhcpError> {
    let xid = next_xid();
    let Some(offer) = transport.discover(iface, mac, xid, timeout).await? else {
        return Ok(None);
    };
    if !is_valid_unicast_ipv4(offer.yiaddr) {
        return Ok(None);
    }
    let req_params = DhcpRequestParams {
        mac,
        xid,
        requested_ip: offer.yiaddr,
        server_id: offer.server_id,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        timeout,
    };
    let Some(reply) = transport.request(iface, &req_params).await? else {
        return Ok(None);
    };
    if reply.msg_type != DhcpMessageType::Ack
        || !is_valid_unicast_ipv4(reply.yiaddr)
        || reply.yiaddr != offer.yiaddr
        || !server_id_matches(offer.server_id, reply.server_id)
    {
        return Ok(None);
    }
    let lease = lease_from_ack(iface, &reply)?;
    apply_lease_to_system(&lease, ifindex, netlink, dns).await?;
    Ok(Some(lease))
}

fn lease_from_ack(iface: &str, ack: &DhcpMessage) -> Result<DhcpLease, DhcpError> {
    if !is_valid_unicast_ipv4(ack.yiaddr) {
        return Err(DhcpError::Malformed(format!(
            "invalid DHCPv4 yiaddr {}",
            ack.yiaddr
        )));
    }
    let prefix_len = match ack.subnet_mask {
        Some(mask) => mask_to_prefix_len(mask)?,
        None => 24,
    };
    if ack.lease_time_secs == Some(0) {
        return Err(DhcpError::Malformed(
            "DHCPv4 lease time must be non-zero".to_owned(),
        ));
    }
    let lease_secs = ack
        .lease_time_secs
        .unwrap_or(DEFAULT_LEASE_SECS)
        .max(MIN_LEASE_SECS);
    let t1_raw = ack.t1_secs.unwrap_or_else(|| (lease_secs / 2).max(1));
    let t1_secs = t1_raw.clamp(1, lease_secs.saturating_sub(2).max(1));
    let t2_raw = ack
        .t2_secs
        .unwrap_or_else(|| (lease_secs.saturating_mul(7) / 8).max(t1_secs.saturating_add(1)));
    let t2_secs = t2_raw.clamp(t1_secs.saturating_add(1), lease_secs.saturating_sub(1));
    let gateway = ack
        .routers
        .iter()
        .copied()
        .find(|ip| is_valid_unicast_ipv4(*ip));
    let dns_servers: Vec<Ipv4Addr> = ack
        .dns_servers
        .iter()
        .copied()
        .filter(|ip| is_valid_dns_ipv4(*ip))
        .collect();
    Ok(DhcpLease {
        interface_name: iface.to_owned(),
        ipv4_addr: ack.yiaddr,
        prefix_len,
        gateway,
        dns_servers,
        server_id: ack.server_id,
        lease_secs,
        t1_secs,
        t2_secs,
        acquired_unix_ms: now_unix_ms(),
    })
}

async fn apply_lease_to_system(
    lease: &DhcpLease,
    ifindex: u32,
    netlink: &Arc<dyn NetlinkDriver>,
    dns: &Arc<DnsManager>,
) -> Result<(), DhcpError> {
    let nl = Arc::clone(netlink);
    let dns_bg = Arc::clone(dns);
    let iface_name = lease.interface_name.clone();
    let ipv4_addr = lease.ipv4_addr;
    let prefix_len = lease.prefix_len;
    let gateway = lease.gateway;
    let dns_ips: Vec<IpAddr> = lease.dns_servers.iter().copied().map(IpAddr::V4).collect();
    tokio::task::spawn_blocking(move || -> Result<(), DhcpError> {
        nl.apply_interface(
            ifindex,
            0,
            Some(true),
            &[(IpAddr::V4(ipv4_addr), prefix_len)],
        )
        .map_err(|e| DhcpError::Apply(e.to_string()))?;
        if let Some(gw) = gateway {
            nl.apply_static_routes(
                ifindex,
                &[(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, IpAddr::V4(gw), 100)],
            )
            .map_err(|e| DhcpError::Apply(e.to_string()))?;
        }
        dns_bg
            .set_dhcp_v4(&iface_name, &dns_ips)
            .map_err(|e| DhcpError::Apply(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|e| DhcpError::Apply(format!("DHCP apply task join error: {e}")))?
}

fn mask_to_prefix_len(mask: Ipv4Addr) -> Result<u8, DhcpError> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    if ones == 0 {
        return Err(DhcpError::Malformed(
            "DHCPv4 /0 subnet mask (0.0.0.0) is rejected".to_owned(),
        ));
    }
    let expected = u32::MAX
        .checked_shl(32u32.saturating_sub(ones))
        .unwrap_or(0);
    if bits != expected {
        return Err(DhcpError::Malformed(format!(
            "non-contiguous DHCPv4 subnet mask {mask}"
        )));
    }
    u8::try_from(ones).map_err(|_| DhcpError::Malformed("invalid prefix length".to_owned()))
}

fn random_hex8() -> Result<String, DhcpError> {
    let rng = SystemRandom::new();
    let bytes = generate::<[u8; 8]>(&rng)
        .map_err(|_| DhcpError::Io(std::io::Error::other("CSPRNG failure")))?;
    let mut out = String::with_capacity(16);
    for b in bytes.expose() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn next_xid() -> u32 {
    let rng = SystemRandom::new();
    match generate::<[u8; 4]>(&rng) {
        Ok(bytes) => u32::from_be_bytes(bytes.expose()),
        Err(_) => u32::try_from(now_unix_ms() & 0xFFFF_FFFF).unwrap_or(1),
    }
}

/// Reads an interface's 6-byte Ethernet MAC from `<sys_net_root>/<iface>/address`, or derives
/// a deterministic locally-administered unicast MAC if sysfs lacks one (e.g. unit test mocks).
#[must_use]
pub fn read_interface_mac(sys_net_root: &Path, iface: &str) -> [u8; 6] {
    if let Ok(raw) = fs::read_to_string(sys_net_root.join(iface).join("address")) {
        let parts: Vec<u8> = raw
            .trim()
            .split(':')
            .filter_map(|hex| u8::from_str_radix(hex, 16).ok())
            .collect();
        if let Ok(mac) = <[u8; 6]>::try_from(parts.as_slice())
            && !mac.iter().all(|&b| b == 0)
        {
            return mac;
        }
    }
    let mut input = Vec::with_capacity(16 + iface.len());
    input.extend_from_slice(b"ibitus-mac-fb\0");
    input.extend_from_slice(iface.as_bytes());
    let d = digest(&SHA256, &input);
    let b = d.as_ref();
    let mut mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
    mac[0] = (mac[0] & 0xFE) | 0x02;
    mac
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use crate::netlink::RecordingNetlinkDriver;

    use super::*;

    #[test]
    fn encodes_and_decodes_dhcpv4_discover_offer_request_ack() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let disc = DhcpMessage::discover(mac, 0x1234_5678);
        let enc = disc.encode();
        let dec = DhcpMessage::decode(&enc).unwrap();
        assert_eq!(dec.msg_type, DhcpMessageType::Discover);
        assert_eq!(dec.xid, 0x1234_5678);
        assert_eq!(dec.mac, mac);

        let ack = DhcpMessage {
            op: BOOTREPLY,
            xid: 0x1234_5678,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(10, 42, 0, 20),
            mac,
            msg_type: DhcpMessageType::Ack,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![Ipv4Addr::new(10, 42, 0, 1)],
            dns_servers: vec![Ipv4Addr::new(10, 42, 0, 2), Ipv4Addr::new(1, 1, 1, 1)],
            requested_ip: None,
            lease_time_secs: Some(7200),
            server_id: Some(Ipv4Addr::new(10, 42, 0, 1)),
            t1_secs: Some(3600),
            t2_secs: Some(6300),
        };
        let ack_dec = DhcpMessage::decode(&ack.encode()).unwrap();
        assert_eq!(ack_dec.yiaddr, Ipv4Addr::new(10, 42, 0, 20));
        assert_eq!(ack_dec.routers, vec![Ipv4Addr::new(10, 42, 0, 1)]);
        assert_eq!(ack_dec.dns_servers.len(), 2);
        assert_eq!(ack_dec.lease_time_secs, Some(7200));

        // Reject truncated or bad magic cookie packets.
        assert!(DhcpMessage::decode(&[1u8; 64]).is_err());
        let mut bad_cookie = enc.clone();
        bad_cookie[236] = 0;
        assert!(DhcpMessage::decode(&bad_cookie).is_err());
        assert!(mask_to_prefix_len(Ipv4Addr::new(255, 0, 255, 0)).is_err());
    }

    #[tokio::test]
    async fn loopback_udp_dhcp_acquires_persists_renews_and_cancels() {
        let dir = tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let dns = Arc::new(DnsManager::new(&resolv));
        let nl = Arc::new(RecordingNetlinkDriver::default());
        let mgr = Arc::new(DhcpManager::new(dir.path()));

        // Spin up a real loopback UDP responder handling DISCOVER->OFFER and REQUEST->ACK.
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DHCP_PACKET_BYTES];
            loop {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(req) = DhcpMessage::decode(&buf[..n]) else {
                    continue;
                };
                let reply_type = match req.msg_type {
                    DhcpMessageType::Discover => DhcpMessageType::Offer,
                    DhcpMessageType::Request => DhcpMessageType::Ack,
                    _ => continue,
                };
                let reply = DhcpMessage {
                    op: BOOTREPLY,
                    xid: req.xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(192, 0, 2, 44),
                    mac: req.mac,
                    msg_type: reply_type,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(192, 0, 2, 1)],
                    dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
                    requested_ip: None,
                    lease_time_secs: Some(4),
                    server_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
                    t1_secs: Some(1),
                    t2_secs: Some(3),
                };
                if reply_type == DhcpMessageType::Offer {
                    // Send a malformed frame and a mismatched-XID frame first to exercise skip logic.
                    let _ = srv.send_to(b"junk", peer).await;
                    let mut wrong_xid = reply.clone();
                    wrong_xid.xid = req.xid.wrapping_add(1);
                    let _ = srv.send_to(&wrong_xid.encode(), peer).await;
                }
                let _ = srv.send_to(&reply.encode(), peer).await;
            }
        });

        let transport: Arc<dyn DhcpTransport> =
            Arc::new(UdpDhcpTransport::with_loopback_server(srv_addr));
        let mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let lease = mgr
            .start_or_reconfigure(DhcpStartConfig {
                iface: "eth0".to_owned(),
                ifindex: 2,
                mac,
                initial_timeout: Duration::from_secs(2),
                transport: transport.clone(),
                netlink: nl.clone(),
                dns: dns.clone(),
            })
            .await
            .unwrap()
            .expect("lease acquired over loopback UDP");

        assert_eq!(lease.ipv4_addr, Ipv4Addr::new(192, 0, 2, 44));
        assert_eq!(lease.prefix_len, 24);
        assert_eq!(
            nl.dump_addrs().unwrap().get(&2).unwrap(),
            &vec!["192.0.2.44/24".to_owned()]
        );
        assert_eq!(nl.routes.lock().unwrap().len(), 1);
        assert!(fs::read_to_string(&resolv).unwrap().contains("192.0.2.53"));
        assert_eq!(
            fs::metadata(mgr.leases_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(mgr.load_leases().unwrap().len(), 1);
        assert_eq!(mgr.active_task_count(), 1);

        // Reconfigure cancels prior task cleanly and starts a fresh one.
        mgr.start_or_reconfigure(DhcpStartConfig {
            iface: "eth0".to_owned(),
            ifindex: 2,
            mac,
            initial_timeout: Duration::from_secs(2),
            transport,
            netlink: nl,
            dns: dns.clone(),
        })
        .await
        .unwrap();
        assert_eq!(mgr.active_task_count(), 1);

        // Stopping interface cancels task, clears DNS, and removes persisted lease.
        mgr.stop_interface("eth0", &dns).await.unwrap();
        assert_eq!(mgr.active_task_count(), 0);
        assert!(mgr.load_leases().unwrap().is_empty());
        assert!(!fs::read_to_string(&resolv).unwrap().contains("192.0.2.53"));

        srv_task.abort();
    }

    #[test]
    fn filters_invalid_option6_dns_rejects_malformed_packets_and_reads_mac() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let ack = DhcpMessage {
            op: BOOTREPLY,
            xid: 0xAABB_CCDD,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(10, 42, 0, 20),
            mac,
            msg_type: DhcpMessageType::Ack,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![Ipv4Addr::new(10, 42, 0, 1)],
            dns_servers: vec![
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::new(224, 0, 0, 1),
                Ipv4Addr::new(1, 1, 1, 1),
            ],
            requested_ip: Some(Ipv4Addr::new(10, 42, 0, 20)),
            lease_time_secs: Some(100),
            server_id: Some(Ipv4Addr::new(10, 42, 0, 1)),
            t1_secs: None,
            t2_secs: None,
        };
        let dec = DhcpMessage::decode(&ack.encode()).unwrap();
        assert_eq!(dec.dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(dec.requested_ip, Some(Ipv4Addr::new(10, 42, 0, 20)));

        let lease = lease_from_ack("eth0", &ack).unwrap();
        assert_eq!(lease.dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1)]);

        // Invalid BOOTP op
        let mut bad_op = ack.encode();
        bad_op[0] = 9;
        assert!(DhcpMessage::decode(&bad_op).is_err());

        // Missing option 53
        let mut no_opt53 = vec![0u8; DHCP_FIXED_HEADER_LEN];
        no_opt53[0] = BOOTREPLY;
        no_opt53.extend_from_slice(&DHCP_MAGIC_COOKIE);
        no_opt53.push(OPT_END);
        assert!(DhcpMessage::decode(&no_opt53).is_err());

        // Option 53 wrong length + truncated option length
        let mut bad_opt53 = vec![0u8; DHCP_FIXED_HEADER_LEN];
        bad_opt53[0] = BOOTREPLY;
        bad_opt53.extend_from_slice(&DHCP_MAGIC_COOKIE);
        bad_opt53.extend_from_slice(&[OPT_MSG_TYPE, 2, 5, 0, OPT_END]);
        assert!(DhcpMessage::decode(&bad_opt53).is_err());

        let mut trunc_opt = vec![0u8; DHCP_FIXED_HEADER_LEN];
        trunc_opt[0] = BOOTREPLY;
        trunc_opt.extend_from_slice(&DHCP_MAGIC_COOKIE);
        trunc_opt.extend_from_slice(&[OPT_SUBNET_MASK, 4, 255, 255]);
        assert!(DhcpMessage::decode(&trunc_opt).is_err());

        // read_interface_mac from sysfs vs fallback
        let dir = tempdir().unwrap();
        let eth0 = dir.path().join("eth0");
        fs::create_dir_all(&eth0).unwrap();
        fs::write(eth0.join("address"), "52:54:00:de:ad:be\n").unwrap();
        assert_eq!(
            read_interface_mac(dir.path(), "eth0"),
            [0x52, 0x54, 0x00, 0xde, 0xad, 0xbe]
        );
        let fb = read_interface_mac(dir.path(), "eth99");
        assert_ne!(fb, [0, 0, 0, 0, 0, 0]);
        assert_eq!(fb[0] & 0x02, 0x02);
    }

    #[tokio::test]
    async fn concurrent_dhcp_reconfigure_and_stop_and_renewal_loop_are_race_free() {
        let dir = tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let dns = Arc::new(DnsManager::new(&resolv));
        let nl = Arc::new(RecordingNetlinkDriver::default());
        let mgr = Arc::new(DhcpManager::new(dir.path()));
        let mock = Arc::new(MockDhcpTransport {
            t1_secs: Some(1),
            lease_secs: 4,
            ..Default::default()
        });
        let transport: Arc<dyn DhcpTransport> = mock.clone();
        let mac = [0x52, 0x54, 0x00, 0x01, 0x02, 0x03];

        // Concurrent start_or_reconfigure + stop_interface calls on the same interface must
        // serialize cleanly without leaving duplicate or orphaned tasks.
        let mut join_set = tokio::task::JoinSet::new();
        for i in 0..8 {
            let mgr_c = Arc::clone(&mgr);
            let tr_c = Arc::clone(&transport);
            let nl_c = Arc::clone(&nl);
            let dns_c = Arc::clone(&dns);
            join_set.spawn(async move {
                if i % 3 == 2 {
                    mgr_c.stop_interface("eth0", &dns_c).await.unwrap();
                } else {
                    let _ = mgr_c
                        .start_or_reconfigure(DhcpStartConfig {
                            iface: "eth0".to_owned(),
                            ifindex: 2,
                            mac,
                            initial_timeout: Duration::from_millis(50),
                            transport: tr_c,
                            netlink: nl_c,
                            dns: dns_c,
                        })
                        .await
                        .unwrap();
                }
            });
        }
        while let Some(res) = join_set.join_next().await {
            res.unwrap();
        }
        assert!(mgr.active_task_count() <= 1);

        // Start cleanly and let the background renewal loop fire once (`t1_secs = 1`).
        mgr.start_or_reconfigure(DhcpStartConfig {
            iface: "eth0".to_owned(),
            ifindex: 2,
            mac,
            initial_timeout: Duration::from_millis(50),
            transport: transport.clone(),
            netlink: nl.clone(),
            dns: dns.clone(),
        })
        .await
        .unwrap();
        let before_calls = *mock.request_calls.lock().unwrap();
        tokio::time::sleep(Duration::from_millis(1250)).await;
        let after_calls = *mock.request_calls.lock().unwrap();
        assert!(
            after_calls > before_calls,
            "expected DHCP renewal loop to issue at least one renew REQUEST"
        );

        mgr.shutdown_all().await;
        assert_eq!(mgr.active_task_count(), 0);

        // Loopback UDP timeout with no responder returns Ok(None).
        let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_tr = UdpDhcpTransport::with_loopback_server(silent_sock.local_addr().unwrap());
        assert!(
            silent_tr
                .discover("eth0", mac, 0x1122_3344, Duration::from_millis(25))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            silent_tr
                .request(
                    "eth0",
                    &DhcpRequestParams {
                        mac,
                        xid: 0x1122_3344,
                        requested_ip: Ipv4Addr::new(10, 0, 0, 2),
                        server_id: Some(Ipv4Addr::new(10, 0, 0, 1)),
                        ciaddr: Ipv4Addr::UNSPECIFIED,
                        timeout: Duration::from_millis(25),
                    },
                )
                .await
                .unwrap()
                .is_none()
        );

        // Renew packet construction (`ciaddr != 0.0.0.0`) + OPT_PAD + all message types.
        let renew_pkt = DhcpMessage::request(
            mac,
            99,
            Ipv4Addr::new(10, 88, 0, 50),
            Some(Ipv4Addr::new(10, 88, 0, 1)),
            Ipv4Addr::new(10, 88, 0, 50),
        );
        assert_eq!(renew_pkt.flags, 0);
        assert_eq!(renew_pkt.requested_ip, None);
        let mut padded = renew_pkt.encode();
        padded.pop(); // remove OPT_END
        padded.extend_from_slice(&[
            OPT_PAD,
            OPT_RENEWAL_T1,
            4,
            0,
            0,
            0,
            30,
            OPT_REBINDING_T2,
            4,
            0,
            0,
            0,
            50,
            OPT_END,
        ]);
        let dec_renew = DhcpMessage::decode(&padded).unwrap();
        assert_eq!(dec_renew.t1_secs, Some(30));
        assert_eq!(dec_renew.t2_secs, Some(50));
        for (raw_t, expected) in [
            (4, Some(DhcpMessageType::Decline)),
            (6, Some(DhcpMessageType::Nak)),
            (7, Some(DhcpMessageType::Release)),
            (99, None),
        ] {
            assert_eq!(DhcpMessageType::from_u8(raw_t), expected);
        }
        let _default_tr = UdpDhcpTransport::default();

        // Renewal NAK triggers re-discovery in background loop.
        struct NakOnRenewTransport {
            calls: Mutex<u32>,
        }
        #[tonic::async_trait]
        impl DhcpTransport for NakOnRenewTransport {
            async fn discover(
                &self,
                _iface: &str,
                mac: [u8; 6],
                xid: u32,
                _timeout: Duration,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 99, 0, 10),
                    mac,
                    msg_type: DhcpMessageType::Offer,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(10, 99, 0, 1)],
                    dns_servers: vec![Ipv4Addr::new(10, 99, 0, 2)],
                    requested_ip: None,
                    lease_time_secs: Some(4),
                    server_id: Some(Ipv4Addr::new(10, 99, 0, 1)),
                    t1_secs: Some(1),
                    t2_secs: Some(3),
                }))
            }
            async fn request(
                &self,
                _iface: &str,
                params: &DhcpRequestParams,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                let mut g = self.calls.lock().unwrap();
                *g = g.saturating_add(1);
                let msg_type = if !params.ciaddr.is_unspecified() && *g == 2 {
                    DhcpMessageType::Nak
                } else {
                    DhcpMessageType::Ack
                };
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid: params.xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 99, 0, 10),
                    mac: params.mac,
                    msg_type,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(10, 99, 0, 1)],
                    dns_servers: vec![Ipv4Addr::new(10, 99, 0, 2)],
                    requested_ip: None,
                    lease_time_secs: Some(4),
                    server_id: Some(Ipv4Addr::new(10, 99, 0, 1)),
                    t1_secs: Some(1),
                    t2_secs: Some(3),
                }))
            }
        }
        let nak_tr = Arc::new(NakOnRenewTransport {
            calls: Mutex::new(0),
        });
        mgr.start_or_reconfigure(DhcpStartConfig {
            iface: "eth1".to_owned(),
            ifindex: 3,
            mac,
            initial_timeout: Duration::from_millis(50),
            transport: nak_tr.clone(),
            netlink: nl.clone(),
            dns: dns.clone(),
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(*nak_tr.calls.lock().unwrap() >= 3);
        mgr.shutdown_all().await;

        // Option length exceeding bounds & silent discovery backoff branch.
        let mut overlong_opt = vec![0u8; DHCP_FIXED_HEADER_LEN];
        overlong_opt[0] = BOOTREPLY;
        overlong_opt.extend_from_slice(&DHCP_MAGIC_COOKIE);
        overlong_opt.extend_from_slice(&[OPT_SUBNET_MASK, 200, 255, 255]);
        assert!(DhcpMessage::decode(&overlong_opt).is_err());

        let dir2 = tempdir().unwrap();
        let mgr2 = Arc::new(DhcpManager::new(dir2.path()));
        assert!(mgr2.load_leases().unwrap().is_empty());
        let res_none = mgr2
            .start_or_reconfigure(DhcpStartConfig {
                iface: "eth2".to_owned(),
                ifindex: 4,
                mac,
                initial_timeout: Duration::from_millis(10),
                transport: Arc::new(silent_tr),
                netlink: nl,
                dns,
            })
            .await
            .unwrap();
        assert!(res_none.is_none());
        mgr2.shutdown_all().await;
    }

    #[tokio::test]
    async fn enforces_src_port_yiaddr_server_id_mask_timers_nak_cleanup_and_safe_leases() {
        assert!(mask_to_prefix_len(Ipv4Addr::UNSPECIFIED).is_err());
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::LOCALHOST));
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::BROADCAST));
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_valid_unicast_ipv4(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(is_valid_unicast_ipv4(Ipv4Addr::new(192, 0, 2, 44)));

        // Option 3 filters invalid routers; Option 6 filters loopback and broadcast DNS.
        let mac = [0x52, 0x54, 0x00, 0xde, 0xad, 0x01];
        let mut msg = DhcpMessage {
            op: BOOTREPLY,
            xid: 55,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(10, 10, 0, 20),
            mac,
            msg_type: DhcpMessageType::Ack,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::BROADCAST,
                Ipv4Addr::new(10, 10, 0, 1),
            ],
            dns_servers: vec![
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::BROADCAST,
                Ipv4Addr::new(1, 1, 1, 1),
            ],
            requested_ip: None,
            lease_time_secs: Some(10),
            server_id: Some(Ipv4Addr::new(10, 10, 0, 1)),
            t1_secs: Some(99),
            t2_secs: Some(100),
        };
        let dec = DhcpMessage::decode(&msg.encode()).unwrap();
        assert_eq!(dec.routers, vec![Ipv4Addr::new(10, 10, 0, 1)]);
        assert_eq!(dec.dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1)]);

        let clamped = lease_from_ack("eth0", &dec).unwrap();
        assert!(1 <= clamped.t1_secs && clamped.t1_secs < clamped.t2_secs);
        assert!(clamped.t2_secs < clamped.lease_secs);

        msg.lease_time_secs = Some(0);
        assert!(lease_from_ack("eth0", &msg).is_err());

        // Mismatched ACK yiaddr or server_id rejected during acquire_once.
        struct MismatchAckTransport {
            yiaddr_mismatch: bool,
        }
        #[tonic::async_trait]
        impl DhcpTransport for MismatchAckTransport {
            async fn discover(
                &self,
                _iface: &str,
                mac: [u8; 6],
                xid: u32,
                _timeout: Duration,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 11, 0, 20),
                    mac,
                    msg_type: DhcpMessageType::Offer,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(10, 11, 0, 1)],
                    dns_servers: vec![Ipv4Addr::new(10, 11, 0, 2)],
                    requested_ip: None,
                    lease_time_secs: Some(60),
                    server_id: Some(Ipv4Addr::new(10, 11, 0, 1)),
                    t1_secs: Some(30),
                    t2_secs: Some(50),
                }))
            }
            async fn request(
                &self,
                _iface: &str,
                params: &DhcpRequestParams,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid: params.xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: if self.yiaddr_mismatch {
                        Ipv4Addr::new(10, 11, 0, 99)
                    } else {
                        Ipv4Addr::new(10, 11, 0, 20)
                    },
                    mac: params.mac,
                    msg_type: DhcpMessageType::Ack,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![],
                    dns_servers: vec![],
                    requested_ip: None,
                    lease_time_secs: Some(60),
                    server_id: Some(if self.yiaddr_mismatch {
                        Ipv4Addr::new(10, 11, 0, 1)
                    } else {
                        Ipv4Addr::new(10, 11, 0, 2)
                    }),
                    t1_secs: Some(30),
                    t2_secs: Some(50),
                }))
            }
        }
        let dir = tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let dns = Arc::new(DnsManager::new(&resolv));
        let nl: Arc<dyn NetlinkDriver> = Arc::new(RecordingNetlinkDriver::default());
        assert!(
            acquire_once(
                "eth0",
                2,
                mac,
                Duration::from_millis(50),
                &MismatchAckTransport {
                    yiaddr_mismatch: true
                },
                &nl,
                &dns,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(
            acquire_once(
                "eth0",
                2,
                mac,
                Duration::from_millis(50),
                &MismatchAckTransport {
                    yiaddr_mismatch: false
                },
                &nl,
                &dns,
            )
            .await
            .unwrap()
            .is_none()
        );

        // NAK followed by silent discovery clears DNS and removes persisted lease file entry.
        struct NakThenSilent {
            stage: Mutex<u8>,
        }
        #[tonic::async_trait]
        impl DhcpTransport for NakThenSilent {
            async fn discover(
                &self,
                _iface: &str,
                mac: [u8; 6],
                xid: u32,
                _timeout: Duration,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                if *self.stage.lock().unwrap() > 0 {
                    return Ok(None);
                }
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 12, 0, 33),
                    mac,
                    msg_type: DhcpMessageType::Offer,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(10, 12, 0, 1)],
                    dns_servers: vec![Ipv4Addr::new(10, 12, 0, 53)],
                    requested_ip: None,
                    lease_time_secs: Some(4),
                    server_id: Some(Ipv4Addr::new(10, 12, 0, 1)),
                    t1_secs: Some(1),
                    t2_secs: Some(3),
                }))
            }
            async fn request(
                &self,
                _iface: &str,
                params: &DhcpRequestParams,
            ) -> Result<Option<DhcpMessage>, DhcpError> {
                let mut s = self.stage.lock().unwrap();
                let is_initial = *s == 0;
                *s = s.saturating_add(1);
                Ok(Some(DhcpMessage {
                    op: BOOTREPLY,
                    xid: params.xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 12, 0, 33),
                    mac: params.mac,
                    msg_type: if is_initial {
                        DhcpMessageType::Ack
                    } else {
                        DhcpMessageType::Nak
                    },
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![Ipv4Addr::new(10, 12, 0, 1)],
                    dns_servers: vec![Ipv4Addr::new(10, 12, 0, 53)],
                    requested_ip: None,
                    lease_time_secs: Some(4),
                    server_id: Some(Ipv4Addr::new(10, 12, 0, 1)),
                    t1_secs: Some(1),
                    t2_secs: Some(3),
                }))
            }
        }
        let mgr = Arc::new(DhcpManager::new(dir.path()));
        mgr.start_or_reconfigure(DhcpStartConfig {
            iface: "eth3".to_owned(),
            ifindex: 5,
            mac,
            initial_timeout: Duration::from_millis(50),
            transport: Arc::new(NakThenSilent {
                stage: Mutex::new(0),
            }),
            netlink: nl,
            dns: Arc::clone(&dns),
        })
        .await
        .unwrap()
        .expect("initial lease");
        assert!(fs::read_to_string(&resolv).unwrap().contains("10.12.0.53"));
        assert!(mgr.load_leases().unwrap().contains_key("eth3"));
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(
            !fs::read_to_string(&resolv).unwrap().contains("10.12.0.53"),
            "NAK must clear DHCPv4 DNS"
        );
        assert!(
            !mgr.load_leases().unwrap().contains_key("eth3"),
            "NAK must remove persisted DHCPv4 lease"
        );
        mgr.shutdown_all().await;

        // Symlinked dhcp-leases.json rejected cleanly.
        let victim = dir.path().join("victim.json");
        fs::write(&victim, b"{}").unwrap();
        let _ = fs::remove_file(mgr.leases_path());
        std::os::unix::fs::symlink(&victim, mgr.leases_path()).unwrap();
        assert!(mgr.load_leases().is_err());

        // Loopback transport ignores replies arriving from wrong UDP source port.
        let expected_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let expected_addr = expected_srv.local_addr().unwrap();
        let spoof_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoof_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DHCP_PACKET_BYTES];
            if let Ok((n, peer)) = expected_srv.recv_from(&mut buf).await
                && let Ok(req) = DhcpMessage::decode(&buf[..n])
            {
                let spoof_offer = DhcpMessage {
                    op: BOOTREPLY,
                    xid: req.xid,
                    flags: 0,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: Ipv4Addr::new(10, 99, 99, 99),
                    mac: req.mac,
                    msg_type: DhcpMessageType::Offer,
                    subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                    routers: vec![],
                    dns_servers: vec![],
                    requested_ip: None,
                    lease_time_secs: Some(60),
                    server_id: Some(Ipv4Addr::new(10, 99, 99, 1)),
                    t1_secs: Some(30),
                    t2_secs: Some(50),
                };
                let _ = spoof_srv.send_to(&spoof_offer.encode(), peer).await;
            }
        });
        let tr = UdpDhcpTransport::with_loopback_server(expected_addr);
        assert!(
            tr.discover("eth0", mac, 0x5566_7788, Duration::from_millis(60))
                .await
                .unwrap()
                .is_none()
        );
        spoof_task.abort();
    }

    #[tokio::test]
    async fn dhcp_stop_clears_netlink_state_and_resume_restarts_persisted_leases() {
        let dir = tempdir().unwrap();
        let mgr = Arc::new(DhcpManager::new(dir.path()));
        let nl = Arc::new(crate::netlink::RecordingNetlinkDriver::default());
        let dns = Arc::new(DnsManager::new(dir.path().join("resolv.conf")));
        let tr: Arc<dyn DhcpTransport> = Arc::new(MockDhcpTransport::default());
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];

        let lease = mgr
            .start_or_reconfigure(DhcpStartConfig {
                iface: "eth0".to_owned(),
                ifindex: 7,
                mac,
                initial_timeout: Duration::from_millis(100),
                transport: Arc::clone(&tr),
                netlink: Arc::clone(&nl) as Arc<dyn NetlinkDriver>,
                dns: Arc::clone(&dns),
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.ipv4_addr, Ipv4Addr::new(10, 88, 0, 50));
        assert!(
            nl.dump_addrs()
                .unwrap()
                .get(&7)
                .is_some_and(|v| !v.is_empty())
        );
        assert!(!nl.routes.lock().unwrap().is_empty());

        mgr.stop_interface("eth0", &dns).await.unwrap();
        assert!(
            nl.dump_addrs()
                .unwrap()
                .get(&7)
                .is_none_or(std::vec::Vec::is_empty),
            "stop_interface must delete DHCPv4 address from netlink"
        );
        assert!(
            nl.routes.lock().unwrap().is_empty(),
            "stop_interface must delete DHCPv4 default route from netlink"
        );

        // Persist a lease and confirm resume_persisted_leases re-spawns renewal task on restart.
        fs::create_dir_all(dir.path().join("eth0")).unwrap();
        fs::write(dir.path().join("eth0/ifindex"), b"7\n").unwrap();
        nl.addrs.lock().unwrap().insert(7, vec![]);
        let persisted = DhcpLease {
            interface_name: "eth0".to_owned(),
            ipv4_addr: Ipv4Addr::new(10, 88, 0, 50),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(10, 88, 0, 1)),
            dns_servers: vec![Ipv4Addr::new(10, 88, 0, 2)],
            server_id: Some(Ipv4Addr::new(10, 88, 0, 1)),
            lease_secs: 3600,
            t1_secs: 1800,
            t2_secs: 3000,
            acquired_unix_ms: now_unix_ms(),
        };
        mgr.upsert_lease(&persisted).unwrap();
        let mgr2 = Arc::new(DhcpManager::new(dir.path()));
        let resumed = mgr2
            .resume_persisted_leases(
                dir.path(),
                &tr,
                &(Arc::clone(&nl) as Arc<dyn NetlinkDriver>),
                &dns,
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(resumed, 1);
        assert_eq!(mgr2.active_task_count(), 1);
        mgr2.shutdown_all().await;
    }
}
