// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust RFC 4861/4862/8106 IPv6 SLAAC (ICMPv6 RS/RA/RDNSS) and background refresh manager.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::IoSliceMut;
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use nix::sys::socket::sockopt::{BindToDevice, Ipv6RecvHopLimit};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn6, recvmsg, setsockopt};
use rustix::net::sockopt::{
    Timeout, set_ipv6_multicast_hops, set_ipv6_multicast_if, set_ipv6_unicast_hops,
    set_socket_timeout,
};
use rustix::net::{
    AddressFamily, SendFlags, SocketFlags, SocketType, ipproto, sendto, socket_with,
};
use thiserror::Error;
use tokio::task::JoinHandle;

use crate::dns::DnsManager;
use crate::netlink::NetlinkDriver;

const ICMPV6_ROUTER_SOLICITATION: u8 = 133;
const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
const ND_OPT_SOURCE_LINK_LAYER: u8 = 1;
const ND_OPT_PREFIX_INFO: u8 = 3;
const ND_OPT_RDNSS: u8 = 25;
const PIO_FLAG_AUTONOMOUS: u8 = 0x40;
const MAX_ICMPV6_PACKET_BYTES: usize = 2048;
const MAX_NON_RA_FRAMES: usize = 128;

/// Default bounded timeout for the initial SLAAC Router Solicitation exchange.
pub const DEFAULT_SLAAC_INITIAL_TIMEOUT: Duration = Duration::from_millis(750);
const DEFAULT_SLAAC_REFRESH_SECS: u64 = 300;

/// Errors raised during ICMPv6 RS/RA encoding, decoding, transport, or address programming.
#[derive(Debug, Error)]
pub enum SlaacError {
    /// Malformed or truncated ICMPv6 Router Advertisement packet.
    #[error("malformed ICMPv6 SLAAC message: {0}")]
    Malformed(String),
    /// Socket or OS error.
    #[error("SLAAC transport error: {0}")]
    Transport(String),
    /// Netlink or DNS update error.
    #[error("SLAAC application error: {0}")]
    Apply(String),
}

/// Parsed RFC 4861 Prefix Information Option (type 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixInfoOption {
    /// Prefix length in bits (typically `64` for SLAAC).
    pub prefix_len: u8,
    /// On-link (`L`) flag (`0x80`).
    pub on_link: bool,
    /// Autonomous address-configuration (`A`) flag (`0x40`).
    pub autonomous: bool,
    /// Valid lifetime in seconds.
    pub valid_lifetime: u32,
    /// Preferred lifetime in seconds.
    pub preferred_lifetime: u32,
    /// IPv6 network prefix.
    pub prefix: Ipv6Addr,
}

/// Parsed RFC 4861 / RFC 8106 Router Advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterAdvertisement {
    /// Advertised hop limit.
    pub cur_hop_limit: u8,
    /// Managed address configuration (`M`) flag.
    pub managed: bool,
    /// Other configuration (`O`) flag.
    pub other_config: bool,
    /// Default router lifetime in seconds (`0` means not a default router).
    pub router_lifetime_secs: u16,
    /// Prefix Information Options (option 3).
    pub prefixes: Vec<PrefixInfoOption>,
    /// Recursive DNS Server addresses (option 25, RFC 8106) with non-zero lifetime.
    pub rdnss_servers: Vec<Ipv6Addr>,
}

/// Builds a pure-Rust RFC 4861 ICMPv6 Router Solicitation payload (including Source Link-Layer
/// Address option for `mac`).
#[must_use]
pub fn build_router_solicitation(mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(16);
    pkt.push(ICMPV6_ROUTER_SOLICITATION);
    pkt.push(0); // code
    pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum filled by kernel
    pkt.extend_from_slice(&0u32.to_be_bytes()); // reserved
    // Option 1: Source Link-Layer Address (length = 1 * 8 = 8 bytes)
    pkt.push(ND_OPT_SOURCE_LINK_LAYER);
    pkt.push(1);
    pkt.extend_from_slice(&mac);
    pkt
}

/// Encodes a [`RouterAdvertisement`] into wire ICMPv6 bytes (primarily for tests & mock harnesses).
#[must_use]
pub fn encode_router_advertisement(ra: &RouterAdvertisement) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.push(ICMPV6_ROUTER_ADVERTISEMENT);
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(ra.cur_hop_limit);
    let mut flags = 0u8;
    if ra.managed {
        flags |= 0x80;
    }
    if ra.other_config {
        flags |= 0x40;
    }
    pkt.push(flags);
    pkt.extend_from_slice(&ra.router_lifetime_secs.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // reachable time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // retrans timer

    for pio in &ra.prefixes {
        pkt.push(ND_OPT_PREFIX_INFO);
        pkt.push(4); // 32 bytes
        pkt.push(pio.prefix_len);
        let mut pflags = 0u8;
        if pio.on_link {
            pflags |= 0x80;
        }
        if pio.autonomous {
            pflags |= PIO_FLAG_AUTONOMOUS;
        }
        pkt.push(pflags);
        pkt.extend_from_slice(&pio.valid_lifetime.to_be_bytes());
        pkt.extend_from_slice(&pio.preferred_lifetime.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&pio.prefix.octets());
    }

    if !ra.rdnss_servers.is_empty() {
        let count = ra.rdnss_servers.len().min(8);
        let opt_units = u8::try_from(1 + count * 2).unwrap_or(3);
        pkt.push(ND_OPT_RDNSS);
        pkt.push(opt_units);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // reserved
        pkt.extend_from_slice(&3600u32.to_be_bytes()); // lifetime
        for srv in ra.rdnss_servers.iter().take(count) {
            pkt.extend_from_slice(&srv.octets());
        }
    }
    pkt
}

/// Strictly parses an RFC 4861/8106 ICMPv6 Router Advertisement packet.
pub fn parse_router_advertisement(raw: &[u8]) -> Result<RouterAdvertisement, SlaacError> {
    if raw.len() < 16 || raw.len() > MAX_ICMPV6_PACKET_BYTES {
        return Err(SlaacError::Malformed(format!(
            "RA length {} out of bounds (16..={MAX_ICMPV6_PACKET_BYTES})",
            raw.len()
        )));
    }
    if raw[0] != ICMPV6_ROUTER_ADVERTISEMENT || raw[1] != 0 {
        return Err(SlaacError::Malformed(format!(
            "unexpected ICMPv6 type={} code={} (expected RA 134/0)",
            raw[0], raw[1]
        )));
    }
    let cur_hop_limit = raw[4];
    let flags = raw[5];
    let router_lifetime_secs = u16::from_be_bytes([raw[6], raw[7]]);

    let mut prefixes = Vec::new();
    let mut rdnss_servers = Vec::new();

    let mut idx = 16usize;
    while idx < raw.len() {
        if idx + 2 > raw.len() {
            return Err(SlaacError::Malformed(
                "truncated ND option header".to_owned(),
            ));
        }
        let opt_type = raw[idx];
        let opt_units = usize::from(raw[idx + 1]);
        if opt_units == 0 {
            return Err(SlaacError::Malformed(
                "ND option length 0 is invalid".to_owned(),
            ));
        }
        let opt_len = opt_units.saturating_mul(8);
        if idx.saturating_add(opt_len) > raw.len() {
            return Err(SlaacError::Malformed(format!(
                "ND option {opt_type} length {opt_len} exceeds RA packet bounds"
            )));
        }
        let opt = &raw[idx..idx + opt_len];
        idx = idx.saturating_add(opt_len);

        match opt_type {
            ND_OPT_PREFIX_INFO => {
                if opt_len != 32 {
                    return Err(SlaacError::Malformed(format!(
                        "invalid PIO option length {opt_len} (expected 32)"
                    )));
                }
                let prefix_len = opt[2];
                let pflags = opt[3];
                let valid_lifetime = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                let preferred_lifetime = u32::from_be_bytes([opt[8], opt[9], opt[10], opt[11]]);
                let octets: [u8; 16] = opt[16..32]
                    .try_into()
                    .map_err(|_| SlaacError::Malformed("invalid PIO prefix".to_owned()))?;
                prefixes.push(PrefixInfoOption {
                    prefix_len,
                    on_link: (pflags & 0x80) != 0,
                    autonomous: (pflags & PIO_FLAG_AUTONOMOUS) != 0,
                    valid_lifetime,
                    preferred_lifetime,
                    prefix: Ipv6Addr::from(octets),
                });
            }
            ND_OPT_RDNSS => {
                if opt_units < 3 || opt_units.is_multiple_of(2) {
                    return Err(SlaacError::Malformed(format!(
                        "invalid RDNSS option length units {opt_units} (must be odd >= 3)"
                    )));
                }
                let lifetime = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                if lifetime > 0 {
                    for chunk in opt[8..].as_chunks::<16>().0 {
                        let addr = Ipv6Addr::from(*chunk);
                        if !addr.is_unspecified()
                            && !addr.is_multicast()
                            && !rdnss_servers.contains(&addr)
                        {
                            rdnss_servers.push(addr);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(RouterAdvertisement {
        cur_hop_limit,
        managed: (flags & 0x80) != 0,
        other_config: (flags & 0x40) != 0,
        router_lifetime_secs,
        prefixes,
        rdnss_servers,
    })
}

fn is_valid_slaac_prefix(prefix: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len != 64 || prefix.is_unspecified() || prefix.is_loopback() || prefix.is_multicast()
    {
        return false;
    }
    let segs = prefix.segments();
    // Reject link-local (fe80::/10) and unspecified /64 prefix (::/64).
    !((segs[0] & 0xffc0) == 0xfe80
        || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0))
}

/// Derives an RFC 4291 / RFC 4862 Modified EUI-64 SLAAC address from a `/64` prefix and 6-byte MAC.
#[must_use]
pub fn derive_eui64_address(prefix: Ipv6Addr, prefix_len: u8, mac: [u8; 6]) -> Option<Ipv6Addr> {
    if !is_valid_slaac_prefix(prefix, prefix_len) {
        return None;
    }
    let p = prefix.octets();
    let iid = [
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ];
    Some(Ipv6Addr::from([
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], iid[0], iid[1], iid[2], iid[3], iid[4],
        iid[5], iid[6], iid[7],
    ]))
}

/// Derives an RFC 7217-style opaque SLAAC address from `(prefix, iface, secret_seed)`.
#[must_use]
pub fn derive_opaque_slaac_address(
    prefix: Ipv6Addr,
    prefix_len: u8,
    iface: &str,
    secret_seed: &[u8],
) -> Option<Ipv6Addr> {
    if !is_valid_slaac_prefix(prefix, prefix_len) || secret_seed.is_empty() {
        return None;
    }
    let p = prefix.octets();
    let mut input = Vec::with_capacity(24 + iface.len() + 8 + secret_seed.len());
    input.extend_from_slice(b"ibitus-slaac-iid-v1\0");
    input.extend_from_slice(iface.as_bytes());
    input.push(0);
    input.extend_from_slice(&p[0..8]);
    input.extend_from_slice(secret_seed);
    let d = digest(&SHA256, &input);
    let iid = d.as_ref();
    Some(Ipv6Addr::from([
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], iid[0], iid[1], iid[2], iid[3], iid[4],
        iid[5], iid[6], iid[7],
    ]))
}

/// Abstract ICMPv6 SLAAC transport enabling production raw sockets and deterministic mocks.
#[tonic::async_trait]
pub trait SlaacTransport: Send + Sync {
    /// Sends an ICMPv6 Router Solicitation on `ifindex` and waits up to `timeout` for an RA,
    /// returning `(router_addr, parsed_ra)`.
    async fn solicit_router(
        &self,
        iface: &str,
        ifindex: u32,
        mac: [u8; 6],
        timeout: Duration,
    ) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError>;
}

/// Production ICMPv6 RS/RA transport over safe `rustix::net` sockets (`IPPROTO_ICMPV6`).
#[derive(Debug, Default)]
pub struct Icmpv6SlaacTransport;

#[tonic::async_trait]
impl SlaacTransport for Icmpv6SlaacTransport {
    async fn solicit_router(
        &self,
        iface: &str,
        ifindex: u32,
        mac: [u8; 6],
        timeout: Duration,
    ) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError> {
        let iface_owned = iface.to_owned();
        tokio::task::spawn_blocking(move || solicit_blocking(&iface_owned, ifindex, mac, timeout))
            .await
            .map_err(|e| SlaacError::Transport(format!("SLAAC worker join error: {e}")))?
    }
}

/// Validates RFC 4861 §6.1.2 Router Advertisement sender metadata:
/// - IPv6 Hop Limit ancillary value must equal `255`
/// - `scope_id` must be non-zero and match `expected_ifindex`
/// - Source IPv6 address must be unicast link-local (`fe80::/10`)
pub fn validate_ra_metadata(
    src_ip: Ipv6Addr,
    scope_id: u32,
    expected_ifindex: u32,
    hop_limit: Option<i32>,
) -> Result<(), SlaacError> {
    if hop_limit != Some(255) {
        return Err(SlaacError::Malformed(format!(
            "RA hop limit {:?} != required 255 (RFC 4861 §6.1.2)",
            hop_limit
        )));
    }
    if expected_ifindex == 0 || scope_id == 0 || scope_id != expected_ifindex {
        return Err(SlaacError::Malformed(format!(
            "RA scope_id {scope_id} does not match interface index {expected_ifindex}"
        )));
    }
    if !src_ip.is_unicast_link_local() {
        return Err(SlaacError::Malformed(format!(
            "RA source address {src_ip} is not unicast link-local (RFC 4861 §6.1.2)"
        )));
    }
    Ok(())
}

fn solicit_blocking(
    iface: &str,
    ifindex: u32,
    mac: [u8; 6],
    timeout: Duration,
) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError> {
    let fd = socket_with(
        AddressFamily::INET6,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(ipproto::ICMPV6),
    )
    .map_err(|e| SlaacError::Transport(e.to_string()))?;
    set_ipv6_multicast_hops(&fd, 255).map_err(|e| SlaacError::Transport(e.to_string()))?;
    set_ipv6_unicast_hops(&fd, Some(255)).map_err(|e| SlaacError::Transport(e.to_string()))?;
    set_ipv6_multicast_if(&fd, ifindex).map_err(|e| SlaacError::Transport(e.to_string()))?;
    // Bind socket strictly to the target interface and request kernel IPV6_HOPLIMIT cmsgs.
    // Note: ICMP6_FILTER for type 134 is enforced in userspace after SO_BINDTODEVICE to keep
    // `#![forbid(unsafe_code)]` with zero raw setsockopt calls.
    setsockopt(&fd, BindToDevice, &OsString::from(iface))
        .map_err(|e| SlaacError::Transport(format!("SO_BINDTODEVICE({iface}): {e}")))?;
    setsockopt(&fd, Ipv6RecvHopLimit, &true)
        .map_err(|e| SlaacError::Transport(format!("IPV6_RECVHOPLIMIT: {e}")))?;

    let all_routers = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    let dest = SocketAddrV6::new(all_routers, 0, 0, ifindex);
    let rs = build_router_solicitation(mac);
    sendto(&fd, &rs, SendFlags::empty(), &dest)
        .map_err(|e| SlaacError::Transport(e.to_string()))?;

    let deadline = Instant::now() + timeout;
    recv_ra_loop(&fd, ifindex, deadline)
}

fn recv_ra_loop(
    fd: &rustix::fd::OwnedFd,
    ifindex: u32,
    deadline: Instant,
) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError> {
    let mut buf = vec![0u8; MAX_ICMPV6_PACKET_BYTES];
    let mut cmsg_buf = nix::cmsg_space!(i32);
    let mut skipped = 0usize;
    loop {
        if skipped >= MAX_NON_RA_FRAMES {
            return Ok(None);
        }
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Ok(None);
        }
        set_socket_timeout(fd, Timeout::Recv, Some(remaining))
            .map_err(|e| SlaacError::Transport(e.to_string()))?;

        let recv_res = {
            let mut iov = [IoSliceMut::new(&mut buf[..])];
            recvmsg::<SockaddrIn6>(
                fd.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::empty(),
            )
            .map(|msg| {
                let truncated = msg.flags.contains(MsgFlags::MSG_TRUNC);
                let peer = msg.address.map(|a| (a.ip(), a.scope_id()));
                let hop_limit = msg.cmsgs().ok().and_then(|iter| {
                    let mut hl = None;
                    for cmsg in iter {
                        if let ControlMessageOwned::Ipv6HopLimit(v) = cmsg {
                            hl = Some(v);
                        }
                    }
                    hl
                });
                (msg.bytes, truncated, peer, hop_limit)
            })
        };

        match recv_res {
            Ok((n, truncated, peer, hop_limit)) => {
                if truncated || n < 16 {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                let Some((src_ip, scope_id)) = peer else {
                    skipped = skipped.saturating_add(1);
                    continue;
                };
                if buf.first().copied() != Some(ICMPV6_ROUTER_ADVERTISEMENT)
                    || buf.get(1).copied() != Some(0)
                {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                if validate_ra_metadata(src_ip, scope_id, ifindex, hop_limit).is_err() {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                if let Ok(ra) = parse_router_advertisement(&buf[..n]) {
                    return Ok(Some((src_ip, ra)));
                }
                skipped = skipped.saturating_add(1);
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::ETIMEDOUT) => return Ok(None),
            Err(err) => return Err(SlaacError::Transport(err.to_string())),
        }
    }
}

/// Deterministic in-memory SLAAC transport mock for unit and UDS integration tests.
#[derive(Debug)]
pub struct MockSlaacTransport {
    /// Link-local router address to return.
    pub router_addr: Ipv6Addr,
    /// Router Advertisement payload to return.
    pub advertisement: RouterAdvertisement,
    /// Count of `solicit_router` calls.
    pub solicit_calls: Mutex<u32>,
}

impl Default for MockSlaacTransport {
    fn default() -> Self {
        Self {
            router_addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            advertisement: RouterAdvertisement {
                cur_hop_limit: 64,
                managed: false,
                other_config: false,
                router_lifetime_secs: 1800,
                prefixes: vec![PrefixInfoOption {
                    prefix_len: 64,
                    on_link: true,
                    autonomous: true,
                    valid_lifetime: 86_400,
                    preferred_lifetime: 14_400,
                    prefix: Ipv6Addr::new(0xfd00, 0x10, 0, 0, 0, 0, 0, 0),
                }],
                rdnss_servers: vec![Ipv6Addr::new(0xfd00, 0x10, 0, 0, 0, 0, 0, 0x53)],
            },
            solicit_calls: Mutex::new(0),
        }
    }
}

#[tonic::async_trait]
impl SlaacTransport for MockSlaacTransport {
    async fn solicit_router(
        &self,
        _iface: &str,
        _ifindex: u32,
        _mac: [u8; 6],
        _timeout: Duration,
    ) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError> {
        if let Ok(mut g) = self.solicit_calls.lock() {
            *g = g.saturating_add(1);
        }
        Ok(Some((self.router_addr, self.advertisement.clone())))
    }
}

/// Configuration bundle passed to [`SlaacManager::start_or_reconfigure`].
pub struct SlaacStartConfig {
    /// Target interface name.
    pub iface: String,
    /// Target kernel interface index.
    pub ifindex: u32,
    /// Interface Ethernet MAC address.
    pub mac: [u8; 6],
    /// Bounded initial RS/RA timeout.
    pub initial_timeout: Duration,
    /// ICMPv6 SLAAC transport.
    pub transport: Arc<dyn SlaacTransport>,
    /// Netlink driver.
    pub netlink: Arc<dyn NetlinkDriver>,
    /// Per-interface DNS manager.
    pub dns: Arc<DnsManager>,
}

/// Manages bounded initial SLAAC RS/RA discovery and cancellable background refresh tasks per
/// interface.
#[derive(Debug, Default)]
pub struct SlaacManager {
    tasks: Mutex<HashMap<String, JoinHandle<()>>>,
    iface_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Drop for SlaacManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tasks.lock() {
            for (_, h) in guard.drain() {
                h.abort();
            }
        }
    }
}

impl SlaacManager {
    /// Returns the number of currently tracked background SLAAC tasks.
    #[must_use]
    pub fn active_task_count(&self) -> usize {
        self.tasks.lock().map_or(0, |g| g.len())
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

    /// Cancels any prior SLAAC task for `cfg.iface`, runs a bounded initial RS/RA exchange, programs
    /// derived IPv6 address(es), default route, and RDNSS DNS servers, and spawns a background
    /// refresh loop.
    pub async fn start_or_reconfigure(
        self: &Arc<Self>,
        cfg: SlaacStartConfig,
    ) -> Result<Vec<Ipv6Addr>, SlaacError> {
        let SlaacStartConfig {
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
        self.cancel_task(&iface).await;
        let acquired = solicit_and_apply(
            &iface,
            ifindex,
            mac,
            initial_timeout,
            &*transport,
            &netlink,
            &dns,
        )
        .await?;

        let iface_bg = iface.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(DEFAULT_SLAAC_REFRESH_SECS)).await;
                let _ = solicit_and_apply(
                    &iface_bg,
                    ifindex,
                    mac,
                    initial_timeout,
                    &*transport,
                    &netlink,
                    &dns,
                )
                .await;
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

    /// Cancels any active SLAAC task for `iface` and clears SLAAC RDNSS DNS entries off the
    /// Tokio async reactor thread.
    pub async fn stop_interface(
        &self,
        iface: &str,
        dns: &Arc<DnsManager>,
    ) -> Result<(), SlaacError> {
        let iface_mutex = self.interface_lock(iface);
        let _iface_guard = iface_mutex.lock().await;
        self.cancel_task(iface).await;
        let dns_bg = Arc::clone(dns);
        let iface_dns = iface.to_owned();
        tokio::task::spawn_blocking(move || dns_bg.set_slaac_v6(&iface_dns, &[]))
            .await
            .map_err(|e| SlaacError::Apply(format!("SLAAC DNS clear join error: {e}")))?
            .map_err(|e| SlaacError::Apply(e.to_string()))?;
        Ok(())
    }

    /// Aborts all active background SLAAC tasks.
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
}

async fn solicit_and_apply(
    iface: &str,
    ifindex: u32,
    mac: [u8; 6],
    timeout: Duration,
    transport: &dyn SlaacTransport,
    netlink: &Arc<dyn NetlinkDriver>,
    dns: &Arc<DnsManager>,
) -> Result<Vec<Ipv6Addr>, SlaacError> {
    let Some((router_addr, ra)) = transport
        .solicit_router(iface, ifindex, mac, timeout)
        .await?
    else {
        return Ok(Vec::new());
    };

    let mut derived_addrs = Vec::new();
    let mut cidrs = Vec::new();
    for pio in &ra.prefixes {
        if pio.autonomous
            && pio.valid_lifetime > 0
            && pio.prefix_len == 64
            && let Some(addr) = derive_eui64_address(pio.prefix, pio.prefix_len, mac)
        {
            derived_addrs.push(addr);
            cidrs.push((IpAddr::V6(addr), 64));
        }
    }

    let nl = Arc::clone(netlink);
    let dns_bg = Arc::clone(dns);
    let iface_owned = iface.to_owned();
    let router_lifetime_secs = ra.router_lifetime_secs;
    let dns_ips: Vec<IpAddr> = ra.rdnss_servers.iter().copied().map(IpAddr::V6).collect();
    tokio::task::spawn_blocking(move || -> Result<(), SlaacError> {
        if !cidrs.is_empty() {
            nl.apply_interface(ifindex, 0, Some(true), &cidrs)
                .map_err(|e| SlaacError::Apply(e.to_string()))?;
        }
        if router_lifetime_secs > 0 {
            nl.apply_static_routes(
                ifindex,
                &[(
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    0,
                    IpAddr::V6(router_addr),
                    100,
                )],
            )
            .map_err(|e| SlaacError::Apply(e.to_string()))?;
        }
        dns_bg
            .set_slaac_v6(&iface_owned, &dns_ips)
            .map_err(|e| SlaacError::Apply(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|e| SlaacError::Apply(format!("SLAAC apply task join error: {e}")))??;

    Ok(derived_addrs)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use crate::netlink::RecordingNetlinkDriver;

    use super::*;

    #[test]
    fn builds_rs_parses_ra_and_derives_eui64_and_opaque_slaac_addrs() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let rs = build_router_solicitation(mac);
        assert_eq!(rs.len(), 16);
        assert_eq!(rs[0], ICMPV6_ROUTER_SOLICITATION);
        assert_eq!(rs[8], ND_OPT_SOURCE_LINK_LAYER);
        assert_eq!(&rs[10..16], &mac);

        let ra = RouterAdvertisement {
            cur_hop_limit: 64,
            managed: false,
            other_config: true,
            router_lifetime_secs: 1800,
            prefixes: vec![PrefixInfoOption {
                prefix_len: 64,
                on_link: true,
                autonomous: true,
                valid_lifetime: 86_400,
                preferred_lifetime: 14_400,
                prefix: "2001:db8:abcd::".parse().unwrap(),
            }],
            rdnss_servers: vec!["2001:db8:abcd::53".parse().unwrap()],
        };
        let raw = encode_router_advertisement(&ra);
        let parsed = parse_router_advertisement(&raw).unwrap();
        assert_eq!(parsed, ra);

        let eui = derive_eui64_address("2001:db8:abcd::".parse().unwrap(), 64, mac).unwrap();
        assert_eq!(
            eui,
            "2001:db8:abcd::5054:ff:fe12:3456"
                .parse::<Ipv6Addr>()
                .unwrap()
        );

        let opaque = derive_opaque_slaac_address(
            "2001:db8:abcd::".parse().unwrap(),
            64,
            "eth0",
            b"node-secret-seed",
        )
        .unwrap();
        assert_ne!(opaque, eui);

        // Zero-length option must be rejected cleanly.
        let mut bad_opt = raw.clone();
        bad_opt[17] = 0;
        assert!(parse_router_advertisement(&bad_opt).is_err());

        // Reject non-global SLAAC prefixes (`fe80::/64`, `::/64`, `ff02::/64`, `::1`, non-/64).
        for bad_prefix in ["fe80::", "fe80:1::", "febf::", "::", "::1", "ff02::"] {
            let p: Ipv6Addr = bad_prefix.parse().unwrap();
            assert_eq!(
                derive_eui64_address(p, 64, mac),
                None,
                "accepted {bad_prefix}"
            );
            assert_eq!(
                derive_opaque_slaac_address(p, 64, "eth0", b"seed"),
                None,
                "opaque accepted {bad_prefix}"
            );
        }
        assert_eq!(
            derive_eui64_address("2001:db8:abcd::".parse().unwrap(), 48, mac),
            None
        );
        assert_eq!(
            derive_opaque_slaac_address("2001:db8:abcd::".parse().unwrap(), 64, "eth0", b""),
            None
        );

        // Reject invalid RDNSS option lengths (`opt_units < 3` and even `opt_units`), invalid PIO
        // length, truncated header, and wrong ICMPv6 type.
        let mut bad_rdnss_even = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0xC0, 0, 60];
        bad_rdnss_even.extend_from_slice(&[0u8; 8]);
        bad_rdnss_even.push(ND_OPT_RDNSS);
        bad_rdnss_even.push(2); // even (16 bytes -> malformed!)
        bad_rdnss_even.extend_from_slice(&[0u8; 14]);
        assert!(matches!(
            parse_router_advertisement(&bad_rdnss_even),
            Err(SlaacError::Malformed(_))
        ));

        let mut bad_rdnss_short = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 60];
        bad_rdnss_short.extend_from_slice(&[0u8; 8]);
        bad_rdnss_short.push(ND_OPT_RDNSS);
        bad_rdnss_short.push(1); // < 3 -> malformed!
        bad_rdnss_short.extend_from_slice(&[0u8; 6]);
        assert!(matches!(
            parse_router_advertisement(&bad_rdnss_short),
            Err(SlaacError::Malformed(_))
        ));

        let mut bad_pio = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 60];
        bad_pio.extend_from_slice(&[0u8; 8]);
        bad_pio.push(ND_OPT_PREFIX_INFO);
        bad_pio.push(2); // must be 4 (32 bytes)
        bad_pio.extend_from_slice(&[0u8; 14]);
        assert!(matches!(
            parse_router_advertisement(&bad_pio),
            Err(SlaacError::Malformed(_))
        ));

        assert!(parse_router_advertisement(&[134, 0, 0]).is_err());
        let mut bad_type = raw;
        bad_type[0] = ICMPV6_ROUTER_SOLICITATION;
        assert!(parse_router_advertisement(&bad_type).is_err());

        // Truncated ND option header (1 trailing byte) and option exceeding packet bounds.
        let mut trunc_opt = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 60];
        trunc_opt.extend_from_slice(&[0u8; 8]);
        trunc_opt.push(ND_OPT_PREFIX_INFO);
        assert!(matches!(
            parse_router_advertisement(&trunc_opt),
            Err(SlaacError::Malformed(_))
        ));
        let mut overlong_opt = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 60];
        overlong_opt.extend_from_slice(&[0u8; 8]);
        overlong_opt.extend_from_slice(&[ND_OPT_PREFIX_INFO, 4, 64, 0]);
        assert!(matches!(
            parse_router_advertisement(&overlong_opt),
            Err(SlaacError::Malformed(_))
        ));

        // Zero-lifetime RDNSS option is ignored cleanly.
        let mut zero_rdnss = vec![ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 0];
        zero_rdnss.extend_from_slice(&[0u8; 8]);
        zero_rdnss.push(ND_OPT_RDNSS);
        zero_rdnss.push(3);
        zero_rdnss.extend_from_slice(&[0u8; 6]); // reserved + 0 lifetime
        zero_rdnss.extend_from_slice(&"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        let parsed_zero = parse_router_advertisement(&zero_rdnss).unwrap();
        assert!(parsed_zero.rdnss_servers.is_empty());
    }

    struct SilentSlaacTransport;

    #[tonic::async_trait]
    impl SlaacTransport for SilentSlaacTransport {
        async fn solicit_router(
            &self,
            _iface: &str,
            _ifindex: u32,
            _mac: [u8; 6],
            _timeout: Duration,
        ) -> Result<Option<(Ipv6Addr, RouterAdvertisement)>, SlaacError> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn slaac_manager_applies_addr_route_rdnss_and_cancels_cleanly() {
        let dir = tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let dns = Arc::new(DnsManager::new(&resolv));
        let nl = Arc::new(RecordingNetlinkDriver::default());
        let mgr = Arc::new(SlaacManager::default());
        let transport: Arc<dyn SlaacTransport> = Arc::new(MockSlaacTransport::default());
        let mac = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];

        let addrs = mgr
            .start_or_reconfigure(SlaacStartConfig {
                iface: "eth0".to_owned(),
                ifindex: 2,
                mac,
                initial_timeout: Duration::from_millis(100),
                transport: transport.clone(),
                netlink: nl.clone(),
                dns: dns.clone(),
            })
            .await
            .unwrap();
        assert_eq!(addrs.len(), 1);
        assert!(
            nl.dump_addrs()
                .unwrap()
                .get(&2)
                .unwrap()
                .iter()
                .any(|c| c == "fd00:10::5054:ff:fe11:2233/64")
        );
        assert_eq!(nl.routes.lock().unwrap().len(), 1);
        assert!(fs::read_to_string(&resolv).unwrap().contains("fd00:10::53"));
        assert_eq!(mgr.active_task_count(), 1);

        // Concurrent reconfigure + stop_interface race on same interface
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
                        .start_or_reconfigure(SlaacStartConfig {
                            iface: "eth0".to_owned(),
                            ifindex: 2,
                            mac,
                            initial_timeout: Duration::from_millis(20),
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

        mgr.stop_interface("eth0", &dns).await.unwrap();
        assert_eq!(mgr.active_task_count(), 0);
        assert!(!fs::read_to_string(&resolv).unwrap().contains("fd00:10::53"));

        // Silent RA transport returns empty derived address list without error.
        let silent: Arc<dyn SlaacTransport> = Arc::new(SilentSlaacTransport);
        let empty = mgr
            .start_or_reconfigure(SlaacStartConfig {
                iface: "eth0".to_owned(),
                ifindex: 2,
                mac,
                initial_timeout: Duration::from_millis(20),
                transport: silent,
                netlink: nl,
                dns,
            })
            .await
            .unwrap();
        assert!(empty.is_empty());
        mgr.shutdown_all().await;
        assert_eq!(mgr.active_task_count(), 0);

        // Live Icmpv6SlaacTransport in unprivileged environment exits cleanly (Ok(None) or Err(Transport)).
        let live_res = Icmpv6SlaacTransport
            .solicit_router("lo", 1, mac, Duration::from_millis(15))
            .await;
        assert!(live_res.is_ok() || matches!(live_res, Err(SlaacError::Transport(_))));

        // RFC 4861 §6.1.2 metadata validation: accept only hop_limit=255, matching non-zero scope_id,
        // and unicast link-local source address.
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        assert!(validate_ra_metadata(ll, 2, 2, Some(255)).is_ok());
        assert!(validate_ra_metadata(ll, 2, 2, None).is_err());
        assert!(validate_ra_metadata(ll, 2, 2, Some(254)).is_err());
        assert!(validate_ra_metadata(ll, 2, 2, Some(64)).is_err());
        assert!(validate_ra_metadata(ll, 0, 2, Some(255)).is_err());
        assert!(validate_ra_metadata(ll, 3, 2, Some(255)).is_err());
        assert!(validate_ra_metadata(ll, 0, 0, Some(255)).is_err());
        for bad_ip in ["2001:db8::1", "fd00::1", "::", "::1", "ff02::1"] {
            let ip: Ipv6Addr = bad_ip.parse().unwrap();
            assert!(
                validate_ra_metadata(ip, 2, 2, Some(255)).is_err(),
                "expected rejection for non-link-local source {bad_ip}"
            );
        }

        // Exercise recv_ra_loop directly over an unprivileged IPv6 loopback UDP socket:
        // non-RA junk and spoofed loopback/zero-scope/missing-hop-limit RAs MUST all be dropped,
        // timing out cleanly with Ok(None).
        let rx = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = std::net::UdpSocket::bind("[::1]:0").unwrap();
        tx.send_to(b"not-an-ra-packet", rx_addr).unwrap();
        let valid_ra = RouterAdvertisement {
            cur_hop_limit: 64,
            managed: true,
            other_config: true,
            router_lifetime_secs: 900,
            prefixes: vec![PrefixInfoOption {
                prefix_len: 64,
                on_link: true,
                autonomous: true,
                valid_lifetime: 3600,
                preferred_lifetime: 1800,
                prefix: "2001:db8:cafe::".parse().unwrap(),
            }],
            rdnss_servers: vec!["2001:db8:cafe::53".parse().unwrap()],
        };
        tx.send_to(&encode_router_advertisement(&valid_ra), rx_addr)
            .unwrap();

        let rx_fd: rustix::fd::OwnedFd = rx.into();
        assert!(
            recv_ra_loop(&rx_fd, 1, Instant::now() + Duration::from_millis(50))
                .unwrap()
                .is_none()
        );
    }
}
