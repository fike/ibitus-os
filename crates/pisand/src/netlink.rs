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
    AddressFamily, RecvFlags, SendFlags, SocketAddrAny, SocketType, bind, recvfrom, send, socket,
};
use thiserror::Error;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_DUMP: u16 = 0x0300;

const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;

const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFF_UP: u32 = 1;

const AF_UNSPEC: u8 = 0;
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
            let (filled, addr) = recv_netlink_datagram(&fd)?;
            if !is_kernel_netlink_sender(addr) {
                skipped = skipped.saturating_add(1);
                if skipped > MAX_SKIPPED_FRAMES {
                    return Err(NetlinkError::Malformed(
                        "exceeded non-kernel netlink frame limit during dump".to_owned(),
                    ));
                }
                continue;
            }
            if filled.is_empty() {
                return Ok(result);
            }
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

    fn reported_mtu(&self, ifindex: u32) -> Option<u32> {
        self.mtus.lock().ok().and_then(|m| m.get(&ifindex).copied())
    }
}

fn open_route_socket() -> Result<rustix::fd::OwnedFd, NetlinkError> {
    // Per `rustix::net::netlink` docs (1.1+), `None` selects `NETLINK_ROUTE` (protocol 0).
    let fd = socket(AddressFamily::NETLINK, SocketType::RAW, None)
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    set_socket_timeout(&fd, Timeout::Recv, Some(NETLINK_RECV_TIMEOUT))
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    Ok(fd)
}

fn recv_netlink_datagram(
    fd: &rustix::fd::OwnedFd,
) -> Result<(Vec<u8>, Option<SocketAddrAny>), NetlinkError> {
    let mut peek_buf = [0u8; 4];
    let (peek_n, real_len, _) = recvfrom(fd, &mut peek_buf[..], RecvFlags::PEEK | RecvFlags::TRUNC)
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    let alloc_len = real_len.max(peek_n);
    if alloc_len > MAX_NETLINK_DATAGRAM_BYTES {
        return Err(NetlinkError::Malformed(format!(
            "netlink datagram size {alloc_len} exceeds limit {MAX_NETLINK_DATAGRAM_BYTES}"
        )));
    }
    let mut buf = vec![0u8; alloc_len];
    let (n, _, addr) = recvfrom(fd, &mut buf[..], RecvFlags::empty())
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    buf.truncate(n.min(buf.len()));
    Ok((buf, addr))
}

fn is_kernel_netlink_sender(addr: Option<SocketAddrAny>) -> bool {
    addr.and_then(|a| SocketAddrNetlink::try_from(a).ok())
        .is_some_and(|nl| nl.pid() == 0)
}

fn send_and_expect_ack(
    fd: &rustix::fd::OwnedFd,
    req: &[u8],
    expected_seq: u32,
) -> Result<(), NetlinkError> {
    send(fd, req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    for _ in 0..MAX_SKIPPED_FRAMES {
        let (pkt, addr) = recv_netlink_datagram(fd)?;
        if !is_kernel_netlink_sender(addr) {
            continue;
        }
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

fn validate_ifindex(ifindex: u32) -> Result<i32, NetlinkError> {
    if ifindex == 0 {
        return Err(NetlinkError::Malformed(
            "ifindex must be strictly positive".to_owned(),
        ));
    }
    i32::try_from(ifindex)
        .map_err(|_| NetlinkError::Malformed(format!("ifindex {ifindex} exceeds i32::MAX")))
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

/// Builds an `RTM_NEWADDR` request attaching `ip/prefix` to `ifindex`.
pub fn build_rtm_newaddr_request(
    seq: u32,
    ifindex: u32,
    ip: IpAddr,
    prefix: u8,
) -> Result<Vec<u8>, NetlinkError> {
    let _ = validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(64);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    push_nlmsghdr(&mut pkt, 0, RTM_NEWADDR, flags, seq);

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

fn push_nlmsghdr(pkt: &mut Vec<u8>, len: u32, msg_type: u16, flags: u16, seq: u32) {
    pkt.extend_from_slice(&len.to_ne_bytes());
    pkt.extend_from_slice(&msg_type.to_ne_bytes());
    pkt.extend_from_slice(&flags.to_ne_bytes());
    pkt.extend_from_slice(&seq.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
}

fn patch_nlmsg_len(pkt: &mut [u8]) -> Result<(), NetlinkError> {
    let len = u32::try_from(pkt.len())
        .map_err(|_| NetlinkError::Malformed("netlink message length overflow".to_owned()))?;
    pkt[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

fn push_rtattr(pkt: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> Result<(), NetlinkError> {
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
}
