// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Linux `NETLINK_ROUTE` message encoder, decoder, and safe `rustix` transport.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, bind, recv, send, socket};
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

    /// Applies MTU, optional `IFF_UP`, and IP/CIDR addresses to `ifindex`.
    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: bool,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError>;
}

/// Production `NETLINK_ROUTE` driver over safe `rustix::net` sockets.
#[derive(Debug, Default)]
pub struct LinuxNetlinkDriver;

impl NetlinkDriver for LinuxNetlinkDriver {
    fn dump_addrs(&self) -> Result<HashMap<u32, Vec<String>>, NetlinkError> {
        let fd = open_route_socket()?;
        let req = build_rtm_getaddr_request(1);
        send(&fd, &req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;

        let mut result: HashMap<u32, Vec<String>> = HashMap::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let (n, _) = recv(&fd, &mut buf[..], RecvFlags::empty())
                .map_err(|e| NetlinkError::Socket(e.to_string()))?;
            let filled = &buf[..n.min(buf.len())];
            if filled.is_empty() {
                break;
            }
            let done = parse_rtm_getaddr_chunk(filled, &mut result)?;
            if done {
                break;
            }
        }
        Ok(result)
    }

    fn apply_interface(
        &self,
        ifindex: u32,
        mtu: u32,
        admin_up: bool,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError> {
        let fd = open_route_socket()?;
        let link_req = build_rtm_setlink_request(2, ifindex, mtu, admin_up);
        send_and_expect_ack(&fd, &link_req)?;

        for (idx, (ip, prefix)) in cidrs.iter().enumerate() {
            let seq = u32::try_from(idx + 3).unwrap_or(u32::MAX);
            let addr_req = build_rtm_newaddr_request(seq, ifindex, *ip, *prefix);
            // Ignore EEXIST (-17) when re-applying identical IP configuration.
            if let Err(err) = send_and_expect_ack(&fd, &addr_req)
                && !matches!(err, NetlinkError::KernelErrno(-17))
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
        _admin_up: bool,
        cidrs: &[(IpAddr, u8)],
    ) -> Result<(), NetlinkError> {
        if let Ok(mut m) = self.mtus.lock()
            && mtu > 0
        {
            m.insert(ifindex, mtu);
        }
        if let Ok(mut a) = self.addrs.lock() {
            let formatted: Vec<String> = cidrs.iter().map(|(ip, p)| format!("{ip}/{p}")).collect();
            if !formatted.is_empty() {
                a.insert(ifindex, formatted);
            }
        }
        Ok(())
    }
}

fn open_route_socket() -> Result<rustix::fd::OwnedFd, NetlinkError> {
    let fd = socket(AddressFamily::NETLINK, SocketType::RAW, None)
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    Ok(fd)
}

fn send_and_expect_ack(fd: &rustix::fd::OwnedFd, req: &[u8]) -> Result<(), NetlinkError> {
    send(fd, req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    let mut buf = vec![0u8; 8192];
    let (n, _) = recv(fd, &mut buf[..], RecvFlags::empty())
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    parse_netlink_ack(&buf[..n.min(buf.len())])
}

/// Builds an `RTM_GETADDR` (`AF_UNSPEC`, `NLM_F_DUMP`) request message.
#[must_use]
pub fn build_rtm_getaddr_request(seq: u32) -> Vec<u8> {
    // nlmsghdr (16) + ifaddrmsg (8) = 24 bytes
    let mut pkt = Vec::with_capacity(24);
    push_nlmsghdr(&mut pkt, 24, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt
}

/// Builds an `RTM_SETLINK` request updating `IFF_UP` and optional `IFLA_MTU`.
#[must_use]
pub fn build_rtm_setlink_request(seq: u32, ifindex: u32, mtu: u32, admin_up: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    push_nlmsghdr(&mut pkt, 0, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    let flags = if admin_up { IFF_UP } else { 0 };
    let change = if admin_up { IFF_UP } else { 0 };
    // ifinfomsg (16 bytes): family(1), pad(1), type(2), index(i32), flags(u32), change(u32)
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    pkt.extend_from_slice(&flags.to_ne_bytes());
    pkt.extend_from_slice(&change.to_ne_bytes());

    if mtu > 0 {
        push_rtattr(&mut pkt, IFLA_MTU, &mtu.to_ne_bytes());
    }
    patch_nlmsg_len(&mut pkt);
    pkt
}

/// Builds an `RTM_NEWADDR` request attaching `ip/prefix` to `ifindex`.
#[must_use]
pub fn build_rtm_newaddr_request(seq: u32, ifindex: u32, ip: IpAddr, prefix: u8) -> Vec<u8> {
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
            push_rtattr(&mut pkt, IFA_LOCAL, &octets);
            push_rtattr(&mut pkt, IFA_ADDRESS, &octets);
        }
        IpAddr::V6(v6) => {
            push_rtattr(&mut pkt, IFA_ADDRESS, &v6.octets());
        }
    }
    patch_nlmsg_len(&mut pkt);
    pkt
}

/// Parses an `NLMSG_ERROR` acknowledgement packet (`errno == 0` => `Ok(())`).
pub fn parse_netlink_ack(buf: &[u8]) -> Result<(), NetlinkError> {
    if buf.len() < 20 {
        return Err(NetlinkError::Malformed("netlink ACK truncated".to_owned()));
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
    mut buf: &[u8],
    out: &mut HashMap<u32, Vec<String>>,
) -> Result<bool, NetlinkError> {
    while buf.len() >= 16 {
        let len =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < 16 || len > buf.len() {
            return Err(NetlinkError::Malformed(format!("invalid nlmsg_len={len}")));
        }

        let msg_body = &buf[16..len];
        match msg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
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

        let aligned = align4(len);
        if aligned >= buf.len() {
            break;
        }
        buf = &buf[aligned..];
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
        let step = align4(rta_len);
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

fn patch_nlmsg_len(pkt: &mut [u8]) {
    let len = u32::try_from(pkt.len()).unwrap_or(u32::MAX);
    pkt[0..4].copy_from_slice(&len.to_ne_bytes());
}

fn push_rtattr(pkt: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let raw_len = 4 + payload.len();
    let rta_len = u16::try_from(raw_len).unwrap_or(u16::MAX);
    pkt.extend_from_slice(&rta_len.to_ne_bytes());
    pkt.extend_from_slice(&attr_type.to_ne_bytes());
    pkt.extend_from_slice(payload);
    let pad = align4(raw_len) - raw_len;
    pkt.resize(pkt.len() + pad, 0);
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_netlink_addr_and_ack_frames() {
        let get = build_rtm_getaddr_request(7);
        assert_eq!(get.len(), 24);

        let setlink = build_rtm_setlink_request(8, 2, 1500, true);
        assert!(setlink.len() >= 40);

        let mut newaddr =
            build_rtm_newaddr_request(9, 2, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 24);
        // Append NLMSG_DONE message immediately after RTM_NEWADDR to simulate multipart dump.
        let done_offset = newaddr.len();
        push_nlmsghdr(&mut newaddr, 16, NLMSG_DONE, 0, 9);
        assert!(newaddr.len() == done_offset + 16);

        let mut map = HashMap::new();
        let done = parse_rtm_getaddr_chunk(&newaddr, &mut map).unwrap();
        assert!(done);
        assert_eq!(map.get(&2).unwrap(), &vec!["10.0.2.15/24".to_owned()]);

        let mut ipv6_pkt = build_rtm_newaddr_request(10, 3, IpAddr::V6(Ipv6Addr::LOCALHOST), 128);
        push_nlmsghdr(&mut ipv6_pkt, 16, NLMSG_DONE, 0, 10);
        let done6 = parse_rtm_getaddr_chunk(&ipv6_pkt, &mut map).unwrap();
        assert!(done6);
        assert_eq!(map.get(&3).unwrap(), &vec!["::1/128".to_owned()]);

        // ACK parsing (errno = 0 -> Ok, errno = -1 -> KernelErrno(-1)).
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

        // Test NLMSG_NOOP, NLMSG_ERROR in dump, and truncated nlmsg_len.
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
    }
}
