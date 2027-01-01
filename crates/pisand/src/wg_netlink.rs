// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Linux WireGuard `NETLINK_GENERIC` encoder, decoder, key manager, and driver.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SystemRandom, generate};
use rustix::fs::{Mode, OFlags, fchmod, fstat, open};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketAddrAny, SocketFlags, SocketType, bind,
    recvfrom, send, socket_with,
};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::netlink::NetlinkError;
use crate::sysfs::validate_iface_name;

const NETLINK_GENERIC_PROTO: u32 = 16;
const GENL_ID_CTRL: u16 = 0x0010;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &[u8] = b"wireguard\0";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

const WGPEER_F_REMOVE_ME: u32 = 1 << 0;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3FFF;

const AF_INET_U16: u16 = 2;
const AF_INET6_U16: u16 = 10;

const GENL_RECV_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SKIPPED_FRAMES: usize = 64;
const MAX_DUMP_FRAMES: usize = 1024;
const MAX_GENL_DATAGRAM_BYTES: usize = 1024 * 1024;
const WG_KEY_LEN: usize = 32;

/// Parsed allowed-IP CIDR entry for a WireGuard peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardAllowedIp {
    /// Network address (IPv4 or IPv6).
    pub ip: IpAddr,
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub cidr: u8,
}

/// Configuration for programming a WireGuard peer via `WG_CMD_SET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeerConfig {
    /// Peer Curve25519 public key (32 bytes).
    pub public_key: [u8; 32],
    /// Optional peer UDP socket address.
    pub endpoint: Option<SocketAddr>,
    /// Allowed routed CIDRs for this peer (replaces existing allowed IPs).
    pub allowed_ips: Vec<WireGuardAllowedIp>,
    /// Persistent keepalive interval in seconds (`0` disables keepalive).
    pub persistent_keepalive_secs: u16,
}

/// Runtime state for a single WireGuard peer returned by `WG_CMD_GET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeerInfo {
    /// Peer Curve25519 public key (32 bytes).
    pub public_key: [u8; 32],
    /// Configured UDP endpoint if present.
    pub endpoint: Option<SocketAddr>,
    /// Last handshake Unix timestamp in seconds (`0` if never completed).
    pub last_handshake_sec: i64,
    /// Total received bytes from this peer.
    pub rx_bytes: u64,
    /// Total transmitted bytes to this peer.
    pub tx_bytes: u64,
    /// Persistent keepalive interval in seconds.
    pub persistent_keepalive_secs: u16,
    /// Configured allowed IPs.
    pub allowed_ips: Vec<WireGuardAllowedIp>,
}

/// Runtime WireGuard device state returned by `WG_CMD_GET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardDeviceInfo {
    /// Kernel interface index.
    pub ifindex: u32,
    /// Device Curve25519 public key (if configured).
    pub public_key: Option<[u8; 32]>,
    /// Configured UDP listen port (`0` if unset).
    pub listen_port: u16,
    /// Active peers currently programmed on this interface.
    pub peers: Vec<WireGuardPeerInfo>,
}

/// Abstract WireGuard `NETLINK_GENERIC` driver enabling deterministic unit/E2E tests.
pub trait WireGuardDriver: Send + Sync {
    /// Configures the interface private key and optional listen port.
    fn ensure_device(
        &self,
        iface: &str,
        ifindex: u32,
        listen_port: Option<u16>,
        private_key: &[u8; 32],
    ) -> Result<(), NetlinkError>;

    /// Programs or updates a peer on `ifindex` (`WGPEER_F_REPLACE_ALLOWEDIPS`).
    fn set_peer(&self, ifindex: u32, peer: &WireGuardPeerConfig) -> Result<(), NetlinkError>;

    /// Removes a peer from `ifindex` (`WGPEER_F_REMOVE_ME`).
    fn remove_peer(&self, ifindex: u32, peer_pubkey: &[u8; 32]) -> Result<(), NetlinkError>;

    /// Queries live WireGuard device and peer telemetry for `ifindex`.
    fn get_device(&self, ifindex: u32) -> Result<WireGuardDeviceInfo, NetlinkError>;
}

/// Production WireGuard driver using pure-Rust `NETLINK_GENERIC` sockets.
#[derive(Debug, Default)]
pub struct LinuxWireGuardDriver;

impl WireGuardDriver for LinuxWireGuardDriver {
    fn ensure_device(
        &self,
        iface: &str,
        ifindex: u32,
        listen_port: Option<u16>,
        private_key: &[u8; 32],
    ) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let fd = open_genl_socket()?;
        let family_id = resolve_wireguard_family_id(&fd, 1)?;
        // Linux WireGuard netlink rejects specifying both WGDEVICE_A_IFINDEX and WGDEVICE_A_IFNAME
        // with -EBADR; pass strictly one identifier.
        let req = build_wg_set_device_key_request(
            family_id,
            2,
            ifindex,
            if ifindex != 0 { None } else { Some(iface) },
            listen_port,
            private_key,
        )?;
        send_and_expect_genl_ack(&fd, &req, 2)
    }

    fn set_peer(&self, ifindex: u32, peer: &WireGuardPeerConfig) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let fd = open_genl_socket()?;
        let family_id = resolve_wireguard_family_id(&fd, 1)?;
        let req = build_wg_set_peer_request(family_id, 3, ifindex, peer)?;
        send_and_expect_genl_ack(&fd, &req, 3)
    }

    fn remove_peer(&self, ifindex: u32, peer_pubkey: &[u8; 32]) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let fd = open_genl_socket()?;
        let family_id = resolve_wireguard_family_id(&fd, 1)?;
        let req = build_wg_remove_peer_request(family_id, 4, ifindex, peer_pubkey)?;
        send_and_expect_genl_ack(&fd, &req, 4)
    }

    fn get_device(&self, ifindex: u32) -> Result<WireGuardDeviceInfo, NetlinkError> {
        validate_ifindex(ifindex)?;
        let fd = open_genl_socket()?;
        let family_id = resolve_wireguard_family_id(&fd, 1)?;
        let dump_seq = 5u32;
        let req = build_wg_get_device_request(family_id, dump_seq, ifindex)?;
        send(&fd, &req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;

        let mut info = WireGuardDeviceInfo {
            ifindex,
            public_key: None,
            listen_port: 0,
            peers: Vec::new(),
        };
        let mut skipped = 0usize;
        for _ in 0..MAX_DUMP_FRAMES {
            let Some(pkt) = recv_kernel_genl_datagram(&fd)? else {
                skipped = skipped.saturating_add(1);
                if skipped > MAX_SKIPPED_FRAMES {
                    return Err(NetlinkError::Malformed(
                        "exceeded non-kernel generic netlink frame limit".to_owned(),
                    ));
                }
                continue;
            };
            if pkt.len() >= 16 {
                let first_seq = u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                if first_seq != dump_seq {
                    skipped = skipped.saturating_add(1);
                    if skipped > MAX_DUMP_FRAMES {
                        return Err(NetlinkError::Malformed(
                            "exceeded mismatched generic netlink sequence frames".to_owned(),
                        ));
                    }
                    continue;
                }
            }
            if parse_wg_get_device_chunk_for_seq(&pkt, family_id, Some(dump_seq), &mut info)? {
                return Ok(info);
            }
        }
        Err(NetlinkError::Malformed(
            "exceeded maximum WireGuard generic netlink dump frames".to_owned(),
        ))
    }
}

#[derive(Debug, Clone)]
struct MockWgDevice {
    iface: String,
    public_key: [u8; 32],
    listen_port: u16,
    peers: Vec<WireGuardPeerInfo>,
}

/// Thread-safe in-memory WireGuard driver mock for deterministic unit and E2E tests.
#[derive(Debug, Default)]
pub struct MockWireGuardDriver {
    devices: Mutex<HashMap<u32, MockWgDevice>>,
}

impl MockWireGuardDriver {
    /// Returns the number of configured devices currently tracked by this mock.
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.lock().map_or(0, |g| g.len())
    }

    /// Returns the interface name recorded for `ifindex` if present.
    #[must_use]
    pub fn device_iface(&self, ifindex: u32) -> Option<String> {
        self.devices
            .lock()
            .ok()
            .and_then(|g| g.get(&ifindex).map(|d| d.iface.clone()))
    }
}

impl WireGuardDriver for MockWireGuardDriver {
    fn ensure_device(
        &self,
        iface: &str,
        ifindex: u32,
        listen_port: Option<u16>,
        private_key: &[u8; 32],
    ) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let mut pub_input = Vec::with_capacity(20 + 32);
        pub_input.extend_from_slice(b"ibitus-mock-wg-pub\0");
        pub_input.extend_from_slice(private_key);
        let pub_digest = digest(&SHA256, &pub_input);
        let public_key: [u8; 32] = pub_digest
            .as_ref()
            .try_into()
            .map_err(|_| NetlinkError::Malformed("SHA-256 digest length mismatch".to_owned()))?;

        let mut guard = self
            .devices
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let entry = guard.entry(ifindex).or_insert_with(|| MockWgDevice {
            iface: iface.to_owned(),
            public_key,
            listen_port: listen_port.unwrap_or(0),
            peers: Vec::new(),
        });
        entry.iface = iface.to_owned();
        entry.public_key = public_key;
        if let Some(port) = listen_port {
            entry.listen_port = port;
        }
        Ok(())
    }

    fn set_peer(&self, ifindex: u32, peer: &WireGuardPeerConfig) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let mut guard = self
            .devices
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let dev = guard
            .get_mut(&ifindex)
            .ok_or(NetlinkError::KernelErrno(-libc_enodev()))?;
        let next = WireGuardPeerInfo {
            public_key: peer.public_key,
            endpoint: peer.endpoint,
            last_handshake_sec: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            persistent_keepalive_secs: peer.persistent_keepalive_secs,
            allowed_ips: peer.allowed_ips.clone(),
        };
        if let Some(existing) = dev
            .peers
            .iter_mut()
            .find(|p| p.public_key == peer.public_key)
        {
            *existing = next;
        } else {
            dev.peers.push(next);
        }
        Ok(())
    }

    fn remove_peer(&self, ifindex: u32, peer_pubkey: &[u8; 32]) -> Result<(), NetlinkError> {
        validate_ifindex(ifindex)?;
        let mut guard = self
            .devices
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let dev = guard
            .get_mut(&ifindex)
            .ok_or(NetlinkError::KernelErrno(-libc_enodev()))?;
        dev.peers.retain(|p| &p.public_key != peer_pubkey);
        Ok(())
    }

    fn get_device(&self, ifindex: u32) -> Result<WireGuardDeviceInfo, NetlinkError> {
        validate_ifindex(ifindex)?;
        let guard = self
            .devices
            .lock()
            .map_err(|e| NetlinkError::Socket(e.to_string()))?;
        let Some(dev) = guard.get(&ifindex) else {
            return Ok(WireGuardDeviceInfo {
                ifindex,
                public_key: None,
                listen_port: 0,
                peers: Vec::new(),
            });
        };
        Ok(WireGuardDeviceInfo {
            ifindex,
            public_key: Some(dev.public_key),
            listen_port: dev.listen_port,
            peers: dev.peers.clone(),
        })
    }
}

const fn libc_enodev() -> i32 {
    19
}

/// Applies RFC 7748 Curve25519 scalar clamping in place.
pub fn clamp_curve25519_key(key: &mut [u8; 32]) {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
}

/// Loads or generates a persistent Curve25519 private key in `<state_dir>/pisan/wg-<iface>.key`
/// using `0700` directory checks, `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `0600` permissions,
/// CSPRNG (`aws_lc_rs::rand::generate`), RFC 7748 clamping, and `Zeroizing` memory protection.
pub fn load_or_generate_wg_private_key(
    state_dir: &Path,
    iface: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    validate_iface_name(iface).map_err(|e| e.to_string())?;
    let pisan_dir = state_dir.join("pisan");
    ensure_private_pisan_dir(&pisan_dir)?;
    let key_path = pisan_dir.join(format!("wg-{iface}.key"));

    match open(
        &key_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let st = fstat(&fd)
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
            let ftype = rustix::fs::FileType::from_raw_mode(st.st_mode);
            if ftype != rustix::fs::FileType::RegularFile {
                return Err(format!(
                    "WireGuard key path '{}' is not a regular file",
                    key_path.display()
                ));
            }
            if (st.st_mode & 0o077) != 0 {
                return Err(format!(
                    "WireGuard key '{}' has overly permissive mode {:o} (must have no group/other bits)",
                    key_path.display(),
                    st.st_mode & 0o777
                ));
            }
            if st.st_size != 32 {
                return Err(format!(
                    "corrupt WireGuard key length in '{}' (expected 32 bytes, got {})",
                    key_path.display(),
                    st.st_size
                ));
            }
            let mut buf = Zeroizing::new(Vec::with_capacity(WG_KEY_LEN + 1));
            let mut file = File::from(fd);
            Read::by_ref(&mut file)
                .take(33)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            let arr: [u8; 32] = buf.as_slice().try_into().map_err(|_| {
                format!(
                    "corrupt WireGuard key length in '{}' (expected 32 bytes)",
                    key_path.display()
                )
            })?;
            let mut key = Zeroizing::new(arr);
            if key.iter().all(|&b| b == 0) {
                return Err(format!(
                    "rejected all-zero WireGuard key in '{}'",
                    key_path.display()
                ));
            }
            clamp_curve25519_key(&mut key);
            return Ok(key);
        }
        Err(err) if err == rustix::io::Errno::NOENT => {}
        Err(err) => {
            return Err(format!(
                "failed opening WireGuard key '{}': {}",
                key_path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ));
        }
    }

    let rng = SystemRandom::new();
    let generated = generate::<[u8; 32]>(&rng)
        .map_err(|_| "CSPRNG failure generating WireGuard private key".to_owned())?;
    let mut key = Zeroizing::new(generated.expose());
    clamp_curve25519_key(&mut key);

    let tmp = {
        let mut raw = key_path.as_os_str().to_os_string();
        raw.push(format!(".{}.{}.tmp", std::process::id(), Ulid::generate()));
        PathBuf::from(raw)
    };
    let mode = Mode::from_raw_mode(0o600);
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
    if let Err(err) = fchmod(&fd, mode) {
        drop(fd);
        let _ = fs::remove_file(&tmp);
        return Err(std::io::Error::from_raw_os_error(err.raw_os_error()).to_string());
    }
    let mut file = File::from(fd);
    if let Err(err) = file.write_all(&*key).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, &key_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    let dir_fd = open(
        &pisan_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
    File::from(dir_fd).sync_all().map_err(|e| e.to_string())?;
    Ok(key)
}

/// Ensures `<state_dir>/pisan` exists as a non-symlink directory with strict `0700` permissions.
pub(crate) fn ensure_private_pisan_dir(pisan_dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(pisan_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "WireGuard key directory '{}' must be a real directory (not a symlink)",
                    pisan_dir.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(pisan_dir)
                .map_err(|e| e.to_string())?;
            let dir_fd = open(
                pisan_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
            fchmod(&dir_fd, Mode::from_raw_mode(0o700))
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
        }
        Err(err) => return Err(err.to_string()),
    }

    let dir_fd = open(
        pisan_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
    let st = fstat(&dir_fd)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory {
        return Err(format!(
            "WireGuard key directory '{}' is not a directory",
            pisan_dir.display()
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(format!(
            "WireGuard key directory '{}' has overly permissive mode {:o} (must be 0700)",
            pisan_dir.display(),
            st.st_mode & 0o777
        ));
    }
    Ok(())
}

/// Resolves a validated `host:port` or `[ipv6]:port` WireGuard endpoint into a `SocketAddr`.
pub fn resolve_wg_endpoint(endpoint: &str) -> Result<Option<SocketAddr>, String> {
    if endpoint.is_empty() {
        return Ok(None);
    }
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    endpoint
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving WireGuard endpoint '{endpoint}': {e}"))?
        .next()
        .map(Some)
        .ok_or_else(|| format!("WireGuard endpoint '{endpoint}' resolved to zero addresses"))
}

/// Resolves a validated `host:port` or `[ipv6]:port` WireGuard endpoint asynchronously with a
/// bounded timeout, avoiding blocking Tokio's worker pool on stalled DNS lookups.
pub async fn resolve_wg_endpoint_async(
    endpoint: &str,
    timeout: Duration,
) -> Result<Option<SocketAddr>, String> {
    if endpoint.is_empty() {
        return Ok(None);
    }
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(Some(addr));
    }
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host(endpoint))
        .await
        .map_err(|_| {
            format!(
                "timed out resolving WireGuard endpoint '{endpoint}' after {} ms",
                timeout.as_millis()
            )
        })?
        .map_err(|e| format!("failed resolving WireGuard endpoint '{endpoint}': {e}"))?;
    lookup
        .into_iter()
        .next()
        .map(Some)
        .ok_or_else(|| format!("WireGuard endpoint '{endpoint}' resolved to zero addresses"))
}

fn validate_ifindex(ifindex: u32) -> Result<(), NetlinkError> {
    if ifindex == 0 {
        return Err(NetlinkError::Malformed(
            "ifindex must be strictly positive".to_owned(),
        ));
    }
    if i32::try_from(ifindex).is_err() {
        return Err(NetlinkError::Malformed(format!(
            "ifindex {ifindex} exceeds i32::MAX"
        )));
    }
    Ok(())
}

fn open_genl_socket() -> Result<rustix::fd::OwnedFd, NetlinkError> {
    let raw_proto = std::num::NonZeroU32::new(NETLINK_GENERIC_PROTO).ok_or_else(|| {
        NetlinkError::Socket("invalid NETLINK_GENERIC protocol constant".to_owned())
    })?;
    let proto = Protocol::from_raw(raw_proto);
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(proto),
    )
    .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    set_socket_timeout(&fd, Timeout::Recv, Some(GENL_RECV_TIMEOUT))
        .map_err(|e| NetlinkError::Socket(e.to_string()))?;
    bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    Ok(fd)
}

fn resolve_wireguard_family_id(fd: &rustix::fd::OwnedFd, seq: u32) -> Result<u16, NetlinkError> {
    let req = build_ctrl_getfamily_request(seq, WG_GENL_NAME)?;
    send(fd, &req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    for _ in 0..MAX_SKIPPED_FRAMES {
        let Some(pkt) = recv_kernel_genl_datagram(fd)? else {
            continue;
        };
        if pkt.len() >= 12 {
            let msg_seq = u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
            if msg_seq != seq {
                continue;
            }
        }
        return parse_ctrl_getfamily_reply(&pkt, Some(seq));
    }
    Err(NetlinkError::Malformed(
        "exceeded non-matching frames waiting for GENL_ID_CTRL reply".to_owned(),
    ))
}

fn recv_kernel_genl_datagram(fd: &rustix::fd::OwnedFd) -> Result<Option<Vec<u8>>, NetlinkError> {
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
            "received empty generic netlink datagram".to_owned(),
        ));
    }
    if alloc_len > MAX_GENL_DATAGRAM_BYTES {
        return Err(NetlinkError::Malformed(format!(
            "generic netlink datagram size {alloc_len} exceeds limit {MAX_GENL_DATAGRAM_BYTES}"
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
            "received empty generic netlink datagram".to_owned(),
        ));
    }
    buf.truncate(n.min(buf.len()));
    Ok(Some(buf))
}

fn is_kernel_netlink_sender(addr: Option<SocketAddrAny>) -> bool {
    addr.and_then(|a| SocketAddrNetlink::try_from(a).ok())
        .is_some_and(|nl| nl.pid() == 0)
}

fn send_and_expect_genl_ack(
    fd: &rustix::fd::OwnedFd,
    req: &[u8],
    expected_seq: u32,
) -> Result<(), NetlinkError> {
    send(fd, req, SendFlags::empty()).map_err(|e| NetlinkError::Socket(e.to_string()))?;
    for _ in 0..MAX_SKIPPED_FRAMES {
        let Some(pkt) = recv_kernel_genl_datagram(fd)? else {
            continue;
        };
        if pkt.len() >= 12 {
            let msg_seq = u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
            if msg_seq != expected_seq {
                continue;
            }
        }
        return crate::netlink::parse_netlink_ack_for_seq(&pkt, Some(expected_seq));
    }
    Err(NetlinkError::Malformed(
        "exceeded non-matching frames waiting for generic netlink ACK".to_owned(),
    ))
}

/// Builds a `GENL_ID_CTRL` (`CTRL_CMD_GETFAMILY`) request for `family_name` (NUL-terminated).
pub fn build_ctrl_getfamily_request(
    seq: u32,
    family_name_nul: &[u8],
) -> Result<Vec<u8>, NetlinkError> {
    let mut pkt = Vec::with_capacity(48);
    push_genl_header(
        &mut pkt,
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        seq,
        CTRL_CMD_GETFAMILY,
        1,
    );
    push_nlattr(&mut pkt, CTRL_ATTR_FAMILY_NAME, family_name_nul)?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Parses a `GENL_ID_CTRL` reply and extracts `CTRL_ATTR_FAMILY_ID` (`u16`).
pub fn parse_ctrl_getfamily_reply(
    buf: &[u8],
    expected_seq: Option<u32>,
) -> Result<u16, NetlinkError> {
    if buf.len() < 16 {
        return Err(NetlinkError::Malformed(
            "GENL_ID_CTRL reply truncated".to_owned(),
        ));
    }
    let len = usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    let msg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if let Some(expected) = expected_seq
        && msg_seq != expected
    {
        return Err(NetlinkError::Malformed(format!(
            "GENL_ID_CTRL seq mismatch: got {msg_seq}, expected {expected}"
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
            "truncated NLMSG_ERROR in GENL_ID_CTRL reply".to_owned(),
        ));
    }
    if msg_type != GENL_ID_CTRL || body.len() < 4 {
        return Err(NetlinkError::Malformed(format!(
            "unexpected GENL_ID_CTRL reply type {msg_type}"
        )));
    }
    let mut attrs = &body[4..];
    while attrs.len() >= 4 {
        let nla_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let nla_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..nla_len];
        if nla_type == CTRL_ATTR_FAMILY_ID && payload.len() >= 2 {
            return Ok(u16::from_ne_bytes([payload[0], payload[1]]));
        }
        let Some(step) = align4(nla_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    Err(NetlinkError::Malformed(
        "CTRL_ATTR_FAMILY_ID missing in GENL_ID_CTRL reply".to_owned(),
    ))
}

/// Builds a `WG_CMD_SET_DEVICE` request programming the device private key and optional listen port.
///
/// Linux `drivers/net/wireguard/netlink.c` enforces mutual exclusion between `WGDEVICE_A_IFINDEX`
/// and `WGDEVICE_A_IFNAME` (rejecting both with `-EBADR`). Pass strictly one of `ifindex != 0`
/// or `iface_name = Some(...)`.
pub fn build_wg_set_device_key_request(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    iface_name: Option<&str>,
    listen_port: Option<u16>,
    private_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, NetlinkError> {
    if ifindex != 0 && iface_name.is_some() {
        return Err(NetlinkError::Malformed(
            "WGDEVICE_A_IFINDEX and WGDEVICE_A_IFNAME are mutually exclusive".to_owned(),
        ));
    }
    if ifindex == 0 && iface_name.is_none() {
        return Err(NetlinkError::Malformed(
            "WG_CMD_SET_DEVICE requires either WGDEVICE_A_IFINDEX or WGDEVICE_A_IFNAME".to_owned(),
        ));
    }

    let mut pkt = Zeroizing::new(Vec::with_capacity(128));
    push_genl_header(
        &mut pkt,
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        WG_CMD_SET_DEVICE,
        WG_GENL_VERSION,
    );
    if ifindex != 0 {
        push_nlattr(&mut pkt, WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes())?;
    } else if let Some(name) = iface_name {
        if name.is_empty() || name.len() > 15 || name.bytes().any(|b| b == 0) {
            return Err(NetlinkError::Malformed(format!(
                "invalid WireGuard interface name '{name}'"
            )));
        }
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        push_nlattr(&mut pkt, WGDEVICE_A_IFNAME, &bytes)?;
    }
    push_nlattr(&mut pkt, WGDEVICE_A_PRIVATE_KEY, private_key)?;
    if let Some(port) = listen_port {
        push_nlattr(&mut pkt, WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes())?;
    }
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds a `WG_CMD_SET_DEVICE` request adding/updating a peer (`WGPEER_F_REPLACE_ALLOWEDIPS`).
pub fn build_wg_set_peer_request(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    peer: &WireGuardPeerConfig,
) -> Result<Vec<u8>, NetlinkError> {
    validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(192);
    push_genl_header(
        &mut pkt,
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        WG_CMD_SET_DEVICE,
        WG_GENL_VERSION,
    );
    push_nlattr(&mut pkt, WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes())?;
    push_nlattr_nested(&mut pkt, WGDEVICE_A_PEERS, |peers_arr| {
        push_nlattr_nested(peers_arr, 0, |p| {
            push_nlattr(p, WGPEER_A_PUBLIC_KEY, &peer.public_key)?;
            push_nlattr(
                p,
                WGPEER_A_FLAGS,
                &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes(),
            )?;
            if let Some(ep) = peer.endpoint {
                let sa = encode_sockaddr(ep);
                push_nlattr(p, WGPEER_A_ENDPOINT, &sa)?;
            }
            if peer.persistent_keepalive_secs > 0 {
                push_nlattr(
                    p,
                    WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                    &peer.persistent_keepalive_secs.to_ne_bytes(),
                )?;
            }
            push_nlattr_nested(p, WGPEER_A_ALLOWEDIPS, |allowed_arr| {
                for (idx, cidr) in peer.allowed_ips.iter().enumerate() {
                    let attr_idx = u16::try_from(idx).map_err(|_| {
                        NetlinkError::Malformed("too many allowed_ips entries".to_owned())
                    })?;
                    push_nlattr_nested(allowed_arr, attr_idx, |a| match cidr.ip {
                        IpAddr::V4(v4) => {
                            if cidr.cidr > 32 {
                                return Err(NetlinkError::Malformed(format!(
                                    "invalid IPv4 allowedip prefix /{}",
                                    cidr.cidr
                                )));
                            }
                            push_nlattr(a, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes())?;
                            push_nlattr(a, WGALLOWEDIP_A_IPADDR, &v4.octets())?;
                            push_nlattr(a, WGALLOWEDIP_A_CIDR_MASK, &[cidr.cidr])
                        }
                        IpAddr::V6(v6) => {
                            if cidr.cidr > 128 {
                                return Err(NetlinkError::Malformed(format!(
                                    "invalid IPv6 allowedip prefix /{}",
                                    cidr.cidr
                                )));
                            }
                            push_nlattr(a, WGALLOWEDIP_A_FAMILY, &AF_INET6_U16.to_ne_bytes())?;
                            push_nlattr(a, WGALLOWEDIP_A_IPADDR, &v6.octets())?;
                            push_nlattr(a, WGALLOWEDIP_A_CIDR_MASK, &[cidr.cidr])
                        }
                    })?;
                }
                Ok(())
            })
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds a `WG_CMD_SET_DEVICE` request removing a peer (`WGPEER_F_REMOVE_ME`).
pub fn build_wg_remove_peer_request(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    peer_pubkey: &[u8; 32],
) -> Result<Vec<u8>, NetlinkError> {
    validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(112);
    push_genl_header(
        &mut pkt,
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        WG_CMD_SET_DEVICE,
        WG_GENL_VERSION,
    );
    push_nlattr(&mut pkt, WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes())?;
    push_nlattr_nested(&mut pkt, WGDEVICE_A_PEERS, |peers_arr| {
        push_nlattr_nested(peers_arr, 0, |p| {
            push_nlattr(p, WGPEER_A_PUBLIC_KEY, peer_pubkey)?;
            push_nlattr(p, WGPEER_A_FLAGS, &WGPEER_F_REMOVE_ME.to_ne_bytes())
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds a `WG_CMD_GET_DEVICE` dump request for `ifindex`.
pub fn build_wg_get_device_request(
    family_id: u16,
    seq: u32,
    ifindex: u32,
) -> Result<Vec<u8>, NetlinkError> {
    validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(40);
    push_genl_header(
        &mut pkt,
        family_id,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        WG_CMD_GET_DEVICE,
        WG_GENL_VERSION,
    );
    push_nlattr(&mut pkt, WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes())?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Parses a `WG_CMD_GET_DEVICE` multipart netlink chunk into `out`, returning `true` on `NLMSG_DONE`.
pub fn parse_wg_get_device_chunk_for_seq(
    mut buf: &[u8],
    family_id: u16,
    expected_seq: Option<u32>,
    out: &mut WireGuardDeviceInfo,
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
                "WG_CMD_GET_DEVICE seq mismatch: got {msg_seq}, expected {expected}"
            )));
        }
        if len < 16 || len > buf.len() {
            return Err(NetlinkError::Malformed(format!("invalid nlmsg_len={len}")));
        }
        let body = &buf[16..len];
        match msg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                if body.len() >= 4 {
                    let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    return Err(NetlinkError::KernelErrno(errno));
                }
                return Err(NetlinkError::Malformed(
                    "truncated NLMSG_ERROR in WG_CMD_GET_DEVICE".to_owned(),
                ));
            }
            t if t == family_id && body.len() >= 4 => {
                parse_wg_device_attrs(&body[4..], out)?;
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
            "truncated trailing generic netlink header ({} bytes)",
            buf.len()
        )));
    }
    Ok(false)
}

fn parse_wg_device_attrs(
    mut attrs: &[u8],
    out: &mut WireGuardDeviceInfo,
) -> Result<(), NetlinkError> {
    while attrs.len() >= 4 {
        let nla_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let nla_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..nla_len];
        match nla_type {
            WGDEVICE_A_IFINDEX if payload.len() >= 4 => {
                out.ifindex = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
            WGDEVICE_A_PUBLIC_KEY if payload.len() == 32 => {
                let key: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| NetlinkError::Malformed("invalid WG public key".to_owned()))?;
                out.public_key = Some(key);
            }
            WGDEVICE_A_LISTEN_PORT if payload.len() >= 2 => {
                out.listen_port = u16::from_ne_bytes([payload[0], payload[1]]);
            }
            WGDEVICE_A_PEERS => {
                parse_wg_peers_array(payload, &mut out.peers)?;
            }
            _ => {}
        }
        let Some(step) = align4(nla_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    Ok(())
}

struct PartialWireGuardPeer {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    last_handshake_sec: Option<i64>,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
    persistent_keepalive_secs: Option<u16>,
    allowed_ips: Vec<WireGuardAllowedIp>,
}

fn parse_wg_peers_array(
    mut attrs: &[u8],
    out_peers: &mut Vec<WireGuardPeerInfo>,
) -> Result<(), NetlinkError> {
    while attrs.len() >= 4 {
        let nla_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        if nla_len < 4 || nla_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..nla_len];
        if let Some(partial) = parse_wg_single_peer(payload)? {
            if let Some(existing) = out_peers
                .iter_mut()
                .find(|p| p.public_key == partial.public_key)
            {
                if partial.endpoint.is_some() {
                    existing.endpoint = partial.endpoint;
                }
                if let Some(hs) = partial.last_handshake_sec {
                    existing.last_handshake_sec = hs;
                }
                if let Some(rx) = partial.rx_bytes {
                    existing.rx_bytes = rx;
                }
                if let Some(tx) = partial.tx_bytes {
                    existing.tx_bytes = tx;
                }
                if let Some(ka) = partial.persistent_keepalive_secs {
                    existing.persistent_keepalive_secs = ka;
                }
                for aip in partial.allowed_ips {
                    if !existing.allowed_ips.contains(&aip) {
                        existing.allowed_ips.push(aip);
                    }
                }
            } else {
                out_peers.push(WireGuardPeerInfo {
                    public_key: partial.public_key,
                    endpoint: partial.endpoint,
                    last_handshake_sec: partial.last_handshake_sec.unwrap_or(0),
                    rx_bytes: partial.rx_bytes.unwrap_or(0),
                    tx_bytes: partial.tx_bytes.unwrap_or(0),
                    persistent_keepalive_secs: partial.persistent_keepalive_secs.unwrap_or(0),
                    allowed_ips: partial.allowed_ips,
                });
            }
        }
        let Some(step) = align4(nla_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    Ok(())
}

fn parse_wg_single_peer(mut attrs: &[u8]) -> Result<Option<PartialWireGuardPeer>, NetlinkError> {
    let mut public_key: Option<[u8; 32]> = None;
    let mut endpoint: Option<SocketAddr> = None;
    let mut last_handshake_sec: Option<i64> = None;
    let mut rx_bytes: Option<u64> = None;
    let mut tx_bytes: Option<u64> = None;
    let mut persistent_keepalive_secs: Option<u16> = None;
    let mut allowed_ips = Vec::new();

    while attrs.len() >= 4 {
        let nla_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let nla_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > attrs.len() {
            break;
        }
        let payload = &attrs[4..nla_len];
        match nla_type {
            WGPEER_A_PUBLIC_KEY if payload.len() == 32 => {
                let key: [u8; 32] = payload
                    .try_into()
                    .map_err(|_| NetlinkError::Malformed("invalid peer pubkey".to_owned()))?;
                public_key = Some(key);
            }
            WGPEER_A_ENDPOINT => {
                endpoint = decode_sockaddr(payload);
            }
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if payload.len() >= 2 => {
                persistent_keepalive_secs = Some(u16::from_ne_bytes([payload[0], payload[1]]));
            }
            WGPEER_A_LAST_HANDSHAKE_TIME if payload.len() >= 8 => {
                last_handshake_sec = Some(i64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]));
            }
            WGPEER_A_RX_BYTES if payload.len() >= 8 => {
                rx_bytes = Some(u64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]));
            }
            WGPEER_A_TX_BYTES if payload.len() >= 8 => {
                tx_bytes = Some(u64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]));
            }
            WGPEER_A_ALLOWEDIPS => {
                parse_wg_allowedips_array(payload, &mut allowed_ips);
            }
            _ => {}
        }
        let Some(step) = align4(nla_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }

    Ok(public_key.map(|pk| PartialWireGuardPeer {
        public_key: pk,
        endpoint,
        last_handshake_sec,
        rx_bytes,
        tx_bytes,
        persistent_keepalive_secs,
        allowed_ips,
    }))
}

fn parse_wg_allowedips_array(mut attrs: &[u8], out: &mut Vec<WireGuardAllowedIp>) {
    while attrs.len() >= 4 {
        let nla_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        if nla_len < 4 || nla_len > attrs.len() {
            break;
        }
        let mut inner = &attrs[4..nla_len];
        let mut family: Option<u16> = None;
        let mut addr_bytes: Option<&[u8]> = None;
        let mut cidr: Option<u8> = None;
        while inner.len() >= 4 {
            let ilen = usize::from(u16::from_ne_bytes([inner[0], inner[1]]));
            let itype = u16::from_ne_bytes([inner[2], inner[3]]) & NLA_TYPE_MASK;
            if ilen < 4 || ilen > inner.len() {
                break;
            }
            let p = &inner[4..ilen];
            match itype {
                WGALLOWEDIP_A_FAMILY if p.len() >= 2 => {
                    family = Some(u16::from_ne_bytes([p[0], p[1]]));
                }
                WGALLOWEDIP_A_IPADDR => {
                    addr_bytes = Some(p);
                }
                WGALLOWEDIP_A_CIDR_MASK if !p.is_empty() => {
                    cidr = Some(p[0]);
                }
                _ => {}
            }
            let Some(step) = align4(ilen) else {
                break;
            };
            if step >= inner.len() {
                break;
            }
            inner = &inner[step..];
        }
        if let (Some(fam), Some(raw_ip), Some(prefix)) = (family, addr_bytes, cidr) {
            match (fam, raw_ip.len()) {
                (AF_INET_U16, 4) if prefix <= 32 => {
                    out.push(WireGuardAllowedIp {
                        ip: IpAddr::V4(std::net::Ipv4Addr::new(
                            raw_ip[0], raw_ip[1], raw_ip[2], raw_ip[3],
                        )),
                        cidr: prefix,
                    });
                }
                (AF_INET6_U16, 16) if prefix <= 128 => {
                    if let Ok(octets) = <[u8; 16]>::try_from(raw_ip) {
                        out.push(WireGuardAllowedIp {
                            ip: IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                            cidr: prefix,
                        });
                    }
                }
                _ => {}
            }
        }
        let Some(step) = align4(nla_len) else {
            break;
        };
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
}

fn encode_sockaddr(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut out = Vec::with_capacity(16);
            out.extend_from_slice(&AF_INET_U16.to_ne_bytes());
            out.extend_from_slice(&v4.port().to_be_bytes());
            out.extend_from_slice(&v4.ip().octets());
            out.resize(16, 0);
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = Vec::with_capacity(28);
            out.extend_from_slice(&AF_INET6_U16.to_ne_bytes());
            out.extend_from_slice(&v6.port().to_be_bytes());
            out.extend_from_slice(&v6.flowinfo().to_ne_bytes());
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.scope_id().to_ne_bytes());
            out
        }
    }
}

fn decode_sockaddr(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    match family {
        AF_INET_U16 if bytes.len() >= 8 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = std::net::Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        AF_INET6_U16 if bytes.len() >= 24 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let flowinfo = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let octets: [u8; 16] = bytes[8..24].try_into().ok()?;
            let scope_id = if bytes.len() >= 28 {
                u32::from_ne_bytes([bytes[24], bytes[25], bytes[26], bytes[27]])
            } else {
                0
            };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(octets),
                port,
                flowinfo,
                scope_id,
            )))
        }
        _ => None,
    }
}

fn push_genl_header(
    pkt: &mut Vec<u8>,
    nlmsg_type: u16,
    flags: u16,
    seq: u32,
    cmd: u8,
    version: u8,
) {
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&nlmsg_type.to_ne_bytes());
    pkt.extend_from_slice(&flags.to_ne_bytes());
    pkt.extend_from_slice(&seq.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    // genlmsghdr
    pkt.push(cmd);
    pkt.push(version);
    pkt.extend_from_slice(&0u16.to_ne_bytes());
}

fn patch_nlmsg_len(pkt: &mut [u8]) -> Result<(), NetlinkError> {
    let len = u32::try_from(pkt.len())
        .map_err(|_| NetlinkError::Malformed("genl message length overflow".to_owned()))?;
    pkt[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

fn push_nlattr(pkt: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> Result<(), NetlinkError> {
    let raw_len = 4usize
        .checked_add(payload.len())
        .ok_or_else(|| NetlinkError::Malformed("nlattr length overflow".to_owned()))?;
    let nla_len = u16::try_from(raw_len)
        .map_err(|_| NetlinkError::Malformed("nlattr exceeds u16::MAX".to_owned()))?;
    pkt.extend_from_slice(&nla_len.to_ne_bytes());
    pkt.extend_from_slice(&attr_type.to_ne_bytes());
    pkt.extend_from_slice(payload);
    let aligned = align4(raw_len)
        .ok_or_else(|| NetlinkError::Malformed("nlattr alignment overflow".to_owned()))?;
    let pad = aligned.saturating_sub(raw_len);
    pkt.resize(pkt.len().saturating_add(pad), 0);
    Ok(())
}

fn push_nlattr_nested<F>(pkt: &mut Vec<u8>, attr_type: u16, build: F) -> Result<(), NetlinkError>
where
    F: FnOnce(&mut Vec<u8>) -> Result<(), NetlinkError>,
{
    let start = pkt.len();
    pkt.extend_from_slice(&0u16.to_ne_bytes());
    pkt.extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
    build(pkt)?;
    let raw_len = pkt.len().saturating_sub(start);
    let nla_len = u16::try_from(raw_len)
        .map_err(|_| NetlinkError::Malformed("nested nlattr exceeds u16::MAX".to_owned()))?;
    pkt[start..start + 2].copy_from_slice(&nla_len.to_ne_bytes());
    let aligned = align4(raw_len)
        .ok_or_else(|| NetlinkError::Malformed("nested nlattr alignment overflow".to_owned()))?;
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
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn encodes_and_decodes_ctrl_getfamily_and_wg_messages() {
        let getfam = build_ctrl_getfamily_request(1, WG_GENL_NAME).unwrap();
        assert_eq!(u16::from_ne_bytes([getfam[4], getfam[5]]), GENL_ID_CTRL);
        assert_eq!(getfam[16], CTRL_CMD_GETFAMILY);
        assert!(getfam.windows(10).any(|w| w == b"wireguard\0"));

        let mut fam_reply = Vec::new();
        push_genl_header(&mut fam_reply, GENL_ID_CTRL, 0, 1, 1, 2);
        push_nlattr(&mut fam_reply, CTRL_ATTR_FAMILY_ID, &29u16.to_ne_bytes()).unwrap();
        patch_nlmsg_len(&mut fam_reply).unwrap();
        assert_eq!(parse_ctrl_getfamily_reply(&fam_reply, Some(1)).unwrap(), 29);

        let priv_key = generate::<[u8; 32]>(&SystemRandom::new()).unwrap().expose();
        let set_dev =
            build_wg_set_device_key_request(29, 2, 5, None, Some(51820), &priv_key).unwrap();
        assert_eq!(u16::from_ne_bytes([set_dev[4], set_dev[5]]), 29);
        assert_eq!(set_dev[16], WG_CMD_SET_DEVICE);
        let collect_attr_types = |payload: &[u8]| -> Vec<u16> {
            let mut out = Vec::new();
            let mut off = 0usize;
            while off + 4 <= payload.len() {
                let len = u16::from_ne_bytes([payload[off], payload[off + 1]]) as usize;
                let typ = u16::from_ne_bytes([payload[off + 2], payload[off + 3]]);
                assert!(len >= 4 && off + len <= payload.len());
                out.push(typ);
                off += align4(len).unwrap();
            }
            out
        };
        let dev_attr_types = collect_attr_types(&set_dev[20..]);
        assert!(dev_attr_types.contains(&WGDEVICE_A_IFINDEX));
        assert!(!dev_attr_types.contains(&WGDEVICE_A_IFNAME));

        let set_dev_by_name =
            build_wg_set_device_key_request(29, 2, 0, Some("wg0"), Some(51820), &priv_key).unwrap();
        let name_attr_types = collect_attr_types(&set_dev_by_name[20..]);
        assert!(name_attr_types.contains(&WGDEVICE_A_IFNAME));
        assert!(!name_attr_types.contains(&WGDEVICE_A_IFINDEX));

        assert!(
            build_wg_set_device_key_request(29, 2, 5, Some("wg0"), Some(51820), &priv_key).is_err()
        );
        assert!(build_wg_set_device_key_request(29, 2, 0, None, Some(51820), &priv_key).is_err());
        assert!(build_wg_set_device_key_request(29, 2, 0, Some(""), None, &priv_key).is_err());

        let peer_pub = [0x42u8; 32];
        let peer_cfg = WireGuardPeerConfig {
            public_key: peer_pub,
            endpoint: Some("198.51.100.10:51820".parse().unwrap()),
            allowed_ips: vec![
                WireGuardAllowedIp {
                    ip: "10.100.0.2".parse().unwrap(),
                    cidr: 32,
                },
                WireGuardAllowedIp {
                    ip: "fd00:100::".parse().unwrap(),
                    cidr: 64,
                },
            ],
            persistent_keepalive_secs: 25,
        };
        let set_peer = build_wg_set_peer_request(29, 3, 5, &peer_cfg).unwrap();
        assert_eq!(set_peer[16], WG_CMD_SET_DEVICE);

        let rm_peer = build_wg_remove_peer_request(29, 4, 5, &peer_pub).unwrap();
        assert_eq!(rm_peer[16], WG_CMD_SET_DEVICE);

        // Synthetic WG_CMD_GET_DEVICE dump with one peer + NLMSG_DONE.
        let mut get_reply = Vec::new();
        push_genl_header(&mut get_reply, 29, 0, 5, WG_CMD_GET_DEVICE, WG_GENL_VERSION);
        push_nlattr(&mut get_reply, WGDEVICE_A_IFINDEX, &5u32.to_ne_bytes()).unwrap();
        push_nlattr(&mut get_reply, WGDEVICE_A_PUBLIC_KEY, &[0x11u8; 32]).unwrap();
        push_nlattr(
            &mut get_reply,
            WGDEVICE_A_LISTEN_PORT,
            &51820u16.to_ne_bytes(),
        )
        .unwrap();
        push_nlattr_nested(&mut get_reply, WGDEVICE_A_PEERS, |peers| {
            push_nlattr_nested(peers, 0, |p| {
                push_nlattr(p, WGPEER_A_PUBLIC_KEY, &peer_pub)?;
                push_nlattr(
                    p,
                    WGPEER_A_ENDPOINT,
                    &encode_sockaddr("[2001:db8::1]:51820".parse().unwrap()),
                )?;
                push_nlattr(
                    p,
                    WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                    &25u16.to_ne_bytes(),
                )?;
                push_nlattr(p, WGPEER_A_RX_BYTES, &1024u64.to_ne_bytes())?;
                push_nlattr(p, WGPEER_A_TX_BYTES, &2048u64.to_ne_bytes())?;
                push_nlattr_nested(p, WGPEER_A_ALLOWEDIPS, |aips| {
                    push_nlattr_nested(aips, 0, |a| {
                        push_nlattr(a, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes())?;
                        push_nlattr(a, WGALLOWEDIP_A_IPADDR, &[10, 100, 0, 2])?;
                        push_nlattr(a, WGALLOWEDIP_A_CIDR_MASK, &[32u8])
                    })
                })
            })
        })
        .unwrap();
        patch_nlmsg_len(&mut get_reply).unwrap();
        let done_off = get_reply.len();
        get_reply.extend_from_slice(&16u32.to_ne_bytes());
        get_reply.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        get_reply.extend_from_slice(&0u16.to_ne_bytes());
        get_reply.extend_from_slice(&5u32.to_ne_bytes());
        get_reply.extend_from_slice(&0u32.to_ne_bytes());
        assert_eq!(get_reply.len(), done_off + 16);

        let mut parsed = WireGuardDeviceInfo {
            ifindex: 5,
            public_key: None,
            listen_port: 0,
            peers: Vec::new(),
        };
        assert!(parse_wg_get_device_chunk_for_seq(&get_reply, 29, Some(5), &mut parsed).unwrap());
        assert_eq!(parsed.listen_port, 51820);
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].rx_bytes, 1024);
        assert_eq!(parsed.peers[0].tx_bytes, 2048);
        assert_eq!(
            parsed.peers[0].endpoint,
            Some("[2001:db8::1]:51820".parse().unwrap())
        );
        assert_eq!(parsed.peers[0].allowed_ips.len(), 1);

        // Cover build_wg_get_device_request, IPv4 endpoint sockaddr decode, IPv6 allowedip decode,
        // handshake time, and parser error paths.
        let get_dev = build_wg_get_device_request(29, 7, 5).unwrap();
        assert_eq!(u16::from_ne_bytes([get_dev[4], get_dev[5]]), 29);
        assert_eq!(get_dev[16], WG_CMD_GET_DEVICE);
        assert!(build_wg_get_device_request(29, 7, 0).is_err());

        let mut get_reply_v4 = Vec::new();
        push_genl_header(
            &mut get_reply_v4,
            29,
            0,
            7,
            WG_CMD_GET_DEVICE,
            WG_GENL_VERSION,
        );
        push_nlattr_nested(&mut get_reply_v4, WGDEVICE_A_PEERS, |peers| {
            push_nlattr_nested(peers, 0, |p| {
                push_nlattr(p, WGPEER_A_PUBLIC_KEY, &[0x33u8; 32])?;
                push_nlattr(
                    p,
                    WGPEER_A_ENDPOINT,
                    &encode_sockaddr("198.51.100.77:51820".parse().unwrap()),
                )?;
                let mut ts = [0u8; 16];
                ts[..8].copy_from_slice(&1_700_000_000i64.to_ne_bytes());
                push_nlattr(p, WGPEER_A_LAST_HANDSHAKE_TIME, &ts)?;
                push_nlattr_nested(p, WGPEER_A_ALLOWEDIPS, |aips| {
                    push_nlattr_nested(aips, 0, |a| {
                        push_nlattr(a, WGALLOWEDIP_A_FAMILY, &AF_INET6_U16.to_ne_bytes())?;
                        push_nlattr(
                            a,
                            WGALLOWEDIP_A_IPADDR,
                            &"fd00:100::".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                        )?;
                        push_nlattr(a, WGALLOWEDIP_A_CIDR_MASK, &[64u8])
                    })
                })
            })
        })
        .unwrap();
        patch_nlmsg_len(&mut get_reply_v4).unwrap();
        let mut parsed_v4 = WireGuardDeviceInfo {
            ifindex: 5,
            public_key: None,
            listen_port: 0,
            peers: Vec::new(),
        };
        assert!(
            !parse_wg_get_device_chunk_for_seq(&get_reply_v4, 29, Some(7), &mut parsed_v4).unwrap()
        );
        assert_eq!(parsed_v4.peers[0].last_handshake_sec, 1_700_000_000);
        assert_eq!(
            parsed_v4.peers[0].endpoint,
            Some("198.51.100.77:51820".parse().unwrap())
        );
        assert_eq!(parsed_v4.peers[0].allowed_ips[0].cidr, 64);

        // Error branches: ctrl reply seq mismatch, NLMSG_ERROR, missing family ID, bad allowedip prefixes.
        assert!(parse_ctrl_getfamily_reply(&[0u8; 8], None).is_err());
        assert!(parse_ctrl_getfamily_reply(&fam_reply, Some(999)).is_err());
        let mut ctrl_err = Vec::new();
        push_genl_header(&mut ctrl_err, NLMSG_ERROR, 0, 1, 0, 0);
        ctrl_err[16..20].copy_from_slice(&(-2i32).to_ne_bytes());
        patch_nlmsg_len(&mut ctrl_err).unwrap();
        assert_eq!(
            parse_ctrl_getfamily_reply(&ctrl_err, Some(1)),
            Err(NetlinkError::KernelErrno(-2))
        );
        let mut ctrl_no_id = Vec::new();
        push_genl_header(&mut ctrl_no_id, GENL_ID_CTRL, 0, 1, 1, 2);
        push_nlattr(&mut ctrl_no_id, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME).unwrap();
        patch_nlmsg_len(&mut ctrl_no_id).unwrap();
        assert!(parse_ctrl_getfamily_reply(&ctrl_no_id, Some(1)).is_err());

        assert!(
            parse_wg_get_device_chunk_for_seq(&get_reply_v4, 29, Some(99), &mut parsed_v4).is_err()
        );
        assert!(parse_wg_get_device_chunk_for_seq(&ctrl_err, 29, Some(1), &mut parsed_v4).is_err());
        assert!(decode_sockaddr(&[0u8; 1]).is_none());
        assert!(decode_sockaddr(&[99u8; 16]).is_none());

        let bad_v4_peer = WireGuardPeerConfig {
            public_key: peer_pub,
            endpoint: None,
            allowed_ips: vec![WireGuardAllowedIp {
                ip: "10.0.0.1".parse().unwrap(),
                cidr: 33,
            }],
            persistent_keepalive_secs: 0,
        };
        assert!(build_wg_set_peer_request(29, 1, 5, &bad_v4_peer).is_err());
        let bad_v6_peer = WireGuardPeerConfig {
            public_key: peer_pub,
            endpoint: None,
            allowed_ips: vec![WireGuardAllowedIp {
                ip: "fd00::1".parse().unwrap(),
                cidr: 129,
            }],
            persistent_keepalive_secs: 0,
        };
        assert!(build_wg_set_peer_request(29, 1, 5, &bad_v6_peer).is_err());

        assert_eq!(resolve_wg_endpoint("").unwrap(), None);
        assert!(resolve_wg_endpoint("198.51.100.1:51820").unwrap().is_some());
        assert!(resolve_wg_endpoint("invalid endpoint").is_err());
    }

    #[test]
    fn generates_clamps_reloads_and_rejects_symlink_wg_keys() {
        let dir = tempdir().unwrap();
        let k1 = load_or_generate_wg_private_key(dir.path(), "wg0").unwrap();
        assert_eq!(k1[0] & 7, 0);
        assert_eq!(k1[31] & 128, 0);
        assert_eq!(k1[31] & 64, 64);

        let key_path = dir.path().join("pisan/wg-wg0.key");
        assert_eq!(
            fs::metadata(dir.path().join("pisan"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let k2 = load_or_generate_wg_private_key(dir.path(), "wg0").unwrap();
        assert_eq!(&*k1, &*k2);

        let sym = dir.path().join("pisan/wg-wg1.key");
        symlink(dir.path().join("target"), &sym).unwrap();
        assert!(load_or_generate_wg_private_key(dir.path(), "wg1").is_err());

        // Reject corrupt key length, oversized key, overly permissive mode, and all-zero persisted key.
        let bad_len = dir.path().join("pisan/wg-wg2.key");
        fs::write(&bad_len, b"short").unwrap();
        fs::set_permissions(&bad_len, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_or_generate_wg_private_key(dir.path(), "wg2").is_err());

        let too_long = dir.path().join("pisan/wg-wg2b.key");
        fs::write(&too_long, vec![0x11u8; 33]).unwrap();
        fs::set_permissions(&too_long, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_or_generate_wg_private_key(dir.path(), "wg2b").is_err());

        let world_readable = dir.path().join("pisan/wg-wg2c.key");
        fs::write(&world_readable, vec![0x22u8; 32]).unwrap();
        fs::set_permissions(&world_readable, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_generate_wg_private_key(dir.path(), "wg2c").is_err());

        let zero_key_path = dir.path().join("pisan/wg-wg3.key");
        fs::write(&zero_key_path, vec![0u8; 32]).unwrap();
        fs::set_permissions(&zero_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_or_generate_wg_private_key(dir.path(), "wg3").is_err());

        // Reject symlinked and overly permissive pisan key directory.
        let sym_state = tempdir().unwrap();
        let real_pisan = sym_state.path().join("real-pisan");
        fs::create_dir_all(&real_pisan).unwrap();
        symlink(&real_pisan, sym_state.path().join("pisan")).unwrap();
        assert!(load_or_generate_wg_private_key(sym_state.path(), "wg0").is_err());

        let open_dir_state = tempdir().unwrap();
        let open_pisan = open_dir_state.path().join("pisan");
        fs::create_dir_all(&open_pisan).unwrap();
        fs::set_permissions(&open_pisan, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load_or_generate_wg_private_key(open_dir_state.path(), "wg0").is_err());

        // MockWireGuardDriver lifecycle (add, update, query missing, remove)
        let mock = MockWireGuardDriver::default();
        assert_eq!(mock.device_count(), 0);
        assert_eq!(mock.get_device(99).unwrap().peers.len(), 0);
        mock.ensure_device("wg0", 3, Some(51820), &k1).unwrap();
        assert_eq!(mock.device_count(), 1);
        assert_eq!(mock.device_iface(3).as_deref(), Some("wg0"));

        let peer_pub = [0x55u8; 32];
        let mut cfg = WireGuardPeerConfig {
            public_key: peer_pub,
            endpoint: Some("198.51.100.1:51820".parse().unwrap()),
            allowed_ips: vec![WireGuardAllowedIp {
                ip: "10.99.0.2".parse().unwrap(),
                cidr: 32,
            }],
            persistent_keepalive_secs: 25,
        };
        mock.set_peer(3, &cfg).unwrap();
        cfg.persistent_keepalive_secs = 30;
        mock.set_peer(3, &cfg).unwrap();
        assert_eq!(mock.get_device(3).unwrap().peers.len(), 1);
        assert_eq!(
            mock.get_device(3).unwrap().peers[0].persistent_keepalive_secs,
            30
        );
        mock.remove_peer(3, &peer_pub).unwrap();
        assert_eq!(mock.get_device(3).unwrap().peers.len(), 0);
        assert!(mock.remove_peer(99, &peer_pub).is_err());

        // Exercise LinuxWireGuardDriver validation and live NETLINK_GENERIC family resolution
        // safely (returns KernelErrno(-ENOENT/-EPERM/-ENODEV) or device info, never mutates host).
        assert!(
            LinuxWireGuardDriver
                .ensure_device("wg0", 0, None, &k1)
                .is_err()
        );
        assert!(LinuxWireGuardDriver.set_peer(0, &cfg).is_err());
        assert!(LinuxWireGuardDriver.remove_peer(0, &peer_pub).is_err());
        assert!(LinuxWireGuardDriver.get_device(0).is_err());
        let _ = LinuxWireGuardDriver.get_device(1);
    }

    #[tokio::test]
    async fn merges_multipart_peers_without_zeroing_metadata_and_resolves_endpoint_async() {
        let pk = [0x42u8; 32];
        let mut peer1_attrs = Vec::new();
        push_nlattr(&mut peer1_attrs, WGPEER_A_PUBLIC_KEY, &pk).unwrap();
        push_nlattr(
            &mut peer1_attrs,
            WGPEER_A_ENDPOINT,
            &encode_sockaddr("203.0.113.10:51820".parse().unwrap()),
        )
        .unwrap();
        push_nlattr(&mut peer1_attrs, WGPEER_A_RX_BYTES, &1234u64.to_ne_bytes()).unwrap();
        push_nlattr(&mut peer1_attrs, WGPEER_A_TX_BYTES, &5678u64.to_ne_bytes()).unwrap();
        push_nlattr(
            &mut peer1_attrs,
            WGPEER_A_LAST_HANDSHAKE_TIME,
            &999i64.to_ne_bytes(),
        )
        .unwrap();
        push_nlattr(
            &mut peer1_attrs,
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
            &25u16.to_ne_bytes(),
        )
        .unwrap();
        push_nlattr_nested(&mut peer1_attrs, WGPEER_A_ALLOWEDIPS, |aips| {
            push_nlattr_nested(aips, 0, |aip| {
                push_nlattr(aip, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes())?;
                push_nlattr(aip, WGALLOWEDIP_A_IPADDR, &[10, 0, 0, 1])?;
                push_nlattr(aip, WGALLOWEDIP_A_CIDR_MASK, &[32])
            })
        })
        .unwrap();

        let mut peer2_attrs = Vec::new();
        push_nlattr(&mut peer2_attrs, WGPEER_A_PUBLIC_KEY, &pk).unwrap();
        push_nlattr_nested(&mut peer2_attrs, WGPEER_A_ALLOWEDIPS, |aips| {
            push_nlattr_nested(aips, 0, |aip| {
                push_nlattr(aip, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes())?;
                push_nlattr(aip, WGALLOWEDIP_A_IPADDR, &[10, 0, 0, 1])?;
                push_nlattr(aip, WGALLOWEDIP_A_CIDR_MASK, &[32])
            })?;
            push_nlattr_nested(aips, 1, |aip| {
                push_nlattr(aip, WGALLOWEDIP_A_FAMILY, &AF_INET_U16.to_ne_bytes())?;
                push_nlattr(aip, WGALLOWEDIP_A_IPADDR, &[10, 0, 0, 2])?;
                push_nlattr(aip, WGALLOWEDIP_A_CIDR_MASK, &[32])
            })
        })
        .unwrap();

        let mut peers_payload = Vec::new();
        push_nlattr(&mut peers_payload, NLA_F_NESTED, &peer1_attrs).unwrap();
        push_nlattr(&mut peers_payload, 1 | NLA_F_NESTED, &peer2_attrs).unwrap();

        let mut merged = Vec::new();
        parse_wg_peers_array(&peers_payload, &mut merged).unwrap();
        assert_eq!(merged.len(), 1);
        let p = &merged[0];
        assert_eq!(p.endpoint, Some("203.0.113.10:51820".parse().unwrap()));
        assert_eq!(p.rx_bytes, 1234);
        assert_eq!(p.tx_bytes, 5678);
        assert_eq!(p.last_handshake_sec, 999);
        assert_eq!(p.persistent_keepalive_secs, 25);
        assert_eq!(p.allowed_ips.len(), 2);

        assert_eq!(
            resolve_wg_endpoint_async("", Duration::from_secs(1))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            resolve_wg_endpoint_async("127.0.0.1:51820", Duration::from_secs(1))
                .await
                .unwrap(),
            Some("127.0.0.1:51820".parse().unwrap())
        );
    }
}
