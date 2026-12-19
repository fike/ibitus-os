// SPDX-License-Identifier: Apache-2.0
//! Sysfs/procfs interface & datapath readers plus strict input validators for `pisand`.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::NetworkInterface;
use thiserror::Error;

/// Errors raised while validating network parameters or reading sysfs/procfs state.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetworkValidationError {
    /// Invalid Linux network interface name (`1..=15` safe ASCII chars).
    #[error("invalid network interface name '{0}'")]
    InvalidInterfaceName(String),
    /// MTU outside RFC-safe operational range (`576..=9000` when non-zero).
    #[error("invalid MTU {0} (must be 0 to keep current or within 576..=9000)")]
    InvalidMtu(u32),
    /// Invalid IPv4 or IPv6 CIDR string.
    #[error("invalid CIDR address '{0}'")]
    InvalidCidr(String),
    /// WireGuard public key failed Base64 decode or length != 32 bytes.
    #[error("invalid WireGuard Base64 public key")]
    InvalidWireGuardKey,
    /// Invalid peer endpoint (`host:port` required when non-empty).
    #[error("invalid peer endpoint '{0}'")]
    InvalidEndpoint(String),
}

/// Validates a Linux network interface identifier (`1..=15` ASCII `[A-Za-z0-9_.-]`, excluding `.` and `..`).
pub fn validate_iface_name(name: &str) -> Result<(), NetworkValidationError> {
    if name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(NetworkValidationError::InvalidInterfaceName(
            name.to_owned(),
        ));
    }
    Ok(())
}

/// Validates requested interface MTU (`0` = keep existing, otherwise `576..=9000`).
pub fn validate_mtu(mtu: u32) -> Result<(), NetworkValidationError> {
    if mtu != 0 && !(576..=9000).contains(&mtu) {
        return Err(NetworkValidationError::InvalidMtu(mtu));
    }
    Ok(())
}

/// Parses an IPv4 or IPv6 CIDR string (`address/prefix`).
pub fn parse_cidr(cidr: &str) -> Result<(IpAddr, u8), NetworkValidationError> {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return Err(NetworkValidationError::InvalidCidr(cidr.to_owned()));
    };
    let ip: IpAddr = addr_str
        .parse()
        .map_err(|_| NetworkValidationError::InvalidCidr(cidr.to_owned()))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| NetworkValidationError::InvalidCidr(cidr.to_owned()))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(NetworkValidationError::InvalidCidr(cidr.to_owned()));
    }
    Ok((ip, prefix))
}

const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Validates that `key_b64` is canonical Base64 for a non-low-order 32-byte Curve25519 key.
pub fn validate_wg_pubkey(key_b64: &str) -> Result<[u8; 32], NetworkValidationError> {
    if key_b64.is_empty() || key_b64 != key_b64.trim() {
        return Err(NetworkValidationError::InvalidWireGuardKey);
    }
    let bytes = STANDARD
        .decode(key_b64)
        .map_err(|_| NetworkValidationError::InvalidWireGuardKey)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NetworkValidationError::InvalidWireGuardKey)?;
    if STANDARD.encode(arr) != key_b64 {
        return Err(NetworkValidationError::InvalidWireGuardKey);
    }
    let mut canonical = arr;
    canonical[31] &= 0x7f;
    if LOW_ORDER_X25519_POINTS.contains(&canonical) {
        return Err(NetworkValidationError::InvalidWireGuardKey);
    }
    Ok(arr)
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Validates a non-empty WireGuard UDP endpoint (`host:port` or `[ipv6]:port`) with port `1..=65535`.
pub fn validate_endpoint(endpoint: &str) -> Result<(), NetworkValidationError> {
    let err = || NetworkValidationError::InvalidEndpoint(endpoint.to_owned());
    if endpoint.is_empty()
        || endpoint != endpoint.trim()
        || endpoint.chars().any(char::is_whitespace)
    {
        return Err(err());
    }
    let port_str = if let Some(after_bracket) = endpoint.strip_prefix('[') {
        let Some((ip_str, p_str)) = after_bracket.split_once("]:") else {
            return Err(err());
        };
        ip_str.parse::<Ipv6Addr>().map_err(|_| err())?;
        p_str
    } else {
        let Some((host, p_str)) = endpoint.split_once(':') else {
            return Err(err());
        };
        if host.is_empty() {
            return Err(err());
        }
        if host.parse::<Ipv4Addr>().is_err() && !is_valid_hostname(host) {
            return Err(err());
        }
        p_str
    };

    let port: u16 = port_str.parse().map_err(|_| err())?;
    if port == 0 {
        return Err(err());
    }
    Ok(())
}

/// Checks whether `<sys_net_root>/<name>` represents a WireGuard device (`DEVTYPE=wireguard`).
#[must_use]
pub fn is_wireguard_interface(sys_net_root: &Path, name: &str) -> bool {
    fs::read_to_string(sys_net_root.join(name).join("uevent"))
        .ok()
        .is_some_and(|raw| raw.lines().any(|line| line.trim() == "DEVTYPE=wireguard"))
}

/// Discovers host interfaces from `<sys_net_root>` (`/sys/class/net`) enriched with netlink CIDRs.
#[must_use]
pub fn read_interfaces_from_sysfs(
    sys_net_root: &Path,
    addrs_by_ifindex: &HashMap<u32, Vec<String>>,
) -> Vec<NetworkInterface> {
    let Ok(entries) = fs::read_dir(sys_net_root) else {
        return Vec::new();
    };
    let mut interfaces = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(ifindex) = fs::read_to_string(dir.join("ifindex"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
        else {
            continue;
        };
        let mtu = fs::read_to_string(dir.join("mtu"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let flags_path = dir.join("flags");
        let up = if flags_path.exists() {
            read_iff_up_flag(&flags_path)
        } else {
            fs::read_to_string(dir.join("operstate"))
                .unwrap_or_default()
                .trim()
                == "up"
        };
        let cidr_addrs = addrs_by_ifindex.get(&ifindex).cloned().unwrap_or_default();
        interfaces.push(NetworkInterface {
            name,
            ifindex,
            up,
            mtu,
            cidr_addrs,
        });
    }
    interfaces.sort_by_key(|i| i.ifindex);
    interfaces
}

fn read_iff_up_flag(flags_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(flags_path) else {
        return false;
    };
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u32::from_str_radix(trimmed, 16).is_ok_and(|f| (f & 1) != 0)
}

/// Parses `/proc/net/dev` to sum RX/TX packet drop counters across all interfaces.
#[must_use]
pub fn read_dropped_packets(proc_net_dev_path: &Path) -> u64 {
    let Ok(raw) = fs::read_to_string(proc_net_dev_path) else {
        return 0;
    };
    let mut drops = 0u64;
    for line in raw.lines().skip(2) {
        let Some((_iface, stats)) = line.split_once(':') else {
            continue;
        };
        let cols: Vec<&str> = stats.split_whitespace().collect();
        // Columns after ':' -> 0:rx_bytes 1:rx_pkts 2:rx_errs 3:rx_drop ... 11:tx_drop
        if cols.len() >= 12 {
            drops = drops
                .saturating_add(cols[3].parse::<u64>().unwrap_or(0))
                .saturating_add(cols[11].parse::<u64>().unwrap_or(0));
        }
    }
    drops
}

/// Checks whether any pinned `raicus` eBPF programs/maps exist under `/sys/fs/bpf/raicus`.
#[must_use]
pub fn probe_raicus_bpf_loaded(bpf_root: &Path) -> bool {
    let target = bpf_root.join("raicus");
    fs::read_dir(target).is_ok_and(|mut it| it.next().is_some())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_names_mtu_cidr_and_wg_key() {
        assert!(validate_iface_name("eth0").is_ok());
        assert!(validate_iface_name("wg-mesh0.10").is_ok());
        assert!(validate_iface_name("123456789012345").is_ok());
        assert!(validate_iface_name("1234567890123456").is_err());
        assert!(validate_iface_name("../bad").is_err());
        assert!(validate_iface_name(".").is_err());
        assert!(validate_iface_name("..").is_err());
        assert!(validate_iface_name("waytoolonginterfacename").is_err());

        assert!(validate_mtu(1500).is_ok());
        assert!(validate_mtu(0).is_ok());
        assert!(validate_mtu(68).is_err());
        assert!(validate_mtu(9001).is_err());

        assert_eq!(parse_cidr("10.0.2.15/24").unwrap().1, 24);
        assert!(parse_cidr("10.0.2.15/33").is_err());
        assert!(parse_cidr("not-cidr").is_err());

        let valid_key = STANDARD.encode([7u8; 32]);
        assert!(validate_wg_pubkey(&valid_key).is_ok());
        assert!(validate_wg_pubkey(&format!(" {valid_key} ")).is_err());
        assert!(validate_wg_pubkey(&STANDARD.encode([0u8; 32])).is_err());
        assert!(validate_wg_pubkey("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_err());
        assert!(validate_wg_pubkey("dG9vLXNob3J0").is_err());

        assert!(validate_endpoint("198.51.100.10:51820").is_ok());
        assert!(validate_endpoint("wg-peer.ibitus.internal:51820").is_ok());
        assert!(validate_endpoint("[::1]:51820").is_ok());
        let too_long_label = format!("{}.example:51820", "a".repeat(64));
        let too_long_host = format!(
            "{}.{}.{}.{}.{}:51820",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(20)
        );
        for bad_ep in [
            "",
            ":",
            ":51820",
            "fe80::1:51820",
            "host:0",
            "host:abc",
            "[::1]",
            ".host:51820",
            "host.:51820",
            "-host:51820",
            "host-:51820",
            "bad..host:51820",
            " 1.2.3.4:5 ",
            &too_long_label,
            &too_long_host,
        ] {
            assert!(validate_endpoint(bad_ep).is_err(), "accepted {bad_ep}");
        }
    }

    #[test]
    fn reads_synthetic_sysfs_proc_net_dev_and_bpf_root() {
        let dir = tempdir().unwrap();
        let sys_net = dir.path().join("sys/class/net");
        let eth0 = sys_net.join("eth0");
        fs::create_dir_all(&eth0).unwrap();
        fs::write(eth0.join("ifindex"), "2\n").unwrap();
        fs::write(eth0.join("mtu"), "1500\n").unwrap();
        fs::write(eth0.join("operstate"), "up\n").unwrap();

        let wg0 = sys_net.join("wg0");
        fs::create_dir_all(&wg0).unwrap();
        fs::write(wg0.join("ifindex"), "3\n").unwrap();
        fs::write(wg0.join("operstate"), "unknown\n").unwrap();
        fs::write(wg0.join("flags"), "0x80\n").unwrap();
        fs::write(wg0.join("uevent"), "DEVTYPE=wireguard\n").unwrap();

        let addrs = HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])]);
        let ifaces = read_interfaces_from_sysfs(&sys_net, &addrs);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "eth0");
        assert!(ifaces[0].up);
        assert_eq!(ifaces[0].cidr_addrs, vec!["10.0.2.15/24"]);
        assert_eq!(ifaces[1].name, "wg0");
        assert!(!ifaces[1].up);
        assert_eq!(ifaces[1].mtu, 0);
        assert!(is_wireguard_interface(&sys_net, "wg0"));
        assert!(!is_wireguard_interface(&sys_net, "eth0"));

        fs::write(wg0.join("flags"), "0x91\n").unwrap();
        let ifaces_up = read_interfaces_from_sysfs(&sys_net, &addrs);
        assert!(ifaces_up[1].up);

        // NO-CARRIER (`operstate=down`, `flags=0x1003` with IFF_UP set) still reports up=true.
        fs::write(wg0.join("operstate"), "down\n").unwrap();
        fs::write(wg0.join("flags"), "0x1003\n").unwrap();
        let ifaces_nocarrier = read_interfaces_from_sysfs(&sys_net, &addrs);
        assert!(ifaces_nocarrier[1].up);

        let dev_path = dir.path().join("proc_net_dev");
        fs::write(
            &dev_path,
            "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 100 10 0 3 0 0 0 0 200 10 0 4 0 0 0 0\n",
        )
        .unwrap();
        assert_eq!(read_dropped_packets(&dev_path), 7);

        let bpf_root = dir.path().join("bpf");
        assert!(!probe_raicus_bpf_loaded(&bpf_root));
        fs::create_dir_all(bpf_root.join("raicus")).unwrap();
        fs::write(bpf_root.join("raicus/sockmap"), "").unwrap();
        assert!(probe_raicus_bpf_loaded(&bpf_root));
    }
}
