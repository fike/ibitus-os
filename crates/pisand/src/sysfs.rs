// SPDX-License-Identifier: Apache-2.0
//! Sysfs/procfs interface & datapath readers plus strict input validators for `pisand`.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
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

/// Validates a Linux network interface identifier (`1..=15` ASCII `[A-Za-z0-9_.-]`).
pub fn validate_iface_name(name: &str) -> Result<(), NetworkValidationError> {
    if name.is_empty()
        || name.len() > 15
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

/// Validates that `key_b64` decodes cleanly into an exact 32-byte Curve25519 key.
pub fn validate_wg_pubkey(key_b64: &str) -> Result<[u8; 32], NetworkValidationError> {
    let bytes = STANDARD
        .decode(key_b64.trim())
        .map_err(|_| NetworkValidationError::InvalidWireGuardKey)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NetworkValidationError::InvalidWireGuardKey)?;
    Ok(arr)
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
            .unwrap_or(1500);
        let operstate = fs::read_to_string(dir.join("operstate")).unwrap_or_default();
        let up = matches!(operstate.trim(), "up" | "unknown");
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
        assert!(validate_wg_pubkey("dG9vLXNob3J0").is_err());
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

        let addrs = HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])]);
        let ifaces = read_interfaces_from_sysfs(&sys_net, &addrs);
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "eth0");
        assert!(ifaces[0].up);
        assert_eq!(ifaces[0].cidr_addrs, vec!["10.0.2.15/24"]);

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
