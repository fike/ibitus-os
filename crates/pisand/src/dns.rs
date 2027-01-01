// SPDX-License-Identifier: Apache-2.0
//! Per-interface DNS resolver tracking and atomic `resolv.conf` writer for `pisand`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::rand::{SystemRandom, generate};
use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow, statat_nofollow, unlinkat_in_dir};
use rustix::fs::{FileType, Mode, OFlags, fchmod, openat, renameat};
use thiserror::Error;

use crate::sysfs::validate_iface_name;

/// Maximum number of `nameserver` entries emitted to `resolv.conf`.
pub const MAX_DNS_SERVERS: usize = 8;

/// Default runtime `resolv.conf` path managed by `pisand`.
pub const DEFAULT_RESOLV_CONF_PATH: &str = "/run/ibitus/resolv.conf";

/// Errors raised while validating DNS server addresses or writing `resolv.conf`.
#[derive(Debug, Error)]
pub enum DnsError {
    /// Invalid DNS server IP address string or disallowed address class.
    #[error("invalid DNS server '{0}': {1}")]
    InvalidServer(String, &'static str),
    /// Invalid interface identifier.
    #[error("invalid interface name '{0}'")]
    InvalidInterface(String),
    /// Target `resolv.conf` path is a symlink or non-regular file.
    #[error("refused non-regular or symlinked resolv.conf path '{0}'")]
    UnsafePath(String),
    /// Filesystem I/O failure.
    #[error("DNS persistence I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolver addresses tracked for a single network interface by source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceDns {
    /// Explicitly configured static DNS resolvers.
    pub static_servers: Vec<IpAddr>,
    /// DNS servers learned via DHCPv4 option 6.
    pub dhcp_v4_servers: Vec<IpAddr>,
    /// DNS servers learned via ICMPv6 RDNSS (RFC 8106).
    pub slaac_v6_servers: Vec<IpAddr>,
}

impl InterfaceDns {
    fn is_empty(&self) -> bool {
        self.static_servers.is_empty()
            && self.dhcp_v4_servers.is_empty()
            && self.slaac_v6_servers.is_empty()
    }
}

/// Returns `true` when `ip` is a routable/usable unicast DNS resolver address (rejecting
/// unspecified, multicast, loopback, and IPv4 limited broadcast addresses).
#[must_use]
pub fn is_valid_dns_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return false;
    }
    if let IpAddr::V4(v4) = ip
        && v4.is_broadcast()
    {
        return false;
    }
    true
}

fn validate_dns_ips(servers: &[IpAddr]) -> Result<(), DnsError> {
    for &ip in servers {
        if !is_valid_dns_ip(ip) {
            return Err(DnsError::InvalidServer(
                ip.to_string(),
                "unspecified, multicast, loopback, or broadcast addresses are not valid DNS servers",
            ));
        }
    }
    Ok(())
}

/// Validates and parses a list of DNS IP address strings (`IpAddr` only, no control bytes or
/// unspecified/multicast/loopback/broadcast addresses).
pub fn parse_dns_servers(raw: &[String]) -> Result<Vec<IpAddr>, DnsError> {
    let mut parsed = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.is_empty()
            || entry != entry.trim()
            || entry.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DnsError::InvalidServer(
                entry.clone(),
                "must be a trimmed IP address without whitespace or control characters",
            ));
        }
        let ip: IpAddr = entry.parse().map_err(|_| {
            DnsError::InvalidServer(entry.clone(), "must be a valid IPv4 or IPv6 address")
        })?;
        if !is_valid_dns_ip(ip) {
            return Err(DnsError::InvalidServer(
                entry.clone(),
                "unspecified, multicast, loopback, or broadcast addresses are not valid DNS servers",
            ));
        }
        if !parsed.contains(&ip) {
            parsed.push(ip);
        }
    }
    Ok(parsed)
}

/// Thread-safe per-interface DNS manager that deterministically merges resolvers and writes
/// `/run/ibitus/resolv.conf` (or a configured path) atomically.
#[derive(Debug)]
pub struct DnsManager {
    resolv_conf_path: Mutex<PathBuf>,
    per_interface: Mutex<BTreeMap<String, InterfaceDns>>,
    write_lock: Mutex<()>,
}

impl DnsManager {
    /// Creates a `DnsManager` targeting `resolv_conf_path`.
    #[must_use]
    pub fn new(resolv_conf_path: impl Into<PathBuf>) -> Self {
        Self {
            resolv_conf_path: Mutex::new(resolv_conf_path.into()),
            per_interface: Mutex::new(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    /// Updates the target `resolv.conf` path (primarily for unit/integration tests).
    pub fn set_resolv_conf_path(&self, path: impl Into<PathBuf>) {
        if let Ok(mut guard) = self.resolv_conf_path.lock() {
            *guard = path.into();
        }
    }

    /// Returns the currently configured `resolv.conf` path.
    #[must_use]
    pub fn resolv_conf_path(&self) -> PathBuf {
        self.resolv_conf_path
            .lock()
            .map_or_else(|_| PathBuf::from(DEFAULT_RESOLV_CONF_PATH), |g| g.clone())
    }

    /// Replaces static DNS servers for `iface` and atomically rewrites `resolv.conf`.
    pub fn set_static(&self, iface: &str, servers: &[IpAddr]) -> Result<Vec<IpAddr>, DnsError> {
        validate_dns_ips(servers)?;
        self.update_source(iface, |entry| {
            entry.static_servers = servers.to_vec();
        })
    }

    /// Replaces DHCPv4 DNS servers for `iface` and atomically rewrites `resolv.conf`.
    pub fn set_dhcp_v4(&self, iface: &str, servers: &[IpAddr]) -> Result<Vec<IpAddr>, DnsError> {
        validate_dns_ips(servers)?;
        self.update_source(iface, |entry| {
            entry.dhcp_v4_servers = servers.to_vec();
        })
    }

    /// Replaces SLAAC RDNSS DNS servers for `iface` and atomically rewrites `resolv.conf`.
    pub fn set_slaac_v6(&self, iface: &str, servers: &[IpAddr]) -> Result<Vec<IpAddr>, DnsError> {
        validate_dns_ips(servers)?;
        self.update_source(iface, |entry| {
            entry.slaac_v6_servers = servers.to_vec();
        })
    }

    /// Returns the deterministically merged, deduplicated DNS server list (capped at [`MAX_DNS_SERVERS`]).
    #[must_use]
    pub fn merged_servers(&self) -> Vec<IpAddr> {
        let Ok(map) = self.per_interface.lock() else {
            return Vec::new();
        };
        merge_interface_dns(&map)
    }

    /// Returns a snapshot of the per-interface DNS table.
    #[must_use]
    pub fn snapshot(&self) -> BTreeMap<String, InterfaceDns> {
        self.per_interface
            .lock()
            .map_or_else(|_| BTreeMap::new(), |m| m.clone())
    }

    fn update_source<F>(&self, iface: &str, mutate: F) -> Result<Vec<IpAddr>, DnsError>
    where
        F: FnOnce(&mut InterfaceDns),
    {
        validate_iface_name(iface).map_err(|_| DnsError::InvalidInterface(iface.to_owned()))?;
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| DnsError::Io(std::io::Error::other("DNS write mutex poisoned")))?;
        let (candidate, merged) = {
            let map = self
                .per_interface
                .lock()
                .map_err(|_| DnsError::Io(std::io::Error::other("DNS state mutex poisoned")))?;
            let mut next_map = map.clone();
            let entry = next_map.entry(iface.to_owned()).or_default();
            mutate(entry);
            if entry.is_empty() {
                next_map.remove(iface);
            }
            let merged = merge_interface_dns(&next_map);
            (next_map, merged)
        };
        let path = self.resolv_conf_path();
        write_resolv_conf_atomic(&path, &merged)?;
        let mut map = self
            .per_interface
            .lock()
            .map_err(|_| DnsError::Io(std::io::Error::other("DNS state mutex poisoned")))?;
        *map = candidate;
        Ok(merged)
    }
}

fn merge_interface_dns(map: &BTreeMap<String, InterfaceDns>) -> Vec<IpAddr> {
    let mut merged = Vec::with_capacity(MAX_DNS_SERVERS);
    for entry in map.values() {
        for ip in entry
            .static_servers
            .iter()
            .chain(entry.dhcp_v4_servers.iter())
            .chain(entry.slaac_v6_servers.iter())
        {
            if !merged.contains(ip) {
                merged.push(*ip);
                if merged.len() >= MAX_DNS_SERVERS {
                    return merged;
                }
            }
        }
    }
    merged
}

fn write_resolv_conf_atomic(path: &Path, servers: &[IpAddr]) -> Result<(), DnsError> {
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
        .ok_or_else(|| DnsError::UnsafePath(path.display().to_string()))?;

    let dir_fd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            open_dir_nofollow(parent).map_err(|e| map_dir_open_err(parent, e))?
        }
        Err(err) => return Err(map_dir_open_err(parent, err)),
    };

    match statat_nofollow(rustix::fd::AsFd::as_fd(&dir_fd), file_name) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Err(DnsError::UnsafePath(path.display().to_string()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(map_dir_open_err(path, err)),
    }

    let mut content = String::from("# Generated by pisand (IbitusOS) - do not edit manually\n");
    for ip in servers.iter().take(MAX_DNS_SERVERS) {
        content.push_str(&format!("nameserver {ip}\n"));
    }

    let rand_suffix = random_hex8()?;
    let tmp_name = format!(
        ".{}.{}.{rand_suffix}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let mode = Mode::from_raw_mode(0o644);
    let fd = openat(
        &dir_fd,
        tmp_name.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    if let Err(err) = fchmod(&fd, mode) {
        drop(fd);
        let _ = unlinkat_in_dir(
            rustix::fd::AsFd::as_fd(&dir_fd),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(DnsError::Io(std::io::Error::from_raw_os_error(
            err.raw_os_error(),
        )));
    }
    let mut file = File::from(fd);
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = unlinkat_in_dir(
            rustix::fd::AsFd::as_fd(&dir_fd),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(DnsError::Io(err));
    }
    drop(file);
    if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, file_name) {
        let _ = unlinkat_in_dir(
            rustix::fd::AsFd::as_fd(&dir_fd),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(DnsError::Io(std::io::Error::from_raw_os_error(
            err.raw_os_error(),
        )));
    }
    fsync_dir(rustix::fd::AsFd::as_fd(&dir_fd))?;
    Ok(())
}

fn map_dir_open_err(path: &Path, err: std::io::Error) -> DnsError {
    if matches!(
        err.raw_os_error(),
        Some(libc_eloop) if libc_eloop == rustix::io::Errno::LOOP.raw_os_error()
            || libc_eloop == rustix::io::Errno::NOTDIR.raw_os_error()
    ) {
        DnsError::UnsafePath(path.display().to_string())
    } else {
        DnsError::Io(err)
    }
}

fn random_hex8() -> Result<String, DnsError> {
    let rng = SystemRandom::new();
    let bytes = generate::<[u8; 8]>(&rng)
        .map_err(|_| DnsError::Io(std::io::Error::other("CSPRNG failure")))?;
    let mut out = String::with_capacity(16);
    for b in bytes.expose() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_merges_per_interface_caps_at_8_and_writes_atomically() {
        assert!(
            parse_dns_servers(&["1.1.1.1".to_owned(), "2606:4700:4700::1111".to_owned()]).is_ok()
        );
        assert!(parse_dns_servers(&["1.1.1.1\nnameserver 8.8.8.8".to_owned()]).is_err());
        assert!(parse_dns_servers(&["not-an-ip".to_owned()]).is_err());
        assert!(parse_dns_servers(&["0.0.0.0".to_owned()]).is_err());
        assert!(parse_dns_servers(&["224.0.0.1".to_owned()]).is_err());
        assert!(parse_dns_servers(&["127.0.0.1".to_owned()]).is_err());
        assert!(parse_dns_servers(&["::1".to_owned()]).is_err());
        assert!(parse_dns_servers(&["255.255.255.255".to_owned()]).is_err());

        let dir = tempdir().unwrap();
        let resolv = dir.path().join("run/resolv.conf");
        let mgr = DnsManager::new(&resolv);

        mgr.set_static("eth0", &[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))])
            .unwrap();
        mgr.set_dhcp_v4("eth0", &[IpAddr::V4(Ipv4Addr::new(10, 0, 2, 3))])
            .unwrap();
        mgr.set_dhcp_v4("eth1", &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))])
            .unwrap();
        // Updating eth1 must not clobber eth0 resolvers.
        mgr.set_dhcp_v4("eth1", &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))])
            .unwrap();

        let text = fs::read_to_string(&resolv).unwrap();
        assert!(text.contains("nameserver 1.1.1.1\n"));
        assert!(text.contains("nameserver 10.0.2.3\n"));
        assert!(text.contains("nameserver 192.168.1.2\n"));
        assert!(!text.contains("192.168.1.1"));
        assert_eq!(
            fs::metadata(&resolv).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Cap merged output at 8 resolvers and verify snapshot / merged_servers.
        let many: Vec<IpAddr> = (1..=10)
            .map(|i| IpAddr::V4(Ipv4Addr::new(9, 9, 9, i)))
            .collect();
        let merged = mgr.set_slaac_v6("eth2", &many).unwrap();
        assert_eq!(merged.len(), MAX_DNS_SERVERS);
        assert_eq!(mgr.merged_servers(), merged);
        assert_eq!(mgr.snapshot().len(), 3);

        // Clearing all sources removes the interface entry.
        mgr.set_slaac_v6("eth2", &[]).unwrap();
        assert!(!mgr.snapshot().contains_key("eth2"));

        // Reject symlink target and leave per_interface unchanged (rollback on failure).
        let before_rollback = mgr.snapshot();
        let sym = dir.path().join("sym.conf");
        symlink(dir.path().join("victim"), &sym).unwrap();
        mgr.set_resolv_conf_path(&sym);
        assert!(matches!(
            mgr.set_static("eth0", &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]),
            Err(DnsError::UnsafePath(_))
        ));
        assert_eq!(mgr.snapshot(), before_rollback);
        assert!(matches!(
            mgr.set_static("eth0", &[IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            Err(DnsError::InvalidServer(_, _))
        ));
        assert!(matches!(
            mgr.set_dhcp_v4("eth0", &[IpAddr::V4(Ipv4Addr::BROADCAST)]),
            Err(DnsError::InvalidServer(_, _))
        ));
        assert!(matches!(
            mgr.set_slaac_v6("eth0", &[IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]),
            Err(DnsError::InvalidServer(_, _))
        ));
        assert_eq!(mgr.snapshot(), before_rollback);

        // Reject symlinked parent directory.
        let real_parent = dir.path().join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = dir.path().join("sym_parent");
        symlink(&real_parent, &sym_parent).unwrap();
        mgr.set_resolv_conf_path(sym_parent.join("resolv.conf"));
        assert!(matches!(
            mgr.set_static("eth0", &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]),
            Err(DnsError::UnsafePath(_))
        ));
    }

    #[test]
    fn serializes_concurrent_updates_without_stale_resolv_conf() {
        use std::sync::Arc;

        let dir = tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let mgr = Arc::new(DnsManager::new(&resolv));

        let mut handles = Vec::new();
        for i in 0..8u8 {
            let m = Arc::clone(&mgr);
            handles.push(std::thread::spawn(move || {
                let iface = format!("eth{i}");
                for step in 1..=5u8 {
                    let ip = IpAddr::V4(Ipv4Addr::new(10, i, 0, step));
                    m.set_static(&iface, &[ip]).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let content = fs::read_to_string(&resolv).unwrap();
        for ip in mgr.merged_servers() {
            assert!(
                content.contains(&format!("nameserver {ip}\n")),
                "missing final server {ip} in resolv.conf:\n{content}"
            );
        }
    }
}
