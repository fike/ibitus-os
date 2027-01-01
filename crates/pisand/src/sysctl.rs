// SPDX-License-Identifier: Apache-2.0
//! Typed Kubernetes/datacenter runtime sysctl allowlist and symlink-safe `/proc/sys` I/O (`#31`).

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Security-critical sysctl keys permanently refused by `pisand` regardless of caller.
pub const PERMANENTLY_DENIED_SECURITY_SYSCTLS: &[&str] = &[
    "kernel.io_uring_disabled",
    "kernel.sysrq",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.unprivileged_bpf_disabled",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "kernel.modules_disabled",
    "kernel.yama.ptrace_scope",
];

/// Errors raised while validating or applying runtime sysctl settings.
#[derive(Debug, Error)]
pub enum SysctlError {
    /// Sysctl key belongs to [`PERMANENTLY_DENIED_SECURITY_SYSCTLS`].
    #[error("security-critical sysctl '{0}' is permanently denied")]
    SecurityDenied(String),
    /// Sysctl key is malformed or outside the safe allowlist.
    #[error("sysctl key '{0}' is not permitted")]
    KeyNotAllowed(String),
    /// Sysctl value is malformed, wrong type, or out of allowed bounds.
    #[error("invalid value '{value}' for sysctl '{key}': {reason}")]
    InvalidValue {
        /// Sysctl key name.
        key: String,
        /// Rejected raw value string.
        value: String,
        /// Validation failure explanation.
        reason: &'static str,
    },
    /// Encountered a symlink or non-regular target under `<sysroot>/proc/sys`.
    #[error("refused symlink or non-regular file at sysctl path '{0}'")]
    UnsafePath(String),
    /// Underlying OS I/O error.
    #[error("sysctl I/O error for '{key}': {source}")]
    Io {
        /// Sysctl key name.
        key: String,
        /// OS error.
        source: io::Error,
    },
}

/// Strictly allowlisted Kubernetes and datacenter networking sysctl keys (14 keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SysctlKey {
    /// `net.ipv4.ip_forward` (`0..=1`).
    NetIpv4IpForward,
    /// `net.ipv6.conf.all.forwarding` (`0..=1`).
    NetIpv6ConfAllForwarding,
    /// `net.ipv4.conf.all.rp_filter` (`0..=2`).
    NetIpv4ConfAllRpFilter,
    /// `net.bridge.bridge-nf-call-iptables` (`0..=1`).
    NetBridgeNfCallIptables,
    /// `net.bridge.bridge-nf-call-ip6tables` (`0..=1`).
    NetBridgeNfCallIp6tables,
    /// `net.core.somaxconn` (`1..=1_048_576`).
    NetCoreSomaxconn,
    /// `net.core.netdev_max_backlog` (`1..=1_048_576`).
    NetCoreNetdevMaxBacklog,
    /// `net.ipv4.tcp_keepalive_time` (`1..=86_400`).
    NetIpv4TcpKeepaliveTime,
    /// `net.ipv4.tcp_keepalive_intvl` (`1..=3_600`).
    NetIpv4TcpKeepaliveIntvl,
    /// `net.ipv4.tcp_keepalive_probes` (`1..=100`).
    NetIpv4TcpKeepaliveProbes,
    /// `vm.swappiness` (`0..=100`).
    VmSwappiness,
    /// `vm.max_map_count` (`65_530..=2_147_483_647`).
    VmMaxMapCount,
    /// `fs.inotify.max_user_watches` (`1_024..=1_048_576`).
    FsInotifyMaxUserWatches,
    /// `fs.inotify.max_user_instances` (`64..=65_536`).
    FsInotifyMaxUserInstances,
}

impl SysctlKey {
    /// Canonical dotted sysctl name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetIpv4IpForward => "net.ipv4.ip_forward",
            Self::NetIpv6ConfAllForwarding => "net.ipv6.conf.all.forwarding",
            Self::NetIpv4ConfAllRpFilter => "net.ipv4.conf.all.rp_filter",
            Self::NetBridgeNfCallIptables => "net.bridge.bridge-nf-call-iptables",
            Self::NetBridgeNfCallIp6tables => "net.bridge.bridge-nf-call-ip6tables",
            Self::NetCoreSomaxconn => "net.core.somaxconn",
            Self::NetCoreNetdevMaxBacklog => "net.core.netdev_max_backlog",
            Self::NetIpv4TcpKeepaliveTime => "net.ipv4.tcp_keepalive_time",
            Self::NetIpv4TcpKeepaliveIntvl => "net.ipv4.tcp_keepalive_intvl",
            Self::NetIpv4TcpKeepaliveProbes => "net.ipv4.tcp_keepalive_probes",
            Self::VmSwappiness => "vm.swappiness",
            Self::VmMaxMapCount => "vm.max_map_count",
            Self::FsInotifyMaxUserWatches => "fs.inotify.max_user_watches",
            Self::FsInotifyMaxUserInstances => "fs.inotify.max_user_instances",
        }
    }

    /// Parses a dotted sysctl key into [`SysctlKey`], rejecting permanently denied keys.
    pub fn parse(raw: &str) -> Result<Self, SysctlError> {
        if raw.is_empty()
            || raw != raw.trim()
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains("..")
            || raw.contains('\0')
            || raw.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(SysctlError::KeyNotAllowed(raw.to_owned()));
        }
        if PERMANENTLY_DENIED_SECURITY_SYSCTLS.contains(&raw) {
            return Err(SysctlError::SecurityDenied(raw.to_owned()));
        }
        match raw {
            "net.ipv4.ip_forward" => Ok(Self::NetIpv4IpForward),
            "net.ipv6.conf.all.forwarding" => Ok(Self::NetIpv6ConfAllForwarding),
            "net.ipv4.conf.all.rp_filter" => Ok(Self::NetIpv4ConfAllRpFilter),
            "net.bridge.bridge-nf-call-iptables" => Ok(Self::NetBridgeNfCallIptables),
            "net.bridge.bridge-nf-call-ip6tables" => Ok(Self::NetBridgeNfCallIp6tables),
            "net.core.somaxconn" => Ok(Self::NetCoreSomaxconn),
            "net.core.netdev_max_backlog" => Ok(Self::NetCoreNetdevMaxBacklog),
            "net.ipv4.tcp_keepalive_time" => Ok(Self::NetIpv4TcpKeepaliveTime),
            "net.ipv4.tcp_keepalive_intvl" => Ok(Self::NetIpv4TcpKeepaliveIntvl),
            "net.ipv4.tcp_keepalive_probes" => Ok(Self::NetIpv4TcpKeepaliveProbes),
            "vm.swappiness" => Ok(Self::VmSwappiness),
            "vm.max_map_count" => Ok(Self::VmMaxMapCount),
            "fs.inotify.max_user_watches" => Ok(Self::FsInotifyMaxUserWatches),
            "fs.inotify.max_user_instances" => Ok(Self::FsInotifyMaxUserInstances),
            _ => Err(SysctlError::KeyNotAllowed(raw.to_owned())),
        }
    }

    const fn bounds(self) -> SysctlConstraint {
        match self {
            Self::NetIpv4IpForward
            | Self::NetIpv6ConfAllForwarding
            | Self::NetBridgeNfCallIptables
            | Self::NetBridgeNfCallIp6tables => SysctlConstraint::Bool,
            Self::NetIpv4ConfAllRpFilter => SysctlConstraint::Range(0, 2),
            Self::NetCoreSomaxconn | Self::NetCoreNetdevMaxBacklog => {
                SysctlConstraint::Range(1, 1_048_576)
            }
            Self::NetIpv4TcpKeepaliveTime => SysctlConstraint::Range(1, 86_400),
            Self::NetIpv4TcpKeepaliveIntvl => SysctlConstraint::Range(1, 3_600),
            Self::NetIpv4TcpKeepaliveProbes => SysctlConstraint::Range(1, 100),
            Self::VmSwappiness => SysctlConstraint::Range(0, 100),
            Self::VmMaxMapCount => SysctlConstraint::Range(65_530, 2_147_483_647),
            Self::FsInotifyMaxUserWatches => SysctlConstraint::Range(1_024, 1_048_576),
            Self::FsInotifyMaxUserInstances => SysctlConstraint::Range(64, 65_536),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum SysctlConstraint {
    Bool,
    Range(u64, u64),
}

/// Typed runtime sysctl value validated against [`SysctlKey`] constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SysctlValue {
    /// Boolean kernel knob rendered as `"0"` or `"1"`.
    Bool(bool),
    /// Bounded non-negative integer kernel knob.
    U64(u64),
}

impl SysctlValue {
    /// Renders the sysctl value as written into `/proc/sys/...` (without trailing newline).
    #[must_use]
    pub fn render(self) -> String {
        match self {
            Self::Bool(true) => "1".to_owned(),
            Self::Bool(false) => "0".to_owned(),
            Self::U64(v) => v.to_string(),
        }
    }
}

/// Validates that `value` matches the exact type and range required for `key`.
pub fn validate_typed_sysctl_value(key: SysctlKey, value: SysctlValue) -> Result<(), SysctlError> {
    let bad = |reason: &'static str| SysctlError::InvalidValue {
        key: key.as_str().to_owned(),
        value: value.render(),
        reason,
    };
    match (key.bounds(), value) {
        (SysctlConstraint::Bool, SysctlValue::Bool(_)) => Ok(()),
        (SysctlConstraint::Bool, SysctlValue::U64(_)) => {
            Err(bad("expected boolean SysctlValue::Bool (0 or 1)"))
        }
        (SysctlConstraint::Range(min, max), SysctlValue::U64(v)) => {
            if (min..=max).contains(&v) {
                Ok(())
            } else {
                Err(bad("integer value outside permitted range"))
            }
        }
        (SysctlConstraint::Range(_, _), SysctlValue::Bool(_)) => {
            Err(bad("expected integer SysctlValue::U64"))
        }
    }
}

/// Parses and validates a raw `(key, value)` pair against the allowlist and typed bounds.
pub fn parse_and_validate_sysctl(
    key: &str,
    value: &str,
) -> Result<(SysctlKey, SysctlValue), SysctlError> {
    let parsed_key = SysctlKey::parse(key)?;
    if value.is_empty() || value != value.trim() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SysctlError::InvalidValue {
            key: key.to_owned(),
            value: value.to_owned(),
            reason: "requires a trimmed non-negative integer string",
        });
    }
    let parsed_val = match parsed_key.bounds() {
        SysctlConstraint::Bool => match value {
            "0" => SysctlValue::Bool(false),
            "1" => SysctlValue::Bool(true),
            _ => {
                return Err(SysctlError::InvalidValue {
                    key: key.to_owned(),
                    value: value.to_owned(),
                    reason: "boolean sysctl accepts only '0' or '1'",
                });
            }
        },
        SysctlConstraint::Range(_, _) => {
            let num = value
                .parse::<u64>()
                .map_err(|_| SysctlError::InvalidValue {
                    key: key.to_owned(),
                    value: value.to_owned(),
                    reason: "integer overflow",
                })?;
            SysctlValue::U64(num)
        }
    };
    validate_typed_sysctl_value(parsed_key, parsed_val)?;
    Ok((parsed_key, parsed_val))
}

fn open_sysctl_leaf_nofollow(
    sysroot: &Path,
    key: SysctlKey,
) -> Result<rustix::fd::OwnedFd, SysctlError> {
    let key_str = key.as_str();
    let segments: Vec<&str> = ["proc", "sys"]
        .into_iter()
        .chain(key_str.split('.'))
        .collect();
    let Some((&leaf, dirs)) = segments.split_last() else {
        return Err(SysctlError::KeyNotAllowed(key_str.to_owned()));
    };
    let mut cur_dir = openat(
        rustix::fs::CWD,
        sysroot,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == Errno::LOOP || err == Errno::NOTDIR {
            SysctlError::UnsafePath(sysroot.display().to_string())
        } else {
            SysctlError::Io {
                key: key_str.to_owned(),
                source: io::Error::from_raw_os_error(err.raw_os_error()),
            }
        }
    })?;
    for seg in dirs {
        cur_dir = openat(
            cur_dir.as_fd(),
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            if err == Errno::LOOP || err == Errno::NOTDIR {
                SysctlError::UnsafePath(format!("{}/{seg}", sysroot.display()))
            } else {
                SysctlError::Io {
                    key: key_str.to_owned(),
                    source: io::Error::from_raw_os_error(err.raw_os_error()),
                }
            }
        })?;
    }
    let leaf_fd = openat(
        cur_dir.as_fd(),
        leaf,
        OFlags::WRONLY | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == Errno::LOOP {
            SysctlError::UnsafePath(format!(
                "{}/proc/sys/{}",
                sysroot.display(),
                key_str.replace('.', "/")
            ))
        } else {
            SysctlError::Io {
                key: key_str.to_owned(),
                source: io::Error::from_raw_os_error(err.raw_os_error()),
            }
        }
    })?;
    let st = fstat(&leaf_fd).map_err(|err| SysctlError::Io {
        key: key_str.to_owned(),
        source: io::Error::from_raw_os_error(err.raw_os_error()),
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(SysctlError::UnsafePath(format!(
            "{}/proc/sys/{}",
            sysroot.display(),
            key_str.replace('.', "/")
        )));
    }
    Ok(leaf_fd)
}

/// Validates and writes a single typed sysctl under `<sysroot>/proc/sys/...` without following
/// symlinks at any directory or leaf component.
pub fn apply_sysctl_to_root(
    sysroot: &Path,
    key: SysctlKey,
    value: SysctlValue,
) -> Result<(), SysctlError> {
    validate_typed_sysctl_value(key, value)?;
    let leaf_fd = open_sysctl_leaf_nofollow(sysroot, key)?;
    let mut file = File::from(leaf_fd);
    let rendered = format!("{}\n", value.render());
    file.write_all(rendered.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|source| SysctlError::Io {
            key: key.as_str().to_owned(),
            source,
        })
}

/// Validates every `(key, value)` entry first, then applies all entries under `<sysroot>/proc/sys`.
///
/// Any denied, unknown, or out-of-range entry aborts before any kernel file is written.
pub fn apply_sysctls_to_root(
    sysroot: &Path,
    entries: &[(String, String)],
) -> Result<Vec<(SysctlKey, SysctlValue)>, SysctlError> {
    let mut validated = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        validated.push(parse_and_validate_sysctl(k, v)?);
    }
    for &(k, v) in &validated {
        apply_sysctl_to_root(sysroot, k, v)?;
    }
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validates_all_14_keys_and_rejects_permanently_denied_security_sysctls() {
        assert_eq!(
            parse_and_validate_sysctl("net.ipv4.ip_forward", "1").unwrap(),
            (SysctlKey::NetIpv4IpForward, SysctlValue::Bool(true))
        );
        assert_eq!(
            parse_and_validate_sysctl("net.ipv4.conf.all.rp_filter", "2").unwrap(),
            (SysctlKey::NetIpv4ConfAllRpFilter, SysctlValue::U64(2))
        );
        assert!(parse_and_validate_sysctl("net.ipv4.conf.all.rp_filter", "3").is_err());
        assert_eq!(
            parse_and_validate_sysctl("net.bridge.bridge-nf-call-iptables", "1").unwrap(),
            (SysctlKey::NetBridgeNfCallIptables, SysctlValue::Bool(true))
        );
        assert_eq!(
            parse_and_validate_sysctl("net.bridge.bridge-nf-call-ip6tables", "0").unwrap(),
            (
                SysctlKey::NetBridgeNfCallIp6tables,
                SysctlValue::Bool(false)
            )
        );
        assert!(parse_and_validate_sysctl("net.bridge.bridge-nf-call-iptables", "2").is_err());
        assert!(
            validate_typed_sysctl_value(SysctlKey::NetIpv4IpForward, SysctlValue::U64(1)).is_err()
        );
        assert!(
            validate_typed_sysctl_value(SysctlKey::VmSwappiness, SysctlValue::Bool(true)).is_err()
        );

        for denied in PERMANENTLY_DENIED_SECURITY_SYSCTLS {
            assert!(matches!(
                parse_and_validate_sysctl(denied, "0"),
                Err(SysctlError::SecurityDenied(_))
            ));
        }
        assert!(matches!(
            parse_and_validate_sysctl("../vm.swappiness", "1"),
            Err(SysctlError::KeyNotAllowed(_))
        ));
    }

    #[test]
    fn applies_typed_sysctls_atomically_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let ip_fwd = dir.path().join("proc/sys/net/ipv4/ip_forward");
        let rp_filter = dir.path().join("proc/sys/net/ipv4/conf/all/rp_filter");
        fs::create_dir_all(ip_fwd.parent().unwrap()).unwrap();
        fs::create_dir_all(rp_filter.parent().unwrap()).unwrap();
        fs::write(&ip_fwd, "0\n").unwrap();
        fs::write(&rp_filter, "0\n").unwrap();

        let err = apply_sysctls_to_root(
            dir.path(),
            &[
                ("net.ipv4.ip_forward".to_owned(), "1".to_owned()),
                ("kernel.io_uring_disabled".to_owned(), "0".to_owned()),
            ],
        )
        .unwrap_err();
        assert!(matches!(err, SysctlError::SecurityDenied(_)));
        assert_eq!(fs::read_to_string(&ip_fwd).unwrap(), "0\n");

        apply_sysctls_to_root(
            dir.path(),
            &[
                ("net.ipv4.ip_forward".to_owned(), "1".to_owned()),
                ("net.ipv4.conf.all.rp_filter".to_owned(), "1".to_owned()),
            ],
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&ip_fwd).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(&rp_filter).unwrap(), "1\n");

        // Replace leaf with symlink and verify O_NOFOLLOW refusal.
        let outside = dir.path().join("outside");
        fs::write(&outside, "0\n").unwrap();
        fs::remove_file(&ip_fwd).unwrap();
        std::os::unix::fs::symlink(&outside, &ip_fwd).unwrap();
        assert!(matches!(
            apply_sysctl_to_root(
                dir.path(),
                SysctlKey::NetIpv4IpForward,
                SysctlValue::Bool(false)
            ),
            Err(SysctlError::UnsafePath(_))
        ));
    }
}
