// SPDX-License-Identifier: Apache-2.0
//! Strict 14-key runtime sysctl allowlist and symlink-safe sysroot I/O.

use super::*;

/// Strict allowlist of tunable runtime sysctl keys and inclusive integer bounds.
#[derive(Debug, Clone, Copy)]
pub(super) struct SysctlSpec {
    key: &'static str,
    min: u64,
    max: u64,
}

pub(super) const SYSCTL_ALLOWLIST: &[SysctlSpec] = &[
    SysctlSpec {
        key: "net.ipv4.ip_forward",
        min: 0,
        max: 1,
    },
    SysctlSpec {
        key: "net.ipv6.conf.all.forwarding",
        min: 0,
        max: 1,
    },
    SysctlSpec {
        key: "net.ipv4.conf.all.rp_filter",
        min: 0,
        max: 2,
    },
    SysctlSpec {
        key: "net.bridge.bridge-nf-call-iptables",
        min: 0,
        max: 1,
    },
    SysctlSpec {
        key: "net.bridge.bridge-nf-call-ip6tables",
        min: 0,
        max: 1,
    },
    SysctlSpec {
        key: "net.core.somaxconn",
        min: 1,
        max: 1_048_576,
    },
    SysctlSpec {
        key: "net.core.netdev_max_backlog",
        min: 1,
        max: 1_048_576,
    },
    SysctlSpec {
        key: "net.ipv4.tcp_keepalive_time",
        min: 1,
        max: 86_400,
    },
    SysctlSpec {
        key: "net.ipv4.tcp_keepalive_intvl",
        min: 1,
        max: 3_600,
    },
    SysctlSpec {
        key: "net.ipv4.tcp_keepalive_probes",
        min: 1,
        max: 100,
    },
    SysctlSpec {
        key: "vm.swappiness",
        min: 0,
        max: 100,
    },
    SysctlSpec {
        key: "vm.max_map_count",
        min: 65_530,
        max: 2_147_483_647,
    },
    SysctlSpec {
        key: "fs.inotify.max_user_watches",
        min: 1_024,
        max: 1_048_576,
    },
    SysctlSpec {
        key: "fs.inotify.max_user_instances",
        min: 64,
        max: 65_536,
    },
];

/// Validates a sysctl `(key, value)` entry against the strict allowlist and integer bounds.
pub fn validate_sysctl_entry(key: &str, value: &str) -> Result<u64, String> {
    if key.is_empty()
        || key != key.trim()
        || key.contains('/')
        || key.contains('\\')
        || key.contains("..")
        || key.contains('\0')
        || key.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(format!("rejected invalid sysctl key '{key}'"));
    }
    let Some(spec) = SYSCTL_ALLOWLIST.iter().find(|s| s.key == key) else {
        return Err(format!(
            "sysctl key '{key}' is not in the permitted runtime allowlist"
        ));
    };
    if value.is_empty() || value != value.trim() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "sysctl '{key}' requires a bounded non-negative integer value, got '{value}'"
        ));
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|_| format!("sysctl '{key}' integer overflow: '{value}'"))?;
    if !(spec.min..=spec.max).contains(&parsed) {
        return Err(format!(
            "sysctl '{key}' value {parsed} outside allowed range {}..={}",
            spec.min, spec.max
        ));
    }
    Ok(parsed)
}

pub(super) fn sysctl_path_under_sysroot(sysroot: &Path, key: &str) -> Result<PathBuf, String> {
    if SYSCTL_ALLOWLIST.iter().all(|s| s.key != key)
        || key.contains('/')
        || key.contains('\\')
        || key.contains("..")
    {
        return Err(format!("sysctl key '{key}' rejected"));
    }
    let mut cur = sysroot.to_path_buf();
    for seg in ["proc", "sys"] {
        cur = cur.join(seg);
        reject_if_symlink(&cur)?;
    }
    for seg in key.split('.') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid sysctl segment in '{key}'"));
        }
        cur = cur.join(seg);
        reject_if_symlink(&cur)?;
    }
    Ok(cur)
}

pub(super) fn reject_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refused symlink in sysctl path '{}'",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("stat '{}': {err}", path.display())),
    }
}

pub(super) fn read_sysctl_value(sysroot: &Path, key: &str) -> Result<Option<String>, String> {
    let path = sysctl_path_under_sysroot(sysroot, key)?;
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(mut f) => {
            let meta = f
                .metadata()
                .map_err(|e| format!("stat sysctl '{}': {e}", path.display()))?;
            if !meta.file_type().is_file() {
                return Err(format!("sysctl '{}' is not a regular file", path.display()));
            }
            let mut buf = Vec::new();
            Read::by_ref(&mut f)
                .take(257)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read sysctl '{}': {e}", path.display()))?;
            if buf.len() > 256 {
                return Err(format!("sysctl '{}' exceeded 256 bytes", path.display()));
            }
            let raw = String::from_utf8(buf)
                .map_err(|e| format!("sysctl '{}' invalid UTF-8: {e}", path.display()))?;
            Ok(Some(raw.trim().to_owned()))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("open sysctl '{}': {err}", path.display())),
    }
}

pub(super) fn write_sysctl_value(sysroot: &Path, key: &str, value: &str) -> Result<(), String> {
    let _ = validate_sysctl_entry(key, value)?;
    let path = sysctl_path_under_sysroot(sysroot, key)?;
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| format!("open sysctl '{}' for write: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat sysctl '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("sysctl '{}' is not a regular file", path.display()));
    }
    file.write_all(format!("{value}\n").as_bytes())
        .map_err(|e| format!("write sysctl '{}': {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("flush sysctl '{}': {e}", path.display()))?;
    Ok(())
}
