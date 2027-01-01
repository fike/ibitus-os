// SPDX-License-Identifier: Apache-2.0
//! Managed CNI and kubelet runtime path validation, `/proc/self/mountinfo` probing, and atomic
//! CNI config list writing for Cilium & CSI on immutable EROFS rootfs (`#21`).

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow};
use rustix::fs::{Mode, OFlags, fchmod, openat, renameat};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default `bpffs` mountpoint prepared by `ipisd`.
pub const DEFAULT_BPFFS_PATH: &str = "/sys/fs/bpf";
/// Default CNI network namespace mountpoint (`rshared`).
pub const DEFAULT_NETNS_PATH: &str = "/run/netns";
/// Default immutable/read-only CNI plugin binary directory.
pub const DEFAULT_CNI_BIN_PATH: &str = "/opt/cni/bin";
/// Default CNI configuration drop-in directory (`nosuid,nodev,noexec`).
pub const DEFAULT_CNI_NET_D_PATH: &str = "/etc/cni/net.d";
/// Default kubelet pod volume directory (`rshared`).
pub const DEFAULT_KUBELET_PODS_PATH: &str = "/var/lib/kubelet/pods";
/// Maximum permitted size of a single CNI `.conf` / `.conflist` JSON file (`64 KiB`).
pub const MAX_CNI_CONFIG_BYTES: usize = 64 * 1024;
/// Maximum permitted length of a CNI configuration filename.
pub const MAX_CNI_FILENAME_BYTES: usize = 128;

/// Errors returned while validating or writing managed CNI runtime configuration.
#[derive(Debug, Error)]
pub enum CniError {
    /// CNI configuration filename violated strict basename/extension constraints.
    #[error("invalid CNI config filename '{0}'")]
    InvalidFilename(String),
    /// CNI configuration payload exceeded [`MAX_CNI_CONFIG_BYTES`].
    #[error("CNI config payload size {0} exceeds max {MAX_CNI_CONFIG_BYTES} bytes")]
    PayloadTooLarge(usize),
    /// CNI configuration payload was not a valid JSON object.
    #[error("invalid CNI config JSON: {0}")]
    InvalidJson(String),
    /// Underlying filesystem error while atomically writing CNI config.
    #[error("CNI config I/O error at {path}: {source}")]
    Io {
        /// Target directory or config file path.
        path: PathBuf,
        /// OS error.
        source: io::Error,
    },
}

/// Canonical runtime paths used by Cilium eBPF CNI and CSI plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniRuntimePaths {
    /// `bpffs` mountpoint (default `/sys/fs/bpf`).
    pub bpffs_path: PathBuf,
    /// Network namespace mountpoint (default `/run/netns`).
    pub netns_path: PathBuf,
    /// CNI plugin binaries path (default `/opt/cni/bin`).
    pub cni_bin_path: PathBuf,
    /// CNI network configuration drop-in path (default `/etc/cni/net.d`).
    pub cni_net_d_path: PathBuf,
    /// Kubelet pod directory path (default `/var/lib/kubelet/pods`).
    pub kubelet_pods_path: PathBuf,
    /// Backing state directory for CNI configs under `<state_dir>/cni/net.d`.
    pub state_cni_net_d_path: PathBuf,
    /// Backing state directory for CNI binaries under `<state_dir>/cni/bin`.
    pub state_cni_bin_path: PathBuf,
}

impl CniRuntimePaths {
    /// Builds default production runtime paths rooted alongside `state_dir`.
    #[must_use]
    pub fn from_state_dir(state_dir: &Path) -> Self {
        Self {
            bpffs_path: PathBuf::from(DEFAULT_BPFFS_PATH),
            netns_path: PathBuf::from(DEFAULT_NETNS_PATH),
            cni_bin_path: PathBuf::from(DEFAULT_CNI_BIN_PATH),
            cni_net_d_path: PathBuf::from(DEFAULT_CNI_NET_D_PATH),
            kubelet_pods_path: PathBuf::from(DEFAULT_KUBELET_PODS_PATH),
            state_cni_net_d_path: state_dir.join("cni/net.d"),
            state_cni_bin_path: state_dir.join("cni/bin"),
        }
    }

    /// Probes `/proc/self/mountinfo` (or a test fixture) and verifies hardened mount flags and
    /// `shared` propagation on CNI/kubelet/BPF runtime paths.
    pub fn probe_cni_runtime(&self, mountinfo_path: &Path) -> Result<CniRuntimeStatus, io::Error> {
        let content = fs::read_to_string(mountinfo_path)?;
        let entries: Vec<MountInfoEntry> =
            content.lines().filter_map(parse_mountinfo_line).collect();

        let bpffs_hardened = find_mount(&entries, &self.bpffs_path).is_some_and(|m| {
            m.fstype == "bpf"
                && m.has_mount_opt("nosuid")
                && m.has_mount_opt("nodev")
                && m.has_mount_opt("noexec")
        });
        let netns_rshared = find_mount(&entries, &self.netns_path)
            .is_some_and(|m| m.is_shared && m.has_mount_opt("nosuid") && m.has_mount_opt("nodev"));
        let kubelet_pods_rshared = find_mount(&entries, &self.kubelet_pods_path)
            .is_some_and(|m| m.is_shared && m.has_mount_opt("nosuid") && m.has_mount_opt("nodev"));
        let cni_bin_ro_hardened = find_mount(&entries, &self.cni_bin_path).is_some_and(|m| {
            m.has_mount_opt("ro") && m.has_mount_opt("nosuid") && m.has_mount_opt("nodev")
        });
        let cni_net_d_hardened = find_mount(&entries, &self.cni_net_d_path).is_some_and(|m| {
            m.has_mount_opt("nosuid") && m.has_mount_opt("nodev") && m.has_mount_opt("noexec")
        });

        Ok(CniRuntimeStatus {
            bpffs_hardened,
            netns_rshared,
            kubelet_pods_rshared,
            cni_bin_ro_hardened,
            cni_net_d_hardened,
        })
    }
}

/// Hardening and mount-propagation verification report for CNI/CSI runtime mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniRuntimeStatus {
    /// `/sys/fs/bpf` is mounted as `bpf` with `nosuid,nodev,noexec`.
    pub bpffs_hardened: bool,
    /// `/run/netns` has `shared:` propagation and `nosuid,nodev`.
    pub netns_rshared: bool,
    /// `/var/lib/kubelet/pods` has `shared:` propagation and `nosuid,nodev`.
    pub kubelet_pods_rshared: bool,
    /// `/opt/cni/bin` is mounted `ro,nosuid,nodev`.
    pub cni_bin_ro_hardened: bool,
    /// `/etc/cni/net.d` is mounted `nosuid,nodev,noexec`.
    pub cni_net_d_hardened: bool,
}

impl CniRuntimeStatus {
    /// Returns `true` when every required CNI/CSI runtime mount satisfies hardening invariants.
    #[must_use]
    pub fn all_ready(&self) -> bool {
        self.bpffs_hardened
            && self.netns_rshared
            && self.kubelet_pods_rshared
            && self.cni_bin_ro_hardened
            && self.cni_net_d_hardened
    }
}

struct MountInfoEntry {
    mount_point: String,
    vfs_opts: Vec<String>,
    is_shared: bool,
    fstype: String,
}

impl MountInfoEntry {
    fn has_mount_opt(&self, opt: &str) -> bool {
        self.vfs_opts.iter().any(|o| o == opt)
    }
}

fn unescape_mountinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn parse_mountinfo_line(line: &str) -> Option<MountInfoEntry> {
    let (pre, post) = line.split_once(" - ")?;
    let pre_fields: Vec<&str> = pre.split(' ').collect();
    let post_fields: Vec<&str> = post.split(' ').collect();
    if pre_fields.len() < 6 || post_fields.is_empty() {
        return None;
    }
    let mount_point = unescape_mountinfo(pre_fields[4]);
    let vfs_opts = pre_fields[5].split(',').map(str::to_owned).collect();
    let is_shared = pre_fields[6..].iter().any(|tag| tag.starts_with("shared:"));
    let fstype = post_fields[0].to_owned();
    Some(MountInfoEntry {
        mount_point,
        vfs_opts,
        is_shared,
        fstype,
    })
}

fn find_mount<'a>(entries: &'a [MountInfoEntry], target: &Path) -> Option<&'a MountInfoEntry> {
    let target_str = target.to_string_lossy();
    entries
        .iter()
        .rev()
        .find(|entry| entry.mount_point == target_str)
}

/// Validates a CNI configuration basename (`[A-Za-z0-9._-]+`, ending in `.conf` or `.conflist`,
/// no leading `.`, no `..`, max 128 bytes).
pub fn validate_cni_config_filename(name: &str) -> Result<(), CniError> {
    let valid_ext = name.ends_with(".conf") || name.ends_with(".conflist");
    let valid_chars = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if name.is_empty()
        || name.len() > MAX_CNI_FILENAME_BYTES
        || name.starts_with('.')
        || name.contains("..")
        || !valid_ext
        || !valid_chars
    {
        return Err(CniError::InvalidFilename(name.to_owned()));
    }
    Ok(())
}

/// Validates and atomically writes a CNI `.conf` or `.conflist` JSON object inside `dir`
/// using `O_NOFOLLOW` directory-fd operations (`0o640`, fsynced temp file + rename + dir fsync).
pub fn write_cni_conflist(
    dir: &Path,
    filename: &str,
    json_bytes: &[u8],
) -> Result<PathBuf, CniError> {
    validate_cni_config_filename(filename)?;
    if json_bytes.len() > MAX_CNI_CONFIG_BYTES {
        return Err(CniError::PayloadTooLarge(json_bytes.len()));
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(json_bytes).map_err(|e| CniError::InvalidJson(e.to_string()))?;
    if !parsed.is_object() {
        return Err(CniError::InvalidJson(
            "CNI config must be a JSON object".to_owned(),
        ));
    }

    let dirfd = open_dir_nofollow(dir).map_err(|source| CniError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let tmp_name = format!(".{filename}.{}.tmp", std::process::id());
    let fd = openat(
        dirfd.as_fd(),
        tmp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|err| CniError::Io {
        path: dir.join(&tmp_name),
        source: io::Error::from(err),
    })?;

    let mut file = File::from(fd);
    let write_res = file
        .write_all(json_bytes)
        .and_then(|()| fchmod(file.as_fd(), Mode::from_raw_mode(0o640)).map_err(io::Error::from))
        .and_then(|()| file.sync_all());
    if let Err(source) = write_res {
        drop(file);
        let _ = rustix::fs::unlinkat(
            dirfd.as_fd(),
            tmp_name.as_str(),
            rustix::fs::AtFlags::empty(),
        );
        return Err(CniError::Io {
            path: dir.join(&tmp_name),
            source,
        });
    }
    drop(file);

    if let Err(err) = renameat(dirfd.as_fd(), tmp_name.as_str(), dirfd.as_fd(), filename) {
        let _ = rustix::fs::unlinkat(
            dirfd.as_fd(),
            tmp_name.as_str(),
            rustix::fs::AtFlags::empty(),
        );
        return Err(CniError::Io {
            path: dir.join(filename),
            source: io::Error::from(err),
        });
    }
    fsync_dir(dirfd.as_fd()).map_err(|source| CniError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    Ok(dir.join(filename))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn probes_mountinfo_for_hardened_cni_and_kubelet_mounts() {
        let dir = tempdir().unwrap();
        let mountinfo = dir.path().join("mountinfo");
        let paths = CniRuntimePaths::from_state_dir(&dir.path().join("state"));

        fs::write(
            &mountinfo,
            "\
21 1 0:20 / /sys/fs/bpf rw,nosuid,nodev,noexec shared:2 - bpf bpf rw,mode=700
22 1 0:21 /netns /run/netns rw,nosuid,nodev,noexec shared:3 - tmpfs tmpfs rw
23 1 8:6 /kubelet/pods /var/lib/kubelet/pods rw,nosuid,nodev shared:4 - ext4 /dev/vda6 rw
24 1 8:6 /cni/bin /opt/cni/bin ro,nosuid,nodev - ext4 /dev/vda6 rw
25 1 8:6 /cni/net.d /etc/cni/net.d rw,nosuid,nodev,noexec - ext4 /dev/vda6 rw
",
        )
        .unwrap();
        let status = paths.probe_cni_runtime(&mountinfo).unwrap();
        assert!(status.all_ready());

        // Missing `shared:` on /run/netns and writable /opt/cni/bin must fail probe.
        fs::write(
            &mountinfo,
            "\
22 1 0:21 /netns /run/netns rw,nosuid,nodev,noexec - tmpfs tmpfs rw
23 1 8:6 /kubelet/pods /var/lib/kubelet/pods rw,nosuid,nodev shared:4 - ext4 /dev/vda6 rw
24 1 8:6 /cni/bin /opt/cni/bin rw,nosuid,nodev - ext4 /dev/vda6 rw
25 1 8:6 /cni/net.d /etc/cni/net.d rw,nosuid,nodev,noexec - ext4 /dev/vda6 rw
",
        )
        .unwrap();
        let degraded = paths.probe_cni_runtime(&mountinfo).unwrap();
        assert!(!degraded.all_ready());
        assert!(!degraded.bpffs_hardened);
        assert!(!degraded.netns_rshared);
        assert!(degraded.kubelet_pods_rshared);
        assert!(!degraded.cni_bin_ro_hardened);
        assert!(degraded.cni_net_d_hardened);
    }

    #[test]
    fn validates_filenames_and_writes_cni_conflist_atomically() {
        assert!(validate_cni_config_filename("05-cilium.conflist").is_ok());
        assert!(validate_cni_config_filename("10-ibitus.conf").is_ok());
        for bad in [
            "",
            ".hidden.conf",
            "../escape.conf",
            "sub/05-cilium.conf",
            "05-cilium.json",
            "05..cilium.conf",
            "05 cilium.conf",
            &format!("{}.conf", "a".repeat(125)),
        ] {
            assert!(
                validate_cni_config_filename(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let dir = tempdir().unwrap();
        let payload =
            br#"{"cniVersion":"1.0.0","name":"cilium","plugins":[{"type":"cilium-cni"}]}"#;
        let out = write_cni_conflist(dir.path(), "05-cilium.conflist", payload).unwrap();
        assert_eq!(out, dir.path().join("05-cilium.conflist"));
        assert_eq!(fs::read(&out).unwrap(), payload);
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Overwrite atomically with updated payload.
        let updated = br#"{"cniVersion":"1.0.0","name":"cilium-v2","plugins":[]}"#;
        write_cni_conflist(dir.path(), "05-cilium.conflist", updated).unwrap();
        assert_eq!(fs::read(&out).unwrap(), updated);

        // Reject oversized and non-object JSON.
        let too_big = vec![b' '; MAX_CNI_CONFIG_BYTES + 1];
        assert!(matches!(
            write_cni_conflist(dir.path(), "10-big.conf", &too_big),
            Err(CniError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            write_cni_conflist(dir.path(), "10-arr.conf", b"[1,2,3]"),
            Err(CniError::InvalidJson(_))
        ));
        assert!(matches!(
            write_cni_conflist(dir.path(), "10-bad.conf", b"{bad"),
            Err(CniError::InvalidJson(_))
        ));
    }
}
