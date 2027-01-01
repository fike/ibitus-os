// SPDX-License-Identifier: Apache-2.0
//! Managed CNI and kubelet runtime mount provisioning for immutable EROFS rootfs (`#21`).

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::mount::{MountFlags, MountPropagationFlags, mount_bind, mount_change, mount_remount};

use crate::bootstrap::BootError;

/// Summary of CNI and kubelet runtime paths provisioned during PID 1 early boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CniKubeletMountReport {
    /// Path created for CNI network namespaces (`/run/netns`).
    pub netns_dir: PathBuf,
    /// Path backing `/var/lib/kubelet/pods`.
    pub kubelet_pods_backing: PathBuf,
    /// Path backing `/opt/cni/bin`.
    pub cni_bin_backing: PathBuf,
    /// Path backing `/etc/cni/net.d`.
    pub cni_net_d_backing: PathBuf,
    /// `true` when `<run_root>/netns` was promoted to an `rshared` bind mountpoint.
    pub netns_rshared: bool,
    /// `true` when `kubelet_pods_backing` was promoted to an `rshared` bind mountpoint.
    pub kubelet_pods_rshared: bool,
    /// `true` when `<root_prefix>/var/lib/kubelet/pods` existed and was bind-mounted `rshared`.
    pub kubelet_pods_bound: bool,
    /// `true` when `<root_prefix>/opt/cni/bin` existed and was bind-mounted `ro,nosuid,nodev`.
    pub cni_bin_bound_ro: bool,
    /// `true` when `<root_prefix>/etc/cni/net.d` existed and was bind-mounted `nosuid,nodev,noexec`.
    pub cni_net_d_bound: bool,
}

trait RuntimeMountOps {
    fn bind_mount(&mut self, src: &Path, dst: &Path) -> Result<(), String>;
    fn remount_bind(&mut self, target: &Path, flags: MountFlags) -> Result<(), String>;
    fn set_rshared(&mut self, target: &Path) -> Result<(), String>;
}

struct RustixRuntimeMountOps;

impl RuntimeMountOps for RustixRuntimeMountOps {
    fn bind_mount(&mut self, src: &Path, dst: &Path) -> Result<(), String> {
        mount_bind(src, dst).map_err(|err| err.to_string())
    }

    fn remount_bind(&mut self, target: &Path, flags: MountFlags) -> Result<(), String> {
        // Linux requires MS_BIND | MS_REMOUNT to change per-mount flags without altering the superblock.
        mount_remount(target, MountFlags::BIND | flags, "").map_err(|err| err.to_string())
    }

    fn set_rshared(&mut self, target: &Path) -> Result<(), String> {
        mount_change(
            target,
            MountPropagationFlags::SHARED | MountPropagationFlags::REC,
        )
        .map_err(|err| err.to_string())
    }
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<(), BootError> {
    fs::create_dir_all(path).map_err(|source| BootError::DirIo {
        path: path.to_path_buf(),
        source,
    })?;
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|source| BootError::DirIo {
        path: path.to_path_buf(),
        source,
    })
}

fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

fn promote_self_bind(
    ops: &mut dyn RuntimeMountOps,
    target: &Path,
    flags: MountFlags,
    make_rshared: bool,
) -> Result<(), BootError> {
    ops.bind_mount(target, target)
        .map_err(|message| BootError::Mount {
            target: target.display().to_string(),
            fstype: "bind".to_owned(),
            message,
        })?;
    ops.remount_bind(target, flags)
        .map_err(|message| BootError::Mount {
            target: target.display().to_string(),
            fstype: "bind".to_owned(),
            message,
        })?;
    if make_rshared {
        ops.set_rshared(target)
            .map_err(|message| BootError::Mount {
                target: target.display().to_string(),
                fstype: "bind".to_owned(),
                message,
            })?;
    }
    Ok(())
}

fn bind_stub_if_present(
    ops: &mut dyn RuntimeMountOps,
    backing: &Path,
    stub: &Path,
    flags: MountFlags,
    make_rshared: bool,
) -> Result<bool, BootError> {
    if !is_real_directory(stub) {
        return Ok(false);
    }
    ops.bind_mount(backing, stub)
        .map_err(|message| BootError::Mount {
            target: stub.display().to_string(),
            fstype: "bind".to_owned(),
            message,
        })?;
    ops.remount_bind(stub, flags)
        .map_err(|message| BootError::Mount {
            target: stub.display().to_string(),
            fstype: "bind".to_owned(),
            message,
        })?;
    if make_rshared {
        ops.set_rshared(stub).map_err(|message| BootError::Mount {
            target: stub.display().to_string(),
            fstype: "bind".to_owned(),
            message,
        })?;
    }
    Ok(true)
}

fn provision_cni_kubelet_runtime_mounts_with_ops(
    run_root: &Path,
    state_root: &Path,
    root_prefix: &Path,
    ops: &mut dyn RuntimeMountOps,
) -> Result<CniKubeletMountReport, BootError> {
    let netns_dir = run_root.join("netns");
    ensure_dir_mode(&netns_dir, 0o0755)?;

    let run_cni_bin = run_root.join("ibitus/cni/bin");
    let run_cni_net_d = run_root.join("ibitus/cni/net.d");
    ensure_dir_mode(&run_cni_bin, 0o0755)?;
    ensure_dir_mode(&run_cni_net_d, 0o0750)?;

    let (kubelet_pods_backing, cni_bin_backing, cni_net_d_backing) = if state_root.exists() {
        let pods = state_root.join("kubelet/pods");
        let bin = state_root.join("cni/bin");
        let net_d = state_root.join("cni/net.d");
        ensure_dir_mode(&pods, 0o0750)?;
        ensure_dir_mode(&bin, 0o0755)?;
        ensure_dir_mode(&net_d, 0o0750)?;
        (pods, bin, net_d)
    } else {
        let pods = run_root.join("ibitus/kubelet/pods");
        ensure_dir_mode(&pods, 0o0750)?;
        (pods, run_cni_bin, run_cni_net_d)
    };

    promote_self_bind(
        ops,
        &netns_dir,
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        true,
    )?;
    promote_self_bind(
        ops,
        &kubelet_pods_backing,
        MountFlags::NOSUID | MountFlags::NODEV,
        true,
    )?;

    let kubelet_stub = root_prefix.join("var/lib/kubelet/pods");
    let cni_bin_stub = root_prefix.join("opt/cni/bin");
    let cni_net_d_stub = root_prefix.join("etc/cni/net.d");

    let kubelet_pods_bound = bind_stub_if_present(
        ops,
        &kubelet_pods_backing,
        &kubelet_stub,
        MountFlags::NOSUID | MountFlags::NODEV,
        true,
    )?;
    let cni_bin_bound_ro = bind_stub_if_present(
        ops,
        &cni_bin_backing,
        &cni_bin_stub,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        false,
    )?;
    let cni_net_d_bound = bind_stub_if_present(
        ops,
        &cni_net_d_backing,
        &cni_net_d_stub,
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        false,
    )?;

    Ok(CniKubeletMountReport {
        netns_dir,
        kubelet_pods_backing,
        cni_bin_backing,
        cni_net_d_backing,
        netns_rshared: true,
        kubelet_pods_rshared: true,
        kubelet_pods_bound,
        cni_bin_bound_ro,
        cni_net_d_bound,
    })
}

/// Provisions `/run/netns` (`rshared`), `/run/ibitus/cni/{bin,net.d}`, and persistent or
/// ephemeral kubelet/CNI backing directories, conditionally bind-mounting immutable rootfs stubs
/// under `root_prefix` when those stub directories exist (and are not symlinks).
pub fn provision_cni_kubelet_runtime_mounts(
    run_root: &Path,
    state_root: &Path,
    root_prefix: &Path,
) -> Result<CniKubeletMountReport, BootError> {
    let mut ops = RustixRuntimeMountOps;
    provision_cni_kubelet_runtime_mounts_with_ops(run_root, state_root, root_prefix, &mut ops)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[derive(Default)]
    struct MockRuntimeMountOps {
        binds: Vec<(PathBuf, PathBuf)>,
        remounts: Vec<(PathBuf, MountFlags)>,
        rshared: Vec<PathBuf>,
    }

    impl RuntimeMountOps for MockRuntimeMountOps {
        fn bind_mount(&mut self, src: &Path, dst: &Path) -> Result<(), String> {
            self.binds.push((src.to_path_buf(), dst.to_path_buf()));
            Ok(())
        }

        fn remount_bind(&mut self, target: &Path, flags: MountFlags) -> Result<(), String> {
            self.remounts.push((target.to_path_buf(), flags));
            Ok(())
        }

        fn set_rshared(&mut self, target: &Path) -> Result<(), String> {
            self.rshared.push(target.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn provisions_persistent_backing_and_binds_real_rootfs_stubs_with_hardened_flags() {
        let dir = tempdir().unwrap();
        let run_root = dir.path().join("run");
        let state_root = dir.path().join("state");
        let root_prefix = dir.path().join("rootfs");
        fs::create_dir_all(&run_root).unwrap();
        fs::create_dir_all(&state_root).unwrap();
        fs::create_dir_all(root_prefix.join("var/lib/kubelet/pods")).unwrap();
        fs::create_dir_all(root_prefix.join("opt/cni/bin")).unwrap();
        fs::create_dir_all(root_prefix.join("etc/cni/net.d")).unwrap();

        let mut ops = MockRuntimeMountOps::default();
        let report = provision_cni_kubelet_runtime_mounts_with_ops(
            &run_root,
            &state_root,
            &root_prefix,
            &mut ops,
        )
        .unwrap();

        assert!(report.netns_rshared);
        assert!(report.kubelet_pods_rshared);
        assert!(report.kubelet_pods_bound);
        assert!(report.cni_bin_bound_ro);
        assert!(report.cni_net_d_bound);
        assert_eq!(report.kubelet_pods_backing, state_root.join("kubelet/pods"));
        assert_eq!(report.cni_bin_backing, state_root.join("cni/bin"));
        assert_eq!(report.cni_net_d_backing, state_root.join("cni/net.d"));

        let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_of(&run_root.join("netns")), 0o755);
        assert_eq!(mode_of(&run_root.join("ibitus/cni/bin")), 0o755);
        assert_eq!(mode_of(&run_root.join("ibitus/cni/net.d")), 0o750);
        assert_eq!(mode_of(&state_root.join("kubelet/pods")), 0o750);
        assert_eq!(mode_of(&state_root.join("cni/bin")), 0o755);
        assert_eq!(mode_of(&state_root.join("cni/net.d")), 0o750);

        assert!(ops.remounts.contains(&(
            run_root.join("netns"),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
        )));
        assert!(ops.remounts.contains(&(
            state_root.join("kubelet/pods"),
            MountFlags::NOSUID | MountFlags::NODEV
        )));
        assert!(ops.remounts.contains(&(
            root_prefix.join("var/lib/kubelet/pods"),
            MountFlags::NOSUID | MountFlags::NODEV
        )));
        assert!(ops.remounts.contains(&(
            root_prefix.join("opt/cni/bin"),
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV
        )));
        assert!(ops.remounts.contains(&(
            root_prefix.join("etc/cni/net.d"),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
        )));
        assert_eq!(
            ops.rshared,
            vec![
                run_root.join("netns"),
                state_root.join("kubelet/pods"),
                root_prefix.join("var/lib/kubelet/pods"),
            ]
        );
    }

    #[test]
    fn uses_stateless_fallback_and_skips_absent_or_symlink_stubs() {
        let dir = tempdir().unwrap();
        let run_root = dir.path().join("run");
        let missing_state = dir.path().join("no-state");
        let root_prefix = dir.path().join("rootfs");
        let evil_target = dir.path().join("evil");
        fs::create_dir_all(&run_root).unwrap();
        fs::create_dir_all(&evil_target).unwrap();
        fs::create_dir_all(root_prefix.join("opt/cni")).unwrap();
        std::os::unix::fs::symlink(&evil_target, root_prefix.join("opt/cni/bin")).unwrap();

        let mut ops = MockRuntimeMountOps::default();
        let report = provision_cni_kubelet_runtime_mounts_with_ops(
            &run_root,
            &missing_state,
            &root_prefix,
            &mut ops,
        )
        .unwrap();

        assert!(report.netns_rshared);
        assert!(report.kubelet_pods_rshared);
        assert!(!report.kubelet_pods_bound);
        assert!(!report.cni_bin_bound_ro);
        assert!(!report.cni_net_d_bound);
        assert_eq!(
            report.kubelet_pods_backing,
            run_root.join("ibitus/kubelet/pods")
        );
        assert_eq!(report.cni_bin_backing, run_root.join("ibitus/cni/bin"));
        assert_eq!(report.cni_net_d_backing, run_root.join("ibitus/cni/net.d"));
        assert_eq!(ops.binds.len(), 2);
    }
}
