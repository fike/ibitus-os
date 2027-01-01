// SPDX-License-Identifier: Apache-2.0
//! Cgroup v2 manager enforcing the Linux No Internal Process Constraint (`init.scope` leaf).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use thiserror::Error;

const CONTROLLERS: &str = "+cpu +memory +io +pids";

/// Errors returned while configuring cgroup v2 hierarchies.
#[derive(Debug, Error)]
pub enum CgroupError {
    /// Filesystem I/O failure against the cgroup v2 hierarchy.
    #[error("cgroup v2 I/O error at {path}: {source}")]
    Io {
        /// Target cgroup control file or directory.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Attempted to enable root `cgroup.subtree_control` while PID 1 was still in root `cgroup.procs`.
    #[error("cannot enable root subtree_control before moving PID {pid} into '{leaf}'")]
    RootProcessConstraint {
        /// Process identifier still sitting in the root cgroup.
        pid: u32,
        /// Expected leaf cgroup name (e.g. `init.scope`).
        leaf: String,
    },
    /// Invalid Cotis directory name (empty or path traversal attempt).
    #[error("invalid cgroup cotis name '{0}'")]
    InvalidName(String),
}

/// Manages cgroup v2 hierarchy provisioning under an arbitrary root (allowing tempdir testing).
#[derive(Debug, Clone)]
pub struct CgroupV2Manager {
    root: PathBuf,
    proc_root: Option<PathBuf>,
}

impl CgroupV2Manager {
    /// Creates a cgroup v2 manager rooted at `root` (normally `/sys/fs/cgroup`).
    ///
    /// When `root` is `/sys/fs/cgroup`, kernel threads reported under `/proc/<pid>/status`
    /// (`Kthread:\t1`) are exempted from root-cgroup stray-process checks.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let proc_root = (root == Path::new("/sys/fs/cgroup")).then(|| PathBuf::from("/proc"));
        Self { root, proc_root }
    }

    /// Creates a cgroup v2 manager with an explicit procfs root (used to test kernel-thread exemption).
    #[must_use]
    pub fn with_proc_root(root: impl Into<PathBuf>, proc_root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            proc_root: Some(proc_root.into()),
        }
    }

    /// Returns the cgroup v2 root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configured procfs root used to identify kernel threads, if any.
    #[must_use]
    pub fn proc_root(&self) -> Option<&Path> {
        self.proc_root.as_deref()
    }

    /// Enforces ADR-0003: moves `pid` into `<root>/<leaf_name>/cgroup.procs` first, then enables
    /// `+cpu +memory +io +pids` in `<root>/cgroup.subtree_control` and `<root>/system/cgroup.subtree_control`.
    pub fn init_root_leaf(&self, leaf_name: &str, pid: u32) -> Result<(), CgroupError> {
        validate_segment(leaf_name)?;

        let leaf_dir = self.root.join(leaf_name);
        create_dir(&leaf_dir)?;

        let leaf_procs = leaf_dir.join("cgroup.procs");
        write_file(&leaf_procs, format!("{pid}\n"))?;

        // Check if root `cgroup.procs` still lists `pid` or stray userspace processes before delegating.
        let root_procs = self.root.join("cgroup.procs");
        if root_procs.exists() {
            let contents = fs::read_to_string(&root_procs).map_err(|source| CgroupError::Io {
                path: root_procs.clone(),
                source,
            })?;
            let pid_str = pid.to_string();
            let remaining: Vec<&str> = contents
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && *line != pid_str)
                .collect();
            // Clear migrated PID from simulated root file only in non-live test roots.
            if self.root != Path::new("/sys/fs/cgroup")
                && contents.lines().any(|line| line.trim() == pid_str)
            {
                let updated = if remaining.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", remaining.join("\n"))
                };
                write_file(&root_procs, updated)?;
            }
            let stray_userspace = remaining.into_iter().any(|other_pid| {
                self.proc_root
                    .as_deref()
                    .is_none_or(|proc_dir| is_stray_userspace_pid(proc_dir, other_pid))
            });
            if stray_userspace {
                return Err(CgroupError::RootProcessConstraint {
                    pid,
                    leaf: leaf_name.to_owned(),
                });
            }
        }

        let root_subtree = self.root.join("cgroup.subtree_control");
        write_file(&root_subtree, format!("{CONTROLLERS}\n"))?;

        let system_dir = self.root.join("system");
        create_dir(&system_dir)?;
        write_file(
            &system_dir.join("cgroup.subtree_control"),
            format!("{CONTROLLERS}\n"),
        )?;

        Ok(())
    }

    /// Initializes `<root>/workloads` and delegates resource controllers for Workload Cotes (`ocad`).
    pub fn init_workloads_root(&self) -> Result<(), CgroupError> {
        let workloads_dir = self.root.join("workloads");
        create_dir(&workloads_dir)?;
        write_file(
            &workloads_dir.join("cgroup.subtree_control"),
            format!("{CONTROLLERS}\n"),
        )?;
        Ok(())
    }

    /// Provisions `<root>/workloads/ocad` (for `ocad` SR-10 delegation) or `<root>/system/<name>`
    /// with hard `memory.max` and `pids.max` caps.
    pub fn provision_cotis(
        &self,
        name: &str,
        memory_max_bytes: u64,
        pids_max: u32,
    ) -> Result<PathBuf, CgroupError> {
        let cotis_dir = cotis_cgroup_dir(&self.root, name)?;
        create_dir(&cotis_dir)?;

        write_file(
            &cotis_dir.join("memory.max"),
            format!("{memory_max_bytes}\n"),
        )?;
        write_file(&cotis_dir.join("pids.max"), format!("{pids_max}\n"))?;

        Ok(cotis_dir)
    }

    /// Attaches a running child PID into the Cotis `cgroup.procs`.
    pub fn attach_pid(&self, name: &str, pid: u32) -> Result<(), CgroupError> {
        let procs = cotis_cgroup_procs_path(&self.root, name)?;
        write_file(&procs, format!("{pid}\n"))
    }

    /// Returns the path to the Cotis `cgroup.procs` (`workloads/ocad` for `ocad`, `system/<name>` otherwise).
    pub fn cotis_procs_path(&self, name: &str) -> Result<PathBuf, CgroupError> {
        cotis_cgroup_procs_path(&self.root, name)
    }

    /// Atomically terminates all processes in the Cotis cgroup via `cgroup.kill`.
    pub fn kill_cotis(&self, name: &str) -> Result<(), CgroupError> {
        let kill_file = cotis_cgroup_dir(&self.root, name)?.join("cgroup.kill");
        write_file(&kill_file, "1\n")
    }

    /// Returns `true` when the Cotis `cgroup.events` reports `populated 1`.
    /// Returns `Ok(false)` when `cgroup.events` is absent (e.g. tempdir unit tests).
    pub fn is_cotis_populated(&self, name: &str) -> Result<bool, CgroupError> {
        let events_file = cotis_cgroup_dir(&self.root, name)?.join("cgroup.events");
        match fs::read_to_string(&events_file) {
            Ok(contents) => Ok(contents.lines().any(|line| line.trim() == "populated 1")),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(source) => Err(CgroupError::Io {
                path: events_file,
                source,
            }),
        }
    }
}

/// Resolves the cgroup v2 directory for a System Cotis: `ocad` lives in `<root>/workloads/ocad`
/// so its delegated common ancestor with workload children is `/workloads` (`SR-10`).
pub fn cotis_cgroup_dir(cgroup_root: &Path, name: &str) -> Result<PathBuf, CgroupError> {
    validate_segment(name)?;
    if name == "ocad" {
        Ok(cgroup_root.join("workloads").join("ocad"))
    } else {
        Ok(cgroup_root.join("system").join(name))
    }
}

/// Resolves the `cgroup.procs` path for a System Cotis (`workloads/ocad/cgroup.procs` for `ocad`).
pub fn cotis_cgroup_procs_path(cgroup_root: &Path, name: &str) -> Result<PathBuf, CgroupError> {
    Ok(cotis_cgroup_dir(cgroup_root, name)?.join("cgroup.procs"))
}

/// Returns `true` when `<proc_root>/<pid>/status` reports `Kthread: 1` (Linux kernel thread).
#[must_use]
pub fn is_kernel_thread(proc_root: &Path, pid: &str) -> bool {
    let Ok(status) = fs::read_to_string(proc_root.join(pid).join("status")) else {
        return false;
    };
    status.lines().any(|line| {
        line.strip_prefix("Kthread:")
            .is_some_and(|val| val.trim() == "1")
    })
}

/// Returns `true` when `pid` under `proc_root` is an active userspace process (exempting kernel
/// threads and processes that vanished with `ENOENT` between reading `cgroup.procs` and `status`).
#[must_use]
pub fn is_stray_userspace_pid(proc_root: &Path, pid: &str) -> bool {
    let status = match fs::read_to_string(proc_root.join(pid).join("status")) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    !status.lines().any(|line| {
        line.strip_prefix("Kthread:")
            .is_some_and(|val| val.trim() == "1")
    })
}

fn validate_segment(segment: &str) -> Result<(), CgroupError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
    {
        return Err(CgroupError::InvalidName(segment.to_owned()));
    }
    Ok(())
}

fn create_dir(path: &Path) -> Result<(), CgroupError> {
    fs::create_dir_all(path).map_err(|source| CgroupError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_file(path: &Path, content: impl AsRef<[u8]>) -> Result<(), CgroupError> {
    fs::write(path, content).map_err(|source| CgroupError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn init_root_leaf_migrates_pid_before_enabling_subtree_control() {
        let dir = tempdir().unwrap();
        // Simulate kernel root cgroup.procs initially holding PID 1.
        fs::write(dir.path().join("cgroup.procs"), "1\n").unwrap();

        let mgr = CgroupV2Manager::new(dir.path());
        mgr.init_root_leaf("init.scope", 1)
            .expect("leaf init succeeds cleanly");

        assert_eq!(
            fs::read_to_string(dir.path().join("init.scope/cgroup.procs")).unwrap(),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("cgroup.procs")).unwrap(),
            ""
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +io +pids\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("system/cgroup.subtree_control")).unwrap(),
            "+cpu +memory +io +pids\n"
        );
    }

    #[test]
    fn provisions_attaches_and_kills_system_cotis() {
        let dir = tempdir().unwrap();
        let mgr = CgroupV2Manager::new(dir.path());
        mgr.init_root_leaf("init.scope", 1).unwrap();
        mgr.init_workloads_root().unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("workloads/cgroup.subtree_control")).unwrap(),
            "+cpu +memory +io +pids\n"
        );

        let cotis_dir = mgr
            .provision_cotis("oquenad", 134_217_728, 128)
            .expect("provisions cgroup");
        assert_eq!(
            fs::read_to_string(cotis_dir.join("memory.max")).unwrap(),
            "134217728\n"
        );
        assert_eq!(
            fs::read_to_string(cotis_dir.join("pids.max")).unwrap(),
            "128\n"
        );

        mgr.attach_pid("oquenad", 4242).unwrap();
        assert_eq!(
            fs::read_to_string(cotis_dir.join("cgroup.procs")).unwrap(),
            "4242\n"
        );

        mgr.kill_cotis("oquenad").unwrap();
        assert_eq!(
            fs::read_to_string(cotis_dir.join("cgroup.kill")).unwrap(),
            "1\n"
        );

        // SR-10: ocad lives under workloads/ocad rather than system/ocad.
        let ocad_dir = mgr.provision_cotis("ocad", 67_108_864, 64).unwrap();
        assert_eq!(ocad_dir, dir.path().join("workloads/ocad"));
        mgr.attach_pid("ocad", 5150).unwrap();
        assert_eq!(
            fs::read_to_string(ocad_dir.join("cgroup.procs")).unwrap(),
            "5150\n"
        );
        assert_eq!(
            mgr.cotis_procs_path("ocad").unwrap(),
            dir.path().join("workloads/ocad/cgroup.procs")
        );
        mgr.kill_cotis("ocad").unwrap();
        assert_eq!(
            fs::read_to_string(ocad_dir.join("cgroup.kill")).unwrap(),
            "1\n"
        );
    }

    #[test]
    fn rejects_path_traversal_and_stray_root_processes() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("cgroup.procs"), "1\n99\n").unwrap();
        let mgr = CgroupV2Manager::new(dir.path());
        assert_eq!(mgr.proc_root(), None);
        assert_eq!(
            CgroupV2Manager::new("/sys/fs/cgroup").proc_root(),
            Some(Path::new("/proc"))
        );
        assert!(matches!(
            mgr.init_root_leaf("init.scope", 1),
            Err(CgroupError::RootProcessConstraint { pid: 1, .. })
        ));
        for bad_name in ["", ".", "..", "a/b", "a\\b", "../escape"] {
            assert!(matches!(
                mgr.provision_cotis(bad_name, 1024, 4),
                Err(CgroupError::InvalidName(_))
            ));
        }
    }

    #[test]
    fn exempts_kernel_threads_in_root_cgroup_while_rejecting_userspace_strays() {
        let dir = tempdir().unwrap();
        let cg_dir = dir.path().join("cgroup");
        let proc_dir = dir.path().join("proc");
        fs::create_dir_all(&cg_dir).unwrap();
        fs::create_dir_all(proc_dir.join("2")).unwrap();
        fs::create_dir_all(proc_dir.join("42")).unwrap();

        fs::write(
            proc_dir.join("2/status"),
            "Name:\tkthreadd\nPid:\t2\nKthread:\t1\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("42/status"),
            "Name:\tstray\nPid:\t42\nKthread:\t0\n",
        )
        .unwrap();

        assert!(is_kernel_thread(&proc_dir, "2"));
        assert!(!is_kernel_thread(&proc_dir, "42"));
        assert!(!is_kernel_thread(&proc_dir, "999"));
        assert!(!is_stray_userspace_pid(&proc_dir, "2"));
        assert!(is_stray_userspace_pid(&proc_dir, "42"));
        assert!(!is_stray_userspace_pid(&proc_dir, "999"));

        let mgr = CgroupV2Manager::with_proc_root(&cg_dir, &proc_dir);
        assert_eq!(mgr.proc_root(), Some(proc_dir.as_path()));
        assert_eq!(
            mgr.cotis_procs_path("oquenad").unwrap(),
            cg_dir.join("system/oquenad/cgroup.procs")
        );
        assert!(mgr.cotis_procs_path("../escape").is_err());

        // Only PID 1 + kernel thread PID 2 + vanished PID 999 -> succeeds after migrating PID 1.
        fs::write(cg_dir.join("cgroup.procs"), "1\n2\n999\n").unwrap();
        mgr.init_root_leaf("init.scope", 1)
            .expect("kernel threads and vanished PIDs in root cgroup are exempt");

        // Adding userspace stray PID 42 -> refused with RootProcessConstraint.
        fs::write(cg_dir.join("cgroup.procs"), "2\n42\n").unwrap();
        assert!(matches!(
            mgr.init_root_leaf("init.scope", 1),
            Err(CgroupError::RootProcessConstraint { pid: 1, .. })
        ));

        // Check cgroup.events populated parsing.
        let events_dir = cg_dir.join("system/oquenad");
        fs::create_dir_all(&events_dir).unwrap();
        assert!(!mgr.is_cotis_populated("oquenad").unwrap());
        fs::write(events_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert!(mgr.is_cotis_populated("oquenad").unwrap());
        fs::write(events_dir.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert!(!mgr.is_cotis_populated("oquenad").unwrap());
        assert!(mgr.is_cotis_populated("../bad").is_err());
    }
}
