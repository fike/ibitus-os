// SPDX-License-Identifier: Apache-2.0
//! Live `/proc` process table and cgroup v2 resource metrics readers (`maiand`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use quatiara::v0::{GetCgroupStatsResponse, ProcessSummary};
use rustix::fs::{Mode, OFlags, open};
use thiserror::Error;

const MAX_PROC_READ_BYTES: u64 = 64 * 1024;

/// Errors raised while inspecting procfs or cgroup v2 trees.
#[derive(Debug, Error)]
pub enum InspectIoError {
    /// Invalid or path-traversal Cotis filter identifier.
    #[error("invalid cotis_id '{0}'")]
    InvalidCotisId(String),
    /// Unsafe relative path or symlink escape rejected during canonical containment check.
    #[error("unsafe relative path '{0}'")]
    UnsafePath(String),
    /// Requested cgroup directory does not exist.
    #[error("cgroup for cotis '{0}' not found")]
    CgroupNotFound(String),
    /// Filesystem I/O error.
    #[error("inspection I/O error: {0}")]
    Io(String),
}

/// Enumerates processes under `proc_root` (`/proc`), optionally filtering by `cotis_id`.
pub fn list_processes(
    proc_root: &Path,
    cotis_filter: &str,
) -> Result<Vec<ProcessSummary>, InspectIoError> {
    if !cotis_filter.is_empty() && !is_valid_segment(cotis_filter) {
        return Err(InspectIoError::InvalidCotisId(cotis_filter.to_owned()));
    }

    let entries = fs::read_dir(proc_root).map_err(|e| InspectIoError::Io(e.to_string()))?;
    let mut rows = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(status) = read_bounded_to_string(&proc_dir.join("status")) else {
            continue;
        };
        let cgroup_raw = read_bounded_to_string(&proc_dir.join("cgroup")).unwrap_or_default();
        let cotis_id = parse_cotis_from_cgroup(&cgroup_raw);
        if !cotis_filter.is_empty() && cotis_id != cotis_filter {
            continue;
        }
        let open_fds = fs::read_dir(proc_dir.join("fd"))
            .map(|it| u32::try_from(it.count()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let (comm, ppid, rss_bytes) = parse_proc_status_fields(&status);
        rows.push(ProcessSummary {
            pid,
            ppid,
            cotis_id,
            comm,
            rss_bytes,
            open_fds,
        });
    }
    rows.sort_by_key(|r| r.pid);
    Ok(rows)
}

/// Reads memory, CPU, PID, and OOM kill statistics for `cotis_id` from `cgroup_root`.
pub fn read_cgroup_stats(
    cgroup_root: &Path,
    cotis_id: &str,
) -> Result<GetCgroupStatsResponse, InspectIoError> {
    if !is_valid_segment(cotis_id) {
        return Err(InspectIoError::InvalidCotisId(cotis_id.to_owned()));
    }

    let candidates: [&[&str]; 3] = [&["workloads", cotis_id], &["system", cotis_id], &[cotis_id]];
    let mut found = None;
    for segs in candidates {
        if let Some(dir) = resolve_confined_cgroup_dir(cgroup_root, segs)? {
            found = Some(dir);
            break;
        }
    }
    let Some(dir) = found else {
        return Err(InspectIoError::CgroupNotFound(cotis_id.to_owned()));
    };

    let memory_current_bytes = read_u64_file(&dir.join("memory.current")).unwrap_or(0);
    let memory_max_bytes = match read_bounded_to_string(&dir.join("memory.max")) {
        Ok(raw) if raw.trim() == "max" => u64::MAX,
        Ok(raw) => raw.trim().parse::<u64>().unwrap_or(0),
        Err(_) => 0,
    };
    let pids_current =
        u32::try_from(read_u64_file(&dir.join("pids.current")).unwrap_or(0)).unwrap_or(u32::MAX);
    let cpu_usage_micros = read_bounded_to_string(&dir.join("cpu.stat"))
        .ok()
        .and_then(|s| parse_kv_u64(&s, "usage_usec"))
        .unwrap_or(0);
    let oom_kills = read_bounded_to_string(&dir.join("memory.events"))
        .ok()
        .and_then(|s| parse_kv_u64(&s, "oom_kill"))
        .unwrap_or(0);

    Ok(GetCgroupStatsResponse {
        cotis_id: cotis_id.to_owned(),
        memory_current_bytes,
        memory_max_bytes,
        cpu_usage_micros,
        pids_current,
        oom_kills,
    })
}

/// Resolves which `Cotis` owns a process from `/proc/<pid>/cgroup` content, including nested
/// systemd slices such as `/ibitus.slice/workloads/<id>` and `/ibitus.slice/system/<id>`.
#[must_use]
pub fn parse_cotis_from_cgroup(cgroup_content: &str) -> String {
    for line in cgroup_content.lines() {
        let Some((_, path)) = line.rsplit_once(':') else {
            continue;
        };
        let segs: Vec<&str> = path.trim().split('/').filter(|s| !s.is_empty()).collect();
        for pair in segs.windows(2) {
            if matches!(pair[0], "system" | "workloads") && is_valid_segment(pair[1]) {
                return pair[1].to_owned();
            }
        }
        if segs.last() == Some(&"init.scope") {
            return "ipisd".to_owned();
        }
    }
    "host".to_owned()
}

fn parse_proc_status_fields(status: &str) -> (String, u32, u64) {
    let mut comm = String::new();
    let mut ppid = 0u32;
    let mut rss_bytes = 0u64;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            comm = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("VmRSS:")
            && let Some(num) = v.split_whitespace().next()
        {
            rss_bytes = num.parse::<u64>().unwrap_or(0).saturating_mul(1024);
        }
    }
    (comm, ppid, rss_bytes)
}

fn parse_kv_u64(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            return parts.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

fn read_bounded_to_string(path: &Path) -> std::io::Result<String> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let file = File::from(fd);
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refused non-regular inspection file",
        ));
    }
    let mut raw = String::new();
    file.take(MAX_PROC_READ_BYTES).read_to_string(&mut raw)?;
    Ok(raw)
}

fn read_u64_file(path: &Path) -> Option<u64> {
    read_bounded_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn is_valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && s != "."
        && s != ".."
}

fn resolve_confined_cgroup_dir(
    cgroup_root: &Path,
    segments: &[&str],
) -> Result<Option<PathBuf>, InspectIoError> {
    let canon_root = match fs::canonicalize(cgroup_root) {
        Ok(root) => root,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(InspectIoError::Io(err.to_string())),
    };
    let mut cur = canon_root.clone();
    for seg in segments {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains('\0')
            || seg.contains('/')
            || seg.contains('\\')
        {
            return Err(InspectIoError::UnsafePath((*seg).to_owned()));
        }
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(InspectIoError::UnsafePath((*seg).to_owned()));
                }
                if !meta.file_type().is_dir() {
                    return Ok(None);
                }
                let canon = match fs::canonicalize(&cur) {
                    Ok(c) => c,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(err) => return Err(InspectIoError::Io(err.to_string())),
                };
                if !canon.starts_with(&canon_root) {
                    return Err(InspectIoError::UnsafePath((*seg).to_owned()));
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(InspectIoError::Io(err.to_string())),
        }
    }
    Ok(Some(cur))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn lists_processes_and_reads_cgroup_v2_stats() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let p1 = proc_dir.join("1");
        let p2 = proc_dir.join("42");
        fs::create_dir_all(p1.join("fd")).unwrap();
        fs::create_dir_all(p2.join("fd")).unwrap();
        fs::write(
            p1.join("status"),
            "Name:\tipisd\nPPid:\t0\nVmRSS:\t768 kB\n",
        )
        .unwrap();
        fs::write(p1.join("cgroup"), "0::/init.scope\n").unwrap();
        fs::write(
            p2.join("status"),
            "Name:\toquenad\nPPid:\t1\nVmRSS:\t4096 kB\n",
        )
        .unwrap();
        fs::write(p2.join("cgroup"), "0::/system/oquenad\n").unwrap();
        fs::write(p2.join("fd/0"), "").unwrap();

        let all = list_processes(&proc_dir, "").unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].cotis_id, "ipisd");
        assert_eq!(all[1].cotis_id, "oquenad");
        assert_eq!(all[1].open_fds, 1);
        assert_eq!(all[1].rss_bytes, 4096 * 1024);

        let filtered = list_processes(&proc_dir, "oquenad").unwrap();
        assert_eq!(filtered.len(), 1);
        assert!(list_processes(&proc_dir, "../bad").is_err());

        let cg_root = dir.path().join("cgroup");
        let oq_cg = cg_root.join("system/oquenad");
        fs::create_dir_all(&oq_cg).unwrap();
        fs::write(oq_cg.join("memory.current"), "1048576\n").unwrap();
        fs::write(oq_cg.join("memory.max"), "134217728\n").unwrap();
        fs::write(oq_cg.join("pids.current"), "4\n").unwrap();
        fs::write(oq_cg.join("cpu.stat"), "usage_usec 5500\n").unwrap();
        fs::write(oq_cg.join("memory.events"), "low 0\noom_kill 2\n").unwrap();

        let stats = read_cgroup_stats(&cg_root, "oquenad").unwrap();
        assert_eq!(stats.memory_current_bytes, 1_048_576);
        assert_eq!(stats.memory_max_bytes, 134_217_728);
        assert_eq!(stats.pids_current, 4);
        assert_eq!(stats.cpu_usage_micros, 5500);
        assert_eq!(stats.oom_kills, 2);

        assert!(matches!(
            read_cgroup_stats(&cg_root, "missing"),
            Err(InspectIoError::CgroupNotFound(_))
        ));
        assert!(matches!(
            read_cgroup_stats(&cg_root, "."),
            Err(InspectIoError::InvalidCotisId(_))
        ));

        // Nested systemd slices resolve properly instead of falling back to "host".
        assert_eq!(
            parse_cotis_from_cgroup("0::/ibitus.slice/workloads/app-01\n"),
            "app-01"
        );
        assert_eq!(
            parse_cotis_from_cgroup("0::/ibitus.slice/system/oquenad/sub\n"),
            "oquenad"
        );
        assert_eq!(
            parse_cotis_from_cgroup("0::/ibitus.slice/init.scope\n"),
            "ipisd"
        );
        assert_eq!(parse_cotis_from_cgroup("0::/other/slice\n"), "host");

        // Symlink escape under cgroup_root and symlinked stat files are rejected.
        let outside_dir = dir.path().join("outside_cg");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_secret = dir.path().join("outside.txt");
        fs::write(&outside_secret, "999999\n").unwrap();
        fs::create_dir_all(cg_root.join("workloads")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, cg_root.join("workloads/escape")).unwrap();
        assert!(matches!(
            read_cgroup_stats(&cg_root, "escape"),
            Err(InspectIoError::UnsafePath(_))
        ));

        let sym_stat_cg = cg_root.join("workloads/symstat");
        fs::create_dir_all(&sym_stat_cg).unwrap();
        std::os::unix::fs::symlink(&outside_secret, sym_stat_cg.join("memory.current")).unwrap();
        let sym_stats = read_cgroup_stats(&cg_root, "symstat").unwrap();
        assert_eq!(sym_stats.memory_current_bytes, 0);
    }

    #[test]
    fn skips_inaccessible_sibling_cgroup_subtree() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        let workloads_dir = cg_root.join("workloads");
        let oq_cg = cg_root.join("system/oquenad");
        fs::create_dir_all(&workloads_dir).unwrap();
        fs::create_dir_all(&oq_cg).unwrap();
        fs::write(oq_cg.join("memory.current"), "2048\n").unwrap();

        if rustix::process::geteuid().as_raw() != 0 {
            fs::set_permissions(&workloads_dir, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let res = read_cgroup_stats(&cg_root, "oquenad");
        if rustix::process::geteuid().as_raw() != 0 {
            fs::set_permissions(&workloads_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stats = res.unwrap();
        assert_eq!(stats.memory_current_bytes, 2048);
    }
}
