// SPDX-License-Identifier: Apache-2.0
//! Hierarchical Nested Cotes via cgroup v2 delegated subtrees (`#30`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use ibitus_cotis_rt::dirfs::{open_dir_nofollow, openat_dir_nofollow, read_dir_names};
use quatiara::v0::{CotisSpec, CotisTier, ResourceLimits};
use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
use thiserror::Error;
use tonic::Status;
use tracing::warn;

use crate::policy::SYSTEM_COTIS_NAMES;
use crate::runtime::{ManagedWorkload, write_cgroup_control};

/// Maximum permitted nesting depth for hierarchical Cotes (1 = root sandbox, 4 = max leaf).
pub const MAX_NESTING_DEPTH: usize = 4;

/// Dedicated cgroup v2 leaf directory holding a parent sandbox's own process when delegating
/// child Cotes under the Linux cgroup v2 No Internal Process Constraint.
pub const SANDBOX_SCOPE_NAME: &str = "sandbox.scope";

const DELEGATED_CONTROLLERS_FULL: &[u8] = b"+cpu +memory +io +pids\n";
const DELEGATED_CONTROLLERS_CORE: &[u8] = b"+cpu +memory +pids\n";
const MAX_PROCS_FILE_BYTES: u64 = 64 * 1024;

/// Fail-closed validation errors for hierarchical Nested Cotes operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NestedCotisError {
    /// Referenced `parent_cotis_id` is not currently allocated.
    #[error("parent Cotis '{0}' is not allocated")]
    ParentNotFound(String),
    /// Referenced `parent_cotis_id` has an active lifecycle transition in progress.
    #[error("parent Cotis '{0}' has a lifecycle transition in progress")]
    ParentTransitioning(String),
    /// Proposed parent link would introduce a cycle in the Cotis hierarchy.
    #[error("nested Cotis hierarchy cycle detected involving '{0}'")]
    CycleDetected(String),
    /// Proposed nesting level exceeds [`MAX_NESTING_DEPTH`].
    #[error("nested Cotis depth exceeds maximum {max_depth}")]
    DepthExceeded {
        /// Maximum permitted hierarchy depth.
        max_depth: usize,
    },
    /// Child Cotis requested privileges or capabilities exceeding its parent sandbox ceiling.
    #[error("nested Cotis privilege escalation denied: {0}")]
    PrivilegeEscalation(String),
    /// Aggregate child resource quotas would exceed the parent sandbox ceiling.
    #[error("nested Cotis quota exceeded: {0}")]
    QuotaExceeded(String),
}

impl NestedCotisError {
    /// Converts this validation error into its canonical gRPC [`Status`] code.
    #[must_use]
    pub fn to_status(&self) -> Status {
        match self {
            Self::ParentNotFound(msg) => Status::not_found(msg.clone()),
            Self::ParentTransitioning(msg) => Status::failed_precondition(msg.clone()),
            Self::CycleDetected(_)
            | Self::DepthExceeded { .. }
            | Self::PrivilegeEscalation(_)
            | Self::QuotaExceeded(_) => Status::invalid_argument(self.to_string()),
        }
    }
}

/// Resolves the cgroup ancestor chain `[root_ancestor, ..., cotis_id]` using `parent_map`.
/// Stops cleanly on cycles or beyond [`MAX_NESTING_DEPTH`] hops.
#[must_use]
pub fn resolve_cgroup_chain(parent_map: &HashMap<String, String>, cotis_id: &str) -> Vec<String> {
    let mut chain = vec![cotis_id.to_owned()];
    let mut seen = HashSet::new();
    seen.insert(cotis_id.to_owned());
    let mut current = cotis_id;
    for _ in 0..MAX_NESTING_DEPTH {
        let Some(parent) = parent_map.get(current) else {
            break;
        };
        if parent.is_empty() || !seen.insert(parent.clone()) {
            break;
        }
        chain.push(parent.clone());
        current = parent;
    }
    chain.reverse();
    chain
}

/// Returns lexicographically sorted direct child IDs referencing `parent_id`.
#[must_use]
pub fn direct_children_in_map(
    workloads: &HashMap<String, ManagedWorkload>,
    parent_id: &str,
) -> Vec<String> {
    let mut out: Vec<String> = workloads
        .iter()
        .filter(|(id, w)| *id != parent_id && w.spec.parent_cotis_id == parent_id)
        .map(|(id, _)| id.clone())
        .collect();
    out.sort();
    out
}

/// Collects all descendants of `root_id` in deterministic post-order (deepest leaves before
/// their parents), excluding `root_id` itself and resisting cycles.
#[must_use]
pub fn descendants_post_order(
    workloads: &HashMap<String, ManagedWorkload>,
    root_id: &str,
) -> Vec<String> {
    fn walk(
        workloads: &HashMap<String, ManagedWorkload>,
        node_id: &str,
        visiting: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        if visiting.len() > MAX_NESTING_DEPTH + 1 {
            return;
        }
        for child in direct_children_in_map(workloads, node_id) {
            if visiting.insert(child.clone()) {
                walk(workloads, &child, visiting, out);
                out.push(child);
            }
        }
    }

    let mut visiting = HashSet::new();
    visiting.insert(root_id.to_owned());
    let mut out = Vec::new();
    walk(workloads, root_id, &mut visiting, &mut out);
    out
}

/// Validates persisted parent links to a fixed point, dropping any orphaned, cyclic, or
/// over-depth children from `workloads` and returning the clean `child -> parent` map.
pub fn build_parent_map_validated(
    workloads: &mut HashMap<String, ManagedWorkload>,
) -> HashMap<String, String> {
    loop {
        let mut to_drop = Vec::new();
        for (id, entry) in workloads.iter() {
            let parent = &entry.spec.parent_cotis_id;
            if parent.is_empty() {
                continue;
            }
            if parent == id || !workloads.contains_key(parent) {
                to_drop.push((id.clone(), format!("missing or self parent '{parent}'")));
                continue;
            }
            let mut seen = HashSet::new();
            seen.insert(id.as_str());
            let mut cur = parent.as_str();
            let mut depth = 1usize;
            while !cur.is_empty() {
                if !seen.insert(cur) {
                    to_drop.push((id.clone(), format!("cycle involving '{cur}'")));
                    break;
                }
                depth = depth.saturating_add(1);
                if depth > MAX_NESTING_DEPTH {
                    to_drop.push((id.clone(), format!("depth exceeds {MAX_NESTING_DEPTH}")));
                    break;
                }
                let Some(next_entry) = workloads.get(cur) else {
                    to_drop.push((id.clone(), format!("missing ancestor '{cur}'")));
                    break;
                };
                cur = next_entry.spec.parent_cotis_id.as_str();
            }
        }
        if to_drop.is_empty() {
            break;
        }
        for (id, reason) in to_drop {
            warn!(cotis_id = %id, reason = %reason, "dropping invalid persisted nested Cotis");
            workloads.remove(&id);
        }
    }

    workloads
        .iter()
        .filter(|(_, w)| !w.spec.parent_cotis_id.is_empty())
        .map(|(id, w)| (id.clone(), w.spec.parent_cotis_id.clone()))
        .collect()
}

fn cpu_budget_floor_micros(quota: u64, period: u64) -> u128 {
    if period == 0 {
        return 0;
    }
    (u128::from(quota).saturating_mul(1_000_000)) / u128::from(period)
}

fn cpu_usage_ceil_micros(quota: u64, period: u64) -> u128 {
    if period == 0 {
        return u128::MAX;
    }
    let p = u128::from(period);
    (u128::from(quota)
        .saturating_mul(1_000_000)
        .saturating_add(p.saturating_sub(1)))
        / p
}

fn check_children_fit_parent(
    parent_id: &str,
    parent_limits: &ResourceLimits,
    children: &[(&str, &ResourceLimits)],
) -> Result<(), NestedCotisError> {
    let mut mem_sum = 0u128;
    let mut pids_sum = 0u64;
    let mut cpu_sum = 0u128;
    let parent_cpu_capped =
        parent_limits.cpu_quota_micros > 0 && parent_limits.cpu_period_micros > 0;
    let parent_cpu_budget = cpu_budget_floor_micros(
        parent_limits.cpu_quota_micros,
        parent_limits.cpu_period_micros,
    );

    for (child_id, child_limits) in children {
        mem_sum = mem_sum.saturating_add(u128::from(child_limits.memory_max_bytes));
        pids_sum = pids_sum.saturating_add(u64::from(child_limits.pids_max));
        if parent_cpu_capped {
            if child_limits.cpu_quota_micros == 0 || child_limits.cpu_period_micros == 0 {
                return Err(NestedCotisError::QuotaExceeded(format!(
                    "child '{child_id}' must specify bounded cpu quota/period under CPU-capped parent '{parent_id}'"
                )));
            }
            cpu_sum = cpu_sum.saturating_add(cpu_usage_ceil_micros(
                child_limits.cpu_quota_micros,
                child_limits.cpu_period_micros,
            ));
        }
        if parent_limits.io_weight > 0 && child_limits.io_weight > parent_limits.io_weight {
            return Err(NestedCotisError::QuotaExceeded(format!(
                "child '{child_id}' io_weight {} exceeds parent '{parent_id}' io_weight {}",
                child_limits.io_weight, parent_limits.io_weight
            )));
        }
    }

    if mem_sum > u128::from(parent_limits.memory_max_bytes) {
        return Err(NestedCotisError::QuotaExceeded(format!(
            "aggregate child memory_max_bytes ({mem_sum}) exceeds parent '{parent_id}' ({})",
            parent_limits.memory_max_bytes
        )));
    }
    if pids_sum > u64::from(parent_limits.pids_max) {
        return Err(NestedCotisError::QuotaExceeded(format!(
            "aggregate child pids_max ({pids_sum}) exceeds parent '{parent_id}' ({})",
            parent_limits.pids_max
        )));
    }
    if parent_cpu_capped && cpu_sum > parent_cpu_budget {
        return Err(NestedCotisError::QuotaExceeded(format!(
            "aggregate child CPU micro-cores ({cpu_sum}) exceeds parent '{parent_id}' ({parent_cpu_budget})"
        )));
    }
    Ok(())
}

/// Validates a nested `AllocateCotis` request against parent existence, transitions, cycles,
/// depth ceiling, non-escalating privilege bounds, and aggregate cgroup v2 quota sums.
/// Returns the ancestor chain `[root_ancestor, ..., direct_parent]` (empty for top-level Cotes).
pub fn validate_nested_allocation(
    spec: &CotisSpec,
    workloads: &HashMap<String, ManagedWorkload>,
) -> Result<Vec<String>, NestedCotisError> {
    if spec.parent_cotis_id.is_empty() {
        return Ok(Vec::new());
    }
    let parent = workloads
        .get(&spec.parent_cotis_id)
        .ok_or_else(|| NestedCotisError::ParentNotFound(spec.parent_cotis_id.clone()))?;
    if parent.starting {
        return Err(NestedCotisError::ParentTransitioning(
            spec.parent_cotis_id.clone(),
        ));
    }

    let mut ancestors = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(spec.cotis_id.as_str());
    let mut cur = spec.parent_cotis_id.as_str();
    while !cur.is_empty() {
        if !seen.insert(cur) {
            return Err(NestedCotisError::CycleDetected(cur.to_owned()));
        }
        let Some(entry) = workloads.get(cur) else {
            return Err(NestedCotisError::ParentNotFound(cur.to_owned()));
        };
        ancestors.push(cur.to_owned());
        if ancestors.len().saturating_add(1) > MAX_NESTING_DEPTH {
            return Err(NestedCotisError::DepthExceeded {
                max_depth: MAX_NESTING_DEPTH,
            });
        }
        cur = entry.spec.parent_cotis_id.as_str();
    }
    ancestors.reverse();

    if parent.spec.tier != CotisTier::Oci as i32 || spec.tier != CotisTier::Oci as i32 {
        return Err(NestedCotisError::PrivilegeEscalation(
            "nested Cotes are supported strictly for Tier 1 OCI sandboxes".to_owned(),
        ));
    }
    if spec.trusted_workload && !parent.spec.trusted_workload {
        return Err(NestedCotisError::PrivilegeEscalation(
            "child cannot elevate trusted_workload above parent".to_owned(),
        ));
    }
    if spec.requires_io_uring && !parent.spec.requires_io_uring {
        return Err(NestedCotisError::PrivilegeEscalation(
            "child cannot enable requires_io_uring when parent disables it".to_owned(),
        ));
    }
    if let (Some(parent_spiffe), Some(child_spiffe)) = (
        parent.spec.workload_spiffe_id.as_ref(),
        spec.workload_spiffe_id.as_ref(),
    ) && child_spiffe.trust_domain != parent_spiffe.trust_domain
    {
        return Err(NestedCotisError::PrivilegeEscalation(format!(
            "child trust_domain '{}' does not match parent '{}'",
            child_spiffe.trust_domain, parent_spiffe.trust_domain
        )));
    }

    let parent_limits =
        parent.spec.limits.as_ref().ok_or_else(|| {
            NestedCotisError::QuotaExceeded("parent missing ResourceLimits".into())
        })?;
    let child_limits = spec
        .limits
        .as_ref()
        .ok_or_else(|| NestedCotisError::QuotaExceeded("child missing ResourceLimits".into()))?;

    let mut siblings: Vec<(&str, &ResourceLimits)> = Vec::new();
    for (id, w) in workloads {
        if id != &spec.cotis_id && w.spec.parent_cotis_id == spec.parent_cotis_id {
            let lim = w.spec.limits.as_ref().ok_or_else(|| {
                NestedCotisError::QuotaExceeded(format!("sibling '{id}' missing ResourceLimits"))
            })?;
            siblings.push((id.as_str(), lim));
        }
    }
    siblings.push((spec.cotis_id.as_str(), child_limits));
    check_children_fit_parent(&spec.parent_cotis_id, parent_limits, &siblings)?;
    Ok(ancestors)
}

/// Validates a `HotplugResources` update against both the target's parent quota ceiling
/// (including siblings) and the aggregate demand of its direct children.
pub fn validate_hotplug_hierarchy(
    cotis_id: &str,
    new_limits: &ResourceLimits,
    workloads: &HashMap<String, ManagedWorkload>,
) -> Result<(), NestedCotisError> {
    let Some(entry) = workloads.get(cotis_id) else {
        return Err(NestedCotisError::ParentNotFound(cotis_id.to_owned()));
    };

    if !entry.spec.parent_cotis_id.is_empty() {
        let parent_id = &entry.spec.parent_cotis_id;
        let parent = workloads
            .get(parent_id)
            .ok_or_else(|| NestedCotisError::ParentNotFound(parent_id.clone()))?;
        let parent_limits = parent.spec.limits.as_ref().ok_or_else(|| {
            NestedCotisError::QuotaExceeded(format!("parent '{parent_id}' missing ResourceLimits"))
        })?;
        let mut children: Vec<(&str, &ResourceLimits)> = Vec::new();
        for (id, w) in workloads {
            if id != cotis_id && w.spec.parent_cotis_id == *parent_id {
                let lim = w.spec.limits.as_ref().ok_or_else(|| {
                    NestedCotisError::QuotaExceeded(format!(
                        "sibling '{id}' missing ResourceLimits"
                    ))
                })?;
                children.push((id.as_str(), lim));
            }
        }
        children.push((cotis_id, new_limits));
        check_children_fit_parent(parent_id, parent_limits, &children)?;
    }

    let mut direct: Vec<(&str, &ResourceLimits)> = Vec::new();
    for (id, w) in workloads {
        if id != cotis_id && w.spec.parent_cotis_id == cotis_id {
            let lim = w.spec.limits.as_ref().ok_or_else(|| {
                NestedCotisError::QuotaExceeded(format!("child '{id}' missing ResourceLimits"))
            })?;
            direct.push((id.as_str(), lim));
        }
    }
    if !direct.is_empty() {
        check_children_fit_parent(cotis_id, new_limits, &direct)?;
    }
    Ok(())
}

fn read_regular_procs_pids(parent_cg_dir: &Path) -> Result<Vec<String>, String> {
    let dir_fd = open_dir_nofollow(parent_cg_dir)
        .map_err(|e| format!("open parent cgroup '{}': {e}", parent_cg_dir.display()))?;
    let fd = match openat(
        &dir_fd,
        "cgroup.procs",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "open cgroup.procs in '{}': {err}",
                parent_cg_dir.display()
            ));
        }
    };
    let st = fstat(&fd).map_err(|e| format!("fstat cgroup.procs: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!(
            "cgroup.procs in '{}' is not a regular file",
            parent_cg_dir.display()
        ));
    }
    let mut text = String::new();
    File::from(fd)
        .take(MAX_PROCS_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("read cgroup.procs: {e}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Delegates cgroup v2 resource controllers (`+cpu +memory +io +pids`, falling back to
/// `+cpu +memory +pids` if `io` is unavailable) on `parent_cg_dir`. Migrates any internal PIDs
/// into `parent_cg_dir/sandbox.scope/cgroup.procs` first to satisfy the Linux cgroup v2 No
/// Internal Process Constraint.
pub fn delegate_cgroup_subtree(cgroup_root: &Path, parent_cg_dir: &Path) -> Result<(), String> {
    let allow_create = cgroup_root != Path::new("/sys/fs/cgroup");
    let pids = read_regular_procs_pids(parent_cg_dir)?;
    if !pids.is_empty() {
        let scope_dir = parent_cg_dir.join(SANDBOX_SCOPE_NAME);
        fs::create_dir_all(&scope_dir)
            .map_err(|e| format!("create sandbox scope '{}': {e}", scope_dir.display()))?;
        for pid in &pids {
            let line = format!("{pid}\n");
            match write_cgroup_control(
                &scope_dir,
                "cgroup.procs",
                line.as_bytes(),
                allow_create,
                false,
            ) {
                Ok(()) => {}
                Err(msg) if msg.contains("No such process") => {}
                Err(msg) => return Err(msg),
            }
        }
        if allow_create {
            write_cgroup_control(parent_cg_dir, "cgroup.procs", b"", false, true)?;
        }
    }

    match write_cgroup_control(
        parent_cg_dir,
        "cgroup.subtree_control",
        DELEGATED_CONTROLLERS_FULL,
        allow_create,
        true,
    ) {
        Ok(()) => Ok(()),
        Err(msg)
            if msg.contains("No such file or directory")
                || msg.contains("Operation not supported") =>
        {
            write_cgroup_control(
                parent_cg_dir,
                "cgroup.subtree_control",
                DELEGATED_CONTROLLERS_CORE,
                allow_create,
                true,
            )
        }
        Err(msg) => Err(msg),
    }
}

fn remove_synthetic_regular_files_only(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_file() || ft.is_symlink() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn wait_cgroup_unpopulated_and_remove(dir: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        if let Ok(events) = fs::read_to_string(dir.join("cgroup.events"))
            && events.lines().any(|l| l.trim() == "populated 0")
        {
            match fs::remove_dir(dir) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::EBUSY) | Some(libc::ENOTEMPTY))
                        && std::time::Instant::now() < deadline => {}
                Err(_) => return,
            }
        } else {
            match fs::remove_dir(dir) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::EBUSY) | Some(libc::ENOTEMPTY))
                        && std::time::Instant::now() < deadline => {}
                Err(_) => return,
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Removes a workload cgroup directory (and its `sandbox.scope` leaf if present).
/// Under synthetic non-kernel test roots, removes only regular files (never child subdirectories)
/// so leaked nested child cgroup directories remain visibly detectable.
pub fn remove_cgroup_leaf_dir(cgroup_root: &Path, cg_dir: &Path) {
    if !cg_dir.exists() {
        return;
    }
    if cgroup_root == Path::new("/sys/fs/cgroup") {
        let scope_dir = cg_dir.join(SANDBOX_SCOPE_NAME);
        if scope_dir.exists() {
            wait_cgroup_unpopulated_and_remove(&scope_dir);
        }
        wait_cgroup_unpopulated_and_remove(cg_dir);
        return;
    }
    let workloads_root = cgroup_root.join("workloads");
    if !cg_dir.starts_with(&workloads_root) || cg_dir == workloads_root {
        return;
    }
    let scope_dir = cg_dir.join(SANDBOX_SCOPE_NAME);
    if scope_dir.is_dir() {
        remove_synthetic_regular_files_only(&scope_dir);
        let _ = fs::remove_dir(&scope_dir);
    }
    remove_synthetic_regular_files_only(cg_dir);
    let _ = fs::remove_dir(cg_dir);
}

/// Recursively terminates orphaned workload cgroup subtrees (leaves before parents) up to
/// [`MAX_NESTING_DEPTH`] + 1, skipping reserved [`SYSTEM_COTIS_NAMES`] at `depth == 0`.
pub fn reconcile_nested_orphans_in_dir(dir_fd: BorrowedFd<'_>, dir_path: &Path, depth: usize) {
    if depth > MAX_NESTING_DEPTH.saturating_add(1) {
        return;
    }
    let Ok(names) = read_dir_names(dir_fd) else {
        return;
    };
    for name in names {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if depth == 0 && SYSTEM_COTIS_NAMES.contains(&name_str) {
            continue;
        }
        let Ok(child_fd) = openat_dir_nofollow(dir_fd, &name) else {
            continue;
        };
        let child_dir = dir_path.join(&name);
        reconcile_nested_orphans_in_dir(child_fd.as_fd(), &child_dir, depth.saturating_add(1));
        let _ = write_cgroup_control(&child_dir, "cgroup.kill", b"1\n", false, false);
    }
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{CotisState, SpiffeId};
    use tempfile::tempdir;

    use super::*;

    fn mk_limits(mem_mb: u64, cpu_q: u64, cpu_p: u64, pids: u32, io_w: u64) -> ResourceLimits {
        ResourceLimits {
            memory_max_bytes: mem_mb * 1024 * 1024,
            cpu_quota_micros: cpu_q,
            cpu_period_micros: cpu_p,
            pids_max: pids,
            io_weight: io_w,
        }
    }

    fn mk_workload(
        id: &str,
        parent: &str,
        limits: ResourceLimits,
        trusted: bool,
    ) -> ManagedWorkload {
        let (log_broadcast, _) = tokio::sync::broadcast::channel(4);
        ManagedWorkload {
            spec: CotisSpec {
                cotis_id: id.to_owned(),
                parent_cotis_id: parent.to_owned(),
                tier: CotisTier::Oci as i32,
                trusted_workload: trusted,
                limits: Some(limits),
                workload_spiffe_id: Some(SpiffeId {
                    trust_domain: "ibitus.internal".to_owned(),
                    path: format!("/workload/{id}"),
                }),
                ..Default::default()
            },
            state: CotisState::Allocated,
            pid: None,
            pidfd: None,
            child: None,
            starting: false,
            created_unix_ms: 1,
            log_broadcast,
        }
    }

    #[test]
    fn enforces_hierarchy_depth_cycles_privileges_and_cpu_quotas() {
        let mut map = HashMap::new();
        map.insert(
            "p1".to_owned(),
            mk_workload("p1", "", mk_limits(64, 100_000, 100_000, 32, 200), true),
        );
        // Child fits with differing CPU period (25k/50k = 0.5 cores).
        let c1 = mk_workload("c1", "p1", mk_limits(32, 25_000, 50_000, 16, 150), true);
        assert_eq!(
            validate_nested_allocation(&c1.spec, &map).unwrap(),
            vec!["p1"]
        );
        map.insert("c1".to_owned(), c1);

        // Unbounded CPU child under CPU-capped parent is denied.
        let unbounded_cpu = mk_workload("c-unb", "p1", mk_limits(16, 0, 0, 4, 100), true);
        assert!(matches!(
            validate_nested_allocation(&unbounded_cpu.spec, &map),
            Err(NestedCotisError::QuotaExceeded(_))
        ));

        // Second child summing CPU > 1.0 core via rounding is denied.
        let over_cpu = mk_workload("c-cpu", "p1", mk_limits(16, 50_001, 100_000, 4, 100), true);
        assert!(matches!(
            validate_nested_allocation(&over_cpu.spec, &map),
            Err(NestedCotisError::QuotaExceeded(_))
        ));

        // io_weight exceeding parent is denied.
        let over_io = mk_workload("c-io", "p1", mk_limits(16, 10_000, 100_000, 4, 201), true);
        assert!(matches!(
            validate_nested_allocation(&over_io.spec, &map),
            Err(NestedCotisError::QuotaExceeded(_))
        ));

        // Cross trust_domain escalation is denied.
        let mut bad_td = mk_workload("c-td", "p1", mk_limits(16, 10_000, 100_000, 4, 100), true);
        bad_td
            .spec
            .workload_spiffe_id
            .as_mut()
            .unwrap()
            .trust_domain = "other.domain".to_owned();
        assert!(matches!(
            validate_nested_allocation(&bad_td.spec, &map),
            Err(NestedCotisError::PrivilegeEscalation(_))
        ));

        // Depth 2, 3, 4 accepted; depth 5 rejected.
        let d2 = mk_workload("d2", "c1", mk_limits(16, 10_000, 100_000, 8, 100), true);
        assert_eq!(
            validate_nested_allocation(&d2.spec, &map).unwrap(),
            vec!["p1", "c1"]
        );
        map.insert("d2".to_owned(), d2);
        let d3 = mk_workload("d3", "d2", mk_limits(8, 5_000, 100_000, 4, 50), true);
        assert_eq!(
            validate_nested_allocation(&d3.spec, &map).unwrap(),
            vec!["p1", "c1", "d2"]
        );
        map.insert("d3".to_owned(), d3);
        let d4 = mk_workload("d4", "d3", mk_limits(4, 2_000, 100_000, 2, 20), true);
        assert!(matches!(
            validate_nested_allocation(&d4.spec, &map),
            Err(NestedCotisError::DepthExceeded {
                max_depth: MAX_NESTING_DEPTH
            })
        ));

        assert_eq!(descendants_post_order(&map, "p1"), vec!["d3", "d2", "c1"]);

        // Hotplug shrink below children denied; valid parent growth allowed.
        assert!(matches!(
            validate_hotplug_hierarchy("p1", &mk_limits(16, 100_000, 100_000, 32, 200), &map),
            Err(NestedCotisError::QuotaExceeded(_))
        ));
        assert!(
            validate_hotplug_hierarchy("p1", &mk_limits(128, 100_000, 100_000, 32, 200), &map)
                .is_ok()
        );
        // Hotplug child beyond parent denied.
        assert!(matches!(
            validate_hotplug_hierarchy("c1", &mk_limits(80, 50_000, 100_000, 16, 150), &map),
            Err(NestedCotisError::QuotaExceeded(_))
        ));

        // Persisted fixed-point validation drops orphaned descendants cleanly.
        let mut reloaded = HashMap::new();
        reloaded.insert(
            "ok-root".to_owned(),
            mk_workload("ok-root", "", mk_limits(64, 0, 0, 16, 0), true),
        );
        reloaded.insert(
            "ok-child".to_owned(),
            mk_workload("ok-child", "ok-root", mk_limits(16, 0, 0, 4, 0), true),
        );
        reloaded.insert(
            "orphan-c".to_owned(),
            mk_workload("orphan-c", "missing-p", mk_limits(16, 0, 0, 4, 0), true),
        );
        reloaded.insert(
            "orphan-gc".to_owned(),
            mk_workload("orphan-gc", "orphan-c", mk_limits(8, 0, 0, 2, 0), true),
        );
        let pmap = build_parent_map_validated(&mut reloaded);
        assert_eq!(pmap.len(), 1);
        assert_eq!(
            resolve_cgroup_chain(&pmap, "ok-child"),
            vec!["ok-root", "ok-child"]
        );
        assert!(!reloaded.contains_key("orphan-c"));
        assert!(!reloaded.contains_key("orphan-gc"));
    }

    #[test]
    fn delegates_subtree_preserves_child_dirs_and_reconciles_orphans() {
        let dir = tempdir().unwrap();
        let cg_root = dir.path().join("cg");
        let parent = cg_root.join("workloads/pod-1");
        let child = parent.join("app");
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("cgroup.procs"), "1234\n").unwrap();
        fs::write(parent.join("cgroup.kill"), "0\n").unwrap();
        fs::write(child.join("cgroup.kill"), "0\n").unwrap();

        delegate_cgroup_subtree(&cg_root, &parent).unwrap();
        assert_eq!(
            fs::read_to_string(parent.join(SANDBOX_SCOPE_NAME).join("cgroup.procs")).unwrap(),
            "1234\n"
        );
        assert_eq!(fs::read_to_string(parent.join("cgroup.procs")).unwrap(), "");
        assert_eq!(
            fs::read_to_string(parent.join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +io +pids\n"
        );

        // Recursive orphan sweep kills child before parent, skipping system name at depth 0.
        let wl_ocad = cg_root.join("workloads/ocad");
        fs::create_dir_all(&wl_ocad).unwrap();
        fs::write(wl_ocad.join("cgroup.kill"), "0\n").unwrap();
        let wl_fd = open_dir_nofollow(&cg_root.join("workloads")).unwrap();
        reconcile_nested_orphans_in_dir(wl_fd.as_fd(), &cg_root.join("workloads"), 0);
        assert_eq!(
            fs::read_to_string(wl_ocad.join("cgroup.kill")).unwrap(),
            "0\n"
        );
        assert_eq!(
            fs::read_to_string(child.join("cgroup.kill")).unwrap(),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(parent.join("cgroup.kill")).unwrap(),
            "1\n"
        );

        // Removing parent leaf dir MUST preserve child subdirectory (does not hide leaked child).
        remove_cgroup_leaf_dir(&cg_root, &parent);
        assert!(parent.exists());
        assert!(child.exists());

        // After child leaf is removed, parent leaf removes cleanly.
        remove_cgroup_leaf_dir(&cg_root, &child);
        assert!(!child.exists());
        remove_cgroup_leaf_dir(&cg_root, &parent);
        assert!(!parent.exists());
    }
}
