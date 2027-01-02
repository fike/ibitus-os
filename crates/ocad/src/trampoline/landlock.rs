// SPDX-License-Identifier: Apache-2.0
//! Tier 1 Landlock LSM filesystem, scope, and network confinement with fail-closed ABI
//! negotiation (`#54`).

use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
};

use super::TrampolineConfig;

/// Landlock enforcement outcome reported after `restrict_self`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockEnforcementStatus {
    /// All requested Landlock ABI v6 filesystem, scope, and network rules are active.
    FullyEnforced,
    /// Kernel enforced a subset of requested access rights (older Landlock ABI).
    PartiallyEnforced,
    /// Kernel lacks Landlock support or has it disabled at boot.
    NotEnforced,
}

/// Declarative Landlock LSM confinement policy compiled for a Tier 1 workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier1LandlockPolicy {
    /// Fail closed if the kernel reports [`LandlockEnforcementStatus::NotEnforced`].
    pub require_enforcement: bool,
    /// Read-only executable paths (`Execute | ReadFile | ReadDir`).
    pub ro_exec_paths: Vec<PathBuf>,
    /// Read-only data/device paths (`ReadFile | ReadDir`).
    pub ro_paths: Vec<PathBuf>,
    /// Read-write paths (`AccessFs::from_all(ABI::V6)`).
    pub rw_paths: Vec<PathBuf>,
    /// Optional TCP bind port allowlist (when non-empty, `AccessNet::BindTcp` is restricted).
    pub allowed_tcp_bind_ports: Vec<u16>,
    /// Optional TCP connect port allowlist (when non-empty, `AccessNet::ConnectTcp` is restricted).
    pub allowed_tcp_connect_ports: Vec<u16>,
}

/// Evaluates negotiated Landlock enforcement status against `require_enforcement`.
pub fn evaluate_landlock_negotiation(
    status: LandlockEnforcementStatus,
    require_enforcement: bool,
) -> Result<LandlockEnforcementStatus, String> {
    if require_enforcement && status == LandlockEnforcementStatus::NotEnforced {
        return Err(
            "fail-closed: kernel Landlock LSM is unavailable or disabled; refusing isolated Tier 1 execution"
                .to_owned(),
        );
    }
    Ok(status)
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

/// Derives a least-privilege [`Tier1LandlockPolicy`] from a validated [`TrampolineConfig`].
#[must_use]
pub fn derive_tier1_landlock_policy(cfg: &TrampolineConfig) -> Tier1LandlockPolicy {
    let mut ro_exec_paths = Vec::new();
    let mut ro_paths = Vec::new();
    let mut rw_paths = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/null")];

    if cfg.isolate_namespaces {
        if let Some(exec_bin) = cfg.command.first() {
            push_unique(&mut ro_exec_paths, PathBuf::from(exec_bin));
        }
        for p in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
            push_unique(&mut ro_exec_paths, PathBuf::from(p));
        }
        for p in [
            "/proc",
            "/etc",
            "/dev/urandom",
            "/dev/random",
            "/dev/zero",
            "/dev/full",
        ] {
            push_unique(&mut ro_paths, PathBuf::from(p));
        }
    } else {
        for p in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
            push_unique(&mut ro_exec_paths, PathBuf::from(p));
        }
        if let Some(exec_bin) = cfg.command.first() {
            let exec_path = PathBuf::from(exec_bin);
            if let Some(parent) = exec_path.parent()
                && !parent.as_os_str().is_empty()
            {
                push_unique(&mut ro_exec_paths, parent.to_path_buf());
            }
            push_unique(&mut ro_exec_paths, exec_path);
        }
        for p in [
            "/etc",
            "/proc",
            "/sys",
            "/dev/urandom",
            "/dev/random",
            "/dev/zero",
            "/dev/full",
        ] {
            push_unique(&mut ro_paths, PathBuf::from(p));
        }
        for arg in cfg.command.iter().skip(1) {
            let p = Path::new(arg);
            if p.is_absolute() && p.exists() {
                push_unique(&mut ro_paths, p.to_path_buf());
            }
        }
        #[cfg(coverage)]
        if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
            let profile_path = PathBuf::from(profile_file);
            if let Some(parent) = profile_path.parent()
                && !parent.as_os_str().is_empty()
            {
                push_unique(&mut rw_paths, parent.to_path_buf());
            } else if let Ok(cwd) = std::env::current_dir() {
                push_unique(&mut rw_paths, cwd);
            }
        }
    }

    for bind in &cfg.bind_mounts {
        if bind.read_only {
            push_unique(&mut ro_paths, bind.destination.clone());
        } else {
            push_unique(&mut rw_paths, bind.destination.clone());
        }
    }

    Tier1LandlockPolicy {
        require_enforcement: cfg.isolate_namespaces,
        ro_exec_paths,
        ro_paths,
        rw_paths,
        allowed_tcp_bind_ports: cfg.landlock_tcp_bind_ports.clone(),
        allowed_tcp_connect_ports: cfg.landlock_tcp_connect_ports.clone(),
    }
}

/// Landlock access rights granted to Tier 1 writable paths (W^X: strips `Execute`, `MakeChar`, `MakeBlock`).
pub(crate) fn tier1_rw_landlock_access(abi: ABI) -> landlock::BitFlags<AccessFs> {
    AccessFs::from_all(abi) & !(AccessFs::Execute | AccessFs::MakeChar | AccessFs::MakeBlock)
}

/// Applies `policy` to the current thread using Landlock ABI v6 best-effort negotiation and
/// enforces fail-closed verification via [`evaluate_landlock_negotiation`].
pub fn apply_tier1_landlock(
    policy: &Tier1LandlockPolicy,
) -> Result<LandlockEnforcementStatus, String> {
    let abi = ABI::V6;
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("landlock handle_access fs: {e}"))?
        .scope(Scope::AbstractUnixSocket)
        .map_err(|e| format!("landlock scope abstract unix: {e}"))?
        .scope(Scope::Signal)
        .map_err(|e| format!("landlock scope signal: {e}"))?;

    if !policy.allowed_tcp_bind_ports.is_empty() {
        ruleset = ruleset
            .handle_access(AccessNet::BindTcp)
            .map_err(|e| format!("landlock handle_access BindTcp: {e}"))?;
    }
    if !policy.allowed_tcp_connect_ports.is_empty() {
        ruleset = ruleset
            .handle_access(AccessNet::ConnectTcp)
            .map_err(|e| format!("landlock handle_access ConnectTcp: {e}"))?;
    }

    let mut created = ruleset
        .create()
        .map_err(|e| format!("landlock create ruleset: {e}"))?
        .add_rules(path_beneath_rules(
            &policy.ro_exec_paths,
            AccessFs::from_read(abi),
        ))
        .map_err(|e| format!("landlock add ro_exec rules: {e}"))?
        .add_rules(path_beneath_rules(
            &policy.ro_paths,
            AccessFs::ReadFile | AccessFs::ReadDir,
        ))
        .map_err(|e| format!("landlock add ro rules: {e}"))?
        .add_rules(path_beneath_rules(
            &policy.rw_paths,
            tier1_rw_landlock_access(abi),
        ))
        .map_err(|e| format!("landlock add rw rules: {e}"))?;

    if !policy.allowed_tcp_bind_ports.is_empty() {
        created = created
            .add_rules(policy.allowed_tcp_bind_ports.iter().copied().map(|port| {
                Ok::<_, landlock::RulesetError>(NetPort::new(port, AccessNet::BindTcp))
            }))
            .map_err(|e| format!("landlock add tcp bind rules: {e}"))?;
    }
    if !policy.allowed_tcp_connect_ports.is_empty() {
        created = created
            .add_rules(
                policy
                    .allowed_tcp_connect_ports
                    .iter()
                    .copied()
                    .map(|port| {
                        Ok::<_, landlock::RulesetError>(NetPort::new(port, AccessNet::ConnectTcp))
                    }),
            )
            .map_err(|e| format!("landlock add tcp connect rules: {e}"))?;
    }

    let status = created
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e}"))?;
    let mapped = match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockEnforcementStatus::FullyEnforced,
        RulesetStatus::PartiallyEnforced => LandlockEnforcementStatus::PartiallyEnforced,
        RulesetStatus::NotEnforced => LandlockEnforcementStatus::NotEnforced,
    };
    evaluate_landlock_negotiation(mapped, policy.require_enforcement)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_rw_landlock_enforces_wx_no_device_nodes() {
        let rw = tier1_rw_landlock_access(ABI::V6);
        assert!(!rw.contains(AccessFs::Execute));
        assert!(!rw.contains(AccessFs::MakeChar));
        assert!(!rw.contains(AccessFs::MakeBlock));
        assert!(rw.contains(AccessFs::ReadFile | AccessFs::WriteFile));
    }
}
