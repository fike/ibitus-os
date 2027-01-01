// SPDX-License-Identifier: Apache-2.0
//! Declarative `NodeConfig` reconciliation, sysctl allowlist, and signed Cedar policy bundles (`#18`).

mod policy;
mod reconcile;
mod saga_steps;
mod sysctl;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use ibitus_cotis_rt::dirfs::{
    EntryKind, create_marker_file_atomic, fsync_dir, open_dir_nofollow, statat_kind_nofollow,
    unlinkat_in_dir,
};
use ibitus_cotis_rt::now_unix_ms;
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::spiffe::SpiffeId;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    ApplyNodeConfigRequest, ApplyNodeConfigResponse, BreakGlassApproval, ConfigDriftItem,
    ConfigureInterfaceRequest, ConfigureWireGuardPeerRequest, CreateVolumeRequest,
    DeleteVolumeRequest, DiffNodeConfigRequest, DiffNodeConfigResponse, InstallPolicyBundleRequest,
    InstallPolicyBundleResponse, ListInterfacesRequest, ListVolumesRequest, NetworkInterface,
    NodeConfig, NodeConfigInterface, NodeConfigVolume, NodeConfigWireGuardPeer,
    RemoveWireGuardPeerRequest, SignedPolicyBundle, SpiffeId as ProtoSpiffeId, SysctlEntry,
    VolumeRecord,
};
use quatiara::validation::{validate_mtu, validate_vlan_id};
use serde::{Deserialize, Serialize};
use tecus::SagaStep;
use tonic::Status;
use zeroize::Zeroizing;

use crate::auth::{authorize_request_with_context, record_cedar_allow};
use crate::backend::{BackendEndpoints, BackendPool};
use crate::server::MAX_GRPC_MESSAGE_BYTES;
use crate::service::NodeState;

pub use policy::{
    BreakGlassSigningInput, canonical_break_glass_signing_message,
    canonical_policy_bundle_signing_message, validate_and_compile_policy_bundle,
};
pub(crate) use policy::{
    reload_persisted_policy_bundle_for_state, sync_policy_revision_floor_for_state,
};
pub use reconcile::validate_node_config;
pub(crate) use reconcile::{apply_node_config, diff_node_config, install_policy_bundle};
pub(crate) use saga_steps::{
    InterfaceRecoveryStep, PersistNodeConfigRecoveryStep, PolicyBundleRecoveryStep,
    SysctlRecoveryStep, VolumeRecoveryStep, WireGuardRecoveryStep,
};
pub use sysctl::validate_sysctl_entry;

use policy::*;
use reconcile::*;
use saga_steps::*;
use sysctl::*;

/// Domain-separation prefix for Ed25519 signatures over `SignedPolicyBundle`.
pub const POLICY_BUNDLE_DOMAIN: &[u8] = b"ibitus-policy-bundle-v2\0";
/// Domain-separation prefix for Ed25519 signatures over `BreakGlassApproval`.
pub const BREAK_GLASS_DOMAIN: &[u8] = b"ibitus-break-glass-v2\0";
/// Supported `NodeConfig` schema version.
pub const NODE_CONFIG_SCHEMA_VERSION: u64 = 1;
/// Hard bound on policy trust-anchor JSON files (64 KiB).
pub const MAX_TRUST_ANCHORS_BYTES: usize = 64 * 1024;
/// Hard bound on dynamic Cedar policy source inside a `SignedPolicyBundle` (256 KiB).
pub const MAX_POLICY_CEDAR_BYTES: usize = 256 * 1024;
/// Hard bound on persisted `policy-bundle.json` and `node-config.json` files (512 KiB).
pub const MAX_PERSISTED_CONFIG_BYTES: usize = 512 * 1024;
/// Minimum required M-of-N distinct operator approvals for `Action::BreakGlassOverride`.
pub const REQUIRED_BREAK_GLASS_QUORUM: i64 = 2;
/// Maximum allowed forward clock skew for `issued_unix_ms` (30 seconds).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;
/// Maximum allowed age for a `BreakGlassApproval` timestamp (15 minutes).
pub const MAX_BREAK_GLASS_APPROVAL_AGE_MS: u64 = 900_000;
/// Hard upper bound on `break_glass_approvals` entries inspected per bundle (anti-CPU-DoS).
pub const MAX_BREAK_GLASS_APPROVALS: usize = 16;
/// Hard upper bound on unexpired persisted break-glass replay records.
pub const MAX_BREAK_GLASS_REPLAY_ENTRIES: usize = 1_024;
/// Minimum retention window for consumed break-glass ticket IDs (24 hours).
pub const BREAK_GLASS_REPLAY_RETENTION_MS: u64 = 24 * 60 * 60 * 1_000;

pub(super) const BACKEND_RPC_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) const MAX_BREAK_GLASS_TTL_SECS: i64 = 900;
pub(super) const MAX_NODE_CONFIG_SYSCTLS: usize = 64;
pub(super) const MAX_NODE_CONFIG_INTERFACES: usize = 32;
pub(super) const MAX_NODE_CONFIG_CIDRS_PER_IFACE: usize = 32;
pub(super) const MAX_NODE_CONFIG_DNS_PER_IFACE: usize = 16;
pub(super) const MAX_NODE_CONFIG_WG_PEERS: usize = 256;
pub(super) const MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER: usize = 64;
pub(super) const MAX_NODE_CONFIG_VOLUMES: usize = 64;

/// Trusted break-glass operator key explicitly bound to an operator [`SpiffeId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassApproverKey {
    /// Expected operator SPIFFE identity (`role == "operator"`).
    pub spiffe_id: SpiffeId,
    /// Raw 32-byte Ed25519 verifying public key bound to `spiffe_id`.
    pub public_key: [u8; 32],
}

/// Trusted Ed25519 verifying keys (`key_id -> 32-byte raw public key`) with strict separation
/// between policy bundle signers and SPIFFE-bound break-glass operator approvers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyTrustAnchors {
    /// Map of policy bundle signer key identifier to 32-byte raw Ed25519 public key.
    pub signers: BTreeMap<String, [u8; 32]>,
    /// Separate keyring of break-glass operator approver keys bound to explicit `SpiffeId`s.
    pub break_glass_approvers: BTreeMap<String, BreakGlassApproverKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiskBreakGlassApproverEntry {
    spiffe_id: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiskTrustAnchorsWrapper {
    #[serde(default)]
    signers: BTreeMap<String, String>,
    #[serde(default)]
    break_glass_approvers: BTreeMap<String, DiskBreakGlassApproverEntry>,
}

pub(super) fn parse_break_glass_key_map(
    raw_map: BTreeMap<String, DiskBreakGlassApproverEntry>,
) -> Result<BTreeMap<String, BreakGlassApproverKey>, String> {
    let mut out = BTreeMap::new();
    for (key_id, entry) in raw_map {
        if key_id.is_empty()
            || key_id.trim() != key_id
            || key_id.len() > 128
            || key_id.chars().any(char::is_control)
        {
            return Err(format!(
                "invalid break-glass key_id '{key_id}' in trust anchors"
            ));
        }
        let trimmed_id = key_id.as_str();
        let spiffe_id = SpiffeId::parse(entry.spiffe_id.trim())
            .map_err(|e| format!("invalid break-glass spiffe_id for '{trimmed_id}': {e}"))?;
        if spiffe_id.role_from_path() != Some("operator") {
            return Err(format!(
                "break-glass spiffe_id '{}' for '{trimmed_id}' must carry role 'operator'",
                entry.spiffe_id
            ));
        }
        let public_key = decode_ed25519_pubkey(&entry.public_key)
            .map_err(|e| format!("invalid Ed25519 public key for '{trimmed_id}': {e}"))?;
        out.insert(
            trimmed_id.to_owned(),
            BreakGlassApproverKey {
                spiffe_id,
                public_key,
            },
        );
    }
    Ok(out)
}

pub(super) fn parse_ed25519_key_map(
    raw_map: BTreeMap<String, String>,
) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let mut out = BTreeMap::new();
    for (key_id, encoded) in raw_map {
        let trimmed_id = key_id.trim();
        if trimmed_id.is_empty() || trimmed_id.len() > 128 || trimmed_id.contains('\0') {
            return Err(format!("invalid signer key_id '{key_id}' in trust anchors"));
        }
        let decoded = decode_ed25519_pubkey(&encoded)
            .map_err(|e| format!("invalid Ed25519 public key for '{trimmed_id}': {e}"))?;
        out.insert(trimmed_id.to_owned(), decoded);
    }
    Ok(out)
}

impl PolicyTrustAnchors {
    /// Constructs [`PolicyTrustAnchors`] from an explicit map of policy bundle signers.
    #[must_use]
    pub fn from_signers(signers: BTreeMap<String, [u8; 32]>) -> Self {
        Self {
            signers,
            break_glass_approvers: BTreeMap::new(),
        }
    }

    /// Constructs [`PolicyTrustAnchors`] from distinct policy signer and SPIFFE-bound break-glass approver maps.
    #[must_use]
    pub fn from_keyrings(
        signers: BTreeMap<String, [u8; 32]>,
        break_glass_approvers: BTreeMap<String, BreakGlassApproverKey>,
    ) -> Self {
        Self {
            signers,
            break_glass_approvers,
        }
    }

    /// Replaces the break-glass operator approver keyring while preserving policy bundle signers.
    #[must_use]
    pub fn with_break_glass_approvers(
        mut self,
        break_glass_approvers: BTreeMap<String, BreakGlassApproverKey>,
    ) -> Self {
        self.break_glass_approvers = break_glass_approvers;
        self
    }

    /// Returns `true` when no trusted policy bundle signer keys are configured (fail-closed).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signers.is_empty()
    }

    /// Returns `true` when at least one dedicated break-glass approver key is configured.
    #[must_use]
    pub fn has_break_glass_approvers(&self) -> bool {
        !self.break_glass_approvers.is_empty()
    }

    /// Loads and validates a JSON trust-anchor keyring using `O_NOFOLLOW | O_CLOEXEC`.
    ///
    /// Accepts either `{"signers": {...}, "break_glass_approvers": {...}}` (with optional
    /// `break_glass_approvers`) or a flat object `{"key_id": "<base64_or_hex>"}` mapped to `signers`.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = read_regular_file_bounded(path, MAX_TRUST_ANCHORS_BYTES)?;
        if let Ok(wrapped) = serde_json::from_slice::<DiskTrustAnchorsWrapper>(&raw) {
            let signers = parse_ed25519_key_map(wrapped.signers)?;
            let break_glass_approvers = parse_break_glass_key_map(wrapped.break_glass_approvers)?;
            Ok(Self {
                signers,
                break_glass_approvers,
            })
        } else {
            let flat = serde_json::from_slice::<BTreeMap<String, String>>(&raw)
                .map_err(|e| format!("parse policy trust anchors '{}': {e}", path.display()))?;
            let signers = parse_ed25519_key_map(flat)?;
            Ok(Self::from_signers(signers))
        }
    }

    /// Loads a dedicated SPIFFE-bound break-glass operator approver keyring JSON file using
    /// `O_NOFOLLOW | O_CLOEXEC`. Rejects wrapper files containing only `signers` or unbound keys.
    pub fn load_break_glass_from_path(
        path: &Path,
    ) -> Result<BTreeMap<String, BreakGlassApproverKey>, String> {
        let raw = read_regular_file_bounded(path, MAX_TRUST_ANCHORS_BYTES)?;
        if let Ok(wrapped) = serde_json::from_slice::<DiskTrustAnchorsWrapper>(&raw) {
            if wrapped.break_glass_approvers.is_empty() && !wrapped.signers.is_empty() {
                return Err(format!(
                    "break-glass trust anchors '{}' must define 'break_glass_approvers', not only 'signers'",
                    path.display()
                ));
            }
            parse_break_glass_key_map(wrapped.break_glass_approvers)
        } else {
            let flat = serde_json::from_slice::<BTreeMap<String, DiskBreakGlassApproverEntry>>(&raw)
                .map_err(|e| {
                    format!(
                        "parse break-glass trust anchors '{}' (expected explicit spiffe_id + public_key entries): {e}",
                        path.display()
                    )
                })?;
            parse_break_glass_key_map(flat)
        }
    }
}

pub(super) fn push_len_prefixed(msg: &mut Vec<u8>, value: &str, label: &str) -> Result<(), String> {
    if value.is_empty() || value.contains('\0') {
        return Err(format!(
            "{label} must be non-empty and contain no NUL bytes"
        ));
    }
    let len = u32::try_from(value.len()).map_err(|_| format!("{label} exceeds u32 length"))?;
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(value.as_bytes());
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PersistedBreakGlassApproval {
    approver_trust_domain: String,
    approver_path: String,
    key_id: String,
    ticket_id: String,
    approved_unix_ms: u64,
    signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PersistedPolicyBundle {
    revision: u64,
    policy_cedar: String,
    signer_key_id: String,
    signature_algorithm: String,
    signature_b64: String,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    #[serde(default)]
    break_glass_approvals: Vec<PersistedBreakGlassApproval>,
}

impl From<&SignedPolicyBundle> for PersistedPolicyBundle {
    fn from(b: &SignedPolicyBundle) -> Self {
        Self {
            revision: b.revision,
            policy_cedar: b.policy_cedar.clone(),
            signer_key_id: b.signer_key_id.clone(),
            signature_algorithm: b.signature_algorithm.clone(),
            signature_b64: encode_base64_standard(&b.signature),
            issued_unix_ms: b.issued_unix_ms,
            expires_unix_ms: b.expires_unix_ms,
            break_glass_approvals: b
                .break_glass_approvals
                .iter()
                .map(|a| PersistedBreakGlassApproval {
                    approver_trust_domain: a
                        .approver
                        .as_ref()
                        .map_or_else(String::new, |s| s.trust_domain.clone()),
                    approver_path: a
                        .approver
                        .as_ref()
                        .map_or_else(String::new, |s| s.path.clone()),
                    key_id: a.key_id.clone(),
                    ticket_id: a.ticket_id.clone(),
                    approved_unix_ms: a.approved_unix_ms,
                    signature_b64: encode_base64_standard(&a.signature),
                })
                .collect(),
        }
    }
}

impl PersistedPolicyBundle {
    fn to_proto(&self) -> Result<SignedPolicyBundle, String> {
        let signature = decode_base64_standard(&self.signature_b64)?;
        let mut approvals = Vec::with_capacity(self.break_glass_approvals.len());
        for a in &self.break_glass_approvals {
            let sig = decode_base64_standard(&a.signature_b64)?;
            approvals.push(BreakGlassApproval {
                approver: Some(ProtoSpiffeId {
                    trust_domain: a.approver_trust_domain.clone(),
                    path: a.approver_path.clone(),
                }),
                key_id: a.key_id.clone(),
                ticket_id: a.ticket_id.clone(),
                approved_unix_ms: a.approved_unix_ms,
                signature: sig,
            });
        }
        Ok(SignedPolicyBundle {
            revision: self.revision,
            policy_cedar: self.policy_cedar.clone(),
            signer_key_id: self.signer_key_id.clone(),
            signature_algorithm: self.signature_algorithm.clone(),
            signature,
            issued_unix_ms: self.issued_unix_ms,
            expires_unix_ms: self.expires_unix_ms,
            break_glass_approvals: approvals,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedSysctl {
    key: String,
    value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedInterface {
    name: String,
    mtu: u32,
    cidr_addrs: Vec<String>,
    vlan_id: u32,
    dhcp_v4: bool,
    slaac_v6: bool,
    dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedWgPeer {
    interface_name: String,
    peer_public_key_b64: String,
    endpoint: String,
    allowed_ips: Vec<String>,
    persistent_keepalive_secs: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedVolume {
    volume_id: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedNodeConfig {
    schema_version: u64,
    node_id: String,
    trust_domain: String,
    #[serde(default)]
    sysctls: Vec<PersistedSysctl>,
    #[serde(default)]
    interfaces: Vec<PersistedInterface>,
    #[serde(default)]
    wireguard_peers: Vec<PersistedWgPeer>,
    #[serde(default)]
    volumes: Vec<PersistedVolume>,
    #[serde(default)]
    policy_revision: u64,
}

impl PersistedNodeConfig {
    fn from_proto(cfg: &NodeConfig, active_policy_rev: u64) -> Self {
        Self {
            schema_version: cfg.schema_version,
            node_id: cfg.node_id.clone(),
            trust_domain: cfg.trust_domain.clone(),
            sysctls: cfg
                .sysctls
                .iter()
                .map(|s| PersistedSysctl {
                    key: s.key.clone(),
                    value: s.value.clone(),
                })
                .collect(),
            interfaces: cfg
                .interfaces
                .iter()
                .map(|i| PersistedInterface {
                    name: i.name.clone(),
                    mtu: i.mtu,
                    cidr_addrs: i.cidr_addrs.clone(),
                    vlan_id: i.vlan_id,
                    dhcp_v4: i.dhcp_v4,
                    slaac_v6: i.slaac_v6,
                    dns_servers: i.dns_servers.clone(),
                })
                .collect(),
            wireguard_peers: cfg
                .wireguard_peers
                .iter()
                .map(|p| PersistedWgPeer {
                    interface_name: p.interface_name.clone(),
                    peer_public_key_b64: p.peer_public_key_b64.clone(),
                    endpoint: p.endpoint.clone(),
                    allowed_ips: p.allowed_ips.clone(),
                    persistent_keepalive_secs: p.persistent_keepalive_secs,
                })
                .collect(),
            volumes: cfg
                .volumes
                .iter()
                .map(|v| PersistedVolume {
                    volume_id: v.volume_id.clone(),
                    size_bytes: v.size_bytes,
                })
                .collect(),
            policy_revision: cfg
                .policy_bundle
                .as_ref()
                .map_or(active_policy_rev, |b| b.revision),
        }
    }
}

pub(crate) fn node_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join("oquenad/node-config.json")
}

pub(crate) fn policy_bundle_path(state_dir: &Path) -> PathBuf {
    state_dir.join("oquenad/policy-bundle.json")
}

pub(crate) fn policy_revision_floor_path(state_dir: &Path) -> PathBuf {
    state_dir.join("oquenad/policy-revision.json")
}

pub(crate) fn break_glass_replay_path(state_dir: &Path) -> PathBuf {
    state_dir.join("oquenad/break-glass-replay.json")
}

pub(super) fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_regular_file_bounded_opt(path, max_bytes)?
        .ok_or_else(|| format!("file '{}' does not exist", path.display()))
}

pub(super) fn read_regular_file_bounded_opt(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("open '{}': {err}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(format!(
            "'{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(Some(buf))
}

pub(super) fn atomic_write_bytes_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_PERSISTED_CONFIG_BYTES {
        return Err(format!(
            "refusing to write '{}' ({} bytes exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes)",
            path.display(),
            bytes.len()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create dir '{}': {e}", parent.display()))?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "parent '{}' is symlink or non-directory",
                parent.display()
            ));
        }
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    create_marker_file_atomic(path, bytes, 0o600)
        .map_err(|e| format!("atomic write '{}': {e}", path.display()))
}

pub(super) fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("path '{}' has no file name", path.display()))?;
    let dir_fd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "open parent dir '{}' (refusing symlink): {err}",
                parent.display()
            ));
        }
    };
    match statat_kind_nofollow(dir_fd.as_fd(), OsStr::new(file_name)) {
        Ok(EntryKind::RegularFile) => {
            unlinkat_in_dir(dir_fd.as_fd(), OsStr::new(file_name), false)
                .map_err(|e| format!("remove '{}': {e}", path.display()))?;
            fsync_dir(dir_fd.as_fd())
                .map_err(|e| format!("fsync parent dir '{}': {e}", parent.display()))
        }
        Ok(other) => Err(format!(
            "refused non-regular entry ({other:?}) at '{}'",
            path.display()
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("stat '{}': {err}", path.display())),
    }
}

pub(crate) fn validate_iface_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(format!("invalid network interface name '{name}'"));
    }
    Ok(())
}

pub(crate) fn validate_cidr(cidr: &str) -> Result<(), String> {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return Err(format!("invalid CIDR address '{cidr}'"));
    };
    let ip: IpAddr = addr_str
        .parse()
        .map_err(|_| format!("invalid CIDR address '{cidr}'"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid CIDR prefix '{cidr}'"))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(format!("CIDR prefix out of range in '{cidr}'"));
    }
    Ok(())
}

pub(super) fn validate_wg_pubkey_b64(key_b64: &str) -> Result<[u8; 32], String> {
    if key_b64.is_empty() || key_b64 != key_b64.trim() {
        return Err("invalid WireGuard public key".to_owned());
    }
    let decoded = decode_base64_standard(key_b64)?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "WireGuard public key must decode to 32 bytes".to_owned())?;
    if encode_base64_standard(&arr) != key_b64 {
        return Err("non-canonical Base64 WireGuard public key".to_owned());
    }
    if arr.iter().all(|&b| b == 0) {
        return Err("all-zero WireGuard public key rejected".to_owned());
    }
    Ok(arr)
}

pub(super) fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint != endpoint.trim()
        || endpoint.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid peer endpoint '{endpoint}'"));
    }
    let port_str = if let Some(after_bracket) = endpoint.strip_prefix('[') {
        let Some((ip_str, p_str)) = after_bracket.split_once("]:") else {
            return Err(format!("invalid peer endpoint '{endpoint}'"));
        };
        ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 endpoint '{endpoint}'"))?;
        p_str
    } else {
        let Some((host, p_str)) = endpoint.split_once(':') else {
            return Err(format!("invalid peer endpoint '{endpoint}'"));
        };
        if host.is_empty() || (host.parse::<Ipv4Addr>().is_err() && !is_valid_hostname(host)) {
            return Err(format!("invalid endpoint host in '{endpoint}'"));
        }
        p_str
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid endpoint port in '{endpoint}'"))?;
    if port == 0 {
        return Err(format!("endpoint port must be non-zero in '{endpoint}'"));
    }
    Ok(())
}

pub(super) fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(super) fn validate_volume_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid volume_id '{id}'"));
    }
    Ok(())
}

pub(super) fn decode_ed25519_pubkey(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Zeroizing::new(Vec::with_capacity(32));
        for pair in trimmed.as_bytes().as_chunks::<2>().0 {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        let arr: [u8; 32] = out
            .as_slice()
            .try_into()
            .map_err(|_| "Ed25519 key must be 32 bytes".to_owned())?;
        return Ok(arr);
    }
    let decoded = Zeroizing::new(decode_base64_standard(trimmed)?);
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| format!("Ed25519 key must be 32 bytes, got {}", decoded.len()))?;
    Ok(arr)
}

pub(super) fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex digit".to_owned()),
    }
}

pub(crate) fn decode_base64_standard(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let num_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let pad = match (chunk[2] == b'=', chunk[3] == b'=') {
            (true, true) if is_last => 2,
            (false, true) if is_last => 1,
            (false, false) => 0,
            _ => return Err("invalid base64 padding".to_owned()),
        };
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if pad == 0 {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            } else if (c & 0x03) != 0 {
                return Err("non-zero base64 padding bits".to_owned());
            }
        } else if (b & 0x0F) != 0 {
            return Err("non-zero base64 padding bits".to_owned());
        }
    }
    Ok(out)
}

pub(super) fn b64_val(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character".to_owned()),
    }
}

pub(crate) fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let idx0 = usize::from(b0 >> 2);
        let idx1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let idx2 = usize::from(((b1 & 0x0F) << 2) | (b2 >> 6));
        let idx3 = usize::from(b2 & 0x3F);
        out.push(char::from(TABLE[idx0]));
        out.push(char::from(TABLE[idx1]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[idx2]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[idx3]));
        } else {
            out.push('=');
        }
    }
    out
}
