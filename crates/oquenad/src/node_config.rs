// SPDX-License-Identifier: Apache-2.0
//! Declarative `NodeConfig` reconciliation, sysctl allowlist, and signed Cedar policy bundles (`#18`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use ibitus_cotis_rt::dirfs::create_marker_file_atomic;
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

const BACKEND_RPC_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_BREAK_GLASS_TTL_SECS: i64 = 900;
const MAX_NODE_CONFIG_SYSCTLS: usize = 64;
const MAX_NODE_CONFIG_INTERFACES: usize = 32;
const MAX_NODE_CONFIG_CIDRS_PER_IFACE: usize = 32;
const MAX_NODE_CONFIG_DNS_PER_IFACE: usize = 16;
const MAX_NODE_CONFIG_WG_PEERS: usize = 256;
const MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER: usize = 64;
const MAX_NODE_CONFIG_VOLUMES: usize = 64;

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
struct DiskBreakGlassApproverEntry {
    spiffe_id: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskTrustAnchorsWrapper {
    #[serde(default)]
    signers: BTreeMap<String, String>,
    #[serde(default)]
    break_glass_approvers: BTreeMap<String, DiskBreakGlassApproverEntry>,
}

fn parse_break_glass_key_map(
    raw_map: BTreeMap<String, DiskBreakGlassApproverEntry>,
) -> Result<BTreeMap<String, BreakGlassApproverKey>, String> {
    let mut out = BTreeMap::new();
    for (key_id, entry) in raw_map {
        let trimmed_id = key_id.trim();
        if trimmed_id.is_empty() || trimmed_id.len() > 128 || trimmed_id.contains('\0') {
            return Err(format!(
                "invalid break-glass key_id '{key_id}' in trust anchors"
            ));
        }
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

fn parse_ed25519_key_map(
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

/// Strict allowlist of tunable runtime sysctl keys and inclusive integer bounds.
#[derive(Debug, Clone, Copy)]
struct SysctlSpec {
    key: &'static str,
    min: u64,
    max: u64,
}

const SYSCTL_ALLOWLIST: &[SysctlSpec] = &[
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

fn sysctl_path_under_sysroot(sysroot: &Path, key: &str) -> Result<PathBuf, String> {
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

fn reject_if_symlink(path: &Path) -> Result<(), String> {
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

fn read_sysctl_value(sysroot: &Path, key: &str) -> Result<Option<String>, String> {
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

fn write_sysctl_value(sysroot: &Path, key: &str, value: &str) -> Result<(), String> {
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

fn push_len_prefixed(msg: &mut Vec<u8>, value: &str, label: &str) -> Result<(), String> {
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

/// Inputs bound into the canonical Ed25519 signing envelope for [`BreakGlassApproval`].
#[derive(Debug, Clone, Copy)]
pub struct BreakGlassSigningInput<'a> {
    /// Sovereign node SPIFFE trust domain.
    pub trust_domain: &'a str,
    /// Sovereign node identifier.
    pub node_id: &'a str,
    /// Policy bundle revision authorized by this break-glass approval.
    pub revision: u64,
    /// Cedar policy source bound to the approval.
    pub policy_cedar: &'a str,
    /// Policy bundle `issued_unix_ms`.
    pub issued_unix_ms: u64,
    /// Policy bundle `expires_unix_ms`.
    pub expires_unix_ms: u64,
    /// Approving operator SPIFFE URI.
    pub approver_spiffe: &'a str,
    /// Approving operator key identifier in `break_glass_approvers`.
    pub key_id: &'a str,
    /// Incident or change ticket identifier (single-use, persisted in replay store).
    pub ticket_id: &'a str,
    /// Approval timestamp in Unix milliseconds.
    pub approved_unix_ms: u64,
}

/// Builds the domain-separated canonical message signed for [`SignedPolicyBundle`], binding
/// `trust_domain`, `node_id`, `revision`, `sha256(policy_cedar)`, timestamps, and `requires_break_glass`.
pub fn canonical_policy_bundle_signing_message(
    trust_domain: &str,
    node_id: &str,
    revision: u64,
    policy_cedar: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    requires_break_glass: bool,
) -> Result<Vec<u8>, String> {
    let cedar_hash = digest::digest(&digest::SHA256, policy_cedar.as_bytes());
    let mut msg = Vec::with_capacity(
        POLICY_BUNDLE_DOMAIN.len()
            + 4
            + trust_domain.len()
            + 4
            + node_id.len()
            + 8
            + 32
            + 8
            + 8
            + 1,
    );
    msg.extend_from_slice(POLICY_BUNDLE_DOMAIN);
    push_len_prefixed(&mut msg, trust_domain, "trust_domain")?;
    push_len_prefixed(&mut msg, node_id, "node_id")?;
    msg.extend_from_slice(&revision.to_be_bytes());
    msg.extend_from_slice(cedar_hash.as_ref());
    msg.extend_from_slice(&issued_unix_ms.to_be_bytes());
    msg.extend_from_slice(&expires_unix_ms.to_be_bytes());
    msg.push(u8::from(requires_break_glass));
    Ok(msg)
}

/// Builds the domain-separated canonical message signed for [`BreakGlassApproval`], binding
/// `trust_domain`, `node_id`, `revision`, `sha256(policy_cedar)`, bundle validity window,
/// approver identity, `key_id`, `ticket_id`, and `approved_unix_ms`.
pub fn canonical_break_glass_signing_message(
    input: &BreakGlassSigningInput<'_>,
) -> Result<Vec<u8>, String> {
    let cedar_hash = digest::digest(&digest::SHA256, input.policy_cedar.as_bytes());
    let mut msg = Vec::with_capacity(
        BREAK_GLASS_DOMAIN.len()
            + 4
            + input.trust_domain.len()
            + 4
            + input.node_id.len()
            + 8
            + 32
            + 8
            + 8
            + 4
            + input.approver_spiffe.len()
            + 4
            + input.key_id.len()
            + 4
            + input.ticket_id.len()
            + 8,
    );
    msg.extend_from_slice(BREAK_GLASS_DOMAIN);
    push_len_prefixed(&mut msg, input.trust_domain, "trust_domain")?;
    push_len_prefixed(&mut msg, input.node_id, "node_id")?;
    msg.extend_from_slice(&input.revision.to_be_bytes());
    msg.extend_from_slice(cedar_hash.as_ref());
    msg.extend_from_slice(&input.issued_unix_ms.to_be_bytes());
    msg.extend_from_slice(&input.expires_unix_ms.to_be_bytes());
    push_len_prefixed(&mut msg, input.approver_spiffe, "approver_spiffe")?;
    push_len_prefixed(&mut msg, input.key_id, "key_id")?;
    push_len_prefixed(&mut msg, input.ticket_id, "ticket_id")?;
    msg.extend_from_slice(&input.approved_unix_ms.to_be_bytes());
    Ok(msg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedBreakGlassApproval {
    approver_trust_domain: String,
    approver_path: String,
    key_id: String,
    ticket_id: String,
    approved_unix_ms: u64,
    signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPolicyBundle {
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
struct PersistedSysctl {
    key: String,
    value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedInterface {
    name: String,
    mtu: u32,
    cidr_addrs: Vec<String>,
    vlan_id: u32,
    dhcp_v4: bool,
    slaac_v6: bool,
    dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedWgPeer {
    interface_name: String,
    peer_public_key_b64: String,
    endpoint: String,
    allowed_ips: Vec<String>,
    persistent_keepalive_secs: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedVolume {
    volume_id: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedNodeConfig {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPolicyRevisionFloor {
    min_revision: u64,
}

fn load_policy_revision_floor(state_dir: &Path) -> Result<u64, String> {
    let path = policy_revision_floor_path(state_dir);
    let Some(bytes) = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)? else {
        return Ok(0);
    };
    let parsed = serde_json::from_slice::<PersistedPolicyRevisionFloor>(&bytes).map_err(|e| {
        format!(
            "corrupt persisted policy revision floor '{}': {e}",
            path.display()
        )
    })?;
    Ok(parsed.min_revision)
}

fn persist_policy_revision_floor(
    state_dir: &Path,
    revision: u64,
    allow_decrease: bool,
) -> Result<u64, String> {
    let path = policy_revision_floor_path(state_dir);
    let effective = if allow_decrease {
        if revision == 0 {
            remove_file_if_exists(&path)?;
            return Ok(0);
        }
        revision
    } else {
        let existing = load_policy_revision_floor(state_dir)?;
        existing.max(revision)
    };
    if effective == 0 {
        return Ok(0);
    }
    let payload = PersistedPolicyRevisionFloor {
        min_revision: effective,
    };
    let mut encoded = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("serialize revision floor: {e}"))?;
    encoded.push(b'\n');
    atomic_write_bytes_0600(&path, &encoded)?;
    Ok(effective)
}

/// Loads `<state_dir>/oquenad/policy-revision.json` and raises `state.active_policy_revision`
/// monotonically without touching `state.evaluator`.
pub(crate) fn sync_policy_revision_floor_for_state(state: &NodeState) -> Result<u64, String> {
    let floor = load_policy_revision_floor(&state.state_dir)?;
    let merged = state
        .active_policy_revision
        .fetch_max(floor, Ordering::SeqCst)
        .max(floor);
    Ok(merged)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BreakGlassReplayEntry {
    ticket_id: String,
    approver_pubkey_hex: String,
    bundle_revision: u64,
    expires_unix_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BreakGlassReplayStore {
    #[serde(default)]
    entries: Vec<BreakGlassReplayEntry>,
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn load_break_glass_replay_store(state_dir: &Path) -> Result<BreakGlassReplayStore, String> {
    let path = break_glass_replay_path(state_dir);
    let Some(bytes) = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)? else {
        return Ok(BreakGlassReplayStore::default());
    };
    serde_json::from_slice::<BreakGlassReplayStore>(&bytes)
        .map_err(|e| format!("corrupt break-glass replay store '{}': {e}", path.display()))
}

#[derive(Debug, Clone)]
struct VerifiedBreakGlassApproval {
    approver_spiffe: String,
    pubkey_bytes: [u8; 32],
    ticket_id: String,
}

fn check_break_glass_replay(
    state_dir: &Path,
    verified: &[VerifiedBreakGlassApproval],
    now_ms: u64,
) -> Result<(), Status> {
    let store = load_break_glass_replay_store(state_dir)
        .map_err(|e| Status::internal(format!("break-glass replay store error: {e}")))?;
    let active_tickets: HashSet<&str> = store
        .entries
        .iter()
        .filter(|e| e.expires_unix_ms > now_ms)
        .map(|e| e.ticket_id.as_str())
        .collect();
    for v in verified {
        if active_tickets.contains(v.ticket_id.as_str()) {
            return Err(Status::failed_precondition(format!(
                "break-glass ticket '{}' has already been consumed (replay rejected)",
                v.ticket_id
            )));
        }
    }
    Ok(())
}

fn record_break_glass_replay(
    state_dir: &Path,
    verified: &[VerifiedBreakGlassApproval],
    bundle_revision: u64,
    bundle_expires_unix_ms: u64,
    now_ms: u64,
) -> Result<(), String> {
    if verified.is_empty() {
        return Ok(());
    }
    let mut store = load_break_glass_replay_store(state_dir)?;
    store.entries.retain(|e| e.expires_unix_ms > now_ms);
    let existing_tickets: HashSet<String> =
        store.entries.iter().map(|e| e.ticket_id.clone()).collect();
    for v in verified {
        if existing_tickets.contains(&v.ticket_id) {
            return Err(format!(
                "break-glass ticket '{}' has already been consumed (replay rejected)",
                v.ticket_id
            ));
        }
    }
    let retention_until =
        bundle_expires_unix_ms.max(now_ms.saturating_add(BREAK_GLASS_REPLAY_RETENTION_MS));
    if store.entries.len().saturating_add(verified.len()) > MAX_BREAK_GLASS_REPLAY_ENTRIES {
        return Err(format!(
            "break-glass replay store exceeded capacity ({MAX_BREAK_GLASS_REPLAY_ENTRIES} entries)"
        ));
    }
    for v in verified {
        store.entries.push(BreakGlassReplayEntry {
            ticket_id: v.ticket_id.clone(),
            approver_pubkey_hex: hex_encode_lower(&v.pubkey_bytes),
            bundle_revision,
            expires_unix_ms: retention_until,
        });
    }
    let path = break_glass_replay_path(state_dir);
    let mut encoded =
        serde_json::to_vec_pretty(&store).map_err(|e| format!("serialize replay store: {e}"))?;
    encoded.push(b'\n');
    atomic_write_bytes_0600(&path, &encoded)
}

fn load_persisted_node_config(state_dir: &Path) -> Result<Option<PersistedNodeConfig>, Status> {
    let path = node_config_path(state_dir);
    match read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES) {
        Ok(Some(bytes)) => {
            let parsed = serde_json::from_slice::<PersistedNodeConfig>(&bytes).map_err(|e| {
                Status::internal(format!(
                    "corrupt persisted node-config '{}': {e}",
                    path.display()
                ))
            })?;
            Ok(Some(parsed))
        }
        Ok(None) => Ok(None),
        Err(err) => Err(Status::internal(err)),
    }
}

enum CompiledBundleStatus {
    Active(Arc<PolicyEvaluator>),
    Expired,
}

fn verify_policy_bundle_signature_and_compile(
    bundle: &SignedPolicyBundle,
    anchors: &PolicyTrustAnchors,
    trust_domain: &str,
    node_id: &str,
    now_ms: u64,
) -> Result<CompiledBundleStatus, Status> {
    if anchors.is_empty() {
        return Err(Status::failed_precondition(
            "policy trust anchors are not configured (fail-closed)",
        ));
    }
    if bundle.revision == 0 {
        return Err(Status::failed_precondition(
            "policy bundle revision must be strictly positive",
        ));
    }
    if bundle.policy_cedar.len() > MAX_POLICY_CEDAR_BYTES {
        return Err(Status::invalid_argument(format!(
            "policy_cedar exceeds maximum {MAX_POLICY_CEDAR_BYTES} bytes"
        )));
    }
    if !bundle.signature_algorithm.eq_ignore_ascii_case("ed25519") {
        return Err(Status::invalid_argument(format!(
            "unsupported signature_algorithm '{}' (expected 'ed25519')",
            bundle.signature_algorithm
        )));
    }
    let signer_key = anchors.signers.get(&bundle.signer_key_id).ok_or_else(|| {
        Status::permission_denied(format!(
            "unknown policy bundle signer_key_id '{}'",
            bundle.signer_key_id
        ))
    })?;
    if bundle.signature.len() != 64 {
        return Err(Status::permission_denied(
            "policy bundle Ed25519 signature must be 64 bytes",
        ));
    }
    if bundle.issued_unix_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(Status::invalid_argument(format!(
            "policy bundle issued_unix_ms {} is too far in the future (now={now_ms})",
            bundle.issued_unix_ms
        )));
    }
    let requires_break_glass = !bundle.break_glass_approvals.is_empty();
    if requires_break_glass && (bundle.issued_unix_ms == 0 || bundle.expires_unix_ms == 0) {
        return Err(Status::invalid_argument(
            "break-glass policy bundle requires positive issued_unix_ms and expires_unix_ms",
        ));
    }
    if bundle.issued_unix_ms > 0 && bundle.expires_unix_ms == 0 {
        return Err(Status::invalid_argument(
            "policy bundle expires_unix_ms must be positive when issued_unix_ms is set",
        ));
    }
    if bundle.expires_unix_ms > 0
        && bundle.issued_unix_ms > 0
        && bundle.expires_unix_ms <= bundle.issued_unix_ms
    {
        return Err(Status::invalid_argument(
            "policy bundle expires_unix_ms must be greater than issued_unix_ms",
        ));
    }

    let msg = canonical_policy_bundle_signing_message(
        trust_domain,
        node_id,
        bundle.revision,
        &bundle.policy_cedar,
        bundle.issued_unix_ms,
        bundle.expires_unix_ms,
        requires_break_glass,
    )
    .map_err(Status::invalid_argument)?;
    UnparsedPublicKey::new(&ED25519, signer_key)
        .verify(&msg, &bundle.signature)
        .map_err(|_| {
            Status::permission_denied("policy bundle Ed25519 signature verification failed")
        })?;

    if bundle.expires_unix_ms > 0 && bundle.expires_unix_ms <= now_ms {
        return Ok(CompiledBundleStatus::Expired);
    }

    let base = PolicyEvaluator::for_trust_domain(trust_domain)
        .map_err(|e| Status::internal(format!("baseline Cedar evaluator failed: {e}")))?;
    let compiled = base
        .with_additional_policies(&bundle.policy_cedar)
        .map_err(|e| Status::invalid_argument(format!("invalid Cedar policy bundle: {e}")))?;
    Ok(CompiledBundleStatus::Active(Arc::new(compiled)))
}

/// Validates and verifies a `SignedPolicyBundle` against trust anchors, `trust_domain`,
/// `node_id`, `requires_break_glass`, revision monotonicity, expiry, and Cedar schema validation.
///
/// Rejects `expires_unix_ms == 0` whenever `issued_unix_ms > 0` or `break_glass_approvals` is
/// non-empty, and rejects `issued_unix_ms` beyond [`MAX_CLOCK_SKEW_MS`] in the future.
pub fn validate_and_compile_policy_bundle(
    bundle: &SignedPolicyBundle,
    anchors: &PolicyTrustAnchors,
    trust_domain: &str,
    node_id: &str,
    min_exclusive_revision: u64,
    now_ms: u64,
) -> Result<Arc<PolicyEvaluator>, Status> {
    if anchors.is_empty() {
        return Err(Status::failed_precondition(
            "policy trust anchors are not configured (fail-closed)",
        ));
    }
    if bundle.revision == 0 || bundle.revision <= min_exclusive_revision {
        return Err(Status::failed_precondition(format!(
            "policy bundle revision {} must be strictly greater than active revision {min_exclusive_revision}",
            bundle.revision
        )));
    }
    match verify_policy_bundle_signature_and_compile(
        bundle,
        anchors,
        trust_domain,
        node_id,
        now_ms,
    )? {
        CompiledBundleStatus::Active(compiled) => Ok(compiled),
        CompiledBundleStatus::Expired => Err(Status::failed_precondition(format!(
            "policy bundle expired at {} (now={now_ms})",
            bundle.expires_unix_ms
        ))),
    }
}

struct BreakGlassVerificationSummary {
    verified: Vec<VerifiedBreakGlassApproval>,
    ttl_seconds: i64,
}

fn verify_break_glass_approvals_sync(
    bundle: &SignedPolicyBundle,
    anchors: &PolicyTrustAnchors,
    trust_domain: &str,
    node_id: &str,
    now_ms: u64,
) -> Result<BreakGlassVerificationSummary, Status> {
    if bundle.break_glass_approvals.len() > MAX_BREAK_GLASS_APPROVALS {
        return Err(Status::invalid_argument(format!(
            "break_glass_approvals count {} exceeds maximum {MAX_BREAK_GLASS_APPROVALS}",
            bundle.break_glass_approvals.len()
        )));
    }
    if !anchors.has_break_glass_approvers() {
        return Err(Status::failed_precondition(
            "break-glass approver keyring is not configured (fail-closed)",
        ));
    }
    if bundle.issued_unix_ms == 0 {
        return Err(Status::invalid_argument(
            "break-glass policy bundle requires positive issued_unix_ms",
        ));
    }
    if bundle.issued_unix_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(Status::invalid_argument(format!(
            "break-glass policy bundle issued_unix_ms {} is too far in the future (now={now_ms})",
            bundle.issued_unix_ms
        )));
    }
    if bundle.expires_unix_ms <= now_ms {
        return Err(Status::failed_precondition(format!(
            "break-glass policy bundle expired at {} (now={now_ms})",
            bundle.expires_unix_ms
        )));
    }
    if bundle.expires_unix_ms <= bundle.issued_unix_ms {
        return Err(Status::invalid_argument(
            "break-glass policy bundle expires_unix_ms must exceed issued_unix_ms",
        ));
    }
    let effective_ttl_ms =
        (bundle.expires_unix_ms - bundle.issued_unix_ms).max(bundle.expires_unix_ms - now_ms);
    let ttl_seconds = i64::try_from(effective_ttl_ms.div_ceil(1000))
        .map_err(|_| Status::invalid_argument("break-glass TTL overflow"))?;

    let mut verified_approvers: HashSet<String> = HashSet::new();
    let mut verified_pubkeys: HashSet<[u8; 32]> = HashSet::new();
    let mut verified: Vec<VerifiedBreakGlassApproval> = Vec::new();

    for approval in &bundle.break_glass_approvals {
        if let Some(record) = verify_single_break_glass_approval(
            approval,
            bundle,
            anchors,
            trust_domain,
            node_id,
            now_ms,
        ) && !verified_approvers.contains(&record.approver_spiffe)
            && !verified_pubkeys.contains(&record.pubkey_bytes)
        {
            verified_approvers.insert(record.approver_spiffe.clone());
            verified_pubkeys.insert(record.pubkey_bytes);
            verified.push(record);
        }
    }

    Ok(BreakGlassVerificationSummary {
        verified,
        ttl_seconds,
    })
}

fn finalize_break_glass_authorization(
    state: &NodeState,
    ext: &tonic::Extensions,
    bundle: &SignedPolicyBundle,
    summary: BreakGlassVerificationSummary,
    now_ms: u64,
    dry_run: bool,
) -> Result<Vec<VerifiedBreakGlassApproval>, Status> {
    let verified_count = i64::try_from(summary.verified.len()).unwrap_or(0);
    let evaluator = state.active_evaluator_at(now_ms);
    let target = TargetResource::node(&state.node_id, &state.trust_domain);
    let caller_peer = authorize_request_with_context(
        &evaluator,
        ext,
        Action::BreakGlassOverride,
        &target,
        RequestContext::with_break_glass(
            summary.ttl_seconds,
            verified_count,
            REQUIRED_BREAK_GLASS_QUORUM,
        ),
        state.backends.audit_log.as_deref(),
    )?;

    check_break_glass_replay(&state.state_dir, &summary.verified, now_ms)?;

    let mut approvers: Vec<&str> = summary
        .verified
        .iter()
        .map(|v| v.approver_spiffe.as_str())
        .collect();
    approvers.sort_unstable();
    let mut tickets: Vec<&str> = summary
        .verified
        .iter()
        .map(|v| v.ticket_id.as_str())
        .collect();
    tickets.sort_unstable();
    let detail = format!(
        "caller={} revision={} ttl_seconds={} expires_unix_ms={} dry_run={} approvers={} tickets={}",
        caller_peer.spiffe_id,
        bundle.revision,
        summary.ttl_seconds,
        bundle.expires_unix_ms,
        dry_run,
        approvers.join(","),
        tickets.join(","),
    );
    record_cedar_allow(
        state.backends.audit_log.as_deref(),
        &target,
        Action::BreakGlassOverride,
        &detail,
    );
    tracing::warn!(
        caller = %caller_peer.spiffe_id,
        revision = bundle.revision,
        ttl_seconds = summary.ttl_seconds,
        expires_unix_ms = bundle.expires_unix_ms,
        dry_run,
        approvers = %approvers.join(","),
        tickets = %tickets.join(","),
        "granted BreakGlassOverride policy bundle installation"
    );
    Ok(summary.verified)
}

#[cfg(test)]
fn authorize_break_glass_if_present(
    state: &NodeState,
    ext: &tonic::Extensions,
    bundle: &SignedPolicyBundle,
    now_ms: u64,
    dry_run: bool,
) -> Result<Vec<VerifiedBreakGlassApproval>, Status> {
    if bundle.break_glass_approvals.is_empty() {
        return Ok(Vec::new());
    }
    let summary = verify_break_glass_approvals_sync(
        bundle,
        &state.policy_trust_anchors,
        &state.trust_domain,
        &state.node_id,
        now_ms,
    )?;
    finalize_break_glass_authorization(state, ext, bundle, summary, now_ms, dry_run)
}

fn verify_single_break_glass_approval(
    approval: &BreakGlassApproval,
    bundle: &SignedPolicyBundle,
    anchors: &PolicyTrustAnchors,
    expected_trust_domain: &str,
    expected_node_id: &str,
    now_ms: u64,
) -> Option<VerifiedBreakGlassApproval> {
    let ticket_id = approval.ticket_id.trim();
    let key_id = approval.key_id.trim();
    if ticket_id.is_empty()
        || key_id.is_empty()
        || ticket_id.len() > 128
        || key_id.len() > 128
        || approval.ticket_id != ticket_id
        || approval.key_id != key_id
        || ticket_id.bytes().any(|b| b.is_ascii_control())
        || key_id.bytes().any(|b| b.is_ascii_control())
        || approval.approved_unix_ms == 0
        || approval.approved_unix_ms > now_ms
        || now_ms.saturating_sub(approval.approved_unix_ms) > MAX_BREAK_GLASS_APPROVAL_AGE_MS
        || approval.signature.len() != 64
    {
        return None;
    }
    let proto_spiffe = approval.approver.as_ref()?;
    let spiffe = SpiffeId::try_from(proto_spiffe).ok()?;
    if spiffe.trust_domain() != expected_trust_domain {
        return None;
    }
    if spiffe.role_from_path() != Some("operator") {
        return None;
    }
    let approver_entry = anchors.break_glass_approvers.get(key_id)?;
    if spiffe != approver_entry.spiffe_id {
        return None;
    }
    let pub_key = &approver_entry.public_key;
    if anchors
        .signers
        .values()
        .any(|signer_pk| signer_pk == pub_key)
    {
        return None;
    }
    let approver_str = spiffe.to_string();
    let msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
        trust_domain: expected_trust_domain,
        node_id: expected_node_id,
        revision: bundle.revision,
        policy_cedar: &bundle.policy_cedar,
        issued_unix_ms: bundle.issued_unix_ms,
        expires_unix_ms: bundle.expires_unix_ms,
        approver_spiffe: &approver_str,
        key_id,
        ticket_id,
        approved_unix_ms: approval.approved_unix_ms,
    })
    .ok()?;
    UnparsedPublicKey::new(&ED25519, pub_key)
        .verify(&msg, &approval.signature)
        .ok()?;
    Some(VerifiedBreakGlassApproval {
        approver_spiffe: approver_str,
        pubkey_bytes: *pub_key,
        ticket_id: ticket_id.to_owned(),
    })
}

fn verify_persisted_break_glass_if_present(
    proto: &SignedPolicyBundle,
    anchors: &PolicyTrustAnchors,
    trust_domain: &str,
    node_id: &str,
    now_ms: u64,
) -> Result<(), String> {
    if proto.break_glass_approvals.is_empty() {
        return Ok(());
    }
    let summary = verify_break_glass_approvals_sync(proto, anchors, trust_domain, node_id, now_ms)
        .map_err(|s| s.message().to_owned())?;
    if !(1..=MAX_BREAK_GLASS_TTL_SECS).contains(&summary.ttl_seconds) {
        return Err(format!(
            "persisted break-glass TTL {}s outside allowed 1..={MAX_BREAK_GLASS_TTL_SECS}s",
            summary.ttl_seconds
        ));
    }
    let verified_count = i64::try_from(summary.verified.len()).unwrap_or(0);
    if verified_count < REQUIRED_BREAK_GLASS_QUORUM {
        return Err(format!(
            "persisted break-glass approvals ({verified_count}) below required quorum {REQUIRED_BREAK_GLASS_QUORUM}"
        ));
    }
    Ok(())
}

/// Reloads `<state_dir>/oquenad/policy-bundle.json` on startup if it exists and validates
/// cleanly against `state.policy_trust_anchors`. Always loads the persisted revision floor first
/// so missing, corrupt, or expired bundles never reset `active_policy_revision` to `0`.
pub(crate) fn reload_persisted_policy_bundle_for_state(state: &NodeState) -> Result<bool, String> {
    let floor = sync_policy_revision_floor_for_state(state)?;
    let path = policy_bundle_path(&state.state_dir);
    let Some(raw) = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)? else {
        return Ok(false);
    };
    if state.policy_trust_anchors.is_empty() {
        return Err(
            "persisted policy-bundle.json present but --policy-trust-anchors is empty".to_owned(),
        );
    }
    let persisted: PersistedPolicyBundle = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse persisted policy bundle '{}': {e}", path.display()))?;
    let proto = persisted.to_proto()?;
    let now_ms = now_unix_ms();
    let min_exclusive = floor.saturating_sub(1);
    let compiled = validate_and_compile_policy_bundle(
        &proto,
        &state.policy_trust_anchors,
        &state.trust_domain,
        &state.node_id,
        min_exclusive,
        now_ms,
    )
    .map_err(|s| s.message().to_owned())?;
    verify_persisted_break_glass_if_present(
        &proto,
        &state.policy_trust_anchors,
        &state.trust_domain,
        &state.node_id,
        now_ms,
    )?;
    let next_rev = persist_policy_revision_floor(&state.state_dir, proto.revision, false)?;
    swap_evaluator(state, compiled, next_rev, proto.expires_unix_ms)?;
    Ok(true)
}

fn swap_evaluator(
    state: &NodeState,
    next: Arc<PolicyEvaluator>,
    revision: u64,
    expires_unix_ms: u64,
) -> Result<(), String> {
    let mut guard = state
        .evaluator
        .write()
        .map_err(|_| "evaluator RwLock poisoned".to_owned())?;
    *guard = next;
    state
        .active_policy_revision
        .store(revision, Ordering::SeqCst);
    state
        .active_policy_expires_unix_ms
        .store(expires_unix_ms, Ordering::SeqCst);
    Ok(())
}

/// Validates a declarative `NodeConfig` against schema, node identity, sysctl allowlist,
/// network interface parameters, WireGuard peer parameters, and volume specs.
pub fn validate_node_config(cfg: &NodeConfig, state: &NodeState) -> Result<(), Status> {
    if cfg.schema_version != NODE_CONFIG_SCHEMA_VERSION {
        return Err(Status::invalid_argument(format!(
            "unsupported NodeConfig schema_version {} (expected {NODE_CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        )));
    }
    if cfg.node_id != state.node_id {
        return Err(Status::invalid_argument(format!(
            "NodeConfig node_id '{}' does not match sovereign node '{}'",
            cfg.node_id, state.node_id
        )));
    }
    if cfg.trust_domain != state.trust_domain {
        return Err(Status::invalid_argument(format!(
            "NodeConfig trust_domain '{}' does not match node trust_domain '{}'",
            cfg.trust_domain, state.trust_domain
        )));
    }

    if cfg.sysctls.len() > MAX_NODE_CONFIG_SYSCTLS {
        return Err(Status::invalid_argument(format!(
            "sysctls count {} exceeds maximum {MAX_NODE_CONFIG_SYSCTLS}",
            cfg.sysctls.len()
        )));
    }
    if cfg.interfaces.len() > MAX_NODE_CONFIG_INTERFACES {
        return Err(Status::invalid_argument(format!(
            "interfaces count {} exceeds maximum {MAX_NODE_CONFIG_INTERFACES}",
            cfg.interfaces.len()
        )));
    }
    if cfg.wireguard_peers.len() > MAX_NODE_CONFIG_WG_PEERS {
        return Err(Status::invalid_argument(format!(
            "wireguard_peers count {} exceeds maximum {MAX_NODE_CONFIG_WG_PEERS}",
            cfg.wireguard_peers.len()
        )));
    }
    if cfg.volumes.len() > MAX_NODE_CONFIG_VOLUMES {
        return Err(Status::invalid_argument(format!(
            "volumes count {} exceeds maximum {MAX_NODE_CONFIG_VOLUMES}",
            cfg.volumes.len()
        )));
    }

    let mut seen_sysctls = HashSet::with_capacity(cfg.sysctls.len());
    for entry in &cfg.sysctls {
        validate_sysctl_entry(&entry.key, &entry.value).map_err(Status::invalid_argument)?;
        if !seen_sysctls.insert(entry.key.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate sysctl key '{}'",
                entry.key
            )));
        }
    }

    let mut seen_ifaces = HashSet::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        validate_iface_name(&iface.name).map_err(Status::invalid_argument)?;
        if !seen_ifaces.insert(iface.name.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate interface '{}'",
                iface.name
            )));
        }
        validate_mtu(iface.mtu).map_err(|e| Status::invalid_argument(e.to_string()))?;
        validate_vlan_id(iface.vlan_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        if iface.cidr_addrs.len() > MAX_NODE_CONFIG_CIDRS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "cidr_addrs count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_CIDRS_PER_IFACE}",
                iface.cidr_addrs.len(),
                iface.name
            )));
        }
        if iface.dns_servers.len() > MAX_NODE_CONFIG_DNS_PER_IFACE {
            return Err(Status::invalid_argument(format!(
                "dns_servers count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_DNS_PER_IFACE}",
                iface.dns_servers.len(),
                iface.name
            )));
        }
        for cidr in &iface.cidr_addrs {
            validate_cidr(cidr).map_err(Status::invalid_argument)?;
        }
        for dns in &iface.dns_servers {
            dns.parse::<IpAddr>().map_err(|_| {
                Status::invalid_argument(format!(
                    "invalid DNS server IP '{dns}' on interface '{}'",
                    iface.name
                ))
            })?;
        }
    }

    let mut seen_peers = HashSet::with_capacity(cfg.wireguard_peers.len());
    for peer in &cfg.wireguard_peers {
        validate_iface_name(&peer.interface_name).map_err(Status::invalid_argument)?;
        validate_wg_pubkey_b64(&peer.peer_public_key_b64).map_err(Status::invalid_argument)?;
        if !peer.endpoint.is_empty() {
            validate_endpoint(&peer.endpoint).map_err(Status::invalid_argument)?;
        }
        if peer.allowed_ips.len() > MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER {
            return Err(Status::invalid_argument(format!(
                "allowed_ips count {} on '{}' exceeds maximum {MAX_NODE_CONFIG_ALLOWED_IPS_PER_PEER}",
                peer.allowed_ips.len(),
                peer.interface_name
            )));
        }
        for cidr in &peer.allowed_ips {
            validate_cidr(cidr).map_err(Status::invalid_argument)?;
        }
        if peer.persistent_keepalive_secs > u32::from(u16::MAX) {
            return Err(Status::invalid_argument(format!(
                "persistent_keepalive_secs {} exceeds {}",
                peer.persistent_keepalive_secs,
                u16::MAX
            )));
        }
        if !seen_peers.insert((
            peer.interface_name.as_str(),
            peer.peer_public_key_b64.as_str(),
        )) {
            return Err(Status::invalid_argument(format!(
                "duplicate WireGuard peer '{}' on '{}'",
                peer.peer_public_key_b64, peer.interface_name
            )));
        }
    }

    let mut seen_vols = HashSet::with_capacity(cfg.volumes.len());
    for vol in &cfg.volumes {
        validate_volume_id(&vol.volume_id).map_err(Status::invalid_argument)?;
        if vol.size_bytes == 0 {
            return Err(Status::invalid_argument(format!(
                "volume '{}' size_bytes must be strictly positive",
                vol.volume_id
            )));
        }
        if !seen_vols.insert(vol.volume_id.as_str()) {
            return Err(Status::invalid_argument(format!(
                "duplicate volume_id '{}'",
                vol.volume_id
            )));
        }
    }

    Ok(())
}

/// Computes drift between `desired` and live node state (`DiffNodeConfig`).
pub(crate) async fn diff_node_config(
    state: &NodeState,
    ext: &tonic::Extensions,
    req: DiffNodeConfigRequest,
) -> Result<DiffNodeConfigResponse, Status> {
    let desired = req
        .desired
        .ok_or_else(|| Status::invalid_argument("DiffNodeConfigRequest.desired is required"))?;
    validate_node_config(&desired, state)?;
    let (drifts, _) = compute_drifts(state, ext, &desired, Action::PisanRead).await?;
    Ok(DiffNodeConfigResponse {
        in_sync: drifts.is_empty(),
        drifts,
    })
}

type SysctlChange = (String, String, String);

struct DriftSnapshot {
    sysctls_to_apply: Vec<SysctlChange>,
    live_interfaces: Vec<NetworkInterface>,
    previous_persisted: Option<PersistedNodeConfig>,
    live_volumes: Vec<VolumeRecord>,
}

async fn compute_drifts(
    state: &NodeState,
    ext: &tonic::Extensions,
    desired: &NodeConfig,
    wg_authz_action: Action,
) -> Result<(Vec<ConfigDriftItem>, DriftSnapshot), Status> {
    let mut drifts = Vec::new();

    let sysroot = state.telemetry_sysroot.clone();
    let sysctl_entries = desired.sysctls.clone();
    let (sysctl_drifts, sysctls_to_apply) =
        tokio::task::spawn_blocking(move || compute_sysctl_drifts(&sysroot, &sysctl_entries))
            .await
            .map_err(|e| Status::internal(format!("sysctl diff task failed: {e}")))?
            .map_err(Status::invalid_argument)?;
    drifts.extend(sysctl_drifts);

    let state_dir_clone = state.state_dir.clone();
    let previous_persisted =
        tokio::task::spawn_blocking(move || load_persisted_node_config(&state_dir_clone))
            .await
            .map_err(|e| Status::internal(format!("node-config load task failed: {e}")))??;

    if desired.interfaces.is_empty()
        && desired.wireguard_peers.is_empty()
        && previous_persisted
            .as_ref()
            .is_some_and(|p| !p.wireguard_peers.is_empty())
    {
        state.authorize_node(ext, wg_authz_action)?;
    }

    let live_interfaces = if !desired.interfaces.is_empty() {
        let ch = state
            .backend_pool
            .channel(&state.backends.pisand, "pisand")?;
        let resp = tokio::time::timeout(
            BACKEND_RPC_TIMEOUT,
            PisanServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .list_interfaces(ListInterfacesRequest {}),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("pisand ListInterfaces timed out"))?
        .map_err(|e| Status::new(e.code(), e.message().to_owned()))?;
        resp.into_inner().interfaces
    } else {
        Vec::new()
    };

    compute_interface_drifts(
        &desired.interfaces,
        &live_interfaces,
        previous_persisted.as_ref(),
        &mut drifts,
    );

    compute_wireguard_drifts(
        &desired.wireguard_peers,
        previous_persisted.as_ref(),
        &mut drifts,
    );

    let live_volumes = if !desired.volumes.is_empty() {
        let ch = state
            .backend_pool
            .channel(&state.backends.pisasud, "pisasud")?;
        let resp = tokio::time::timeout(
            BACKEND_RPC_TIMEOUT,
            StorageServiceClient::new(ch)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .list_volumes(ListVolumesRequest {}),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("pisasud ListVolumes timed out"))?
        .map_err(|e| Status::new(e.code(), e.message().to_owned()))?;
        resp.into_inner().volumes
    } else {
        Vec::new()
    };

    compute_volume_drifts(&desired.volumes, &live_volumes, &mut drifts);

    if let Some(bundle) = desired.policy_bundle.as_ref() {
        let active_rev = state.active_policy_revision.load(Ordering::SeqCst);
        if bundle.revision != active_rev {
            let action = if bundle.revision > active_rev {
                "install"
            } else {
                "reject_rollback"
            };
            drifts.push(ConfigDriftItem {
                field_path: "policy_bundle.revision".to_owned(),
                current_value: active_rev.to_string(),
                desired_value: bundle.revision.to_string(),
                action: action.to_owned(),
            });
        }
    }

    Ok((
        drifts,
        DriftSnapshot {
            sysctls_to_apply,
            live_interfaces,
            previous_persisted,
            live_volumes,
        },
    ))
}

fn compute_sysctl_drifts(
    sysroot: &Path,
    desired: &[SysctlEntry],
) -> Result<(Vec<ConfigDriftItem>, Vec<SysctlChange>), String> {
    let mut drifts = Vec::new();
    let mut to_apply = Vec::new();
    for entry in desired {
        let current = read_sysctl_value(sysroot, &entry.key)?;
        let current_str = current.unwrap_or_else(|| "<missing>".to_owned());
        if current_str != entry.value {
            drifts.push(ConfigDriftItem {
                field_path: format!("sysctls.{}", entry.key),
                current_value: current_str.clone(),
                desired_value: entry.value.clone(),
                action: "update".to_owned(),
            });
            to_apply.push((entry.key.clone(), current_str, entry.value.clone()));
        }
    }
    Ok((drifts, to_apply))
}

fn compute_interface_drifts(
    desired: &[NodeConfigInterface],
    live: &[NetworkInterface],
    previous: Option<&PersistedNodeConfig>,
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let live_map: HashMap<&str, &NetworkInterface> =
        live.iter().map(|i| (i.name.as_str(), i)).collect();
    let prev_map: HashMap<&str, &PersistedInterface> = previous
        .map(|p| p.interfaces.iter().map(|i| (i.name.as_str(), i)).collect())
        .unwrap_or_default();

    for iface in desired {
        let Some(cur) = live_map.get(iface.name.as_str()) else {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{}", iface.name),
                current_value: "<missing>".to_owned(),
                desired_value: format!("mtu={} vlan={}", iface.mtu, iface.vlan_id),
                action: "create".to_owned(),
            });
            continue;
        };
        if iface.mtu != 0 && cur.mtu != iface.mtu {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{}.mtu", iface.name),
                current_value: cur.mtu.to_string(),
                desired_value: iface.mtu.to_string(),
                action: "update".to_owned(),
            });
        }
        if !iface.cidr_addrs.is_empty() {
            let cur_set: BTreeSet<&str> = cur.cidr_addrs.iter().map(String::as_str).collect();
            let des_set: BTreeSet<&str> = iface.cidr_addrs.iter().map(String::as_str).collect();
            if cur_set != des_set {
                drifts.push(ConfigDriftItem {
                    field_path: format!("interfaces.{}.cidr_addrs", iface.name),
                    current_value: cur.cidr_addrs.join(","),
                    desired_value: iface.cidr_addrs.join(","),
                    action: "update".to_owned(),
                });
            }
        }
        let prev = prev_map.get(iface.name.as_str());
        let prev_dhcp = prev.is_some_and(|p| p.dhcp_v4);
        let prev_slaac = prev.is_some_and(|p| p.slaac_v6);
        let prev_dns: Vec<&str> = prev
            .map(|p| p.dns_servers.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let des_dns: Vec<&str> = iface.dns_servers.iter().map(String::as_str).collect();
        if (iface.dhcp_v4 && !prev_dhcp)
            || (iface.slaac_v6 && !prev_slaac)
            || (!des_dns.is_empty() && prev_dns != des_dns)
        {
            drifts.push(ConfigDriftItem {
                field_path: format!("interfaces.{}.dynamic", iface.name),
                current_value: format!(
                    "dhcp_v4={prev_dhcp},slaac_v6={prev_slaac},dns={}",
                    prev_dns.join(",")
                ),
                desired_value: format!(
                    "dhcp_v4={},slaac_v6={},dns={}",
                    iface.dhcp_v4,
                    iface.slaac_v6,
                    des_dns.join(",")
                ),
                action: "update".to_owned(),
            });
        }
    }
}

fn compute_wireguard_drifts(
    desired: &[NodeConfigWireGuardPeer],
    previous: Option<&PersistedNodeConfig>,
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let mut prev_map: BTreeMap<(&str, &str), &PersistedWgPeer> = BTreeMap::new();
    if let Some(prev) = previous {
        for p in &prev.wireguard_peers {
            prev_map.insert(
                (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
                p,
            );
        }
    }
    let mut des_map: BTreeMap<(&str, &str), &NodeConfigWireGuardPeer> = BTreeMap::new();
    for p in desired {
        des_map.insert(
            (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
            p,
        );
    }

    for (key, des) in &des_map {
        let field_path = format!("wireguard_peers.{}.{}", key.0, key.1);
        match prev_map.get(key) {
            None => drifts.push(ConfigDriftItem {
                field_path,
                current_value: "<absent>".to_owned(),
                desired_value: format!(
                    "endpoint={},allowed_ips={},keepalive={}",
                    des.endpoint,
                    des.allowed_ips.join(","),
                    des.persistent_keepalive_secs
                ),
                action: "add".to_owned(),
            }),
            Some(cur)
                if cur.endpoint != des.endpoint
                    || cur.allowed_ips != des.allowed_ips
                    || cur.persistent_keepalive_secs != des.persistent_keepalive_secs =>
            {
                drifts.push(ConfigDriftItem {
                    field_path,
                    current_value: format!(
                        "endpoint={},allowed_ips={},keepalive={}",
                        cur.endpoint,
                        cur.allowed_ips.join(","),
                        cur.persistent_keepalive_secs
                    ),
                    desired_value: format!(
                        "endpoint={},allowed_ips={},keepalive={}",
                        des.endpoint,
                        des.allowed_ips.join(","),
                        des.persistent_keepalive_secs
                    ),
                    action: "update".to_owned(),
                });
            }
            Some(_) => {}
        }
    }

    for (key, cur) in &prev_map {
        if !des_map.contains_key(key) {
            drifts.push(ConfigDriftItem {
                field_path: format!("wireguard_peers.{}.{}", key.0, key.1),
                current_value: format!("endpoint={}", cur.endpoint),
                desired_value: "<absent>".to_owned(),
                action: "remove".to_owned(),
            });
        }
    }
}

fn compute_volume_drifts(
    desired: &[NodeConfigVolume],
    live: &[VolumeRecord],
    drifts: &mut Vec<ConfigDriftItem>,
) {
    let live_map: HashMap<&str, &VolumeRecord> =
        live.iter().map(|v| (v.volume_id.as_str(), v)).collect();
    for vol in desired {
        match live_map.get(vol.volume_id.as_str()) {
            None => drifts.push(ConfigDriftItem {
                field_path: format!("volumes.{}", vol.volume_id),
                current_value: "<missing>".to_owned(),
                desired_value: vol.size_bytes.to_string(),
                action: "create".to_owned(),
            }),
            Some(cur) if cur.size_bytes != vol.size_bytes => drifts.push(ConfigDriftItem {
                field_path: format!("volumes.{}.size_bytes", vol.volume_id),
                current_value: cur.size_bytes.to_string(),
                desired_value: vol.size_bytes.to_string(),
                action: "mismatch".to_owned(),
            }),
            Some(_) => {}
        }
    }
}

enum BackendRpcOp {
    ConfigureInterface(ConfigureInterfaceRequest),
    ConfigureWireGuardPeer(ConfigureWireGuardPeerRequest),
    RemoveWireGuardPeer(RemoveWireGuardPeerRequest),
    CreateVolume(CreateVolumeRequest),
    DeleteVolume(DeleteVolumeRequest),
}

struct BackendBridge {
    tx: tokio::sync::mpsc::Sender<(
        BackendRpcOp,
        tokio::sync::oneshot::Sender<Result<(), String>>,
    )>,
}

impl BackendBridge {
    fn spawn(endpoints: BackendEndpoints, pool: Arc<BackendPool>) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            BackendRpcOp,
            tokio::sync::oneshot::Sender<Result<(), String>>,
        )>(16);
        tokio::spawn(async move {
            while let Some((op, reply)) = rx.recv().await {
                let res = dispatch_backend_op(&endpoints, &pool, op).await;
                let _ = reply.send(res);
            }
        });
        Self { tx }
    }

    fn call(&self, op: BackendRpcOp) -> Result<(), String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .blocking_send((op, reply_tx))
            .map_err(|_| "backend RPC bridge task terminated".to_owned())?;
        reply_rx
            .blocking_recv()
            .map_err(|_| "backend RPC bridge dropped response".to_owned())?
    }
}

async fn dispatch_backend_op(
    endpoints: &BackendEndpoints,
    pool: &BackendPool,
    op: BackendRpcOp,
) -> Result<(), String> {
    match op {
        BackendRpcOp::ConfigureInterface(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .configure_interface(req),
            )
            .await
            .map_err(|_| "pisand ConfigureInterface timed out".to_owned())?
            .map_err(|s| format!("ConfigureInterface: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::ConfigureWireGuardPeer(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .configure_wire_guard_peer(req),
            )
            .await
            .map_err(|_| "pisand ConfigureWireGuardPeer timed out".to_owned())?
            .map_err(|s| format!("ConfigureWireGuardPeer: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::RemoveWireGuardPeer(req) => {
            let ch = pool
                .channel(&endpoints.pisand, "pisand")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                PisanServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .remove_wire_guard_peer(req),
            )
            .await
            .map_err(|_| "pisand RemoveWireGuardPeer timed out".to_owned())?
            .map_err(|s| format!("RemoveWireGuardPeer: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::CreateVolume(req) => {
            let ch = pool
                .channel(&endpoints.pisasud, "pisasud")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                StorageServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .create_volume(req),
            )
            .await
            .map_err(|_| "pisasud CreateVolume timed out".to_owned())?
            .map_err(|s| format!("CreateVolume: {}", s.message()))?;
            Ok(())
        }
        BackendRpcOp::DeleteVolume(req) => {
            let ch = pool
                .channel(&endpoints.pisasud, "pisasud")
                .map_err(|s| s.message().to_owned())?;
            tokio::time::timeout(
                BACKEND_RPC_TIMEOUT,
                StorageServiceClient::new(ch)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .delete_volume(req),
            )
            .await
            .map_err(|_| "pisasud DeleteVolume timed out".to_owned())?
            .map_err(|s| format!("DeleteVolume: {}", s.message()))?;
            Ok(())
        }
    }
}

async fn verify_and_compile_policy_for_rpc(
    state: &Arc<NodeState>,
    ext: &tonic::Extensions,
    bundle: &SignedPolicyBundle,
    dry_run: bool,
) -> Result<(Arc<PolicyEvaluator>, Vec<VerifiedBreakGlassApproval>), Status> {
    let now_ms = now_unix_ms();
    let has_bg = !bundle.break_glass_approvals.is_empty();

    let anchors = state.policy_trust_anchors.clone();
    let trust_domain = state.trust_domain.clone();
    let node_id = state.node_id.clone();
    let state_dir = state.state_dir.clone();
    let mem_rev = state.active_policy_revision.load(Ordering::SeqCst);
    let bundle_clone = bundle.clone();

    let (bg_summary, compiled) = tokio::task::spawn_blocking(move || {
        let floor = load_policy_revision_floor(&state_dir)
            .map_err(|e| Status::internal(format!("policy revision floor error: {e}")))?;
        let active_rev = mem_rev.max(floor);
        let bg_summary = if has_bg {
            Some(verify_break_glass_approvals_sync(
                &bundle_clone,
                &anchors,
                &trust_domain,
                &node_id,
                now_ms,
            )?)
        } else {
            None
        };
        let compiled = validate_and_compile_policy_bundle(
            &bundle_clone,
            &anchors,
            &trust_domain,
            &node_id,
            active_rev,
            now_ms,
        )?;
        Ok::<_, Status>((bg_summary, compiled))
    })
    .await
    .map_err(|e| Status::internal(format!("policy verification task failed: {e}")))??;

    let verified_bg = if let Some(summary) = bg_summary {
        finalize_break_glass_authorization(state, ext, bundle, summary, now_ms, dry_run)?
    } else {
        Vec::new()
    };

    Ok((compiled, verified_bg))
}

/// Executes `ApplyNodeConfig` using `tecus` saga `apply_node_config` with ordered reversible steps.
pub(crate) async fn apply_node_config(
    state: &Arc<NodeState>,
    ext: &tonic::Extensions,
    req: ApplyNodeConfigRequest,
) -> Result<ApplyNodeConfigResponse, Status> {
    let desired = req
        .desired
        .ok_or_else(|| Status::invalid_argument("ApplyNodeConfigRequest.desired is required"))?;
    validate_node_config(&desired, state)?;

    let _mutation_guard = state.config_mutation_lock.lock().await;

    // Re-evaluate Cedar authorization under config_mutation_lock to eliminate authz-before-lock TOCTOU.
    state.authorize_node(ext, Action::NodeConfigApply)?;
    if !desired.interfaces.is_empty() || !desired.wireguard_peers.is_empty() {
        state.authorize_node(ext, Action::PisanManage)?;
    }
    if !desired.volumes.is_empty() {
        state.authorize_node(ext, Action::StorageManage)?;
    }
    if desired.policy_bundle.is_some() {
        state.authorize_node(ext, Action::PolicyBundleInstall)?;
    }

    let (drifts, snapshot) = compute_drifts(state, ext, &desired, Action::PisanManage).await?;

    let compiled_policy = if let Some(bundle) = desired.policy_bundle.as_ref() {
        let (compiled, verified_bg) =
            verify_and_compile_policy_for_rpc(state, ext, bundle, req.dry_run).await?;
        Some((bundle.clone(), compiled, verified_bg))
    } else {
        None
    };

    if req.dry_run {
        return Ok(ApplyNodeConfigResponse {
            applied: false,
            saga_id: String::new(),
            drifts,
        });
    }

    // Fail fast before running saga if any requested volume already exists with a mismatched size.
    let live_vol_map: HashMap<&str, &VolumeRecord> = snapshot
        .live_volumes
        .iter()
        .map(|v| (v.volume_id.as_str(), v))
        .collect();
    for vol in &desired.volumes {
        if let Some(cur) = live_vol_map.get(vol.volume_id.as_str())
            && cur.size_bytes != vol.size_bytes
        {
            return Err(Status::failed_precondition(format!(
                "cannot resize existing volume '{}' ({} -> {} bytes)",
                vol.volume_id, cur.size_bytes, vol.size_bytes
            )));
        }
    }

    let bridge = Arc::new(BackendBridge::spawn(
        state.backends.clone(),
        Arc::clone(&state.backend_pool),
    ));

    let sysctl_step = ApplySysctlsStep {
        sysroot: state.telemetry_sysroot.clone(),
        entries: snapshot.sysctls_to_apply,
    };

    let live_iface_map: HashMap<String, NetworkInterface> = snapshot
        .live_interfaces
        .into_iter()
        .map(|i| (i.name.clone(), i))
        .collect();
    let iface_step = ReconcileInterfacesStep {
        bridge: Arc::clone(&bridge),
        desired: desired.interfaces.clone(),
        live_map: live_iface_map,
    };

    let prev_wg = snapshot
        .previous_persisted
        .as_ref()
        .map(|p| p.wireguard_peers.clone())
        .unwrap_or_default();
    let wg_step = ReconcileWireGuardPeersStep {
        bridge: Arc::clone(&bridge),
        desired: desired.wireguard_peers.clone(),
        previous: prev_wg,
    };

    let missing_volumes: Vec<NodeConfigVolume> = desired
        .volumes
        .iter()
        .filter(|v| !live_vol_map.contains_key(v.volume_id.as_str()))
        .cloned()
        .collect();
    let vol_step = ReconcileVolumesStep {
        bridge: Arc::clone(&bridge),
        to_create: missing_volumes,
    };

    let active_rev_snapshot = state.active_policy_revision.load(Ordering::SeqCst);
    let state_clone = Arc::clone(state);
    let state_dir_clone = state.state_dir.clone();
    let (policy_step, persist_step) = tokio::task::spawn_blocking(move || {
        let policy_step = if let Some((bundle, compiled, verified_bg)) = compiled_policy {
            Some(
                InstallPolicyBundleStep::prepare(
                    Arc::clone(&state_clone),
                    bundle,
                    compiled,
                    verified_bg,
                )
                .map_err(Status::internal)?,
            )
        } else {
            None
        };
        let persist_step = PersistNodeConfigStep::prepare(
            state_dir_clone,
            PersistedNodeConfig::from_proto(&desired, active_rev_snapshot),
        )
        .map_err(Status::internal)?;
        Ok::<_, Status>((policy_step, persist_step))
    })
    .await
    .map_err(|e| Status::internal(format!("saga preparation task failed: {e}")))??;

    let outcome = state
        .saga_runner
        .execute_blocking(move |runner| {
            let mut steps: Vec<&dyn SagaStep<ApplySagaCtx>> =
                vec![&sysctl_step, &iface_step, &wg_step, &vol_step];
            if let Some(ref p_step) = policy_step {
                steps.push(p_step);
            }
            steps.push(&persist_step);
            let mut ctx = ApplySagaCtx::default();
            runner.execute("apply_node_config", &steps, &mut ctx)
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "apply_node_config saga execution error");
            Status::internal(format!("apply_node_config failed: {err}"))
        })?;

    if let Some(cause) = outcome.failure_cause {
        return Err(Status::failed_precondition(cause));
    }

    Ok(ApplyNodeConfigResponse {
        applied: true,
        saga_id: outcome.saga_id.to_string(),
        drifts,
    })
}

/// Executes `InstallPolicyBundle` via `tecus` saga `install_policy_bundle`.
pub(crate) async fn install_policy_bundle(
    state: &Arc<NodeState>,
    ext: &tonic::Extensions,
    req: InstallPolicyBundleRequest,
) -> Result<InstallPolicyBundleResponse, Status> {
    let bundle = req
        .bundle
        .ok_or_else(|| Status::invalid_argument("InstallPolicyBundleRequest.bundle is required"))?;

    let _mutation_guard = state.config_mutation_lock.lock().await;

    // Re-evaluate Cedar authorization under config_mutation_lock to eliminate authz-before-lock TOCTOU.
    state.authorize_node(ext, Action::PolicyBundleInstall)?;

    let (compiled, verified_bg) =
        verify_and_compile_policy_for_rpc(state, ext, &bundle, req.dry_run).await?;

    if req.dry_run {
        return Ok(InstallPolicyBundleResponse {
            installed: false,
            active_revision: state.active_policy_revision.load(Ordering::SeqCst),
            saga_id: String::new(),
        });
    }

    let state_clone = Arc::clone(state);
    let bundle_clone = bundle.clone();
    let step = tokio::task::spawn_blocking(move || {
        InstallPolicyBundleStep::prepare(state_clone, bundle_clone, compiled, verified_bg)
            .map_err(Status::internal)
    })
    .await
    .map_err(|e| Status::internal(format!("policy saga preparation failed: {e}")))??;

    let outcome = state
        .saga_runner
        .execute_blocking(move |runner| {
            let mut ctx = ApplySagaCtx::default();
            runner.execute("install_policy_bundle", &[&step], &mut ctx)
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "install_policy_bundle saga failed");
            Status::internal(format!("install_policy_bundle failed: {err}"))
        })?;

    if let Some(cause) = outcome.failure_cause {
        return Err(Status::failed_precondition(cause));
    }

    Ok(InstallPolicyBundleResponse {
        installed: true,
        active_revision: state.active_policy_revision.load(Ordering::SeqCst),
        saga_id: outcome.saga_id.to_string(),
    })
}

#[derive(Default)]
struct ApplySagaCtx {
    applied_sysctls: Vec<(String, String)>,
    previous_ifaces: Vec<ConfigureInterfaceRequest>,
    added_wg_peers: Vec<(String, String)>,
    restored_wg_peers: Vec<ConfigureWireGuardPeerRequest>,
    created_volumes: Vec<String>,
    policy_step_mutated: bool,
    node_config_mutated: bool,
}

struct ApplySysctlsStep {
    sysroot: PathBuf,
    entries: Vec<(String, String, String)>,
}

impl SagaStep<ApplySagaCtx> for ApplySysctlsStep {
    fn name(&self) -> &'static str {
        "apply_sysctls"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for (key, prev, desired) in &self.entries {
            if prev == "<missing>" {
                let _ = self.compensate(ctx);
                return Err(format!("sysctl '{key}' missing under sysroot"));
            }
            if let Err(err) = write_sysctl_value(&self.sysroot, key, desired) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            ctx.applied_sysctls.push((key.clone(), prev.clone()));
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for (key, prev) in ctx.applied_sysctls.iter().rev() {
            if let Err(err) = write_sysctl_value(&self.sysroot, key, prev)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.applied_sysctls.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let items: Vec<serde_json::Value> = self
            .entries
            .iter()
            .filter(|(_, prev, _)| prev != "<missing>")
            .map(|(k, prev, _)| serde_json::json!({ "key": k, "previous": prev }))
            .collect();
        Some(serde_json::json!({
            "sysroot": self.sysroot.display().to_string(),
            "applied": items,
        }))
    }
}

struct ReconcileInterfacesStep {
    bridge: Arc<BackendBridge>,
    desired: Vec<NodeConfigInterface>,
    live_map: HashMap<String, NetworkInterface>,
}

impl SagaStep<ApplySagaCtx> for ReconcileInterfacesStep {
    fn name(&self) -> &'static str {
        "reconcile_interfaces"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for iface in &self.desired {
            let prev_req = self
                .live_map
                .get(&iface.name)
                .map(|prev| ConfigureInterfaceRequest {
                    name: prev.name.clone(),
                    mtu: prev.mtu,
                    cidr_addrs: prev.cidr_addrs.clone(),
                    vlan_id: 0,
                    dhcp_v4: false,
                    slaac_v6: false,
                    dns_servers: Vec::new(),
                    static_routes: Vec::new(),
                });
            if let Err(err) = self.bridge.call(BackendRpcOp::ConfigureInterface(
                ConfigureInterfaceRequest {
                    name: iface.name.clone(),
                    mtu: iface.mtu,
                    cidr_addrs: iface.cidr_addrs.clone(),
                    vlan_id: iface.vlan_id,
                    dhcp_v4: iface.dhcp_v4,
                    slaac_v6: iface.slaac_v6,
                    dns_servers: iface.dns_servers.clone(),
                    static_routes: Vec::new(),
                },
            )) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            if let Some(prev) = prev_req {
                ctx.previous_ifaces.push(prev);
            }
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for prev in ctx.previous_ifaces.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureInterface(prev.clone()))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.previous_ifaces.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

struct ReconcileWireGuardPeersStep {
    bridge: Arc<BackendBridge>,
    desired: Vec<NodeConfigWireGuardPeer>,
    previous: Vec<PersistedWgPeer>,
}

impl SagaStep<ApplySagaCtx> for ReconcileWireGuardPeersStep {
    fn name(&self) -> &'static str {
        "reconcile_wireguard_peers"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut prev_map: BTreeMap<(&str, &str), &PersistedWgPeer> = BTreeMap::new();
        for p in &self.previous {
            prev_map.insert(
                (p.interface_name.as_str(), p.peer_public_key_b64.as_str()),
                p,
            );
        }
        let mut des_keys: BTreeSet<(&str, &str)> = BTreeSet::new();

        for des in &self.desired {
            let key = (
                des.interface_name.as_str(),
                des.peer_public_key_b64.as_str(),
            );
            des_keys.insert(key);
            let undo_update = if let Some(prev) = prev_map.get(&key) {
                if prev.endpoint == des.endpoint
                    && prev.allowed_ips == des.allowed_ips
                    && prev.persistent_keepalive_secs == des.persistent_keepalive_secs
                {
                    continue;
                }
                Some(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                })
            } else {
                None
            };
            if let Err(err) = self.bridge.call(BackendRpcOp::ConfigureWireGuardPeer(
                ConfigureWireGuardPeerRequest {
                    interface_name: des.interface_name.clone(),
                    peer_public_key_b64: des.peer_public_key_b64.clone(),
                    endpoint: des.endpoint.clone(),
                    allowed_ips: des.allowed_ips.clone(),
                    persistent_keepalive_secs: des.persistent_keepalive_secs,
                },
            )) {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            if let Some(prev_req) = undo_update {
                ctx.restored_wg_peers.push(prev_req);
            } else {
                ctx.added_wg_peers
                    .push((des.interface_name.clone(), des.peer_public_key_b64.clone()));
            }
        }

        for (key, prev) in &prev_map {
            if !des_keys.contains(key) {
                if let Err(err) = self.bridge.call(BackendRpcOp::RemoveWireGuardPeer(
                    RemoveWireGuardPeerRequest {
                        interface_name: prev.interface_name.clone(),
                        peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    },
                )) {
                    let _ = self.compensate(ctx);
                    return Err(err);
                }
                ctx.restored_wg_peers.push(ConfigureWireGuardPeerRequest {
                    interface_name: prev.interface_name.clone(),
                    peer_public_key_b64: prev.peer_public_key_b64.clone(),
                    endpoint: prev.endpoint.clone(),
                    allowed_ips: prev.allowed_ips.clone(),
                    persistent_keepalive_secs: prev.persistent_keepalive_secs,
                });
            }
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for (iface, pubkey) in ctx.added_wg_peers.iter().rev() {
            if let Err(err) = self.bridge.call(BackendRpcOp::RemoveWireGuardPeer(
                RemoveWireGuardPeerRequest {
                    interface_name: iface.clone(),
                    peer_public_key_b64: pubkey.clone(),
                },
            )) && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        for prev in ctx.restored_wg_peers.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::ConfigureWireGuardPeer(prev.clone()))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.added_wg_peers.clear();
        ctx.restored_wg_peers.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

struct ReconcileVolumesStep {
    bridge: Arc<BackendBridge>,
    to_create: Vec<NodeConfigVolume>,
}

impl SagaStep<ApplySagaCtx> for ReconcileVolumesStep {
    fn name(&self) -> &'static str {
        "reconcile_volumes"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        for vol in &self.to_create {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::CreateVolume(CreateVolumeRequest {
                    volume_id: vol.volume_id.clone(),
                    size_bytes: vol.size_bytes,
                }))
            {
                let _ = self.compensate(ctx);
                return Err(err);
            }
            ctx.created_volumes.push(vol.volume_id.clone());
        }
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        for vol_id in ctx.created_volumes.iter().rev() {
            if let Err(err) = self
                .bridge
                .call(BackendRpcOp::DeleteVolume(DeleteVolumeRequest {
                    volume_id: vol_id.clone(),
                }))
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        ctx.created_volumes.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

struct InstallPolicyBundleStep {
    state: Arc<NodeState>,
    bundle: SignedPolicyBundle,
    compiled: Arc<PolicyEvaluator>,
    verified_break_glass: Vec<VerifiedBreakGlassApproval>,
    prev_policy_file: Option<Vec<u8>>,
    prev_policy_eval: Arc<PolicyEvaluator>,
    prev_policy_rev: u64,
    prev_policy_expires_ms: u64,
    prev_revision_floor: u64,
}

impl InstallPolicyBundleStep {
    fn prepare(
        state: Arc<NodeState>,
        bundle: SignedPolicyBundle,
        compiled: Arc<PolicyEvaluator>,
        verified_break_glass: Vec<VerifiedBreakGlassApproval>,
    ) -> Result<Self, String> {
        let path = policy_bundle_path(&state.state_dir);
        let prev_policy_file = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)?;
        let prev_revision_floor = load_policy_revision_floor(&state.state_dir)?;
        let prev_policy_eval = state.active_evaluator();
        let prev_policy_rev = state.active_policy_revision.load(Ordering::SeqCst);
        let prev_policy_expires_ms = state.active_policy_expires_unix_ms.load(Ordering::SeqCst);
        Ok(Self {
            state,
            bundle,
            compiled,
            verified_break_glass,
            prev_policy_file,
            prev_policy_eval,
            prev_policy_rev,
            prev_policy_expires_ms,
            prev_revision_floor,
        })
    }
}

impl SagaStep<ApplySagaCtx> for InstallPolicyBundleStep {
    fn name(&self) -> &'static str {
        "install_policy_bundle"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let current_rev = self.state.active_policy_revision.load(Ordering::SeqCst);
        let persisted_floor = load_policy_revision_floor(&self.state.state_dir)?;
        let min_rev = current_rev.max(persisted_floor);
        if self.bundle.revision == 0 || self.bundle.revision <= min_rev {
            return Err(format!(
                "policy bundle revision {} must be strictly greater than active revision {min_rev}",
                self.bundle.revision
            ));
        }

        let path = policy_bundle_path(&self.state.state_dir);
        let persisted = PersistedPolicyBundle::from(&self.bundle);
        let mut encoded =
            serde_json::to_vec_pretty(&persisted).map_err(|e| format!("serialize bundle: {e}"))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_PERSISTED_CONFIG_BYTES {
            return Err(format!(
                "serialized policy bundle ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                encoded.len()
            ));
        }

        if !self.verified_break_glass.is_empty() {
            record_break_glass_replay(
                &self.state.state_dir,
                &self.verified_break_glass,
                self.bundle.revision,
                self.bundle.expires_unix_ms,
                now_unix_ms(),
            )?;
        }

        atomic_write_bytes_0600(&path, &encoded)?;
        let next_rev =
            persist_policy_revision_floor(&self.state.state_dir, self.bundle.revision, false)?;
        swap_evaluator(
            &self.state,
            Arc::clone(&self.compiled),
            next_rev,
            self.bundle.expires_unix_ms,
        )?;
        ctx.policy_step_mutated = true;
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        if !ctx.policy_step_mutated {
            return Ok(());
        }
        let path = policy_bundle_path(&self.state.state_dir);
        match &self.prev_policy_file {
            Some(bytes) => atomic_write_bytes_0600(&path, bytes)?,
            None => remove_file_if_exists(&path)?,
        }
        persist_policy_revision_floor(&self.state.state_dir, self.prev_revision_floor, true)?;
        swap_evaluator(
            &self.state,
            Arc::clone(&self.prev_policy_eval),
            self.prev_policy_rev,
            self.prev_policy_expires_ms,
        )?;
        ctx.policy_step_mutated = false;
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let path = policy_bundle_path(&self.state.state_dir);
        let prev_str = self
            .prev_policy_file
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        Some(serde_json::json!({
            "bundle_path": path.display().to_string(),
            "previous_revision": self.prev_policy_rev,
            "previous_revision_floor": self.prev_revision_floor,
            "previous_json": prev_str,
        }))
    }
}

struct PersistNodeConfigStep {
    state_dir: PathBuf,
    next: PersistedNodeConfig,
    prev_node_config_file: Option<Vec<u8>>,
}

impl PersistNodeConfigStep {
    fn prepare(state_dir: PathBuf, next: PersistedNodeConfig) -> Result<Self, String> {
        let path = node_config_path(&state_dir);
        let prev_node_config_file =
            read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)?;
        Ok(Self {
            state_dir,
            next,
            prev_node_config_file,
        })
    }
}

impl SagaStep<ApplySagaCtx> for PersistNodeConfigStep {
    fn name(&self) -> &'static str {
        "persist_node_config"
    }

    fn execute(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        let path = node_config_path(&self.state_dir);
        let mut encoded = serde_json::to_vec_pretty(&self.next)
            .map_err(|e| format!("serialize node-config: {e}"))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_PERSISTED_CONFIG_BYTES {
            return Err(format!(
                "serialized node-config ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                encoded.len()
            ));
        }
        atomic_write_bytes_0600(&path, &encoded)?;
        ctx.node_config_mutated = true;
        Ok(())
    }

    fn compensate(&self, ctx: &mut ApplySagaCtx) -> Result<(), String> {
        if !ctx.node_config_mutated {
            return Ok(());
        }
        let path = node_config_path(&self.state_dir);
        match &self.prev_node_config_file {
            Some(bytes) => atomic_write_bytes_0600(&path, bytes)?,
            None => remove_file_if_exists(&path)?,
        }
        ctx.node_config_mutated = false;
        Ok(())
    }

    fn context_json(&self, _ctx: &ApplySagaCtx) -> Option<serde_json::Value> {
        let path = node_config_path(&self.state_dir);
        let prev_str = self
            .prev_node_config_file
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        Some(serde_json::json!({
            "config_path": path.display().to_string(),
            "previous_json": prev_str,
        }))
    }
}

/// Recovery step restoring sysctls during `NodeState::recover_incomplete_sagas`.
pub(crate) struct SysctlRecoveryStep<'a> {
    pub sysroot: &'a Path,
}

impl SagaStep<()> for SysctlRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "apply_sysctls"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        if let Some(sysroot_str) = ctx.get("sysroot").and_then(serde_json::Value::as_str)
            && Path::new(sysroot_str) != self.sysroot
        {
            return Err(format!(
                "refused mismatched WAL sysroot '{sysroot_str}' (expected '{}')",
                self.sysroot.display()
            ));
        }
        if let Some(applied) = ctx.get("applied").and_then(serde_json::Value::as_array) {
            for item in applied.iter().rev() {
                if let (Some(key), Some(prev)) = (
                    item.get("key").and_then(serde_json::Value::as_str),
                    item.get("previous").and_then(serde_json::Value::as_str),
                ) {
                    write_sysctl_value(self.sysroot, key, prev)?;
                }
            }
        }
        Ok(())
    }
}

/// No-op/best-effort recovery marker for backend reconciliation steps recorded in WAL.
pub(crate) struct BackendStepRecovery {
    pub step_name: &'static str,
}

impl SagaStep<()> for BackendStepRecovery {
    fn name(&self) -> &'static str {
        self.step_name
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }
}

/// Recovery step restoring `policy-bundle.json` and `NodeState::evaluator` on startup.
pub(crate) struct PolicyBundleRecoveryStep<'a> {
    pub state: &'a NodeState,
}

impl SagaStep<()> for PolicyBundleRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "install_policy_bundle"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        let canonical_path = policy_bundle_path(&self.state.state_dir);
        if let Some(wal_path) = ctx.get("bundle_path").and_then(serde_json::Value::as_str)
            && Path::new(wal_path) != canonical_path.as_path()
        {
            return Err(format!(
                "refused mismatched WAL bundle_path '{wal_path}' (expected '{}')",
                canonical_path.display()
            ));
        }
        let persisted_floor = load_policy_revision_floor(&self.state.state_dir)?;
        let current_rev = self.state.active_policy_revision.load(Ordering::SeqCst);
        let explicit_prev_floor = ctx
            .get("previous_revision_floor")
            .and_then(serde_json::Value::as_u64);
        let wal_prev_rev = ctx
            .get("previous_revision")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);

        match ctx.get("previous_json").and_then(serde_json::Value::as_str) {
            Some(prev_json) => {
                if prev_json.len() > MAX_PERSISTED_CONFIG_BYTES {
                    return Err(format!(
                        "recovered policy bundle ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                        prev_json.len()
                    ));
                }
                let persisted: PersistedPolicyBundle = serde_json::from_str(prev_json)
                    .map_err(|e| format!("parse recovered policy bundle: {e}"))?;
                let proto = persisted.to_proto()?;
                let now_ms = now_unix_ms();
                let compiled_status = verify_policy_bundle_signature_and_compile(
                    &proto,
                    &self.state.policy_trust_anchors,
                    &self.state.trust_domain,
                    &self.state.node_id,
                    now_ms,
                )
                .map_err(|s| {
                    format!(
                        "recovered policy bundle failed verification: {}",
                        s.message()
                    )
                })?;
                let (floor_target, allow_decrease) = match explicit_prev_floor {
                    Some(prev_floor) => (prev_floor.max(proto.revision), true),
                    None => (
                        proto
                            .revision
                            .max(wal_prev_rev)
                            .max(persisted_floor)
                            .max(current_rev),
                        false,
                    ),
                };
                match compiled_status {
                    CompiledBundleStatus::Active(restored) => {
                        verify_persisted_break_glass_if_present(
                            &proto,
                            &self.state.policy_trust_anchors,
                            &self.state.trust_domain,
                            &self.state.node_id,
                            now_ms,
                        )?;
                        atomic_write_bytes_0600(&canonical_path, prev_json.as_bytes())?;
                        let next_rev = persist_policy_revision_floor(
                            &self.state.state_dir,
                            floor_target,
                            allow_decrease,
                        )?;
                        swap_evaluator(self.state, restored, next_rev, proto.expires_unix_ms)?;
                    }
                    CompiledBundleStatus::Expired => {
                        remove_file_if_exists(&canonical_path)?;
                        let next_rev = persist_policy_revision_floor(
                            &self.state.state_dir,
                            floor_target,
                            allow_decrease,
                        )?;
                        swap_evaluator(
                            self.state,
                            Arc::clone(&self.state.baseline_evaluator),
                            next_rev,
                            0,
                        )?;
                    }
                }
            }
            None => {
                remove_file_if_exists(&canonical_path)?;
                let restored_floor =
                    explicit_prev_floor.unwrap_or_else(|| persisted_floor.max(current_rev));
                if explicit_prev_floor.is_some() {
                    persist_policy_revision_floor(&self.state.state_dir, restored_floor, true)?;
                } else {
                    persist_policy_revision_floor(&self.state.state_dir, restored_floor, false)?;
                }
                swap_evaluator(
                    self.state,
                    Arc::clone(&self.state.baseline_evaluator),
                    restored_floor,
                    0,
                )?;
            }
        }
        Ok(())
    }
}

/// Recovery step restoring `node-config.json` on startup.
pub(crate) struct PersistNodeConfigRecoveryStep<'a> {
    pub state_dir: &'a Path,
}

impl SagaStep<()> for PersistNodeConfigRecoveryStep<'_> {
    fn name(&self) -> &'static str {
        "persist_node_config"
    }

    fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
        Ok(())
    }

    fn compensate_recovered(
        &self,
        _ctx: &mut (),
        persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let Some(ctx) = persisted_context else {
            return Ok(());
        };
        let canonical_path = node_config_path(self.state_dir);
        if let Some(wal_path) = ctx.get("config_path").and_then(serde_json::Value::as_str)
            && Path::new(wal_path) != canonical_path.as_path()
        {
            return Err(format!(
                "refused mismatched WAL config_path '{wal_path}' (expected '{}')",
                canonical_path.display()
            ));
        }
        match ctx.get("previous_json").and_then(serde_json::Value::as_str) {
            Some(prev_json) => {
                if prev_json.len() > MAX_PERSISTED_CONFIG_BYTES {
                    return Err(format!(
                        "recovered node-config ({} bytes) exceeds maximum {MAX_PERSISTED_CONFIG_BYTES} bytes",
                        prev_json.len()
                    ));
                }
                let _: serde_json::Value = serde_json::from_str(prev_json)
                    .map_err(|e| format!("parse recovered node-config JSON: {e}"))?;
                atomic_write_bytes_0600(&canonical_path, prev_json.as_bytes())
            }
            None => remove_file_if_exists(&canonical_path),
        }
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_regular_file_bounded_opt(path, max_bytes)?
        .ok_or_else(|| format!("file '{}' does not exist", path.display()))
}

fn read_regular_file_bounded_opt(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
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

fn atomic_write_bytes_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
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

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refused symlink at '{}'", path.display()));
            }
            fs::remove_file(path).map_err(|e| format!("remove '{}': {e}", path.display()))
        }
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

fn validate_wg_pubkey_b64(key_b64: &str) -> Result<[u8; 32], String> {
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

fn validate_endpoint(endpoint: &str) -> Result<(), String> {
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

fn is_valid_hostname(host: &str) -> bool {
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

fn validate_volume_id(id: &str) -> Result<(), String> {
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

fn decode_ed25519_pubkey(raw: &str) -> Result<[u8; 32], String> {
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

fn hex_nibble(b: u8) -> Result<u8, String> {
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

fn b64_val(b: u8) -> Result<u8, String> {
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

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use tecus::{InMemorySagaStore, SagaRunner};
    use tempfile::tempdir;

    use super::*;

    fn test_signer(key_id: &str) -> (Ed25519KeyPair, PolicyTrustAnchors) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        let raw_pub: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        signers.insert(key_id.to_owned(), raw_pub);
        (kp, PolicyTrustAnchors::from_signers(signers))
    }

    fn sign_bundle(
        key_id: &str,
        kp: &Ed25519KeyPair,
        node_id: &str,
        revision: u64,
        policy_cedar: &str,
        times: (u64, u64),
        requires_break_glass: bool,
    ) -> SignedPolicyBundle {
        let msg = canonical_policy_bundle_signing_message(
            "ibitus.internal",
            node_id,
            revision,
            policy_cedar,
            times.0,
            times.1,
            requires_break_glass,
        )
        .unwrap();
        let sig = kp.sign(&msg);
        SignedPolicyBundle {
            revision,
            policy_cedar: policy_cedar.to_owned(),
            signer_key_id: key_id.to_owned(),
            signature_algorithm: "ed25519".to_owned(),
            signature: sig.as_ref().to_vec(),
            issued_unix_ms: times.0,
            expires_unix_ms: times.1,
            break_glass_approvals: Vec::new(),
        }
    }

    fn sign_bundle_default(
        key_id: &str,
        kp: &Ed25519KeyPair,
        revision: u64,
        policy_cedar: &str,
        issued_unix_ms: u64,
        expires_unix_ms: u64,
    ) -> SignedPolicyBundle {
        sign_bundle(
            key_id,
            kp,
            "node-1",
            revision,
            policy_cedar,
            (issued_unix_ms, expires_unix_ms),
            false,
        )
    }

    #[test]
    fn sysctl_allowlist_permits_bounded_keys_and_rejects_security_critical_and_symlinks() {
        assert_eq!(
            validate_sysctl_entry("net.ipv4.ip_forward", "1").unwrap(),
            1
        );
        assert_eq!(validate_sysctl_entry("vm.swappiness", "10").unwrap(), 10);
        assert_eq!(
            validate_sysctl_entry("vm.max_map_count", "262144").unwrap(),
            262_144
        );
        assert!(validate_sysctl_entry("net.ipv4.ip_forward", "2").is_err());
        assert!(validate_sysctl_entry("vm.swappiness", "101").is_err());
        assert!(validate_sysctl_entry("vm.swappiness", "-1").is_err());
        assert!(validate_sysctl_entry("vm.swappiness", " 10").is_err());

        for forbidden in [
            "kernel.io_uring_disabled",
            "kernel.kptr_restrict",
            "kernel.dmesg_restrict",
            "kernel.unprivileged_bpf_disabled",
            "kernel.modules_disabled",
            "kernel.sysrq",
            "kernel.core_pattern",
            "kernel.modprobe",
            "../vm.swappiness",
            "net/ipv4/ip_forward",
        ] {
            assert!(
                validate_sysctl_entry(forbidden, "1").is_err(),
                "must reject {forbidden}"
            );
        }

        let dir = tempdir().unwrap();
        let target = dir.path().join("outside");
        fs::write(&target, "0\n").unwrap();
        fs::create_dir_all(dir.path().join("proc/sys/net/ipv4")).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("proc/sys/net/ipv4/ip_forward"))
            .unwrap();
        assert!(read_sysctl_value(dir.path(), "net.ipv4.ip_forward").is_err());
        assert!(write_sysctl_value(dir.path(), "net.ipv4.ip_forward", "1").is_err());
    }

    #[test]
    fn base64_and_trust_anchors_roundtrip_and_validate() {
        let payload = b"ibitus-ed25519-test-payload";
        let enc = encode_base64_standard(payload);
        assert_eq!(enc, STANDARD.encode(payload));
        assert_eq!(decode_base64_standard(&enc).unwrap(), payload);

        let dir = tempdir().unwrap();
        let (kp, expected_anchors) = test_signer("pol-1");
        let anchors_path = dir.path().join("anchors.json");
        fs::write(
            &anchors_path,
            serde_json::json!({
                "signers": {
                    "pol-1": STANDARD.encode(kp.public_key().as_ref()),
                }
            })
            .to_string(),
        )
        .unwrap();
        let loaded = PolicyTrustAnchors::load_from_path(&anchors_path).unwrap();
        assert_eq!(loaded, expected_anchors);

        let link_path = dir.path().join("anchors-link.json");
        std::os::unix::fs::symlink(&anchors_path, &link_path).unwrap();
        assert!(PolicyTrustAnchors::load_from_path(&link_path).is_err());
    }

    #[test]
    fn policy_bundle_verification_enforces_anchors_signatures_revisions_and_immutable_forbids() {
        let (kp, anchors) = test_signer("pol-k1");
        let now = 1_750_000_000_000u64;
        let bundle = sign_bundle_default(
            "pol-k1",
            &kp,
            1,
            "permit(principal, action == Ibitus::Action::\"NodeRead\", resource is Ibitus::Node);",
            now - 1_000,
            now + 60_000,
        );

        // Unconfigured anchors fail closed (FailedPrecondition).
        let err_no_anchors = validate_and_compile_policy_bundle(
            &bundle,
            &PolicyTrustAnchors::default(),
            "ibitus.internal",
            "node-1",
            0,
            now,
        )
        .unwrap_err();
        assert_eq!(err_no_anchors.code(), tonic::Code::FailedPrecondition);

        // Valid bundle compiles and preserves IMMUTABLE_FORBID_POLICY_SRC invariants.
        let eval = validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            0,
            now,
        )
        .unwrap();
        let op = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap();
        let sys_cotis = TargetResource::system_cotis("oquenad", "ibitus.internal");
        assert!(
            !eval
                .authorize_spiffe_principal(
                    &op,
                    Action::CotisDebug,
                    &sys_cotis,
                    RequestContext::with_ttl(60),
                )
                .unwrap()
                .allowed
        );

        // Cross-node and cross-trust-domain replay fail signature verification.
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bundle,
                &anchors,
                "ibitus.internal",
                "other-node",
                0,
                now,
            )
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bundle,
                &anchors,
                "other.internal",
                "node-1",
                0,
                now,
            )
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        // Rollback revision (<= active) rejected.
        let err_rev = validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            1,
            now,
        )
        .unwrap_err();
        assert_eq!(err_rev.code(), tonic::Code::FailedPrecondition);

        // Expired bundle rejected.
        let err_exp = validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            0,
            now + 120_000,
        )
        .unwrap_err();
        assert_eq!(err_exp.code(), tonic::Code::FailedPrecondition);

        // Future issued_unix_ms beyond MAX_CLOCK_SKEW_MS rejected.
        let future_bundle = sign_bundle_default(
            "pol-k1",
            &kp,
            1,
            "",
            now + MAX_CLOCK_SKEW_MS + 1,
            now + MAX_CLOCK_SKEW_MS + 60_000,
        );
        assert_eq!(
            validate_and_compile_policy_bundle(
                &future_bundle,
                &anchors,
                "ibitus.internal",
                "node-1",
                0,
                now,
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );

        // Stripping break_glass_approvals from a bundle signed with requires_break_glass=true fails.
        let bg_signed = sign_bundle(
            "pol-k1",
            &kp,
            "node-1",
            3,
            "",
            (now - 1_000, now + 60_000),
            true,
        );
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bg_signed,
                &anchors,
                "ibitus.internal",
                "node-1",
                0,
                now,
            )
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        // Tampered policy_cedar fails Ed25519 signature check.
        let mut tampered = bundle.clone();
        tampered.policy_cedar.push_str("\n// tampered");
        let err_sig = validate_and_compile_policy_bundle(
            &tampered,
            &anchors,
            "ibitus.internal",
            "node-1",
            0,
            now,
        )
        .unwrap_err();
        assert_eq!(err_sig.code(), tonic::Code::PermissionDenied);

        // Bundle trying to permit System Cotis debug still cannot bypass IMMUTABLE_FORBID_POLICY_SRC.
        let bypass = sign_bundle_default(
            "pol-k1",
            &kp,
            2,
            "permit(principal, action == Ibitus::Action::\"CotisDebug\", resource is Ibitus::Cotis);",
            now - 1_000,
            now + 60_000,
        );
        let bypass_eval = validate_and_compile_policy_bundle(
            &bypass,
            &anchors,
            "ibitus.internal",
            "node-1",
            1,
            now,
        )
        .unwrap();
        assert!(
            !bypass_eval
                .authorize_spiffe_principal(
                    &op,
                    Action::CotisDebug,
                    &sys_cotis,
                    RequestContext::with_ttl(60),
                )
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn break_glass_verification_counts_only_verified_distinct_same_domain_approvers() {
        let dir = tempdir().unwrap();
        let pkcs_pol = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp_pol = Ed25519KeyPair::from_pkcs8(pkcs_pol.as_ref()).unwrap();
        let pkcs1 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp1 = Ed25519KeyPair::from_pkcs8(pkcs1.as_ref()).unwrap();
        let pkcs2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp2 = Ed25519KeyPair::from_pkcs8(pkcs2.as_ref()).unwrap();

        let signers = BTreeMap::from([(
            "pol-root".to_owned(),
            kp_pol.public_key().as_ref().try_into().unwrap(),
        )]);
        let bg_approvers = BTreeMap::from([
            (
                "op-alice".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                        .unwrap(),
                    public_key: kp1.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                "op-alice-alias".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                        .unwrap(),
                    public_key: kp1.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                "op-bob".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/bob")
                        .unwrap(),
                    public_key: kp2.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                "pol-reused".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/carol")
                        .unwrap(),
                    public_key: kp_pol.public_key().as_ref().try_into().unwrap(),
                },
            ),
        ]);
        let anchors = PolicyTrustAnchors::from_keyrings(signers, bg_approvers);

        let now = now_unix_ms();
        let mut bundle = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            5,
            "",
            (now - 5_000, now + 300_000),
            true,
        );

        let mk_approval = |target_bundle: &SignedPolicyBundle,
                           td_node: (&str, &str),
                           path: &str,
                           key_id: &str,
                           ticket_id: &str,
                           approved_ms: u64,
                           kp: &Ed25519KeyPair| {
            let (spiffe_td, node_id) = td_node;
            let full = format!("spiffe://{spiffe_td}{path}");
            let msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
                trust_domain: spiffe_td,
                node_id,
                revision: target_bundle.revision,
                policy_cedar: &target_bundle.policy_cedar,
                issued_unix_ms: target_bundle.issued_unix_ms,
                expires_unix_ms: target_bundle.expires_unix_ms,
                approver_spiffe: &full,
                key_id,
                ticket_id,
                approved_unix_ms: approved_ms,
            })
            .unwrap();
            BreakGlassApproval {
                approver: Some(ProtoSpiffeId {
                    trust_domain: spiffe_td.to_owned(),
                    path: path.to_owned(),
                }),
                key_id: key_id.to_owned(),
                ticket_id: ticket_id.to_owned(),
                approved_unix_ms: approved_ms,
                signature: kp.sign(&msg).as_ref().to_vec(),
            }
        };

        let a_alice = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/operator/alice",
            "op-alice",
            "INC-100",
            now - 1_000,
            &kp1,
        );
        let a_alice_alias = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/operator/alice-2",
            "op-alice-alias",
            "INC-100",
            now - 1_000,
            &kp1,
        );
        let a_bob = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/operator/bob",
            "op-bob",
            "INC-100",
            now - 1_000,
            &kp2,
        );
        let a_xdomain = mk_approval(
            &bundle,
            ("evil.internal", "node-1"),
            "/role/operator/mallory",
            "op-bob",
            "INC-100",
            now - 1_000,
            &kp2,
        );
        let a_wrong_node = mk_approval(
            &bundle,
            ("ibitus.internal", "other-node"),
            "/role/operator/bob",
            "op-bob",
            "INC-100",
            now - 1_000,
            &kp2,
        );
        let a_non_operator = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/auditor/bob",
            "op-bob",
            "INC-100",
            now - 1_000,
            &kp2,
        );
        let a_signer_key_reused = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/operator/bob",
            "pol-reused",
            "INC-100",
            now - 1_000,
            &kp_pol,
        );
        let a_stale = mk_approval(
            &bundle,
            ("ibitus.internal", "node-1"),
            "/role/operator/bob",
            "op-bob",
            "INC-100",
            now - MAX_BREAK_GLASS_APPROVAL_AGE_MS - 1_000,
            &kp2,
        );
        let mut a_forged = a_bob.clone();
        a_forged.signature[0] ^= 0xFF;

        assert!(
            verify_single_break_glass_approval(
                &a_alice,
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-1",
                now
            )
            .is_some()
        );
        assert!(
            verify_single_break_glass_approval(
                &a_bob,
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-1",
                now
            )
            .is_some()
        );
        for bad in [
            &a_xdomain,
            &a_wrong_node,
            &a_non_operator,
            &a_signer_key_reused,
            &a_stale,
            &a_forged,
        ] {
            assert!(
                verify_single_break_glass_approval(
                    bad,
                    &bundle,
                    &anchors,
                    "ibitus.internal",
                    "node-1",
                    now
                )
                .is_none()
            );
        }

        let store = Arc::new(InMemorySagaStore::new());
        let state = NodeState::new_synthetic("node-1", "ibitus.internal", SagaRunner::new(store))
            .unwrap()
            .with_state_dir(dir.path().join("state"))
            .with_policy_trust_anchors(anchors);
        let mut ext = tonic::Extensions::new();
        ext.insert(crate::tls::PeerIdentity::from_spiffe_id(
            SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
        ));

        // Alias-key Sybil (same pubkey under two key_ids + two SPIFFE IDs) counts as 1 -> denied!
        bundle.break_glass_approvals = vec![
            a_alice.clone(),
            a_alice_alias,
            a_forged,
            a_xdomain,
            a_non_operator,
            a_signer_key_reused,
            a_stale,
        ];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &bundle, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        // Over MAX_BREAK_GLASS_APPROVALS rejected before Ed25519 verification.
        let mut too_many = bundle.clone();
        too_many.break_glass_approvals = vec![a_alice.clone(); MAX_BREAK_GLASS_APPROVALS + 1];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &too_many, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // Two distinct verified approvers within TTL -> Cedar allows!
        bundle.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
        let verified = authorize_break_glass_if_present(&state, &ext, &bundle, now, false).unwrap();
        assert_eq!(verified.len(), 2);

        // Persisting replay store blocks replaying INC-100 on any subsequent check.
        record_break_glass_replay(
            &state.state_dir,
            &verified,
            bundle.revision,
            bundle.expires_unix_ms,
            now,
        )
        .unwrap();
        let replay_mode = fs::metadata(break_glass_replay_path(&state.state_dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(replay_mode, 0o600);
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &bundle, now, false)
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        // Exact 900_000 ms (900.000s) is accepted.
        let mut exact_900s = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            6,
            "",
            (now - 5_000, now - 5_000 + 900_000),
            true,
        );
        exact_900s.break_glass_approvals = vec![
            mk_approval(
                &exact_900s,
                ("ibitus.internal", "node-1"),
                "/role/operator/alice",
                "op-alice",
                "INC-101",
                now - 1_000,
                &kp1,
            ),
            mk_approval(
                &exact_900s,
                ("ibitus.internal", "node-1"),
                "/role/operator/bob",
                "op-bob",
                "INC-101",
                now - 1_000,
                &kp2,
            ),
        ];
        authorize_break_glass_if_present(&state, &ext, &exact_900s, now, true).unwrap();

        // Regression test: 900_500 ms (> 900s) MUST round up to 901s and be rejected by Cedar!
        let mut over_900s_subsec = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            7,
            "",
            (now - 5_000, now - 5_000 + 900_500),
            true,
        );
        over_900s_subsec.break_glass_approvals = vec![
            mk_approval(
                &over_900s_subsec,
                ("ibitus.internal", "node-1"),
                "/role/operator/alice",
                "op-alice",
                "INC-102",
                now - 1_000,
                &kp1,
            ),
            mk_approval(
                &over_900s_subsec,
                ("ibitus.internal", "node-1"),
                "/role/operator/bob",
                "op-bob",
                "INC-102",
                now - 1_000,
                &kp2,
            ),
        ];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &over_900s_subsec, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        // Future issued_unix_ms beyond clock skew cannot bypass the 900s TTL check.
        let mut future_bg = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            8,
            "",
            (now + 60_000, now + 600_000),
            true,
        );
        future_bg.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &future_bg, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // Expired or inverted break-glass timestamps fail closed.
        let mut expired_bg = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            9,
            "",
            (now - 10_000, now - 1_000),
            true,
        );
        expired_bg.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &expired_bg, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        let mut inverted_bg = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-1",
            10,
            "",
            (now + 20_000, now + 10_000),
            true,
        );
        inverted_bg.break_glass_approvals = vec![a_alice, a_bob];
        assert_eq!(
            authorize_break_glass_if_present(&state, &ext, &inverted_bg, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let no_anchor_state = NodeState::new_synthetic(
            "node-no-anc",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap();
        assert_eq!(
            authorize_break_glass_if_present(&no_anchor_state, &ext, &exact_900s, now, true)
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        // Keyring loader rejects wrapper containing only signers when loading break-glass keyring.
        let only_signers_path = dir.path().join("only-signers.json");
        fs::write(
            &only_signers_path,
            serde_json::json!({
                "signers": { "pol-root": STANDARD.encode(kp_pol.public_key().as_ref()) }
            })
            .to_string(),
        )
        .unwrap();
        assert!(PolicyTrustAnchors::load_break_glass_from_path(&only_signers_path).is_err());

        let bg_only_path = dir.path().join("bg-approvers.json");
        fs::write(
            &bg_only_path,
            serde_json::json!({
                "break_glass_approvers": {
                    "op-alice": {
                        "spiffe_id": "spiffe://ibitus.internal/role/operator/alice",
                        "public_key": STANDARD.encode(kp1.public_key().as_ref())
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            PolicyTrustAnchors::load_break_glass_from_path(&bg_only_path)
                .unwrap()
                .len(),
            1
        );

        // Legacy unbound string-only break-glass keyring must be rejected (M4).
        let legacy_bg_path = dir.path().join("bg-legacy.json");
        fs::write(
            &legacy_bg_path,
            serde_json::json!({
                "break_glass_approvers": { "op-alice": STANDARD.encode(kp1.public_key().as_ref()) }
            })
            .to_string(),
        )
        .unwrap();
        assert!(PolicyTrustAnchors::load_break_glass_from_path(&legacy_bg_path).is_err());
    }

    #[test]
    fn validates_node_config_fields_and_drifts_thoroughly() {
        let store = Arc::new(InMemorySagaStore::new());
        let state =
            NodeState::new_synthetic("node-01", "ibitus.internal", SagaRunner::new(store)).unwrap();

        let base_cfg = || NodeConfig {
            schema_version: 1,
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            sysctls: vec![SysctlEntry {
                key: "vm.swappiness".to_owned(),
                value: "10".to_owned(),
            }],
            interfaces: vec![NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1500,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["1.1.1.1".to_owned()],
            }],
            wireguard_peers: vec![NodeConfigWireGuardPeer {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: STANDARD.encode([9u8; 32]),
                endpoint: "[::1]:51820".to_owned(),
                allowed_ips: vec!["fd00::/64".to_owned()],
                persistent_keepalive_secs: 25,
            }],
            volumes: vec![NodeConfigVolume {
                volume_id: "vol-1".to_owned(),
                size_bytes: 4096,
            }],
            policy_bundle: None,
        };

        validate_node_config(&base_cfg(), &state).unwrap();

        let mut bad = base_cfg();
        bad.schema_version = 2;
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.node_id = "other".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.trust_domain = "other.internal".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.sysctls.push(bad.sysctls[0].clone());
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces[0].name = "../eth0".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces.push(bad.interfaces[0].clone());
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces[0].mtu = 100;
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces[0].vlan_id = 5000;
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces[0].cidr_addrs = vec!["10.0.0.1/33".to_owned()];
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.interfaces[0].dns_servers = vec!["not-an-ip".to_owned()];
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.wireguard_peers[0].peer_public_key_b64 =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.wireguard_peers[0].endpoint = "bad..host:51820".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.wireguard_peers[0].endpoint = "10.0.0.1:0".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.wireguard_peers[0].persistent_keepalive_secs = 70_000;
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.wireguard_peers.push(bad.wireguard_peers[0].clone());
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.volumes[0].volume_id = "Bad/Vol".to_owned();
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.volumes[0].size_bytes = 0;
        assert!(validate_node_config(&bad, &state).is_err());

        let mut bad = base_cfg();
        bad.volumes.push(bad.volumes[0].clone());
        assert!(validate_node_config(&bad, &state).is_err());

        // Exercise interface, WireGuard, and volume drift helpers.
        let mut drifts = Vec::new();
        let des_ifaces = vec![
            NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1400,
                cidr_addrs: vec!["10.0.2.16/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: true,
                slaac_v6: true,
                dns_servers: vec!["9.9.9.9".to_owned()],
            },
            NodeConfigInterface {
                name: "eth1".to_owned(),
                mtu: 1500,
                cidr_addrs: vec![],
                vlan_id: 100,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec![],
            },
        ];
        let live_ifaces = vec![NetworkInterface {
            name: "eth0".to_owned(),
            ifindex: 2,
            up: true,
            mtu: 1500,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
        }];
        compute_interface_drifts(&des_ifaces, &live_ifaces, None, &mut drifts);
        assert!(drifts.iter().any(|d| d.field_path == "interfaces.eth0.mtu"));
        assert!(
            drifts
                .iter()
                .any(|d| d.field_path == "interfaces.eth0.cidr_addrs")
        );
        assert!(
            drifts
                .iter()
                .any(|d| d.field_path == "interfaces.eth0.dynamic")
        );
        assert!(drifts.iter().any(|d| d.field_path == "interfaces.eth1"));

        let mut wg_drifts = Vec::new();
        let peer_k = STANDARD.encode([3u8; 32]);
        let prev_cfg = PersistedNodeConfig {
            wireguard_peers: vec![PersistedWgPeer {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: peer_k.clone(),
                endpoint: "198.51.100.1:51820".to_owned(),
                allowed_ips: vec!["10.0.0.0/8".to_owned()],
                persistent_keepalive_secs: 25,
            }],
            ..PersistedNodeConfig::default()
        };
        let upd_peers = vec![NodeConfigWireGuardPeer {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: peer_k,
            endpoint: "198.51.100.2:51820".to_owned(),
            allowed_ips: vec!["10.0.0.0/8".to_owned()],
            persistent_keepalive_secs: 25,
        }];
        compute_wireguard_drifts(&upd_peers, Some(&prev_cfg), &mut wg_drifts);
        assert_eq!(wg_drifts.len(), 1);
        assert_eq!(wg_drifts[0].action, "update");

        let mut vol_drifts = Vec::new();
        compute_volume_drifts(
            &[NodeConfigVolume {
                volume_id: "vol-1".to_owned(),
                size_bytes: 8192,
            }],
            &[VolumeRecord {
                volume_id: "vol-1".to_owned(),
                size_bytes: 4096,
                mount_path: "/var/lib/ibitus/volumes/vol-1".to_owned(),
                encrypted: true,
            }],
            &mut vol_drifts,
        );
        assert_eq!(vol_drifts[0].action, "mismatch");
    }

    #[test]
    fn exercises_base64_hex_policy_bundle_errors_and_recovery_compensation() {
        // Base64 1-pad, 2-pad, empty, and negative paths + hex Ed25519 decoding.
        for sample in [&b""[..], &b"a"[..], &b"ab"[..], &b"abc"[..], &b"abcd"[..]] {
            let enc = encode_base64_standard(sample);
            assert_eq!(enc, STANDARD.encode(sample));
            assert_eq!(decode_base64_standard(&enc).unwrap(), sample);
        }
        for bad_b64 in ["abc", "====", "ab=a", "AR==", "AAB=", "ab$d"] {
            assert!(decode_base64_standard(bad_b64).is_err(), "{bad_b64}");
        }
        let hex_key = "ab".repeat(32);
        assert_eq!(decode_ed25519_pubkey(&hex_key).unwrap(), [0xABu8; 32]);
        assert!(decode_ed25519_pubkey("zz").is_err());

        // Policy bundle validation edge cases.
        let (kp, anchors) = test_signer("pol-k1");
        let now = now_unix_ms();
        let mut bundle = sign_bundle(
            "pol-k1",
            &kp,
            "node-rec",
            1,
            "",
            (now - 1000, now + 60_000),
            false,
        );
        bundle.signature_algorithm = "rsa".to_owned();
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );

        bundle.signature_algorithm = "ed25519".to_owned();
        bundle.signer_key_id = "missing".to_owned();
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        bundle.signer_key_id = "pol-k1".to_owned();
        bundle.signature = vec![1, 2, 3];
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::PermissionDenied
        );

        let mut zero_exp = sign_bundle("pol-k1", &kp, "node-rec", 1, "", (now - 1000, 0), false);
        assert_eq!(
            validate_and_compile_policy_bundle(
                &zero_exp,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
        zero_exp.issued_unix_ms = now + 20_000;
        zero_exp.expires_unix_ms = now + 10_000;
        assert_eq!(
            validate_and_compile_policy_bundle(
                &zero_exp,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );

        let bad_cedar = sign_bundle(
            "pol-k1",
            &kp,
            "node-rec",
            2,
            "not valid cedar {",
            (now - 1000, now + 60_000),
            false,
        );
        assert_eq!(
            validate_and_compile_policy_bundle(
                &bad_cedar,
                &anchors,
                "ibitus.internal",
                "node-rec",
                0,
                now
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );

        // atomic_write_bytes_0600 rejects oversized payloads before touching disk.
        let dir = tempdir().unwrap();
        let oversized_path = dir.path().join("too-big.json");
        let oversized = vec![b'x'; MAX_PERSISTED_CONFIG_BYTES + 1];
        assert!(atomic_write_bytes_0600(&oversized_path, &oversized).is_err());
        assert!(!oversized_path.exists());

        // InstallPolicyBundleStep prepare captures pre-mutation state BEFORE execute/StepStarted,
        // and compensate restores previous policy file, revision floor, and expiry.
        let state_dir = dir.path().join("state");
        let sysroot = dir.path().join("sysroot");
        let store = Arc::new(InMemorySagaStore::new());
        let state = Arc::new(
            NodeState::new_synthetic("node-rec", "ibitus.internal", SagaRunner::new(store))
                .unwrap()
                .with_state_dir(&state_dir)
                .with_sysroot(&sysroot)
                .with_policy_trust_anchors(anchors),
        );

        let b1 = sign_bundle(
            "pol-k1",
            &kp,
            "node-rec",
            1,
            "permit(principal, action == Ibitus::Action::\"NodeRead\", resource is Ibitus::Node) when { principal.roles.contains(\"customread\") };",
            (now - 1000, now + 60_000),
            false,
        );
        let c1 = validate_and_compile_policy_bundle(
            &b1,
            &state.policy_trust_anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now,
        )
        .unwrap();
        let step1 =
            InstallPolicyBundleStep::prepare(Arc::clone(&state), b1.clone(), c1, Vec::new())
                .unwrap();
        let mut ctx1 = ApplySagaCtx::default();
        assert_eq!(step1.context_json(&ctx1).unwrap()["previous_revision"], 0);
        step1.execute(&mut ctx1).unwrap();
        assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

        // Runtime expiry reverts evaluator to baseline while preserving revision floor 1!
        let custom_principal =
            SpiffeId::parse("spiffe://ibitus.internal/role/customread/alice").unwrap();
        let target = TargetResource::node("node-rec", "ibitus.internal");
        assert!(
            state
                .active_evaluator_at(now)
                .authorize_spiffe_principal(
                    &custom_principal,
                    Action::NodeRead,
                    &target,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );
        assert!(
            !state
                .active_evaluator_at(b1.expires_unix_ms + 1)
                .authorize_spiffe_principal(
                    &custom_principal,
                    Action::NodeRead,
                    &target,
                    RequestContext::none(),
                )
                .unwrap()
                .allowed
        );
        assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.active_policy_expires_unix_ms.load(Ordering::SeqCst),
            0
        );

        let prev_bundle_json = fs::read_to_string(policy_bundle_path(&state_dir)).unwrap();
        let b2 = sign_bundle(
            "pol-k1",
            &kp,
            "node-rec",
            2,
            "",
            (now - 1000, now + 60_000),
            false,
        );
        let c2 = validate_and_compile_policy_bundle(
            &b2,
            &state.policy_trust_anchors,
            "ibitus.internal",
            "node-rec",
            1,
            now,
        )
        .unwrap();
        let step2 =
            InstallPolicyBundleStep::prepare(Arc::clone(&state), b2, c2, Vec::new()).unwrap();
        let mut ctx2 = ApplySagaCtx::default();
        // Pre-mutation context_json MUST already contain previous_revision == 1 and previous_json BEFORE execute().
        let pre_ctx_json = step2.context_json(&ctx2).unwrap();
        assert_eq!(pre_ctx_json["previous_revision"], 1);
        assert_eq!(pre_ctx_json["previous_revision_floor"], 1);
        assert!(pre_ctx_json["previous_json"].as_str().is_some());

        step2.execute(&mut ctx2).unwrap();
        assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 2);
        step2.compensate(&mut ctx2).unwrap();
        assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

        // Pre-mutation context_json for ApplySysctlsStep and PersistNodeConfigStep populated before execute().
        let sysctl_step = ApplySysctlsStep {
            sysroot: sysroot.clone(),
            entries: vec![(
                "net.ipv4.ip_forward".to_owned(),
                "0".to_owned(),
                "1".to_owned(),
            )],
        };
        assert_eq!(
            sysctl_step.context_json(&ApplySagaCtx::default()).unwrap()["applied"][0]["key"],
            "net.ipv4.ip_forward"
        );
        let cfg_path = node_config_path(&state_dir);
        fs::write(&cfg_path, "{\"schema_version\":1}\n").unwrap();
        let persist_step =
            PersistNodeConfigStep::prepare(state_dir.clone(), PersistedNodeConfig::default())
                .unwrap();
        assert_eq!(
            persist_step.context_json(&ApplySagaCtx::default()).unwrap()["previous_json"],
            "{\"schema_version\":1}\n"
        );

        // Startup reload failure (corrupt policy-bundle.json) preserves persisted revision floor!
        fs::write(policy_bundle_path(&state_dir), "{\"corrupt\":true}\n").unwrap();
        let restarted = NodeState::new_synthetic(
            "node-rec",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(state.policy_trust_anchors.clone());
        assert!(restarted.reload_persisted_policy_bundle().is_err());
        assert_eq!(restarted.active_policy_revision.load(Ordering::SeqCst), 1);

        // Recovery rejects mismatched WAL bundle_path and tampered previous_json.
        let rec_pol = PolicyBundleRecoveryStep { state: &state };
        rec_pol.execute(&mut ()).unwrap();
        rec_pol.compensate(&mut ()).unwrap();
        assert!(
            rec_pol
                .compensate_recovered(
                    &mut (),
                    Some(&serde_json::json!({
                        "bundle_path": dir.path().join("evil.json").display().to_string(),
                        "previous_revision": 1,
                        "previous_json": prev_bundle_json,
                    })),
                )
                .is_err()
        );
        let mut tampered_prev: serde_json::Value = serde_json::from_str(&prev_bundle_json).unwrap();
        tampered_prev["policy_cedar"] = serde_json::json!("// tampered");
        assert!(
            rec_pol
                .compensate_recovered(
                    &mut (),
                    Some(&serde_json::json!({
                        "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                        "previous_revision": 1,
                        "previous_json": tampered_prev.to_string(),
                    })),
                )
                .is_err()
        );
        // Valid signed previous_json restores cleanly.
        rec_pol
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                    "previous_revision": 1,
                    "previous_revision_floor": 1,
                    "previous_json": prev_bundle_json,
                })),
            )
            .unwrap();
        assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

        // PersistNodeConfigRecoveryStep rejects mismatched WAL config_path and restores valid path.
        let rec_cfg = PersistNodeConfigRecoveryStep {
            state_dir: &state_dir,
        };
        rec_cfg.execute(&mut ()).unwrap();
        rec_cfg.compensate(&mut ()).unwrap();
        assert!(
            rec_cfg
                .compensate_recovered(
                    &mut (),
                    Some(&serde_json::json!({
                        "config_path": dir.path().join("evil-cfg.json").display().to_string(),
                        "previous_json": "{\"schema_version\":1}\n",
                    })),
                )
                .is_err()
        );
        rec_cfg
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "config_path": node_config_path(&state_dir).display().to_string(),
                    "previous_json": "{\"schema_version\":1}\n",
                })),
            )
            .unwrap();
        assert_eq!(
            fs::read_to_string(node_config_path(&state_dir)).unwrap(),
            "{\"schema_version\":1}\n"
        );

        // SysctlRecoveryStep rejects mismatched WAL sysroot.
        let rec_sysctl = SysctlRecoveryStep { sysroot: &sysroot };
        rec_sysctl.execute(&mut ()).unwrap();
        rec_sysctl.compensate(&mut ()).unwrap();
        assert!(
            rec_sysctl
                .compensate_recovered(
                    &mut (),
                    Some(&serde_json::json!({
                        "sysroot": dir.path().join("other-sysroot").display().to_string(),
                        "applied": [{ "key": "net.ipv4.ip_forward", "previous": "0" }],
                    })),
                )
                .is_err()
        );
        let rec_backend = BackendStepRecovery {
            step_name: "reconcile_volumes",
        };
        assert_eq!(rec_backend.name(), "reconcile_volumes");
        rec_backend.execute(&mut ()).unwrap();
        rec_backend.compensate(&mut ()).unwrap();
    }

    #[tokio::test]
    async fn h1_toctou_h2_floor_rollback_m3_m4_break_glass_and_m8_caps() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(state_dir.join("oquenad")).unwrap();

        let pkcs_pol = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp_pol = Ed25519KeyPair::from_pkcs8(pkcs_pol.as_ref()).unwrap();
        let pkcs1 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp1 = Ed25519KeyPair::from_pkcs8(pkcs1.as_ref()).unwrap();
        let pkcs2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp2 = Ed25519KeyPair::from_pkcs8(pkcs2.as_ref()).unwrap();

        let alice_spiffe = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap();
        let bob_spiffe = SpiffeId::parse("spiffe://ibitus.internal/role/operator/bob").unwrap();
        let anchors = PolicyTrustAnchors::from_keyrings(
            BTreeMap::from([(
                "pol-root".to_owned(),
                kp_pol.public_key().as_ref().try_into().unwrap(),
            )]),
            BTreeMap::from([
                (
                    "op-alice".to_owned(),
                    BreakGlassApproverKey {
                        spiffe_id: alice_spiffe.clone(),
                        public_key: kp1.public_key().as_ref().try_into().unwrap(),
                    },
                ),
                (
                    "op-bob".to_owned(),
                    BreakGlassApproverKey {
                        spiffe_id: bob_spiffe.clone(),
                        public_key: kp2.public_key().as_ref().try_into().unwrap(),
                    },
                ),
            ]),
        );

        let now = now_unix_ms();
        let state = Arc::new(
            NodeState::new_synthetic(
                "node-sec",
                "ibitus.internal",
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            )
            .unwrap()
            .with_state_dir(&state_dir)
            .with_policy_trust_anchors(anchors.clone()),
        );

        // H1: hold config_mutation_lock while bob queues apply_node_config + install_policy_bundle,
        // swap in a Cedar policy forbidding bob, then release the lock -> both must fail PermissionDenied.
        let forbid_bob = r#"forbid(principal == Ibitus::Principal::"spiffe://ibitus.internal/role/operator/bob", action, resource);"#;
        let bundle_forbid_bob = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-sec",
            1,
            forbid_bob,
            (now - 1_000, now + 600_000),
            false,
        );
        let compiled_forbid_bob = validate_and_compile_policy_bundle(
            &bundle_forbid_bob,
            &anchors,
            "ibitus.internal",
            "node-sec",
            0,
            now,
        )
        .unwrap();
        let mut bob_ext = tonic::Extensions::new();
        bob_ext.insert(crate::PeerIdentity::from_spiffe_id(bob_spiffe.clone()));

        let guard = state.config_mutation_lock.lock().await;
        let st_apply = Arc::clone(&state);
        let ext_apply = bob_ext.clone();
        let apply_task = tokio::spawn(async move {
            apply_node_config(
                &st_apply,
                &ext_apply,
                ApplyNodeConfigRequest {
                    desired: Some(NodeConfig {
                        schema_version: 1,
                        node_id: "node-sec".to_owned(),
                        trust_domain: "ibitus.internal".to_owned(),
                        ..Default::default()
                    }),
                    dry_run: true,
                },
            )
            .await
        });
        let bundle_next = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-sec",
            2,
            "",
            (now - 1_000, now + 600_000),
            false,
        );
        let st_pol = Arc::clone(&state);
        let pol_task = tokio::spawn(async move {
            install_policy_bundle(
                &st_pol,
                &bob_ext,
                InstallPolicyBundleRequest {
                    bundle: Some(bundle_next),
                    dry_run: true,
                },
            )
            .await
        });
        tokio::task::yield_now().await;
        swap_evaluator(&state, compiled_forbid_bob, 1, now + 600_000).unwrap();
        drop(guard);
        assert_eq!(
            apply_task.await.unwrap().unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            pol_task.await.unwrap().unwrap_err().code(),
            tonic::Code::PermissionDenied
        );

        // H2: compensating incomplete rev 5 saga back to rev 4 lowers policy-revision.json to 4,
        // allowing fresh NodeState::reload_persisted_policy_bundle() to succeed at rev 4.
        let bundle_rev4 = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-sec",
            4,
            "",
            (now - 1_000, now + 600_000),
            false,
        );
        let prev_rev4_json =
            serde_json::to_string(&PersistedPolicyBundle::from(&bundle_rev4)).unwrap();
        persist_policy_revision_floor(&state_dir, 5, false).unwrap();
        let rec_step = PolicyBundleRecoveryStep { state: &state };
        rec_step
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                    "previous_revision": 4,
                    "previous_revision_floor": 4,
                    "previous_json": prev_rev4_json,
                })),
            )
            .unwrap();
        assert_eq!(load_policy_revision_floor(&state_dir).unwrap(), 4);
        let restarted = NodeState::new_synthetic(
            "node-sec",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors.clone());
        assert!(restarted.reload_persisted_policy_bundle().unwrap());
        assert_eq!(restarted.active_policy_revision.load(Ordering::SeqCst), 4);

        // M4: key holder op-alice signing an approval naming bob's SPIFFE ID must be rejected.
        let mut bg_bundle = sign_bundle(
            "pol-root",
            &kp_pol,
            "node-sec",
            6,
            "",
            (now - 1_000, now + 300_000),
            true,
        );
        let spoof_msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
            trust_domain: "ibitus.internal",
            node_id: "node-sec",
            revision: 6,
            policy_cedar: &bg_bundle.policy_cedar,
            issued_unix_ms: bg_bundle.issued_unix_ms,
            expires_unix_ms: bg_bundle.expires_unix_ms,
            approver_spiffe: "spiffe://ibitus.internal/role/operator/bob",
            key_id: "op-alice",
            ticket_id: "INC-SPOOF",
            approved_unix_ms: now - 500,
        })
        .unwrap();
        bg_bundle.break_glass_approvals = vec![BreakGlassApproval {
            approver: Some(quatiara::v0::SpiffeId {
                trust_domain: bob_spiffe.trust_domain().to_owned(),
                path: bob_spiffe.path().to_owned(),
            }),
            key_id: "op-alice".to_owned(),
            ticket_id: "INC-SPOOF".to_owned(),
            approved_unix_ms: now - 500,
            signature: kp1.sign(&spoof_msg).as_ref().to_vec(),
        }];
        assert!(
            verify_persisted_break_glass_if_present(
                &bg_bundle,
                &anchors,
                "ibitus.internal",
                "node-sec",
                now
            )
            .is_err()
        );

        // M3: persisted break-glass bundle with insufficient quorum (< 2) or TTL > 900s rejected on reload.
        let bg_json = serde_json::to_string(&PersistedPolicyBundle::from(&bg_bundle)).unwrap();
        fs::write(policy_bundle_path(&state_dir), &bg_json).unwrap();
        persist_policy_revision_floor(&state_dir, 6, false).unwrap();
        assert!(restarted.reload_persisted_policy_bundle().is_err());

        // M8: collection caps enforced in validate_node_config.
        let mut too_many_sysctls = NodeConfig {
            schema_version: 1,
            node_id: "node-sec".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            ..Default::default()
        };
        too_many_sysctls.sysctls = (0..65)
            .map(|i| quatiara::v0::SysctlEntry {
                key: format!("net.ipv4.ip_forward.{i}"),
                value: "1".to_owned(),
            })
            .collect();
        assert_eq!(
            validate_node_config(&too_many_sysctls, &state)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let too_many_ifaces = NodeConfig {
            schema_version: 1,
            node_id: "node-sec".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            interfaces: (0..33)
                .map(|i| quatiara::v0::NodeConfigInterface {
                    name: format!("eth{i}"),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            validate_node_config(&too_many_ifaces, &state)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let too_many_vols = NodeConfig {
            schema_version: 1,
            node_id: "node-sec".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            volumes: (0..65)
                .map(|i| NodeConfigVolume {
                    volume_id: format!("vol-{i}"),
                    size_bytes: 4_096,
                })
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            validate_node_config(&too_many_vols, &state)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
}
