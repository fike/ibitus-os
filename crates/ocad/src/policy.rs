// SPDX-License-Identifier: Apache-2.0
//! Fail-closed `CotisSpec` validation and LSM/policy denial audit logging (`ocad`).

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ibitus_cotis_rt::{DEFAULT_AUDIT_LOG_MAX_BYTES, append_bounded_jsonl, now_unix_ms};
use quatiara::v0::{CotisSpec, CotisTier, DiskCacheMode, PrivateMount, ResourceLimits};
pub use quatiara::validation::{
    ALLOWED_MOUNT_SOURCE_PREFIXES, FORBIDDEN_BASENAMES, PROHIBITED_MOUNT_DEST_PREFIXES,
    PROHIBITED_MOUNT_SOURCE_PREFIXES, READ_ONLY_MOUNT_SOURCE_PREFIXES,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Version tag embedded in signed Tier-1 provenance attestation envelopes (`boasaba` parity).
pub const TRUST_ATTESTATION_ENVELOPE_VERSION: u8 = 2;

/// Domain-separation prefix for `CotisSpec`-verifiable Tier-1 provenance attestation envelopes.
pub const TRUST_ATTESTATION_DOMAIN_V2: &[u8] = b"ibitus.cotis.trust-attestation.v2\0";

const MAX_SEEN_NONCES: usize = 4_096;
/// Default maximum permitted envelope TTL (`expires_unix_ms - issued_unix_ms`, 5 minutes).
pub const DEFAULT_MAX_ATTESTATION_TTL_MS: u64 = 300_000;

/// Default maximum permitted forward clock skew on `issued_unix_ms` (30 seconds).
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 30_000;

const MAX_ATTESTATION_ENVELOPE_BYTES: usize = 8_192;
const MAX_ATTESTATION_ANCHORS_FILE_BYTES: u64 = 65_536;
const MAX_ATTESTATION_KID_BYTES: usize = 128;
const MAX_ATTESTATION_SCOPE_BYTES: usize = 256;
const MIN_ATTESTATION_NONCE_BYTES: usize = 16;
const MAX_ATTESTATION_NONCE_BYTES: usize = 128;

/// System and host Cotis names reserved by `quatiara`/`ipisd` (never allocatable or debuggable as workloads).
pub const SYSTEM_COTIS_NAMES: &[&str] = quatiara::spiffe::RESERVED_COTIS_NAMES;

/// Shell, privilege-escalation, and SSH binaries prohibited in Cotis commands.
pub const FORBIDDEN_EXECUTABLES: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/ash",
    "/usr/bin/dash",
    "/usr/bin/env",
    "/bin/busybox",
    "/usr/bin/busybox",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/bin/sudo",
    "/usr/bin/su",
];

/// Immutable host prefixes allowed for Cotis workload and approved debug executables.
pub const ALLOWED_EXECUTABLE_PREFIXES: &[&str] = &[
    "/usr/libexec/ibitus/",
    "/usr/lib/ibitus/bin/",
    "/var/lib/ibitus/images/",
];

/// Returns `true` if `basename` matches a forbidden shell, loader, escalation tool, or a
/// versioned/suffixed interpreter binary (delegates to `quatiara::validation`).
#[must_use]
pub(crate) fn is_forbidden_executable_basename(basename: &str) -> bool {
    quatiara::validation::is_forbidden_executable_basename(basename)
}

/// Hard upper bound on `AttachDebugCotis` TTL (matches Cedar policy `<= 900s`).
pub const MAX_DEBUG_TTL_SECS: u32 = 900;

/// Fail-closed validation errors returned by `validate_cotis_spec`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyValidationError {
    /// Invalid or reserved Cotis identifier.
    #[error("invalid or reserved cotis_id '{0}'")]
    InvalidCotisId(String),
    /// Invalid, reserved, or self-referential parent Cotis identifier.
    #[error("invalid or reserved parent_cotis_id '{0}'")]
    InvalidParentCotis(String),
    /// Tier was left unspecified or invalid.
    #[error("invalid or unspecified CotisTier value {0}")]
    InvalidTier(i32),
    /// Untrusted workload requested Tier 1 OCI container execution.
    #[error("untrusted workloads cannot run in Tier 1 OCI (shared host kernel)")]
    UntrustedTier1Oci,
    /// Workload requesting `io_uring` must run in a Tier 2 MicroVM, never Tier 1 or Tier 3.
    #[error("io_uring is prohibited in Tier 1 OCI and Tier 3 WASI (ADR-0006)")]
    IoUringForbidden,
    /// MicroVM workloads must specify a durable non-unspecified `DiskCacheMode`.
    #[error(
        "MicroVM Cotes require explicit durable disk_cache_mode (Writeback/Writethrough/DirectSync)"
    )]
    MissingDiskCacheMode,
    /// Missing or invalid resource cap values.
    #[error("resource limits must specify positive memory_max_bytes and pids_max")]
    InvalidLimits,
    /// Command empty, relative, contains traversal, or names a prohibited shell/SSH binary.
    #[error("invalid or forbidden executable command '{0}'")]
    InvalidCommand(String),
    /// Environment variable violated POSIX syntax, size, control-char, or security denylist rules.
    #[error("invalid or prohibited environment variable '{0}'")]
    InvalidEnv(String),
    /// Private mount specification contains traversal, empty paths, or invalid DAX mode.
    #[error("invalid private mount '{0}'")]
    InvalidMount(String),
    /// Signed Tier-1 trust attestation envelope is missing, malformed, expired, or unverified.
    #[error("invalid Tier-1 trust attestation: {0}")]
    InvalidTrustAttestation(String),
    /// Invalid debug TTL or target.
    #[error("invalid debug request: {0}")]
    InvalidDebug(String),
}

/// Versioned Ed25519 provenance attestation envelope matching `boasaba::TrustAttestationEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAttestationEnvelope {
    /// Envelope schema version (must equal [`TRUST_ATTESTATION_ENVELOPE_VERSION`]).
    pub version: u8,
    /// Signing key identifier (`kid`) supporting key rotation.
    pub kid: String,
    /// Node or cluster attestation scope binding.
    pub scope: String,
    /// Issuance timestamp in Unix milliseconds.
    pub issued_unix_ms: u64,
    /// Expiration timestamp in Unix milliseconds (`> issued_unix_ms`).
    pub expires_unix_ms: u64,
    /// Unique nonce preventing envelope replay.
    pub nonce: String,
    /// Base64-encoded 64-byte Ed25519 signature over [`canonical_cotis_spec_trust_payload`].
    pub signature_b64: String,
}

fn is_valid_ascii_token(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PolicyValidationError> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        PolicyValidationError::InvalidTrustAttestation(
            "attestation payload field exceeds u32 length".to_owned(),
        )
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Returns `true` when `image_ref` is pinned to a lowercase 64-hex `sha256` digest without
/// traversal, duplicate `@`, whitespace, or control characters.
#[must_use]
pub fn is_digest_pinned_image_ref(image_ref: &str) -> bool {
    if image_ref
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
        || image_ref.contains("..")
    {
        return false;
    }
    let Some((prefix, digest)) = image_ref.split_once("@sha256:") else {
        return false;
    };
    !prefix.trim().is_empty()
        && !prefix.contains('@')
        && quatiara::validation::validate_sha256_hex(digest).is_ok()
}

/// Canonical domain-separated payload over a [`CotisSpec`] matching `boasaba` byte-for-byte.
pub fn canonical_cotis_spec_trust_payload(
    spec: &CotisSpec,
    kid: &str,
    scope: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    nonce: &str,
) -> Result<Vec<u8>, PolicyValidationError> {
    let limits = spec.limits.as_ref().ok_or_else(|| {
        PolicyValidationError::InvalidTrustAttestation(
            "CotisSpec.limits is required for attestation verification".to_owned(),
        )
    })?;
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(TRUST_ATTESTATION_DOMAIN_V2);
    payload.push(TRUST_ATTESTATION_ENVELOPE_VERSION);
    push_len_prefixed(&mut payload, kid.as_bytes())?;
    push_len_prefixed(&mut payload, scope.as_bytes())?;
    payload.extend_from_slice(&issued_unix_ms.to_le_bytes());
    payload.extend_from_slice(&expires_unix_ms.to_le_bytes());
    push_len_prefixed(&mut payload, nonce.as_bytes())?;
    push_len_prefixed(&mut payload, spec.cotis_id.as_bytes())?;
    payload.extend_from_slice(&spec.tier.to_le_bytes());
    push_len_prefixed(&mut payload, spec.image_ref.as_bytes())?;
    match spec.workload_spiffe_id.as_ref() {
        Some(spiffe) => {
            payload.push(1);
            push_len_prefixed(&mut payload, spiffe.trust_domain.as_bytes())?;
            push_len_prefixed(&mut payload, spiffe.path.as_bytes())?;
        }
        None => payload.push(0),
    }

    let cmd_len = u32::try_from(spec.command.len()).map_err(|_| {
        PolicyValidationError::InvalidTrustAttestation("command argument count exceeds u32".into())
    })?;
    payload.extend_from_slice(&cmd_len.to_le_bytes());
    for arg in &spec.command {
        push_len_prefixed(&mut payload, arg.as_bytes())?;
    }

    let mut env_entries: Vec<(&str, &str)> = spec
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    env_entries.sort_unstable();
    let env_len = u32::try_from(env_entries.len()).map_err(|_| {
        PolicyValidationError::InvalidTrustAttestation("env entry count exceeds u32".into())
    })?;
    payload.extend_from_slice(&env_len.to_le_bytes());
    for (k, v) in env_entries {
        push_len_prefixed(&mut payload, k.as_bytes())?;
        push_len_prefixed(&mut payload, v.as_bytes())?;
    }

    let mounts_len = u32::try_from(spec.mounts.len()).map_err(|_| {
        PolicyValidationError::InvalidTrustAttestation("mount count exceeds u32".into())
    })?;
    payload.extend_from_slice(&mounts_len.to_le_bytes());
    for mount in &spec.mounts {
        push_len_prefixed(&mut payload, mount.source.as_bytes())?;
        push_len_prefixed(&mut payload, mount.destination.as_bytes())?;
        payload.push(u8::from(mount.read_only));
        payload.push(u8::from(mount.virtio_fs_dax));
        payload.extend_from_slice(&mount.propagation.to_le_bytes());
    }

    payload.extend_from_slice(&limits.memory_max_bytes.to_le_bytes());
    payload.extend_from_slice(&limits.cpu_quota_micros.to_le_bytes());
    payload.extend_from_slice(&limits.cpu_period_micros.to_le_bytes());
    payload.extend_from_slice(&limits.pids_max.to_le_bytes());
    payload.extend_from_slice(&limits.io_weight.to_le_bytes());
    payload.push(u8::from(spec.requires_io_uring));
    payload.extend_from_slice(&spec.disk_cache_mode.to_le_bytes());
    push_len_prefixed(&mut payload, spec.parent_cotis_id.as_bytes())?;
    Ok(payload)
}

/// Verifies signed Ed25519 Tier-1 provenance envelopes embedded in `CotisSpec.trust_attestation`.
#[derive(Debug, Clone)]
pub struct CotisTrustAttestationVerifier {
    keys: BTreeMap<String, [u8; 32]>,
    expected_scope: Option<String>,
    max_ttl_ms: u64,
    max_clock_skew_ms: u64,
    seen_nonces: Arc<Mutex<HashMap<String, u64>>>,
}

impl PartialEq for CotisTrustAttestationVerifier {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
            && self.expected_scope == other.expected_scope
            && self.max_ttl_ms == other.max_ttl_ms
            && self.max_clock_skew_ms == other.max_clock_skew_ms
    }
}

impl Eq for CotisTrustAttestationVerifier {}

impl CotisTrustAttestationVerifier {
    /// Constructs a verifier from a non-empty `kid -> raw 32-byte Ed25519 pubkey` map.
    pub fn from_key_set(keys: BTreeMap<String, [u8; 32]>) -> Result<Self, PolicyValidationError> {
        if keys.is_empty() {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "trust attestation key set must be non-empty".to_owned(),
            ));
        }
        for kid in keys.keys() {
            if !is_valid_ascii_token(kid, 1, MAX_ATTESTATION_KID_BYTES) {
                return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                    "invalid attestation key id '{kid}'"
                )));
            }
        }
        Ok(Self {
            keys,
            expected_scope: None,
            max_ttl_ms: DEFAULT_MAX_ATTESTATION_TTL_MS,
            max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
            seen_nonces: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Loads Ed25519 trust anchors from a regular non-symlink JSON file (`<= 64 KiB`).
    /// Accepts either `{"keys": {"<kid>": "<b64-32B>"}}` or flat `{"<kid>": "<b64-32B>"}`.
    pub fn from_anchors_file(path: &Path) -> Result<Self, PolicyValidationError> {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            PolicyValidationError::InvalidTrustAttestation(format!(
                "open attestation anchors '{}': {e}",
                path.display()
            ))
        })?;
        let st = fstat(&fd).map_err(|e| {
            PolicyValidationError::InvalidTrustAttestation(format!(
                "stat attestation anchors '{}': {e}",
                path.display()
            ))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "attestation anchors '{}' must be a regular non-symlink file",
                path.display()
            )));
        }
        let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        if file_len == 0 || file_len > MAX_ATTESTATION_ANCHORS_FILE_BYTES {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "attestation anchors '{}' size {file_len} outside 1..={MAX_ATTESTATION_ANCHORS_FILE_BYTES} bytes",
                path.display()
            )));
        }
        let mut raw = Vec::new();
        File::from(fd)
            .take(MAX_ATTESTATION_ANCHORS_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| {
                PolicyValidationError::InvalidTrustAttestation(format!(
                    "read attestation anchors '{}': {e}",
                    path.display()
                ))
            })?;
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_ATTESTATION_ANCHORS_FILE_BYTES {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "attestation anchors file exceeded 64 KiB".to_owned(),
            ));
        }

        let parsed: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
            PolicyValidationError::InvalidTrustAttestation(format!(
                "parse attestation anchors JSON: {e}"
            ))
        })?;
        let obj = parsed.as_object().ok_or_else(|| {
            PolicyValidationError::InvalidTrustAttestation(
                "attestation anchors JSON must be an object".to_owned(),
            )
        })?;
        let key_map_obj = match obj.get("keys") {
            Some(inner) => inner.as_object().ok_or_else(|| {
                PolicyValidationError::InvalidTrustAttestation(
                    "attestation anchors 'keys' field must be an object".to_owned(),
                )
            })?,
            None => obj,
        };
        let mut keys = BTreeMap::new();
        for (kid, val) in key_map_obj {
            let b64 = val.as_str().ok_or_else(|| {
                PolicyValidationError::InvalidTrustAttestation(format!(
                    "anchor key '{kid}' must be a base64 string"
                ))
            })?;
            let decoded = STANDARD.decode(b64.trim()).map_err(|e| {
                PolicyValidationError::InvalidTrustAttestation(format!(
                    "invalid base64 for anchor key '{kid}': {e}"
                ))
            })?;
            let raw_key: [u8; 32] = decoded.try_into().map_err(|_| {
                PolicyValidationError::InvalidTrustAttestation(format!(
                    "anchor key '{kid}' must decode to 32 raw Ed25519 bytes"
                ))
            })?;
            keys.insert(kid.clone(), raw_key);
        }
        Self::from_key_set(keys)
    }

    /// Pins the required cluster/node `scope` claim inside verified envelopes.
    pub fn with_expected_scope(
        mut self,
        scope: impl Into<String>,
    ) -> Result<Self, PolicyValidationError> {
        let scope = scope.into();
        if !is_valid_ascii_token(&scope, 1, MAX_ATTESTATION_SCOPE_BYTES) {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "invalid expected attestation scope '{scope}'"
            )));
        }
        self.expected_scope = Some(scope);
        Ok(self)
    }

    /// Sets the maximum permitted envelope TTL (`expires_unix_ms - issued_unix_ms`).
    pub fn with_max_ttl_ms(mut self, max_ttl_ms: u64) -> Result<Self, PolicyValidationError> {
        if max_ttl_ms == 0 {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "max_ttl_ms must be positive".to_owned(),
            ));
        }
        self.max_ttl_ms = max_ttl_ms;
        Ok(self)
    }

    /// Sets the maximum permitted forward clock skew for `issued_unix_ms`.
    #[must_use]
    pub const fn with_max_clock_skew_ms(mut self, max_clock_skew_ms: u64) -> Self {
        self.max_clock_skew_ms = max_clock_skew_ms;
        self
    }

    /// Verifies `spec.trust_attestation` against the current system wall clock.
    pub fn verify_spec(&self, spec: &CotisSpec) -> Result<(), PolicyValidationError> {
        self.verify_spec_at(spec, now_unix_ms())
    }

    /// Verifies `spec.trust_attestation` against an explicit `now_ms` timestamp.
    pub fn verify_spec_at(
        &self,
        spec: &CotisSpec,
        now_ms: u64,
    ) -> Result<(), PolicyValidationError> {
        if spec.trust_attestation.is_empty() {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "missing provenance attestation envelope".to_owned(),
            ));
        }
        if spec.trust_attestation.len() > MAX_ATTESTATION_ENVELOPE_BYTES {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "attestation envelope exceeds {MAX_ATTESTATION_ENVELOPE_BYTES} bytes"
            )));
        }
        if !is_digest_pinned_image_ref(&spec.image_ref) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "trusted_workload image_ref must be pinned with @sha256:<64-hex>".to_owned(),
            ));
        }
        let env: TrustAttestationEnvelope = serde_json::from_slice(&spec.trust_attestation)
            .map_err(|e| {
                PolicyValidationError::InvalidTrustAttestation(format!(
                    "malformed attestation envelope JSON: {e}"
                ))
            })?;
        if env.version != TRUST_ATTESTATION_ENVELOPE_VERSION {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "unsupported attestation version {}",
                env.version
            )));
        }
        if !is_valid_ascii_token(&env.kid, 1, MAX_ATTESTATION_KID_BYTES) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "invalid attestation kid".to_owned(),
            ));
        }
        if !is_valid_ascii_token(&env.scope, 1, MAX_ATTESTATION_SCOPE_BYTES) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "invalid attestation scope".to_owned(),
            ));
        }
        if let Some(expected) = self.expected_scope.as_deref()
            && env.scope != expected
        {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "attestation scope mismatch: expected '{expected}', got '{}'",
                env.scope
            )));
        }
        if !is_valid_ascii_token(
            &env.nonce,
            MIN_ATTESTATION_NONCE_BYTES,
            MAX_ATTESTATION_NONCE_BYTES,
        ) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "invalid attestation nonce".to_owned(),
            ));
        }
        if env.expires_unix_ms <= env.issued_unix_ms {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "attestation expires_unix_ms must exceed issued_unix_ms".to_owned(),
            ));
        }
        let ttl = env.expires_unix_ms.saturating_sub(env.issued_unix_ms);
        if ttl > self.max_ttl_ms {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "attestation TTL {ttl} ms exceeds maximum {} ms",
                self.max_ttl_ms
            )));
        }
        if env.issued_unix_ms > now_ms.saturating_add(self.max_clock_skew_ms) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "attestation issued_unix_ms is too far in the future".to_owned(),
            ));
        }
        if now_ms >= env.expires_unix_ms {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "attestation envelope has expired".to_owned(),
            ));
        }
        let Some(pubkey) = self.keys.get(&env.kid) else {
            return Err(PolicyValidationError::InvalidTrustAttestation(format!(
                "unknown attestation key id '{}'",
                env.kid
            )));
        };
        let sig_bytes = STANDARD.decode(env.signature_b64.trim()).map_err(|e| {
            PolicyValidationError::InvalidTrustAttestation(format!(
                "invalid base64 attestation signature: {e}"
            ))
        })?;
        let sig: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            PolicyValidationError::InvalidTrustAttestation(
                "Ed25519 attestation signature must be 64 bytes".to_owned(),
            )
        })?;
        let payload = canonical_cotis_spec_trust_payload(
            spec,
            &env.kid,
            &env.scope,
            env.issued_unix_ms,
            env.expires_unix_ms,
            &env.nonce,
        )?;
        UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(&payload, &sig)
            .map_err(|_| {
                PolicyValidationError::InvalidTrustAttestation(
                    "Ed25519 attestation signature verification failed".to_owned(),
                )
            })?;
        // Bounded TTL nonce replay cache keyed by "<kid>:<nonce>".
        let cache_key = format!("{}:{}", env.kid, env.nonce);
        let mut seen = self.seen_nonces.lock().map_err(|_| {
            PolicyValidationError::InvalidTrustAttestation("nonce cache lock poisoned".to_owned())
        })?;
        seen.retain(|_, exp| *exp > now_ms);
        if seen.contains_key(&cache_key) {
            return Err(PolicyValidationError::InvalidTrustAttestation(
                "replayed attestation nonce rejected".to_owned(),
            ));
        }
        if seen.len() >= MAX_SEEN_NONCES
            && let Some(evict_key) = seen
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            seen.remove(&evict_key);
        }
        seen.insert(cache_key, env.expires_unix_ms);
        Ok(())
    }
}

/// Admission policy controlling verification of `CotisSpec.trust_attestation`.
#[derive(Debug, Clone)]
pub enum TrustAttestationPolicy {
    /// Require a valid Ed25519 attestation envelope whenever `trusted_workload` or
    /// `trust_attestation` is present.
    RequireVerified(CotisTrustAttestationVerifier),
    /// Reject any `trusted_workload` or `trust_attestation` request because no anchors are loaded.
    FailClosedUnconfigured,
    /// Permit direct local mTLS `ibctl` requests with `trusted_workload = true` and empty
    /// `trust_attestation`, while rejecting any non-empty unverified envelope fail-closed.
    AllowUnattestedLocal,
}

/// JSONL audit event appended for `maiand::StreamLsmEvents` whenever `ocad` or `oquenad` denies an action.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEventRecord {
    /// Unix timestamp in milliseconds.
    pub timestamp_unix_ms: u64,
    /// Target Cotis ID or `host`.
    pub cotis_id: String,
    /// Security enforcement hook (`ocad.policy` / `oquenad.cedar`).
    pub hook: String,
    /// Requested action/operation name.
    pub action: String,
    /// False for denied attempts.
    pub allowed: bool,
    /// Diagnostic explanation.
    pub detail: String,
}

/// Appends one JSONL audit event to `audit_log_path` (best-effort).
pub fn append_audit_event(
    audit_log_path: Option<&Path>,
    cotis_id: &str,
    hook: &str,
    action: &str,
    allowed: bool,
    detail: &str,
) {
    let Some(path) = audit_log_path else {
        return;
    };
    let rec = AuditEventRecord {
        timestamp_unix_ms: now_unix_ms(),
        cotis_id: cotis_id.to_owned(),
        hook: hook.to_owned(),
        action: action.to_owned(),
        allowed,
        detail: detail.to_owned(),
    };
    if let Ok(line) = serde_json::to_string(&rec) {
        let _ = append_bounded_jsonl(path, &line, DEFAULT_AUDIT_LOG_MAX_BYTES);
    }
}

/// Validates cgroup v2 workload resource limits fail-closed (delegates to `quatiara::validation`).
pub fn validate_resource_limits(limits: &ResourceLimits) -> Result<(), PolicyValidationError> {
    quatiara::validation::validate_resource_limits(limits)
        .map_err(|_| PolicyValidationError::InvalidLimits)
}

/// Validates a workload `CotisSpec` enforcing ADR-0005/ADR-0006 invariants and strict immutable
/// executable prefixes fail-closed.
pub fn validate_cotis_spec(spec: &CotisSpec) -> Result<(), PolicyValidationError> {
    validate_cotis_spec_with_policy(spec, true)
}

/// Validates a workload `CotisSpec` against both base policy and `trust_policy`.
pub fn validate_cotis_spec_with_trust(
    spec: &CotisSpec,
    require_allowlisted_exec_prefix: bool,
    trust_policy: &TrustAttestationPolicy,
) -> Result<(), PolicyValidationError> {
    validate_cotis_spec_with_policy(spec, require_allowlisted_exec_prefix)?;
    match trust_policy {
        TrustAttestationPolicy::RequireVerified(verifier) => {
            if !spec.trusted_workload && !spec.trust_attestation.is_empty() {
                return Err(PolicyValidationError::InvalidTrustAttestation(
                    "stray trust_attestation present on untrusted workload".to_owned(),
                ));
            }
            if spec.trusted_workload || !spec.trust_attestation.is_empty() {
                verifier.verify_spec(spec)?;
            }
        }
        TrustAttestationPolicy::FailClosedUnconfigured => {
            if spec.trusted_workload || !spec.trust_attestation.is_empty() {
                return Err(PolicyValidationError::InvalidTrustAttestation(
                    "trust attestation verifier is not configured".to_owned(),
                ));
            }
        }
        TrustAttestationPolicy::AllowUnattestedLocal => {
            if !spec.trust_attestation.is_empty() {
                return Err(PolicyValidationError::InvalidTrustAttestation(
                    "unverified trust_attestation rejected without configured anchors".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Strictly validates a workload `CotisSpec`, requiring allowlisted executable prefixes and a
/// valid Ed25519 trust attestation envelope verified by `verifier`.
pub fn validate_cotis_spec_strict(
    spec: &CotisSpec,
    verifier: &CotisTrustAttestationVerifier,
) -> Result<(), PolicyValidationError> {
    validate_cotis_spec_with_trust(
        spec,
        true,
        &TrustAttestationPolicy::RequireVerified(verifier.clone()),
    )
}

/// Validates a workload `CotisSpec`, requiring [`ALLOWED_EXECUTABLE_PREFIXES`] when
/// `require_allowlisted_exec_prefix` is `true` (always `true` in production isolated mode).
pub fn validate_cotis_spec_with_policy(
    spec: &CotisSpec,
    require_allowlisted_exec_prefix: bool,
) -> Result<(), PolicyValidationError> {
    let normalized_id = spec.cotis_id.to_ascii_lowercase();
    if !is_valid_cotis_id(&spec.cotis_id) || SYSTEM_COTIS_NAMES.contains(&normalized_id.as_str()) {
        return Err(PolicyValidationError::InvalidCotisId(spec.cotis_id.clone()));
    }
    if !spec.parent_cotis_id.is_empty() {
        let normalized_parent = spec.parent_cotis_id.to_ascii_lowercase();
        if !is_valid_cotis_id(&spec.parent_cotis_id)
            || SYSTEM_COTIS_NAMES.contains(&normalized_parent.as_str())
            || spec.parent_cotis_id == spec.cotis_id
        {
            return Err(PolicyValidationError::InvalidParentCotis(
                spec.parent_cotis_id.clone(),
            ));
        }
    }

    let tier = CotisTier::try_from(spec.tier)
        .map_err(|_| PolicyValidationError::InvalidTier(spec.tier))?;
    if tier == CotisTier::Unspecified {
        return Err(PolicyValidationError::InvalidTier(spec.tier));
    }

    if tier == CotisTier::Oci && !spec.trusted_workload {
        return Err(PolicyValidationError::UntrustedTier1Oci);
    }

    if spec.requires_io_uring && matches!(tier, CotisTier::Oci | CotisTier::WasiCapability) {
        return Err(PolicyValidationError::IoUringForbidden);
    }

    let is_microvm = matches!(
        tier,
        CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful
    );
    if is_microvm {
        let mode = DiskCacheMode::try_from(spec.disk_cache_mode)
            .map_err(|_| PolicyValidationError::MissingDiskCacheMode)?;
        if mode == DiskCacheMode::Unspecified {
            return Err(PolicyValidationError::MissingDiskCacheMode);
        }
    }

    let Some(limits) = spec.limits.as_ref() else {
        return Err(PolicyValidationError::InvalidLimits);
    };
    validate_resource_limits(limits)?;

    quatiara::validation::validate_workload_command(&spec.command).map_err(|err| match err {
        quatiara::validation::ValidationError::InvalidCommand(msg) => {
            PolicyValidationError::InvalidCommand(msg)
        }
        other => PolicyValidationError::InvalidCommand(other.to_string()),
    })?;
    let Some(bin) = spec.command.first() else {
        return Err(PolicyValidationError::InvalidCommand("<empty>".to_owned()));
    };
    validate_executable_path_with_policy(bin, require_allowlisted_exec_prefix)?;

    quatiara::validation::validate_workload_env(
        spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )
    .map_err(|err| match err {
        quatiara::validation::ValidationError::InvalidEnv(msg) => {
            PolicyValidationError::InvalidEnv(msg)
        }
        other => PolicyValidationError::InvalidEnv(other.to_string()),
    })?;

    quatiara::validation::validate_private_mounts(&spec.mounts, is_microvm).map_err(
        |err| match err {
            quatiara::validation::ValidationError::InvalidMount(msg) => {
                PolicyValidationError::InvalidMount(msg)
            }
            other => PolicyValidationError::InvalidMount(other.to_string()),
        },
    )?;

    Ok(())
}

/// Validates a Cotis entrypoint executable path under strict immutable prefix enforcement,
/// blocking canonicalization bypasses, forbidden shells/interpreters, and versioned interpreters.
pub fn validate_executable_path(bin: &str) -> Result<(), PolicyValidationError> {
    validate_executable_path_with_policy(bin, true)
}

/// Validates a Cotis entrypoint executable path, requiring [`ALLOWED_EXECUTABLE_PREFIXES`] when
/// `require_allowlisted_prefix` is `true`.
pub fn validate_executable_path_with_policy(
    bin: &str,
    require_allowlisted_prefix: bool,
) -> Result<(), PolicyValidationError> {
    if !quatiara::validation::is_canonical_nonroot_abs_path(bin)
        || FORBIDDEN_EXECUTABLES.contains(&bin)
    {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    let Some(basename) = Path::new(bin).file_name().and_then(|s| s.to_str()) else {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    };
    if is_forbidden_executable_basename(basename) {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    if require_allowlisted_prefix
        && !ALLOWED_EXECUTABLE_PREFIXES
            .iter()
            .any(|prefix| bin.starts_with(prefix))
    {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    Ok(())
}

/// Validates a single Tier 1 workload private bind mount (delegates to `quatiara::validation`).
pub fn validate_private_mount(
    source: &str,
    destination: &str,
    read_only: bool,
    virtio_fs_dax: bool,
) -> Result<(), PolicyValidationError> {
    validate_private_mount_with_propagation(
        source,
        destination,
        read_only,
        virtio_fs_dax,
        quatiara::v0::MountPropagation::Private as i32,
    )
}

/// Validates a single Tier 1 private bind mount including explicit CSI `propagation` rules.
pub fn validate_private_mount_with_propagation(
    source: &str,
    destination: &str,
    read_only: bool,
    virtio_fs_dax: bool,
    propagation: i32,
) -> Result<(), PolicyValidationError> {
    let mount = PrivateMount {
        source: source.to_owned(),
        destination: destination.to_owned(),
        read_only,
        virtio_fs_dax,
        propagation,
    };
    quatiara::validation::validate_private_mounts(&[mount], false).map_err(|err| match err {
        quatiara::validation::ValidationError::InvalidMount(msg) => {
            PolicyValidationError::InvalidMount(msg)
        }
        other => PolicyValidationError::InvalidMount(other.to_string()),
    })
}

/// Validates parameters for `AttachDebugCotis`.
pub fn validate_debug_request(
    target_cotis_id: &str,
    debug_image_ref: &str,
    ttl_seconds: u32,
) -> Result<(), PolicyValidationError> {
    let normalized_target = target_cotis_id.to_ascii_lowercase();
    if !is_valid_cotis_id(target_cotis_id)
        || SYSTEM_COTIS_NAMES.contains(&normalized_target.as_str())
    {
        return Err(PolicyValidationError::InvalidDebug(format!(
            "cannot attach debug cotis to '{target_cotis_id}'"
        )));
    }
    if debug_image_ref.trim().is_empty() {
        return Err(PolicyValidationError::InvalidDebug(
            "debug_image_ref must not be empty".to_owned(),
        ));
    }
    if ttl_seconds == 0 || ttl_seconds > MAX_DEBUG_TTL_SECS {
        return Err(PolicyValidationError::InvalidDebug(format!(
            "ttl_seconds={ttl_seconds} outside allowed 1..={MAX_DEBUG_TTL_SECS}s range"
        )));
    }
    Ok(())
}

/// Validates a Cotis identifier (`[a-z0-9_-]{1,64}`).
#[must_use]
pub fn is_valid_cotis_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{PrivateMount, ResourceLimits};
    use tempfile::tempdir;

    use super::*;

    fn valid_oci_spec() -> CotisSpec {
        CotisSpec {
            cotis_id: "app-01".to_owned(),
            tier: CotisTier::Oci as i32,
            image_ref: "oci://local/probe".to_owned(),
            command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
            trusted_workload: true,
            requires_io_uring: false,
            limits: Some(ResourceLimits {
                memory_max_bytes: 32 * 1024 * 1024,
                cpu_quota_micros: 100_000,
                cpu_period_micros: 100_000,
                pids_max: 16,
                io_weight: 100,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn rejects_untrusted_oci_io_uring_shells_and_bad_debug_ttl() {
        assert!(validate_cotis_spec(&valid_oci_spec()).is_ok());

        let mut sys_name = valid_oci_spec();
        sys_name.cotis_id = "oquenad".to_owned();
        assert!(matches!(
            validate_cotis_spec(&sys_name),
            Err(PolicyValidationError::InvalidCotisId(_))
        ));

        let mut untrusted = valid_oci_spec();
        untrusted.trusted_workload = false;
        assert_eq!(
            validate_cotis_spec(&untrusted),
            Err(PolicyValidationError::UntrustedTier1Oci)
        );

        let mut io_uring = valid_oci_spec();
        io_uring.requires_io_uring = true;
        assert_eq!(
            validate_cotis_spec(&io_uring),
            Err(PolicyValidationError::IoUringForbidden)
        );

        let mut shell = valid_oci_spec();
        shell.command = vec!["/bin/sh".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&shell),
            Err(PolicyValidationError::InvalidCommand(_))
        ));

        for bad_exec in [
            "/tmp/probe",
            "/usr/bin/cat",
            "/usr/libexec/ibitus/python3.12",
            "/usr/libexec/ibitus/python3.11-dbg",
            "/usr/libexec/ibitus/perl5.38",
            "/usr/libexec/ibitus/ruby3.2",
            "/usr/libexec/ibitus/bash5",
            "/usr/libexec/ibitus/lua5.4",
            "/usr/libexec/ibitus/node20",
            "/usr/libexec/ibitus/php8.3",
            "/usr/libexec/ibitus/sh.distrib",
            "/usr/libexec/ibitus/ld-linux-x86-64.so.2",
        ] {
            assert!(
                validate_executable_path(bad_exec).is_err(),
                "strict executable policy must reject {bad_exec}"
            );
        }
        assert!(validate_executable_path("/usr/libexec/ibitus/ibitus-cotis-probe").is_ok());
        assert!(validate_executable_path("/usr/lib/ibitus/bin/custom-tool").is_ok());
        assert!(validate_executable_path("/var/lib/ibitus/images/app/bin/server").is_ok());
        assert!(validate_executable_path_with_policy("/tmp/probe", false).is_ok());

        let mut rw_dax = valid_oci_spec();
        rw_dax.mounts.push(PrivateMount {
            source: "/var/lib/ibitus/volumes/v1".to_owned(),
            destination: "/data".to_owned(),
            read_only: false,
            virtio_fs_dax: true,
            ..Default::default()
        });
        assert!(matches!(
            validate_cotis_spec(&rw_dax),
            Err(PolicyValidationError::InvalidMount(_))
        ));

        let mut microvm_no_cache = valid_oci_spec();
        microvm_no_cache.tier = CotisTier::MicrovmStateful as i32;
        microvm_no_cache.disk_cache_mode = DiskCacheMode::Unspecified as i32;
        assert_eq!(
            validate_cotis_spec(&microvm_no_cache),
            Err(PolicyValidationError::MissingDiskCacheMode)
        );

        assert!(is_valid_cotis_id("valid_id-01"));
        assert!(is_valid_cotis_id(&"a".repeat(64)));
        assert!(!is_valid_cotis_id(""));
        assert!(!is_valid_cotis_id(&"a".repeat(65)));
        assert!(!is_valid_cotis_id("bad/id"));

        let mut zero_mem = valid_oci_spec();
        zero_mem.limits.as_mut().unwrap().memory_max_bytes = 0;
        assert_eq!(
            validate_cotis_spec(&zero_mem),
            Err(PolicyValidationError::InvalidLimits)
        );
        let mut zero_pids = valid_oci_spec();
        zero_pids.limits.as_mut().unwrap().pids_max = 0;
        assert_eq!(
            validate_cotis_spec(&zero_pids),
            Err(PolicyValidationError::InvalidLimits)
        );

        let mut rel_cmd = valid_oci_spec();
        rel_cmd.command = vec!["relative/bin".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&rel_cmd),
            Err(PolicyValidationError::InvalidCommand(_))
        ));
        let mut trav_cmd = valid_oci_spec();
        trav_cmd.command = vec!["/usr/bin/../bin/probe".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&trav_cmd),
            Err(PolicyValidationError::InvalidCommand(_))
        ));
        for bypass in [
            "//bin/sh",
            "/usr/bin/./sh",
            "/usr/bin/env",
            "/bin/busybox",
            "/bin/dash",
            "/opt/tools/SH",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/perl",
            "/usr/bin/ruby",
            "/usr/bin/nc",
            "/usr/bin/ncat",
            "/usr/bin/socat",
            "/usr/libexec/ibitus/",
            "/usr/libexec/ibitus/app\n",
            "/usr/libexec/ibitus/app\x1f",
        ] {
            let mut bad_cmd = valid_oci_spec();
            bad_cmd.command = vec![bypass.to_owned()];
            assert!(
                matches!(
                    validate_cotis_spec(&bad_cmd),
                    Err(PolicyValidationError::InvalidCommand(_))
                ),
                "command '{bypass}' must be rejected"
            );
        }

        for (src, dst, ro, dax, expect_ok) in [
            ("/var/lib/ibitus/volumes/v1", "/data", true, true, false),
            ("/var/lib/ibitus/volumes/v 1", "/data", true, false, true),
            ("/var/lib/ibitus/volumes/rw", "/rw/dst", false, false, true),
            ("/var/lib/ibitus/shared/ro", "/ro/dst", true, false, true),
            ("/var/lib/ibitus/shared/rw", "/rw/dst", false, false, false),
            ("/var/lib/ibitus/images/img1", "/app", true, false, true),
            ("", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "", true, false, false),
            ("rel/src", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "rel/dst", true, false, false),
            (
                "/var/lib/ibitus/volumes/../aron",
                "/dst",
                true,
                false,
                false,
            ),
            (
                "/var/lib/ibitus/volumes/v1",
                "/dst/../x",
                true,
                false,
                false,
            ),
            ("/var/lib/ibitus/volumes/./v1", "/dst", true, false, false),
            ("/var/lib/ibitus//volumes/v1", "/dst", true, false, false),
            ("/var/lib/ibitus/shared/rw", "/rw/dst", false, true, false),
            ("/var/lib/ibitus/aron", "/secrets", true, false, false),
            ("/var/lib/ibitus/aron/jwt", "/secrets", true, false, false),
            ("/run/ibitus", "/sock", true, false, false),
            ("/sys/fs/cgroup", "/cg", true, false, false),
            ("/", "/host", true, false, false),
            ("/tmp/evil", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "/proc", true, false, false),
            (
                "/var/lib/ibitus/volumes/v1",
                "/.old_root",
                true,
                false,
                false,
            ),
        ] {
            let mut spec = valid_oci_spec();
            spec.mounts.push(PrivateMount {
                source: src.to_owned(),
                destination: dst.to_owned(),
                read_only: ro,
                virtio_fs_dax: dax,
                ..Default::default()
            });
            assert_eq!(validate_cotis_spec(&spec).is_ok(), expect_ok, "{src}:{dst}");
        }

        assert!(validate_debug_request("app-01", "oci://dbg", 300).is_ok());
        assert!(validate_debug_request("app-01", "oci://dbg", 900).is_ok());
        for reserved in ["arond", "ipisd", "root", "system", "ntpd-rs", "init.scope"] {
            let mut rspec = valid_oci_spec();
            rspec.cotis_id = reserved.to_owned();
            assert!(
                matches!(
                    validate_cotis_spec(&rspec),
                    Err(PolicyValidationError::InvalidCotisId(_))
                ),
                "reserved name '{reserved}' must be rejected in validate_cotis_spec"
            );
            assert!(
                validate_debug_request(reserved, "oci://dbg", 300).is_err(),
                "reserved name '{reserved}' must be rejected in validate_debug_request"
            );
        }
        assert!(validate_debug_request("app-01", "oci://dbg", 901).is_err());

        // parent_cotis_id validation rejects system/reserved, traversal, and self-parenting.
        let mut valid_nested = valid_oci_spec();
        valid_nested.parent_cotis_id = "sandbox-01".to_owned();
        assert!(validate_cotis_spec(&valid_nested).is_ok());
        for bad_parent in ["oquenad", "init.scope", "workloads", "../x", "app-01"] {
            let mut bp = valid_oci_spec();
            bp.parent_cotis_id = bad_parent.to_owned();
            assert!(
                matches!(
                    validate_cotis_spec(&bp),
                    Err(PolicyValidationError::InvalidParentCotis(_))
                ),
                "parent_cotis_id '{bad_parent}' must be rejected"
            );
        }

        // validate_resource_limits bounds checks (quatiara enforces MIN_MEMORY_MAX_BYTES = 4 MiB).
        let min_mem = 4 * 1024 * 1024;
        assert!(
            validate_resource_limits(&ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 0,
                cpu_period_micros: 0,
                pids_max: 1,
                io_weight: 0,
            })
            .is_ok()
        );
        assert!(
            validate_resource_limits(&ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 1_000,
                cpu_period_micros: 1_000_000,
                pids_max: 1,
                io_weight: 10_000,
            })
            .is_ok()
        );
        for bad_limits in [
            ResourceLimits {
                memory_max_bytes: min_mem - 1,
                cpu_quota_micros: 0,
                cpu_period_micros: 0,
                pids_max: 1,
                io_weight: 0,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 0,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 0,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 999,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 999,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 1_000_001,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: min_mem,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 10_001,
            },
        ] {
            assert_eq!(
                validate_resource_limits(&bad_limits),
                Err(PolicyValidationError::InvalidLimits),
                "expected InvalidLimits for {bad_limits:?}"
            );
        }

        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("nested/dir/audit.jsonl");
        append_audit_event(
            Some(&audit_path),
            "app-01",
            "ocad.policy",
            "AllocateCotis",
            false,
            "untrusted tier 1",
        );
        let content = std::fs::read_to_string(&audit_path).unwrap();
        assert!(content.contains("AllocateCotis"));
        let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert!(parsed["timestamp_unix_ms"].as_u64().unwrap() > 1_700_000_000_000);

        // virtio-fs DAX read-only mount is permitted on MicroVM tiers.
        let mut microvm_dax = valid_oci_spec();
        microvm_dax.tier = CotisTier::MicrovmStateful as i32;
        microvm_dax.disk_cache_mode = DiskCacheMode::Writeback as i32;
        microvm_dax.mounts.push(PrivateMount {
            source: "/var/lib/ibitus/volumes/v1".to_owned(),
            destination: "/data".to_owned(),
            read_only: true,
            virtio_fs_dax: true,
            ..Default::default()
        });
        assert!(validate_cotis_spec(&microvm_dax).is_ok());

        // CSI rshared/rslave propagation allowed strictly beneath /var/lib/ibitus/volumes/csi/.
        assert!(
            validate_private_mount_with_propagation(
                "/var/lib/ibitus/volumes/csi/pvc-1",
                "/mnt/csi",
                false,
                false,
                quatiara::v0::MountPropagation::Rshared as i32,
            )
            .is_ok()
        );
        assert!(
            validate_private_mount_with_propagation(
                "/var/lib/ibitus/volumes/plain",
                "/mnt/csi",
                false,
                false,
                quatiara::v0::MountPropagation::Rshared as i32,
            )
            .is_err()
        );

        // Forbidden env vars fail closed via quatiara::validation.
        for bad_env in ["LD_PRELOAD", "PYTHONPATH", "BASH_ENV"] {
            let mut env_spec = valid_oci_spec();
            env_spec.env.insert(bad_env.to_owned(), "/evil".to_owned());
            assert!(
                matches!(
                    validate_cotis_spec(&env_spec),
                    Err(PolicyValidationError::InvalidEnv(_))
                ),
                "expected InvalidEnv for {bad_env}"
            );
        }
    }

    #[test]
    fn verifies_signed_cotis_trust_attestation_and_anchors_file() {
        use aws_lc_rs::rand::{SystemRandom, generate};
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let nonce_raw: [u8; 16] = generate(&rng).unwrap().expose();
        let nonce = nonce_raw
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let digest = generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let now_ms = 1_800_000_000_000u64;
        let issued = now_ms - 1_000;
        let expires = now_ms + 60_000;
        let mut spec = valid_oci_spec();
        spec.image_ref = format!("ghcr.io/fike/app@sha256:{digest}");

        let payload =
            canonical_cotis_spec_trust_payload(&spec, "k1", "node-a", issued, expires, &nonce)
                .unwrap();
        let sig = kp.sign(&payload);
        let env = TrustAttestationEnvelope {
            version: TRUST_ATTESTATION_ENVELOPE_VERSION,
            kid: "k1".to_owned(),
            scope: "node-a".to_owned(),
            issued_unix_ms: issued,
            expires_unix_ms: expires,
            nonce,
            signature_b64: STANDARD.encode(sig.as_ref()),
        };
        spec.trust_attestation = serde_json::to_vec(&env).unwrap();

        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), pub_bytes);
        let verifier = CotisTrustAttestationVerifier::from_key_set(keys)
            .unwrap()
            .with_expected_scope("node-a")
            .unwrap();
        assert!(verifier.verify_spec_at(&spec, now_ms).is_ok());
        // Replaying the same valid signed envelope must fail closed.
        assert!(verifier.verify_spec_at(&spec, now_ms).is_err());

        // Expiry and future clock skew fail closed.
        assert!(verifier.verify_spec_at(&spec, expires).is_err());
        assert!(verifier.verify_spec_at(&spec, issued - 60_000).is_err());

        // Tampering with command, env, mounts, propagation, parent_cotis_id, limits, or image_ref invalidates signature.
        let mut bad_parent = spec.clone();
        bad_parent.parent_cotis_id = "pod-parent-evil".to_owned();
        assert!(verifier.verify_spec_at(&bad_parent, now_ms).is_err());

        let mut mount_spec = valid_oci_spec();
        mount_spec.image_ref = spec.image_ref.clone();
        mount_spec.mounts.push(PrivateMount {
            source: "/var/lib/ibitus/volumes/v1".to_owned(),
            destination: "/data".to_owned(),
            read_only: false,
            virtio_fs_dax: false,
            propagation: quatiara::v0::MountPropagation::Private as i32,
        });
        let m_nonce_raw: [u8; 16] = generate(&rng).unwrap().expose();
        let m_nonce: String = m_nonce_raw.iter().map(|b| format!("{b:02x}")).collect();
        let m_payload = canonical_cotis_spec_trust_payload(
            &mount_spec,
            "k1",
            "node-a",
            issued,
            expires,
            &m_nonce,
        )
        .unwrap();
        let m_sig = kp.sign(&m_payload);
        mount_spec.trust_attestation = serde_json::to_vec(&TrustAttestationEnvelope {
            version: TRUST_ATTESTATION_ENVELOPE_VERSION,
            kid: "k1".to_owned(),
            scope: "node-a".to_owned(),
            issued_unix_ms: issued,
            expires_unix_ms: expires,
            nonce: m_nonce,
            signature_b64: STANDARD.encode(m_sig.as_ref()),
        })
        .unwrap();
        let mut tampered_prop = mount_spec.clone();
        tampered_prop.mounts[0].propagation = quatiara::v0::MountPropagation::Rshared as i32;
        assert!(verifier.verify_spec_at(&tampered_prop, now_ms).is_err());
        assert!(verifier.verify_spec_at(&mount_spec, now_ms).is_ok());
        let mut bad_img = spec.clone();
        bad_img.image_ref = format!(
            "ghcr.io/fike/other@sha256:{}",
            generate::<[u8; 32]>(&rng)
                .unwrap()
                .expose()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        assert!(verifier.verify_spec_at(&bad_img, now_ms).is_err());

        let mut bad_cmd = spec.clone();
        bad_cmd.command.push("--tampered".to_owned());
        assert!(verifier.verify_spec_at(&bad_cmd, now_ms).is_err());

        let mut bad_env = spec.clone();
        bad_env.env.insert("FOO".to_owned(), "bar".to_owned());
        assert!(verifier.verify_spec_at(&bad_env, now_ms).is_err());

        let mut bad_limits = spec.clone();
        bad_limits.limits.as_mut().unwrap().pids_max = 99;
        assert!(verifier.verify_spec_at(&bad_limits, now_ms).is_err());

        // Wrong scope rejected.
        let wrong_scope = verifier.clone().with_expected_scope("node-b").unwrap();
        assert!(wrong_scope.verify_spec_at(&spec, now_ms).is_err());

        // AllowUnattestedLocal rejects stray unverified envelopes; FailClosedUnconfigured rejects trusted workloads.
        assert!(matches!(
            validate_cotis_spec_with_trust(
                &spec,
                true,
                &TrustAttestationPolicy::AllowUnattestedLocal
            ),
            Err(PolicyValidationError::InvalidTrustAttestation(_))
        ));
        let mut no_env = spec.clone();
        no_env.trust_attestation.clear();
        assert!(
            validate_cotis_spec_with_trust(
                &no_env,
                true,
                &TrustAttestationPolicy::AllowUnattestedLocal
            )
            .is_ok()
        );
        assert!(matches!(
            validate_cotis_spec_with_trust(
                &no_env,
                true,
                &TrustAttestationPolicy::FailClosedUnconfigured
            ),
            Err(PolicyValidationError::InvalidTrustAttestation(_))
        ));

        // Anchors file loading rejects missing and symlinked paths, accepts valid JSON.
        let dir = tempdir().unwrap();
        let anchors_path = dir.path().join("anchors.json");
        std::fs::write(
            &anchors_path,
            serde_json::to_vec(&serde_json::json!({
                "keys": { "k1": STANDARD.encode(pub_bytes) }
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = CotisTrustAttestationVerifier::from_anchors_file(&anchors_path).unwrap();
        assert!(loaded.verify_spec_at(&spec, now_ms).is_ok());
        assert!(
            CotisTrustAttestationVerifier::from_anchors_file(&dir.path().join("missing.json"))
                .is_err()
        );
        let sym_path = dir.path().join("anchors-link.json");
        std::os::unix::fs::symlink(&anchors_path, &sym_path).unwrap();
        assert!(CotisTrustAttestationVerifier::from_anchors_file(&sym_path).is_err());
    }
}
