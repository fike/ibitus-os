// SPDX-License-Identifier: Apache-2.0
//! Signed Cedar policy bundle verification, break-glass quorum checks, and replay floor.

use super::*;

/// Canonical fields signed by an operator key inside `BreakGlassApproval`.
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
pub(super) struct PersistedPolicyRevisionFloor {
    min_revision: u64,
}

pub(super) fn load_policy_revision_floor(state_dir: &Path) -> Result<u64, String> {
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

pub(super) fn persist_policy_revision_floor(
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
pub(super) struct BreakGlassReplayEntry {
    ticket_id: String,
    approver_pubkey_hex: String,
    bundle_revision: u64,
    expires_unix_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct BreakGlassReplayStore {
    #[serde(default)]
    entries: Vec<BreakGlassReplayEntry>,
}

pub(super) fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

pub(super) fn load_break_glass_replay_store(
    state_dir: &Path,
) -> Result<BreakGlassReplayStore, String> {
    let path = break_glass_replay_path(state_dir);
    let Some(bytes) = read_regular_file_bounded_opt(&path, MAX_PERSISTED_CONFIG_BYTES)? else {
        return Ok(BreakGlassReplayStore::default());
    };
    serde_json::from_slice::<BreakGlassReplayStore>(&bytes)
        .map_err(|e| format!("corrupt break-glass replay store '{}': {e}", path.display()))
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedBreakGlassApproval {
    approver_spiffe: String,
    pubkey_bytes: [u8; 32],
    ticket_id: String,
}

pub(super) fn check_break_glass_replay(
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

pub(super) fn record_break_glass_replay(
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

pub(super) fn load_persisted_node_config(
    state_dir: &Path,
) -> Result<Option<PersistedNodeConfig>, Status> {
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

pub(super) enum CompiledBundleStatus {
    Active(Arc<PolicyEvaluator>),
    Expired,
}

pub(super) fn verify_policy_bundle_signature_and_compile(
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

pub(super) struct BreakGlassVerificationSummary {
    verified: Vec<VerifiedBreakGlassApproval>,
    ttl_seconds: i64,
}

pub(super) fn verify_break_glass_approvals_sync(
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

pub(super) fn finalize_break_glass_authorization(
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
pub(super) fn authorize_break_glass_if_present(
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

pub(super) fn verify_single_break_glass_approval(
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

pub(super) fn verify_persisted_break_glass_if_present(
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
///
/// Expired persisted bundles (normal or break-glass) with a valid Ed25519 signature and
/// non-regressing revision keep the baseline evaluator active and preserve the revision floor
/// instead of crash-looping `oquenad` on restart.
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
    if proto.revision == 0 || proto.revision <= min_exclusive {
        return Err(format!(
            "policy bundle revision {} must be strictly greater than active revision {min_exclusive}",
            proto.revision
        ));
    }
    let compiled = match verify_policy_bundle_signature_and_compile(
        &proto,
        &state.policy_trust_anchors,
        &state.trust_domain,
        &state.node_id,
        now_ms,
    )
    .map_err(|s| s.message().to_owned())?
    {
        CompiledBundleStatus::Active(compiled) => compiled,
        CompiledBundleStatus::Expired => {
            let next_rev = persist_policy_revision_floor(&state.state_dir, proto.revision, false)?;
            swap_evaluator(state, Arc::clone(&state.baseline_evaluator), next_rev, 0)?;
            tracing::warn!(
                revision = next_rev,
                expired_unix_ms = proto.expires_unix_ms,
                now_unix_ms = now_ms,
                "persisted Cedar policy bundle expired; retaining baseline evaluator and revision floor"
            );
            return Ok(false);
        }
    };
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

pub(super) fn swap_evaluator(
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

pub(super) async fn verify_and_compile_policy_for_rpc(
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
