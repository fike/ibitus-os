// SPDX-License-Identifier: Apache-2.0
//! Cedar default-deny Policy Enforcement Point (PEP) and bounded locked denial audit logger for `oquenad`.

use std::path::Path;

use ibitus_cotis_rt::{DEFAULT_AUDIT_LOG_MAX_BYTES, append_bounded_jsonl, now_unix_ms};
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use serde::Serialize;
use tonic::{Extensions, Status};

use crate::tls::PeerIdentity;

#[derive(Serialize)]
struct CedarAuditEntry<'a> {
    timestamp_unix_ms: u64,
    cotis_id: String,
    hook: &'static str,
    action: String,
    allowed: bool,
    detail: &'a str,
}

/// Extracts the verified mTLS `PeerIdentity` from `extensions` and enforces `action` on `target`
/// using `evaluator`'s default-deny Cedar policy.
pub fn authorize_request(
    evaluator: &PolicyEvaluator,
    extensions: &Extensions,
    action: Action,
    target: &TargetResource,
) -> Result<PeerIdentity, Status> {
    authorize_request_with_context(
        evaluator,
        extensions,
        action,
        target,
        RequestContext::none(),
        None,
    )
}

/// Extracts the verified mTLS `PeerIdentity` and enforces exact trust-domain equality + `action`
/// on `target` with explicit `RequestContext`, deriving roles strictly from the verified SPIFFE
/// identity and logging denials to `audit_log` under `flock(2)`.
pub fn authorize_request_with_context(
    evaluator: &PolicyEvaluator,
    extensions: &Extensions,
    action: Action,
    target: &TargetResource,
    ctx: RequestContext,
    audit_log: Option<&Path>,
) -> Result<PeerIdentity, Status> {
    let peer = extensions
        .get::<PeerIdentity>()
        .ok_or_else(|| Status::unauthenticated("missing verified SPIFFE mTLS peer identity"))?;

    if let Some(not_after_secs) = peer.cert_not_after_unix_secs {
        let now_secs = now_unix_ms() / 1000;
        if now_secs >= not_after_secs {
            return Err(Status::unauthenticated(
                "peer X.509-SVID has expired; reconnect with a renewed certificate",
            ));
        }
    }
    if let Some(ref active_epoch) = peer.active_ca_epoch
        && active_epoch.load(std::sync::atomic::Ordering::SeqCst) != peer.accepted_ca_epoch
    {
        return Err(Status::unauthenticated(
            "CA trust bundle rotated; reconnect with a valid certificate",
        ));
    }

    let target_td = target.trust_domain();
    if peer.spiffe_id.trust_domain() != target_td {
        let detail = format!(
            "cross-trust-domain SPIFFE principal '{}' denied for node trust domain '{target_td}'",
            peer.spiffe_id
        );
        record_cedar_denial(audit_log, target, action, &detail);
        return Err(Status::permission_denied(detail));
    }

    let decision = evaluator
        .authorize_spiffe_principal(&peer.spiffe_id, action, target, ctx)
        .map_err(|err| {
            tracing::error!(error = %err, action = ?action, "Cedar authorization policy evaluation failed");
            Status::internal("authorization policy evaluation failed")
        })?;

    if !decision.allowed {
        let detail = format!(
            "SPIFFE principal '{}' denied by Cedar policy",
            peer.spiffe_id
        );
        record_cedar_denial(audit_log, target, action, &detail);
        return Err(Status::permission_denied(detail));
    }

    Ok(peer.clone())
}

pub(crate) fn record_cedar_denial(
    audit_log: Option<&Path>,
    target: &TargetResource,
    action: Action,
    detail: &str,
) {
    record_cedar_decision(audit_log, target, action, false, detail);
}

pub(crate) fn record_cedar_allow(
    audit_log: Option<&Path>,
    target: &TargetResource,
    action: Action,
    detail: &str,
) {
    record_cedar_decision(audit_log, target, action, true, detail);
}

pub(crate) fn record_cedar_decision(
    audit_log: Option<&Path>,
    target: &TargetResource,
    action: Action,
    allowed: bool,
    detail: &str,
) {
    let Some(path) = audit_log else {
        return;
    };
    let target_id = match target {
        TargetResource::Node { id, .. } | TargetResource::Cotis { id, .. } => id.clone(),
    };
    let rec = CedarAuditEntry {
        timestamp_unix_ms: now_unix_ms(),
        cotis_id: target_id,
        hook: "oquenad.cedar",
        action: format!("{action:?}"),
        allowed,
        detail,
    };
    match serde_json::to_string(&rec) {
        Ok(line) => {
            if let Err(err) = append_bounded_jsonl(path, &line, DEFAULT_AUDIT_LOG_MAX_BYTES) {
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    allowed,
                    "failed writing Cedar audit log entry"
                );
            }
        }
        Err(err) => {
            tracing::error!(error = %err, allowed, "failed serializing Cedar audit log entry");
        }
    }
}
