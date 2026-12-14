// SPDX-License-Identifier: Apache-2.0
//! Cedar default-deny Policy Enforcement Point (PEP) and denial audit logger for `oquenad`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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
        RequestContext::default(),
        None,
    )
}

/// Extracts the verified mTLS `PeerIdentity` and enforces `action` on `target` with explicit
/// `RequestContext`, optionally emitting denied authorization decisions to `audit_log`.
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

    let decision = evaluator
        .authorize(&peer.spiffe_id, &peer.roles, action, target, ctx)
        .map_err(|e| Status::internal(format!("authorization policy evaluation failed: {e}")))?;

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

fn record_cedar_denial(
    audit_log: Option<&Path>,
    target: &TargetResource,
    action: Action,
    detail: &str,
) {
    let Some(path) = audit_log else {
        return;
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let target_id = match target {
        TargetResource::Node { id, .. } | TargetResource::Cotis { id, .. } => id.clone(),
    };
    let ts = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let rec = CedarAuditEntry {
        timestamp_unix_ms: ts,
        cotis_id: target_id,
        hook: "oquenad.cedar",
        action: format!("{action:?}"),
        allowed: false,
        detail,
    };
    if let Ok(line) = serde_json::to_string(&rec)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}
