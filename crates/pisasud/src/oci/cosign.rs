// SPDX-License-Identifier: Apache-2.0
//! Cosign Simple Signing, Fulcio X.509 keyless chain, and Rekor SET/JCS verification.

use super::client::now_unix_secs;
use super::*;

/// Fails closed if the daemon enforces `required = true` and the caller omits `cosign_policy`,
/// attempts to disable verification or Rekor logging, or alters pinned keys/issuer/identity.
pub fn resolve_effective_cosign_policy(
    daemon_min: Option<&CosignVerificationPolicy>,
    requested: Option<&CosignVerificationPolicy>,
) -> Result<Option<CosignVerificationPolicy>, StateError> {
    if let Some(min) = daemon_min
        && min.required
    {
        let req = requested.ok_or_else(|| {
            StateError::PreconditionFailed(
                "daemon requires Cosign verification policy (caller omitted cosign_policy)"
                    .to_owned(),
            )
        })?;
        if !req.required {
            return Err(StateError::PreconditionFailed(
                "caller cannot disable daemon-required Cosign verification".to_owned(),
            ));
        }
        if min.require_rekor_tlog && !req.require_rekor_tlog {
            return Err(StateError::PreconditionFailed(
                "caller cannot disable daemon-required Rekor transparency log verification"
                    .to_owned(),
            ));
        }
        if !min.trusted_public_key_pem.is_empty() {
            if req.trusted_public_key_pem != min.trusted_public_key_pem {
                return Err(StateError::PreconditionFailed(
                    "caller trusted_public_key_pem does not match daemon-pinned Cosign key"
                        .to_owned(),
                ));
            }
        } else if !req.trusted_public_key_pem.is_empty() {
            return Err(StateError::PreconditionFailed(
                "caller cannot supply trusted_public_key_pem when daemon enforces keyless Cosign verification"
                    .to_owned(),
            ));
        }
        if !min.certificate_oidc_issuer.is_empty()
            && req.certificate_oidc_issuer != min.certificate_oidc_issuer
        {
            return Err(StateError::PreconditionFailed(
                "caller certificate_oidc_issuer does not match daemon-pinned issuer".to_owned(),
            ));
        }
        if !min.certificate_identity_regexp.is_empty()
            && req.certificate_identity_regexp != min.certificate_identity_regexp
        {
            return Err(StateError::PreconditionFailed(
                "caller certificate_identity_regexp does not match daemon-pinned pattern"
                    .to_owned(),
            ));
        }
        return Ok(Some(req.clone()));
    }
    Ok(requested.cloned())
}

/// Verifies a Cosign Simple Signing bundle against `policy`, `manifest_digest`, and `trust`.
pub fn verify_cosign_policy(
    manifest_digest: &str,
    bundle: &CosignSignatureBundle,
    policy: &CosignVerificationPolicy,
    trust: &CosignTrustConfig,
) -> Result<String, StateError> {
    let want_digest = format!(
        "sha256:{}",
        strip_sha256_prefix(manifest_digest).to_ascii_lowercase()
    );
    let payload: serde_json::Value = serde_json::from_slice(&bundle.payload_json)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Cosign payload JSON: {e}")))?;
    let got_type = payload
        .pointer("/critical/type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if got_type != "cosign container image signature" {
        return Err(StateError::PreconditionFailed(format!(
            "unexpected Cosign payload type '{got_type}'"
        )));
    }
    let got_digest = payload
        .pointer("/critical/image/docker-manifest-digest")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if got_digest != want_digest {
        return Err(StateError::PreconditionFailed(format!(
            "Cosign payload digest mismatch: expected {want_digest}, got {got_digest}"
        )));
    }

    let sig_bytes = STANDARD.decode(bundle.signature_b64.trim()).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Cosign signature b64: {e}"))
    })?;

    if !policy.trusted_public_key_pem.is_empty() {
        let spki = decode_public_key_spki_der(&policy.trusted_public_key_pem)?;
        verify_spki_signature(&spki, &bundle.payload_json, &sig_bytes)?;
        if policy.require_rekor_tlog {
            let _ = validate_rekor_bundle(
                bundle.rekor_bundle_json.as_deref(),
                &trust.rekor_pubkeys_pem,
                &bundle.payload_json,
                &sig_bytes,
                &spki,
                None,
            )?;
        }
        let fp = sha256_hex_lower(&spki);
        return Ok(format!("key:sha256:{}", &fp[..16]));
    }

    let cert_pem = bundle.cert_pem.as_deref().ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Fulcio cert_pem or trusted_public_key_pem".to_owned(),
        )
    })?;
    let leaf_der = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert_pem".to_owned()))?
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio cert PEM: {e}")))?;
    let (rem, leaf_cert) = parse_x509_certificate(leaf_der.as_ref())
        .map_err(|e| StateError::PreconditionFailed(format!("parse Fulcio leaf cert: {e}")))?;
    if !rem.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf cert contains trailing DER bytes".to_owned(),
        ));
    }
    let check_time_secs = if policy.require_rekor_tlog {
        validate_rekor_bundle(
            bundle.rekor_bundle_json.as_deref(),
            &trust.rekor_pubkeys_pem,
            &bundle.payload_json,
            &sig_bytes,
            leaf_cert.public_key().raw,
            Some(leaf_der.as_ref()),
        )?
    } else {
        now_unix_secs()
    };

    verify_fulcio_keyless_cert_at(
        cert_pem.as_bytes(),
        &bundle.payload_json,
        &sig_bytes,
        policy,
        &trust.fulcio_ca_pem,
        check_time_secs,
    )
}

pub(super) fn validate_rekor_bundle(
    raw: Option<&str>,
    rekor_pubkeys_pem: &[Vec<u8>],
    payload_json: &[u8],
    sig_bytes: &[u8],
    expected_signer_spki_der: &[u8],
    expected_cert_der: Option<&[u8]>,
) -> Result<i64, StateError> {
    if rekor_pubkeys_pem.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Rekor verification requires pinned Rekor log public key(s)".to_owned(),
        ));
    }
    let text = raw.ok_or_else(|| {
        StateError::PreconditionFailed(
            "Cosign policy requires Rekor transparency log bundle".into(),
        )
    })?;
    if text.len() > MAX_REKOR_BUNDLE_BYTES {
        return Err(StateError::PreconditionFailed(
            "Rekor bundle exceeds maximum allowed size".to_owned(),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor bundle JSON: {e}")))?;
    let set_b64 = val
        .get("SignedEntryTimestamp")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing SignedEntryTimestamp".to_owned())
        })?;
    let set_bytes = STANDARD
        .decode(set_b64.as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor SET base64: {e}")))?;

    let payload_obj = val.get("Payload").ok_or_else(|| {
        StateError::PreconditionFailed("Rekor bundle missing Payload object".to_owned())
    })?;
    let log_id = payload_obj
        .get("logID")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing Payload.logID".to_owned())
        })?;
    if log_id.len() != 64 || !log_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.logID must be a 64-character SHA-256 hex string".to_owned(),
        ));
    }
    let integrated_time = payload_obj
        .get("integratedTime")
        .and_then(serde_json::Value::as_i64)
        .filter(|&t| t > 0)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor Payload.integratedTime must be a positive Unix timestamp".to_owned(),
            )
        })?;
    let log_index = payload_obj
        .get("logIndex")
        .and_then(serde_json::Value::as_i64)
        .filter(|&i| i >= 0)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor Payload.logIndex must be a non-negative integer".to_owned(),
            )
        })?;
    let _ = log_index;
    let body_b64 = payload_obj
        .get("body")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor bundle missing Payload.body".to_owned())
        })?;

    let mut matched_spki = None;
    for pem in rekor_pubkeys_pem {
        let spki = decode_public_key_spki_der(pem)?;
        if sha256_hex_lower(&spki) == log_id {
            matched_spki = Some(spki);
            break;
        }
    }
    let rekor_spki = matched_spki.ok_or_else(|| {
        StateError::PreconditionFailed(format!(
            "Rekor Payload.logID '{log_id}' does not match any pinned Rekor public key"
        ))
    })?;

    let canonical = canonicalize_jcs(payload_obj)?;
    verify_spki_signature(&rekor_spki, canonical.as_bytes(), &set_bytes).map_err(|_| {
        StateError::PreconditionFailed(
            "Rekor SignedEntryTimestamp cryptographic verification failed".to_owned(),
        )
    })?;

    let body_bytes = STANDARD
        .decode(body_b64.trim().as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Rekor Payload.body: {e}")))?;
    if body_bytes.len() > MAX_REKOR_BODY_BYTES {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body exceeds size bound".to_owned(),
        ));
    }
    let body_doc: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Rekor Payload.body JSON: {e}"))
    })?;
    let kind = body_doc
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if kind != "hashedrekord" {
        return Err(StateError::PreconditionFailed(format!(
            "unsupported Rekor entry kind '{kind}' (expected 'hashedrekord')"
        )));
    }
    let hash_alg = body_doc
        .pointer("/spec/data/hash/algorithm")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let hash_val = body_doc
        .pointer("/spec/data/hash/value")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let want_payload_hex = sha256_hex_lower(payload_json);
    if hash_alg != "sha256" || !hash_val.eq_ignore_ascii_case(&want_payload_hex) {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body data hash does not bind Cosign payload_json".to_owned(),
        ));
    }
    let entry_sig_b64 = body_doc
        .pointer("/spec/signature/content")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Rekor entry missing spec.signature.content".to_owned())
        })?;
    let entry_sig = STANDARD
        .decode(entry_sig_b64.trim().as_bytes())
        .map_err(|e| {
            StateError::PreconditionFailed(format!("invalid Rekor entry signature b64: {e}"))
        })?;
    if entry_sig != sig_bytes {
        return Err(StateError::PreconditionFailed(
            "Rekor Payload.body signature does not match Cosign signature".to_owned(),
        ));
    }
    let pub_content_b64 = body_doc
        .pointer("/spec/signature/publicKey/content")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Rekor entry missing spec.signature.publicKey.content".to_owned(),
            )
        })?;
    let pub_content = STANDARD
        .decode(pub_content_b64.trim().as_bytes())
        .map_err(|e| {
            StateError::PreconditionFailed(format!("invalid Rekor publicKey content b64: {e}"))
        })?;
    if let Some(leaf_der) = expected_cert_der {
        let mut iter = CertificateDer::pem_slice_iter(&pub_content);
        let entry_cert = iter
            .next()
            .ok_or_else(|| {
                StateError::PreconditionFailed(
                    "Rekor entry publicKey missing certificate PEM".to_owned(),
                )
            })?
            .map_err(|e| {
                StateError::PreconditionFailed(format!("invalid Rekor entry cert PEM: {e}"))
            })?;
        if iter.next().is_some() || entry_cert.as_ref() != leaf_der {
            return Err(StateError::PreconditionFailed(
                "Rekor Payload.body certificate does not match Fulcio leaf certificate".to_owned(),
            ));
        }
    } else {
        let entry_spki = decode_public_key_spki_der(&pub_content)?;
        if entry_spki != expected_signer_spki_der {
            return Err(StateError::PreconditionFailed(
                "Rekor Payload.body public key does not match trusted Cosign key".to_owned(),
            ));
        }
    }

    Ok(integrated_time)
}

pub(super) fn canonicalize_jcs(value: &serde_json::Value) -> Result<String, StateError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

pub(super) fn write_jcs_value(
    value: &serde_json::Value,
    out: &mut String,
) -> Result<(), StateError> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            let rendered = serde_json::to_string(n).map_err(|e| {
                StateError::PreconditionFailed(format!("JCS number serialize error: {e}"))
            })?;
            out.push_str(&rendered);
        }
        serde_json::Value::String(s) => {
            let rendered = serde_json::to_string(s).map_err(|e| {
                StateError::PreconditionFailed(format!("JCS string serialize error: {e}"))
            })?;
            out.push_str(&rendered);
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let rendered_k = serde_json::to_string(k).map_err(|e| {
                    StateError::PreconditionFailed(format!("JCS key serialize error: {e}"))
                })?;
                out.push_str(&rendered_k);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub(super) fn verify_fulcio_keyless_cert_at(
    cert_pem: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
    policy: &CosignVerificationPolicy,
    fulcio_ca_pem: &[u8],
    check_time_secs: i64,
) -> Result<String, StateError> {
    if policy.certificate_identity_regexp.trim().is_empty()
        || policy.certificate_oidc_issuer.trim().is_empty()
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio keyless verification requires non-empty identity regexp and OIDC issuer"
                .to_owned(),
        ));
    }
    if fulcio_ca_pem.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Fulcio keyless verification requires pinned Fulcio root CA bundle".to_owned(),
        ));
    }

    let root_ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(fulcio_ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio root CA PEM: {e}")))?;
    if root_ders.is_empty() {
        return Err(StateError::PreconditionFailed(
            "Fulcio root CA bundle is empty".to_owned(),
        ));
    }
    let mut roots = Vec::with_capacity(root_ders.len());
    for der in &root_ders {
        let (rem, ca) = parse_x509_certificate(der.as_ref()).map_err(|e| {
            StateError::PreconditionFailed(format!("parse Fulcio root CA X.509: {e}"))
        })?;
        if !rem.is_empty() {
            return Err(StateError::PreconditionFailed(
                "Fulcio root CA X.509 contains trailing DER bytes".to_owned(),
            ));
        }
        roots.push((der.as_ref(), ca));
    }

    let chain_ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Fulcio cert PEM: {e}")))?;
    if chain_ders.is_empty() || chain_ders.len() > MAX_FULCIO_CHAIN_CERTS {
        return Err(StateError::PreconditionFailed(format!(
            "Fulcio cert chain length must be 1..={MAX_FULCIO_CHAIN_CERTS}"
        )));
    }
    let mut parsed_chain: Vec<X509Certificate<'_>> = Vec::with_capacity(chain_ders.len());
    for der in &chain_ders {
        let (rem, c) = parse_x509_certificate(der.as_ref())
            .map_err(|e| StateError::PreconditionFailed(format!("parse Fulcio X.509 cert: {e}")))?;
        if !rem.is_empty() {
            return Err(StateError::PreconditionFailed(
                "Fulcio X.509 cert contains trailing DER bytes".to_owned(),
            ));
        }
        parsed_chain.push(c);
    }

    let leaf = parsed_chain
        .first()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    validate_fulcio_leaf_constraints(leaf, check_time_secs)?;
    verify_fulcio_chain(&chain_ders, &parsed_chain, &roots, check_time_secs)?;

    let mut matched_san = None;
    if let Ok(Some(san_ext)) = leaf.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            let candidate = match name {
                GeneralName::URI(uri) => Some(*uri),
                GeneralName::RFC822Name(mail) => Some(*mail),
                _ => None,
            };
            if let Some(val) = candidate
                && matches_simple_pattern(&policy.certificate_identity_regexp, val)
            {
                matched_san = Some(val.to_owned());
                break;
            }
        }
    }
    let san_id = matched_san.ok_or_else(|| {
        StateError::PreconditionFailed(
            "Fulcio certificate has no SAN matching policy identity pattern".to_owned(),
        )
    })?;

    verify_fulcio_issuer_extension(leaf, &policy.certificate_oidc_issuer)?;
    verify_spki_signature(leaf.public_key().raw, payload, sig_bytes)?;
    Ok(san_id)
}

pub(super) fn validate_fulcio_leaf_constraints(
    leaf: &X509Certificate<'_>,
    check_time_secs: i64,
) -> Result<(), StateError> {
    if !is_cert_valid_at(leaf, check_time_secs) {
        return Err(StateError::PreconditionFailed(
            "Fulcio signing certificate expired or not yet valid at verification time".to_owned(),
        ));
    }
    if let Some(bc) = leaf
        .basic_constraints()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf BasicConstraints: {e}")))?
        && bc.value.ca
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf certificate must not have BasicConstraints CA=TRUE".to_owned(),
        ));
    }
    let ku = leaf
        .key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf KeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio leaf missing KeyUsage extension".to_owned())
        })?;
    if !ku.value.digital_signature() || ku.value.key_cert_sign() || ku.value.crl_sign() {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf KeyUsage must permit digitalSignature and forbid keyCertSign/cRLSign"
                .to_owned(),
        ));
    }
    let eku = leaf
        .extended_key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse leaf ExtendedKeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "Fulcio leaf missing ExtendedKeyUsage extension".to_owned(),
            )
        })?;
    if !eku.value.code_signing || eku.value.any {
        return Err(StateError::PreconditionFailed(
            "Fulcio leaf ExtendedKeyUsage must include codeSigning and forbid anyEKU".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_ca_constraints(
    ca: &X509Certificate<'_>,
    check_time_secs: i64,
    subordinate_cas: usize,
) -> Result<(), StateError> {
    if !is_cert_valid_at(ca, check_time_secs) {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA/intermediate certificate expired or not yet valid".to_owned(),
        ));
    }
    let bc = ca
        .basic_constraints()
        .map_err(|e| StateError::PreconditionFailed(format!("parse CA BasicConstraints: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio CA certificate missing BasicConstraints".into())
        })?;
    if !bc.value.ca {
        return Err(StateError::PreconditionFailed(
            "Fulcio issuer certificate lacks CA=TRUE".to_owned(),
        ));
    }
    if let Some(max_len) = bc.value.path_len_constraint
        && subordinate_cas > usize::try_from(max_len).unwrap_or(usize::MAX)
    {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA pathLenConstraint exceeded".to_owned(),
        ));
    }
    let ku = ca
        .key_usage()
        .map_err(|e| StateError::PreconditionFailed(format!("parse CA KeyUsage: {e}")))?
        .ok_or_else(|| {
            StateError::PreconditionFailed("Fulcio CA certificate missing KeyUsage".to_owned())
        })?;
    if !ku.value.key_cert_sign() {
        return Err(StateError::PreconditionFailed(
            "Fulcio CA certificate KeyUsage lacks keyCertSign".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn verify_fulcio_chain(
    chain_ders: &[CertificateDer<'static>],
    parsed_chain: &[X509Certificate<'_>],
    roots: &[(&[u8], X509Certificate<'_>)],
    check_time_secs: i64,
) -> Result<(), StateError> {
    let leaf_der = chain_ders
        .first()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    for (idx, inter) in parsed_chain.iter().enumerate().skip(1) {
        let subordinate_cas = idx.saturating_sub(1);
        validate_ca_constraints(inter, check_time_secs, subordinate_cas)?;
        let child = parsed_chain
            .get(idx - 1)
            .ok_or_else(|| StateError::PreconditionFailed("Fulcio chain index error".to_owned()))?;
        if child.issuer() != inter.subject() {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate chain issuer DN mismatch".to_owned(),
            ));
        }
        child
            .verify_signature(Some(inter.public_key()))
            .map_err(|e| {
                StateError::PreconditionFailed(format!(
                    "Fulcio certificate chain signature invalid: {e}"
                ))
            })?;
    }

    let top = parsed_chain
        .last()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    let top_der = chain_ders
        .last()
        .ok_or_else(|| StateError::PreconditionFailed("empty Fulcio cert chain".to_owned()))?;
    let top_subordinate_cas = parsed_chain.len().saturating_sub(1);

    for (root_der, root_ca) in roots {
        if *root_der == leaf_der.as_ref() {
            continue;
        }
        if *root_der == top_der.as_ref() {
            validate_ca_constraints(
                root_ca,
                check_time_secs,
                top_subordinate_cas.saturating_sub(1),
            )?;
            return Ok(());
        }
        if top.issuer() == root_ca.subject()
            && validate_ca_constraints(root_ca, check_time_secs, top_subordinate_cas).is_ok()
            && top.verify_signature(Some(root_ca.public_key())).is_ok()
        {
            return Ok(());
        }
    }
    Err(StateError::PreconditionFailed(
        "Fulcio signing certificate does not chain to a pinned root CA".to_owned(),
    ))
}

pub(super) fn is_cert_valid_at(cert: &X509Certificate<'_>, check_time_secs: i64) -> bool {
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    nb <= check_time_secs && check_time_secs <= na
}

pub(super) fn verify_fulcio_issuer_extension(
    leaf: &X509Certificate<'_>,
    expected_issuer: &str,
) -> Result<(), StateError> {
    let mut v2_values = Vec::new();
    let mut v1_values = Vec::new();
    for ext in leaf.extensions() {
        let oid_s = ext.oid.to_id_string();
        if oid_s == FULCIO_OID_ISSUER_V2 {
            v2_values.push(ext.value);
        } else if oid_s == FULCIO_OID_ISSUER_V1 {
            v1_values.push(ext.value);
        }
    }
    if !v2_values.is_empty() {
        if v2_values.len() != 1 {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate contains duplicate OIDC issuer v2 extensions".to_owned(),
            ));
        }
        let decoded = decode_der_utf8_string(v2_values[0])?;
        if decoded != expected_issuer {
            return Err(StateError::PreconditionFailed(
                "Fulcio certificate OIDC issuer v2 extension mismatch".to_owned(),
            ));
        }
        return Ok(());
    }
    if v1_values.len() == 1 {
        let raw_utf8 = std::str::from_utf8(v1_values[0]).map_err(|_| {
            StateError::PreconditionFailed("Fulcio issuer v1 extension not UTF-8".to_owned())
        })?;
        if raw_utf8 == expected_issuer {
            return Ok(());
        }
        return Err(StateError::PreconditionFailed(
            "Fulcio certificate OIDC issuer v1 extension mismatch".to_owned(),
        ));
    }
    Err(StateError::PreconditionFailed(
        "Fulcio certificate missing OIDC issuer extension".to_owned(),
    ))
}

pub(super) fn decode_der_utf8_string(bytes: &[u8]) -> Result<&str, StateError> {
    if bytes.first() != Some(&0x0C) {
        return Err(StateError::PreconditionFailed(
            "Fulcio issuer v2 extension is not an ASN.1 DER UTF8String".to_owned(),
        ));
    }
    let Some(&len_b) = bytes.get(1) else {
        return Err(StateError::PreconditionFailed(
            "truncated DER UTF8String length".to_owned(),
        ));
    };
    let (hdr_len, content_len) = if len_b < 0x80 {
        (2usize, usize::from(len_b))
    } else if len_b == 0x81 {
        let Some(&l0) = bytes.get(2) else {
            return Err(StateError::PreconditionFailed(
                "truncated DER UTF8String length".to_owned(),
            ));
        };
        if l0 < 0x80 {
            return Err(StateError::PreconditionFailed(
                "non-minimal DER UTF8String length".to_owned(),
            ));
        }
        (3usize, usize::from(l0))
    } else if len_b == 0x82 {
        let (Some(&l0), Some(&l1)) = (bytes.get(2), bytes.get(3)) else {
            return Err(StateError::PreconditionFailed(
                "truncated DER UTF8String length".to_owned(),
            ));
        };
        let len = (usize::from(l0) << 8) | usize::from(l1);
        if len < 256 {
            return Err(StateError::PreconditionFailed(
                "non-minimal DER UTF8String length".to_owned(),
            ));
        }
        (4usize, len)
    } else {
        return Err(StateError::PreconditionFailed(
            "unsupported DER UTF8String length encoding".to_owned(),
        ));
    };
    let end = hdr_len
        .checked_add(content_len)
        .filter(|&e| e == bytes.len())
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "DER UTF8String length does not match extension byte length".to_owned(),
            )
        })?;
    let payload = bytes
        .get(hdr_len..end)
        .ok_or_else(|| StateError::PreconditionFailed("DER UTF8String slice error".to_owned()))?;
    std::str::from_utf8(payload).map_err(|_| {
        StateError::PreconditionFailed("DER UTF8String payload is not valid UTF-8".to_owned())
    })
}

pub(super) fn verify_spki_signature(
    spki_der: &[u8],
    payload: &[u8],
    sig: &[u8],
) -> Result<(), StateError> {
    if spki_der.len() == P256_SPKI_PREFIX.len() + 65
        && spki_der.get(..P256_SPKI_PREFIX.len()) == Some(P256_SPKI_PREFIX.as_slice())
    {
        let point = spki_der
            .get(P256_SPKI_PREFIX.len()..)
            .ok_or_else(|| StateError::PreconditionFailed("missing P-256 point".to_owned()))?;
        return UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(payload, sig)
            .map_err(|_| {
                StateError::PreconditionFailed("Cosign ECDSA-P256 signature invalid".to_owned())
            });
    }
    if spki_der.len() == ED25519_SPKI_PREFIX.len() + 32
        && spki_der.get(..ED25519_SPKI_PREFIX.len()) == Some(ED25519_SPKI_PREFIX.as_slice())
    {
        let raw_pub = spki_der
            .get(ED25519_SPKI_PREFIX.len()..)
            .ok_or_else(|| StateError::PreconditionFailed("missing Ed25519 key".to_owned()))?;
        return UnparsedPublicKey::new(&ED25519, raw_pub)
            .verify(payload, sig)
            .map_err(|_| {
                StateError::PreconditionFailed("Cosign Ed25519 signature invalid".to_owned())
            });
    }
    Err(StateError::PreconditionFailed(
        "unsupported Cosign public key algorithm (expected EC P-256 or Ed25519 SPKI)".to_owned(),
    ))
}

pub(super) fn decode_public_key_spki_der(pem: &[u8]) -> Result<Vec<u8>, StateError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| StateError::PreconditionFailed("Cosign pubkey PEM not UTF-8".to_owned()))?;
    let mut in_block = false;
    let mut finished = false;
    let mut body = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !in_block {
            if t == "-----BEGIN PUBLIC KEY-----" && !finished {
                in_block = true;
            } else {
                return Err(StateError::PreconditionFailed(
                    "invalid Cosign BEGIN PUBLIC KEY PEM".to_owned(),
                ));
            }
        } else if t == "-----END PUBLIC KEY-----" {
            in_block = false;
            finished = true;
        } else {
            body.push_str(t);
        }
    }
    if in_block || !finished || body.is_empty() {
        return Err(StateError::PreconditionFailed(
            "invalid Cosign BEGIN PUBLIC KEY PEM".to_owned(),
        ));
    }
    STANDARD
        .decode(body.as_bytes())
        .map_err(|e| StateError::PreconditionFailed(format!("invalid Cosign PEM base64: {e}")))
}

pub(super) fn unescape_literal_segment(seg: &str) -> Option<String> {
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '[' | ']' | '(' | ')' | '{' | '}' | '|' | '+' | '?' | '*' | '^' | '$' => {
                return None;
            }
            '\\' => match chars.next() {
                Some('.') => out.push('.'),
                _ => return None,
            },
            _ => out.push(ch),
        }
    }
    Some(out)
}

pub(super) fn matches_simple_pattern(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() || value.is_empty() {
        return false;
    }
    let stripped = pattern.strip_prefix('^').unwrap_or(pattern);
    let stripped = stripped.strip_suffix('$').unwrap_or(stripped);
    if let Some((raw_prefix, raw_suffix)) = stripped.split_once(".*") {
        if raw_suffix.contains(".*") {
            return false;
        }
        let (Some(prefix), Some(suffix)) = (
            unescape_literal_segment(raw_prefix),
            unescape_literal_segment(raw_suffix),
        ) else {
            return false;
        };
        return value.len() >= prefix.len().saturating_add(suffix.len())
            && value.starts_with(&prefix)
            && value.ends_with(&suffix);
    }
    unescape_literal_segment(stripped).is_some_and(|lit| lit == value)
}
