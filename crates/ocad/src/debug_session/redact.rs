// SPDX-License-Identifier: Apache-2.0
//! Diagnostic output sanitization and secret/credential redaction helpers.

use super::*;

/// Sanitizes untrusted terminal/stdin text for audit logs and diagnostic replies.
#[must_use]
pub fn sanitize_diag_text(bytes: &[u8], max_len: usize) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        let mapped = match ch {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => '?',
            c => c,
        };
        if out.len() + mapped.len_utf8() > max_len {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_owned()
}

/// Redacts inline URL userinfo credentials (`scheme://user:pass@host`) while preserving
/// non-credential URLs and query parameters.
#[must_use]
pub fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel_sep) = input.get(cursor..).and_then(|s| s.find("://")) {
        let authority_start = cursor + rel_sep + 3;
        out.push_str(input.get(cursor..authority_start).unwrap_or(""));

        let rest = input.get(authority_start..).unwrap_or("");
        let authority_len = rest
            .find(|c: char| matches!(c, '/' | '?' | '#' | ',') || c.is_whitespace())
            .unwrap_or(rest.len());
        let authority = rest.get(..authority_len).unwrap_or("");
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]");
            out.push_str(authority.get(at_pos..).unwrap_or(""));
        } else {
            out.push_str(authority);
        }
        cursor = authority_start + authority_len;
    }
    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    }
    out
}

pub(super) fn redact_url_query_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut in_query = false;
    while i < bytes.len() {
        let ch = input.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
        if ch == '?' {
            in_query = true;
            out.push('?');
            i += 1;
            continue;
        }
        if matches!(ch, '#' | ' ' | '\t' | '\n' | '\r' | ',') {
            in_query = false;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_query {
            let rest = input.get(i..).unwrap_or("");
            if let Some(eq_pos) = rest.find('=') {
                let delim_pos = rest.find(['&', '#', ',', ' ', '\t', '\n', '\r']);
                if delim_pos.is_none_or(|d| eq_pos < d) {
                    let param = rest.get(..eq_pos).unwrap_or("");
                    let lower = param.to_ascii_lowercase();
                    if SENSITIVE_QUERY_KEYS.contains(&lower.as_str()) {
                        out.push_str(param);
                        out.push_str("=[REDACTED]");
                        let val_start = eq_pos + 1;
                        let val_end = rest
                            .get(val_start..)
                            .and_then(|s| s.find(['&', '#', ',', ' ', '\t', '\n', '\r']))
                            .map_or(rest.len(), |off| val_start + off);
                        i += val_end;
                        continue;
                    }
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.starts_with("eyJ")
        && h.len() >= 8
        && p.len() >= 8
        && !s.is_empty()
        && [h, p, s].iter().all(|part| {
            part.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

pub(super) fn redact_bearer_and_jwts(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut after_bearer = false;
    for segment in input.split_inclusive(char::is_whitespace) {
        let trimmed = segment.trim_end_matches(char::is_whitespace);
        let ws = segment.get(trimmed.len()..).unwrap_or("");
        if after_bearer {
            after_bearer = false;
            if !trimmed.is_empty() {
                out.push_str("[REDACTED]");
                out.push_str(ws);
                continue;
            }
        }
        if trimmed.eq_ignore_ascii_case("bearer") && !ws.is_empty() {
            after_bearer = true;
            out.push_str(segment);
            continue;
        }
        if looks_like_jwt(trimmed) {
            out.push_str("[REDACTED_JWT]");
            out.push_str(ws);
            continue;
        }
        out.push_str(segment);
    }
    out
}

pub(super) fn redact_url_and_secrets(input: &str) -> String {
    redact_bearer_and_jwts(&redact_url_query_secrets(&redact_url_userinfo(input)))
}

/// Redacts URL userinfo, sensitive query parameters, Bearer tokens, inline JWTs, and
/// `SENSITIVE_KEY=value` pairs from untrusted diagnostic/stdin text prior to audit logging.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let step1 = redact_url_and_secrets(input);
    let mut out = String::with_capacity(step1.len());
    for segment in step1.split_inclusive(char::is_whitespace) {
        let trimmed = segment.trim_end_matches(char::is_whitespace);
        let ws = segment.get(trimmed.len()..).unwrap_or("");
        if let Some((k, _)) = trimmed.split_once('=')
            && !k.contains("://")
            && !k.contains('?')
            && !k.contains('&')
            && is_sensitive_env_key(k)
        {
            out.push_str(k);
            out.push_str("=[REDACTED]");
            out.push_str(ws);
            continue;
        }
        out.push_str(segment);
    }
    out
}

pub(super) fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "KEY",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
        "DSN",
        "COOKIE",
        "JWT",
        "SESSION",
        "BEARER",
        "SIGNING",
        "CERT",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}
