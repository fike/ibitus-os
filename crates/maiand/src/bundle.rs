// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust POSIX ustar forensic support bundle builder and single-pass secret redaction (`maiand`).

use aws_lc_rs::digest;

/// Maximum payload bytes emitted per gRPC `BundleChunk`.
pub const CHUNK_SIZE_BYTES: usize = 32 * 1024;
/// Maximum file byte length representable in a standard POSIX 11-octal ustar header (`8 GiB - 1`).
pub const MAX_USTAR_FILE_SIZE: u64 = 0o77_777_777_777;
/// Maximum UTF-8 byte length of a POSIX `ustar` header `name` field.
pub const MAX_USTAR_NAME_BYTES: usize = 99;
/// Maximum total support bundle archive size in memory (`32 MiB`).
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum continuation lines consumed after an unclosed `BEGIN ... PRIVATE KEY` marker.
const MAX_UNCLOSED_PEM_LINES: usize = 80;
/// Maximum identifier length inspected for secret key matching.
const MAX_KEY_NAME_BYTES: usize = 64;

const DIRECT_SECRET_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "jwt",
    "apikey",
    "credential",
    "credentials",
    "authorization",
    "cookie",
];

const KEY_QUALIFIER_TOKENS: &[&str] = &[
    "api",
    "private",
    "secret",
    "signing",
    "access",
    "master",
    "encryption",
    "auth",
    "session",
    "hmac",
    "tls",
    "ssh",
    "client",
];

/// Builds standard POSIX `ustar` tar archives entirely in memory (`#![forbid(unsafe_code)]`).
#[derive(Default)]
pub struct UstarArchiveBuilder {
    buf: Vec<u8>,
}

impl UstarArchiveBuilder {
    /// Creates an empty tar builder.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends a regular file `name` (up to 99 UTF-8 bytes) containing `data` to the tar stream.
    pub fn add_file(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        let trimmed = name.trim_start_matches('/');
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed
                .split(['/', '\\'])
                .any(|seg| seg == ".." || seg == ".")
        {
            return Err(format!("invalid archive entry name '{name}'"));
        }
        if trimmed.len() > MAX_USTAR_NAME_BYTES {
            return Err(format!(
                "archive entry name '{trimmed}' exceeds ustar {MAX_USTAR_NAME_BYTES}-byte limit"
            ));
        }
        let size_u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if size_u64 > MAX_USTAR_FILE_SIZE {
            return Err(format!(
                "archive entry '{trimmed}' size {size_u64} exceeds ustar 8 GiB limit"
            ));
        }

        let rem = data.len() & 511;
        let pad = if rem == 0 {
            0
        } else {
            512usize.saturating_sub(rem)
        };
        let within_cap = 512usize
            .checked_add(data.len())
            .and_then(|n| n.checked_add(pad))
            .and_then(|n| self.buf.len().checked_add(n))
            .and_then(|n| n.checked_add(1024))
            .is_some_and(|total| total <= MAX_ARCHIVE_BYTES);
        if !within_cap {
            return Err(format!(
                "support bundle exceeds {MAX_ARCHIVE_BYTES} byte archive cap"
            ));
        }

        let mut hdr = [0u8; 512];
        let name_bytes = trimmed.as_bytes();
        hdr[0..name_bytes.len()].copy_from_slice(name_bytes);

        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");

        let size_field = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(&size_field.as_bytes()[..12]);
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");

        let sum = hdr
            .iter()
            .fold(0u32, |acc, b| acc.saturating_add(u32::from(*b)));
        let cksum = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(&cksum.as_bytes()[..8]);

        self.buf.extend_from_slice(&hdr);
        self.buf.extend_from_slice(data);

        if pad != 0 {
            self.buf.resize(self.buf.len().saturating_add(pad), 0);
        }
        Ok(())
    }

    /// Finalizes the archive by writing the standard two zero-filled 512-byte EOF blocks.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.resize(self.buf.len().saturating_add(1024), 0);
        self.buf
    }
}

/// Redacts private keys, URL userinfo, Bearer tokens, JWT/JWE strings, JSON credentials/containers,
/// HTTP/YAML colon headers, and key-value secret assignments in linear `O(N)` time.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pem_lines_remaining = 0usize;

    for line in input.lines() {
        let is_begin_priv =
            contains_ascii_ci(line, "-----BEGIN ") && contains_ascii_ci(line, "PRIVATE KEY");
        let is_end_priv =
            contains_ascii_ci(line, "-----END ") && contains_ascii_ci(line, "PRIVATE KEY");

        if pem_lines_remaining > 0 {
            if is_end_priv {
                pem_lines_remaining = 0;
                continue;
            }
            if looks_like_pem_continuation(line) {
                pem_lines_remaining = pem_lines_remaining.saturating_sub(1);
                continue;
            }
            pem_lines_remaining = 0;
        }

        if is_begin_priv {
            out.push_str("[REDACTED-PEM-PRIVATE-KEY]\n");
            if !is_end_priv {
                pem_lines_remaining = MAX_UNCLOSED_PEM_LINES;
            }
            continue;
        }

        let s1 = redact_url_userinfo(line);
        let s2 = redact_bearer_tokens(&s1);
        let s3 = redact_jwt_segments(&s2);
        let s4 = redact_key_value_secrets(&s3);
        out.push_str(&s4);
        out.push('\n');
    }

    out
}

/// Computes lowercase hex SHA-256 prefix (16 hex chars) of `bytes` to derive a `bundle_id`.
#[must_use]
pub fn sha256_prefix(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(16);
    for b in d.as_ref().iter().take(8) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn strip_kmsg_prefix(line: &str) -> &str {
    let Some(rest) = line.strip_prefix('[') else {
        return line;
    };
    let Some((sev, after_sev)) = rest.split_once(']') else {
        return line;
    };
    if sev.is_empty() || !sev.bytes().all(|b| b.is_ascii_alphabetic()) {
        return line;
    }
    let after_space = after_sev.trim_start_matches(' ');
    let Some((ts, body)) = after_space.split_once(':') else {
        return line;
    };
    if ts.is_empty() || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return line;
    }
    body.trim_start_matches(' ')
}

fn looks_like_pem_continuation(line: &str) -> bool {
    let stripped = strip_kmsg_prefix(line).trim();
    if stripped.is_empty() {
        return true;
    }
    if starts_with_ascii_ci(stripped, "PROC-TYPE:")
        || starts_with_ascii_ci(stripped, "DEK-INFO:")
        || starts_with_ascii_ci(stripped, "-----END ")
    {
        return true;
    }
    stripped.len() <= 128
        && stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn find_closing_quote(rest_after_open: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in rest_after_open.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(1usize.saturating_add(idx).saturating_add(ch.len_utf8()));
        }
    }
    None
}

fn find_balanced_json_container(rest: &str) -> usize {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for (idx, ch) in rest.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' => depth = depth.saturating_add(1),
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx.saturating_add(ch.len_utf8());
                }
            }
            _ => {}
        }
    }
    rest.len()
}

fn redact_url_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0usize;
    let mut cursor = 0usize;

    while let Some(rel) = line.get(cursor..).and_then(|s| s.find("://")) {
        let auth_start = cursor.saturating_add(rel).saturating_add(3);
        let rest = &line[auth_start..];
        let auth_len = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>'
                    )
            })
            .unwrap_or(rest.len());
        let auth = &rest[..auth_len];
        if let Some(at_pos) = auth.rfind('@') {
            let after_at = auth_start.saturating_add(at_pos).saturating_add(1);
            out.push_str(&line[emitted..auth_start]);
            out.push_str("[REDACTED]@");
            emitted = after_at;
        }
        cursor = auth_start.saturating_add(auth_len);
    }

    out.push_str(&line[emitted..]);
    out
}

fn redact_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0usize;
    let mut cursor = 0usize;

    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find("bearer")) {
        let idx = cursor.saturating_add(rel);
        let after_kw_idx = idx.saturating_add(6);
        if idx > 0 {
            let prev = bytes[idx.saturating_sub(1)];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                cursor = after_kw_idx;
                continue;
            }
        }
        let after_kw = &line[after_kw_idx..];
        let ws_len = after_kw
            .len()
            .saturating_sub(after_kw.trim_start_matches([' ', '\t']).len());
        if ws_len == 0 {
            cursor = after_kw_idx;
            continue;
        }
        let tok_start = after_kw_idx.saturating_add(ws_len);
        let rest = &line[tok_start..];
        let Some(first) = rest.chars().next() else {
            break;
        };

        let (span, replacement) = if first == '"' || first == '\'' {
            let sp = find_closing_quote(&rest[1..], first).unwrap_or(rest.len());
            let rep = if first == '"' {
                "Bearer \"[REDACTED]\""
            } else {
                "Bearer '[REDACTED]'"
            };
            (sp, rep)
        } else if let Some(after_escaped) = rest.strip_prefix("\\\"") {
            let sp = after_escaped
                .find("\\\"")
                .map_or(rest.len(), |p| p.saturating_add(4));
            (sp, "Bearer \\\"[REDACTED]\\\"")
        } else {
            let tok_len = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}' | ']')
                })
                .unwrap_or(rest.len());
            if tok_len == 0 {
                cursor = tok_start;
                continue;
            }
            (tok_len, "Bearer [REDACTED]")
        };

        let tok_end = tok_start.saturating_add(span);
        out.push_str(&line[emitted..idx]);
        out.push_str(replacement);
        emitted = tok_end;
        cursor = tok_end;
    }

    out.push_str(&line[emitted..]);
    out
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_compact_jose_token(s: &str, start: usize) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    if start > 0 && is_b64url_byte(bytes[start.saturating_sub(1)]) {
        return None;
    }

    let mut seg_lens = [0usize; 6];
    let mut seg_count = 0usize;
    let mut i = start;

    loop {
        let seg_start = i;
        while bytes.get(i).copied().is_some_and(is_b64url_byte) {
            i = i.saturating_add(1);
        }
        let seg_len = i.saturating_sub(seg_start);
        if seg_count < seg_lens.len() {
            seg_lens[seg_count] = seg_len;
        }
        seg_count = seg_count.saturating_add(1);

        let has_next_seg = bytes.get(i) == Some(&b'.')
            && bytes
                .get(i.saturating_add(1))
                .copied()
                .is_some_and(|b| is_b64url_byte(b) || b == b'.');
        if !has_next_seg {
            break;
        }
        i = i.saturating_add(1);
        if seg_count >= 6 {
            return None;
        }
    }

    match seg_count {
        3 if seg_lens[0] > 0 && seg_lens[1] > 0 && seg_lens[2] > 0 => Some((i, "[REDACTED-JWT]")),
        5 if seg_lens[0] > 0 && seg_lens[2] > 0 && seg_lens[3] > 0 && seg_lens[4] > 0 => {
            Some((i, "[REDACTED-JWE]"))
        }
        _ => None,
    }
}

fn redact_jwt_segments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0usize;
    let mut cursor = 0usize;

    while let Some(rel) = line.get(cursor..).and_then(|s| s.find("eyJ")) {
        let idx = cursor.saturating_add(rel);
        if let Some((end, replacement)) = scan_compact_jose_token(line, idx) {
            out.push_str(&line[emitted..idx]);
            out.push_str(replacement);
            emitted = end;
            cursor = end;
        } else {
            cursor = idx.saturating_add(3);
        }
    }

    out.push_str(&line[emitted..]);
    out
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_secret_key_name(key_lower: &str) -> bool {
    if key_lower.is_empty() || key_lower.len() > MAX_KEY_NAME_BYTES {
        return false;
    }
    let mut last_token = "";
    let mut has_key_qualifier = false;
    for tok in key_lower.split(['_', '-']).filter(|t| !t.is_empty()) {
        if DIRECT_SECRET_TOKENS.contains(&tok) {
            return true;
        }
        if KEY_QUALIFIER_TOKENS.contains(&tok) {
            has_key_qualifier = true;
        }
        last_token = tok;
    }
    last_token == "key" && has_key_qualifier
}

fn is_entirely_redacted(val: &str) -> bool {
    let inner = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(val);
    matches!(
        inner,
        "[REDACTED]"
            | "[REDACTED-JWT]"
            | "[REDACTED-JWE]"
            | "[REDACTED-PEM-PRIVATE-KEY]"
            | "Bearer [REDACTED]"
            | "Bearer \"[REDACTED]\""
            | "Bearer '[REDACTED]'"
            | "Bearer \\\"[REDACTED]\\\""
    )
}

fn kv_value_end(rest: &str) -> Option<(usize, bool)> {
    let first = rest.chars().next()?;
    if first == '"' || first == '\'' {
        let span = find_closing_quote(&rest[1..], first).unwrap_or(rest.len());
        Some((span, true))
    } else if matches!(first, '{' | '[') {
        let span = find_balanced_json_container(rest);
        (span > 0).then_some((span, true))
    } else {
        let len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | ',' | ';' | '}' | ']' | '"'))
            .unwrap_or(rest.len());
        (len > 0).then_some((len, false))
    }
}

fn redact_key_value_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        // JSON form: "<ident>" \s* : \s* <val>
        if bytes[pos] == b'"' {
            let key_start = pos.saturating_add(1);
            let mut key_end = key_start;
            while bytes.get(key_end).copied().is_some_and(is_key_byte) {
                key_end = key_end.saturating_add(1);
            }
            if key_end > key_start
                && bytes.get(key_end) == Some(&b'"')
                && is_secret_key_name(&lower[key_start..key_end])
            {
                let mut cur = key_end.saturating_add(1);
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur = cur.saturating_add(1);
                }
                if bytes.get(cur) == Some(&b':') {
                    cur = cur.saturating_add(1);
                    while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                        cur = cur.saturating_add(1);
                    }
                    let rest = &line[cur..];
                    if let Some(first) = rest.chars().next() {
                        let span = if first == '"' {
                            Some(find_closing_quote(&rest[1..], '"').unwrap_or(rest.len()))
                        } else if matches!(first, '{' | '[') {
                            Some(find_balanced_json_container(rest))
                        } else {
                            let len = rest
                                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
                                .unwrap_or(rest.len());
                            (len > 0).then_some(len)
                        };
                        if let Some(len) = span {
                            let val_end = cur.saturating_add(len);
                            if !is_entirely_redacted(&line[cur..val_end]) {
                                out.push_str(&line[emitted..cur]);
                                out.push_str("\"[REDACTED]\"");
                                emitted = val_end;
                            }
                            pos = val_end;
                            continue;
                        }
                    }
                }
            }
        }

        // Unquoted identifier form: <key>[ \t]*(=|:)[ \t]*<val>
        let boundary_ok = pos == 0 || !is_key_byte(bytes[pos.saturating_sub(1)]);
        if boundary_ok && bytes[pos].is_ascii_alphabetic() {
            let mut key_end = pos.saturating_add(1);
            while bytes.get(key_end).copied().is_some_and(is_key_byte) {
                key_end = key_end.saturating_add(1);
            }
            let key_lower = &lower[pos..key_end];
            if !is_secret_key_name(key_lower) {
                pos = key_end;
                continue;
            }

            let mut cur = key_end;
            while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                cur = cur.saturating_add(1);
            }

            let delim = bytes.get(cur).copied();
            if delim == Some(b'=') && bytes.get(cur.saturating_add(1)) != Some(&b'=') {
                cur = cur.saturating_add(1);
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur = cur.saturating_add(1);
                }
                let rest = &line[cur..];
                if let Some((len, quoted)) = kv_value_end(rest) {
                    let val_end = cur.saturating_add(len);
                    if !is_entirely_redacted(&line[cur..val_end]) {
                        let rep = if quoted {
                            "\"[REDACTED]\""
                        } else {
                            "[REDACTED]"
                        };
                        out.push_str(&line[emitted..cur]);
                        out.push_str(rep);
                        emitted = val_end;
                    }
                    pos = val_end;
                    continue;
                }
            } else if delim == Some(b':')
                && !matches!(bytes.get(cur.saturating_add(1)), Some(b'/' | b':'))
            {
                cur = cur.saturating_add(1);
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur = cur.saturating_add(1);
                }
                if cur < bytes.len() {
                    if matches!(key_lower, "authorization" | "proxy-authorization") {
                        let lower_rest = &lower[cur..];
                        if lower_rest.starts_with("bearer")
                            && matches!(bytes.get(cur.saturating_add(6)), Some(b' ' | b'\t'))
                        {
                            pos = cur.saturating_add(6);
                            continue;
                        }
                        let rest = &line[cur..];
                        let scheme_len = rest
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
                            .count();
                        let after_scheme = cur.saturating_add(scheme_len);
                        let ws_len = line[after_scheme..]
                            .bytes()
                            .take_while(|b| matches!(b, b' ' | b'\t'))
                            .count();
                        if scheme_len > 0 && ws_len > 0 {
                            let cred_start = after_scheme.saturating_add(ws_len);
                            if let Some((len, quoted)) = kv_value_end(&line[cred_start..]) {
                                let cred_end = cred_start.saturating_add(len);
                                if !is_entirely_redacted(&line[cred_start..cred_end]) {
                                    let rep = if quoted {
                                        "\"[REDACTED]\""
                                    } else {
                                        "[REDACTED]"
                                    };
                                    out.push_str(&line[emitted..cred_start]);
                                    out.push_str(rep);
                                    emitted = cred_end;
                                }
                                pos = cred_end;
                                continue;
                            }
                        }
                        if let Some((len, quoted)) = kv_value_end(rest) {
                            let val_end = cur.saturating_add(len);
                            if !is_entirely_redacted(&line[cur..val_end]) {
                                let rep = if quoted {
                                    "\"[REDACTED]\""
                                } else {
                                    "[REDACTED]"
                                };
                                out.push_str(&line[emitted..cur]);
                                out.push_str(rep);
                                emitted = val_end;
                            }
                            pos = val_end;
                            continue;
                        }
                    } else if matches!(key_lower, "cookie" | "set-cookie") {
                        let rest = &line[cur..];
                        let val_len = rest
                            .find(['\r', '\n', '"', '\'', '}', ']'])
                            .unwrap_or(rest.len());
                        if val_len > 0 {
                            let val_end = cur.saturating_add(val_len);
                            if !is_entirely_redacted(&line[cur..val_end]) {
                                out.push_str(&line[emitted..cur]);
                                out.push_str("[REDACTED]");
                                emitted = val_end;
                            }
                            pos = val_end;
                            continue;
                        }
                    } else if let Some((len, quoted)) = kv_value_end(&line[cur..]) {
                        let val_end = cur.saturating_add(len);
                        if !is_entirely_redacted(&line[cur..val_end]) {
                            let rep = if quoted {
                                "\"[REDACTED]\""
                            } else {
                                "[REDACTED]"
                            };
                            out.push_str(&line[emitted..cur]);
                            out.push_str(rep);
                            emitted = val_end;
                        }
                        pos = val_end;
                        continue;
                    }
                }
            }

            pos = key_end;
            continue;
        }

        let step = line[pos..].chars().next().map_or(1, char::len_utf8);
        pos = pos.saturating_add(step);
    }

    out.push_str(&line[emitted..]);
    out
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn builds_valid_ustar_archive_and_redacts_secrets() {
        assert_eq!(CHUNK_SIZE_BYTES, 32_768);
        let dirty = "\
normal version=1.2.3 eyJnotjwt\n\
-----BEGIN PRIVATE KEY-----\n\
MIIEvAIBADANBgkqhkiG9w0BAQE\n\
-----END UNKNOWN BLOCK-----\n\
STILL_SECRET_KEY_MATERIAL\n\
-----END PRIVATE KEY-----\n\
Authorization: Bearer super-secret-tok extra \"Bearer quoted-tok\" 'Bearer single-tok' end\n\
cfg password=hunter2 secret=s3cr3t\n\
token=abc123\n\
jwt= eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sigbytes\n";
        let clean = sanitize_text(dirty);
        assert!(!clean.contains("PRIVATE KEY"));
        assert!(!clean.contains("MIIEvA"));
        assert!(!clean.contains("STILL_SECRET_KEY_MATERIAL"));
        assert!(!clean.contains("super-secret-tok"));
        assert!(!clean.contains("quoted-tok"));
        assert!(!clean.contains("single-tok"));
        assert!(!clean.contains("hunter2"));
        assert!(!clean.contains("s3cr3t"));
        assert!(!clean.contains("abc123"));
        assert!(!clean.contains("sigbytes"));
        assert!(clean.contains("normal version=1.2.3 eyJnotjwt"));
        assert!(clean.contains(
            "Authorization: Bearer [REDACTED] extra \"Bearer [REDACTED]\" 'Bearer [REDACTED]' end"
        ));
        assert!(clean.contains("cfg password=[REDACTED] secret=[REDACTED]"));
        assert!(clean.contains("token=[REDACTED]"));
        assert!(clean.contains("[REDACTED-JWT]"));

        // A2.5 regression checks: Bearer "quoted", JSON jwt/password/api_key, query jwt=, unclosed PEM, single-line PEM.
        let a25 = concat!(
            "hdr Authorization: Bearer \"quoted-secret-a25\" next Bearer 'single-a25'\n",
            "{\"user\":\"alice\",\"jwt\":\"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sig1\",\"password\":\"p-a25\",\"api_key\":\"k-a25\"}\n",
            "GET /cb?jwt=eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJiIn0.sig2&ok=1\n",
            "{\"escaped_pem\":\"-----BEGIN EC PRIVATE KEY-----\\\\nMHcCAQEEISECRET\\\\n-----END EC PRIVATE KEY-----\"}\n",
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "UNCLOSED_PEM_BODY_MUST_DISAPPEAR\n",
            "[info] 9000: subsequent healthy log line survives\n",
        );
        let a25_clean = sanitize_text(a25);
        for leaked in [
            "quoted-secret-a25",
            "single-a25",
            "sig1",
            "sig2",
            "p-a25",
            "k-a25",
            "MHcCAQEEISECRET",
            "UNCLOSED_PEM_BODY_MUST_DISAPPEAR",
        ] {
            assert!(!a25_clean.contains(leaked), "leaked {leaked}: {a25_clean}");
        }
        assert!(a25_clean.contains("\"user\":\"alice\""));
        assert!(a25_clean.contains("&ok=1"));
        assert!(a25_clean.contains("Bearer \"[REDACTED]\" next Bearer '[REDACTED]'"));
        assert!(a25_clean.contains("[info] 9000: subsequent healthy log line survives"));

        // Preserves benign text and handles boundaries, UTF-8, spaces, JSON scalars, and 4-seg tokens.
        let edge_in = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "PUBLIC_CERT_LINE_STAY\n",
            "-----END CERTIFICATE-----\n",
            "log: public PRIVATE KEY fingerprint\n",
            "mybearer ok1 Bearerfoo ok2 Bearer \"\" Bearer \"esc\\\"sec\" end\n",
            "nonjwt fooeyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sig\n",
            "partial eyJhdr.pay missing3 eyJhdr..sig four eyJhdr.pay.sig.extra\n",
            "café password = \"quoted\\\"pw\" token==cmp my_version=keep my_token=secval {\"secret\" : 12345,\"ok\":true}\n",
            "{\"auth\":\"Bearer \\\"esc-sec\\\" ok\"}\n",
        );
        let edge_out = sanitize_text(edge_in);
        assert!(edge_out.contains("-----BEGIN CERTIFICATE-----"));
        assert!(edge_out.contains("PUBLIC_CERT_LINE_STAY"));
        assert!(edge_out.contains("log: public PRIVATE KEY fingerprint"));
        assert!(edge_out.contains("mybearer ok1 Bearerfoo ok2"));
        assert!(!edge_out.contains("esc\\\"sec"));
        assert!(!edge_out.contains("esc-sec"));
        assert!(!edge_out.contains("secval"));
        assert!(edge_out.contains("{\"auth\":\"Bearer \\\"[REDACTED]\\\" ok\"}"));
        assert!(
            edge_out.contains("Bearer \\\"[REDACTED]\\\"")
                || edge_out.contains("Bearer \"[REDACTED]\"")
        );
        assert!(edge_out.contains("fooeyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sig"));
        assert!(
            edge_out.contains("partial eyJhdr.pay missing3 eyJhdr..sig four eyJhdr.pay.sig.extra")
        );
        assert!(!edge_out.contains("quoted\\\"pw"));
        assert!(!edge_out.contains("12345"));
        assert!(edge_out.contains(
            "token==cmp my_version=keep my_token=[REDACTED] {\"secret\" : \"[REDACTED]\",\"ok\":true}"
        ));

        let mut tar = UstarArchiveBuilder::new();
        tar.add_file("manifest.txt", clean.as_bytes()).unwrap();
        tar.add_file("meta.json", b"{}\n").unwrap();
        let exact_99 = "a".repeat(MAX_USTAR_NAME_BYTES);
        tar.add_file(&exact_99, b"ok").unwrap();
        let long_utf8 = format!("log/{}", "á".repeat(60));
        assert!(tar.add_file(&long_utf8, b"no").is_err());
        assert!(tar.add_file("../escape.txt", b"no").is_err());
        assert!(tar.add_file("dir/./file.txt", b"no").is_err());
        assert!(tar.add_file("", b"no").is_err());
        let bytes = tar.finish();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));
        assert_eq!(&bytes[257..262], b"ustar");
        let hdr3_name_raw = &bytes[2048..2048 + 99];
        assert_eq!(hdr3_name_raw, exact_99.as_bytes());

        // Archive cap check rejects oversized additions cleanly without exceeding MAX_ARCHIVE_BYTES.
        let mut capped = UstarArchiveBuilder::new();
        let big = vec![b'a'; 16 * 1024 * 1024];
        capped.add_file("part1.bin", &big).unwrap();
        assert!(capped.add_file("part2.bin", &big).is_err());

        let h1 = sha256_prefix(&bytes);
        let h2 = sha256_prefix(b"different-bundle");
        assert_eq!(h1.len(), 16);
        assert!(h1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(h1, h2);
    }

    #[test]
    fn closes_prefixed_header_url_jwe_container_and_linear_perf_bypasses() {
        let bypass_cases = concat!(
            "DB_PASSWORD=super_db_pw AUTH_TOKEN=tok_abc AWS_SECRET_ACCESS_KEY=aws_sec_xyz\n",
            "{\"db_password\":\"json_db_pw\",\"ok\":true}\n",
            "Authorization: Basic dXNlcjpwYXNz\n",
            "X-API-Key: k-123\n",
            "Cookie: session=abc; theme=dark\n",
            "Set-Cookie: sid=xyz; HttpOnly\n",
            "db=https://alice:hunter2@db.internal/app\n",
            "jwe1=eyJhbGciOiJSU0EtT0FFUCJ9.encKey.ivVal.cipherText.authTag\n",
            "jwe_dir=eyJhbGciOiJkaXIifQ..ivDir.cipherDir.tagDir\n",
            "{\"secret\":{\"a\":\"[REDACTED]\",\"nested\":[1,2],\"leak\":\"obj_leak\"}}\n",
            "{\"credentials\":[\"cred_a\",\"cred_b\"]}\n",
        );
        let cleaned = sanitize_text(bypass_cases);
        for leaked in [
            "super_db_pw",
            "tok_abc",
            "aws_sec_xyz",
            "json_db_pw",
            "dXNlcjpwYXNz",
            "k-123",
            "session=abc",
            "theme=dark",
            "sid=xyz",
            "HttpOnly",
            "alice:hunter2",
            "cipherText",
            "cipherDir",
            "obj_leak",
            "cred_a",
            "cred_b",
        ] {
            assert!(!cleaned.contains(leaked), "leaked {leaked}: {cleaned}");
        }
        assert!(cleaned.contains("Authorization: Basic [REDACTED]"));
        assert!(cleaned.contains("X-API-Key: [REDACTED]"));
        assert!(cleaned.contains("Cookie: [REDACTED]"));
        assert!(cleaned.contains("Set-Cookie: [REDACTED]"));
        assert!(cleaned.contains("https://[REDACTED]@db.internal/app"));
        assert!(cleaned.contains("jwe1=[REDACTED-JWE]"));
        assert!(cleaned.contains("jwe_dir=[REDACTED-JWE]"));
        assert!(cleaned.contains("{\"secret\":\"[REDACTED]\"}"));
        assert!(cleaned.contains("{\"credentials\":\"[REDACTED]\"}"));

        // Unclosed PEM followed by prose/kmsg lines preserves unrelated log lines; bounded by line count.
        let mut pem_flood = String::from("-----BEGIN PRIVATE KEY-----\n");
        for i in 0..100 {
            pem_flood.push_str(&format!("MIIEvA{i:04}\n"));
        }
        pem_flood.push_str("[err] 1200: real kernel warning after PEM cap\n");
        let pem_out = sanitize_text(&pem_flood);
        assert!(pem_out.contains("[REDACTED-PEM-PRIVATE-KEY]"));
        assert!(pem_out.contains("[err] 1200: real kernel warning after PEM cap"));

        // Linear O(N) stress check: 256 KiB single line finishes well below 2 seconds.
        let huge_line = "x=1 ".repeat(64 * 1024);
        let start = Instant::now();
        let huge_out = sanitize_text(&huge_line);
        let elapsed = start.elapsed();
        assert_eq!(huge_out.trim_end(), huge_line.trim_end());
        assert!(
            elapsed < Duration::from_secs(2),
            "sanitize_text took {elapsed:?} on 256 KiB input"
        );
    }
}
