// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust POSIX ustar forensic support bundle builder and secret redaction (`maiand`).

use aws_lc_rs::digest;

/// Maximum payload bytes emitted per gRPC `BundleChunk`.
pub const CHUNK_SIZE_BYTES: usize = 32 * 1024;
/// Maximum file byte length representable in a standard POSIX 11-octal ustar header (`8 GiB - 1`).
pub const MAX_USTAR_FILE_SIZE: u64 = 0o77_777_777_777;
/// Maximum total support bundle archive size in memory (`32 MiB`).
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;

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
            || trimmed.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(format!("invalid archive entry name '{name}'"));
        }
        let size_u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if size_u64 > MAX_USTAR_FILE_SIZE {
            return Err(format!(
                "archive entry '{trimmed}' size {size_u64} exceeds ustar 8 GiB limit"
            ));
        }

        let rem = data.len() % 512;
        let pad = if rem == 0 { 0 } else { 512 - rem };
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
        let safe_name = truncate_utf8(trimmed, 99);
        let name_bytes = safe_name.as_bytes();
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

        let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
        let cksum = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(&cksum.as_bytes()[..8]);

        self.buf.extend_from_slice(&hdr);
        self.buf.extend_from_slice(data);

        if pad != 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
        Ok(())
    }

    /// Finalizes the archive by writing the standard two zero-filled 512-byte EOF blocks.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.resize(self.buf.len() + 1024, 0);
        self.buf
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        if idx + ch.len_utf8() > max_bytes {
            break;
        }
        end = idx + ch.len_utf8();
    }
    &s[..end]
}

/// Redacts private keys, Bearer tokens, JWT strings, JSON credentials, and kv secret assignments.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem_key = false;

    for line in input.lines() {
        let upper = line.to_ascii_uppercase();
        if in_pem_key {
            if upper.contains("-----END ") && upper.contains("PRIVATE KEY") {
                in_pem_key = false;
            }
            continue;
        }
        if upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY") {
            out.push_str("[REDACTED-PEM-PRIVATE-KEY]\n");
            if !(upper.contains("-----END ") && upper.contains("PRIVATE KEY")) {
                in_pem_key = true;
            }
            continue;
        }

        let mut sanitized = redact_bearer_tokens(line);
        sanitized = redact_jwt_segments(&sanitized);
        sanitized = redact_key_value_secrets(&sanitized);
        out.push_str(&sanitized);
        out.push('\n');
    }

    out
}

/// Computes lowercase hex SHA-256 of `bytes` to derive a deterministic `bundle_id`.
#[must_use]
pub fn sha256_prefix(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut hex = String::with_capacity(16);
    for b in d.as_ref().iter().take(8) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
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
            return Some(1 + idx + ch.len_utf8());
        }
    }
    None
}

fn redact_bearer_tokens(line: &str) -> String {
    let mut result = line.to_owned();
    let mut cursor = 0usize;
    while cursor < result.len() {
        let lower = result.to_ascii_lowercase();
        let Some(rel) = lower[cursor..].find("bearer") else {
            break;
        };
        let idx = cursor + rel;
        if idx > 0 {
            let prev = result.as_bytes()[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                cursor = idx + 6;
                continue;
            }
        }
        let after_kw = &result[idx + 6..];
        let ws_len = after_kw.len() - after_kw.trim_start_matches([' ', '\t']).len();
        if ws_len == 0 {
            cursor = idx + 6;
            continue;
        }
        let tok_start = idx + 6 + ws_len;
        let rest = &result[tok_start..];
        let Some(first) = rest.chars().next() else {
            break;
        };
        if first == '"' || first == '\'' {
            let span = find_closing_quote(&rest[1..], first).unwrap_or(rest.len());
            let replacement = if first == '"' {
                "Bearer \"[REDACTED]\""
            } else {
                "Bearer '[REDACTED]'"
            };
            result.replace_range(idx..tok_start + span, replacement);
            cursor = idx + replacement.len();
        } else if let Some(after_escaped) = rest.strip_prefix("\\\"") {
            let span = after_escaped.find("\\\"").map_or(rest.len(), |p| p + 4);
            let replacement = "Bearer \\\"[REDACTED]\\\"";
            result.replace_range(idx..tok_start + span, replacement);
            cursor = idx + replacement.len();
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
            result.replace_range(idx..tok_start + tok_len, "Bearer [REDACTED]");
            cursor = idx + "Bearer [REDACTED]".len();
        }
    }
    result
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_jwt_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if start > 0 && is_b64url_byte(bytes[start - 1]) {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let p2_start = i;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if i == p2_start || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let p3_start = i;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    if i == p3_start {
        return None;
    }
    if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).copied().is_some_and(is_b64url_byte) {
        return None;
    }
    Some(i)
}

fn redact_jwt_segments(line: &str) -> String {
    let mut result = line.to_owned();
    let mut cursor = 0usize;
    while cursor < result.len() {
        let Some(rel) = result[cursor..].find("eyJ") else {
            break;
        };
        let idx = cursor + rel;
        if let Some(end) = scan_jwt_end(&result, idx) {
            result.replace_range(idx..end, "[REDACTED-JWT]");
            cursor = idx + "[REDACTED-JWT]".len();
        } else {
            cursor = idx + 3;
        }
    }
    result
}

const SECRET_KEYS: &[&str] = &[
    "private_key",
    "private-key",
    "access_token",
    "refresh_token",
    "client_secret",
    "signing_key",
    "authorization",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "token",
    "jwt",
];

fn is_already_redacted(val: &str) -> bool {
    val.starts_with("[REDACTED") || val.starts_with("\"[REDACTED") || val.starts_with("'[REDACTED")
}

fn kv_value_end(rest: &str) -> Option<(usize, bool)> {
    let first = rest.chars().next()?;
    if first == '"' || first == '\'' {
        let span = find_closing_quote(&rest[1..], first).unwrap_or(rest.len());
        Some((span, true))
    } else {
        let len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | ',' | ';' | '}' | ']' | '"'))
            .unwrap_or(rest.len());
        (len > 0).then_some((len, false))
    }
}

fn redact_key_value_secrets(line: &str) -> String {
    let mut out = line.to_owned();
    let mut pos = 0usize;

    while pos < out.len() {
        let lower = out.to_ascii_lowercase();
        let bytes = out.as_bytes();

        // JSON form: "<key>"\s*:\s*<val>
        if bytes[pos] == b'"'
            && let Some(key) = SECRET_KEYS
                .iter()
                .find(|k| lower[pos + 1..].starts_with(*k))
            && bytes.get(pos + 1 + key.len()) == Some(&b'"')
        {
            let mut cur = pos + 1 + key.len() + 1;
            while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                cur += 1;
            }
            if bytes.get(cur) == Some(&b':') {
                cur += 1;
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur += 1;
                }
                let rest = &out[cur..];
                if let Some(first) = rest.chars().next() {
                    let span = if first == '"' {
                        Some(find_closing_quote(&rest[1..], '"').unwrap_or(rest.len()))
                    } else if matches!(first, '{' | '[') {
                        None
                    } else {
                        let len = rest
                            .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
                            .unwrap_or(rest.len());
                        (len > 0).then_some(len)
                    };
                    if let Some(len) = span {
                        if !is_already_redacted(&out[cur..cur + len]) {
                            out.replace_range(cur..cur + len, "\"[REDACTED]\"");
                            pos = cur + "\"[REDACTED]\"".len();
                        } else {
                            pos = cur + len;
                        }
                        continue;
                    }
                }
            }
        }

        // Key-value / query form: <key>[ \t]*=[ \t]*<val>
        let boundary_ok = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric()
                && bytes[pos - 1] != b'_'
                && bytes[pos - 1] != b'-');
        if boundary_ok && let Some(key) = SECRET_KEYS.iter().find(|k| lower[pos..].starts_with(*k))
        {
            let mut cur = pos + key.len();
            while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                cur += 1;
            }
            if bytes.get(cur) == Some(&b'=') && bytes.get(cur + 1) != Some(&b'=') {
                cur += 1;
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur += 1;
                }
                let rest = &out[cur..];
                if let Some((len, quoted)) = kv_value_end(rest) {
                    if !is_already_redacted(&out[cur..cur + len]) {
                        let rep = if quoted {
                            "\"[REDACTED]\""
                        } else {
                            "[REDACTED]"
                        };
                        out.replace_range(cur..cur + len, rep);
                        pos = cur + rep.len();
                    } else {
                        pos = cur + len;
                    }
                    continue;
                }
            }
        }

        let step = out[pos..].chars().next().map_or(1, char::len_utf8);
        pos += step;
    }

    out
}

#[cfg(test)]
mod tests {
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

        // Preserves benign text and handles boundaries, UTF-8, spaces, JSON scalars, and 4-seg tokens.
        let edge_in = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "PUBLIC_CERT_LINE_STAY\n",
            "-----END CERTIFICATE-----\n",
            "log: public PRIVATE KEY fingerprint\n",
            "mybearer ok1 Bearerfoo ok2 Bearer \"\" Bearer \"esc\\\"sec\" end\n",
            "nonjwt fooeyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sig\n",
            "partial eyJhdr.pay missing3 eyJhdr..sig four eyJhdr.pay.sig.extra\n",
            "café password = \"quoted\\\"pw\" token==cmp my_token=keep {\"secret\" : 12345,\"ok\":true}\n",
            "{\"auth\":\"Bearer \\\"esc-sec\\\" ok\"}\n",
        );
        let edge_out = sanitize_text(edge_in);
        assert!(edge_out.contains("-----BEGIN CERTIFICATE-----"));
        assert!(edge_out.contains("PUBLIC_CERT_LINE_STAY"));
        assert!(edge_out.contains("log: public PRIVATE KEY fingerprint"));
        assert!(edge_out.contains("mybearer ok1 Bearerfoo ok2"));
        assert!(!edge_out.contains("esc\\\"sec"));
        assert!(!edge_out.contains("esc-sec"));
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
        assert!(
            edge_out.contains("token==cmp my_token=keep {\"secret\" : \"[REDACTED]\",\"ok\":true}")
        );

        let mut tar = UstarArchiveBuilder::new();
        tar.add_file("manifest.txt", clean.as_bytes()).unwrap();
        tar.add_file("meta.json", b"{}\n").unwrap();
        // UTF-8 boundary safe truncation > 99 bytes + path traversal rejection.
        let long_utf8 = format!("log/{}", "á".repeat(60));
        assert_eq!(truncate_utf8("short", 99), "short");
        assert_eq!(truncate_utf8(&long_utf8, 99).len(), 98);
        tar.add_file(&long_utf8, b"ok").unwrap();
        assert!(tar.add_file("../escape.txt", b"no").is_err());
        assert!(tar.add_file("", b"no").is_err());
        let bytes = tar.finish();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));
        assert_eq!(&bytes[257..262], b"ustar");
        // Inspect the 3rd tar header name directly (`manifest.txt`=0..1024, `meta.json`=1024..2048, `long_utf8`=2048..).
        let hdr3_name_raw = &bytes[2048..2048 + 99];
        let hdr3_end = hdr3_name_raw.iter().position(|&b| b == 0).unwrap_or(99);
        let hdr3_name = std::str::from_utf8(&hdr3_name_raw[..hdr3_end]).unwrap();
        assert_eq!(hdr3_name.len(), 98);
        assert!(hdr3_name.starts_with("log/"));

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
}
