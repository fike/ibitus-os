// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust POSIX ustar forensic support bundle builder and single-pass secret redaction (`maiand`).

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use quatiara::v0::BundleChunk;
use tokio::sync::mpsc;
use tonic::Status;

/// Maximum payload bytes emitted per gRPC `BundleChunk`.
pub const CHUNK_SIZE_BYTES: usize = 32 * 1024;
/// Maximum file byte length representable in a standard POSIX 11-octal ustar header (`8 GiB - 1`).
pub const MAX_USTAR_FILE_SIZE: u64 = 0o77_777_777_777;
/// Maximum UTF-8 byte length of a POSIX `ustar` header `name` field.
pub const MAX_USTAR_NAME_BYTES: usize = 99;
/// Maximum total support bundle archive size in memory (`32 MiB`).
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum continuation lines consumed after an unclosed `BEGIN ... PRIVATE KEY` marker.
const MAX_UNCLOSED_PEM_LINES: usize = 256;
/// Maximum identifier length inspected for secret key matching.
const MAX_KEY_NAME_BYTES: usize = 256;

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

fn validate_ustar_entry(name: &str, data_len: usize) -> Result<(&str, usize), String> {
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
    let size_u64 = u64::try_from(data_len).unwrap_or(u64::MAX);
    if size_u64 > MAX_USTAR_FILE_SIZE {
        return Err(format!(
            "archive entry '{trimmed}' size {size_u64} exceeds ustar 8 GiB limit"
        ));
    }
    let rem = data_len & 511;
    let pad = if rem == 0 {
        0
    } else {
        512usize.saturating_sub(rem)
    };
    Ok((trimmed, pad))
}

fn encode_ustar_header(trimmed: &str, data_len: usize) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let name_bytes = trimmed.as_bytes();
    hdr[0..name_bytes.len()].copy_from_slice(name_bytes);

    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");

    let size_field = format!("{data_len:011o}\0");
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
    hdr
}

/// Generates a CSPRNG support-bundle identifier formatted as `bundle-<16 lowercase hex chars>`.
pub fn generate_bundle_id() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes)
        .map_err(|_| "CSPRNG failure generating bundle_id".to_owned())?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(format!("bundle-{hex}"))
}

impl UstarArchiveBuilder {
    /// Creates an empty tar builder.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends a regular file `name` (up to 99 UTF-8 bytes) containing `data` to the tar stream.
    pub fn add_file(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        let (trimmed, pad) = validate_ustar_entry(name, data.len())?;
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

        let hdr = encode_ustar_header(trimmed, data.len());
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

/// Streaming POSIX `ustar` tar writer emitting bounded [`BundleChunk`] frames directly onto an
/// `mpsc::Sender` without buffering the full archive in memory (`#![forbid(unsafe_code)]`).
pub struct UstarStreamWriter {
    tx: mpsc::Sender<Result<BundleChunk, Status>>,
    bundle_id: String,
    buf: Vec<u8>,
    bytes_written: usize,
    offset: u64,
    closed: bool,
}

impl UstarStreamWriter {
    /// Creates a new streaming tar writer using an upfront constant `bundle_id`.
    #[must_use]
    pub fn new(tx: mpsc::Sender<Result<BundleChunk, Status>>, bundle_id: String) -> Self {
        Self {
            tx,
            bundle_id,
            buf: Vec::with_capacity(CHUNK_SIZE_BYTES),
            bytes_written: 0,
            offset: 0,
            closed: false,
        }
    }

    /// Returns `true` if the downstream chunk receiver has been dropped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed || self.tx.is_closed()
    }

    /// Returns maximum file payload bytes that can still fit in a single entry (accounting for
    /// one 512-byte header and the 1024-byte EOF trailer, rounded down to 512-byte alignment).
    #[must_use]
    pub fn remaining_file_budget(&self) -> usize {
        let usable = MAX_ARCHIVE_BYTES
            .saturating_sub(self.bytes_written)
            .saturating_sub(1024)
            .saturating_sub(512);
        usable & !511
    }

    /// Streams a regular file `name` containing `data`, flushing full `CHUNK_SIZE_BYTES` chunks.
    pub fn add_file(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        if self.is_closed() {
            self.closed = true;
            return Ok(());
        }
        let (trimmed, pad) = validate_ustar_entry(name, data.len())?;
        let entry_total = 512usize
            .checked_add(data.len())
            .and_then(|n| n.checked_add(pad))
            .ok_or_else(|| "support bundle size overflow".to_owned())?;
        let within_cap = self
            .bytes_written
            .checked_add(entry_total)
            .and_then(|n| n.checked_add(1024))
            .is_some_and(|total| total <= MAX_ARCHIVE_BYTES);
        if !within_cap {
            return Err(format!(
                "support bundle exceeds {MAX_ARCHIVE_BYTES} byte archive cap"
            ));
        }

        let hdr = encode_ustar_header(trimmed, data.len());
        self.write_bytes(&hdr);
        self.write_bytes(data);
        if pad != 0 {
            let zeros = [0u8; 512];
            self.write_bytes(&zeros[..pad]);
        }
        self.bytes_written = self.bytes_written.saturating_add(entry_total);
        Ok(())
    }

    /// Writes the two zero-filled 512-byte EOF blocks and emits the single final `eof: true` chunk.
    pub fn finish(mut self) {
        if self.is_closed() {
            return;
        }
        let eof_blocks = [0u8; 1024];
        self.buf.extend_from_slice(&eof_blocks);
        while self.buf.len() > CHUNK_SIZE_BYTES {
            let chunk: Vec<u8> = self.buf.drain(..CHUNK_SIZE_BYTES).collect();
            if !self.send_chunk(chunk, false) {
                return;
            }
        }
        let final_chunk = std::mem::take(&mut self.buf);
        let _ = self.send_chunk(final_chunk, true);
    }

    fn write_bytes(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && !self.closed {
            let space = CHUNK_SIZE_BYTES.saturating_sub(self.buf.len());
            let take = bytes.len().min(space);
            self.buf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buf.len() == CHUNK_SIZE_BYTES {
                let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK_SIZE_BYTES));
                let _ = self.send_chunk(chunk, false);
            }
        }
    }

    fn send_chunk(&mut self, data: Vec<u8>, eof: bool) -> bool {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let chunk = BundleChunk {
            bundle_id: self.bundle_id.clone(),
            offset: self.offset,
            data,
            eof,
        };
        if self.tx.blocking_send(Ok(chunk)).is_err() {
            self.closed = true;
            return false;
        }
        self.offset = self.offset.saturating_add(len);
        true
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

/// Redacts secrets from a single-line field (e.g. `audit.detail`, `svid.renewal_error`) and
/// flattens embedded CR/LF newlines into spaces.
#[must_use]
pub(crate) fn sanitize_single_line(raw: &str) -> String {
    sanitize_text(raw)
        .trim_end_matches('\n')
        .replace(['\r', '\n'], " ")
}

/// Truncates `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
#[must_use]
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s[..end].to_owned()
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

fn strip_single_log_prefix(line: &str) -> Option<&str> {
    // 1. Formatted maiand prefix: `[alpha] spaces digits: `
    if let Some(rest) = line.strip_prefix('[')
        && let Some((inside, after_bracket)) = rest.split_once(']')
    {
        if !inside.is_empty() && inside.bytes().all(|b| b.is_ascii_alphabetic()) {
            let after_space = after_bracket.trim_start_matches(' ');
            if let Some((ts, body)) = after_space.split_once(':')
                && !ts.is_empty()
                && ts.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(body.trim_start_matches(' '));
            }
        }
        // 2. Linux dmesg / pstore timestamp prefix: `[   12.345678] `
        let trimmed_ts = inside.trim();
        if !trimmed_ts.is_empty() {
            let valid_ts = match trimmed_ts.split_once('.') {
                Some((secs, frac)) => {
                    !secs.is_empty()
                        && !frac.is_empty()
                        && secs.bytes().all(|b| b.is_ascii_digit())
                        && frac.bytes().all(|b| b.is_ascii_digit())
                }
                None => trimmed_ts.bytes().all(|b| b.is_ascii_digit()),
            };
            if valid_ts {
                return Some(after_bracket.trim_start_matches(' '));
            }
        }
    }

    // 3. Raw `/dev/kmsg` record header: `prio,seq,usec,...;`
    if let Some((header, body)) = line.split_once(';')
        && !header.bytes().any(|b| b.is_ascii_whitespace())
    {
        let mut cols = header.split(',');
        let c0 = cols.next();
        let c1 = cols.next();
        let c2 = cols.next();
        if c0.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && c1.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && c2.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(body.trim_start_matches(' '));
        }
    }

    None
}

fn strip_log_prefix(mut line: &str) -> &str {
    for _ in 0..3 {
        let Some(next) = strip_single_log_prefix(line) else {
            break;
        };
        line = next;
    }
    line
}

fn looks_like_pem_continuation(line: &str) -> bool {
    let stripped = strip_log_prefix(line).trim();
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

fn find_closing_escaped_quote(rest_after_open: &str) -> Option<usize> {
    let bytes = rest_after_open.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i..i.saturating_add(4)) == Some(b"\\\\\\\"") {
            i = i.saturating_add(4);
            continue;
        }
        if bytes.get(i..i.saturating_add(3)) == Some(b"\\\\\"") {
            i = i.saturating_add(3);
            continue;
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"\\\\") {
            i = i.saturating_add(2);
            continue;
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"\\\"") {
            return Some(2usize.saturating_add(i).saturating_add(2));
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_balanced_escaped_json_container(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0usize;

    while i < bytes.len() {
        if in_str {
            if bytes.get(i..i.saturating_add(4)) == Some(b"\\\\\\\"") {
                i = i.saturating_add(4);
                continue;
            }
            if bytes.get(i..i.saturating_add(3)) == Some(b"\\\\\"") {
                i = i.saturating_add(3);
                continue;
            }
            if bytes.get(i..i.saturating_add(2)) == Some(b"\\\\") {
                i = i.saturating_add(2);
                continue;
            }
            if bytes.get(i..i.saturating_add(2)) == Some(b"\\\"") {
                in_str = false;
                i = i.saturating_add(2);
                continue;
            }
            i = i.saturating_add(1);
            continue;
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"\\\"") {
            in_str = true;
            i = i.saturating_add(2);
            continue;
        }
        match bytes[i] {
            b'{' | b'[' => depth = depth.saturating_add(1),
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i.saturating_add(1);
                }
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    rest.len()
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

fn is_secret_key_name(key_raw: &str) -> bool {
    if key_raw.is_empty() || key_raw.len() > MAX_KEY_NAME_BYTES {
        return false;
    }
    let mut last_token = String::new();
    let mut has_key_qualifier = false;
    let mut has_key_token = false;

    for chunk in key_raw.split(['_', '-']).filter(|t| !t.is_empty()) {
        let cb = chunk.as_bytes();
        let mut start = 0usize;
        for i in 1..cb.len() {
            let prev = cb[i.saturating_sub(1)];
            let cur = cb[i];
            let next = cb.get(i.saturating_add(1)).copied();
            let boundary = cur.is_ascii_uppercase()
                && ((prev.is_ascii_lowercase() || prev.is_ascii_digit())
                    || (prev.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase())));
            if boundary {
                let tok = chunk[start..i].to_ascii_lowercase();
                if DIRECT_SECRET_TOKENS.contains(&tok.as_str()) {
                    return true;
                }
                if KEY_QUALIFIER_TOKENS.contains(&tok.as_str()) {
                    has_key_qualifier = true;
                }
                if tok == "key" {
                    has_key_token = true;
                }
                start = i;
            }
        }
        let tok = chunk[start..].to_ascii_lowercase();
        if DIRECT_SECRET_TOKENS.contains(&tok.as_str()) {
            return true;
        }
        if KEY_QUALIFIER_TOKENS.contains(&tok.as_str()) {
            has_key_qualifier = true;
        }
        if tok == "key" {
            has_key_token = true;
        }
        last_token = tok;
    }

    has_key_qualifier
        && (last_token == "key"
            || (has_key_token
                && matches!(
                    last_token.as_str(),
                    "pem" | "b64" | "hex" | "bytes" | "val" | "value"
                )))
}

fn is_entirely_redacted(val: &str) -> bool {
    let inner = val
        .strip_prefix("\\\"")
        .and_then(|s| s.strip_suffix("\\\""))
        .or_else(|| val.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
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
        let mut end = rest.len();
        for (idx, ch) in rest.char_indices() {
            if ch.is_whitespace() || matches!(ch, '&' | ',' | ';' | '}' | ']') {
                end = idx;
                break;
            }
            if ch == '"' {
                let next = rest.as_bytes().get(idx.saturating_add(1)).copied();
                let is_delim = next.is_none()
                    || next.is_some_and(|b| {
                        b.is_ascii_whitespace()
                            || matches!(b, b'&' | b',' | b';' | b'}' | b']' | b')')
                    });
                if is_delim {
                    end = idx;
                    break;
                }
            }
        }
        (end > 0).then_some((end, false))
    }
}

fn auth_value_end(rest: &str, inside_double_quote: bool) -> usize {
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && inside_double_quote {
            escaped = true;
            continue;
        }
        if matches!(ch, '\r' | '\n' | '}' | ']') {
            return idx;
        }
        if inside_double_quote && ch == '"' {
            return idx;
        }
    }
    rest.len()
}

fn redact_key_value_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut emitted = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Escaped JSON form: \"<ident>\" \s* : \s* <val>
        if bytes.get(pos..pos.saturating_add(2)) == Some(b"\\\"") {
            let key_start = pos.saturating_add(2);
            let mut key_end = key_start;
            while bytes.get(key_end).copied().is_some_and(is_key_byte) {
                key_end = key_end.saturating_add(1);
            }
            if key_end > key_start
                && bytes.get(key_end..key_end.saturating_add(2)) == Some(b"\\\"")
                && is_secret_key_name(&line[key_start..key_end])
            {
                let mut cur = key_end.saturating_add(2);
                while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                    cur = cur.saturating_add(1);
                }
                if bytes.get(cur) == Some(&b':') {
                    cur = cur.saturating_add(1);
                    while matches!(bytes.get(cur), Some(b' ' | b'\t')) {
                        cur = cur.saturating_add(1);
                    }
                    let rest = &line[cur..];
                    let span = if let Some(after_open) = rest.strip_prefix("\\\"") {
                        Some(find_closing_escaped_quote(after_open).unwrap_or(rest.len()))
                    } else if matches!(rest.chars().next(), Some('{' | '[')) {
                        Some(find_balanced_escaped_json_container(rest))
                    } else {
                        let mut end = rest.len();
                        let rb = rest.as_bytes();
                        let mut i = 0usize;
                        while i < rb.len() {
                            if rb.get(i..i.saturating_add(2)) == Some(b"\\\"")
                                || rb[i].is_ascii_whitespace()
                                || matches!(rb[i], b',' | b'}' | b']' | b'"')
                            {
                                end = i;
                                break;
                            }
                            i = i.saturating_add(1);
                        }
                        (end > 0).then_some(end)
                    };
                    if let Some(len) = span {
                        let val_end = cur.saturating_add(len);
                        if !is_entirely_redacted(&line[cur..val_end]) {
                            out.push_str(&line[emitted..cur]);
                            out.push_str("\\\"[REDACTED]\\\"");
                            emitted = val_end;
                        }
                        pos = val_end;
                        continue;
                    }
                }
            }
        }

        // JSON form: "<ident>" \s* : \s* <val>
        if bytes[pos] == b'"' {
            let key_start = pos.saturating_add(1);
            let mut key_end = key_start;
            while bytes.get(key_end).copied().is_some_and(is_key_byte) {
                key_end = key_end.saturating_add(1);
            }
            if key_end > key_start
                && bytes.get(key_end) == Some(&b'"')
                && is_secret_key_name(&line[key_start..key_end])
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
            if !is_secret_key_name(&line[pos..key_end]) {
                pos = key_end;
                continue;
            }
            let key_lower = &lower[pos..key_end];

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
                        let inside_double_quote = pos > 0 && bytes[pos.saturating_sub(1)] == b'"';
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
                            let cred_rest = &line[cred_start..];
                            let (len, quoted) =
                                if cred_rest.starts_with('"') || cred_rest.starts_with('\'') {
                                    kv_value_end(cred_rest).unwrap_or((cred_rest.len(), true))
                                } else {
                                    (auth_value_end(cred_rest, inside_double_quote), false)
                                };
                            if len > 0 {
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
                        let (len, quoted) = if rest.starts_with('"') || rest.starts_with('\'') {
                            kv_value_end(rest).unwrap_or((rest.len(), true))
                        } else {
                            (auth_value_end(rest, inside_double_quote), false)
                        };
                        if len > 0 {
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

    #[test]
    fn closes_dmesg_kmsg_pem_escaped_json_camelcase_long_keys_multitoken_auth_and_quotes() {
        // 1. dmesg/pstore timestamps + raw /dev/kmsg headers across a 120-line PEM block (>80 lines).
        let pem_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let pem_end = concat!("-----END ", "PRIVATE KEY-----");
        let mut dmesg_pem = format!("[   12.345678] {pem_begin}\n");
        for i in 0..60 {
            dmesg_pem.push_str(&format!("[   12.{i:06}] MIIEvA{i:04}abcd\n"));
        }
        for i in 60..120 {
            dmesg_pem.push_str(&format!("3,{i},123456,-;MIIEvA{i:04}efgh\n"));
        }
        dmesg_pem.push_str(&format!("[   13.000001] {pem_end}\n"));
        dmesg_pem.push_str("[   13.000002] kernel recovered cleanly\n");
        let dmesg_clean = sanitize_text(&dmesg_pem);
        assert!(dmesg_clean.contains("[REDACTED-PEM-PRIVATE-KEY]"));
        assert!(!dmesg_clean.contains("MIIEvA"));
        assert!(dmesg_clean.contains("kernel recovered cleanly"));

        // Unclosed PEM exceeding new 256-line cap stops redacting afterward.
        let mut over_cap = format!("{pem_begin}\n");
        for i in 0..270 {
            over_cap.push_str(&format!("L{i:04}AAAA\n"));
        }
        over_cap.push_str("tail-line-after-256-cap\n");
        let over_clean = sanitize_text(&over_cap);
        assert!(!over_clean.contains("L0000AAAA"));
        assert!(over_clean.contains("tail-line-after-256-cap"));

        // 2. Escaped JSON, camelCase, >64B key names, multi-token Authorization, and unquoted embedded quotes.
        let long_key = format!(
            "IBITUS_{}_PRIMARY_DATABASE_CONNECTION_PASSWORD",
            "X".repeat(60)
        );
        assert!(long_key.len() > 64);
        let complex = format!(
            concat!(
                "{{\\\"password\\\":\\\"s3cr3t\\\",\\\"dbApiKey\\\":\\\"k1\\\",\\\"nested\\\":{{\\\"a\\\":1}},\\\"ok\\\":true}}\n",
                "dbPassword=camel_pw myApiKey=camel_api privateKeyPem=camel_pem xApiKey=camel_x\n",
                "{long_key}=long_secret_val\n",
                "Authorization: Digest username=\"alice\", nonce=\"n1\", response=\"deadbeef\"\n",
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA123/2026/us/s3, Signature=cafebabe\n",
                "\"Authorization: Digest username=\\\"bob\\\", response=\\\"feedface\\\"\"\n",
                "password=foo\"bar ok=1\n",
                "\"cfg password=hunter2\"\n",
            ),
            long_key = long_key
        );
        let cleaned = sanitize_text(&complex);
        for leaked in [
            "s3cr3t",
            "k1",
            "camel_pw",
            "camel_api",
            "camel_pem",
            "camel_x",
            "long_secret_val",
            "deadbeef",
            "cafebabe",
            "feedface",
            "foo\"bar",
            "hunter2",
        ] {
            assert!(!cleaned.contains(leaked), "leaked {leaked}: {cleaned}");
        }
        assert!(cleaned.contains("\\\"ok\\\":true"));
        assert!(cleaned.contains("Authorization: Digest [REDACTED]"));
        assert!(cleaned.contains("Authorization: AWS4-HMAC-SHA256 [REDACTED]"));
        assert!(cleaned.contains("password=[REDACTED] ok=1"));
        assert!(cleaned.contains("\"cfg password=[REDACTED]\""));
        assert_eq!(
            sanitize_single_line("password=abc\nline2"),
            "password=[REDACTED] line2"
        );
        assert_eq!(truncate_utf8("abé", 3), "ab");
        assert_eq!(truncate_utf8("abé", 4), "abé");
    }

    #[test]
    fn ustar_stream_writer_matches_in_memory_builder_with_constant_bundle_id() {
        let payload_a = b"alpha-entry\n";
        let payload_b = vec![b'B'; CHUNK_SIZE_BYTES + 333];

        let mut builder = UstarArchiveBuilder::new();
        builder.add_file("ibitus-bundle/a.txt", payload_a).unwrap();
        builder.add_file("ibitus-bundle/b.bin", &payload_b).unwrap();
        let expected = builder.finish();

        let bundle_id = generate_bundle_id().unwrap();
        assert!(bundle_id.starts_with("bundle-"));
        assert_eq!(bundle_id.len(), "bundle-".len() + 16);
        assert!(
            bundle_id["bundle-".len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );

        let (tx, mut rx) = mpsc::channel(64);
        let mut writer = UstarStreamWriter::new(tx, bundle_id.clone());
        writer.add_file("ibitus-bundle/a.txt", payload_a).unwrap();
        writer.add_file("ibitus-bundle/b.bin", &payload_b).unwrap();
        writer.finish();

        let mut streamed = Vec::new();
        let mut expected_offset = 0u64;
        let mut eof_count = 0usize;
        while let Ok(item) = rx.try_recv() {
            let chunk = item.unwrap();
            assert_eq!(chunk.bundle_id, bundle_id);
            assert_eq!(chunk.offset, expected_offset);
            expected_offset = expected_offset.saturating_add(chunk.data.len() as u64);
            if chunk.eof {
                eof_count += 1;
            }
            streamed.extend_from_slice(&chunk.data);
        }
        assert_eq!(eof_count, 1);
        assert_eq!(streamed, expected);

        let (tx_cap, _rx_cap) = mpsc::channel(4);
        let mut cap_writer = UstarStreamWriter::new(tx_cap, bundle_id);
        let oversized = vec![0u8; MAX_ARCHIVE_BYTES];
        assert!(
            cap_writer
                .add_file("ibitus-bundle/too-big.bin", &oversized)
                .is_err()
        );
    }
}
