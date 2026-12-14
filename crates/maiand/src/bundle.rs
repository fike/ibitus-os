// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust POSIX ustar forensic support bundle builder and secret redaction (`maiand`).

use aws_lc_rs::digest;

/// Maximum payload bytes emitted per gRPC `BundleChunk`.
pub const CHUNK_SIZE_BYTES: usize = 32 * 1024;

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

    /// Appends a regular file `name` (up to 99 bytes) containing `data` to the tar stream.
    pub fn add_file(&mut self, name: &str, data: &[u8]) {
        let mut hdr = [0u8; 512];
        let trimmed = name.trim_start_matches('/');
        let name_bytes = trimmed.as_bytes();
        let copy_len = name_bytes.len().min(99);
        hdr[0..copy_len].copy_from_slice(&name_bytes[..copy_len]);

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

        let rem = data.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
    }

    /// Finalizes the archive by writing the standard two zero-filled 512-byte EOF blocks.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.resize(self.buf.len() + 1024, 0);
        self.buf
    }
}

/// Redacts private keys, Bearer tokens, JWT strings, and inline credential assignments.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem_key = false;

    for line in input.lines() {
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            in_pem_key = true;
            out.push_str("[REDACTED-PEM-PRIVATE-KEY]\n");
            continue;
        }
        if in_pem_key {
            if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                in_pem_key = false;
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

fn redact_bearer_tokens(line: &str) -> String {
    let mut result = line.to_owned();
    let mut cursor = 0usize;
    while let Some(rel) = result[cursor..].find("Bearer ") {
        let idx = cursor + rel;
        let rest = &result[idx + 7..];
        let tok_len = rest
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(rest.len());
        result.replace_range(idx..idx + 7 + tok_len, "Bearer [REDACTED]");
        cursor = idx + "Bearer [REDACTED]".len();
    }
    result
}

fn redact_jwt_segments(line: &str) -> String {
    let words: Vec<String> = line
        .split(' ')
        .map(|w| {
            if w.starts_with("eyJ") && w.matches('.').count() == 2 {
                "[REDACTED-JWT]".to_owned()
            } else {
                w.to_owned()
            }
        })
        .collect();
    words.join(" ")
}

fn redact_key_value_secrets(line: &str) -> String {
    let mut out = line.to_owned();
    for marker in ["password=", "secret=", "private_key=", "token="] {
        if let Some(pos) = out.to_ascii_lowercase().find(marker) {
            let prefix = &out[..pos + marker.len()];
            out = format!("{prefix}[REDACTED]");
        }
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
        assert!(!clean.contains("abc123"));
        assert!(!clean.contains("sigbytes"));
        assert!(clean.contains("normal version=1.2.3 eyJnotjwt"));
        assert!(clean.contains(
            "Authorization: Bearer [REDACTED] extra \"Bearer [REDACTED]\" 'Bearer [REDACTED]' end"
        ));
        assert!(clean.contains("cfg password=[REDACTED]"));
        assert!(clean.contains("token=[REDACTED]"));
        assert!(clean.contains("[REDACTED-JWT]"));

        let mut tar = UstarArchiveBuilder::new();
        tar.add_file("manifest.txt", clean.as_bytes());
        tar.add_file("meta.json", b"{}\n");
        let bytes = tar.finish();
        assert_eq!(bytes.len(), 3072);
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));
        assert_eq!(&bytes[257..262], b"ustar");
        let h1 = sha256_prefix(&bytes);
        let h2 = sha256_prefix(b"different-bundle");
        assert_eq!(h1.len(), 16);
        assert!(h1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(h1, h2);
    }
}
