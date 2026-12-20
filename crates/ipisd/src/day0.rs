// SPDX-License-Identifier: Apache-2.0
//! Signed Day-0 bootstrap seed discovery, bounded reading, and Ed25519 verification (`ipisd`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Hard upper bound on Day-0 seed files and SMBIOS OEM payloads (`64 KiB`).
pub const MAX_DAY0_SEED_BYTES: usize = 65_536;
/// Hard upper bound on trust-anchor keyring JSON size (`64 KiB`).
pub const MAX_DAY0_ANCHORS_BYTES: usize = 65_536;
/// Default read-only EFI System Partition companion seed path.
pub const DEFAULT_EFI_DAY0_SEED_PATH: &str = "/boot/efi/EFI/ibitus/day0-seed.json";
/// Default Linux sysfs DMI entries directory containing SMBIOS Type 11 OEM strings.
pub const DEFAULT_SMBIOS_OEM_DIR: &str = "/sys/firmware/dmi/entries";
/// Default immutable rootfs Ed25519 Day-0 trust-anchor manifest path.
pub const DEFAULT_DAY0_TRUST_ANCHORS_PATH: &str = "/usr/lib/ibitus/certs/day0-signers.json";
/// Default runtime status JSON consumed by `oquenad` (`GetDay0SeedStatus`).
pub const DEFAULT_DAY0_STATUS_PATH: &str = "/run/ibitus/day0-seed-status.json";
/// Default verified bootstrap payload JSON written strictly after signature verification.
pub const DEFAULT_DAY0_BOOTSTRAP_PATH: &str = "/run/ibitus/day0-bootstrap.json";
/// Domain-separation prefix prepended to canonical JSON payload bytes before Ed25519 signing.
pub const DAY0_SIGNING_DOMAIN: &[u8] = b"ibitus-day0-seed-v1\0";
/// Supported signed Day-0 envelope schema version.
pub const DAY0_SCHEMA_VERSION: u32 = 1;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Origin of a discovered Day-0 bootstrap seed (maps to `quatiara.v0.Day0SeedSource`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Day0SeedSource {
    /// No seed discovered or origin unspecified.
    #[default]
    Unspecified,
    /// SMBIOS Type 11 OEM string entry under `/sys/firmware/dmi/entries/11-*`.
    SmbiosOem,
    /// Companion JSON file on the read-only EFI System Partition.
    EfiCompanion,
    /// Verified NoCloud companion seed.
    NocloudVerified,
}

/// Optional Day-0 networking defaults embedded inside a signed bootstrap payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day0NetworkDefaults {
    /// Primary interface name (e.g. `eth0`).
    #[serde(default)]
    pub interface_name: String,
    /// Enable IPv4 DHCP.
    #[serde(default)]
    pub dhcp_v4: bool,
    /// Enable IPv6 SLAAC.
    #[serde(default)]
    pub slaac_v6: bool,
    /// Optional static CIDR addresses.
    #[serde(default)]
    pub cidr_addrs: Vec<String>,
    /// Optional DNS server addresses.
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Optional default gateway address.
    #[serde(default)]
    pub gateway: String,
}

/// Operator identity binding authorized by the signed Day-0 seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day0OperatorBinding {
    /// Operator SPIFFE URI (`spiffe://<trust_domain>/role/operator/<name>`).
    pub spiffe_id: String,
    /// Optional SHA-256 fingerprint pinning the operator certificate.
    #[serde(default)]
    pub cert_sha256: String,
}

/// Canonical Day-0 bootstrap payload covered by the Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day0SeedPayload {
    /// Sovereign node identifier.
    pub node_id: String,
    /// SPIFFE trust domain assigned to the node.
    pub trust_domain: String,
    /// Optional issuance timestamp in Unix milliseconds.
    #[serde(default)]
    pub issued_unix_ms: u64,
    /// Optional expiration timestamp in Unix milliseconds (`0` means non-expiring).
    #[serde(default)]
    pub expires_unix_ms: u64,
    /// Optional bootstrap network defaults.
    #[serde(default)]
    pub network: Option<Day0NetworkDefaults>,
    /// Initial NTS/NTP server endpoints.
    #[serde(default)]
    pub nts_servers: Vec<String>,
    /// Initial operator SPIFFE bindings.
    #[serde(default)]
    pub operator_bindings: Vec<Day0OperatorBinding>,
}

/// Signed Day-0 envelope stored on ESP or SMBIOS OEM strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDay0SeedEnvelope {
    /// Envelope schema version (must equal [`DAY0_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Trusted signer key identifier looked up inside [`Day0TrustAnchors`].
    pub key_id: String,
    /// Standard Base64-encoded 64-byte raw Ed25519 signature over [`canonical_day0_signing_message`].
    pub signature_b64: String,
    /// Structured bootstrap payload.
    pub payload: Day0SeedPayload,
}

/// Trusted Ed25519 Day-0 seed signer keyring (`key_id -> standard Base64 32-byte public key`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day0TrustAnchors {
    /// Map of signer key ID to Base64-encoded raw 32-byte Ed25519 public key.
    pub signers: BTreeMap<String, String>,
}

/// Runtime status snapshot persisted to `/run/ibitus/day0-seed-status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day0SeedStatus {
    /// True when a candidate seed was discovered from EFI or SMBIOS.
    pub seed_present: bool,
    /// True strictly when schema, trust anchor, Ed25519 signature, and expiry checks passed.
    pub signature_verified: bool,
    /// Origin from which the seed was loaded.
    pub source: Day0SeedSource,
    /// Trusted signer key ID when verified (empty otherwise).
    pub signer_key_id: String,
    /// Trust domain from the verified payload (empty otherwise).
    pub trust_domain: String,
    /// Unix epoch timestamp in milliseconds when verification completed.
    pub verified_unix_ms: u64,
    /// Concise human-readable status or rejection reason.
    pub detail: String,
}

/// Errors produced while discovering, parsing, or verifying a Day-0 bootstrap seed.
#[derive(Debug, Error)]
pub enum Day0Error {
    /// I/O error opening, inspecting, or writing a seed, anchor, or status file.
    #[error("day-0 I/O error at {path}: {source}")]
    Io {
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Candidate path was not a regular file (symlink, FIFO, directory, etc.).
    #[error("day-0 path '{0}' is not a regular file")]
    NotRegularFile(PathBuf),
    /// File exceeded bounded byte limit (`max_bytes`).
    #[error("day-0 file '{path}' exceeded maximum size of {max_bytes} bytes")]
    TooLarge {
        /// Oversized path.
        path: PathBuf,
        /// Maximum permitted bytes.
        max_bytes: usize,
    },
    /// JSON, Base64, or SMBIOS structure parsing failed.
    #[error("day-0 parse error: {0}")]
    Parse(String),
    /// Unsupported envelope schema version.
    #[error("unsupported day-0 schema version {0} (expected {DAY0_SCHEMA_VERSION})")]
    UnsupportedSchema(u32),
    /// Mandatory payload fields failed validation.
    #[error("invalid day-0 payload: {0}")]
    InvalidPayload(String),
    /// Signer key ID was not present in the configured trust anchors.
    #[error("unknown day-0 signer key_id '{0}'")]
    UnknownSigner(String),
    /// Ed25519 public key or signature had invalid length or failed cryptographic verification.
    #[error("day-0 signature verification failed: {0}")]
    SignatureInvalid(String),
    /// Signed seed timestamp has expired relative to current wall clock.
    #[error("day-0 seed expired at unix_ms={expires_unix_ms} (now={now_unix_ms})")]
    Expired {
        /// Envelope expiry timestamp.
        expires_unix_ms: u64,
        /// Current clock timestamp.
        now_unix_ms: u64,
    },
}

/// Returns current wall-clock Unix epoch timestamp in milliseconds (`0` on pre-epoch clock).
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Builds the domain-separated canonical byte sequence signed for a [`Day0SeedPayload`].
pub fn canonical_day0_signing_message(payload: &Day0SeedPayload) -> Result<Vec<u8>, Day0Error> {
    let encoded = serde_json::to_vec(payload)
        .map_err(|e| Day0Error::Parse(format!("serialize day-0 payload: {e}")))?;
    let mut msg = Vec::with_capacity(DAY0_SIGNING_DOMAIN.len().saturating_add(encoded.len()));
    msg.extend_from_slice(DAY0_SIGNING_DOMAIN);
    msg.extend_from_slice(&encoded);
    Ok(msg)
}

/// Reads a regular, non-symlink file safely using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// bounded to `max_bytes`.
pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Day0Error> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| Day0Error::Io {
        path: path.to_path_buf(),
        source: io::Error::from(err),
    })?;
    let st = fstat(&fd).map_err(|err| Day0Error::Io {
        path: path.to_path_buf(),
        source: io::Error::from(err),
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Day0Error::NotRegularFile(path.to_path_buf()));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if st.st_size > 0 && u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(Day0Error::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }

    let mut file = File::from(fd);
    let mut buf = Vec::new();
    let limit = max_u64.saturating_add(1);
    io::Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| Day0Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > max_bytes {
        return Err(Day0Error::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(buf)
}

/// Atomically writes `bytes` to `path` via an exclusive sibling temp file and `rename`,
/// enforcing explicit POSIX file permissions (`mode`).
pub(crate) fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic write path missing parent",
        )
    })?;
    fs::create_dir_all(parent)?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc_o_nofollow_cloexec())
        .mode(mode)
        .open(&tmp_path)?;
    if let Err(err) = tmp
        .write_all(bytes)
        .and_then(|()| tmp.sync_all())
        .and_then(|()| fs::set_permissions(&tmp_path, Permissions::from_mode(mode)))
        .and_then(|()| fs::rename(&tmp_path, path))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn libc_o_nofollow_cloexec() -> i32 {
    // rustix exposes typed OFlags constants; translate via safe bitflags without pulling libc.
    OFlags::NOFOLLOW.union(OFlags::CLOEXEC).bits().cast_signed()
}

/// Parses SMBIOS Type 11 (OEM Strings) raw bytes exposed at `/sys/firmware/dmi/entries/11-*/raw`.
#[must_use]
pub fn parse_smbios_type11_strings(raw: &[u8]) -> Vec<String> {
    if raw.len() < 5 || raw[0] != 11 {
        return Vec::new();
    }
    let formatted_len = usize::from(raw[1]);
    if formatted_len < 5 || formatted_len >= raw.len() {
        return Vec::new();
    }
    let declared_count = usize::from(raw[4]);
    if declared_count == 0 {
        return Vec::new();
    }
    let Some(tail) = raw.get(formatted_len..) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in tail.split(|&b| b == 0) {
        if chunk.is_empty() || out.len() >= declared_count {
            break;
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

/// Extracts a Day-0 seed JSON byte buffer from SMBIOS Type 11 strings accepting:
/// `ibitus-day0=<json>`, `ibitus-day0-b64=<std-base64>`, or a raw JSON object (`{...}`).
pub fn extract_smbios_day0_json(strings: &[String]) -> Result<Option<Vec<u8>>, Day0Error> {
    for entry in strings {
        let trimmed = entry.trim();
        let candidate = if let Some(raw_json) = trimmed.strip_prefix("ibitus-day0=") {
            raw_json.as_bytes().to_vec()
        } else if let Some(b64) = trimmed.strip_prefix("ibitus-day0-b64=") {
            if b64.len() > MAX_DAY0_SEED_BYTES.saturating_mul(2) {
                return Err(Day0Error::Parse(
                    "SMBIOS ibitus-day0-b64 value exceeds bounded length".to_owned(),
                ));
            }
            STANDARD
                .decode(b64.trim())
                .map_err(|e| Day0Error::Parse(format!("invalid ibitus-day0-b64: {e}")))?
        } else if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed.as_bytes().to_vec()
        } else {
            continue;
        };

        if candidate.is_empty() {
            return Err(Day0Error::Parse("SMBIOS Day-0 payload is empty".to_owned()));
        }
        if candidate.len() > MAX_DAY0_SEED_BYTES {
            return Err(Day0Error::Parse(format!(
                "SMBIOS Day-0 payload exceeds {MAX_DAY0_SEED_BYTES} bytes"
            )));
        }
        return Ok(Some(candidate));
    }
    Ok(None)
}

/// Validates schema version, payload fields, Ed25519 trust-anchor signature, and expiry.
pub fn verify_signed_day0_seed(
    raw_json: &[u8],
    anchors: &Day0TrustAnchors,
    current_unix_ms: u64,
) -> Result<SignedDay0SeedEnvelope, Day0Error> {
    if raw_json.is_empty() {
        return Err(Day0Error::Parse("day-0 seed JSON is empty".to_owned()));
    }
    if raw_json.len() > MAX_DAY0_SEED_BYTES {
        return Err(Day0Error::Parse(format!(
            "day-0 seed JSON exceeds {MAX_DAY0_SEED_BYTES} bytes"
        )));
    }
    let env: SignedDay0SeedEnvelope = serde_json::from_slice(raw_json)
        .map_err(|e| Day0Error::Parse(format!("invalid signed day-0 envelope JSON: {e}")))?;

    if env.schema_version != DAY0_SCHEMA_VERSION {
        return Err(Day0Error::UnsupportedSchema(env.schema_version));
    }
    if env.key_id.trim().is_empty() || env.key_id.len() > 128 {
        return Err(Day0Error::InvalidPayload(
            "key_id must be 1..=128 non-empty characters".to_owned(),
        ));
    }
    validate_payload_fields(&env.payload)?;

    let pubkey_b64 = anchors
        .signers
        .get(&env.key_id)
        .ok_or_else(|| Day0Error::UnknownSigner(env.key_id.clone()))?;
    let pubkey_bytes = Zeroizing::new(
        STANDARD
            .decode(pubkey_b64.trim())
            .map_err(|e| Day0Error::SignatureInvalid(format!("invalid anchor public key: {e}")))?,
    );
    if pubkey_bytes.len() != 32 {
        return Err(Day0Error::SignatureInvalid(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            pubkey_bytes.len()
        )));
    }

    let sig_bytes = STANDARD
        .decode(env.signature_b64.trim())
        .map_err(|e| Day0Error::SignatureInvalid(format!("invalid signature base64: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(Day0Error::SignatureInvalid(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            sig_bytes.len()
        )));
    }

    let msg = canonical_day0_signing_message(&env.payload)?;
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey_bytes.as_slice());
    verifier
        .verify(&msg, &sig_bytes)
        .map_err(|_| Day0Error::SignatureInvalid("Ed25519 verification rejected".to_owned()))?;

    if env.payload.expires_unix_ms > 0
        && current_unix_ms > 0
        && current_unix_ms > env.payload.expires_unix_ms
    {
        return Err(Day0Error::Expired {
            expires_unix_ms: env.payload.expires_unix_ms,
            now_unix_ms: current_unix_ms,
        });
    }

    Ok(env)
}

fn validate_payload_fields(payload: &Day0SeedPayload) -> Result<(), Day0Error> {
    if payload.node_id.trim().is_empty() || payload.node_id.len() > 128 {
        return Err(Day0Error::InvalidPayload(
            "node_id must be 1..=128 characters".to_owned(),
        ));
    }
    if payload.trust_domain.trim().is_empty() || payload.trust_domain.len() > 253 {
        return Err(Day0Error::InvalidPayload(
            "trust_domain must be 1..=253 characters".to_owned(),
        ));
    }
    if payload
        .trust_domain
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b == b'/')
    {
        return Err(Day0Error::InvalidPayload(
            "trust_domain must not contain whitespace or '/'".to_owned(),
        ));
    }
    if payload.nts_servers.len() > 16 || payload.operator_bindings.len() > 32 {
        return Err(Day0Error::InvalidPayload(
            "too many nts_servers or operator_bindings".to_owned(),
        ));
    }
    for binding in &payload.operator_bindings {
        if !binding
            .spiffe_id
            .starts_with(&format!("spiffe://{}/", payload.trust_domain))
        {
            return Err(Day0Error::InvalidPayload(format!(
                "operator_binding '{}' outside trust_domain '{}'",
                binding.spiffe_id, payload.trust_domain
            )));
        }
    }
    Ok(())
}

fn read_trust_anchors(path: &Path) -> Result<Day0TrustAnchors, Day0Error> {
    let raw = read_bounded_regular_file(path, MAX_DAY0_ANCHORS_BYTES)?;
    serde_json::from_slice(&raw)
        .map_err(|e| Day0Error::Parse(format!("invalid trust anchors JSON: {e}")))
}

fn discover_smbios_candidate(smbios_dir: &Path) -> Result<Option<Vec<u8>>, Day0Error> {
    let entries = match fs::read_dir(smbios_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Day0Error::Io {
                path: smbios_dir.to_path_buf(),
                source,
            });
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            s.starts_with("11-").then(|| e.path().join("raw"))
        })
        .collect();
    paths.sort();

    for raw_path in paths {
        if !raw_path.exists() {
            continue;
        }
        let raw = read_bounded_regular_file(&raw_path, MAX_DAY0_SEED_BYTES)?;
        let strings = parse_smbios_type11_strings(&raw);
        if let Some(json) = extract_smbios_day0_json(&strings)? {
            return Ok(Some(json));
        }
    }
    Ok(None)
}

/// Discovers a Day-0 seed (EFI companion path first, then SMBIOS Type 11 OEM strings),
/// verifies its Ed25519 signature against `anchors_path`, persists runtime status atomically
/// (`0o644`), and writes `bootstrap_path` (`0o640`) strictly on verification success.
pub fn discover_and_verify_day0_seed(
    efi_seed_path: &Path,
    smbios_dir: &Path,
    anchors_path: &Path,
    status_path: &Path,
    bootstrap_path: &Path,
    current_unix_ms: u64,
) -> Day0SeedStatus {
    let candidate = match fs::symlink_metadata(efi_seed_path) {
        Ok(_) => match read_bounded_regular_file(efi_seed_path, MAX_DAY0_SEED_BYTES) {
            Ok(bytes) => Some((Day0SeedSource::EfiCompanion, Ok(bytes))),
            Err(err) => Some((Day0SeedSource::EfiCompanion, Err(err))),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match discover_smbios_candidate(smbios_dir) {
                Ok(Some(bytes)) => Some((Day0SeedSource::SmbiosOem, Ok(bytes))),
                Ok(None) => None,
                Err(err) => Some((Day0SeedSource::SmbiosOem, Err(err))),
            }
        }
        Err(source) => Some((
            Day0SeedSource::EfiCompanion,
            Err(Day0Error::Io {
                path: efi_seed_path.to_path_buf(),
                source,
            }),
        )),
    };

    let status = match candidate {
        None => {
            let _ = fs::remove_file(bootstrap_path);
            Day0SeedStatus {
                seed_present: false,
                signature_verified: false,
                source: Day0SeedSource::Unspecified,
                signer_key_id: String::new(),
                trust_domain: String::new(),
                verified_unix_ms: 0,
                detail: "no day-0 seed present".to_owned(),
            }
        }
        Some((source, Err(err))) => {
            let _ = fs::remove_file(bootstrap_path);
            Day0SeedStatus {
                seed_present: true,
                signature_verified: false,
                source,
                signer_key_id: String::new(),
                trust_domain: String::new(),
                verified_unix_ms: 0,
                detail: err.to_string(),
            }
        }
        Some((source, Ok(raw_json))) => {
            let outcome = read_trust_anchors(anchors_path)
                .and_then(|anchors| verify_signed_day0_seed(&raw_json, &anchors, current_unix_ms));
            match outcome {
                Ok(env) => {
                    if let Ok(bootstrap_json) = serde_json::to_vec(&env.payload) {
                        let _ = write_atomic_file(bootstrap_path, &bootstrap_json, 0o640);
                    }
                    Day0SeedStatus {
                        seed_present: true,
                        signature_verified: true,
                        source,
                        signer_key_id: env.key_id,
                        trust_domain: env.payload.trust_domain,
                        verified_unix_ms: current_unix_ms,
                        detail: "verified".to_owned(),
                    }
                }
                Err(err) => {
                    let _ = fs::remove_file(bootstrap_path);
                    Day0SeedStatus {
                        seed_present: true,
                        signature_verified: false,
                        source,
                        signer_key_id: String::new(),
                        trust_domain: String::new(),
                        verified_unix_ms: 0,
                        detail: err.to_string(),
                    }
                }
            }
        }
    };

    if let Ok(status_json) = serde_json::to_vec(&status) {
        let _ = write_atomic_file(status_path, &status_json, 0o644);
    }
    status
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use tempfile::tempdir;

    use super::*;

    fn test_signer(key_id: &str) -> (Ed25519KeyPair, Day0TrustAnchors) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut signers = BTreeMap::new();
        signers.insert(key_id.to_owned(), STANDARD.encode(kp.public_key().as_ref()));
        (kp, Day0TrustAnchors { signers })
    }

    fn sign_envelope(
        key_id: &str,
        kp: &Ed25519KeyPair,
        payload: Day0SeedPayload,
    ) -> SignedDay0SeedEnvelope {
        let msg = canonical_day0_signing_message(&payload).unwrap();
        let sig = kp.sign(&msg);
        SignedDay0SeedEnvelope {
            schema_version: DAY0_SCHEMA_VERSION,
            key_id: key_id.to_owned(),
            signature_b64: STANDARD.encode(sig.as_ref()),
            payload,
        }
    }

    fn sample_payload(expires_unix_ms: u64) -> Day0SeedPayload {
        Day0SeedPayload {
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            issued_unix_ms: 1_750_000_000_000,
            expires_unix_ms,
            network: Some(Day0NetworkDefaults {
                interface_name: "eth0".to_owned(),
                dhcp_v4: true,
                slaac_v6: false,
                cidr_addrs: vec![],
                dns_servers: vec!["1.1.1.1".to_owned()],
                gateway: String::new(),
            }),
            nts_servers: vec!["time.cloudflare.com".to_owned()],
            operator_bindings: vec![Day0OperatorBinding {
                spiffe_id: "spiffe://ibitus.internal/role/operator/alice".to_owned(),
                cert_sha256: "aa".repeat(32),
            }],
        }
    }

    #[test]
    fn verifies_signed_efi_seed_and_rejects_tamper_unknown_signer_and_expiry() {
        let dir = tempdir().unwrap();
        let (kp, anchors) = test_signer("root-2026");
        let anchors_path = dir.path().join("day0-signers.json");
        fs::write(&anchors_path, serde_json::to_vec(&anchors).unwrap()).unwrap();

        let env = sign_envelope("root-2026", &kp, sample_payload(1_800_000_000_000));
        let efi_path = dir.path().join("day0-seed.json");
        let smbios_dir = dir.path().join("dmi");
        let status_path = dir.path().join("run/day0-seed-status.json");
        let bootstrap_path = dir.path().join("run/day0-bootstrap.json");
        fs::write(&efi_path, serde_json::to_vec(&env).unwrap()).unwrap();

        let st = discover_and_verify_day0_seed(
            &efi_path,
            &smbios_dir,
            &anchors_path,
            &status_path,
            &bootstrap_path,
            1_750_000_001_000,
        );
        assert!(st.seed_present);
        assert!(st.signature_verified);
        assert_eq!(st.source, Day0SeedSource::EfiCompanion);
        assert_eq!(st.signer_key_id, "root-2026");
        assert_eq!(st.trust_domain, "ibitus.internal");
        assert!(bootstrap_path.exists());
        assert_eq!(
            fs::metadata(&bootstrap_path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            fs::metadata(&status_path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Tamper payload after signing -> verification fails and removes bootstrap file.
        let mut tampered = env.clone();
        tampered.payload.node_id = "evil-node".to_owned();
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(matches!(
            verify_signed_day0_seed(&tampered_bytes, &anchors, 1_750_000_001_000),
            Err(Day0Error::SignatureInvalid(_))
        ));
        fs::write(&efi_path, &tampered_bytes).unwrap();
        let bad_st = discover_and_verify_day0_seed(
            &efi_path,
            &smbios_dir,
            &anchors_path,
            &status_path,
            &bootstrap_path,
            1_750_000_001_000,
        );
        assert!(bad_st.seed_present);
        assert!(!bad_st.signature_verified);
        assert!(!bootstrap_path.exists());

        // Unknown signer, wrong schema, expired seed.
        let (other_kp, _) = test_signer("other-key");
        let unknown_env = sign_envelope("unknown-key", &other_kp, sample_payload(0));
        assert!(matches!(
            verify_signed_day0_seed(
                &serde_json::to_vec(&unknown_env).unwrap(),
                &anchors,
                1_750_000_001_000
            ),
            Err(Day0Error::UnknownSigner(_))
        ));

        let mut wrong_schema = env.clone();
        wrong_schema.schema_version = 2;
        assert!(matches!(
            verify_signed_day0_seed(
                &serde_json::to_vec(&wrong_schema).unwrap(),
                &anchors,
                1_750_000_001_000
            ),
            Err(Day0Error::UnsupportedSchema(2))
        ));

        assert!(matches!(
            verify_signed_day0_seed(
                &serde_json::to_vec(&env).unwrap(),
                &anchors,
                1_900_000_000_000
            ),
            Err(Day0Error::Expired { .. })
        ));
    }

    #[test]
    fn parses_smbios_type11_and_discovers_b64_and_json_variants() {
        let dir = tempdir().unwrap();
        let (kp, anchors) = test_signer("oem-1");
        let anchors_path = dir.path().join("anchors.json");
        fs::write(&anchors_path, serde_json::to_vec(&anchors).unwrap()).unwrap();

        let env = sign_envelope("oem-1", &kp, sample_payload(0));
        let env_json = serde_json::to_vec(&env).unwrap();
        let b64_line = format!("ibitus-day0-b64={}", STANDARD.encode(&env_json));
        let mut raw_smbios = vec![11u8, 5u8, 1u8, 0u8, 2u8];
        raw_smbios.extend_from_slice(b"vendor=qemu\0");
        raw_smbios.extend_from_slice(b64_line.as_bytes());
        raw_smbios.extend_from_slice(b"\0\0");

        let parsed = parse_smbios_type11_strings(&raw_smbios);
        assert_eq!(parsed.len(), 2);
        assert_eq!(extract_smbios_day0_json(&parsed).unwrap(), Some(env_json));

        let dmi_entry = dir.path().join("dmi/11-0");
        fs::create_dir_all(&dmi_entry).unwrap();
        fs::write(dmi_entry.join("raw"), &raw_smbios).unwrap();

        let status_path = dir.path().join("status.json");
        let bootstrap_path = dir.path().join("bootstrap.json");
        let st = discover_and_verify_day0_seed(
            &dir.path().join("missing-efi.json"),
            &dir.path().join("dmi"),
            &anchors_path,
            &status_path,
            &bootstrap_path,
            1_750_000_001_000,
        );
        assert!(st.seed_present);
        assert!(st.signature_verified);
        assert_eq!(st.source, Day0SeedSource::SmbiosOem);

        // Also cover ibitus-day0= and raw {...} extraction.
        let kv = extract_smbios_day0_json(&["ibitus-day0={\"a\":1}".to_owned()]).unwrap();
        assert_eq!(kv, Some(b"{\"a\":1}".to_vec()));
        let direct = extract_smbios_day0_json(&["{\"b\":2}".to_owned()]).unwrap();
        assert_eq!(direct, Some(b"{\"b\":2}".to_vec()));
        assert_eq!(parse_smbios_type11_strings(&[1, 5, 0, 0, 0]).len(), 0);
    }

    #[test]
    fn rejects_symlink_oversized_absent_and_foreign_operator_binding() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.json");
        fs::write(&target, b"{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_bounded_regular_file(&link, MAX_DAY0_SEED_BYTES).is_err());

        let big = dir.path().join("big.json");
        fs::write(&big, vec![b'a'; MAX_DAY0_SEED_BYTES + 1]).unwrap();
        assert!(matches!(
            read_bounded_regular_file(&big, MAX_DAY0_SEED_BYTES),
            Err(Day0Error::TooLarge { .. })
        ));

        let status_path = dir.path().join("status.json");
        let bootstrap_path = dir.path().join("bootstrap.json");
        let absent = discover_and_verify_day0_seed(
            &dir.path().join("none.json"),
            &dir.path().join("no-dmi"),
            &dir.path().join("no-anchors.json"),
            &status_path,
            &bootstrap_path,
            100,
        );
        assert!(!absent.seed_present);
        assert!(!absent.signature_verified);

        let (kp, anchors) = test_signer("k1");
        let mut bad_payload = sample_payload(0);
        bad_payload.operator_bindings[0].spiffe_id =
            "spiffe://evil.example/role/operator/bob".to_owned();
        let env = sign_envelope("k1", &kp, bad_payload);
        assert!(matches!(
            verify_signed_day0_seed(&serde_json::to_vec(&env).unwrap(), &anchors, 100),
            Err(Day0Error::InvalidPayload(_))
        ));
    }
}
