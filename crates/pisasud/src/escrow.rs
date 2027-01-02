// SPDX-License-Identifier: Apache-2.0
//! ECIES-P256 + HKDF-SHA256 + AES-256-GCM wrapping and LUKS2 keyslot enrollment for recovery escrow (`pisasud`).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{
    ECDH_P256, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, agree, agree_ephemeral,
};
use aws_lc_rs::digest;
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::{FdFlags, fcntl_setfd};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::state::StateError;

/// Magic header identifying an IbitusOS ECIES-P256 recovery key escrow envelope.
pub const ESCROW_ENVELOPE_MAGIC: &[u8; 7] = b"IBESC1\0";
/// Hard upper bound on wrapping public/private key PEM inputs (`16 KiB`).
pub const MAX_WRAPPING_PEM_BYTES: usize = 16_384;
/// Hard upper bound on serialized `IBESC1\0` escrow envelopes (`64 KiB`).
pub const MAX_ESCROW_ENVELOPE_BYTES: usize = 65_536;
/// Domain-separation prefix passed to HKDF-SHA256 expansion.
pub const ESCROW_HKDF_INFO_PREFIX: &[u8] = b"ibitus-luks-recovery-escrow-v1\0";
const DEFAULT_CRYPTSETUP_BIN: &str = "/usr/sbin/cryptsetup";
const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
/// Exact ASN.1 DER prefix for an uncompressed EC P-256 SubjectPublicKeyInfo (total 91 bytes).
const P256_SPKI_DER_PREFIX: &[u8; 26] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ESCROW_HEADER_LEN: usize = 7 + 65 + 32 + 12;
const AES_GCM_TAG_LEN: usize = 16;

/// Errors raised while parsing PEM wrapping keys or sealing/opening escrow envelopes.
#[derive(Debug, Error)]
pub enum EscrowError {
    /// Invalid, empty, oversized, or non-P-256 PEM wrapping key.
    #[error("invalid wrapping key PEM: {0}")]
    InvalidPem(String),
    /// Malformed, truncated, or oversized escrow envelope.
    #[error("invalid escrow envelope: {0}")]
    InvalidEnvelope(String),
    /// Cryptographic agreement, KDF, or AEAD failure.
    #[error("escrow crypto error: {0}")]
    Crypto(String),
}

/// Output produced by [`wrap_recovery_key_for_escrow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedEscrowBlob {
    /// Binary `IBESC1\0` ECIES-P256 + AES-256-GCM envelope.
    pub wrapped_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 fingerprint identifying the recovery key without exposing it.
    pub key_fingerprint_sha256: String,
}

/// Trait enrolling generated recovery key material into LUKS2 keyslot `keyslot`.
pub trait RecoveryKeyEnroller: Send + Sync {
    /// Enrolls `recovery_key` into LUKS2 `keyslot` and returns the enrolled slot index.
    fn enroll_recovery_key(&self, recovery_key: &[u8], keyslot: u32) -> Result<u32, StateError>;
}

/// Production LUKS2 keyslot enroller backed by `cryptsetup luksAddKey` via piped `stdin`.
#[derive(Debug, Clone)]
pub struct LinuxLuksKeyslotEnroller {
    luks_device: Option<PathBuf>,
    existing_keyfile: Option<PathBuf>,
    cryptsetup_bin: PathBuf,
    timeout: Duration,
}

impl LinuxLuksKeyslotEnroller {
    /// Returns a fail-closed enroller used when `--luks-device` or `--luks-unlock-keyfile` is unset.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            luks_device: None,
            existing_keyfile: None,
            cryptsetup_bin: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
            timeout: Duration::from_secs(30),
        }
    }

    /// Configures a LUKS2 keyslot enroller targeting `luks_device` unlocked by `existing_keyfile`.
    #[must_use]
    pub fn new(luks_device: PathBuf, existing_keyfile: PathBuf) -> Self {
        Self {
            luks_device: Some(luks_device),
            existing_keyfile: Some(existing_keyfile),
            cryptsetup_bin: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
            timeout: Duration::from_secs(30),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_cryptsetup_bin(mut self, bin: PathBuf) -> Self {
        self.cryptsetup_bin = bin;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl RecoveryKeyEnroller for LinuxLuksKeyslotEnroller {
    fn enroll_recovery_key(&self, recovery_key: &[u8], keyslot: u32) -> Result<u32, StateError> {
        let (Some(luks_dev), Some(keyfile)) = (&self.luks_device, &self.existing_keyfile) else {
            return Err(StateError::PreconditionFailed(
                "LUKS2 recovery key enrollment unavailable (--luks-device / --luks-unlock-keyfile not configured)"
                    .to_owned(),
            ));
        };
        if recovery_key.is_empty() {
            return Err(StateError::PreconditionFailed(
                "recovery key material must not be empty".to_owned(),
            ));
        }

        let dev_fd = open(
            luks_dev,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            StateError::PreconditionFailed(format!(
                "open LUKS2 device '{}': {}",
                luks_dev.display(),
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        let dev_st = fstat(&dev_fd).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        let dev_ft = FileType::from_raw_mode(dev_st.st_mode);
        if dev_ft != FileType::RegularFile && dev_ft != FileType::BlockDevice {
            return Err(StateError::PreconditionFailed(format!(
                "LUKS2 target '{}' is neither regular file nor block device",
                luks_dev.display()
            )));
        }
        let dev_file = std::fs::File::from(dev_fd);
        let mut magic = [0u8; 6];
        dev_file.read_exact_at(&mut magic, 0).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                StateError::PreconditionFailed(format!(
                    "target '{}' is too small for LUKS2 magic header",
                    luks_dev.display()
                ))
            } else {
                StateError::Io(e.to_string())
            }
        })?;
        if magic != *LUKS2_MAGIC {
            return Err(StateError::PreconditionFailed(format!(
                "target '{}' does not start with LUKS2 magic header",
                luks_dev.display()
            )));
        }

        let kf_fd = open(
            keyfile,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            StateError::PreconditionFailed(format!(
                "open LUKS2 unlock keyfile '{}': {}",
                keyfile.display(),
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        let kf_st = fstat(&kf_fd).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        if FileType::from_raw_mode(kf_st.st_mode) != FileType::RegularFile {
            return Err(StateError::PreconditionFailed(format!(
                "LUKS2 unlock keyfile '{}' must be a regular file",
                keyfile.display()
            )));
        }

        // Serialize FD_CLOEXEC clearing across all pisasud subprocess spawns so sibling
        // helpers never inherit the LUKS2 device or unlock keyfile descriptors.
        let _spawn_guard = crate::SUBPROCESS_SPAWN_GUARD
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fcntl_setfd(&dev_file, FdFlags::empty()).map_err(|e| {
            StateError::Io(format!(
                "clear CLOEXEC on LUKS2 device fd: {}",
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        fcntl_setfd(&kf_fd, FdFlags::empty()).map_err(|e| {
            let _ = fcntl_setfd(&dev_file, FdFlags::CLOEXEC);
            StateError::Io(format!(
                "clear CLOEXEC on keyfile fd: {}",
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        let dev_proc = format!("/proc/self/fd/{}", dev_file.as_raw_fd());
        let kf_proc = format!("/proc/self/fd/{}", kf_fd.as_raw_fd());

        let slot_str = keyslot.to_string();
        let mut cmd = Command::new(&self.cryptsetup_bin);
        cmd.args([
            "luksAddKey",
            "--batch-mode",
            "--key-slot",
            &slot_str,
            "--pbkdf",
            "pbkdf2",
            "--hash",
            "sha256",
            "--key-file",
            &kf_proc,
            "--",
            &dev_proc,
            "-",
        ])
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        #[cfg(coverage)]
        if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile_file);
        }
        let spawn_res = cmd.spawn();
        drop(kf_fd);
        drop(dev_file);
        drop(_spawn_guard);
        let mut child =
            spawn_res.map_err(|e| StateError::Io(format!("spawn cryptsetup luksAddKey: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(recovery_key) {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(StateError::Io(format!("write cryptsetup stdin: {err}")));
            }
            drop(stdin);
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(StateError::Io(
                "cryptsetup stdin pipe unavailable".to_owned(),
            ));
        }

        let stderr_handle = child.stderr.take().map(|err_pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err_pipe.take(16 * 1024).read_to_end(&mut buf);
                buf
            })
        });
        let deadline = std::time::Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(StateError::Io("cryptsetup luksAddKey timed out".to_owned()));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(StateError::Io(format!("wait cryptsetup luksAddKey: {err}")));
                }
            }
        };
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if !status.success() {
            return Err(StateError::PreconditionFailed(format!(
                "cryptsetup luksAddKey exited {}: {}",
                status,
                String::from_utf8_lossy(&stderr_bytes).trim()
            )));
        }
        Ok(keyslot)
    }
}

/// Parses a PEM-encoded EC P-256 `SubjectPublicKeyInfo` (`BEGIN PUBLIC KEY`) returning the
/// 65-byte uncompressed SEC1 point (`0x04 || X || Y`).
pub fn parse_p256_spki_pem(pem: &[u8]) -> Result<Vec<u8>, EscrowError> {
    let der = decode_pem_block(pem, "PUBLIC KEY")?;
    if der.len() != P256_SPKI_DER_PREFIX.len() + 65 {
        return Err(EscrowError::InvalidPem(format!(
            "expected 91-byte P-256 SPKI DER, got {} bytes",
            der.len()
        )));
    }
    if der.get(..P256_SPKI_DER_PREFIX.len()) != Some(P256_SPKI_DER_PREFIX.as_slice()) {
        return Err(EscrowError::InvalidPem(
            "public key is not an EC P-256 (prime256v1) SubjectPublicKeyInfo".to_owned(),
        ));
    }
    let point = der
        .get(P256_SPKI_DER_PREFIX.len()..)
        .ok_or_else(|| EscrowError::InvalidPem("missing EC point bytes".to_owned()))?;
    if point.first() != Some(&0x04) {
        return Err(EscrowError::InvalidPem(
            "EC P-256 public key must be uncompressed (0x04 prefix)".to_owned(),
        ));
    }
    Ok(point.to_vec())
}

/// Parses a PEM-encoded EC P-256 private key (`PRIVATE KEY` PKCS#8 or `EC PRIVATE KEY` SEC1).
pub fn parse_p256_private_pem(pem: &[u8]) -> Result<Zeroizing<Vec<u8>>, EscrowError> {
    if let Ok(der) = decode_pem_block(pem, "PRIVATE KEY") {
        return Ok(der);
    }
    decode_pem_block(pem, "EC PRIVATE KEY")
}

/// Wraps `recovery_material` to a recipient EC P-256 `SubjectPublicKeyInfo` PEM using
/// ephemeral ECDH-P256 + HKDF-SHA256 + AES-256-GCM.
pub fn wrap_recovery_key_for_escrow(
    recovery_material: &[u8],
    wrapping_public_key_pem: &[u8],
) -> Result<WrappedEscrowBlob, EscrowError> {
    if recovery_material.is_empty() || recovery_material.len() > MAX_ESCROW_ENVELOPE_BYTES {
        return Err(EscrowError::InvalidEnvelope(
            "recovery material length outside allowed bounds".to_owned(),
        ));
    }
    let recipient_point = parse_p256_spki_pem(wrapping_public_key_pem)?;
    let rng = SystemRandom::new();
    let ephem_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| EscrowError::Crypto("ephemeral P-256 keygen failed".to_owned()))?;
    let ephem_pub = ephem_priv
        .compute_public_key()
        .map_err(|_| EscrowError::Crypto("ephemeral P-256 pubkey compute failed".to_owned()))?;
    let hkdf_label_salt = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .map_err(|_| EscrowError::Crypto("HKDF salt RNG failed".to_owned()))?
        .expose();
    let gcm_tag_iv = aws_lc_rs::rand::generate::<[u8; 12]>(&rng)
        .map_err(|_| EscrowError::Crypto("AES-GCM IV RNG failed".to_owned()))?
        .expose();

    let mut header = Vec::with_capacity(ESCROW_HEADER_LEN);
    header.extend_from_slice(ESCROW_ENVELOPE_MAGIC);
    header.extend_from_slice(ephem_pub.as_ref());
    header.extend_from_slice(&hkdf_label_salt);
    header.extend_from_slice(&gcm_tag_iv);

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, recipient_point.as_slice());
    let ciphertext = agree_ephemeral(
        ephem_priv,
        peer_pub,
        EscrowError::Crypto("ECDH-P256 agreement failed".to_owned()),
        |shared_secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &hkdf_label_salt).extract(shared_secret);
            let info = [
                ESCROW_HKDF_INFO_PREFIX,
                ephem_pub.as_ref(),
                recipient_point.as_slice(),
            ];
            let okm = prk
                .expand(&info, &AES_256_GCM)
                .map_err(|_| EscrowError::Crypto("HKDF-SHA256 expand failed".to_owned()))?;
            let sealing = LessSafeKey::new(UnboundKey::from(okm));
            let mut in_out = Zeroizing::new(recovery_material.to_vec());
            let tag = sealing
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(gcm_tag_iv),
                    Aad::from(header.as_slice()),
                    in_out.as_mut_slice(),
                )
                .map_err(|_| EscrowError::Crypto("AES-256-GCM seal failed".to_owned()))?;
            let mut sealed = Vec::with_capacity(in_out.len().saturating_add(AES_GCM_TAG_LEN));
            sealed.extend_from_slice(in_out.as_slice());
            sealed.extend_from_slice(tag.as_ref());
            Ok(sealed)
        },
    )?;

    let mut wrapped_bytes = Vec::with_capacity(header.len().saturating_add(ciphertext.len()));
    wrapped_bytes.extend_from_slice(&header);
    wrapped_bytes.extend_from_slice(&ciphertext);

    let fp = digest::digest(&digest::SHA256, recovery_material);
    Ok(WrappedEscrowBlob {
        wrapped_bytes,
        key_fingerprint_sha256: encode_hex_lower(fp.as_ref()),
    })
}

/// Unwraps an `IBESC1\0` escrow envelope using the recipient's EC P-256 private key PEM.
pub fn unwrap_recovery_key_from_escrow(
    wrapped_bytes: &[u8],
    private_key_pem: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EscrowError> {
    if wrapped_bytes.len() > MAX_ESCROW_ENVELOPE_BYTES {
        return Err(EscrowError::InvalidEnvelope(format!(
            "escrow envelope exceeds {MAX_ESCROW_ENVELOPE_BYTES} byte limit"
        )));
    }
    if wrapped_bytes.len() < ESCROW_HEADER_LEN + AES_GCM_TAG_LEN + 1 {
        return Err(EscrowError::InvalidEnvelope(
            "escrow envelope truncated".to_owned(),
        ));
    }
    if wrapped_bytes.get(..7) != Some(ESCROW_ENVELOPE_MAGIC.as_slice()) {
        return Err(EscrowError::InvalidEnvelope(
            "invalid escrow envelope magic".to_owned(),
        ));
    }
    let header = wrapped_bytes
        .get(..ESCROW_HEADER_LEN)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing header".to_owned()))?;
    let ephem_pub = wrapped_bytes
        .get(7..72)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing ephemeral point".to_owned()))?;
    if ephem_pub.first() != Some(&0x04) {
        return Err(EscrowError::InvalidEnvelope(
            "ephemeral point must be uncompressed".to_owned(),
        ));
    }
    let hkdf_label_salt = wrapped_bytes
        .get(72..104)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing salt".to_owned()))?;
    let iv_slice = wrapped_bytes
        .get(104..116)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing GCM IV".to_owned()))?;
    let iv_arr: [u8; 12] = iv_slice
        .try_into()
        .map_err(|_| EscrowError::InvalidEnvelope("invalid GCM IV length".to_owned()))?;
    let ct_slice = wrapped_bytes
        .get(ESCROW_HEADER_LEN..)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing ciphertext".to_owned()))?;

    let priv_der = parse_p256_private_pem(private_key_pem)?;
    let recipient_priv = PrivateKey::from_private_key_der(&ECDH_P256, priv_der.as_slice())
        .map_err(|_| EscrowError::InvalidPem("rejected EC P-256 private key DER".to_owned()))?;
    let recipient_pub = recipient_priv
        .compute_public_key()
        .map_err(|_| EscrowError::Crypto("recipient pubkey compute failed".to_owned()))?;

    agree(
        &recipient_priv,
        UnparsedPublicKey::new(&ECDH_P256, ephem_pub),
        EscrowError::Crypto("ECDH-P256 static agreement failed".to_owned()),
        |shared_secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, hkdf_label_salt).extract(shared_secret);
            let info = [ESCROW_HKDF_INFO_PREFIX, ephem_pub, recipient_pub.as_ref()];
            let okm = prk
                .expand(&info, &AES_256_GCM)
                .map_err(|_| EscrowError::Crypto("HKDF-SHA256 expand failed".to_owned()))?;
            let opening = LessSafeKey::new(UnboundKey::from(okm));
            let mut in_out = Zeroizing::new(ct_slice.to_vec());
            let plaintext = opening
                .open_in_place(
                    Nonce::assume_unique_for_key(iv_arr),
                    Aad::from(header),
                    &mut in_out,
                )
                .map_err(|_| {
                    EscrowError::Crypto(
                        "AES-256-GCM authentication or decryption failed".to_owned(),
                    )
                })?;
            Ok(Zeroizing::new(plaintext.to_vec()))
        },
    )
}

fn decode_pem_block(pem: &[u8], label: &str) -> Result<Zeroizing<Vec<u8>>, EscrowError> {
    if pem.is_empty() || pem.len() > MAX_WRAPPING_PEM_BYTES {
        return Err(EscrowError::InvalidPem(format!(
            "PEM length must be 1..={MAX_WRAPPING_PEM_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(pem)
        .map_err(|_| EscrowError::InvalidPem("PEM input is not valid UTF-8".to_owned()))?;
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut in_block = false;
    let mut finished = false;
    let mut body = Zeroizing::new(String::new());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_block {
            if trimmed == begin_marker {
                if finished {
                    return Err(EscrowError::InvalidPem(
                        "multiple PEM blocks are not permitted".to_owned(),
                    ));
                }
                in_block = true;
            } else {
                return Err(EscrowError::InvalidPem(format!(
                    "expected '{begin_marker}'"
                )));
            }
        } else if trimmed == end_marker {
            in_block = false;
            finished = true;
        } else {
            body.push_str(trimmed);
        }
    }
    if in_block || !finished || body.is_empty() {
        return Err(EscrowError::InvalidPem(format!(
            "incomplete or empty '{label}' PEM block"
        )));
    }
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|e| EscrowError::InvalidPem(format!("invalid base64 in PEM: {e}")))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_p256_pem_pair() -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        (
            kp.public_key_pem().into_bytes(),
            kp.serialize_pem().into_bytes(),
        )
    }

    #[test]
    fn wraps_unwraps_caps_envelopes_and_fails_closed_when_unconfigured() {
        let (pub_pem, priv_pem) = generate_p256_pem_pair();
        let (other_pub_pem, other_priv_pem) = generate_p256_pem_pair();
        let material = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .unwrap()
            .expose();

        let wrapped = wrap_recovery_key_for_escrow(&material, &pub_pem).unwrap();
        assert_eq!(
            wrapped.wrapped_bytes.get(..7),
            Some(ESCROW_ENVELOPE_MAGIC.as_slice())
        );
        let opened = unwrap_recovery_key_from_escrow(&wrapped.wrapped_bytes, &priv_pem).unwrap();
        assert_eq!(opened.as_slice(), material.as_slice());

        // Oversized and boundary envelopes/materials fail closed appropriately.
        let over_err =
            unwrap_recovery_key_from_escrow(&vec![0u8; MAX_ESCROW_ENVELOPE_BYTES + 1], &priv_pem)
                .unwrap_err()
                .to_string();
        assert!(over_err.contains("byte limit"), "err={over_err}");
        let exact_len_err =
            unwrap_recovery_key_from_escrow(&vec![0u8; MAX_ESCROW_ENVELOPE_BYTES], &priv_pem)
                .unwrap_err()
                .to_string();
        assert!(exact_len_err.contains("magic"), "err={exact_len_err}");

        let trunc_err =
            unwrap_recovery_key_from_escrow(&[0u8; ESCROW_HEADER_LEN + AES_GCM_TAG_LEN], &priv_pem)
                .unwrap_err()
                .to_string();
        assert!(trunc_err.contains("truncated"), "err={trunc_err}");
        let min_non_trunc_err = unwrap_recovery_key_from_escrow(
            &[0u8; ESCROW_HEADER_LEN + AES_GCM_TAG_LEN + 1],
            &priv_pem,
        )
        .unwrap_err()
        .to_string();
        assert!(
            min_non_trunc_err.contains("magic"),
            "err={min_non_trunc_err}"
        );
        let one_byte = wrap_recovery_key_for_escrow(&[0x5Au8], &pub_pem).unwrap();
        assert_eq!(
            unwrap_recovery_key_from_escrow(&one_byte.wrapped_bytes, &priv_pem)
                .unwrap()
                .as_slice(),
            &[0x5Au8]
        );
        assert!(wrap_recovery_key_for_escrow(&[], &pub_pem).is_err());
        assert!(
            wrap_recovery_key_for_escrow(&vec![0x11u8; MAX_ESCROW_ENVELOPE_BYTES + 1], &pub_pem)
                .is_err()
        );
        assert!(
            wrap_recovery_key_for_escrow(&vec![0x11u8; MAX_ESCROW_ENVELOPE_BYTES], &pub_pem)
                .is_ok()
        );
        assert!(unwrap_recovery_key_from_escrow(&wrapped.wrapped_bytes, &other_priv_pem).is_err());

        let mut tampered_ct = wrapped.wrapped_bytes.clone();
        if let Some(last) = tampered_ct.last_mut() {
            *last ^= 0xFF;
        }
        assert!(unwrap_recovery_key_from_escrow(&tampered_ct, &priv_pem).is_err());

        assert!(parse_p256_spki_pem(b"").is_err());
        assert!(parse_p256_spki_pem(&vec![b'a'; MAX_WRAPPING_PEM_BYTES + 1]).is_err());
        let mut padded_pub_pem = pub_pem.clone();
        padded_pub_pem.resize(MAX_WRAPPING_PEM_BYTES, b'\n');
        assert!(parse_p256_spki_pem(&padded_pub_pem).is_ok());
        assert!(parse_p256_spki_pem(&priv_pem).is_err());
        let begin_pub = concat!("-----BEGIN ", "PUBLIC KEY-----");
        let end_pub = concat!("-----END ", "PUBLIC KEY-----");
        assert!(parse_p256_spki_pem(format!("{begin_pub}\nAAAA\n").as_bytes()).is_err());
        assert!(parse_p256_spki_pem(format!("{begin_pub}\n{end_pub}\n").as_bytes()).is_err());
        assert!(parse_p256_spki_pem(b"not a pem").is_err());
        assert!(
            parse_p256_spki_pem(
                format!(
                    "{}{begin_pub}\nAAAA\n{end_pub}\n",
                    String::from_utf8_lossy(&pub_pem)
                )
                .as_bytes()
            )
            .is_err()
        );
        let bad_spki = format!(
            "{begin_pub}\n{}\n{end_pub}\n",
            STANDARD.encode([0x30u8; 91])
        );
        assert!(parse_p256_spki_pem(bad_spki.as_bytes()).is_err());

        let wrapped2 = wrap_recovery_key_for_escrow(&material, &other_pub_pem).unwrap();
        assert_ne!(wrapped2.wrapped_bytes, wrapped.wrapped_bytes);

        // Unconfigured LUKS2 enroller fails closed.
        let uncfg = LinuxLuksKeyslotEnroller::unconfigured();
        assert!(uncfg.enroll_recovery_key(&material, 1).is_err());
    }

    #[test]
    fn enrolls_via_proc_self_fd_without_disable_udev_rejects_symlinks_and_enforces_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let luks_img = dir.path().join("state.luks");
        let mut fake_luks = LUKS2_MAGIC.to_vec();
        fake_luks.extend_from_slice(&[0u8; 64]);
        std::fs::write(&luks_img, &fake_luks).unwrap();

        let keyfile = dir.path().join("slot0.key");
        let key0_bytes = b"existing-slot0-key-material-32by";
        std::fs::write(&keyfile, key0_bytes).unwrap();

        let args_out = dir.path().join("args.txt");
        let env_out = dir.path().join("env.txt");
        let kf_out = dir.path().join("kf.bin");
        let magic_out = dir.path().join("magic.bin");
        let stdin_out = dir.path().join("stdin.bin");

        let mock_bin = dir.path().join("mock-cryptsetup.sh");
        let script = format!(
            "#!/bin/sh\n\
set -eu\n\
PATH=/usr/bin:/bin\n\
printf '%s\\n' \"$@\" > '{}'\n\
printf '%s\\n' \"${{DM_DISABLE_UDEV:-}}\" > '{}'\n\
kf_arg=\"\"\n\
dev_arg=\"\"\n\
prev=\"\"\n\
for a in \"$@\"; do\n\
  if [ \"$prev\" = \"--key-file\" ]; then kf_arg=\"$a\"; fi\n\
  if [ \"$prev\" = \"--\" ]; then dev_arg=\"$a\"; fi\n\
  prev=\"$a\"\n\
done\n\
cat \"$kf_arg\" > '{}'\n\
dd if=\"$dev_arg\" of='{}' bs=6 count=1 2>/dev/null\n\
cat > '{}'\n\
exit 0\n",
            args_out.display(),
            env_out.display(),
            kf_out.display(),
            magic_out.display(),
            stdin_out.display(),
        );
        std::fs::write(&mock_bin, script).unwrap();
        std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let recovery_key = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .unwrap()
            .expose();
        let enroller = LinuxLuksKeyslotEnroller::new(luks_img.clone(), keyfile.clone())
            .with_cryptsetup_bin(mock_bin);
        assert_eq!(enroller.enroll_recovery_key(&recovery_key, 1).unwrap(), 1);

        let args_text = std::fs::read_to_string(&args_out).unwrap();
        let args: Vec<&str> = args_text.lines().collect();
        assert!(!args.contains(&"--disable-udev"));
        let pbkdf_idx = args.iter().position(|&a| a == "--pbkdf").unwrap();
        assert_eq!(args.get(pbkdf_idx + 1), Some(&"pbkdf2"));
        let hash_idx = args.iter().position(|&a| a == "--hash").unwrap();
        assert_eq!(args.get(hash_idx + 1), Some(&"sha256"));
        let kf_idx = args.iter().position(|&a| a == "--key-file").unwrap();
        assert!(args[kf_idx + 1].starts_with("/proc/self/fd/"));
        let dd_idx = args.iter().position(|&a| a == "--").unwrap();
        assert!(args[dd_idx + 1].starts_with("/proc/self/fd/"));
        assert_eq!(std::fs::read_to_string(&env_out).unwrap().trim(), "1");
        assert_eq!(std::fs::read(&kf_out).unwrap(), key0_bytes);
        assert_eq!(std::fs::read(&magic_out).unwrap(), LUKS2_MAGIC);
        assert_eq!(std::fs::read(&stdin_out).unwrap(), recovery_key);

        // Symlinked LUKS device and symlinked keyfile fail closed before spawning.
        let sym_luks = dir.path().join("sym.luks");
        std::os::unix::fs::symlink(&luks_img, &sym_luks).unwrap();
        let sym_kf = dir.path().join("sym.key");
        std::os::unix::fs::symlink(&keyfile, &sym_kf).unwrap();
        assert!(
            LinuxLuksKeyslotEnroller::new(sym_luks, keyfile.clone())
                .enroll_recovery_key(&recovery_key, 1)
                .is_err()
        );
        assert!(
            LinuxLuksKeyslotEnroller::new(luks_img.clone(), sym_kf)
                .enroll_recovery_key(&recovery_key, 1)
                .is_err()
        );

        // Directory target, truncated target, and non-LUKS magic fail closed.
        let non_file_dir = dir.path().join("not-luks-dir");
        std::fs::create_dir(&non_file_dir).unwrap();
        assert!(
            LinuxLuksKeyslotEnroller::new(non_file_dir, keyfile.clone())
                .enroll_recovery_key(&recovery_key, 1)
                .is_err()
        );
        let short_luks = dir.path().join("short.luks");
        std::fs::write(&short_luks, b"LU").unwrap();
        assert!(
            LinuxLuksKeyslotEnroller::new(short_luks, keyfile.clone())
                .enroll_recovery_key(&recovery_key, 1)
                .unwrap_err()
                .to_string()
                .contains("too small")
        );
        let bad_magic_luks = dir.path().join("badmagic.luks");
        std::fs::write(&bad_magic_luks, b"NOTLUK0000").unwrap();
        assert!(
            LinuxLuksKeyslotEnroller::new(bad_magic_luks, keyfile.clone())
                .enroll_recovery_key(&recovery_key, 1)
                .unwrap_err()
                .to_string()
                .contains("magic header")
        );

        // Non-zero exit captures bounded stderr (<= 16 KiB).
        let loud_fail = dir.path().join("loud-cryptsetup.sh");
        std::fs::write(
            &loud_fail,
            "#!/bin/sh\nhead -c 20000 /dev/zero | tr '\\0' 'E' >&2\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&loud_fail, std::fs::Permissions::from_mode(0o755)).unwrap();
        let loud_err = LinuxLuksKeyslotEnroller::new(luks_img.clone(), keyfile.clone())
            .with_cryptsetup_bin(loud_fail)
            .enroll_recovery_key(&recovery_key, 1)
            .unwrap_err()
            .to_string();
        assert!(loud_err.contains("exited"), "err={loud_err}");
        assert!(loud_err.len() > 8_000, "err_len={}", loud_err.len());
        assert!(loud_err.len() <= 16 * 1024 + 128);

        // Timeout terminates hung child cleanly.
        let sleeper = dir.path().join("sleep-cryptsetup.sh");
        std::fs::write(&sleeper, "#!/bin/sh\nexec /bin/sleep 10\n").unwrap();
        std::fs::set_permissions(&sleeper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = LinuxLuksKeyslotEnroller::new(luks_img, keyfile)
            .with_cryptsetup_bin(sleeper)
            .with_timeout(Duration::from_millis(200))
            .enroll_recovery_key(&recovery_key, 1)
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "err={err}");
    }
}
