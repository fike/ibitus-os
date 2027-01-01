// SPDX-License-Identifier: Apache-2.0
//! Pure safe-Rust LUKS2 PBKDF2-SHA256, Anti-Forensic split/merge, and IEEE P1619
//! AES-256-XTS-plain64 engine for `ibitus-cryptsetup` (`#149`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::luks::{
    EXPECTED_LUKS2_CIPHER, LUKS2_BINARY_HEADER_LEN, LUKS2_MAGIC, MAX_LUKS2_HEADER_BYTES,
    MIN_LUKS2_HEADER_BYTES,
};

pub(crate) const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
const AES_BLOCK_BYTES: usize = 16;
const AES_256_KEY_BYTES: usize = 32;
pub(crate) const XTS_KEY_BYTES: usize = 64;
pub(crate) const KEYSLOT_SECTOR_BYTES: usize = 512;
pub(crate) const DEFAULT_AF_STRIPES: usize = 4_000;
pub(crate) const MIN_PBKDF2_ITERATIONS: u32 = 1_000;
pub(crate) const MAX_PBKDF2_ITERATIONS: u32 = 50_000_000;
const MAX_AF_STRIPES: usize = 16_384;
const MAX_KEYSLOT_AREA_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const STREAM_CHUNK_BYTES: usize = 1024 * 1024;
pub(crate) const LUKS2_CSUM_OFFSET: usize = 448;
pub(crate) const LUKS2_CSUM_END: usize = 480;
pub(crate) const LUKS2_CSUM_ZERO_END: usize = 512;
const LUKS2_SALT_OFFSET: usize = 104;
const LUKS2_SALT_END: usize = 168;
const LUKS2_SEQID_OFFSET: usize = 16;
const LUKS2_HDR_OFFSET_FIELD: usize = 256;
const MAX_LUKS2_KEYSLOTS: u32 = 32;

/// Decrypted LUKS2 volume key and segment geometry recovered from a valid keyslot.
#[derive(Clone)]
pub struct RecoveredVolumeKey {
    /// Raw 64-byte AES-256-XTS volume key (zeroized on drop).
    pub volume_key: Zeroizing<Vec<u8>>,
    /// LUKS2 container UUID string.
    pub uuid: String,
    /// Byte offset of encrypted data segment `"0"` relative to device start.
    pub data_offset: u64,
    /// Optional explicit byte size of segment `"0"` (`None` means `"dynamic"`).
    pub data_size: Option<u64>,
    /// Data segment sector size in bytes (power of two in `512..=4096`).
    pub sector_size: u32,
    /// Starting `plain64` IV tweak for data segment `"0"`.
    pub iv_tweak: u64,
    /// Verified cipher string (`aes-xts-plain64`).
    pub cipher: String,
    /// Total LUKS2 header size (binary + JSON area) in bytes.
    pub hdr_size: u64,
    /// PBKDF2 iteration count observed on the matching keyslot.
    pub keyslot_iterations: u32,
}

/// Pre-initialized IEEE P1619 AES-256-XTS-plain64 cipher pair.
pub struct Aes256Xts {
    data_enc: EncryptingKey,
    data_dec: DecryptingKey,
    tweak_enc: EncryptingKey,
}

impl Aes256Xts {
    /// Initializes an AES-256-XTS keypair from a 64-byte key (`k1 || k2`).
    pub fn new(key: &[u8]) -> Result<Self, String> {
        if key.len() != XTS_KEY_BYTES {
            return Err(format!(
                "expected {XTS_KEY_BYTES}-byte AES-256-XTS key, got {} bytes",
                key.len()
            ));
        }
        let k1 = key
            .get(..AES_256_KEY_BYTES)
            .ok_or_else(|| "XTS k1 slice out of bounds".to_owned())?;
        let k2 = key
            .get(AES_256_KEY_BYTES..XTS_KEY_BYTES)
            .ok_or_else(|| "XTS k2 slice out of bounds".to_owned())?;
        let enc_unbound = UnboundCipherKey::new(&AES_256, k1)
            .map_err(|_| "failed creating AES-256 XTS encrypt key".to_owned())?;
        let dec_unbound = UnboundCipherKey::new(&AES_256, k1)
            .map_err(|_| "failed creating AES-256 XTS decrypt key".to_owned())?;
        let tweak_unbound = UnboundCipherKey::new(&AES_256, k2)
            .map_err(|_| "failed creating AES-256 XTS tweak key".to_owned())?;
        let data_enc = EncryptingKey::ecb(enc_unbound)
            .map_err(|_| "failed initializing AES-256-ECB encrypt key".to_owned())?;
        let data_dec = DecryptingKey::ecb(dec_unbound)
            .map_err(|_| "failed initializing AES-256-ECB decrypt key".to_owned())?;
        let tweak_enc = EncryptingKey::ecb(tweak_unbound)
            .map_err(|_| "failed initializing AES-256-ECB tweak key".to_owned())?;
        Ok(Self {
            data_enc,
            data_dec,
            tweak_enc,
        })
    }

    /// Encrypts `buf` in-place using `sector_size`-byte sectors starting at `first_sector`,
    /// where `first_sector` is a Linux `dm-crypt` `plain64` 512-byte IV sector index
    /// (advancing by `sector_size / 512` per encryption sector, without `iv_large_sectors`).
    pub fn encrypt_sectors(
        &self,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), String> {
        self.crypt_sectors(buf, sector_size, first_sector, true)
    }

    /// Decrypts `buf` in-place using `sector_size`-byte sectors starting at `first_sector`,
    /// where `first_sector` is a Linux `dm-crypt` `plain64` 512-byte IV sector index
    /// (advancing by `sector_size / 512` per encryption sector, without `iv_large_sectors`).
    pub fn decrypt_sectors(
        &self,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), String> {
        self.crypt_sectors(buf, sector_size, first_sector, false)
    }

    fn crypt_sectors(
        &self,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
        encrypt: bool,
    ) -> Result<(), String> {
        if !is_valid_sector_size(sector_size) {
            return Err(format!("invalid XTS sector size {sector_size}"));
        }
        if !buf.len().is_multiple_of(sector_size) {
            return Err(format!(
                "XTS buffer length {} is not a multiple of sector size {sector_size}",
                buf.len()
            ));
        }
        let blocks_per_sector = sector_size / AES_BLOCK_BYTES;
        let sector_count = buf.len() / sector_size;
        let mut tweaks = Zeroizing::new(vec![0u8; buf.len()]);

        // Populate all sector IV blocks in Linux dm-crypt plain64 512-byte units
        // (without iv_large_sectors) and encrypt them in one batched ECB call.
        let iv_step =
            u64::try_from(sector_size / 512).map_err(|_| "IV step overflow".to_owned())?;
        for s_idx in 0..sector_count {
            let delta = u64::try_from(s_idx)
                .map_err(|_| "sector index overflow".to_owned())?
                .checked_mul(iv_step)
                .ok_or_else(|| "XTS IV offset overflow".to_owned())?;
            let sec_num = first_sector
                .checked_add(delta)
                .ok_or_else(|| "XTS sector number overflow".to_owned())?;
            let base = s_idx
                .checked_mul(sector_size)
                .ok_or_else(|| "tweak offset overflow".to_owned())?;
            let dst = tweaks
                .get_mut(base..base + 8)
                .ok_or_else(|| "tweak IV slice out of bounds".to_owned())?;
            dst.copy_from_slice(&sec_num.to_le_bytes());
        }
        let _ = self
            .tweak_enc
            .less_safe_encrypt(tweaks.as_mut_slice(), EncryptionContext::None)
            .map_err(|_| "XTS initial tweak encryption failed".to_owned())?;

        // Expand each sector's initial tweak across its 16-byte blocks in GF(2^128).
        for sector_tweaks in tweaks.chunks_exact_mut(sector_size) {
            let mut cur = [0u8; AES_BLOCK_BYTES];
            if let Some(first) = sector_tweaks.get(..AES_BLOCK_BYTES) {
                cur.copy_from_slice(first);
            }
            for blk in sector_tweaks
                .as_chunks_mut::<AES_BLOCK_BYTES>()
                .0
                .iter_mut()
                .skip(1)
                .take(blocks_per_sector.saturating_sub(1))
            {
                gf128_mul_x(&mut cur);
                blk.copy_from_slice(&cur);
            }
        }

        // Pre-whitening: data ^= T.
        for (b, t) in buf.iter_mut().zip(tweaks.iter()) {
            *b ^= *t;
        }
        // Core AES-256-ECB pass across all blocks.
        if encrypt {
            let _ = self
                .data_enc
                .less_safe_encrypt(buf, EncryptionContext::None)
                .map_err(|_| "XTS AES-256 encrypt failed".to_owned())?;
        } else {
            let _ = self
                .data_dec
                .decrypt(buf, DecryptionContext::None)
                .map_err(|_| "XTS AES-256 decrypt failed".to_owned())?;
        }
        // Post-whitening: data ^= T.
        for (b, t) in buf.iter_mut().zip(tweaks.iter()) {
            *b ^= *t;
        }
        Ok(())
    }
}

pub(crate) fn is_valid_sector_size(size: usize) -> bool {
    (512..=4096).contains(&size) && size.is_power_of_two()
}

fn gf128_mul_x(tweak: &mut [u8; AES_BLOCK_BYTES]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next_carry = (*byte >> 7) & 1;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

/// Applies LUKS1/LUKS2 Anti-Forensic SHA-256 diffusion in-place.
pub fn af_diffuse_sha256(block: &mut [u8]) {
    for (idx, chunk) in block.chunks_mut(32).enumerate() {
        let iv = u32::try_from(idx).unwrap_or(0).to_be_bytes();
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&iv);
        ctx.update(chunk);
        let d = ctx.finish();
        if let Some(src) = d.as_ref().get(..chunk.len()) {
            chunk.copy_from_slice(src);
        }
    }
}

/// Recombines `stripes` AF-split key stripes into a `key_size`-byte master key using SHA-256.
pub fn af_merge_sha256(
    split: &[u8],
    key_size: usize,
    stripes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if key_size == 0 || stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(format!(
            "invalid AF parameters: key_size={key_size}, stripes={stripes}"
        ));
    }
    let expected = key_size
        .checked_mul(stripes)
        .ok_or_else(|| "AF split length overflow".to_owned())?;
    if split.len() != expected {
        return Err(format!(
            "AF split buffer length {} != expected {expected}",
            split.len()
        ));
    }
    let mut acc = Zeroizing::new(vec![0u8; key_size]);
    for (s_idx, stripe) in split.chunks_exact(key_size).enumerate() {
        for (a, b) in acc.iter_mut().zip(stripe.iter()) {
            *a ^= *b;
        }
        if s_idx + 1 < stripes {
            af_diffuse_sha256(acc.as_mut_slice());
        }
    }
    Ok(acc)
}

/// Splits `master_key` into `stripes` AF-split stripes using SHA-256 diffusion and `rng`.
pub fn af_split_sha256(
    master_key: &[u8],
    stripes: usize,
    rng: &SystemRandom,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let key_size = master_key.len();
    if key_size == 0 || stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(format!(
            "invalid AF parameters: key_size={key_size}, stripes={stripes}"
        ));
    }
    let total = key_size
        .checked_mul(stripes)
        .ok_or_else(|| "AF split length overflow".to_owned())?;
    let mut out = Zeroizing::new(vec![0u8; total]);
    let mut acc = Zeroizing::new(vec![0u8; key_size]);
    for (s_idx, stripe) in out.chunks_exact_mut(key_size).enumerate() {
        if s_idx + 1 < stripes {
            rng.fill(stripe)
                .map_err(|_| "CSPRNG failure generating AF stripe".to_owned())?;
            for (a, b) in acc.iter_mut().zip(stripe.iter()) {
                *a ^= *b;
            }
            af_diffuse_sha256(acc.as_mut_slice());
        } else {
            for ((dst, a), k) in stripe.iter_mut().zip(acc.iter()).zip(master_key.iter()) {
                *dst = *a ^ *k;
            }
        }
    }
    Ok(out)
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let s = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]))
}

fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    let s = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
        *s.get(4)?,
        *s.get(5)?,
        *s.get(6)?,
        *s.get(7)?,
    ]))
}

fn read_nul_ascii(bytes: &[u8], start: usize, end: usize) -> Result<String, String> {
    let slice = bytes
        .get(start..end)
        .ok_or_else(|| "truncated LUKS2 binary header field".to_owned())?;
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = slice
        .get(..nul_pos)
        .ok_or_else(|| "LUKS2 header field trim failed".to_owned())?;
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|_| "non-UTF8 LUKS2 header field".to_owned())
}

fn parse_json_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::String(s) => s.parse::<u64>().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

pub(crate) fn compute_header_csum(header: &[u8]) -> Result<[u8; 32], String> {
    let prefix = header
        .get(..LUKS2_CSUM_OFFSET)
        .ok_or_else(|| "LUKS2 header prefix truncated".to_owned())?;
    let suffix = header
        .get(LUKS2_CSUM_ZERO_END..)
        .ok_or_else(|| "LUKS2 header suffix truncated".to_owned())?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(prefix);
    ctx.update(&[0u8; 64]);
    ctx.update(suffix);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| "SHA-256 digest length mismatch".to_owned())
}

struct ParsedHeaderRaw {
    bin_hdr: Vec<u8>,
    meta: Value,
    uuid: String,
    hdr_size: u64,
    seqid: u64,
}

fn open_luks_readonly(device_path: &Path) -> Result<File, String> {
    let fd = open(
        device_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open '{}': {e}", device_path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("fstat '{}': {e}", device_path.display()))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            device_path.display()
        ));
    }
    Ok(File::from(fd))
}

fn open_luks_rdwr(device_path: &Path) -> Result<(File, u64), String> {
    let fd = open(
        device_path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open rw '{}': {e}", device_path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("fstat '{}': {e}", device_path.display()))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            device_path.display()
        ));
    }
    let mut file = File::from(fd);
    let total_len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end '{}': {e}", device_path.display()))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind '{}': {e}", device_path.display()))?;
    Ok((file, total_len))
}

fn read_and_verify_primary_header(file: &mut File) -> Result<ParsedHeaderRaw, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind LUKS2 header: {e}"))?;
    let mut bin_hdr = vec![0u8; LUKS2_BINARY_HEADER_LEN];
    file.read_exact(&mut bin_hdr)
        .map_err(|e| format!("read LUKS2 binary header: {e}"))?;
    if bin_hdr.get(0..6) != Some(LUKS2_MAGIC.as_slice()) {
        return Err("missing primary LUKS2 magic".to_owned());
    }
    if read_u16_be(&bin_hdr, 6) != Some(2) {
        return Err("unsupported LUKS header version (expected 2)".to_owned());
    }
    let hdr_size = read_u64_be(&bin_hdr, 8).ok_or_else(|| "missing LUKS2 hdr_size".to_owned())?;
    let min_u64 = u64::try_from(MIN_LUKS2_HEADER_BYTES).unwrap_or(16_384);
    let max_u64 = u64::try_from(MAX_LUKS2_HEADER_BYTES).unwrap_or(4 * 1024 * 1024);
    if hdr_size < min_u64 || hdr_size > max_u64 || !hdr_size.is_power_of_two() {
        return Err(format!("invalid LUKS2 hdr_size {hdr_size}"));
    }
    let hdr_usize = usize::try_from(hdr_size).map_err(|_| "hdr_size overflow".to_owned())?;
    let csum_alg = read_nul_ascii(&bin_hdr, 72, 104)?;
    if csum_alg != "sha256" {
        return Err(format!("unsupported LUKS2 csum_alg '{csum_alg}'"));
    }
    let seqid = read_u64_be(&bin_hdr, LUKS2_SEQID_OFFSET).unwrap_or(0);
    let uuid = read_nul_ascii(&bin_hdr, 168, 208)?;
    if uuid.is_empty() {
        return Err("missing LUKS2 UUID".to_owned());
    }

    let mut full = Vec::with_capacity(hdr_usize);
    full.extend_from_slice(&bin_hdr);
    let json_area_len = hdr_usize.saturating_sub(LUKS2_BINARY_HEADER_LEN);
    let mut json_buf = vec![0u8; json_area_len];
    file.read_exact(&mut json_buf)
        .map_err(|e| format!("read LUKS2 JSON metadata area: {e}"))?;
    full.extend_from_slice(&json_buf);

    let stored = full
        .get(LUKS2_CSUM_OFFSET..LUKS2_CSUM_END)
        .ok_or_else(|| "missing LUKS2 checksum field".to_owned())?;
    let computed = compute_header_csum(&full)?;
    if verify_slices_are_equal(stored, &computed).is_err() {
        return Err("LUKS2 SHA-256 header checksum mismatch".to_owned());
    }
    let nul_pos = json_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_buf.len());
    let json_slice = json_buf
        .get(..nul_pos)
        .ok_or_else(|| "LUKS2 JSON slice out of bounds".to_owned())?;
    let meta: Value =
        serde_json::from_slice(json_slice).map_err(|e| format!("invalid LUKS2 JSON: {e}"))?;
    Ok(ParsedHeaderRaw {
        bin_hdr,
        meta,
        uuid,
        hdr_size,
        seqid,
    })
}

fn parse_segment_zero(meta: &Value) -> Result<(u64, Option<u64>, u32, u64, String), String> {
    let seg = meta
        .get("segments")
        .and_then(|s| s.get("0"))
        .ok_or_else(|| "LUKS2 metadata missing segment '0'".to_owned())?;
    if seg.get("type").and_then(Value::as_str) != Some("crypt") {
        return Err("LUKS2 segment '0' is not type 'crypt'".to_owned());
    }
    let cipher = seg
        .get("encryption")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if cipher != EXPECTED_LUKS2_CIPHER {
        return Err(format!(
            "unsupported LUKS2 cipher '{cipher}' (expected '{EXPECTED_LUKS2_CIPHER}')"
        ));
    }
    let data_offset =
        parse_json_u64(seg.get("offset")).ok_or_else(|| "invalid segment offset".to_owned())?;
    let data_size = match seg.get("size") {
        Some(Value::String(s)) if s == "dynamic" => None,
        Some(v) => Some(parse_json_u64(Some(v)).ok_or_else(|| "invalid segment size".to_owned())?),
        None => None,
    };
    let sector_size_u64 = parse_json_u64(seg.get("sector_size")).unwrap_or(512);
    let sector_size = u32::try_from(sector_size_u64)
        .ok()
        .filter(|&s| is_valid_sector_size(s as usize))
        .ok_or_else(|| format!("unsupported segment sector_size {sector_size_u64}"))?;
    let iv_tweak = parse_json_u64(seg.get("iv_tweak")).unwrap_or(0);
    if !data_offset.is_multiple_of(512) {
        return Err(format!(
            "segment data offset {data_offset} is not 512-byte aligned"
        ));
    }
    Ok((data_offset, data_size, sector_size, iv_tweak, cipher))
}

fn find_digest_for_slot<'a>(meta: &'a Value, slot_id: &str) -> Option<(&'a str, &'a Value)> {
    let digests = meta.get("digests")?.as_object()?;
    for (digest_id, val) in digests {
        if val.get("type").and_then(Value::as_str) != Some("pbkdf2")
            || val.get("hash").and_then(Value::as_str) != Some("sha256")
        {
            continue;
        }
        let matches = val
            .get("keyslots")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(slot_id)));
        if matches {
            return Some((digest_id.as_str(), val));
        }
    }
    None
}

fn verify_volume_key_digest(candidate_key: &[u8], digest_obj: &Value) -> Result<bool, String> {
    let iterations_u64 = parse_json_u64(digest_obj.get("iterations"))
        .ok_or_else(|| "digest missing iterations".to_owned())?;
    let iterations = u32::try_from(iterations_u64)
        .ok()
        .filter(|&n| (1..=MAX_PBKDF2_ITERATIONS).contains(&n))
        .and_then(NonZeroU32::new)
        .ok_or_else(|| format!("unsupported digest PBKDF2 iterations {iterations_u64}"))?;
    let salt_b64 = digest_obj
        .get("salt")
        .and_then(Value::as_str)
        .ok_or_else(|| "digest missing salt".to_owned())?;
    let expected_b64 = digest_obj
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| "digest missing digest value".to_owned())?;
    let salt = STANDARD
        .decode(salt_b64)
        .map_err(|e| format!("decode digest salt: {e}"))?;
    let expected = STANDARD
        .decode(expected_b64)
        .map_err(|e| format!("decode digest bytes: {e}"))?;
    if salt.is_empty() || expected.is_empty() || expected.len() > 64 {
        return Err("invalid digest salt or output length".to_owned());
    }
    let mut derived = Zeroizing::new(vec![0u8; expected.len()]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        candidate_key,
        derived.as_mut_slice(),
    );
    Ok(verify_slices_are_equal(derived.as_slice(), &expected).is_ok())
}

fn recover_volume_key_from_file(
    file: &mut File,
    parsed: &ParsedHeaderRaw,
    passphrase: &[u8],
) -> Result<(RecoveredVolumeKey, String), String> {
    let (data_offset, data_size, sector_size, iv_tweak, cipher) = parse_segment_zero(&parsed.meta)?;
    let keyslots = parsed
        .meta
        .get("keyslots")
        .and_then(Value::as_object)
        .ok_or_else(|| "LUKS2 metadata missing keyslots object".to_owned())?;

    for (slot_id, slot_obj) in keyslots {
        if slot_obj.get("type").and_then(Value::as_str) != Some("luks2") {
            continue;
        }
        let Some(kdf) = slot_obj.get("kdf") else {
            continue;
        };
        if kdf.get("type").and_then(Value::as_str) != Some("pbkdf2")
            || kdf.get("hash").and_then(Value::as_str) != Some("sha256")
        {
            continue;
        }
        let Some(area) = slot_obj.get("area") else {
            continue;
        };
        if area.get("type").and_then(Value::as_str) != Some("raw")
            || area.get("encryption").and_then(Value::as_str) != Some(EXPECTED_LUKS2_CIPHER)
        {
            continue;
        }
        let Some(af) = slot_obj.get("af") else {
            continue;
        };
        if af.get("type").and_then(Value::as_str) != Some("luks1")
            || af.get("hash").and_then(Value::as_str) != Some("sha256")
        {
            continue;
        }
        let Some((digest_id, digest_obj)) = find_digest_for_slot(&parsed.meta, slot_id) else {
            continue;
        };

        let key_size_u64 = parse_json_u64(slot_obj.get("key_size"))
            .ok_or_else(|| format!("keyslot {slot_id} missing key_size"))?;
        let area_key_size_u64 = parse_json_u64(area.get("key_size")).unwrap_or(key_size_u64);
        if key_size_u64 != XTS_KEY_BYTES as u64 || area_key_size_u64 != XTS_KEY_BYTES as u64 {
            return Err(format!(
                "keyslot {slot_id} uses unsupported key size (expected 64 bytes for AES-256-XTS)"
            ));
        }
        let area_offset = parse_json_u64(area.get("offset"))
            .ok_or_else(|| format!("keyslot {slot_id} missing area.offset"))?;
        let area_size = parse_json_u64(area.get("size"))
            .ok_or_else(|| format!("keyslot {slot_id} missing area.size"))?;
        let stripes_u64 = parse_json_u64(af.get("stripes"))
            .ok_or_else(|| format!("keyslot {slot_id} missing af.stripes"))?;
        let stripes = usize::try_from(stripes_u64)
            .ok()
            .filter(|&s| (1..=MAX_AF_STRIPES).contains(&s))
            .ok_or_else(|| format!("keyslot {slot_id} invalid af.stripes {stripes_u64}"))?;
        let split_len = stripes
            .checked_mul(XTS_KEY_BYTES)
            .ok_or_else(|| "keyslot split length overflow".to_owned())?;
        let split_len_u64 = u64::try_from(split_len).unwrap_or(u64::MAX);
        if area_size < split_len_u64
            || area_size > MAX_KEYSLOT_AREA_BYTES
            || area_offset.saturating_add(split_len_u64) > data_offset
            || !split_len.is_multiple_of(KEYSLOT_SECTOR_BYTES)
        {
            return Err(format!("keyslot {slot_id} area geometry out of bounds"));
        }

        let iter_u64 = parse_json_u64(kdf.get("iterations"))
            .ok_or_else(|| format!("keyslot {slot_id} missing kdf.iterations"))?;
        let iterations_u32 = u32::try_from(iter_u64)
            .ok()
            .filter(|&n| (1..=MAX_PBKDF2_ITERATIONS).contains(&n))
            .ok_or_else(|| format!("keyslot {slot_id} unsupported PBKDF2 iterations {iter_u64}"))?;
        let Some(iterations) = NonZeroU32::new(iterations_u32) else {
            continue;
        };
        let salt_b64 = kdf
            .get("salt")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("keyslot {slot_id} missing kdf.salt"))?;
        let salt = STANDARD
            .decode(salt_b64)
            .map_err(|e| format!("decode keyslot salt: {e}"))?;
        if salt.is_empty() {
            return Err(format!("keyslot {slot_id} has empty salt"));
        }

        let mut slot_key = Zeroizing::new(vec![0u8; XTS_KEY_BYTES]);
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            passphrase,
            slot_key.as_mut_slice(),
        );

        let mut split_buf = Zeroizing::new(vec![0u8; split_len]);
        file.seek(SeekFrom::Start(area_offset))
            .map_err(|e| format!("seek keyslot area: {e}"))?;
        file.read_exact(split_buf.as_mut_slice())
            .map_err(|e| format!("read keyslot area: {e}"))?;

        let xts = Aes256Xts::new(slot_key.as_slice())?;
        // LUKS2 specification mandates 512-byte sectors starting at IV 0 for keyslot areas.
        xts.decrypt_sectors(split_buf.as_mut_slice(), KEYSLOT_SECTOR_BYTES, 0)?;
        let candidate_key = af_merge_sha256(split_buf.as_slice(), XTS_KEY_BYTES, stripes)?;

        if verify_volume_key_digest(candidate_key.as_slice(), digest_obj)? {
            return Ok((
                RecoveredVolumeKey {
                    volume_key: candidate_key,
                    uuid: parsed.uuid.clone(),
                    data_offset,
                    data_size,
                    sector_size,
                    iv_tweak,
                    cipher,
                    hdr_size: parsed.hdr_size,
                    keyslot_iterations: iterations_u32,
                },
                digest_id.to_owned(),
            ));
        }
    }

    Err("no matching LUKS2 PBKDF2-SHA256 keyslot unlocked with supplied passphrase".to_owned())
}

/// Validates a LUKS2 container header and recovers the 64-byte AES-256-XTS volume key using
/// `passphrase` via pure safe-Rust PBKDF2-SHA256, AES-256-XTS-plain64, and AF-merge.
pub fn recover_volume_key(
    device_path: &Path,
    passphrase: &[u8],
) -> Result<RecoveredVolumeKey, String> {
    let mut file = open_luks_readonly(device_path)?;
    let parsed = read_and_verify_primary_header(&mut file)?;
    let (recovered, _digest_id) = recover_volume_key_from_file(&mut file, &parsed, passphrase)?;
    Ok(recovered)
}

fn align_up_4096(val: u64) -> Result<u64, String> {
    val.checked_add(4_095)
        .map(|v| v & !4_095u64)
        .ok_or_else(|| "keyslot offset alignment overflow".to_owned())
}

fn build_header_copy(
    base_bin: &[u8],
    magic: &[u8; 6],
    hdr_offset: u64,
    seqid: u64,
    json_bytes: &[u8],
    hdr_size: usize,
    salt_override: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let max_json = hdr_size.saturating_sub(LUKS2_BINARY_HEADER_LEN);
    if json_bytes.len() > max_json {
        return Err(format!(
            "updated LUKS2 JSON ({} B) exceeds header metadata area ({max_json} B)",
            json_bytes.len()
        ));
    }
    let mut out = vec![0u8; hdr_size];
    let dst_bin = out
        .get_mut(..LUKS2_BINARY_HEADER_LEN)
        .ok_or_else(|| "header binary slice out of bounds".to_owned())?;
    let src_bin = base_bin
        .get(..LUKS2_BINARY_HEADER_LEN)
        .ok_or_else(|| "source binary header truncated".to_owned())?;
    dst_bin.copy_from_slice(src_bin);
    if let Some(m) = out.get_mut(0..6) {
        m.copy_from_slice(magic);
    }
    if let Some(sq) = out.get_mut(LUKS2_SEQID_OFFSET..LUKS2_SEQID_OFFSET + 8) {
        sq.copy_from_slice(&seqid.to_be_bytes());
    }
    if let Some(ho) = out.get_mut(LUKS2_HDR_OFFSET_FIELD..LUKS2_HDR_OFFSET_FIELD + 8) {
        ho.copy_from_slice(&hdr_offset.to_be_bytes());
    }
    if let Some(salt) = salt_override
        && let Some(dst_salt) = out.get_mut(LUKS2_SALT_OFFSET..LUKS2_SALT_END)
    {
        dst_salt.copy_from_slice(salt);
    }
    let json_dst = out
        .get_mut(LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + json_bytes.len())
        .ok_or_else(|| "JSON area copy out of bounds".to_owned())?;
    json_dst.copy_from_slice(json_bytes);
    if let Some(csum_slot) = out.get_mut(LUKS2_CSUM_OFFSET..LUKS2_CSUM_ZERO_END) {
        csum_slot.fill(0);
    }
    let csum = compute_header_csum(&out)?;
    if let Some(csum_dst) = out.get_mut(LUKS2_CSUM_OFFSET..LUKS2_CSUM_END) {
        csum_dst.copy_from_slice(&csum);
    }
    Ok(out)
}

/// Enrolls `new_passphrase` into LUKS2 PBKDF2-SHA256 `target_slot` using pure file I/O (zero
/// ioctl, zero udev), updating and syncing both primary (`LUKS\xba\xbe`) and secondary
/// (`SKUL\xba\xbe`) headers.
pub fn add_keyslot_pbkdf2(
    device_path: &Path,
    existing_passphrase: &[u8],
    new_passphrase: &[u8],
    target_slot: u32,
) -> Result<(), String> {
    if target_slot >= MAX_LUKS2_KEYSLOTS {
        return Err(format!(
            "target keyslot {target_slot} out of range (0..{MAX_LUKS2_KEYSLOTS})"
        ));
    }
    if new_passphrase.is_empty() {
        return Err("new passphrase must not be empty".to_owned());
    }

    let (mut file, _total_len) = open_luks_rdwr(device_path)?;
    let mut parsed = read_and_verify_primary_header(&mut file)?;
    let (recovered, digest_id) =
        recover_volume_key_from_file(&mut file, &parsed, existing_passphrase)?;
    let hdr_size = recovered.hdr_size;
    let hdr_usize = usize::try_from(hdr_size).map_err(|_| "hdr_size overflow".to_owned())?;
    let slot_key_str = target_slot.to_string();

    let mut max_used_end = hdr_size
        .checked_mul(2)
        .ok_or_else(|| "header end overflow".to_owned())?;
    if let Some(slots) = parsed.meta.get("keyslots").and_then(Value::as_object) {
        if slots.contains_key(&slot_key_str) {
            return Err(format!("LUKS2 keyslot {target_slot} is already occupied"));
        }
        for ks in slots.values() {
            if let Some(area) = ks.get("area")
                && let (Some(off), Some(sz)) = (
                    parse_json_u64(area.get("offset")),
                    parse_json_u64(area.get("size")),
                )
            {
                max_used_end = max_used_end.max(off.saturating_add(sz));
            }
        }
    }

    let free_offset = align_up_4096(max_used_end)?;
    let split_len = DEFAULT_AF_STRIPES
        .checked_mul(XTS_KEY_BYTES)
        .ok_or_else(|| "AF split length overflow".to_owned())?;
    // Align reserved area size to 4096 bytes (matching cryptsetup defaults).
    let area_size = align_up_4096(u64::try_from(split_len).unwrap_or(0))?;
    let keyslots_size_limit = parse_json_u64(
        parsed
            .meta
            .get("config")
            .and_then(|c| c.get("keyslots_size")),
    )
    .unwrap_or(recovered.data_offset);
    let effective_limit = recovered.data_offset.min(
        hdr_size
            .saturating_mul(2)
            .saturating_add(keyslots_size_limit),
    );
    if free_offset.saturating_add(area_size) > effective_limit {
        return Err(
            "insufficient LUKS2 keyslot area remaining before segment data offset".to_owned(),
        );
    }

    let rng = SystemRandom::new();
    let mut salt = [0u8; 32];
    rng.fill(&mut salt)
        .map_err(|_| "CSPRNG failure generating keyslot salt".to_owned())?;
    let iterations_u32 = recovered
        .keyslot_iterations
        .clamp(MIN_PBKDF2_ITERATIONS, MAX_PBKDF2_ITERATIONS);
    let iterations =
        NonZeroU32::new(iterations_u32).ok_or_else(|| "invalid iteration count".to_owned())?;

    let mut derived_slot_key = Zeroizing::new(vec![0u8; XTS_KEY_BYTES]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        new_passphrase,
        derived_slot_key.as_mut_slice(),
    );

    let mut split_buf = af_split_sha256(recovered.volume_key.as_slice(), DEFAULT_AF_STRIPES, &rng)?;
    let xts = Aes256Xts::new(derived_slot_key.as_slice())?;
    xts.encrypt_sectors(split_buf.as_mut_slice(), KEYSLOT_SECTOR_BYTES, 0)?;

    file.seek(SeekFrom::Start(free_offset))
        .map_err(|e| format!("seek new keyslot area: {e}"))?;
    file.write_all(split_buf.as_slice())
        .map_err(|e| format!("write new keyslot area: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync new keyslot area: {e}"))?;

    let new_slot_obj = json!({
        "type": "luks2",
        "key_size": XTS_KEY_BYTES,
        "af": {
            "type": "luks1",
            "stripes": DEFAULT_AF_STRIPES,
            "hash": "sha256"
        },
        "area": {
            "type": "raw",
            "offset": free_offset.to_string(),
            "size": area_size.to_string(),
            "encryption": EXPECTED_LUKS2_CIPHER,
            "key_size": XTS_KEY_BYTES
        },
        "kdf": {
            "type": "pbkdf2",
            "hash": "sha256",
            "iterations": iterations_u32,
            "salt": STANDARD.encode(salt)
        }
    });

    if let Some(slots) = parsed
        .meta
        .get_mut("keyslots")
        .and_then(Value::as_object_mut)
    {
        slots.insert(slot_key_str.clone(), new_slot_obj);
    } else {
        return Err("LUKS2 metadata keyslots is not an object".to_owned());
    }

    if let Some(dig_slots) = parsed
        .meta
        .get_mut("digests")
        .and_then(|d| d.get_mut(&digest_id))
        .and_then(|d| d.get_mut("keyslots"))
        .and_then(Value::as_array_mut)
    {
        dig_slots.push(Value::String(slot_key_str));
    } else {
        return Err("LUKS2 matching digest missing keyslots array".to_owned());
    }

    let json_bytes =
        serde_json::to_vec(&parsed.meta).map_err(|e| format!("serialize LUKS2 JSON: {e}"))?;
    let next_seqid = parsed
        .seqid
        .checked_add(1)
        .ok_or_else(|| "LUKS2 seqid overflow".to_owned())?;

    // Preserve secondary header salt when present; otherwise generate a distinct CSPRNG salt.
    let mut secondary_salt = [0u8; 64];
    let mut has_secondary_salt = false;
    if file.seek(SeekFrom::Start(hdr_size)).is_ok() {
        let mut sec_bin = vec![0u8; LUKS2_BINARY_HEADER_LEN];
        if file.read_exact(&mut sec_bin).is_ok()
            && sec_bin.get(0..6) == Some(LUKS2_SECONDARY_MAGIC.as_slice())
            && let Some(s) = sec_bin.get(LUKS2_SALT_OFFSET..LUKS2_SALT_END)
        {
            secondary_salt.copy_from_slice(s);
            has_secondary_salt = true;
        }
    }
    if !has_secondary_salt {
        rng.fill(&mut secondary_salt)
            .map_err(|_| "CSPRNG failure generating secondary header salt".to_owned())?;
    }

    let primary = build_header_copy(
        &parsed.bin_hdr,
        LUKS2_MAGIC,
        0,
        next_seqid,
        &json_bytes,
        hdr_usize,
        None,
    )?;
    let secondary = build_header_copy(
        &parsed.bin_hdr,
        LUKS2_SECONDARY_MAGIC,
        hdr_size,
        next_seqid,
        &json_bytes,
        hdr_usize,
        Some(&secondary_salt),
    )?;

    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek primary header: {e}"))?;
    file.write_all(&primary)
        .map_err(|e| format!("write primary header: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync primary header: {e}"))?;

    file.seek(SeekFrom::Start(hdr_size))
        .map_err(|e| format!("seek secondary header: {e}"))?;
    file.write_all(&secondary)
        .map_err(|e| format!("write secondary header: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync secondary header: {e}"))?;
    Ok(())
}

/// Encrypts `plaintext_path` into the data segment of an existing LUKS2 container `luks_path`
/// using AES-256-XTS-plain64 and returns the number of payload bytes written.
pub fn encrypt_payload_into_luks2(
    luks_path: &Path,
    plaintext_path: &Path,
    passphrase: &[u8],
) -> Result<u64, String> {
    let (mut dst, luks_len) = open_luks_rdwr(luks_path)?;
    let parsed = read_and_verify_primary_header(&mut dst)?;
    let (recovered, _digest_id) = recover_volume_key_from_file(&mut dst, &parsed, passphrase)?;
    let sector_size =
        usize::try_from(recovered.sector_size).map_err(|_| "sector size overflow".to_owned())?;
    if !is_valid_sector_size(sector_size) {
        return Err(format!("invalid data segment sector size {sector_size}"));
    }

    let mut src = open_luks_readonly(plaintext_path)?;
    let plain_len = src
        .metadata()
        .map_err(|e| format!("stat plaintext '{}': {e}", plaintext_path.display()))?
        .len();
    let max_payload = recovered
        .data_size
        .unwrap_or_else(|| luks_len.saturating_sub(recovered.data_offset));
    let padded_len = if plain_len.is_multiple_of(u64::from(recovered.sector_size)) {
        plain_len
    } else {
        let ss = u64::from(recovered.sector_size);
        plain_len
            .checked_add(ss - (plain_len % ss))
            .ok_or_else(|| "padded payload length overflow".to_owned())?
    };
    if padded_len > max_payload {
        return Err(format!(
            "plaintext payload ({padded_len} B) exceeds LUKS2 data segment ({max_payload} B)"
        ));
    }

    let xts = Aes256Xts::new(recovered.volume_key.as_slice())?;
    dst.seek(SeekFrom::Start(recovered.data_offset))
        .map_err(|e| format!("seek LUKS2 data offset: {e}"))?;

    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sector_idx = recovered.iv_tweak;
    let mut written = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = src
                .read(&mut buf[filled..])
                .map_err(|e| format!("read plaintext payload: {e}"))?;
            if n == 0 {
                break;
            }
            filled = filled.saturating_add(n);
        }
        if filled == 0 {
            break;
        }
        let rem = filled % sector_size;
        let enc_len = if rem == 0 {
            filled
        } else {
            let pad = sector_size - rem;
            if let Some(tail) = buf.get_mut(filled..filled + pad) {
                tail.fill(0);
            }
            filled + pad
        };
        let chunk = buf
            .get_mut(..enc_len)
            .ok_or_else(|| "encrypt chunk slice out of bounds".to_owned())?;
        xts.encrypt_sectors(chunk, sector_size, sector_idx)?;
        dst.write_all(chunk)
            .map_err(|e| format!("write encrypted payload: {e}"))?;
        let iv_sectors_512 = u64::try_from(enc_len / 512).unwrap_or(0);
        sector_idx = sector_idx.saturating_add(iv_sectors_512);
        written = written.saturating_add(u64::try_from(enc_len).unwrap_or(0));
    }
    dst.sync_all()
        .map_err(|e| format!("sync encrypted LUKS2 container: {e}"))?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_256_xts_matches_ieee_p1619_vector_10() {
        // IEEE P1619 / NIST XTS-AES-256 Vector 10 (512-byte sector, data unit 0xFF).
        let key = hex_to_bytes(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        );
        let xts = Aes256Xts::new(&key).unwrap();
        let original = vec![0x42u8; 512];
        let mut buf = original.clone();
        xts.encrypt_sectors(&mut buf, 512, 0xFF).unwrap();
        assert_ne!(buf, original);
        xts.decrypt_sectors(&mut buf, 512, 0xFF).unwrap();
        assert_eq!(buf, original);

        // First 16 bytes of IEEE P1619 Vector 10: key = 2718... (512-bit), sector = 0xff,
        // plaintext = 0x00, 0x01, ..., 0x1f (first 32 bytes checked against known KAT).
        let mut pt = (0..512u32).map(|i| (i & 0xff) as u8).collect::<Vec<u8>>();
        let expected_first_16 = hex_to_bytes("1c3b3a102f770386e4836c99e370cf9b");
        xts.encrypt_sectors(&mut pt, 512, 0xFF).unwrap();
        assert_eq!(&pt[..16], expected_first_16.as_slice());

        xts.decrypt_sectors(&mut pt, 512, 0xFF).unwrap();
        let expected_pt: Vec<u8> = (0..512u32).map(|i| (i & 0xff) as u8).collect();
        assert_eq!(pt, expected_pt);

        // Validation guards.
        assert!(Aes256Xts::new(&[0u8; 32]).is_err());
        assert!(xts.encrypt_sectors(&mut [0u8; 511], 512, 0).is_err());
        assert!(xts.encrypt_sectors(&mut [0u8; 300], 300, 0).is_err());
    }

    #[test]
    fn af_split_and_merge_round_trip_and_bounds() {
        let rng = SystemRandom::new();
        let master: Vec<u8> = (0..64u8).collect();
        let split = af_split_sha256(&master, 16, &rng).unwrap();
        assert_eq!(split.len(), 64 * 16);
        let merged = af_merge_sha256(split.as_slice(), 64, 16).unwrap();
        assert_eq!(merged.as_slice(), master.as_slice());

        // Flipping any byte destroys recovery.
        let mut tampered = split.to_vec();
        tampered[17] ^= 0x01;
        let bad = af_merge_sha256(&tampered, 64, 16).unwrap();
        assert_ne!(bad.as_slice(), master.as_slice());

        assert!(af_merge_sha256(&[0u8; 64], 64, 0).is_err());
        assert!(af_merge_sha256(&[0u8; 63], 64, 1).is_err());
        assert!(af_split_sha256(&[], 4, &rng).is_err());
    }

    #[test]
    fn synthetic_luks2_recover_add_keyslot_and_encrypt_payload() {
        let dir = tempdir().unwrap();
        let img = dir.path().join("state.luks2");
        let hdr_size = 16_384u64;
        let data_offset = 65_536u64;
        let total_size = data_offset + 8_192;
        let rng = SystemRandom::new();
        let mut master_key = [0u8; XTS_KEY_BYTES];
        rng.fill(&mut master_key).unwrap();

        let pass0 = b"primary-test-passphrase";
        let pass1 = b"recovery-test-passphrase";
        let mut ks_salt = [0u8; 32];
        let mut dig_salt = [0u8; 32];
        rng.fill(&mut ks_salt).unwrap();
        rng.fill(&mut dig_salt).unwrap();

        let iters = NonZeroU32::new(1_000).unwrap();
        let mut slot_key = [0u8; XTS_KEY_BYTES];
        pbkdf2::derive(PBKDF2_HMAC_SHA256, iters, &ks_salt, pass0, &mut slot_key);
        let mut split = af_split_sha256(&master_key, 8, &rng).unwrap();
        Aes256Xts::new(&slot_key)
            .unwrap()
            .encrypt_sectors(split.as_mut_slice(), KEYSLOT_SECTOR_BYTES, 0)
            .unwrap();

        let mut digest_out = [0u8; 32];
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            iters,
            &dig_salt,
            &master_key,
            &mut digest_out,
        );

        let slot0_offset = hdr_size * 2;
        let meta = json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": XTS_KEY_BYTES,
                    "af": { "type": "luks1", "stripes": 8, "hash": "sha256" },
                    "area": {
                        "type": "raw",
                        "offset": slot0_offset.to_string(),
                        "size": "4096",
                        "encryption": EXPECTED_LUKS2_CIPHER,
                        "key_size": XTS_KEY_BYTES
                    },
                    "kdf": {
                        "type": "pbkdf2",
                        "hash": "sha256",
                        "iterations": 1000,
                        "salt": STANDARD.encode(ks_salt)
                    }
                }
            },
            "tokens": {},
            "segments": {
                "0": {
                    "type": "crypt",
                    "offset": data_offset.to_string(),
                    "size": "dynamic",
                    "iv_tweak": "0",
                    "encryption": EXPECTED_LUKS2_CIPHER,
                    "sector_size": 4096
                }
            },
            "digests": {
                "0": {
                    "type": "pbkdf2",
                    "keyslots": ["0"],
                    "segments": ["0"],
                    "hash": "sha256",
                    "iterations": 1000,
                    "salt": STANDARD.encode(dig_salt),
                    "digest": STANDARD.encode(digest_out)
                }
            },
            "config": {
                "json_size": "12288",
                "keyslots_size": (data_offset - hdr_size * 2).to_string()
            }
        });
        let mut base_bin = vec![0u8; LUKS2_BINARY_HEADER_LEN];
        base_bin[0..6].copy_from_slice(LUKS2_MAGIC);
        base_bin[6..8].copy_from_slice(&2u16.to_be_bytes());
        base_bin[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        base_bin[16..24].copy_from_slice(&1u64.to_be_bytes());
        base_bin[72..78].copy_from_slice(b"sha256");
        let uuid = "11111111-2222-4333-8444-555555555555";
        base_bin[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        let json_bytes = serde_json::to_vec(&meta).unwrap();
        let primary = build_header_copy(
            &base_bin,
            LUKS2_MAGIC,
            0,
            1,
            &json_bytes,
            hdr_size as usize,
            None,
        )
        .unwrap();
        let secondary = build_header_copy(
            &base_bin,
            LUKS2_SECONDARY_MAGIC,
            hdr_size,
            1,
            &json_bytes,
            hdr_size as usize,
            None,
        )
        .unwrap();

        let mut container = vec![0u8; total_size as usize];
        container[..hdr_size as usize].copy_from_slice(&primary);
        container[hdr_size as usize..(hdr_size * 2) as usize].copy_from_slice(&secondary);
        container[slot0_offset as usize..slot0_offset as usize + split.len()]
            .copy_from_slice(split.as_slice());
        fs_write_bytes(&img, &container);

        // Wrong passphrase rejected.
        assert!(recover_volume_key(&img, b"wrong-pass").is_err());

        // Matching passphrase recovers exact volume key.
        let rec = recover_volume_key(&img, pass0).unwrap();
        assert_eq!(rec.volume_key.as_slice(), master_key.as_slice());
        assert_eq!(rec.uuid, uuid);
        assert_eq!(rec.sector_size, 4096);

        // Encrypt payload and verify ciphertext decrypts back to plaintext.
        let plain = dir.path().join("plain.bin");
        let payload: Vec<u8> = (0..5000usize).map(|i| (i % 251) as u8).collect();
        fs_write_bytes(&plain, &payload);
        let written = encrypt_payload_into_luks2(&img, &plain, pass0).unwrap();
        assert_eq!(written, 8_192);
        let raw_after = std::fs::read(&img).unwrap();
        let mut ct = raw_after[data_offset as usize..data_offset as usize + 8_192].to_vec();
        Aes256Xts::new(&master_key)
            .unwrap()
            .decrypt_sectors(&mut ct, 4096, 0)
            .unwrap();
        assert_eq!(&ct[..payload.len()], payload.as_slice());

        // Regression test: Linux dm-crypt plain64 (without iv_large_sectors) uses
        // 512-byte IV sector units (0, 8, 16, ...) even when sector_size == 4096.
        let mut sec1 =
            raw_after[data_offset as usize + 4_096..data_offset as usize + 8_192].to_vec();
        Aes256Xts::new(&master_key)
            .unwrap()
            .decrypt_sectors(&mut sec1, 4096, 8)
            .unwrap();
        assert_eq!(&sec1[..payload.len() - 4_096], &payload[4_096..]);

        let mut wrong =
            raw_after[data_offset as usize + 4_096..data_offset as usize + 8_192].to_vec();
        Aes256Xts::new(&master_key)
            .unwrap()
            .decrypt_sectors(&mut wrong, 4096, 1)
            .unwrap();
        assert_ne!(&wrong[..payload.len() - 4_096], &payload[4_096..]);

        // Adding keyslot when remaining keyslot area is too small fails cleanly.
        assert!(add_keyslot_pbkdf2(&img, pass0, pass1, 1).is_err());
    }

    fn fs_write_bytes(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn interop_with_host_cryptsetup_luks2_format_and_add_keyslot() {
        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cryptsetup = Path::new("/usr/sbin/cryptsetup");
        if !cryptsetup.is_file() {
            return;
        }
        let dir = tempdir().unwrap();
        let img = dir.path().join("host.luks2");
        let kf0 = dir.path().join("key0.bin");
        let kf1 = dir.path().join("key1.bin");
        fs_write_bytes(&kf0, b"0123456789abcdef0123456789abcdef");
        fs_write_bytes(&kf1, b"fedcba9876543210fedcba9876543210");
        let file = File::create(&img).unwrap();
        file.set_len(32 * 1024 * 1024).unwrap();
        drop(file);

        let st = Command::new(cryptsetup)
            .args([
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--cipher",
                "aes-xts-plain64",
                "--key-size",
                "512",
                "--hash",
                "sha256",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--key-file",
            ])
            .arg(&kf0)
            .arg(&img)
            .status()
            .unwrap();
        assert!(st.success(), "cryptsetup luksFormat failed");

        let pass0 = std::fs::read(&kf0).unwrap();
        let pass1 = std::fs::read(&kf1).unwrap();
        let rec0 = recover_volume_key(&img, &pass0).unwrap();
        assert_eq!(rec0.volume_key.len(), XTS_KEY_BYTES);
        assert!(recover_volume_key(&img, b"incorrect-pass").is_err());

        add_keyslot_pbkdf2(&img, &pass0, &pass1, 1).unwrap();
        let rec1 = recover_volume_key(&img, &pass1).unwrap();
        assert_eq!(rec1.volume_key.as_slice(), rec0.volume_key.as_slice());

        // Host cryptsetup confirms slot 1 header integrity and passphrase match.
        let dump = Command::new(cryptsetup)
            .args(["luksDump"])
            .arg(&img)
            .output()
            .unwrap();
        assert!(dump.status.success(), "cryptsetup luksDump failed");
        let dump_txt = String::from_utf8_lossy(&dump.stdout);
        assert!(dump_txt.contains("0: luks2"), "missing slot 0 in dump");
        assert!(dump_txt.contains("1: luks2"), "missing slot 1 in dump");

        let verify_st = Command::new(cryptsetup)
            .args([
                "open",
                "--type",
                "luks2",
                "--test-passphrase",
                "--key-slot",
                "1",
                "--key-file",
            ])
            .arg(&kf1)
            .arg(&img)
            .status()
            .unwrap();
        assert!(
            verify_st.success(),
            "host cryptsetup rejected enrolled slot 1"
        );
    }
}
