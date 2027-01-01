// SPDX-License-Identifier: Apache-2.0
//! Pure safe-Rust LUKS2 container formatter (`PBKDF2-SHA256`, `AES-256-XTS-plain64`,
//! official LUKS2 on-disk specification v1.1.1 offsets) for `ibitus-install` (`fike/monangar#12`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use zeroize::Zeroizing;

use crate::luks::{EXPECTED_LUKS2_CIPHER, LUKS2_BINARY_HEADER_LEN, LUKS2_MAGIC};
use crate::luks2_crypto::{
    Aes256Xts, DEFAULT_AF_STRIPES, KEYSLOT_SECTOR_BYTES, LUKS2_CSUM_END, LUKS2_CSUM_OFFSET,
    LUKS2_CSUM_ZERO_END, LUKS2_SECONDARY_MAGIC, MAX_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS,
    STREAM_CHUNK_BYTES, XTS_KEY_BYTES, af_split_sha256, compute_header_csum, is_valid_sector_size,
};

/// Standard LUKS2 header area size (binary 4 KiB + JSON 12 KiB = 16 KiB).
pub const LUKS2_FORMAT_HDR_SIZE: u64 = 16_384;
/// Default offset of segment `"0"` encrypted data area (16 MiB).
pub const LUKS2_DEFAULT_DATA_OFFSET: u64 = 16 * 1024 * 1024;
/// Default PBKDF2-HMAC-SHA256 iteration count for newly formatted containers.
pub const LUKS2_DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;
/// Official LUKS2 v1.1.1 binary header field offset for the 64-byte header salt.
const SPEC_LUKS2_SALT_OFFSET: usize = 104;
const SPEC_LUKS2_SALT_END: usize = 168;
/// Official LUKS2 v1.1.1 binary header field offset for the 8-byte `hdr_offset`.
const SPEC_LUKS2_HDR_OFFSET_FIELD: usize = 256;
const SPEC_LUKS2_LABEL_OFFSET: usize = 24;
const SPEC_LUKS2_LABEL_MAX: usize = 48;
const SPEC_LUKS2_CSUM_ALG_OFFSET: usize = 72;
const SPEC_LUKS2_UUID_OFFSET: usize = 168;

/// Parameters controlling pure safe-Rust LUKS2 container formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2FormatParams {
    /// LUKS2 binary header label (max 47 ASCII bytes).
    pub label: String,
    /// Offset of encrypted data segment `"0"` from partition start (must be >= 2 MiB, 4 KiB aligned).
    pub data_offset: u64,
    /// Encrypted data sector size (512, 1024, 2048, or 4096).
    pub sector_size: u32,
    /// PBKDF2-HMAC-SHA256 iteration count for keyslot 0 and volume-key digest.
    pub pbkdf2_iterations: u32,
    /// LUKS1 Anti-Forensic splitter stripe count (default `4000`).
    pub af_stripes: usize,
}

impl Default for Luks2FormatParams {
    fn default() -> Self {
        Self {
            label: "ibitus-state".to_owned(),
            data_offset: LUKS2_DEFAULT_DATA_OFFSET,
            sector_size: 4_096,
            pbkdf2_iterations: LUKS2_DEFAULT_PBKDF2_ITERATIONS,
            af_stripes: DEFAULT_AF_STRIPES,
        }
    }
}

fn generate_uuid_v4(rng: &SystemRandom) -> Result<String, String> {
    let mut b = [0u8; 16];
    rng.fill(&mut b)
        .map_err(|_| "CSPRNG failure generating LUKS2 UUID".to_owned())?;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn align_up_4096(v: u64) -> Result<u64, String> {
    v.checked_add(4_095)
        .map(|n| n & !4_095u64)
        .ok_or_else(|| "alignment overflow".to_owned())
}

fn build_spec_header_copy(
    magic: &[u8; 6],
    hdr_offset: u64,
    label: &str,
    uuid: &str,
    salt: &[u8; 64],
    json_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let hdr_usize = usize::try_from(LUKS2_FORMAT_HDR_SIZE)
        .map_err(|_| "LUKS2 header size overflow".to_owned())?;
    let max_json = hdr_usize.saturating_sub(LUKS2_BINARY_HEADER_LEN);
    if json_bytes.len() > max_json {
        return Err(format!(
            "LUKS2 JSON metadata ({} B) exceeds metadata area ({max_json} B)",
            json_bytes.len()
        ));
    }
    let mut out = vec![0u8; hdr_usize];
    out[0..6].copy_from_slice(magic);
    out[6..8].copy_from_slice(&2u16.to_be_bytes());
    out[8..16].copy_from_slice(&LUKS2_FORMAT_HDR_SIZE.to_be_bytes());
    out[16..24].copy_from_slice(&1u64.to_be_bytes()); // seqid = 1
    let label_bytes = label.as_bytes();
    let label_len = label_bytes
        .len()
        .min(SPEC_LUKS2_LABEL_MAX.saturating_sub(1));
    out[SPEC_LUKS2_LABEL_OFFSET..SPEC_LUKS2_LABEL_OFFSET + label_len]
        .copy_from_slice(&label_bytes[..label_len]);
    out[SPEC_LUKS2_CSUM_ALG_OFFSET..SPEC_LUKS2_CSUM_ALG_OFFSET + 6].copy_from_slice(b"sha256");
    out[SPEC_LUKS2_SALT_OFFSET..SPEC_LUKS2_SALT_END].copy_from_slice(salt);
    let uuid_bytes = uuid.as_bytes();
    out[SPEC_LUKS2_UUID_OFFSET..SPEC_LUKS2_UUID_OFFSET + uuid_bytes.len()]
        .copy_from_slice(uuid_bytes);
    out[SPEC_LUKS2_HDR_OFFSET_FIELD..SPEC_LUKS2_HDR_OFFSET_FIELD + 8]
        .copy_from_slice(&hdr_offset.to_be_bytes());
    out[LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + json_bytes.len()]
        .copy_from_slice(json_bytes);
    out[LUKS2_CSUM_OFFSET..LUKS2_CSUM_ZERO_END].fill(0);
    let csum = compute_header_csum(&out)?;
    out[LUKS2_CSUM_OFFSET..LUKS2_CSUM_END].copy_from_slice(&csum);
    Ok(out)
}

/// Formats a fresh LUKS2 container at byte range `[region_offset, region_offset + region_len)`
/// using official LUKS2 v1.1.1 header offsets and returns `(uuid, volume_key)`.
pub fn format_luks2_at_offset(
    file: &mut File,
    region_offset: u64,
    region_len: u64,
    passphrase: &[u8],
    params: &Luks2FormatParams,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    if passphrase.is_empty() {
        return Err("LUKS2 passphrase must not be empty".to_owned());
    }
    if !is_valid_sector_size(params.sector_size as usize) {
        return Err(format!("invalid LUKS2 sector_size {}", params.sector_size));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&params.pbkdf2_iterations) {
        return Err(format!(
            "LUKS2 PBKDF2 iterations {} out of range ({MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS})",
            params.pbkdf2_iterations
        ));
    }
    if params.af_stripes == 0 || params.af_stripes > 16_384 {
        return Err(format!("invalid AF stripes {}", params.af_stripes));
    }
    if !params.data_offset.is_multiple_of(4_096) {
        return Err("LUKS2 data_offset must be 4096-byte aligned".to_owned());
    }
    let split_len = params
        .af_stripes
        .checked_mul(XTS_KEY_BYTES)
        .ok_or_else(|| "AF split length overflow".to_owned())?;
    let area_size = align_up_4096(u64::try_from(split_len).unwrap_or(0))?;
    let keyslot_offset = LUKS2_FORMAT_HDR_SIZE * 2;
    let keyslots_size = params
        .data_offset
        .checked_sub(keyslot_offset)
        .ok_or_else(|| "LUKS2 data_offset too small for headers".to_owned())?;
    if area_size > keyslots_size {
        return Err("LUKS2 data_offset too small for keyslot area".to_owned());
    }
    if region_len < params.data_offset.saturating_add(65_536) {
        return Err(format!(
            "LUKS2 region ({region_len} B) too small for data_offset {} B",
            params.data_offset
        ));
    }

    let rng = SystemRandom::new();
    let uuid = generate_uuid_v4(&rng)?;
    let vk_bytes = aws_lc_rs::rand::generate::<[u8; XTS_KEY_BYTES]>(&rng)
        .map_err(|_| "CSPRNG failure generating LUKS2 volume key".to_owned())?
        .expose();
    let volume_key = Zeroizing::new(vk_bytes.to_vec());

    let ks_salt = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .map_err(|_| "CSPRNG failure generating keyslot salt".to_owned())?
        .expose();
    let dig_salt = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .map_err(|_| "CSPRNG failure generating digest salt".to_owned())?
        .expose();
    let pri_salt = aws_lc_rs::rand::generate::<[u8; 64]>(&rng)
        .map_err(|_| "CSPRNG failure generating primary header salt".to_owned())?
        .expose();
    let sec_salt = aws_lc_rs::rand::generate::<[u8; 64]>(&rng)
        .map_err(|_| "CSPRNG failure generating secondary header salt".to_owned())?
        .expose();

    let iters = NonZeroU32::new(params.pbkdf2_iterations)
        .ok_or_else(|| "invalid PBKDF2 iteration count".to_owned())?;
    let mut slot_key = Zeroizing::new(vec![0u8; XTS_KEY_BYTES]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        &ks_salt,
        passphrase,
        slot_key.as_mut_slice(),
    );

    let mut split_buf = af_split_sha256(volume_key.as_slice(), params.af_stripes, &rng)?;
    let xts = Aes256Xts::new(slot_key.as_slice())?;
    xts.encrypt_sectors(split_buf.as_mut_slice(), KEYSLOT_SECTOR_BYTES, 0)?;

    let mut vk_digest = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        &dig_salt,
        volume_key.as_slice(),
        &mut vk_digest,
    );

    let json_size = LUKS2_FORMAT_HDR_SIZE - u64::try_from(LUKS2_BINARY_HEADER_LEN).unwrap_or(4096);
    let meta = json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": XTS_KEY_BYTES,
                "af": {
                    "type": "luks1",
                    "stripes": params.af_stripes,
                    "hash": "sha256"
                },
                "area": {
                    "type": "raw",
                    "offset": keyslot_offset.to_string(),
                    "size": area_size.to_string(),
                    "encryption": EXPECTED_LUKS2_CIPHER,
                    "key_size": XTS_KEY_BYTES
                },
                "kdf": {
                    "type": "pbkdf2",
                    "hash": "sha256",
                    "iterations": params.pbkdf2_iterations,
                    "salt": STANDARD.encode(ks_salt)
                }
            }
        },
        "tokens": {},
        "segments": {
            "0": {
                "type": "crypt",
                "offset": params.data_offset.to_string(),
                "size": "dynamic",
                "iv_tweak": "0",
                "encryption": EXPECTED_LUKS2_CIPHER,
                "sector_size": params.sector_size
            }
        },
        "digests": {
            "0": {
                "type": "pbkdf2",
                "keyslots": ["0"],
                "segments": ["0"],
                "hash": "sha256",
                "iterations": params.pbkdf2_iterations,
                "salt": STANDARD.encode(dig_salt),
                "digest": STANDARD.encode(vk_digest)
            }
        },
        "config": {
            "json_size": json_size.to_string(),
            "keyslots_size": keyslots_size.to_string()
        }
    });
    let json_bytes = serde_json::to_vec(&meta).map_err(|e| format!("serialize LUKS2 JSON: {e}"))?;
    let primary =
        build_spec_header_copy(LUKS2_MAGIC, 0, &params.label, &uuid, &pri_salt, &json_bytes)?;
    let secondary = build_spec_header_copy(
        LUKS2_SECONDARY_MAGIC,
        LUKS2_FORMAT_HDR_SIZE,
        &params.label,
        &uuid,
        &sec_salt,
        &json_bytes,
    )?;

    file.seek(SeekFrom::Start(region_offset + keyslot_offset))
        .map_err(|e| format!("seek LUKS2 keyslot area: {e}"))?;
    file.write_all(split_buf.as_slice())
        .map_err(|e| format!("write LUKS2 keyslot area: {e}"))?;
    // Write trailing zero padding up to area_size when split_len is not 4096-aligned.
    let pad_bytes = usize::try_from(area_size)
        .unwrap_or(split_buf.len())
        .saturating_sub(split_buf.len());
    if pad_bytes > 0 {
        file.write_all(&vec![0u8; pad_bytes])
            .map_err(|e| format!("pad LUKS2 keyslot area: {e}"))?;
    }
    file.seek(SeekFrom::Start(region_offset))
        .map_err(|e| format!("seek primary LUKS2 header: {e}"))?;
    file.write_all(&primary)
        .map_err(|e| format!("write primary LUKS2 header: {e}"))?;
    file.seek(SeekFrom::Start(region_offset + LUKS2_FORMAT_HDR_SIZE))
        .map_err(|e| format!("seek secondary LUKS2 header: {e}"))?;
    file.write_all(&secondary)
        .map_err(|e| format!("write secondary LUKS2 header: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync formatted LUKS2 container: {e}"))?;
    Ok((uuid, volume_key))
}

/// Streams `plaintext_path` encrypted with `volume_key` (`aes-xts-plain64`) into the LUKS2
/// data segment located at `region_offset + data_offset`.
pub fn encrypt_stream_into_luks2_at_offset(
    dst: &mut File,
    region_offset: u64,
    region_len: u64,
    data_offset: u64,
    sector_size: u32,
    volume_key: &[u8],
    plaintext_path: &Path,
) -> Result<u64, String> {
    let ss_usize = usize::try_from(sector_size).map_err(|_| "sector size overflow".to_owned())?;
    if !is_valid_sector_size(ss_usize) {
        return Err(format!("invalid data segment sector_size {sector_size}"));
    }
    let max_payload = region_len
        .checked_sub(data_offset)
        .ok_or_else(|| "LUKS2 data_offset exceeds region length".to_owned())?;
    let mut src = File::open(plaintext_path)
        .map_err(|e| format!("open plaintext '{}': {e}", plaintext_path.display()))?;
    let plain_len = src
        .metadata()
        .map_err(|e| format!("stat plaintext '{}': {e}", plaintext_path.display()))?
        .len();
    let ss_u64 = u64::from(sector_size);
    let padded_len = if plain_len.is_multiple_of(ss_u64) {
        plain_len
    } else {
        plain_len
            .checked_add(ss_u64 - (plain_len % ss_u64))
            .ok_or_else(|| "padded payload overflow".to_owned())?
    };
    if padded_len > max_payload {
        return Err(format!(
            "plaintext payload ({padded_len} B) exceeds LUKS2 data segment ({max_payload} B)"
        ));
    }

    let xts = Aes256Xts::new(volume_key)?;
    dst.seek(SeekFrom::Start(region_offset + data_offset))
        .map_err(|e| format!("seek LUKS2 data offset: {e}"))?;

    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sector_idx = 0u64;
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
        let rem = filled % ss_usize;
        let enc_len = if rem == 0 {
            filled
        } else {
            let pad = ss_usize - rem;
            buf[filled..filled + pad].fill(0);
            filled + pad
        };
        xts.encrypt_sectors(&mut buf[..enc_len], ss_usize, sector_idx)?;
        dst.write_all(&buf[..enc_len])
            .map_err(|e| format!("write encrypted LUKS2 payload: {e}"))?;
        sector_idx = sector_idx.saturating_add(u64::try_from(enc_len / 512).unwrap_or(0));
        written = written.saturating_add(u64::try_from(enc_len).unwrap_or(0));
    }
    dst.sync_all()
        .map_err(|e| format!("sync encrypted LUKS2 data: {e}"))?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;
    use crate::luks::read_luks2_header_from_path;
    use crate::luks2_crypto::{add_keyslot_pbkdf2, recover_volume_key};

    #[test]
    fn format_encrypt_round_trip_and_cryptsetup_luksdump_compatibility() {
        let dir = tempdir().unwrap();
        let img = dir.path().join("state.luks2");
        let plain = dir.path().join("state.ext4");
        let rng = SystemRandom::new();
        let mut payload = vec![0u8; 65_536 + 123];
        rng.fill(&mut payload).unwrap();
        std::fs::write(&plain, &payload).unwrap();

        let pass = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose();
        let wrong_pass = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose();
        let extra_pass = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose();

        let total = 20u64 * 1024 * 1024;
        let mut f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        f.set_len(total).unwrap();
        let params = Luks2FormatParams {
            pbkdf2_iterations: 1_000,
            ..Luks2FormatParams::default()
        };
        let (uuid, vk) = format_luks2_at_offset(&mut f, 0, total, &pass, &params).unwrap();
        let written = encrypt_stream_into_luks2_at_offset(
            &mut f,
            0,
            total,
            params.data_offset,
            params.sector_size,
            vk.as_slice(),
            &plain,
        )
        .unwrap();
        assert_eq!(written, 69_632);
        drop(f);

        let hdr = read_luks2_header_from_path(&img).unwrap();
        assert_eq!(hdr.uuid, uuid);
        let recovered = recover_volume_key(&img, &pass).unwrap();
        assert_eq!(recovered.volume_key.as_slice(), vk.as_slice());
        assert_eq!(recovered.data_offset, params.data_offset);
        assert!(recover_volume_key(&img, &wrong_pass).is_err());

        // Decrypt data segment and verify exact plaintext match.
        let mut verify_f = File::open(&img).unwrap();
        verify_f.seek(SeekFrom::Start(params.data_offset)).unwrap();
        let mut enc = vec![0u8; written as usize];
        verify_f.read_exact(&mut enc).unwrap();
        Aes256Xts::new(recovered.volume_key.as_slice())
            .unwrap()
            .decrypt_sectors(&mut enc, 4_096, 0)
            .unwrap();
        assert_eq!(&enc[..payload.len()], payload.as_slice());

        // Verify upstream cryptsetup accepts the formatted header verbatim when installed.
        if Path::new("/usr/sbin/cryptsetup").exists() || Path::new("/sbin/cryptsetup").exists() {
            let out = Command::new("cryptsetup")
                .args(["luksDump", &img.display().to_string()])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "cryptsetup luksDump failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let dump = String::from_utf8_lossy(&out.stdout);
            assert!(dump.lines().any(|l| {
                let compact: String = l.split_whitespace().collect();
                compact == "Version:2"
            }));
            assert!(dump.contains("aes-xts-plain64"));
            assert!(dump.contains(&uuid));
        }

        // Verify pure-Rust keyslot addition succeeds on formatted header.
        add_keyslot_pbkdf2(&img, &pass, &extra_pass, 1).unwrap();
        let rec2 = recover_volume_key(&img, &extra_pass).unwrap();
        assert_eq!(rec2.volume_key.as_slice(), vk.as_slice());
    }

    #[test]
    fn format_validates_inputs() {
        let dir = tempdir().unwrap();
        let img = dir.path().join("tiny.luks2");
        let mut f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        f.set_len(1024 * 1024).unwrap();
        let params = Luks2FormatParams::default();
        let rand_pw = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
            .unwrap()
            .expose();
        assert!(format_luks2_at_offset(&mut f, 0, 1024 * 1024, b"", &params).is_err());
        assert!(format_luks2_at_offset(&mut f, 0, 1024 * 1024, &rand_pw, &params).is_err());
    }
}
