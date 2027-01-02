// SPDX-License-Identifier: Apache-2.0
//! Synchronous LUKS2 primary and secondary binary header and JSON metadata validation.

use std::io::{Seek, SeekFrom};

use super::*;

/// Candidate byte offsets scanned for a LUKS2 secondary (`SKUL\xba\xbe`) backup header.
const LUKS2_SECONDARY_OFFSETS: &[u64] = &[
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000,
];

/// Parses and SHA-256-verifies a LUKS2 primary binary header and JSON metadata area.
pub fn parse_luks2_header(raw: &[u8]) -> Result<Luks2HeaderInfo, LuksError> {
    parse_luks2_header_at_offset(raw, 0)
}

fn parse_luks2_header_at_offset(
    raw: &[u8],
    expected_offset: u64,
) -> Result<Luks2HeaderInfo, LuksError> {
    if raw.len() < LUKS2_BINARY_HEADER_LEN {
        return Err(LuksError::InvalidHeader(
            "header shorter than 4096 bytes".to_owned(),
        ));
    }
    let expected_magic = if expected_offset == 0 {
        LUKS2_MAGIC
    } else {
        LUKS2_SECONDARY_MAGIC
    };
    let magic = raw
        .get(0..6)
        .ok_or_else(|| LuksError::InvalidHeader("missing magic".to_owned()))?;
    if magic != expected_magic {
        return Err(LuksError::InvalidHeader("bad LUKS2 magic".to_owned()));
    }
    let version = read_u16_be(raw, 6).ok_or_else(|| LuksError::InvalidHeader("version".into()))?;
    if version != 2 {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS version {version} (expected 2)"
        )));
    }
    let hdr_size_u64 =
        read_u64_be(raw, 8).ok_or_else(|| LuksError::InvalidHeader("hdr_size".into()))?;
    let max_u64 = u64::try_from(MAX_LUKS2_HEADER_BYTES).unwrap_or(u64::MAX);
    let min_u64 = u64::try_from(MIN_LUKS2_HEADER_BYTES).unwrap_or(16_384);
    if hdr_size_u64 < min_u64 || hdr_size_u64 > max_u64 || !hdr_size_u64.is_power_of_two() {
        return Err(LuksError::InvalidHeader(format!(
            "invalid LUKS2 hdr_size {hdr_size_u64}"
        )));
    }
    let hdr_size = usize::try_from(hdr_size_u64)
        .map_err(|_| LuksError::InvalidHeader("hdr_size overflow".to_owned()))?;
    if raw.len() < hdr_size {
        return Err(LuksError::InvalidHeader(format!(
            "header buffer ({}) smaller than declared hdr_size ({hdr_size})",
            raw.len()
        )));
    }
    // LUKS2 binary header `hdr_offset` sits at byte offset 256..264 (label is 24..72).
    let hdr_offset =
        read_u64_be(raw, 256).ok_or_else(|| LuksError::InvalidHeader("hdr_offset".into()))?;
    if hdr_offset != expected_offset {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 hdr_offset {hdr_offset} does not match expected offset {expected_offset}"
        )));
    }

    let csum_alg = read_nul_ascii(raw, 72, 104)?;
    if csum_alg != "sha256" {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS2 csum_alg '{csum_alg}' (expected 'sha256')"
        )));
    }

    let stored_csum = raw
        .get(448..480)
        .ok_or_else(|| LuksError::InvalidHeader("missing checksum field".to_owned()))?;
    let prefix = raw
        .get(..448)
        .ok_or_else(|| LuksError::InvalidHeader("missing header prefix".to_owned()))?;
    let suffix = raw
        .get(512..hdr_size)
        .ok_or_else(|| LuksError::InvalidHeader("missing header suffix".to_owned()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(prefix);
    for _ in 0..64u8 {
        ctx.update(&[0u8]);
    }
    ctx.update(suffix);
    let computed = ctx.finish();
    if computed.as_ref() != stored_csum {
        return Err(LuksError::InvalidHeader(
            "LUKS2 SHA-256 header checksum mismatch".to_owned(),
        ));
    }

    let label = read_nul_ascii(raw, 24, 72)?;
    let uuid = read_nul_ascii(raw, 168, 208)?;
    if uuid.is_empty() {
        return Err(LuksError::InvalidHeader("missing LUKS2 UUID".to_owned()));
    }

    let json_area = raw
        .get(LUKS2_BINARY_HEADER_LEN..hdr_size)
        .ok_or_else(|| LuksError::InvalidHeader("missing JSON metadata area".to_owned()))?;
    let trimmed_end = json_area
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_area.len());
    let json_slice = json_area
        .get(..trimmed_end)
        .ok_or_else(|| LuksError::InvalidHeader("JSON trim out of bounds".to_owned()))?;
    let meta: serde_json::Value = serde_json::from_slice(json_slice)
        .map_err(|e| LuksError::InvalidHeader(format!("invalid JSON area: {e}")))?;

    let cipher = meta
        .get("segments")
        .and_then(|s| s.get("0"))
        .and_then(|s0| s0.get("encryption"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    if cipher != EXPECTED_LUKS2_CIPHER {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS2 cipher '{cipher}' (expected '{EXPECTED_LUKS2_CIPHER}')"
        )));
    }

    let mut active_keyslots = Vec::new();
    if let Some(slots) = meta.get("keyslots").and_then(serde_json::Value::as_object) {
        for slot_name in slots.keys() {
            if let Ok(idx) = slot_name.parse::<u32>() {
                active_keyslots.push(idx);
            }
        }
        active_keyslots.sort_unstable();
    }

    let mut tpm2_pcrs = Vec::new();
    if let Some(tokens) = meta.get("tokens").and_then(serde_json::Value::as_object) {
        for val in tokens.values() {
            if val.get("type").and_then(serde_json::Value::as_str) == Some("ibitus-tpm2")
                && let Some(arr) = val.get("pcr_indices").and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    if let Some(n) = item.as_u64()
                        && let Ok(p) = u8::try_from(n)
                        && p < 24
                        && !tpm2_pcrs.contains(&p)
                    {
                        tpm2_pcrs.push(p);
                    }
                }
                tpm2_pcrs.sort_unstable();
                break;
            }
        }
    }

    Ok(Luks2HeaderInfo {
        uuid,
        label,
        hdr_size: hdr_size_u64,
        cipher,
        active_keyslots,
        tpm2_pcrs,
    })
}

fn has_magic_v2_at(
    file: &mut File,
    path: &Path,
    offset: u64,
    magic: &[u8; 6],
) -> Result<bool, LuksError> {
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return Ok(false);
    }
    let mut prefix = Vec::with_capacity(8);
    io::Read::by_ref(file)
        .take(8)
        .read_to_end(&mut prefix)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(prefix.len() == 8
        && prefix.get(0..6) == Some(magic.as_slice())
        && read_u16_be(&prefix, 6) == Some(2))
}

fn read_and_parse_header_at(
    file: &mut File,
    path: &Path,
    offset: u64,
) -> Result<Luks2HeaderInfo, LuksError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut buf = Vec::with_capacity(LUKS2_BINARY_HEADER_LEN);
    io::Read::by_ref(file)
        .take(u64::try_from(LUKS2_BINARY_HEADER_LEN).unwrap_or(4_096))
        .read_to_end(&mut buf)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() < LUKS2_BINARY_HEADER_LEN {
        return Err(LuksError::InvalidHeader(
            "device shorter than LUKS2 binary header".to_owned(),
        ));
    }
    let hdr_size_u64 =
        read_u64_be(&buf, 8).ok_or_else(|| LuksError::InvalidHeader("hdr_size".into()))?;
    let max_u64 = u64::try_from(MAX_LUKS2_HEADER_BYTES).unwrap_or(u64::MAX);
    let min_u64 = u64::try_from(MIN_LUKS2_HEADER_BYTES).unwrap_or(16_384);
    if hdr_size_u64 < min_u64 || hdr_size_u64 > max_u64 || !hdr_size_u64.is_power_of_two() {
        return Err(LuksError::InvalidHeader(format!(
            "invalid LUKS2 hdr_size {hdr_size_u64}"
        )));
    }
    let remaining = hdr_size_u64.saturating_sub(u64::try_from(buf.len()).unwrap_or(4_096));
    let mut rest = Vec::with_capacity(usize::try_from(remaining).unwrap_or(0));
    io::Read::by_ref(file)
        .take(remaining)
        .read_to_end(&mut rest)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    buf.extend_from_slice(&rest);
    parse_luks2_header_at_offset(&buf, offset)
}

/// Returns `true` when `path` contains a LUKS2 v2 primary (`LUKS\xba\xbe`) or secondary
/// (`SKUL\xba\xbe`) header marker.
pub fn is_luks2_device(path: &Path) -> Result<bool, LuksError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let st = fstat(&fd).map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    if has_magic_v2_at(&mut file, path, 0, LUKS2_MAGIC)? {
        return Ok(true);
    }
    for &offset in LUKS2_SECONDARY_OFFSETS {
        if has_magic_v2_at(&mut file, path, offset, LUKS2_SECONDARY_MAGIC)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads and verifies the LUKS2 header from a device or image file, falling back to the first
/// valid secondary (`SKUL\xba\xbe`) header when the primary header at offset `0` is corrupted.
pub fn read_luks2_header_from_path(path: &Path) -> Result<Luks2HeaderInfo, LuksError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let st = fstat(&fd).map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let primary_err = match read_and_parse_header_at(&mut file, path, 0) {
        Ok(info) => return Ok(info),
        Err(err) => err,
    };
    for &offset in LUKS2_SECONDARY_OFFSETS {
        if let Ok(info) = read_and_parse_header_at(&mut file, path, offset) {
            return Ok(info);
        }
    }
    Err(primary_err)
}

pub(super) fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*slice.first()?, *slice.get(1)?]))
}

pub(super) fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

pub(super) fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
        *slice.get(4)?,
        *slice.get(5)?,
        *slice.get(6)?,
        *slice.get(7)?,
    ]))
}

pub(super) fn read_nul_ascii(bytes: &[u8], start: usize, end: usize) -> Result<String, LuksError> {
    let slice = bytes
        .get(start..end)
        .ok_or_else(|| LuksError::InvalidHeader("truncated ASCII header field".to_owned()))?;
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = slice
        .get(..nul_pos)
        .ok_or_else(|| LuksError::InvalidHeader("header field trim failed".to_owned()))?;
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|_| LuksError::InvalidHeader("non-UTF8 LUKS2 header field".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn seal_luks2_checksum(buf: &mut [u8]) {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&buf[..448]);
        ctx.update(&[0u8; 64]);
        ctx.update(&buf[512..]);
        buf[448..480].copy_from_slice(ctx.finish().as_ref());
    }

    fn build_valid_header(json: &str) -> Vec<u8> {
        let hdr_size = MIN_LUKS2_HEADER_BYTES;
        let mut buf = vec![0u8; hdr_size];
        buf[0..6].copy_from_slice(LUKS2_MAGIC);
        buf[6..8].copy_from_slice(&2u16.to_be_bytes());
        buf[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        buf[24..34].copy_from_slice(b"ibitus-vol");
        buf[72..78].copy_from_slice(b"sha256");
        buf[168..204].copy_from_slice(b"11111111-2222-3333-4444-555555555555");
        buf[LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + json.len()]
            .copy_from_slice(json.as_bytes());
        seal_luks2_checksum(&mut buf);
        buf
    }

    #[test]
    fn parses_valid_header_and_rejects_every_corruption_mode() {
        let json = format!(
            r#"{{"segments":{{"0":{{"encryption":"{EXPECTED_LUKS2_CIPHER}"}}}},"keyslots":{{"2":{{}},"0":{{}}}},"tokens":{{"0":{{"type":"ibitus-tpm2","pcr_indices":[11,7,7,99]}}}}}}"#
        );
        let valid = build_valid_header(&json);
        let info = parse_luks2_header(&valid).unwrap();
        assert_eq!(info.label, "ibitus-vol");
        assert_eq!(info.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(info.active_keyslots, vec![0, 2]);
        assert_eq!(info.tpm2_pcrs, vec![7, 11]);

        assert!(parse_luks2_header(&[0u8; 100]).is_err());
        let mut bad = valid.clone();
        bad[0] = b'X';
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[7] = 1; // version != 2
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[8..16].copy_from_slice(&12_000u64.to_be_bytes()); // invalid hdr_size
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[8..16].copy_from_slice(&32_768u64.to_be_bytes()); // buffer shorter than hdr_size
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[72..78].copy_from_slice(b"sha512");
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[448] ^= 0xFF; // checksum mismatch
        assert!(parse_luks2_header(&bad).is_err());
        let mut bad = valid.clone();
        bad[168..204].fill(0);
        seal_luks2_checksum(&mut bad);
        assert!(parse_luks2_header(&bad).is_err());

        assert!(parse_luks2_header(&build_valid_header("{not-json")).is_err());
        assert!(
            parse_luks2_header(&build_valid_header(
                r#"{"segments":{"0":{"encryption":"aes-cbc-essiv"}}}"#
            ))
            .is_err()
        );
        assert!(read_nul_ascii(&[0xFF, 0xFE], 0, 2).is_err());
        assert!(read_nul_ascii(&[0x41], 0, 4).is_err());
        assert_eq!(read_u32_be(&[1, 2, 3, 4], 0), Some(0x0102_0304));
        assert_eq!(read_u32_be(&[1, 2], 0), None);

        let dir = tempdir().unwrap();
        let img = dir.path().join("state.luks");
        fs::write(&img, &valid).unwrap();
        assert!(is_luks2_device(&img).unwrap());
        assert_eq!(
            read_luks2_header_from_path(&img).unwrap().label,
            "ibitus-vol"
        );

        let short = dir.path().join("short.img");
        fs::write(&short, b"LUKS").unwrap();
        assert!(!is_luks2_device(&short).unwrap());
        assert!(read_luks2_header_from_path(&short).is_err());

        let mut bad_sz = vec![0u8; LUKS2_BINARY_HEADER_LEN];
        bad_sz[0..6].copy_from_slice(LUKS2_MAGIC);
        bad_sz[6..8].copy_from_slice(&2u16.to_be_bytes());
        bad_sz[8..16].copy_from_slice(&3000u64.to_be_bytes());
        let bad_sz_path = dir.path().join("bad-sz.img");
        fs::write(&bad_sz_path, &bad_sz).unwrap();
        assert!(read_luks2_header_from_path(&bad_sz_path).is_err());

        assert!(is_luks2_device(dir.path()).is_err());
        assert!(read_luks2_header_from_path(dir.path()).is_err());
        let sym = dir.path().join("sym.luks");
        symlink(&img, &sym).unwrap();
        assert!(is_luks2_device(&sym).is_err());
        assert!(read_luks2_header_from_path(&sym).is_err());

        // Corrupted primary header falls back to valid secondary header at 0x4000.
        let mut sec_img = vec![0xFFu8; 0x4000 + MIN_LUKS2_HEADER_BYTES];
        let mut sec_hdr = build_valid_header(&json);
        sec_hdr[0..6].copy_from_slice(LUKS2_SECONDARY_MAGIC);
        sec_hdr[256..264].copy_from_slice(&0x4000u64.to_be_bytes());
        seal_luks2_checksum(&mut sec_hdr);
        sec_img[0x4000..0x4000 + MIN_LUKS2_HEADER_BYTES].copy_from_slice(&sec_hdr);
        let sec_path = dir.path().join("secondary.luks");
        fs::write(&sec_path, &sec_img).unwrap();
        assert!(is_luks2_device(&sec_path).unwrap());
        let sec_info = read_luks2_header_from_path(&sec_path).unwrap();
        assert_eq!(sec_info.label, "ibitus-vol");
        assert_eq!(sec_info.tpm2_pcrs, vec![7, 11]);

        // Mismatched hdr_offset in secondary header is rejected.
        let mut bad_off = sec_hdr.clone();
        bad_off[256..264].copy_from_slice(&0x8000u64.to_be_bytes());
        seal_luks2_checksum(&mut bad_off);
        sec_img[0x4000..0x4000 + MIN_LUKS2_HEADER_BYTES].copy_from_slice(&bad_off);
        fs::write(&sec_path, &sec_img).unwrap();
        assert!(read_luks2_header_from_path(&sec_path).is_err());
    }
}
