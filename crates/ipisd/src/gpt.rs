// SPDX-License-Identifier: Apache-2.0
//! Pure safe-Rust deterministic 6-partition GPT A/B writer and sysfs partition resolver
//! matching `monangar/image/partitions-ab.sfdisk` (`fike/monangar#12`).

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Logical block size assumed for GPT sector geometry (512 bytes).
pub const GPT_SECTOR_SIZE: u64 = 512;
/// First usable LBA after protective MBR (0), primary header (1), and 128-entry array (2..33).
pub const GPT_FIRST_USABLE_LBA: u64 = 2_048;
/// Number of 128-byte partition entries in each GPT table (32 sectors).
pub const GPT_ENTRY_COUNT: usize = 128;
/// Size in bytes of a single GPT partition entry.
pub const GPT_ENTRY_SIZE: usize = 128;
/// Size in sectors of the 128-entry GPT partition array (`128 * 128 / 512 = 32`).
pub const GPT_ARRAY_SECTORS: u64 = 32;
/// Minimum total disk size required for the standard A/B layout (5 GiB).
pub const MIN_AB_DISK_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Default deterministic disk GUID (`monangar/image/partitions-ab.sfdisk`).
pub const DEFAULT_DISK_GUID: &str = "10000000-2000-4000-8000-000000000000";
/// EFI System Partition type GUID.
pub const TYPE_GUID_ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
/// Discoverable Partitions Specification Linux x86-64 Root type GUID.
pub const TYPE_GUID_ROOT_X86_64: &str = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709";
/// Discoverable Partitions Specification Linux x86-64 Root Verity type GUID.
pub const TYPE_GUID_VERITY_X86_64: &str = "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5";
/// Discoverable Partitions Specification Linux LUKS2 state type GUID.
pub const TYPE_GUID_LUKS_STATE: &str = "CA7D7CCB-63ED-4C53-861C-1742536059CC";

/// Standard partition byte sizes matching `monangar/image/partitions-ab.sfdisk`.
pub const ESP_SIZE_BYTES: u64 = 512 * 1024 * 1024;
/// Slot A / B root partition size (2048 MiB).
pub const ROOT_SLOT_SIZE_BYTES: u64 = 2048 * 1024 * 1024;
/// Slot A / B `dm-verity` hash tree partition size (64 MiB).
pub const VERITY_SLOT_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Deterministic disk GUID and 6 partition unique GUIDs for GPT A/B installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartitionIds {
    /// Disk header GUID.
    pub disk_guid: String,
    /// Partition 1 (`ESP`) unique GUID.
    pub esp_guid: String,
    /// Partition 2 (`root-a`) unique GUID.
    pub root_a_guid: String,
    /// Partition 3 (`verity-a`) unique GUID.
    pub verity_a_guid: String,
    /// Partition 4 (`root-b`) unique GUID.
    pub root_b_guid: String,
    /// Partition 5 (`verity-b`) unique GUID.
    pub verity_b_guid: String,
    /// Partition 6 (`state`) unique GUID.
    pub state_guid: String,
}

impl Default for GptPartitionIds {
    fn default() -> Self {
        Self {
            disk_guid: DEFAULT_DISK_GUID.to_owned(),
            esp_guid: "10000000-2000-4000-8000-000000000001".to_owned(),
            root_a_guid: "10000000-2000-4000-8000-000000000002".to_owned(),
            verity_a_guid: "10000000-2000-4000-8000-000000000003".to_owned(),
            root_b_guid: "10000000-2000-4000-8000-000000000004".to_owned(),
            verity_b_guid: "10000000-2000-4000-8000-000000000005".to_owned(),
            state_guid: "10000000-2000-4000-8000-000000000006".to_owned(),
        }
    }
}

/// Byte and LBA bounds of a single GPT partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionSpan {
    /// Human-readable GPT partition label.
    pub name: &'static str,
    /// 1-based partition index.
    pub index: u32,
    /// First LBA (inclusive).
    pub start_lba: u64,
    /// Last LBA (inclusive).
    pub end_lba_inclusive: u64,
    /// Byte offset from disk start.
    pub byte_offset: u64,
    /// Byte length of partition.
    pub byte_len: u64,
}

/// Complete 6-partition GPT A/B geometry computed for a target disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptAbLayout {
    /// Total 512-byte sectors on the disk.
    pub total_lba: u64,
    /// Partition 1: `ESP` (512 MiB).
    pub esp: PartitionSpan,
    /// Partition 2: `root-a` (2048 MiB).
    pub root_a: PartitionSpan,
    /// Partition 3: `verity-a` (64 MiB).
    pub verity_a: PartitionSpan,
    /// Partition 4: `root-b` (2048 MiB).
    pub root_b: PartitionSpan,
    /// Partition 5: `verity-b` (64 MiB).
    pub verity_b: PartitionSpan,
    /// Partition 6: `state` (remainder up to `last_usable_lba`).
    pub state: PartitionSpan,
}

/// Computes standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Encodes an RFC 4122 GUID string into UEFI mixed-endian 16-byte GPT representation.
pub fn parse_gpt_uuid_mixed_endian(raw: &str) -> Result<[u8; 16], String> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() != 5 {
        return Err(format!("invalid GUID '{raw}': expected 5 hyphenated parts"));
    }
    let expected_lens = [8usize, 4, 4, 4, 12];
    for (part, expected) in parts.iter().zip(expected_lens) {
        if part.len() != expected || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid GUID '{raw}'"));
        }
    }
    let d1 = u32::from_str_radix(parts[0], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let d2 = u16::from_str_radix(parts[1], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let d3 = u16::from_str_radix(parts[2], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let d4 = u16::from_str_radix(parts[3], 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4.to_be_bytes());
    for i in 0..6 {
        let hex_pair = parts[4]
            .get(i * 2..i * 2 + 2)
            .ok_or_else(|| format!("invalid GUID '{raw}'"))?;
        out[10 + i] =
            u8::from_str_radix(hex_pair, 16).map_err(|_| format!("invalid GUID '{raw}'"))?;
    }
    Ok(out)
}

fn make_span(
    name: &'static str,
    index: u32,
    start_lba: u64,
    sectors: u64,
) -> Result<PartitionSpan, String> {
    if sectors == 0 {
        return Err(format!("partition '{name}' has zero sectors"));
    }
    let end_lba_inclusive = start_lba
        .checked_add(sectors - 1)
        .ok_or_else(|| format!("partition '{name}' end LBA overflow"))?;
    let byte_offset = start_lba
        .checked_mul(GPT_SECTOR_SIZE)
        .ok_or_else(|| format!("partition '{name}' offset overflow"))?;
    let byte_len = sectors
        .checked_mul(GPT_SECTOR_SIZE)
        .ok_or_else(|| format!("partition '{name}' length overflow"))?;
    Ok(PartitionSpan {
        name,
        index,
        start_lba,
        end_lba_inclusive,
        byte_offset,
        byte_len,
    })
}

/// Computes the standard 6-partition GPT A/B layout (`512M/2048M/64M/2048M/64M/rest`).
pub fn compute_ab_gpt_layout(total_bytes: u64) -> Result<GptAbLayout, String> {
    if total_bytes < MIN_AB_DISK_BYTES {
        return Err(format!(
            "target disk ({total_bytes} B) smaller than minimum {MIN_AB_DISK_BYTES} B for GPT A/B layout"
        ));
    }
    let total_lba = total_bytes / GPT_SECTOR_SIZE;
    let last_usable_lba = total_lba
        .checked_sub(1 + GPT_ARRAY_SECTORS + 1)
        .ok_or_else(|| "disk too small for backup GPT".to_owned())?;
    let mut cur = GPT_FIRST_USABLE_LBA;
    let esp = make_span("ESP", 1, cur, ESP_SIZE_BYTES / GPT_SECTOR_SIZE)?;
    cur = esp.end_lba_inclusive + 1;
    let root_a = make_span("root-a", 2, cur, ROOT_SLOT_SIZE_BYTES / GPT_SECTOR_SIZE)?;
    cur = root_a.end_lba_inclusive + 1;
    let verity_a = make_span("verity-a", 3, cur, VERITY_SLOT_SIZE_BYTES / GPT_SECTOR_SIZE)?;
    cur = verity_a.end_lba_inclusive + 1;
    let root_b = make_span("root-b", 4, cur, ROOT_SLOT_SIZE_BYTES / GPT_SECTOR_SIZE)?;
    cur = root_b.end_lba_inclusive + 1;
    let verity_b = make_span("verity-b", 5, cur, VERITY_SLOT_SIZE_BYTES / GPT_SECTOR_SIZE)?;
    cur = verity_b.end_lba_inclusive + 1;
    if cur >= last_usable_lba {
        return Err("no space left for persistent state partition".to_owned());
    }
    // Align end of state partition down to 2048-sector (1 MiB) boundary when room permits.
    let aligned_last = (last_usable_lba / 2_048) * 2_048;
    let state_end = if aligned_last > cur {
        aligned_last - 1
    } else {
        last_usable_lba
    };
    let state = make_span("state", 6, cur, state_end - cur + 1)?;
    Ok(GptAbLayout {
        total_lba,
        esp,
        root_a,
        verity_a,
        root_b,
        verity_b,
        state,
    })
}

fn build_protective_mbr(total_lba: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let part = &mut mbr[446..462];
    part[0] = 0x00; // non-bootable
    part[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // CHS start
    part[4] = 0xEE; // GPT protective partition
    part[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // CHS end
    part[8..12].copy_from_slice(&1u32.to_le_bytes()); // start LBA 1
    let size_lba = u32::try_from(total_lba.saturating_sub(1)).unwrap_or(u32::MAX);
    part[12..16].copy_from_slice(&size_lba.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn encode_partition_entry(
    buf: &mut [u8],
    span: PartitionSpan,
    type_guid: &str,
    unique_guid: &str,
) -> Result<(), String> {
    let type_bytes = parse_gpt_uuid_mixed_endian(type_guid)?;
    let uniq_bytes = parse_gpt_uuid_mixed_endian(unique_guid)?;
    buf[0..16].copy_from_slice(&type_bytes);
    buf[16..32].copy_from_slice(&uniq_bytes);
    buf[32..40].copy_from_slice(&span.start_lba.to_le_bytes());
    buf[40..48].copy_from_slice(&span.end_lba_inclusive.to_le_bytes());
    buf[48..56].copy_from_slice(&0u64.to_le_bytes()); // attributes
    let mut utf16_units = span.name.encode_utf16();
    for i in 0..36usize {
        if let Some(unit) = utf16_units.next() {
            let start = 56 + i * 2;
            buf[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        } else {
            break;
        }
    }
    Ok(())
}

fn build_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
    entry_lba: u64,
    entries_crc32: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // headerSize
    // bytes 16..20 headerCRC32 zeroed for calculation
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    let entry_count = u32::try_from(GPT_ENTRY_COUNT).unwrap_or(128);
    let entry_size = u32::try_from(GPT_ENTRY_SIZE).unwrap_or(128);
    hdr[80..84].copy_from_slice(&entry_count.to_le_bytes());
    hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc32.to_le_bytes());
    let crc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

/// Writes deterministic protective MBR, primary GPT, and backup GPT implementing the 6-partition
/// IbitusOS A/B layout onto `file` and calls `sync_all()`.
pub fn write_ab_gpt(
    file: &mut File,
    total_bytes: u64,
    ids: &GptPartitionIds,
) -> Result<GptAbLayout, String> {
    let layout = compute_ab_gpt_layout(total_bytes)?;
    let disk_guid = parse_gpt_uuid_mixed_endian(&ids.disk_guid)?;

    let mut entries = vec![0u8; GPT_ENTRY_COUNT * GPT_ENTRY_SIZE];
    let defs = [
        (layout.esp, TYPE_GUID_ESP, ids.esp_guid.as_str()),
        (
            layout.root_a,
            TYPE_GUID_ROOT_X86_64,
            ids.root_a_guid.as_str(),
        ),
        (
            layout.verity_a,
            TYPE_GUID_VERITY_X86_64,
            ids.verity_a_guid.as_str(),
        ),
        (
            layout.root_b,
            TYPE_GUID_ROOT_X86_64,
            ids.root_b_guid.as_str(),
        ),
        (
            layout.verity_b,
            TYPE_GUID_VERITY_X86_64,
            ids.verity_b_guid.as_str(),
        ),
        (layout.state, TYPE_GUID_LUKS_STATE, ids.state_guid.as_str()),
    ];
    for (idx, (span, t_guid, u_guid)) in defs.into_iter().enumerate() {
        let start = idx * GPT_ENTRY_SIZE;
        encode_partition_entry(
            &mut entries[start..start + GPT_ENTRY_SIZE],
            span,
            t_guid,
            u_guid,
        )?;
    }

    let entries_crc = crc32_ieee(&entries);
    let last_lba = layout.total_lba - 1;
    let backup_entries_lba = layout.total_lba - 1 - GPT_ARRAY_SECTORS;
    let last_usable_lba = backup_entries_lba - 1;
    let mbr = build_protective_mbr(layout.total_lba);
    let primary_hdr =
        build_gpt_header(1, last_lba, 34, last_usable_lba, &disk_guid, 2, entries_crc);
    let backup_hdr = build_gpt_header(
        last_lba,
        1,
        34,
        last_usable_lba,
        &disk_guid,
        backup_entries_lba,
        entries_crc,
    );

    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek MBR: {e}"))?;
    file.write_all(&mbr)
        .map_err(|e| format!("write MBR: {e}"))?;
    file.write_all(&primary_hdr)
        .map_err(|e| format!("write primary GPT header: {e}"))?;
    file.write_all(&entries)
        .map_err(|e| format!("write primary GPT entries: {e}"))?;

    file.seek(SeekFrom::Start(backup_entries_lba * GPT_SECTOR_SIZE))
        .map_err(|e| format!("seek backup GPT entries: {e}"))?;
    file.write_all(&entries)
        .map_err(|e| format!("write backup GPT entries: {e}"))?;
    file.write_all(&backup_hdr)
        .map_err(|e| format!("write backup GPT header: {e}"))?;
    file.sync_all().map_err(|e| format!("sync GPT: {e}"))?;
    Ok(layout)
}

/// Computes Linux partition device path (`/dev/nvme0n1` + `1` -> `/dev/nvme0n1p1`;
/// `/dev/vda` + `1` -> `/dev/vda1`).
pub fn partition_device_path(disk_dev: &Path, part_num: u32) -> Result<PathBuf, String> {
    if part_num == 0 {
        return Err("partition number must be >= 1".to_owned());
    }
    let raw = disk_dev
        .to_str()
        .ok_or_else(|| format!("non-UTF8 disk path '{}'", disk_dev.display()))?;
    if raw.is_empty() {
        return Err("disk path must not be empty".to_owned());
    }
    let sep = if raw.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    Ok(PathBuf::from(format!("{raw}{sep}{part_num}")))
}

fn is_safe_devname(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Scans `<sys_block_root>/*/uevent` deterministically (and one nested level for NVMe/virtio
/// partition subdirectories) to locate a block device node matching `PARTNAME=<partname>`.
#[must_use]
pub fn resolve_gpt_partition_by_name(
    sys_block_root: &Path,
    dev_root: &Path,
    partname: &str,
) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(sys_block_root)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    dirs.sort();
    for dev_dir in dirs {
        if let Some(found) = match_uevent_partname(&dev_dir.join("uevent"), dev_root, partname) {
            return Some(found);
        }
        let Ok(children) = fs::read_dir(&dev_dir) else {
            continue;
        };
        let mut child_paths: Vec<PathBuf> =
            children.filter_map(Result::ok).map(|e| e.path()).collect();
        child_paths.sort();
        for child in child_paths {
            if let Some(found) = match_uevent_partname(&child.join("uevent"), dev_root, partname) {
                return Some(found);
            }
        }
    }
    None
}

fn match_uevent_partname(uevent_path: &Path, dev_root: &Path, wanted: &str) -> Option<PathBuf> {
    let text = fs::read_to_string(uevent_path).ok()?;
    let mut matched_partname = false;
    let mut devname: Option<&str> = None;
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("PARTNAME=") {
            if val == wanted {
                matched_partname = true;
            }
        } else if let Some(val) = line.strip_prefix("DEVNAME=") {
            devname = Some(val);
        }
    }
    if matched_partname
        && let Some(name) = devname
        && is_safe_devname(name)
    {
        return Some(dev_root.join(name));
    }
    None
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0);
    }

    #[test]
    fn parse_gpt_uuid_encodes_mixed_endian() {
        let bytes = parse_gpt_uuid_mixed_endian("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").unwrap();
        assert_eq!(
            bytes,
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B
            ]
        );
        assert!(parse_gpt_uuid_mixed_endian("not-a-guid").is_err());
        assert!(parse_gpt_uuid_mixed_endian("10000000-2000-4000-8000-0000000000zz").is_err());
    }

    #[test]
    fn compute_and_write_ab_gpt_matches_sfdisk_when_available() {
        assert!(compute_ab_gpt_layout(1024 * 1024).is_err());
        let dir = tempdir().unwrap();
        let img = dir.path().join("disk.img");
        let total = 8u64 * 1024 * 1024 * 1024;
        let mut f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        f.set_len(total).unwrap();
        let layout = write_ab_gpt(&mut f, total, &GptPartitionIds::default()).unwrap();
        assert_eq!(layout.esp.start_lba, 2_048);
        assert_eq!(layout.esp.byte_len, ESP_SIZE_BYTES);
        assert_eq!(layout.root_a.byte_len, ROOT_SLOT_SIZE_BYTES);
        assert_eq!(layout.verity_a.byte_len, VERITY_SLOT_SIZE_BYTES);
        assert_eq!(layout.root_b.byte_len, ROOT_SLOT_SIZE_BYTES);
        assert_eq!(layout.verity_b.byte_len, VERITY_SLOT_SIZE_BYTES);
        assert!(layout.state.byte_len >= 3 * 1024 * 1024 * 1024);

        if Path::new("/usr/sbin/sfdisk").exists() || Path::new("/sbin/sfdisk").exists() {
            let out = Command::new("sfdisk")
                .args(["--json", &img.display().to_string()])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "sfdisk failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            let parts = parsed["partitiontable"]["partitions"].as_array().unwrap();
            assert_eq!(parts.len(), 6);
            assert_eq!(parts[0]["name"].as_str(), Some("ESP"));
            assert_eq!(parts[1]["name"].as_str(), Some("root-a"));
            assert_eq!(parts[2]["name"].as_str(), Some("verity-a"));
            assert_eq!(parts[3]["name"].as_str(), Some("root-b"));
            assert_eq!(parts[4]["name"].as_str(), Some("verity-b"));
            assert_eq!(parts[5]["name"].as_str(), Some("state"));
            assert_eq!(
                parts[0]["uuid"].as_str().map(str::to_ascii_lowercase),
                Some("10000000-2000-4000-8000-000000000001".to_owned())
            );
            assert_eq!(
                parts[5]["uuid"].as_str().map(str::to_ascii_lowercase),
                Some("10000000-2000-4000-8000-000000000006".to_owned())
            );
        }
    }

    #[test]
    fn partition_device_path_and_sysfs_resolver_handle_nvme_and_virtio() {
        assert_eq!(
            partition_device_path(Path::new("/dev/nvme0n1"), 1).unwrap(),
            PathBuf::from("/dev/nvme0n1p1")
        );
        assert_eq!(
            partition_device_path(Path::new("/dev/mmcblk0"), 6).unwrap(),
            PathBuf::from("/dev/mmcblk0p6")
        );
        assert_eq!(
            partition_device_path(Path::new("/dev/vda"), 1).unwrap(),
            PathBuf::from("/dev/vda1")
        );
        assert!(partition_device_path(Path::new("/dev/vda"), 0).is_err());

        let dir = tempdir().unwrap();
        let sys_block = dir.path().join("sys/class/block");
        let dev_root = dir.path().join("dev");
        fs::create_dir_all(sys_block.join("nvme0n1/nvme0n1p1")).unwrap();
        fs::create_dir_all(sys_block.join("nvme0n1/nvme0n1p6")).unwrap();
        fs::write(
            sys_block.join("nvme0n1/nvme0n1p1/uevent"),
            "DEVNAME=nvme0n1p1\nPARTNAME=ESP\n",
        )
        .unwrap();
        fs::write(
            sys_block.join("nvme0n1/nvme0n1p6/uevent"),
            "DEVNAME=nvme0n1p6\nPARTNAME=state\n",
        )
        .unwrap();
        assert_eq!(
            resolve_gpt_partition_by_name(&sys_block, &dev_root, "ESP"),
            Some(dev_root.join("nvme0n1p1"))
        );
        assert_eq!(
            resolve_gpt_partition_by_name(&sys_block, &dev_root, "state"),
            Some(dev_root.join("nvme0n1p6"))
        );
        assert_eq!(
            resolve_gpt_partition_by_name(&sys_block, &dev_root, "missing"),
            None
        );

        // Unsafe DEVNAME with path traversal is ignored fail-closed.
        fs::create_dir_all(sys_block.join("bad0")).unwrap();
        fs::write(
            sys_block.join("bad0/uevent"),
            "DEVNAME=../etc/passwd\nPARTNAME=evil\n",
        )
        .unwrap();
        assert_eq!(
            resolve_gpt_partition_by_name(&sys_block, &dev_root, "evil"),
            None
        );
    }
}
