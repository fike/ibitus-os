// SPDX-License-Identifier: Apache-2.0
//! Unattended zero-shell bare-metal installer (`ibitus-install`) deploying deterministic
//! 6-partition GPT A/B, verified EROFS + `dm-verity`, LUKS2 (`IBTPMv3\0` `PolicyAuthorize`),
//! and optional Day-0 seed onto blank NVMe/virtio/SATA disks (`fike/monangar#12`).

#![forbid(unsafe_code)]

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use ibitus_tpm2_wire::{
    DEFAULT_PINNED_SEAL_PCRS, PcrPolicyBundle, TpmWireTransport as WireTpmTransport,
    read_pcr_values, read_tpm2_ek_fingerprint,
};
use ipisd::bootstrap::is_pid_one;
use ipisd::gpt::{GptPartitionIds, PartitionSpan, partition_device_path, write_ab_gpt};
use ipisd::luks::{
    FileTpmTransport, LuksError, TpmWireTransport, UnixSocketTpmTransport, seal_pcr_authorized_v3,
    send_tpm2_startup_clear,
};
use ipisd::luks2_format::{
    LUKS2_DEFAULT_PBKDF2_ITERATIONS, Luks2FormatParams, encrypt_stream_into_luks2_at_offset,
    format_luks2_at_offset,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, open, sync};
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use rustix::system::{RebootCommand, reboot};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_MANIFEST_BYTES: usize = 65_536;
const STREAM_BUF_BYTES: usize = 1024 * 1024;
const INSTALL_MANIFEST_NAME: &str = "install-manifest.json";
const DEFAULT_PAYLOAD_DIR: &str = "/payload";
const DEFAULT_PARTPROBE_BIN: &str = "/usr/sbin/ibitus-partprobe";
const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";
const DEFAULT_ESP_MOUNT: &str = "/mnt/esp";

const INSTALL_HELP: &str = "\
ibitus-install — Unattended bare-metal GPT A/B + LUKS2 (IBTPMv3) installer for IbitusOS

Usage:
  ibitus-install [OPTIONS]

Options:
      --target <DEV>           Target block device (auto-discovers NVMe/virtio/SATA if omitted)
      --payload-dir <DIR>      Verified payload directory (default: /payload)
      --partprobe-bin <PATH>   Static BLKRRPART helper (default: /usr/sbin/ibitus-partprobe)
      --tpm-device <PATH>      TPM 2.0 resource manager device (default: /dev/tpmrm0)
      --swtpm-sock <PATH>      Optional swtpm UnixIO socket (offline testing)
      --esp-mount <DIR>        Temporary ESP mountpoint (default: /mnt/esp)
      --seal-out <PATH>        Optional sealed blob output file (with --skip-esp-mount)
      --allow-regular-image    Permit regular disk image file as --target (offline tests)
      --skip-esp-mount         Skip partprobe/vfat mount/ESP staging step
      --dry-run                Verify manifest and payload SHA-256 digests without writing disk
      --reboot                 Reboot instead of power-off when running as PID 1
      --no-poweroff            Do not reboot/power-off upon completion
  -h, --help                   Show this help text and exit
  -V, --version                Show version information and exit
";

/// Declarative verified payload manifest (`<payload_dir>/install-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InstallManifest {
    schema_version: u32,
    esp_img: String,
    esp_sha256: String,
    rootfs_img: String,
    rootfs_sha256: String,
    verity_img: String,
    verity_sha256: String,
    state_ext4_img: String,
    state_ext4_sha256: String,
    pcr_policy_json: String,
    pcr_policy_sha256: String,
    #[serde(default)]
    day0_seed_json: Option<String>,
    #[serde(default)]
    day0_seed_sha256: Option<String>,
    #[serde(default)]
    disk_uuid: Option<String>,
    #[serde(default)]
    partition_guids: Option<[String; 6]>,
    #[serde(default = "default_pinned_pcrs")]
    pinned_pcrs: Vec<u8>,
    #[serde(default = "default_luks_iterations")]
    luks_pbkdf2_iterations: u32,
}

fn default_pinned_pcrs() -> Vec<u8> {
    DEFAULT_PINNED_SEAL_PCRS.to_vec()
}

const fn default_luks_iterations() -> u32 {
    LUKS2_DEFAULT_PBKDF2_ITERATIONS
}

#[derive(Debug, PartialEq, Eq)]
struct InstallConfig {
    target: Option<PathBuf>,
    payload_dir: PathBuf,
    partprobe_bin: PathBuf,
    tpm_device: PathBuf,
    swtpm_sock: Option<PathBuf>,
    esp_mount: PathBuf,
    seal_out: Option<PathBuf>,
    allow_regular_image: bool,
    skip_esp_mount: bool,
    dry_run: bool,
    reboot: bool,
    no_poweroff: bool,
}

enum CliAction {
    Run(InstallConfig),
    Help,
    Version,
}

struct VerifiedPayloads {
    manifest: InstallManifest,
    esp_path: PathBuf,
    rootfs_path: PathBuf,
    verity_path: PathBuf,
    state_ext4_path: PathBuf,
    pcr_policy_path: PathBuf,
    day0_seed_path: Option<PathBuf>,
}

struct WireAdapter<'a>(&'a mut dyn TpmWireTransport);

impl WireTpmTransport for WireAdapter<'_> {
    fn transact(
        &mut self,
        cmd: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ibitus_tpm2_wire::TpmWireError> {
        self.0
            .transact(cmd)
            .map_err(|e| ibitus_tpm2_wire::TpmWireError::Io(e.to_string()))
    }
}

fn parse_cli(args: &[String]) -> Result<CliAction, String> {
    let mut target = None;
    let mut payload_dir = PathBuf::from(DEFAULT_PAYLOAD_DIR);
    let mut partprobe_bin = PathBuf::from(DEFAULT_PARTPROBE_BIN);
    let mut tpm_device = PathBuf::from(DEFAULT_TPM_DEVICE);
    let mut swtpm_sock = None;
    let mut esp_mount = PathBuf::from(DEFAULT_ESP_MOUNT);
    let mut seal_out = None;
    let mut allow_regular_image = false;
    let mut skip_esp_mount = false;
    let mut dry_run = false;
    let mut reboot_after = false;
    let mut no_poweroff = false;

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--allow-regular-image" => allow_regular_image = true,
            "--skip-esp-mount" => skip_esp_mount = true,
            "--dry-run" => dry_run = true,
            "--reboot" => reboot_after = true,
            "--no-poweroff" => no_poweroff = true,
            "--target" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--target requires a device path".to_owned())?;
                target = Some(PathBuf::from(v));
            }
            "--payload-dir" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--payload-dir requires a directory".to_owned())?;
                payload_dir = PathBuf::from(v);
            }
            "--partprobe-bin" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--partprobe-bin requires a path".to_owned())?;
                partprobe_bin = PathBuf::from(v);
            }
            "--tpm-device" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--tpm-device requires a device path".to_owned())?;
                tpm_device = PathBuf::from(v);
            }
            "--swtpm-sock" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--swtpm-sock requires a socket path".to_owned())?;
                swtpm_sock = Some(PathBuf::from(v));
            }
            "--esp-mount" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--esp-mount requires a directory".to_owned())?;
                esp_mount = PathBuf::from(v);
            }
            "--seal-out" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--seal-out requires a file path".to_owned())?;
                seal_out = Some(PathBuf::from(v));
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    Ok(CliAction::Run(InstallConfig {
        target,
        payload_dir,
        partprobe_bin,
        tpm_device,
        swtpm_sock,
        esp_mount,
        seal_out,
        allow_regular_image,
        skip_esp_mount,
        dry_run,
        reboot: reboot_after,
        no_poweroff,
    }))
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn validate_safe_filename(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
        || name.contains("..")
    {
        return Err(format!("unsafe payload filename '{name}' for {label}"));
    }
    Ok(())
}

fn validate_hex64(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid SHA-256 hex digest for {label}"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn open_regular_nofollow(path: &Path) -> Result<(File, u64), String> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open '{}': {e}", path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("fstat '{}': {e}", path.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let len = u64::try_from(st.st_size).map_err(|_| "negative file size".to_owned())?;
    Ok((File::from(fd), len))
}

fn sha256_file_verified(
    dir: &Path,
    filename: &str,
    expected_hex: &str,
    label: &str,
) -> Result<PathBuf, String> {
    validate_safe_filename(filename, label)?;
    let expected = validate_hex64(expected_hex, label)?;
    let path = dir.join(filename);
    let (mut file, _len) = open_regular_nofollow(&path)?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let actual = encode_lower_hex(ctx.finish().as_ref());
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for {label} ('{filename}'): expected {expected}, got {actual}"
        ));
    }
    Ok(path)
}

fn load_and_verify_payloads(payload_dir: &Path) -> Result<VerifiedPayloads, String> {
    let manifest_path = payload_dir.join(INSTALL_MANIFEST_NAME);
    let (file, len) = open_regular_nofollow(&manifest_path)?;
    let max_u64 = u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(65_536);
    if len > max_u64 {
        return Err(format!(
            "{INSTALL_MANIFEST_NAME} ({len} B) exceeds limit {MAX_MANIFEST_BYTES} B"
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {INSTALL_MANIFEST_NAME}: {e}"))?;
    let manifest: InstallManifest = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse {INSTALL_MANIFEST_NAME}: {e}"))?;
    if manifest.schema_version != 1 {
        return Err(format!(
            "unsupported install manifest schema_version {} (expected 1)",
            manifest.schema_version
        ));
    }
    let esp_path = sha256_file_verified(
        payload_dir,
        &manifest.esp_img,
        &manifest.esp_sha256,
        "esp_img",
    )?;
    let rootfs_path = sha256_file_verified(
        payload_dir,
        &manifest.rootfs_img,
        &manifest.rootfs_sha256,
        "rootfs_img",
    )?;
    let verity_path = sha256_file_verified(
        payload_dir,
        &manifest.verity_img,
        &manifest.verity_sha256,
        "verity_img",
    )?;
    let state_ext4_path = sha256_file_verified(
        payload_dir,
        &manifest.state_ext4_img,
        &manifest.state_ext4_sha256,
        "state_ext4_img",
    )?;
    let pcr_policy_path = sha256_file_verified(
        payload_dir,
        &manifest.pcr_policy_json,
        &manifest.pcr_policy_sha256,
        "pcr_policy_json",
    )?;
    let day0_seed_path = match (&manifest.day0_seed_json, &manifest.day0_seed_sha256) {
        (Some(name), Some(sha)) => Some(sha256_file_verified(
            payload_dir,
            name,
            sha,
            "day0_seed_json",
        )?),
        (None, None) => None,
        _ => {
            return Err(
                "day0_seed_json and day0_seed_sha256 must either both be set or both omitted"
                    .to_owned(),
            );
        }
    };
    Ok(VerifiedPayloads {
        manifest,
        esp_path,
        rootfs_path,
        verity_path,
        state_ext4_path,
        pcr_policy_path,
        day0_seed_path,
    })
}

fn manifest_gpt_ids(manifest: &InstallManifest) -> GptPartitionIds {
    let mut ids = GptPartitionIds::default();
    if let Some(ref d) = manifest.disk_uuid {
        ids.disk_guid = d.clone();
    }
    if let Some(ref g) = manifest.partition_guids {
        ids.esp_guid = g[0].clone();
        ids.root_a_guid = g[1].clone();
        ids.verity_a_guid = g[2].clone();
        ids.root_b_guid = g[3].clone();
        ids.verity_b_guid = g[4].clone();
        ids.state_guid = g[5].clone();
    }
    ids
}

fn is_candidate_disk_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("sr")
        || name.starts_with("dm-")
        || name.starts_with("zram")
        || name.starts_with("md")
    {
        return false;
    }
    name.starts_with("nvme") || name.starts_with("vd") || name.starts_with("sd")
}

fn disk_priority(name: &str) -> u8 {
    if name.starts_with("nvme") {
        0
    } else if name.starts_with("vd") {
        1
    } else if name.starts_with("sd") {
        2
    } else {
        3
    }
}

/// Discovers the best install target disk under `<sys_block_root>` preferring NVMe > virtio > SATA
/// and ignoring optical (`sr*`), loop, RAM, and device-mapper nodes.
fn discover_target_disk(sys_block_root: &Path, dev_root: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<(u8, String, u64)> = Vec::new();
    let entries = fs::read_dir(sys_block_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_candidate_disk_name(&name) {
            continue;
        }
        let dir = entry.path();
        if fs::read_to_string(dir.join("removable"))
            .ok()
            .is_some_and(|s| s.trim() == "1")
        {
            continue;
        }
        let sectors = fs::read_to_string(dir.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        // Require at least 5 GiB (10_485_760 sectors).
        if sectors < 10_485_760 {
            continue;
        }
        candidates.push((disk_priority(&name), name, sectors));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.first().map(|(_, name, _)| dev_root.join(name))
}

fn flash_and_verify_span(
    dst: &mut File,
    span: PartitionSpan,
    src_path: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    let (mut src, src_len) = open_regular_nofollow(src_path)?;
    if src_len > span.byte_len {
        return Err(format!(
            "payload '{}' ({src_len} B) exceeds partition '{}' ({} B)",
            src_path.display(),
            span.name,
            span.byte_len
        ));
    }
    let expected = validate_hex64(expected_sha256, span.name)?;
    dst.seek(SeekFrom::Start(span.byte_offset))
        .map_err(|e| format!("seek partition '{}': {e}", span.name))?;
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("read payload '{}': {e}", src_path.display()))?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])
            .map_err(|e| format!("write partition '{}': {e}", span.name))?;
    }
    dst.sync_all()
        .map_err(|e| format!("sync partition '{}': {e}", span.name))?;

    // Read-back SHA-256 verification.
    dst.seek(SeekFrom::Start(span.byte_offset))
        .map_err(|e| format!("rewind partition '{}' for verify: {e}", span.name))?;
    let mut remaining = src_len;
    let mut ctx = digest::Context::new(&digest::SHA256);
    while remaining > 0 {
        let chunk = usize::try_from(remaining.min(1024 * 1024u64)).unwrap_or(STREAM_BUF_BYTES);
        dst.read_exact(&mut buf[..chunk])
            .map_err(|e| format!("read-back verify partition '{}': {e}", span.name))?;
        ctx.update(&buf[..chunk]);
        remaining -= u64::try_from(chunk).unwrap_or(remaining);
    }
    let actual = encode_lower_hex(ctx.finish().as_ref());
    if actual != expected {
        return Err(format!(
            "read-back SHA-256 mismatch on partition '{}': expected {expected}, got {actual}",
            span.name
        ));
    }
    println!(
        "ibitus-install: flashed & verified {} ({} B, sha256={}..)",
        span.name,
        src_len,
        &actual[..12]
    );
    Ok(())
}

fn open_target_disk(path: &Path, allow_regular_image: bool) -> Result<(File, u64), String> {
    let fd = open(
        path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open target '{}': {e}", path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("fstat target '{}': {e}", path.display()))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::BlockDevice && !(allow_regular_image && ft == FileType::RegularFile) {
        return Err(format!("target '{}' is not a block device", path.display()));
    }
    let mut file = File::from(fd);
    let total_len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end target '{}': {e}", path.display()))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind target '{}': {e}", path.display()))?;
    Ok((file, total_len))
}

fn seal_passphrase_with_transport(
    transport: &mut dyn TpmWireTransport,
    passphrase: &[u8],
    pcr_policy_path: &Path,
    pinned_pcrs: &[u8],
) -> Result<Vec<u8>, String> {
    send_tpm2_startup_clear(transport).map_err(|e| format!("TPM2_Startup: {e}"))?;
    let ek_id = {
        let mut adapter = WireAdapter(transport);
        read_tpm2_ek_fingerprint(&mut adapter).map_err(|e| format!("TPM2 read EK: {e}"))?
    };
    let bundle = PcrPolicyBundle::load_from_path(pcr_policy_path)
        .map_err(|e| format!("load pcr-policy.json: {e}"))?;
    let pinned_vals = {
        let mut adapter = WireAdapter(transport);
        read_pcr_values(&mut adapter, pinned_pcrs)
            .map_err(|e| format!("read live pinned PCRs: {e}"))?
    };
    let mut summary = String::new();
    for (i, (idx, val)) in pinned_vals.iter().enumerate() {
        if i > 0 {
            summary.push_str(", ");
        }
        let hex = encode_lower_hex(val);
        summary.push_str(&format!("pcr{idx}={}..", &hex[..12]));
    }
    println!(
        "ibitus-install: tpm-ek fingerprint=sha256:{}",
        ek_id.fingerprint_sha256
    );
    let sealed = seal_pcr_authorized_v3(transport, passphrase, &pinned_vals, &bundle)
        .map_err(|e| format!("seal IBTPMv3 PolicyAuthorize: {e}"))?;
    println!("ibitus-install: sealed IBTPMv3 state-luks.sealed ({summary})");
    Ok(sealed)
}

fn open_tpm_and_seal(
    cfg: &InstallConfig,
    passphrase: &[u8],
    pcr_policy_path: &Path,
    pinned_pcrs: &[u8],
) -> Result<Vec<u8>, String> {
    if let Some(ref sock) = cfg.swtpm_sock {
        let mut t = UnixSocketTpmTransport::connect(sock)
            .map_err(|e: LuksError| format!("connect swtpm '{}': {e}", sock.display()))?;
        seal_passphrase_with_transport(&mut t, passphrase, pcr_policy_path, pinned_pcrs)
    } else {
        let mut t = FileTpmTransport::open(&cfg.tpm_device)
            .map_err(|e: LuksError| format!("open TPM '{}': {e}", cfg.tpm_device.display()))?;
        seal_passphrase_with_transport(&mut t, passphrase, pcr_policy_path, pinned_pcrs)
    }
}

fn write_file_sync(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("create '{}': {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write '{}': {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync '{}': {e}", path.display()))?;
    Ok(())
}

fn stage_files_on_esp(
    cfg: &InstallConfig,
    target_dev: &Path,
    sealed_blob: &[u8],
    pcr_policy_path: &Path,
    day0_seed_path: Option<&Path>,
) -> Result<(), String> {
    let status = Command::new(&cfg.partprobe_bin)
        .arg(target_dev)
        .status()
        .map_err(|e| format!("run '{}': {e}", cfg.partprobe_bin.display()))?;
    if !status.success() {
        return Err(format!(
            "partprobe '{}' exited with {status}",
            cfg.partprobe_bin.display()
        ));
    }
    let esp_part = partition_device_path(target_dev, 1)?;
    for _ in 0..60u8 {
        if esp_part.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    fs::create_dir_all(&cfg.esp_mount)
        .map_err(|e| format!("mkdir '{}': {e}", cfg.esp_mount.display()))?;
    let opts =
        CString::new("fmask=0077,dmask=0077,utf8,quiet").map_err(|e| format!("mount opts: {e}"))?;
    mount(
        &esp_part,
        &cfg.esp_mount,
        "vfat",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        Some(opts.as_c_str()),
    )
    .map_err(|e| format!("mount ESP '{}': {e}", esp_part.display()))?;

    let stage_res = (|| -> Result<(), String> {
        let ibitus_dir = cfg.esp_mount.join("EFI/ibitus");
        fs::create_dir_all(&ibitus_dir)
            .map_err(|e| format!("mkdir '{}': {e}", ibitus_dir.display()))?;
        write_file_sync(&ibitus_dir.join("state-luks.sealed"), sealed_blob)?;
        let policy_bytes = fs::read(pcr_policy_path)
            .map_err(|e| format!("read '{}': {e}", pcr_policy_path.display()))?;
        write_file_sync(&ibitus_dir.join("pcr-policy.json"), &policy_bytes)?;
        if let Some(seed_path) = day0_seed_path {
            let seed_bytes =
                fs::read(seed_path).map_err(|e| format!("read '{}': {e}", seed_path.display()))?;
            write_file_sync(&ibitus_dir.join("day0-seed.json"), &seed_bytes)?;
        }
        Ok(())
    })();
    sync();
    let umount_res = unmount(&cfg.esp_mount, UnmountFlags::empty());
    stage_res?;
    umount_res.map_err(|e| format!("unmount ESP '{}': {e}", cfg.esp_mount.display()))?;
    Ok(())
}

fn mount_early_pid1_fs() {
    for (src, target, fstype) in [
        ("devtmpfs", "/dev", "devtmpfs"),
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("tmpfs", "/tmp", "tmpfs"),
    ] {
        let _ = fs::create_dir_all(target);
        let flags = if fstype == "devtmpfs" {
            MountFlags::NOSUID | MountFlags::NOEXEC
        } else {
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
        };
        match mount(src, target, fstype, flags, None) {
            Ok(()) | Err(Errno::BUSY) => {}
            Err(err) => eprintln!("ibitus-install warning: mount {target}: {err}"),
        }
    }
    let _ = fs::create_dir_all(DEFAULT_ESP_MOUNT);
}

fn wait_for_target_and_tpm(cfg: &InstallConfig) -> Result<PathBuf, String> {
    let attempts = if is_pid_one() { 100u32 } else { 1u32 };
    let mut resolved = cfg.target.clone();
    for _ in 0..attempts {
        if resolved.is_none() {
            resolved = discover_target_disk(Path::new("/sys/class/block"), Path::new("/dev"));
        }
        let target_ok = resolved.as_ref().is_some_and(|p| p.exists());
        let tpm_ok = cfg.swtpm_sock.is_some() || cfg.tpm_device.exists();
        if target_ok && tpm_ok {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    resolved.ok_or_else(|| "no suitable blank NVMe/virtio/SATA target disk discovered".to_owned())
}

fn run_install(cfg: &InstallConfig) -> Result<(), String> {
    if is_pid_one() {
        mount_early_pid1_fs();
    }
    let payloads = load_and_verify_payloads(&cfg.payload_dir)?;
    println!(
        "ibitus-install: verified all payload SHA-256 digests in {}",
        cfg.payload_dir.display()
    );
    if cfg.dry_run {
        println!(
            "ibitus-install: dry-run OK (pinned_pcrs={:?}, luks_iters={})",
            payloads.manifest.pinned_pcrs, payloads.manifest.luks_pbkdf2_iterations
        );
        return Ok(());
    }

    let target_dev = wait_for_target_and_tpm(cfg)?;
    println!(
        "ibitus-install: installing onto target {}",
        target_dev.display()
    );
    let (mut disk, total_bytes) = open_target_disk(&target_dev, cfg.allow_regular_image)?;
    let gpt_ids = manifest_gpt_ids(&payloads.manifest);
    let layout = write_ab_gpt(&mut disk, total_bytes, &gpt_ids)?;
    println!(
        "ibitus-install: wrote 6-partition GPT A/B (total={} B, state={} B)",
        total_bytes, layout.state.byte_len
    );

    flash_and_verify_span(
        &mut disk,
        layout.esp,
        &payloads.esp_path,
        &payloads.manifest.esp_sha256,
    )?;
    flash_and_verify_span(
        &mut disk,
        layout.root_a,
        &payloads.rootfs_path,
        &payloads.manifest.rootfs_sha256,
    )?;
    flash_and_verify_span(
        &mut disk,
        layout.verity_a,
        &payloads.verity_path,
        &payloads.manifest.verity_sha256,
    )?;
    flash_and_verify_span(
        &mut disk,
        layout.root_b,
        &payloads.rootfs_path,
        &payloads.manifest.rootfs_sha256,
    )?;
    flash_and_verify_span(
        &mut disk,
        layout.verity_b,
        &payloads.verity_path,
        &payloads.manifest.verity_sha256,
    )?;

    let rng = SystemRandom::new();
    let passphrase_arr = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .map_err(|_| "CSPRNG failure generating LUKS2 passphrase".to_owned())?
        .expose();
    let passphrase = Zeroizing::new(passphrase_arr.to_vec());
    let luks_params = Luks2FormatParams {
        pbkdf2_iterations: payloads.manifest.luks_pbkdf2_iterations,
        ..Luks2FormatParams::default()
    };
    let (_luks_uuid, volume_key) = format_luks2_at_offset(
        &mut disk,
        layout.state.byte_offset,
        layout.state.byte_len,
        passphrase.as_slice(),
        &luks_params,
    )?;
    let enc_bytes = encrypt_stream_into_luks2_at_offset(
        &mut disk,
        layout.state.byte_offset,
        layout.state.byte_len,
        luks_params.data_offset,
        luks_params.sector_size,
        volume_key.as_slice(),
        &payloads.state_ext4_path,
    )?;
    drop(volume_key);
    println!("ibitus-install: formatted LUKS2 state (encrypted={enc_bytes} B)");
    drop(disk);

    let sealed_blob = open_tpm_and_seal(
        cfg,
        passphrase.as_slice(),
        &payloads.pcr_policy_path,
        &payloads.manifest.pinned_pcrs,
    )?;
    drop(passphrase);

    if cfg.skip_esp_mount {
        if let Some(ref seal_out) = cfg.seal_out {
            write_file_sync(seal_out, &sealed_blob)?;
        }
    } else {
        stage_files_on_esp(
            cfg,
            &target_dev,
            &sealed_blob,
            &payloads.pcr_policy_path,
            payloads.day0_seed_path.as_deref(),
        )?;
    }

    sync();
    println!(
        "ibitus-install: COMPLETE target={} luks2=IBTPMv3 esp_verified=true",
        target_dev.display()
    );
    if is_pid_one() && !cfg.no_poweroff {
        let cmd = if cfg.reboot {
            RebootCommand::Restart
        } else {
            RebootCommand::PowerOff
        };
        let _ = reboot(cmd);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match parse_cli(&args) {
        Ok(CliAction::Help) => {
            let _ = io::stdout().write_all(INSTALL_HELP.as_bytes());
            ExitCode::SUCCESS
        }
        Ok(CliAction::Version) => {
            println!("ibitus-install {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(CliAction::Run(cfg)) => {
            if let Err(err) = run_install(&cfg) {
                eprintln!("ibitus-install error: {err}");
                if is_pid_one() {
                    // Yield briefly so serial console flushes before halting.
                    std::thread::sleep(Duration::from_secs(2));
                    let _ = reboot(RebootCommand::PowerOff);
                }
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ibitus-install error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        encode_lower_hex(digest::digest(&digest::SHA256, bytes).as_ref())
    }

    fn write_sample_payloads(dir: &Path) -> InstallManifest {
        let esp = b"esp-data-image";
        let rootfs = b"erofs-data-image";
        let verity = b"verity-hash-tree";
        let state = vec![0xA5u8; 8_192];
        let policy = br#"{"schema_version":1}"#;
        fs::write(dir.join("esp.fat"), esp).unwrap();
        fs::write(dir.join("rootfs.erofs"), rootfs).unwrap();
        fs::write(dir.join("rootfs.verity"), verity).unwrap();
        fs::write(dir.join("state.ext4"), &state).unwrap();
        fs::write(dir.join("pcr-policy.json"), policy).unwrap();
        let manifest = InstallManifest {
            schema_version: 1,
            esp_img: "esp.fat".to_owned(),
            esp_sha256: sha256_hex(esp),
            rootfs_img: "rootfs.erofs".to_owned(),
            rootfs_sha256: sha256_hex(rootfs),
            verity_img: "rootfs.verity".to_owned(),
            verity_sha256: sha256_hex(verity),
            state_ext4_img: "state.ext4".to_owned(),
            state_ext4_sha256: sha256_hex(&state),
            pcr_policy_json: "pcr-policy.json".to_owned(),
            pcr_policy_sha256: sha256_hex(policy),
            day0_seed_json: None,
            day0_seed_sha256: None,
            disk_uuid: None,
            partition_guids: None,
            pinned_pcrs: vec![7, 12],
            luks_pbkdf2_iterations: 1_000,
        };
        fs::write(
            dir.join(INSTALL_MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        manifest
    }

    #[test]
    fn cli_parser_and_filename_guards_work() {
        let parsed = parse_cli(&[
            "ibitus-install".to_owned(),
            "--target".to_owned(),
            "/dev/nvme0n1".to_owned(),
            "--dry-run".to_owned(),
            "--skip-esp-mount".to_owned(),
            "--allow-regular-image".to_owned(),
            "--no-poweroff".to_owned(),
            "--reboot".to_owned(),
        ])
        .unwrap();
        match parsed {
            CliAction::Run(cfg) => {
                assert_eq!(cfg.target, Some(PathBuf::from("/dev/nvme0n1")));
                assert!(cfg.dry_run);
                assert!(cfg.skip_esp_mount);
                assert!(cfg.allow_regular_image);
                assert!(cfg.no_poweroff);
                assert!(cfg.reboot);
            }
            _ => unreachable!(),
        }
        assert!(parse_cli(&["ibitus-install".to_owned(), "--bogus".to_owned()]).is_err());
        assert!(parse_cli(&["ibitus-install".to_owned(), "--target".to_owned()]).is_err());
        assert!(validate_safe_filename("../evil", "test").is_err());
        assert!(validate_safe_filename("sub/file", "test").is_err());
        assert!(validate_safe_filename("ok.img", "test").is_ok());
    }

    #[test]
    fn payload_verification_rejects_tampering_and_symlinks() {
        let dir = tempdir().unwrap();
        let _manifest = write_sample_payloads(dir.path());
        assert!(load_and_verify_payloads(dir.path()).is_ok());

        // Tamper rootfs image -> SHA-256 mismatch.
        fs::write(dir.path().join("rootfs.erofs"), b"corrupted").unwrap();
        assert!(load_and_verify_payloads(dir.path()).is_err());

        // Symlink payload -> rejected by O_NOFOLLOW / regular file check.
        let dir2 = tempdir().unwrap();
        let _m2 = write_sample_payloads(dir2.path());
        let real = dir2.path().join("real.bin");
        fs::rename(dir2.path().join("esp.fat"), &real).unwrap();
        symlink(&real, dir2.path().join("esp.fat")).unwrap();
        assert!(load_and_verify_payloads(dir2.path()).is_err());
    }

    #[test]
    fn discover_target_disk_prefers_nvme_and_skips_sr_loop_removable() {
        let dir = tempdir().unwrap();
        let sys = dir.path().join("sys/class/block");
        let dev = dir.path().join("dev");
        for (name, size, removable) in [
            ("sr0", "20971520", "1"),
            ("loop0", "20971520", "0"),
            ("sda", "20971520", "0"),
            ("vda", "20971520", "0"),
            ("nvme0n1", "20971520", "0"),
            ("nvme1n1", "1000", "0"),
            ("sdb", "20971520", "1"),
        ] {
            let p = sys.join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("size"), format!("{size}\n")).unwrap();
            fs::write(p.join("removable"), format!("{removable}\n")).unwrap();
        }
        assert_eq!(discover_target_disk(&sys, &dev), Some(dev.join("nvme0n1")));
        fs::remove_dir_all(sys.join("nvme0n1")).unwrap();
        assert_eq!(discover_target_disk(&sys, &dev), Some(dev.join("vda")));
    }

    #[test]
    fn dry_run_verifies_payloads_without_disk() {
        let dir = tempdir().unwrap();
        let _m = write_sample_payloads(dir.path());
        let cfg = InstallConfig {
            target: None,
            payload_dir: dir.path().to_path_buf(),
            partprobe_bin: PathBuf::from(DEFAULT_PARTPROBE_BIN),
            tpm_device: PathBuf::from(DEFAULT_TPM_DEVICE),
            swtpm_sock: None,
            esp_mount: PathBuf::from(DEFAULT_ESP_MOUNT),
            seal_out: None,
            allow_regular_image: true,
            skip_esp_mount: true,
            dry_run: true,
            reboot: false,
            no_poweroff: true,
        };
        run_install(&cfg).unwrap();
    }

    #[test]
    fn offline_install_pipeline_covers_gpt_flash_verify_luks2_and_errors() {
        let dir = tempdir().unwrap();
        let mut manifest = write_sample_payloads(dir.path());
        // Exercise day0_seed_json present & mismatch validation.
        let seed = br#"{"seed":true}"#;
        fs::write(dir.path().join("day0-seed.json"), seed).unwrap();
        manifest.day0_seed_json = Some("day0-seed.json".to_owned());
        manifest.day0_seed_sha256 = None;
        fs::write(
            dir.path().join(INSTALL_MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(load_and_verify_payloads(dir.path()).is_err());

        manifest.day0_seed_sha256 = Some(sha256_hex(seed));
        manifest.disk_uuid = Some("20000000-2000-4000-8000-000000000000".to_owned());
        manifest.partition_guids = Some([
            "20000000-2000-4000-8000-000000000001".to_owned(),
            "20000000-2000-4000-8000-000000000002".to_owned(),
            "20000000-2000-4000-8000-000000000003".to_owned(),
            "20000000-2000-4000-8000-000000000004".to_owned(),
            "20000000-2000-4000-8000-000000000005".to_owned(),
            "20000000-2000-4000-8000-000000000006".to_owned(),
        ]);
        fs::write(
            dir.path().join(INSTALL_MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let verified = load_and_verify_payloads(dir.path()).unwrap();
        assert!(verified.day0_seed_path.is_some());
        let ids = manifest_gpt_ids(&verified.manifest);
        assert_eq!(ids.disk_guid, "20000000-2000-4000-8000-000000000000");
        assert_eq!(ids.state_guid, "20000000-2000-4000-8000-000000000006");

        // Regular file refused without --allow-regular-image, allowed with it.
        let disk_path = dir.path().join("target.img");
        let f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&disk_path)
            .unwrap();
        let total = 5_200u64 * 1024 * 1024;
        f.set_len(total).unwrap();
        drop(f);
        assert!(open_target_disk(&disk_path, false).is_err());
        let (mut disk, len) = open_target_disk(&disk_path, true).unwrap();
        assert_eq!(len, total);
        let layout = write_ab_gpt(&mut disk, len, &ids).unwrap();
        flash_and_verify_span(
            &mut disk,
            layout.esp,
            &verified.esp_path,
            &manifest.esp_sha256,
        )
        .unwrap();
        // Oversize and mismatched SHA-256 rejected cleanly.
        assert!(
            flash_and_verify_span(
                &mut disk,
                PartitionSpan {
                    byte_len: 4,
                    ..layout.esp
                },
                &verified.esp_path,
                &manifest.esp_sha256,
            )
            .is_err()
        );
        assert!(
            flash_and_verify_span(
                &mut disk,
                layout.esp,
                &verified.esp_path,
                &sha256_hex(b"wrong"),
            )
            .is_err()
        );
        drop(disk);

        // write_file_sync + read back.
        let out_file = dir.path().join("written.bin");
        write_file_sync(&out_file, b"hello").unwrap();
        assert_eq!(fs::read(&out_file).unwrap(), b"hello");

        // Exercise full run_install through GPT + 5x flash/readback + LUKS2 format/encrypt,
        // failing cleanly only when opening missing TPM device.
        let cfg = InstallConfig {
            target: Some(disk_path),
            payload_dir: dir.path().to_path_buf(),
            partprobe_bin: PathBuf::from(DEFAULT_PARTPROBE_BIN),
            tpm_device: dir.path().join("missing-tpmrm0"),
            swtpm_sock: None,
            esp_mount: dir.path().join("esp"),
            seal_out: Some(dir.path().join("sealed.bin")),
            allow_regular_image: true,
            skip_esp_mount: true,
            dry_run: false,
            reboot: false,
            no_poweroff: true,
        };
        let err = run_install(&cfg).unwrap_err();
        assert!(err.contains("open TPM"), "unexpected error: {err}");

        // Exercise mock transport error path in seal_passphrase_with_transport.
        struct FailingTpm;
        impl TpmWireTransport for FailingTpm {
            fn transact(&mut self, _cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
                Err(LuksError::Io {
                    path: PathBuf::from("mock"),
                    source: io::Error::other("mock failure"),
                })
            }
        }
        let rand_pw = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .unwrap()
            .expose();
        assert!(
            seal_passphrase_with_transport(
                &mut FailingTpm,
                &rand_pw,
                &verified.pcr_policy_path,
                &[7, 12],
            )
            .is_err()
        );

        // Help, version, and candidate filtering checks.
        assert!(matches!(
            parse_cli(&["ibitus-install".to_owned(), "--help".to_owned()]).unwrap(),
            CliAction::Help
        ));
        assert!(matches!(
            parse_cli(&["ibitus-install".to_owned(), "--version".to_owned()]).unwrap(),
            CliAction::Version
        ));
        assert!(!is_candidate_disk_name("dm-0"));
        assert!(!is_candidate_disk_name("md0"));
        assert!(!is_candidate_disk_name("zram0"));
        assert!(!is_candidate_disk_name("ram0"));
        assert_eq!(disk_priority("sda"), 2);
        assert_eq!(disk_priority("other"), 3);
        assert!(validate_hex64("short", "lbl").is_err());
        assert!(validate_hex64(&"z".repeat(64), "lbl").is_err());
    }
}
