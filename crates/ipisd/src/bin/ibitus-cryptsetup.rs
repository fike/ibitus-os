// SPDX-License-Identifier: Apache-2.0
//! Static musl-compatible LUKS2 activator, keyslot enroller, payload encryptor, and
//! TPM 2.0 `IBTPMv2\0` PCR-policy sealer for IbitusOS (`#149`).

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ibitus_tpm2_wire::{
    DEFAULT_AUTHORIZED_SEAL_PCRS, DEFAULT_PCR_POLICY_REF, PcrPolicyBundle,
    calculate_uki_pcr11_from_pe, sign_pcr_policy_entry_ecdsa_p256,
};
use ipisd::luks::{
    DEFAULT_STATE_MAPPER_NAME, FileTpmTransport, UnixSocketTpmTransport, seal_pcr_authorized_v3,
    seal_pcr_bound_v2, send_tpm2_startup_clear,
};
use ipisd::luks2_crypto::{add_keyslot_pbkdf2, encrypt_payload_into_luks2, recover_volume_key};
use rustix::fs::{Mode, OFlags, fchmod, fstat, open};
use zeroize::Zeroizing;

const DEFAULT_DM_CRYPT_BIN: &str = "/usr/sbin/ibitus-dm-crypt";
const MAX_PASSPHRASE_BYTES: usize = 4_096;
const MAX_SEAL_SECRET_BYTES: usize = 128;
const MAX_HELPER_STDERR_BYTES: usize = 16 * 1024;
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Err(err) = dispatch(args.get(1..).unwrap_or(&[])) {
        eprintln!("ibitus-cryptsetup error: {err}");
        std::process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first() else {
        return Err(
            "missing subcommand (expected open, luksAddKey, close, encrypt-payload, seal-tpm2, or sign-pcr-policy)"
                .to_owned(),
        );
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match sub.as_str() {
        "open" => cmd_open(rest),
        "luksAddKey" => cmd_luks_add_key(rest),
        "close" => cmd_close(rest),
        "encrypt-payload" => cmd_encrypt_payload(rest),
        "seal-tpm2" => cmd_seal_tpm2(rest),
        "sign-pcr-policy" => cmd_sign_pcr_policy(rest),
        "--help" | "-h" => {
            println!(
                "ibitus-cryptsetup: open | luksAddKey | close | encrypt-payload | seal-tpm2 | sign-pcr-policy"
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn validate_mapper_name(name: &str) -> Result<(), String> {
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(format!("invalid mapper name '{name}'"))
    }
}

fn read_secret_stdin(max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::with_capacity(max_bytes.min(1024) + 1));
    let limit = u64::try_from(max_bytes).unwrap_or(4_096).saturating_add(1);
    io::stdin()
        .take(limit)
        .read_to_end(buf.as_mut())
        .map_err(|e| format!("read key from stdin: {e}"))?;
    if buf.is_empty() {
        return Err("key read from stdin is empty".to_owned());
    }
    if buf.len() > max_bytes {
        return Err(format!("key read from stdin exceeds {max_bytes} bytes"));
    }
    Ok(buf)
}

fn read_secret_file(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open keyfile '{}': {e}", path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("fstat keyfile '{}': {e}", path.display()))?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(4_096);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(format!(
            "keyfile '{}' exceeds {max_bytes} bytes",
            path.display()
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(max_bytes.min(1024) + 1));
    File::from(fd)
        .take(max_u64.saturating_add(1))
        .read_to_end(buf.as_mut())
        .map_err(|e| format!("read keyfile '{}': {e}", path.display()))?;
    if buf.is_empty() || buf.len() > max_bytes {
        return Err(format!(
            "keyfile '{}' must be 1..={max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

fn hex_encode_lower(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(2)));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn device_total_len(path: &Path) -> Result<u64, String> {
    use std::io::{Seek, SeekFrom};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open device '{}': {e}", path.display()))?;
    let mut f = File::from(fd);
    f.seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end '{}': {e}", path.display()))
}

fn run_dm_crypt_helper(
    helper: &Path,
    args: &[String],
    stdin_secret: Option<&[u8]>,
) -> Result<(), String> {
    let mut cmd = Command::new(helper);
    cmd.args(args)
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(if stdin_secret.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn '{}': {e}", helper.display()))?;

    if let Some(secret) = stdin_secret {
        if let Some(mut pipe) = child.stdin.take() {
            if let Err(err) = pipe
                .write_all(secret)
                .and_then(|()| pipe.write_all(b"\n"))
                .and_then(|()| pipe.flush())
            {
                drop(pipe);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("write dm-crypt stdin: {err}"));
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("dm-crypt stdin pipe unavailable".to_owned());
        }
    }

    let stderr_handle = child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe
                .take(u64::try_from(MAX_HELPER_STDERR_BYTES).unwrap_or(16_384))
                .read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("'{}' timed out", helper.display()));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("wait '{}': {err}", helper.display()));
            }
        }
    };
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "'{}' exited {status}: {}",
            helper.display(),
            String::from_utf8_lossy(&stderr_bytes).trim()
        ));
    }
    Ok(())
}

fn cmd_open(args: &[String]) -> Result<(), String> {
    let mut dm_crypt_bin = PathBuf::from(DEFAULT_DM_CRYPT_BIN);
    let mut key_file: Option<String> = None;
    let mut luks_type: Option<String> = None;
    let mut positional = Vec::new();
    let mut i = 0usize;
    let mut after_sep = false;

    while let Some(arg) = args.get(i) {
        if !after_sep && arg == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if after_sep {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--disable-udev" => {}
            "--type" => {
                i += 1;
                luks_type = Some(args.get(i).ok_or("--type requires a value")?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(args.get(i).ok_or("--key-file requires a value")?.clone());
            }
            "--dm-crypt-bin" => {
                i += 1;
                dm_crypt_bin = PathBuf::from(args.get(i).ok_or("--dm-crypt-bin requires a path")?);
            }
            other if other.starts_with('-') => return Err(format!("unknown open flag '{other}'")),
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    if luks_type.as_deref() != Some("luks2") {
        return Err("open requires --type luks2".to_owned());
    }
    let Some(device_str) = positional.first() else {
        return Err("open requires <device> <mapper_name>".to_owned());
    };
    let mapper_name = positional
        .get(1)
        .map(String::as_str)
        .unwrap_or(DEFAULT_STATE_MAPPER_NAME);
    if positional.len() != 2 {
        return Err("open expects exactly <device> <mapper_name>".to_owned());
    }
    validate_mapper_name(mapper_name)?;
    let device = Path::new(device_str);
    let passphrase = match key_file.as_deref() {
        Some("-") => {
            if !device.exists() {
                return Err(format!(
                    "open LUKS device '{}': not found",
                    device.display()
                ));
            }
            read_secret_stdin(MAX_PASSPHRASE_BYTES)?
        }
        Some(path) => read_secret_file(Path::new(path), MAX_PASSPHRASE_BYTES)?,
        None => return Err("open requires --key-file".to_owned()),
    };
    let recovered = recover_volume_key(device, passphrase.as_slice())?;
    let total_len = device_total_len(device)?;
    if total_len < recovered.data_offset {
        return Err("LUKS2 container shorter than segment data offset".to_owned());
    }
    let avail = total_len - recovered.data_offset;
    let payload_bytes = recovered.data_size.unwrap_or(avail).min(avail);
    let offset_sectors = recovered.data_offset / 512;
    let length_sectors = payload_bytes / 512;
    if length_sectors == 0 {
        return Err("LUKS2 payload length is zero sectors".to_owned());
    }
    let dm_uuid = format!(
        "CRYPT-LUKS2-{}-{mapper_name}",
        recovered.uuid.replace('-', "")
    );
    let key_hex = hex_encode_lower(recovered.volume_key.as_slice());
    let helper_args = vec![
        "create".to_owned(),
        "--name".to_owned(),
        mapper_name.to_owned(),
        "--uuid".to_owned(),
        dm_uuid,
        "--device".to_owned(),
        device_str.clone(),
        "--offset-sectors".to_owned(),
        offset_sectors.to_string(),
        "--length-sectors".to_owned(),
        length_sectors.to_string(),
        "--sector-size".to_owned(),
        recovered.sector_size.to_string(),
        "--cipher".to_owned(),
        recovered.cipher,
        "--iv-offset".to_owned(),
        recovered.iv_tweak.to_string(),
    ];
    run_dm_crypt_helper(&dm_crypt_bin, &helper_args, Some(key_hex.as_bytes()))
}

fn cmd_luks_add_key(args: &[String]) -> Result<(), String> {
    let mut target_slot: Option<u32> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut positional = Vec::new();
    let mut i = 0usize;
    let mut after_sep = false;

    while let Some(arg) = args.get(i) {
        if !after_sep && arg == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if after_sep {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--batch-mode" | "--disable-udev" => {}
            "--key-slot" => {
                i += 1;
                let raw = args.get(i).ok_or("--key-slot requires a numeric index")?;
                target_slot = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --key-slot '{raw}'"))?,
                );
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("--key-file requires a path")?,
                ));
            }
            "--pbkdf" => {
                i += 1;
                let pbkdf = args.get(i).ok_or("--pbkdf requires a value")?;
                if pbkdf != "pbkdf2" {
                    return Err(format!(
                        "unsupported --pbkdf '{pbkdf}' (only 'pbkdf2' is supported)"
                    ));
                }
            }
            "--hash" => {
                i += 1;
                let hash = args.get(i).ok_or("--hash requires a value")?;
                if hash != "sha256" {
                    return Err(format!(
                        "unsupported --hash '{hash}' (only 'sha256' is supported)"
                    ));
                }
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown luksAddKey flag '{other}'"));
            }
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    let Some(slot) = target_slot else {
        return Err("luksAddKey requires --key-slot".to_owned());
    };
    let Some(existing_kf) = key_file else {
        return Err("luksAddKey requires --key-file".to_owned());
    };
    let Some(device_str) = positional.first() else {
        return Err("luksAddKey requires <device> <new_keyfile|->".to_owned());
    };
    let new_kf_spec = positional
        .get(1)
        .map(String::as_str)
        .ok_or("luksAddKey requires <new_keyfile|->")?;
    if positional.len() != 2 {
        return Err("luksAddKey expects exactly <device> <new_keyfile|->".to_owned());
    }

    let device = Path::new(device_str);
    let existing_pass = read_secret_file(&existing_kf, MAX_PASSPHRASE_BYTES)?;
    let new_pass = if new_kf_spec == "-" {
        if !device.exists() {
            return Err(format!(
                "open LUKS device '{}': not found",
                device.display()
            ));
        }
        read_secret_stdin(MAX_PASSPHRASE_BYTES)?
    } else {
        read_secret_file(Path::new(new_kf_spec), MAX_PASSPHRASE_BYTES)?
    };
    add_keyslot_pbkdf2(device, existing_pass.as_slice(), new_pass.as_slice(), slot)
}

fn cmd_close(args: &[String]) -> Result<(), String> {
    let mut dm_crypt_bin = PathBuf::from(DEFAULT_DM_CRYPT_BIN);
    let mut positional = Vec::new();
    let mut i = 0usize;
    let mut after_sep = false;

    while let Some(arg) = args.get(i) {
        if !after_sep && arg == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if after_sep {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--disable-udev" => {}
            "--dm-crypt-bin" => {
                i += 1;
                dm_crypt_bin = PathBuf::from(args.get(i).ok_or("--dm-crypt-bin requires a path")?);
            }
            other if other.starts_with('-') => return Err(format!("unknown close flag '{other}'")),
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    if positional.len() != 1 {
        return Err("close expects exactly <mapper_name>".to_owned());
    }
    let Some(mapper_name) = positional.first() else {
        return Err("close requires <mapper_name>".to_owned());
    };
    validate_mapper_name(mapper_name)?;
    let helper_args = vec![
        "remove".to_owned(),
        "--name".to_owned(),
        mapper_name.clone(),
    ];
    run_dm_crypt_helper(&dm_crypt_bin, &helper_args, None)
}

fn cmd_encrypt_payload(args: &[String]) -> Result<(), String> {
    let mut key_file: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut i = 0usize;

    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("--key-file requires a path")?,
                ));
            }
            "--input" => {
                i += 1;
                input = Some(PathBuf::from(args.get(i).ok_or("--input requires a path")?));
            }
            "--output" => {
                i += 1;
                output = Some(PathBuf::from(
                    args.get(i).ok_or("--output requires a path")?,
                ));
            }
            other => return Err(format!("unknown encrypt-payload flag '{other}'")),
        }
        i += 1;
    }

    let kf = key_file.ok_or("encrypt-payload requires --key-file")?;
    let inp = input.ok_or("encrypt-payload requires --input")?;
    let out = output.ok_or("encrypt-payload requires --output")?;
    let pass = read_secret_file(&kf, MAX_PASSPHRASE_BYTES)?;
    let written = encrypt_payload_into_luks2(&out, &inp, pass.as_slice())?;
    println!("encrypted {written} bytes into {}", out.display());
    Ok(())
}

fn parse_pcr_arg(raw: &str) -> Result<(u8, [u8; 32]), String> {
    let (idx_str, hex_str) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --pcr '{raw}' (expected IDX=64HEX)"))?;
    let idx = idx_str
        .parse::<u8>()
        .ok()
        .filter(|&p| p < 24)
        .ok_or_else(|| format!("invalid PCR index '{idx_str}'"))?;
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("PCR {idx} value must be 64 hex chars"));
    }
    let mut digest = [0u8; 32];
    for (byte, pair) in digest.iter_mut().zip(trimmed.as_bytes().as_chunks::<2>().0) {
        let pair_str = std::str::from_utf8(pair).map_err(|_| "non-UTF8 hex".to_owned())?;
        *byte = u8::from_str_radix(pair_str, 16).map_err(|_| "invalid hex byte".to_owned())?;
    }
    Ok((idx, digest))
}

fn write_regular_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(mode),
    )
    .map_err(|e| format!("create '{}': {e}", path.display()))?;
    let _ = fchmod(&fd, Mode::from_raw_mode(mode));
    let mut f = File::from(fd);
    f.write_all(bytes)
        .map_err(|e| format!("write '{}': {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync '{}': {e}", path.display()))
}

fn cmd_seal_tpm2(args: &[String]) -> Result<(), String> {
    let mut tpm_dev: Option<PathBuf> = None;
    let mut swtpm_sock: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pcr_policy_path: Option<PathBuf> = None;
    let mut pcrs: Vec<(u8, [u8; 32])> = Vec::new();
    let mut i = 0usize;

    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--tpm" => {
                i += 1;
                tpm_dev = Some(PathBuf::from(args.get(i).ok_or("--tpm requires a path")?));
            }
            "--swtpm-sock" => {
                i += 1;
                swtpm_sock = Some(PathBuf::from(
                    args.get(i).ok_or("--swtpm-sock requires a socket path")?,
                ));
            }
            "--pcr" => {
                i += 1;
                let raw = args.get(i).ok_or("--pcr requires IDX=64HEX")?;
                pcrs.push(parse_pcr_arg(raw)?);
            }
            "--pcr-policy" => {
                i += 1;
                pcr_policy_path = Some(PathBuf::from(
                    args.get(i).ok_or("--pcr-policy requires a path")?,
                ));
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("--key-file requires a path")?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            other => return Err(format!("unknown seal-tpm2 flag '{other}'")),
        }
        i += 1;
    }

    let kf = key_file.ok_or("seal-tpm2 requires --key-file")?;
    let out = out_path.ok_or("seal-tpm2 requires --out")?;
    let bundle = match pcr_policy_path {
        Some(ref p) => Some(PcrPolicyBundle::load_from_path(p).map_err(|e| e.to_string())?),
        None => None,
    };
    if bundle.is_none() && pcrs.is_empty() {
        return Err("seal-tpm2 requires at least one --pcr IDX=64HEX".to_owned());
    }
    let secret = read_secret_file(&kf, MAX_SEAL_SECRET_BYTES)?;

    let seal_with = |wire: &mut dyn ipisd::luks::TpmWireTransport| -> Result<Vec<u8>, String> {
        if let Some(ref b) = bundle {
            let auth_pcrs = b.authorized_pcrs().map_err(|e| e.to_string())?;
            let pinned: Vec<(u8, [u8; 32])> = pcrs
                .iter()
                .copied()
                .filter(|(idx, _)| !auth_pcrs.contains(idx))
                .collect();
            seal_pcr_authorized_v3(wire, secret.as_slice(), &pinned, b).map_err(|e| e.to_string())
        } else {
            seal_pcr_bound_v2(wire, secret.as_slice(), &pcrs).map_err(|e| e.to_string())
        }
    };

    let sealed = match (tpm_dev, swtpm_sock) {
        (Some(dev), None) => {
            let mut wire = FileTpmTransport::open(&dev).map_err(|e| e.to_string())?;
            seal_with(&mut wire)?
        }
        (None, Some(sock)) => {
            let mut wire = UnixSocketTpmTransport::connect(&sock).map_err(|e| e.to_string())?;
            send_tpm2_startup_clear(&mut wire).map_err(|e| e.to_string())?;
            seal_with(&mut wire)?
        }
        _ => return Err("seal-tpm2 requires exactly one of --tpm or --swtpm-sock".to_owned()),
    };

    write_regular_atomic_mode(&out, &sealed, 0o600)?;
    println!("sealed {} bytes to {}", sealed.len(), out.display());
    Ok(())
}

fn parse_label_value(raw: &str, flag: &str) -> Result<(String, String), String> {
    let (label, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("{flag} expects LABEL=VALUE, got '{raw}'"))?;
    if label.trim().is_empty() || value.trim().is_empty() {
        return Err(format!("{flag} label and value must be non-empty"));
    }
    Ok((label.trim().to_owned(), value.trim().to_owned()))
}

fn cmd_sign_pcr_policy(args: &[String]) -> Result<(), String> {
    let mut key_der_path: Option<PathBuf> = None;
    let mut key_id: Option<String> = None;
    let mut policy_ref = String::from_utf8_lossy(DEFAULT_PCR_POLICY_REF).into_owned();
    let mut out_path: Option<PathBuf> = None;
    let mut entry_out: Option<PathBuf> = None;
    let mut measurements: Vec<(String, [u8; 32])> = Vec::new();
    let mut i = 0usize;

    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--key-pkcs8-der" => {
                i += 1;
                key_der_path = Some(PathBuf::from(
                    args.get(i).ok_or("--key-pkcs8-der requires a path")?,
                ));
            }
            "--key-id" => {
                i += 1;
                key_id = Some(args.get(i).ok_or("--key-id requires a string")?.clone());
            }
            "--policy-ref" => {
                i += 1;
                policy_ref = args.get(i).ok_or("--policy-ref requires a string")?.clone();
            }
            "--uki" => {
                i += 1;
                let (label, path_str) =
                    parse_label_value(args.get(i).ok_or("--uki requires LABEL=PATH")?, "--uki")?;
                let bytes = read_secret_file(Path::new(&path_str), 128 * 1024 * 1024)?;
                let pcr11 = calculate_uki_pcr11_from_pe(bytes.as_slice())
                    .map_err(|e| format!("calculate UKI PCR 11 for '{path_str}': {e}"))?;
                measurements.push((label, pcr11));
            }
            "--pcr11" => {
                i += 1;
                let (label, hex_val) = parse_label_value(
                    args.get(i).ok_or("--pcr11 requires LABEL=64HEX")?,
                    "--pcr11",
                )?;
                let (_, digest) = parse_pcr_arg(&format!("11={hex_val}"))?;
                measurements.push((label, digest));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out requires a path")?));
            }
            "--entry-out" => {
                i += 1;
                entry_out = Some(PathBuf::from(
                    args.get(i).ok_or("--entry-out requires a path")?,
                ));
            }
            other => return Err(format!("unknown sign-pcr-policy flag '{other}'")),
        }
        i += 1;
    }

    let key_path = key_der_path.ok_or("sign-pcr-policy requires --key-pkcs8-der")?;
    let key_id = key_id
        .filter(|s| !s.trim().is_empty())
        .ok_or("sign-pcr-policy requires non-empty --key-id")?;
    let out = out_path.ok_or("sign-pcr-policy requires --out")?;
    if measurements.is_empty() {
        return Err("sign-pcr-policy requires at least one --uki or --pcr11".to_owned());
    }
    if entry_out.is_some() && measurements.len() != 1 {
        return Err("--entry-out requires exactly one --uki or --pcr11".to_owned());
    }

    let pkcs8 = read_secret_file(&key_path, 16 * 1024)?;
    let mut entries = Vec::with_capacity(measurements.len());
    let mut pub_xy: Option<([u8; 32], [u8; 32])> = None;
    for (label, pcr11) in &measurements {
        let (entry, px, py) = sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_slice(),
            label,
            DEFAULT_AUTHORIZED_SEAL_PCRS,
            &[(11, *pcr11)],
            policy_ref.as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        pub_xy = Some((px, py));
        entries.push(entry);
    }
    let (pub_x, pub_y) = pub_xy.ok_or("no PCR policy entries signed")?;
    let hex32 = |b: &[u8; 32]| hex_encode_lower(b).as_str().to_owned();
    let bundle = PcrPolicyBundle {
        version: 1,
        key_id,
        pub_x_hex: hex32(&pub_x),
        pub_y_hex: hex32(&pub_y),
        entries,
    };
    bundle.validate().map_err(|e| e.to_string())?;
    let mut json = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
    json.push(b'\n');
    write_regular_atomic_mode(&out, &json, 0o644)?;
    if let Some(ep) = entry_out {
        let mut ej = serde_json::to_vec_pretty(&bundle.entries[0]).map_err(|e| e.to_string())?;
        ej.push(b'\n');
        write_regular_atomic_mode(&ep, &ej, 0o644)?;
    }
    println!(
        "signed {} PCR policy entry(s) into {}",
        bundle.entries.len(),
        out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    fn s(v: &str) -> String {
        v.to_owned()
    }

    #[test]
    fn validates_mapper_names_hex_encoding_pcr_args_and_help() {
        dispatch(&[s("--help")]).unwrap();
        assert!(dispatch(&[]).is_err());
        assert!(dispatch(&[s("bogus")]).is_err());

        assert!(validate_mapper_name("ibitus-state_01").is_ok());
        assert!(validate_mapper_name("").is_err());
        assert!(validate_mapper_name("../bad").is_err());
        assert!(validate_mapper_name(&"a".repeat(65)).is_err());

        assert_eq!(
            hex_encode_lower(&[0x00, 0x0f, 0xa5, 0xff]).as_str(),
            "000fa5ff"
        );

        let (idx, dig) = parse_pcr_arg(&format!("7={}", "ab".repeat(32))).unwrap();
        assert_eq!(idx, 7);
        assert_eq!(dig, [0xab; 32]);
        assert!(parse_pcr_arg("7:bad").is_err());
        assert!(parse_pcr_arg(&format!("24={}", "00".repeat(32))).is_err());
        assert!(parse_pcr_arg("11=short").is_err());
        assert!(parse_pcr_arg(&format!("11={}", "zz".repeat(32))).is_err());
    }

    #[test]
    fn exercises_close_open_luks_add_key_encrypt_payload_and_seal_validation() {
        let dir = tempdir().unwrap();
        let helper = dir.path().join("mock-dm-crypt");
        let recorded = dir.path().join("dm-args.txt");
        fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nif [ \"$1\" = \"create\" ]; then IFS= read -r _ || true; fi\nexit 0\n",
                recorded.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();

        cmd_close(&[
            s("--disable-udev"),
            s("--dm-crypt-bin"),
            helper.to_str().unwrap().to_owned(),
            s("--"),
            s("ibitus-state"),
        ])
        .unwrap();
        assert!(fs::read_to_string(&recorded).unwrap().contains("remove"));

        // Reject invalid flags and missing arguments across subcommands.
        assert!(cmd_close(&[s("--bad")]).is_err());
        assert!(cmd_close(&[]).is_err());
        assert!(cmd_open(&[s("--type"), s("luks1")]).is_err());
        assert!(cmd_open(&[s("--type"), s("luks2"), s("--bad")]).is_err());
        assert!(cmd_open(&[s("--type"), s("luks2"), s("dev")]).is_err());
        assert!(cmd_open(&[s("--type"), s("luks2"), s("dev"), s("name")]).is_err());
        assert!(cmd_luks_add_key(&[]).is_err());
        assert!(cmd_luks_add_key(&[s("--key-slot"), s("bad")]).is_err());
        assert!(cmd_luks_add_key(&[s("--key-slot"), s("1")]).is_err());
        assert!(cmd_encrypt_payload(&[]).is_err());
        assert!(cmd_encrypt_payload(&[s("--unknown")]).is_err());
        assert!(cmd_seal_tpm2(&[]).is_err());
        assert!(cmd_seal_tpm2(&[s("--unknown")]).is_err());
        assert!(cmd_sign_pcr_policy(&[]).is_err());
        assert!(cmd_sign_pcr_policy(&[s("--unknown")]).is_err());

        // Exercise sign-pcr-policy end-to-end with raw PKCS#8 DER key (no PEM headers).
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let key_der = dir.path().join("ota-pcr.der");
        let pol_out = dir.path().join("pcr-policy.json");
        let entry_out = dir.path().join("slot-b-entry.json");
        fs::write(&key_der, pkcs8.as_ref()).unwrap();
        cmd_sign_pcr_policy(&[
            s("--key-pkcs8-der"),
            key_der.to_str().unwrap().to_owned(),
            s("--key-id"),
            s("ota-k1"),
            s("--pcr11"),
            format!("slot-b={}", "22".repeat(32)),
            s("--out"),
            pol_out.to_str().unwrap().to_owned(),
            s("--entry-out"),
            entry_out.to_str().unwrap().to_owned(),
        ])
        .unwrap();
        let loaded = PcrPolicyBundle::load_from_path(&pol_out).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].label, "slot-b");
        assert!(entry_out.is_file());

        // Exercise live cmd_open + cmd_luks_add_key with host cryptsetup when available.
        let cryptsetup = Path::new("/usr/sbin/cryptsetup");
        if cryptsetup.is_file() {
            let img = dir.path().join("cli.luks2");
            let kf0 = dir.path().join("k0.bin");
            let kf1 = dir.path().join("k1.bin");
            fs::write(&kf0, b"11111111111111111111111111111111").unwrap();
            fs::write(&kf1, b"22222222222222222222222222222222").unwrap();
            let f = File::create(&img).unwrap();
            f.set_len(32 * 1024 * 1024).unwrap();
            drop(f);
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
            assert!(st.success());

            cmd_luks_add_key(&[
                s("--batch-mode"),
                s("--disable-udev"),
                s("--key-slot"),
                s("1"),
                s("--key-file"),
                kf0.to_str().unwrap().to_owned(),
                s("--"),
                img.to_str().unwrap().to_owned(),
                kf1.to_str().unwrap().to_owned(),
            ])
            .unwrap();

            cmd_open(&[
                s("--type"),
                s("luks2"),
                s("--disable-udev"),
                s("--dm-crypt-bin"),
                helper.to_str().unwrap().to_owned(),
                s("--key-file"),
                kf1.to_str().unwrap().to_owned(),
                s("--"),
                img.to_str().unwrap().to_owned(),
                s("ibitus-state"),
            ])
            .unwrap();
            let open_args = fs::read_to_string(&recorded).unwrap();
            assert!(open_args.contains("create"));
            assert!(open_args.contains("CRYPT-LUKS2-"));

            let plain = dir.path().join("payload.bin");
            fs::write(&plain, vec![0x5a; 4096]).unwrap();
            cmd_encrypt_payload(&[
                s("--key-file"),
                kf1.to_str().unwrap().to_owned(),
                s("--input"),
                plain.to_str().unwrap().to_owned(),
                s("--output"),
                img.to_str().unwrap().to_owned(),
            ])
            .unwrap();

            assert!(
                cmd_seal_tpm2(&[
                    s("--tpm"),
                    plain.to_str().unwrap().to_owned(),
                    s("--pcr"),
                    format!("7={}", "00".repeat(32)),
                    s("--key-file"),
                    kf0.to_str().unwrap().to_owned(),
                    s("--out"),
                    dir.path().join("out.sealed").to_str().unwrap().to_owned(),
                ])
                .is_err()
            );
            assert!(
                cmd_seal_tpm2(&[
                    s("--key-file"),
                    kf0.to_str().unwrap().to_owned(),
                    s("--pcr"),
                    format!("7={}", "00".repeat(32)),
                    s("--out"),
                    dir.path().join("out.sealed").to_str().unwrap().to_owned(),
                ])
                .is_err()
            );
        }

        // Keyfile error paths.
        assert!(read_secret_file(&dir.path().join("absent"), 64).is_err());
        let empty = dir.path().join("empty");
        fs::write(&empty, b"").unwrap();
        assert!(read_secret_file(&empty, 64).is_err());
        let big = dir.path().join("big");
        fs::write(&big, vec![b'x'; 65]).unwrap();
        assert!(read_secret_file(&big, 64).is_err());
    }

    #[test]
    fn exercises_full_cli_with_synthetic_luks2_and_loopback_mssim_without_host_tools() {
        use std::num::NonZeroU32;
        use std::os::unix::net::UnixListener;

        use aws_lc_rs::digest;
        use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use ipisd::luks::{EXPECTED_LUKS2_CIPHER, LUKS2_BINARY_HEADER_LEN, LUKS2_MAGIC};
        use ipisd::luks2_crypto::{Aes256Xts, af_split_sha256};

        fn synth_header(
            base_bin: &[u8],
            magic: &[u8; 6],
            hdr_offset: u64,
            json_bytes: &[u8],
            hdr_size: usize,
        ) -> Vec<u8> {
            let mut out = vec![0u8; hdr_size];
            out[..LUKS2_BINARY_HEADER_LEN].copy_from_slice(base_bin);
            out[0..6].copy_from_slice(magic);
            out[16..24].copy_from_slice(&1u64.to_be_bytes());
            out[104..112].copy_from_slice(&hdr_offset.to_be_bytes());
            out[LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + json_bytes.len()]
                .copy_from_slice(json_bytes);
            out[448..512].fill(0);
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(&out);
            out[448..480].copy_from_slice(ctx.finish().as_ref());
            out
        }

        let dir = tempdir().unwrap();
        let img = dir.path().join("synth.luks2");
        let hdr_size = 16_384u64;
        let data_offset = 2 * 1024 * 1024u64;
        let total_size = data_offset + 8_192;

        let rng = SystemRandom::new();
        let mut master_key = [0u8; 64];
        let mut ks_salt = [0u8; 32];
        let mut dig_salt = [0u8; 32];
        let mut pass0 = [0u8; 32];
        let mut pass1 = [0u8; 32];
        rng.fill(&mut master_key).unwrap();
        rng.fill(&mut ks_salt).unwrap();
        rng.fill(&mut dig_salt).unwrap();
        rng.fill(&mut pass0).unwrap();
        rng.fill(&mut pass1).unwrap();
        let pass0_hex = hex_encode_lower(&pass0);
        let pass1_hex = hex_encode_lower(&pass1);

        let iters = NonZeroU32::new(1_000).unwrap();
        let mut slot_key = [0u8; 64];
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            iters,
            &ks_salt,
            pass0_hex.as_bytes(),
            &mut slot_key,
        );
        let mut split = af_split_sha256(&master_key, 8, &rng).unwrap();
        Aes256Xts::new(&slot_key)
            .unwrap()
            .encrypt_sectors(split.as_mut_slice(), 512, 0)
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
        let meta = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 64,
                    "af": { "type": "luks1", "stripes": 8, "hash": "sha256" },
                    "area": {
                        "type": "raw",
                        "offset": slot0_offset.to_string(),
                        "size": "4096",
                        "encryption": EXPECTED_LUKS2_CIPHER,
                        "key_size": 64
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
            }
        });
        let mut base_bin = vec![0u8; LUKS2_BINARY_HEADER_LEN];
        base_bin[0..6].copy_from_slice(LUKS2_MAGIC);
        base_bin[6..8].copy_from_slice(&2u16.to_be_bytes());
        base_bin[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        base_bin[72..78].copy_from_slice(b"sha256");
        base_bin[112..120].copy_from_slice(&(data_offset - hdr_size * 2).to_be_bytes());
        let uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        base_bin[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        let json_bytes = serde_json::to_vec(&meta).unwrap();
        let primary = synth_header(&base_bin, LUKS2_MAGIC, 0, &json_bytes, hdr_size as usize);
        let secondary = synth_header(
            &base_bin,
            b"SKUL\xba\xbe",
            hdr_size,
            &json_bytes,
            hdr_size as usize,
        );
        let mut container = vec![0u8; total_size as usize];
        container[..hdr_size as usize].copy_from_slice(&primary);
        container[hdr_size as usize..(hdr_size * 2) as usize].copy_from_slice(&secondary);
        container[slot0_offset as usize..slot0_offset as usize + split.len()]
            .copy_from_slice(split.as_slice());
        fs::write(&img, &container).unwrap();

        let kf0 = dir.path().join("kf0.hex");
        let kf1 = dir.path().join("kf1.hex");
        fs::write(&kf0, pass0_hex.as_bytes()).unwrap();
        fs::write(&kf1, pass1_hex.as_bytes()).unwrap();

        // 1. cmd_luks_add_key enrolls slot 1 purely in Rust (no host cryptsetup).
        cmd_luks_add_key(&[
            s("--batch-mode"),
            s("--disable-udev"),
            s("--key-slot"),
            s("1"),
            s("--key-file"),
            kf0.to_str().unwrap().to_owned(),
            s("--"),
            img.to_str().unwrap().to_owned(),
            kf1.to_str().unwrap().to_owned(),
        ])
        .unwrap();

        // 2. cmd_open opens via enrolled slot 1 invoking mock-dm-crypt helper.
        let helper = dir.path().join("mock-dm-crypt");
        let recorded = dir.path().join("dm-open.args");
        fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nIFS= read -r _ || true\nexit 0\n",
                recorded.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        cmd_open(&[
            s("--type"),
            s("luks2"),
            s("--disable-udev"),
            s("--dm-crypt-bin"),
            helper.to_str().unwrap().to_owned(),
            s("--key-file"),
            kf1.to_str().unwrap().to_owned(),
            s("--"),
            img.to_str().unwrap().to_owned(),
            s("ibitus-state"),
        ])
        .unwrap();
        let args_txt = fs::read_to_string(&recorded).unwrap();
        assert!(args_txt.contains("create") && args_txt.contains("CRYPT-LUKS2-"));

        // 3. cmd_encrypt_payload encrypts payload sectors using slot 1 passphrase.
        let plain = dir.path().join("plain.bin");
        fs::write(&plain, vec![0x33u8; 4096]).unwrap();
        cmd_encrypt_payload(&[
            s("--key-file"),
            kf1.to_str().unwrap().to_owned(),
            s("--input"),
            plain.to_str().unwrap().to_owned(),
            s("--output"),
            img.to_str().unwrap().to_owned(),
        ])
        .unwrap();

        // 4. cmd_seal_tpm2 exercises --swtpm-sock end-to-end against loopback MSSIM mock.
        let sock = dir.path().join("cli-mock-tpm.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let expected_secret = fs::read(&kf1).unwrap();
        let srv = std::thread::spawn(move || {
            use aws_lc_rs::agreement;
            use aws_lc_rs::cipher::{AES_128, DecryptingKey, DecryptionContext, UnboundCipherKey};
            use aws_lc_rs::hmac;
            use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
            use ibitus_tpm2_wire::{
                SWTPM_CMD_SEND_COMMAND, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_NULL,
                TPM_ALG_SHA256, TPM_CC_CREATE, TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT,
                TPM_CC_POLICY_GET_DIGEST, TPM_CC_POLICY_PCR, TPM_CC_START_AUTH_SESSION,
                TPM_CC_STARTUP, TPM_ECC_NIST_P256, TPM_SE_HMAC, TPM_ST_NO_SESSIONS,
                TPM_ST_SESSIONS, kdfa_sha256,
            };
            let read_u16 = |b: &[u8], off: &mut usize| -> Vec<u8> {
                let len = usize::from(u16::from_be_bytes([b[*off], b[*off + 1]]));
                *off += 2;
                let s = b[*off..*off + len].to_vec();
                *off += len;
                s
            };
            let set_len = |out: &mut [u8]| {
                let l = u32::try_from(out.len()).unwrap();
                out[2..6].copy_from_slice(&l.to_be_bytes());
            };
            let (mut stream, _) = listener.accept().unwrap();
            let mut srk_priv: Option<agreement::PrivateKey> = None;
            let mut srk_pub_x = [0u8; 32];
            let mut srk_pub_y = [0u8; 32];
            let mut session_key: Option<zeroize::Zeroizing<[u8; 32]>> = None;
            let mut start_nonce_tpm = [0u8; 16];
            loop {
                let mut hdr = [0u8; 9];
                if stream.read_exact(&mut hdr).is_err() {
                    break;
                }
                assert_eq!(
                    u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
                    SWTPM_CMD_SEND_COMMAND
                );
                let len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
                let mut cmd = vec![0u8; len];
                stream.read_exact(&mut cmd).unwrap();
                let cc = u32::from_be_bytes(cmd[6..10].try_into().unwrap());
                let mut resp = Vec::new();
                match cc {
                    TPM_CC_STARTUP | TPM_CC_POLICY_PCR | TPM_CC_FLUSH_CONTEXT => {
                        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&10u32.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                    }
                    TPM_CC_CREATE_PRIMARY => {
                        let pk = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
                        let pub_b = pk.compute_public_key().unwrap();
                        srk_pub_x.copy_from_slice(&pub_b.as_ref()[1..33]);
                        srk_pub_y.copy_from_slice(&pub_b.as_ref()[33..65]);
                        srk_priv = Some(pk);
                        let mut public = Vec::new();
                        public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
                        public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                        public.extend_from_slice(&0x0003_0072u32.to_be_bytes());
                        public.extend_from_slice(&0u16.to_be_bytes());
                        public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
                        public.extend_from_slice(&128u16.to_be_bytes());
                        public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
                        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
                        public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
                        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
                        public.extend_from_slice(&32u16.to_be_bytes());
                        public.extend_from_slice(&srk_pub_x);
                        public.extend_from_slice(&32u16.to_be_bytes());
                        public.extend_from_slice(&srk_pub_y);
                        resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                        resp.extend_from_slice(&((2 + public.len()) as u32).to_be_bytes());
                        resp.extend_from_slice(&(public.len() as u16).to_be_bytes());
                        resp.extend_from_slice(&public);
                        set_len(&mut resp);
                    }
                    TPM_CC_START_AUTH_SESSION => {
                        let mut off = 18usize;
                        let nonce_caller = read_u16(&cmd, &mut off);
                        let enc_salt = read_u16(&cmd, &mut off);
                        let session_type = cmd[off];
                        if session_type == TPM_SE_HMAC {
                            let mut soff = 0usize;
                            let eph_x = read_u16(&enc_salt, &mut soff);
                            let eph_y = read_u16(&enc_salt, &mut soff);
                            let mut eph_pt = Vec::with_capacity(65);
                            eph_pt.push(0x04);
                            eph_pt.extend_from_slice(&eph_x);
                            eph_pt.extend_from_slice(&eph_y);
                            let peer_pub =
                                agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, eph_pt);
                            let priv_k = srk_priv.take().unwrap();
                            let salt = agreement::agree(&priv_k, &peer_pub, (), |z_x| {
                                let mut ctx = digest::Context::new(&digest::SHA256);
                                ctx.update(&1u32.to_be_bytes());
                                ctx.update(z_x);
                                ctx.update(b"SECRET\0");
                                ctx.update(&eph_x);
                                ctx.update(&srk_pub_x);
                                let arr: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                                Ok(zeroize::Zeroizing::new(arr))
                            })
                            .unwrap();
                            start_nonce_tpm = [0x44u8; 16];
                            session_key = Some(
                                kdfa_sha256(
                                    salt.as_slice(),
                                    b"ATH\0",
                                    &start_nonce_tpm,
                                    &nonce_caller,
                                )
                                .unwrap(),
                            );
                            resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0x0300_0002u32.to_be_bytes());
                            resp.extend_from_slice(&16u16.to_be_bytes());
                            resp.extend_from_slice(&start_nonce_tpm);
                            set_len(&mut resp);
                        } else {
                            resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                            resp.extend_from_slice(&14u32.to_be_bytes());
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            resp.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                        }
                    }
                    TPM_CC_POLICY_GET_DIGEST => {
                        let pol = [0x19u8; 32];
                        let total = u32::try_from(12 + pol.len()).unwrap();
                        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&total.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&(pol.len() as u16).to_be_bytes());
                        resp.extend_from_slice(&pol);
                    }
                    TPM_CC_CREATE => {
                        assert!(
                            !cmd.windows(expected_secret.len())
                                .any(|w| w == expected_secret.as_slice()),
                            "TPM2_Create must not send plaintext keyfile bytes on the wire"
                        );
                        let mut aoff = 22usize;
                        let nc = read_u16(&cmd, &mut aoff);
                        let attrs = cmd[aoff];
                        let auth_len = u32::from_be_bytes(cmd[14..18].try_into().unwrap()) as usize;
                        let mut poff = 18 + auth_len;
                        let mut sens = read_u16(&cmd, &mut poff);
                        let sk = session_key.as_ref().unwrap();
                        let kv =
                            kdfa_sha256(sk.as_slice(), b"CFB\0", &nc, &start_nonce_tpm).unwrap();
                        let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                        DecryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                            .unwrap()
                            .decrypt(&mut sens, DecryptionContext::Iv128(FixedLength::from(&iv)))
                            .unwrap();
                        let slen = usize::from(u16::from_be_bytes([sens[2], sens[3]]));
                        assert_eq!(&sens[4..4 + slen], expected_secret.as_slice());

                        let priv_b = b"cli-priv";
                        let pub_b = b"cli-pub";
                        let mut params = Vec::new();
                        params.extend_from_slice(&(priv_b.len() as u16).to_be_bytes());
                        params.extend_from_slice(priv_b);
                        params.extend_from_slice(&(pub_b.len() as u16).to_be_bytes());
                        params.extend_from_slice(pub_b);
                        let rn = [0xA9u8; 16];
                        let mut rp = digest::Context::new(&digest::SHA256);
                        rp.update(&0u32.to_be_bytes());
                        rp.update(&TPM_CC_CREATE.to_be_bytes());
                        rp.update(&params);
                        let h = rp.finish();
                        let mut mac_msg = Vec::with_capacity(32 + 16 + nc.len() + 1);
                        mac_msg.extend_from_slice(h.as_ref());
                        mac_msg.extend_from_slice(&rn);
                        mac_msg.extend_from_slice(&nc);
                        mac_msg.push(attrs);
                        let mac =
                            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, sk.as_slice()), &mac_msg);
                        resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&(params.len() as u32).to_be_bytes());
                        resp.extend_from_slice(&params);
                        resp.extend_from_slice(&16u16.to_be_bytes());
                        resp.extend_from_slice(&rn);
                        resp.push(attrs);
                        resp.extend_from_slice(&32u16.to_be_bytes());
                        resp.extend_from_slice(mac.as_ref());
                        set_len(&mut resp);
                    }
                    other => panic!("unexpected mock TPM cmd 0x{other:08x}"),
                }
                stream
                    .write_all(&(u32::try_from(resp.len()).unwrap()).to_be_bytes())
                    .unwrap();
                stream.write_all(&resp).unwrap();
                stream.write_all(&0u32.to_be_bytes()).unwrap();
            }
        });
        let sealed_out = dir.path().join("state.sealed");
        let pcr_hex = hex_encode_lower(&pass0);
        cmd_seal_tpm2(&[
            s("--swtpm-sock"),
            sock.to_str().unwrap().to_owned(),
            s("--pcr"),
            format!("7={}", pcr_hex.as_str()),
            s("--key-file"),
            kf1.to_str().unwrap().to_owned(),
            s("--out"),
            sealed_out.to_str().unwrap().to_owned(),
        ])
        .unwrap();
        assert!(sealed_out.is_file());
        srv.join().unwrap();
    }

    fn build_synthetic_uki(cmdline: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x380];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84 + 2..0x84 + 4].copy_from_slice(&2u16.to_le_bytes());
        pe[0x84 + 16..0x84 + 18].copy_from_slice(&0u16.to_le_bytes());
        let sections: [(&[u8; 8], &[u8], u32); 2] = [
            (b".linux\0\0", b"kernel", 0x200),
            (b".cmdline", cmdline, 0x280),
        ];
        for (i, (name, data, ptr)) in sections.iter().enumerate() {
            let off = 0x80 + 24 + i * 40;
            pe[off..off + 8].copy_from_slice(*name);
            let len = u32::try_from(data.len()).unwrap();
            pe[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
            pe[off + 16..off + 20].copy_from_slice(&len.to_le_bytes());
            pe[off + 20..off + 24].copy_from_slice(&ptr.to_le_bytes());
            let p = usize::try_from(*ptr).unwrap();
            pe[p..p + data.len()].copy_from_slice(data);
        }
        pe
    }

    #[test]
    fn sign_pcr_policy_cli_and_seal_pcr_policy_validation_paths() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

        let dir = tempdir().unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_path = dir.path().join("policy.pk8.der");
        fs::write(&key_path, pkcs8.as_ref()).unwrap();
        let uki_path = dir.path().join("slot-a.efi");
        fs::write(&uki_path, build_synthetic_uki(b"ibitus.slot=a")).unwrap();
        let bundle_out = dir.path().join("pcr-policy.json");
        let entry_out = dir.path().join("entry-a.json");

        // Single --uki with --entry-out succeeds and produces valid PcrPolicyBundle.
        dispatch(&[
            s("sign-pcr-policy"),
            s("--key-pkcs8-der"),
            key_path.to_str().unwrap().to_owned(),
            s("--key-id"),
            s("k-test-1"),
            s("--policy-ref"),
            s("ibitus-pcr-auth-v1"),
            s("--uki"),
            format!("slot-a={}", uki_path.display()),
            s("--out"),
            bundle_out.to_str().unwrap().to_owned(),
            s("--entry-out"),
            entry_out.to_str().unwrap().to_owned(),
        ])
        .unwrap();
        let loaded = PcrPolicyBundle::load_from_path(&bundle_out).unwrap();
        assert_eq!(loaded.key_id, "k-test-1");
        assert_eq!(loaded.entries.len(), 1);
        assert!(entry_out.is_file());

        // Multiple entries (--uki + --pcr11) succeed without --entry-out.
        let pcr11_hex = "ab".repeat(32);
        dispatch(&[
            s("sign-pcr-policy"),
            s("--key-pkcs8-der"),
            key_path.to_str().unwrap().to_owned(),
            s("--key-id"),
            s("k-test-2"),
            s("--uki"),
            format!("slot-a={}", uki_path.display()),
            s("--pcr11"),
            format!("slot-b={pcr11_hex}"),
            s("--out"),
            bundle_out.to_str().unwrap().to_owned(),
        ])
        .unwrap();
        assert_eq!(
            PcrPolicyBundle::load_from_path(&bundle_out)
                .unwrap()
                .entries
                .len(),
            2
        );

        // parse_label_value and cmd_sign_pcr_policy rejection paths.
        assert!(parse_label_value("no-equals", "--uki").is_err());
        assert!(parse_label_value("=val", "--uki").is_err());
        assert!(parse_label_value("label=", "--uki").is_err());
        assert!(cmd_sign_pcr_policy(&[s("--unknown")]).is_err());
        assert!(cmd_sign_pcr_policy(&[s("--key-id"), s("k"), s("--out"), s("/tmp/x")]).is_err());
        assert!(
            cmd_sign_pcr_policy(&[
                s("--key-pkcs8-der"),
                key_path.to_str().unwrap().to_owned(),
                s("--out"),
                s("/tmp/x")
            ])
            .is_err()
        );
        assert!(
            cmd_sign_pcr_policy(&[
                s("--key-pkcs8-der"),
                key_path.to_str().unwrap().to_owned(),
                s("--key-id"),
                s("k")
            ])
            .is_err()
        );
        assert!(
            cmd_sign_pcr_policy(&[
                s("--key-pkcs8-der"),
                key_path.to_str().unwrap().to_owned(),
                s("--key-id"),
                s("k"),
                s("--out"),
                bundle_out.to_str().unwrap().to_owned(),
            ])
            .is_err()
        );
        // --entry-out with 2 measurements must fail.
        assert!(
            cmd_sign_pcr_policy(&[
                s("--key-pkcs8-der"),
                key_path.to_str().unwrap().to_owned(),
                s("--key-id"),
                s("k"),
                s("--pcr11"),
                format!("a={pcr11_hex}"),
                s("--pcr11"),
                format!("b={}", "cd".repeat(32)),
                s("--out"),
                bundle_out.to_str().unwrap().to_owned(),
                s("--entry-out"),
                entry_out.to_str().unwrap().to_owned(),
            ])
            .is_err()
        );

        // cmd_seal_tpm2 --pcr-policy validation (missing file, bad JSON, missing --tpm/--swtpm-sock).
        let kf = dir.path().join("key.bin");
        fs::write(&kf, b"0123456789abcdef0123456789abcdef").unwrap();
        let bad_pol = dir.path().join("bad-policy.json");
        fs::write(&bad_pol, b"{bad").unwrap();
        let sealed_out = dir.path().join("out.sealed");
        assert!(
            cmd_seal_tpm2(&[
                s("--key-file"),
                kf.to_str().unwrap().to_owned(),
                s("--out"),
                sealed_out.to_str().unwrap().to_owned(),
                s("--pcr-policy"),
                bad_pol.to_str().unwrap().to_owned(),
            ])
            .is_err()
        );
        assert!(
            cmd_seal_tpm2(&[
                s("--key-file"),
                kf.to_str().unwrap().to_owned(),
                s("--out"),
                sealed_out.to_str().unwrap().to_owned(),
                s("--pcr-policy"),
                bundle_out.to_str().unwrap().to_owned(),
            ])
            .is_err()
        );

        // cmd_luks_add_key accepts --pbkdf pbkdf2 --hash sha256 and rejects others fail-closed.
        let missing_dev = dir.path().join("no-such.luks");
        let missing_dev_s = missing_dev.to_str().unwrap().to_owned();
        let accepted_err = cmd_luks_add_key(&[
            s("--batch-mode"),
            s("--key-slot"),
            s("1"),
            s("--pbkdf"),
            s("pbkdf2"),
            s("--hash"),
            s("sha256"),
            s("--key-file"),
            kf.to_str().unwrap().to_owned(),
            s("--"),
            missing_dev_s.clone(),
            s("-"),
        ])
        .unwrap_err();
        assert!(
            !accepted_err.contains("unknown luksAddKey flag")
                && !accepted_err.contains("unsupported --pbkdf")
                && !accepted_err.contains("unsupported --hash"),
            "unexpected arg error: {accepted_err}"
        );
        assert!(
            cmd_luks_add_key(&[
                s("--key-slot"),
                s("1"),
                s("--pbkdf"),
                s("argon2id"),
                s("--key-file"),
                kf.to_str().unwrap().to_owned(),
                s("--"),
                missing_dev_s.clone(),
                s("-"),
            ])
            .unwrap_err()
            .contains("unsupported --pbkdf")
        );
        assert!(
            cmd_luks_add_key(&[
                s("--key-slot"),
                s("1"),
                s("--hash"),
                s("sha512"),
                s("--key-file"),
                kf.to_str().unwrap().to_owned(),
                s("--"),
                missing_dev_s,
                s("-"),
            ])
            .unwrap_err()
            .contains("unsupported --hash")
        );
    }
}
