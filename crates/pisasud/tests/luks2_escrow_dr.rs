// SPDX-License-Identifier: Apache-2.0
//! End-to-end offline LUKS2 disaster recovery tests via `IBESC1\0` escrow envelopes (`#159`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use ipisd::luks::LUKS2_BINARY_HEADER_LEN;
use ipisd::luks2_crypto::{Aes256Xts, add_keyslot_pbkdf2, recover_volume_key};

const EXPECTED_XTS_KEY_BYTES: usize = 64;
use ipisd::luks2_format::{
    Luks2FormatParams, encrypt_stream_into_luks2_at_offset, format_luks2_at_offset,
};
use pisasud::escrow::{
    ESCROW_ENVELOPE_MAGIC, LinuxLuksKeyslotEnroller, RecoveryKeyEnroller,
    unwrap_recovery_key_from_escrow,
};
use pisasud::state::{PisasuState, StateError};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::Value;
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;

struct PureRustLuksEnroller {
    luks_img: PathBuf,
    primary_pass: Vec<u8>,
}

impl RecoveryKeyEnroller for PureRustLuksEnroller {
    fn enroll_recovery_key(&self, recovery_key: &[u8], keyslot: u32) -> Result<u32, StateError> {
        add_keyslot_pbkdf2(&self.luks_img, &self.primary_pass, recovery_key, keyslot)
            .map_err(StateError::PreconditionFailed)?;
        Ok(keyslot)
    }
}

fn generate_ec_p256_pem_pair() -> Result<(Vec<u8>, Vec<u8>), rcgen::Error> {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    Ok((
        kp.public_key_pem().into_bytes(),
        kp.serialize_pem().into_bytes(),
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in sum.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn destroy_keyslot_zero_area(luks_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = OpenOptions::new().read(true).write(true).open(luks_path)?;
    let mut hdr = vec![0u8; 16_384];
    file.read_exact(&mut hdr)?;
    let json_area = &hdr[LUKS2_BINARY_HEADER_LEN..];
    let end = json_area
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_area.len());
    let meta: Value = serde_json::from_slice(&json_area[..end])?;
    let off: u64 = meta["keyslots"]["0"]["area"]["offset"]
        .as_str()
        .ok_or("missing keyslot 0 offset")?
        .parse()?;
    let size: usize = meta["keyslots"]["0"]["area"]["size"]
        .as_str()
        .ok_or("missing keyslot 0 size")?
        .parse()?;
    file.seek(SeekFrom::Start(off))?;
    file.write_all(&vec![0u8; size])?;
    file.sync_all()?;
    Ok(())
}

#[test]
fn offline_luks2_disaster_recovery_via_ibesc1_escrow_pure_rust() {
    let dir = tempdir().unwrap();
    let rng = SystemRandom::new();
    let primary_pass = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();

    let (pub_pem, priv_pem) = generate_ec_p256_pem_pair().unwrap();
    let (_other_pub, other_priv) = generate_ec_p256_pem_pair().unwrap();

    let luks_img = dir.path().join("state-dr.luks2");
    let region_len = 20 * 1024 * 1024u64;
    let params = Luks2FormatParams {
        data_offset: 16 * 1024 * 1024,
        sector_size: 4_096,
        pbkdf2_iterations: 1_000,
        ..Default::default()
    };

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&luks_img)
        .unwrap();
    file.set_len(region_len).unwrap();
    let (_uuid, volume_key) =
        format_luks2_at_offset(&mut file, 0, region_len, &primary_pass, &params).unwrap();

    // Realistic multi-sector /var/lib/ibitus payload (> 8 KiB with JSON sentinel).
    let sentinel = br#"{"ibitus_dr_sentinel":"v0.3.0","slot":"A"}"#;
    let mut plaintext: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
    plaintext[..sentinel.len()].copy_from_slice(sentinel);
    let plain_path = dir.path().join("state-payload.bin");
    fs::write(&plain_path, &plaintext).unwrap();
    let written = encrypt_stream_into_luks2_at_offset(
        &mut file,
        0,
        region_len,
        params.data_offset,
        params.sector_size,
        volume_key.as_slice(),
        &plain_path,
    )
    .unwrap();
    assert_eq!(written, 12_288);
    drop(file);

    // Enroll recovery key via PisasuState::escrow_recovery_key using pure-Rust LUKS2 slot writer.
    let state_dir = dir.path().join("state");
    let state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.3.0",
        &"a".repeat(64),
    )
    .unwrap()
    .with_recovery_key_enroller(Arc::new(PureRustLuksEnroller {
        luks_img: luks_img.clone(),
        primary_pass: primary_pass.to_vec(),
    }));
    let outcome = state.escrow_recovery_key(&pub_pem).unwrap();
    assert!(
        outcome
            .wrapped_recovery_key
            .starts_with(ESCROW_ENVELOPE_MAGIC.as_slice())
    );
    assert_eq!(outcome.luks_keyslot, 1);

    let escrow_record = fs::read_to_string(state_dir.join("pisasu/recovery-escrow.json")).unwrap();
    assert!(escrow_record.contains(&outcome.key_fingerprint_sha256));
    assert!(!escrow_record.contains("wrapped_recovery_key"));

    // Negative checks: wrong key and tampered ciphertext fail closed.
    assert!(unwrap_recovery_key_from_escrow(&outcome.wrapped_recovery_key, &other_priv).is_err());
    let mut tampered = outcome.wrapped_recovery_key.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xAA;
    }
    assert!(unwrap_recovery_key_from_escrow(&tampered, &priv_pem).is_err());

    // Unwrap escrow envelope with legitimate operator private key.
    let unwrapped =
        unwrap_recovery_key_from_escrow(&outcome.wrapped_recovery_key, &priv_pem).unwrap();
    assert_eq!(
        sha256_hex(unwrapped.as_slice()),
        outcome.key_fingerprint_sha256
    );

    // Simulate total TPM loss by erasing keyslot 0 area on disk.
    destroy_keyslot_zero_area(&luks_img).unwrap();
    assert!(recover_volume_key(&luks_img, &primary_pass).is_err());

    // Recover volume key offline via escrowed keyslot 1 and decrypt sectors byte-for-byte.
    let recovered = recover_volume_key(&luks_img, unwrapped.as_slice()).unwrap();
    assert_eq!(recovered.volume_key.len(), EXPECTED_XTS_KEY_BYTES);
    assert_eq!(recovered.volume_key.as_slice(), volume_key.as_slice());

    let mut reader = File::open(&luks_img).unwrap();
    reader.seek(SeekFrom::Start(recovered.data_offset)).unwrap();
    let mut ciphertext = vec![0u8; written as usize];
    reader.read_exact(&mut ciphertext).unwrap();
    Aes256Xts::new(recovered.volume_key.as_slice())
        .unwrap()
        .decrypt_sectors(&mut ciphertext, recovered.sector_size as usize, 0)
        .unwrap();
    assert_eq!(&ciphertext[..plaintext.len()], plaintext.as_slice());
}

#[test]
fn offline_luks2_disaster_recovery_via_ibesc1_and_host_cryptsetup() {
    let cryptsetup = Path::new("/usr/sbin/cryptsetup");
    if !cryptsetup.is_file() {
        return;
    }
    let dir = tempdir().unwrap();
    let rng = SystemRandom::new();
    let key0 = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();
    let (pub_pem, priv_pem) = generate_ec_p256_pem_pair().unwrap();

    let img = dir.path().join("host-dr.luks2");
    let kf0 = dir.path().join("key0.bin");
    fs::write(&kf0, key0).unwrap();
    fs::set_permissions(&kf0, fs::Permissions::from_mode(0o600)).unwrap();
    let f = File::create(&img).unwrap();
    f.set_len(32 * 1024 * 1024).unwrap();
    drop(f);

    let fmt = Command::new(cryptsetup)
        .args([
            "luksFormat",
            "--type",
            "luks2",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--hash",
            "sha256",
            "--batch-mode",
            "--key-file",
        ])
        .arg(&kf0)
        .arg(&img)
        .env("DM_DISABLE_UDEV", "1")
        .status()
        .unwrap();
    assert!(fmt.success(), "cryptsetup luksFormat failed");

    let state_dir = dir.path().join("state");
    let state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        "0.3.0",
        &"a".repeat(64),
    )
    .unwrap()
    .with_recovery_key_enroller(Arc::new(LinuxLuksKeyslotEnroller::new(
        img.clone(),
        kf0.clone(),
    )));
    let outcome = state.escrow_recovery_key(&pub_pem).unwrap();
    assert!(
        outcome
            .wrapped_recovery_key
            .starts_with(ESCROW_ENVELOPE_MAGIC.as_slice())
    );
    assert_eq!(outcome.luks_keyslot, 1);

    let unwrapped =
        unwrap_recovery_key_from_escrow(&outcome.wrapped_recovery_key, &priv_pem).unwrap();
    let kf1 = dir.path().join("recovery.key");
    fs::write(&kf1, unwrapped.as_slice()).unwrap();
    fs::set_permissions(&kf1, fs::Permissions::from_mode(0o600)).unwrap();

    // Kill slot 0 using the escrowed recovery key to simulate lost TPM primary key.
    let kill = Command::new(cryptsetup)
        .args(["luksKillSlot", "--batch-mode", "--key-file"])
        .arg(&kf1)
        .arg(&img)
        .arg("0")
        .env("DM_DISABLE_UDEV", "1")
        .status()
        .unwrap();
    assert!(kill.success(), "cryptsetup luksKillSlot 0 failed");

    let slot0_check = Command::new(cryptsetup)
        .args(["open", "--test-passphrase", "--batch-mode", "--key-file"])
        .arg(&kf0)
        .arg(&img)
        .env("DM_DISABLE_UDEV", "1")
        .status()
        .unwrap();
    assert!(!slot0_check.success(), "killed slot 0 must not unlock");

    let slot1_check = Command::new(cryptsetup)
        .args([
            "open",
            "--test-passphrase",
            "--batch-mode",
            "--key-slot",
            "1",
            "--key-file",
        ])
        .arg(&kf1)
        .arg(&img)
        .env("DM_DISABLE_UDEV", "1")
        .status()
        .unwrap();
    assert!(slot1_check.success(), "escrowed slot 1 must unlock");

    let recovered = recover_volume_key(&img, unwrapped.as_slice()).unwrap();
    assert_eq!(recovered.volume_key.len(), EXPECTED_XTS_KEY_BYTES);
}
