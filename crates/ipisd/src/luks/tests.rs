// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `ipisd::luks` header parsing, TPM 2.0 unsealing, and activation.

use super::tpm::{copy_ecc_coord_32, parse_tpm_header, read_tpm2b, write_cmd_len};
use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{AES_128, UnboundCipherKey};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use ibitus_tpm2_wire::{
    TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT,
    TPM_CC_LOAD, TPM_CC_POLICY_PCR, TPM_CC_UNSEAL, TPM_ECC_NIST_P256, TPM_RC_POLICY_FAIL,
};
use tempfile::tempdir;

use super::*;

fn build_synthetic_luks2_header(cipher: &str, uuid: &str, with_token: bool) -> Vec<u8> {
    let mut hdr = vec![0u8; MIN_LUKS2_HEADER_BYTES];
    hdr[0..6].copy_from_slice(LUKS2_MAGIC);
    hdr[6..8].copy_from_slice(&2u16.to_be_bytes());
    hdr[8..16].copy_from_slice(&(MIN_LUKS2_HEADER_BYTES as u64).to_be_bytes());
    hdr[24..36].copy_from_slice(b"ibitus-state");
    hdr[72..78].copy_from_slice(b"sha256");
    hdr[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());

    let tokens_json = if with_token {
        serde_json::json!({
            "0": {
                "type": "ibitus-tpm2",
                "pcr_indices": [7, 11, 12]
            }
        })
    } else {
        serde_json::json!({})
    };
    let meta = serde_json::json!({
        "keyslots": { "0": { "type": "luks2" }, "1": { "type": "luks2" } },
        "tokens": tokens_json,
        "segments": { "0": { "type": "crypt", "encryption": cipher } }
    });
    let encoded = serde_json::to_vec(&meta).unwrap();
    hdr[LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + encoded.len()].copy_from_slice(&encoded);

    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&hdr);
    let csum = ctx.finish();
    hdr[448..480].copy_from_slice(csum.as_ref());
    hdr
}

fn build_v2_blob(pcrs: &[u8], pub_blob: &[u8], priv_blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SEALED_BLOB_V2_MAGIC);
    out.push(u8::try_from(pcrs.len()).unwrap());
    out.extend_from_slice(pcrs);
    out.extend_from_slice(&u16::try_from(pub_blob.len()).unwrap().to_be_bytes());
    out.extend_from_slice(pub_blob);
    out.extend_from_slice(&u16::try_from(priv_blob.len()).unwrap().to_be_bytes());
    out.extend_from_slice(priv_blob);
    out
}

struct MockUnsealer {
    result: Result<Vec<u8>, u32>,
}

impl TpmUnsealBackend for MockUnsealer {
    fn unseal_pcr_bound(
        &self,
        _sealed_blob: &[u8],
        _expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        match &self.result {
            Ok(bytes) => Ok(Zeroizing::new(bytes.clone())),
            Err(rc) => Err(LuksError::TpmPolicyRejected(*rc)),
        }
    }
}

struct MockActivator {
    captured_len: std::sync::Mutex<Option<usize>>,
}

impl LuksActivator for MockActivator {
    fn open_luks2(
        &self,
        _device: &Path,
        mapper_name: &str,
        secret_bytes: &[u8],
    ) -> Result<PathBuf, LuksError> {
        *self.captured_len.lock().unwrap() = Some(secret_bytes.len());
        Ok(PathBuf::from("/dev/mapper").join(mapper_name))
    }
}

struct EncryptedMockTpm {
    srk_priv: Option<agreement::PrivateKey>,
    srk_pub_x: [u8; 32],
    srk_pub_y: [u8; 32],
    item_name: Vec<u8>,
    secret: Vec<u8>,
    session_key: Option<Zeroizing<[u8; 32]>>,
    commands: Vec<u32>,
    tamper_hmac: bool,
    fail_policy: bool,
}

impl TpmWireTransport for EncryptedMockTpm {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext};
        let cc = read_u32_be(cmd, 6).unwrap_or(0);
        self.commands.push(cc);
        match cc {
            TPM_CC_CREATE_PRIMARY => {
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
                public.extend_from_slice(&self.srk_pub_x);
                public.extend_from_slice(&32u16.to_be_bytes());
                public.extend_from_slice(&self.srk_pub_y);
                let param_len = 2 + public.len();
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                out.extend_from_slice(&(param_len as u32).to_be_bytes());
                out.extend_from_slice(&(public.len() as u16).to_be_bytes());
                out.extend_from_slice(&public);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_LOAD => {
                let param_len = 2 + self.item_name.len();
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x8000_0002u32.to_be_bytes());
                out.extend_from_slice(&(param_len as u32).to_be_bytes());
                out.extend_from_slice(&(self.item_name.len() as u16).to_be_bytes());
                out.extend_from_slice(&self.item_name);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_START_AUTH_SESSION => {
                let mut off = 18usize;
                let nonce_caller = read_tpm2b(cmd, &mut off)?.to_vec();
                let enc_salt = read_tpm2b(cmd, &mut off)?;
                let mut soff = 0usize;
                let eph_x = copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff)?)?;
                let eph_y = copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff)?)?;
                let mut eph_pt = Vec::with_capacity(65);
                eph_pt.push(0x04);
                eph_pt.extend_from_slice(&eph_x);
                eph_pt.extend_from_slice(&eph_y);
                let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, eph_pt);
                let srk_priv = self.srk_priv.take().unwrap();
                let salt = agreement::agree(
                    &srk_priv,
                    &peer_pub,
                    LuksError::MalformedTpmResponse("mock ECDH".into()),
                    |z_x| {
                        let mut ctx = digest::Context::new(&digest::SHA256);
                        ctx.update(&1u32.to_be_bytes());
                        ctx.update(z_x);
                        ctx.update(b"SECRET\0");
                        ctx.update(&eph_x);
                        ctx.update(&self.srk_pub_x);
                        let mut v = Vec::with_capacity(32);
                        v.extend_from_slice(ctx.finish().as_ref());
                        let arr: [u8; 32] = v.try_into().unwrap();
                        Ok(Zeroizing::new(arr))
                    },
                )?;
                let nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                    .unwrap()
                    .expose();
                let sess_key = kdfa_sha256(salt.as_slice(), b"ATH\0", &nonce_tpm, &nonce_caller)
                    .map_err(|e| map_wire_err(e, None))?;
                self.session_key = Some(sess_key);

                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&nonce_tpm);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_POLICY_PCR => {
                if self.fail_policy {
                    return Ok(Zeroizing::new(tpm_status_resp(
                        TPM_ST_NO_SESSIONS,
                        TPM_RC_POLICY_FAIL,
                    )));
                }
                Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0)))
            }
            TPM_CC_UNSEAL => {
                // Parse unseal nonceCaller & attrs from auth area.
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff)?.to_vec();
                let attrs = cmd[aoff];
                assert_eq!(attrs, TPMA_SESSION_CONTINUE | TPMA_SESSION_ENCRYPT);
                let sess_key = self.session_key.as_ref().unwrap();
                let resp_nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                    .unwrap()
                    .expose();
                let key_iv = kdfa_sha256(
                    sess_key.as_slice(),
                    b"CFB\0",
                    &resp_nonce_tpm,
                    &nonce_caller,
                )
                .map_err(|e| map_wire_err(e, None))?;
                let iv: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                let enc =
                    EncryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap())
                        .unwrap();
                let mut ct = self.secret.clone();
                enc.less_safe_encrypt(&mut ct, EncryptionContext::Iv128(FixedLength::from(&iv)))
                    .unwrap();
                let mut rp_ctx = digest::Context::new(&digest::SHA256);
                rp_ctx.update(&0u32.to_be_bytes());
                rp_ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
                rp_ctx.update(&(ct.len() as u16).to_be_bytes());
                rp_ctx.update(&ct);
                let mut rp_hash = [0u8; 32];
                rp_hash.copy_from_slice(rp_ctx.finish().as_ref());
                let mut mac = compute_session_hmac(
                    sess_key.as_slice(),
                    &rp_hash,
                    &resp_nonce_tpm,
                    &nonce_caller,
                    attrs,
                )
                .map_err(|e| map_wire_err(e, None))?;
                if self.tamper_hmac {
                    mac[0] ^= 0xFF;
                }
                let param_len = 2 + ct.len();
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(param_len as u32).to_be_bytes());
                out.extend_from_slice(&(self.secret.len() as u16).to_be_bytes());
                out.extend_from_slice(&ct);
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&resp_nonce_tpm);
                out.push(attrs);
                out.extend_from_slice(&32u16.to_be_bytes());
                out.extend_from_slice(&mac);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_FLUSH_CONTEXT => Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0))),
            other => Err(LuksError::MalformedTpmResponse(format!(
                "unexpected cc 0x{other:08x}"
            ))),
        }
    }
}

fn tpm_status_resp(tag: u16, rc: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&10u32.to_be_bytes());
    out.extend_from_slice(&rc.to_be_bytes());
    out
}

#[test]
fn parses_valid_luks2_header_and_rejects_tamper_cipher_and_bad_magic() {
    let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    let valid = build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true);
    let parsed = parse_luks2_header(&valid).unwrap();
    assert_eq!(parsed.uuid, uuid);
    assert_eq!(parsed.label, "ibitus-state");
    assert_eq!(parsed.cipher, EXPECTED_LUKS2_CIPHER);
    assert_eq!(parsed.active_keyslots, vec![0, 1]);
    assert_eq!(parsed.tpm2_pcrs, vec![7, 11, 12]);

    let mut tampered = valid.clone();
    tampered[4100] ^= 0x01;
    assert!(matches!(
        parse_luks2_header(&tampered),
        Err(LuksError::InvalidHeader(_))
    ));

    let wrong_cipher = build_synthetic_luks2_header("aes-cbc-essiv:sha256", uuid, false);
    assert!(matches!(
        parse_luks2_header(&wrong_cipher),
        Err(LuksError::InvalidHeader(_))
    ));

    let mut bad_magic = valid;
    bad_magic[0] = b'X';
    assert!(matches!(
        parse_luks2_header(&bad_magic),
        Err(LuksError::InvalidHeader(_))
    ));
}

#[test]
fn decodes_v2_sealed_blob_and_rejects_v1_duplicate_unsorted_and_trailing() {
    let valid = build_v2_blob(&[7, 11, 12], b"pub", b"priv");
    let (pcrs, pub_b, priv_b) = decode_sealed_blob_v2(&valid).unwrap();
    assert_eq!(pcrs, vec![7, 11, 12]);
    assert_eq!(pub_b, b"pub");
    assert_eq!(priv_b, b"priv");

    let mut v1 = Vec::from(*b"IBTPMv1\0");
    v1.extend_from_slice(&[0, 1, 9, 0, 1, 8]);
    assert!(decode_sealed_blob_v2(&v1).is_err());
    assert!(decode_sealed_blob_v2(&build_v2_blob(&[], b"p", b"q")).is_err());
    assert!(decode_sealed_blob_v2(&build_v2_blob(&[7, 7], b"p", b"q")).is_err());
    assert!(decode_sealed_blob_v2(&build_v2_blob(&[12, 7], b"p", b"q")).is_err());
    let mut trailing = valid;
    trailing.push(0xAA);
    assert!(decode_sealed_blob_v2(&trailing).is_err());
}

#[test]
fn unlocks_luks2_device_writes_status_and_fails_closed_on_policy_reject() {
    let dir = tempdir().unwrap();
    let dev = dir.path().join("vda6.img");
    let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    fs::write(
        &dev,
        build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true),
    )
    .unwrap();
    assert!(is_luks2_device(&dev).unwrap());

    let blob_path = dir.path().join("state-luks.sealed");
    fs::write(&blob_path, build_v2_blob(&[7, 11, 12], b"pub", b"priv")).unwrap();
    let status_path = dir.path().join("run/state-luks-status.json");

    let cfg = LuksUnlockConfig {
        device: dev.clone(),
        sealed_blob_path: blob_path,
        mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
        expected_pcrs: DEFAULT_LUKS_PCRS.to_vec(),
        status_path: status_path.clone(),
    };
    let activator = MockActivator {
        captured_len: std::sync::Mutex::new(None),
    };
    let (mapper, header) = unlock_luks2_state_device(
        &cfg,
        &MockUnsealer {
            result: Ok(vec![0x42; 32]),
        },
        &activator,
    )
    .unwrap();
    assert_eq!(mapper, PathBuf::from("/dev/mapper/ibitus-state"));
    assert_eq!(header.uuid, uuid);
    assert_eq!(*activator.captured_len.lock().unwrap(), Some(32));

    let ok_status: StateLuksStatus =
        serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
    assert!(ok_status.encrypted);
    assert!(ok_status.tpm_pcr_sealed);
    assert_eq!(ok_status.luks_uuid, uuid);

    let err = unlock_luks2_state_device(
        &cfg,
        &MockUnsealer {
            result: Err(TPM_RC_POLICY_FAIL),
        },
        &activator,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LuksError::TpmPolicyRejected(TPM_RC_POLICY_FAIL)
    ));
    let fail_status: StateLuksStatus =
        serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
    assert!(!fail_status.encrypted);
    assert!(!fail_status.tpm_pcr_sealed);

    let state_mnt = dir.path().join("state");
    write_luks_token_metadata(&state_mnt, &header, DEFAULT_LUKS_PCRS, "ibitus-state").unwrap();
    let token: Luks2TokenMetadata =
        serde_json::from_slice(&fs::read(state_mnt.join("pisasu/luks-tpm2.token")).unwrap())
            .unwrap();
    assert_eq!(token.luks_uuid, uuid);
    assert_eq!(token.tpm_pcr_indices, vec![7, 11, 12]);
}

#[test]
fn tpm_wire_unsealer_runs_full_policy_sequence_and_flushes_handles() {
    let blob = build_v2_blob(&[7, 11, 12], b"pub-data", b"priv-data");
    let unsealer = LinuxTpmrmUnsealer::new("/dev/tpmrm0");
    let mut ok_wire = {
        let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let srk_pub = srk_priv.compute_public_key().unwrap();
        let srk_bytes = srk_pub.as_ref();
        EncryptedMockTpm {
            srk_priv: Some(srk_priv),
            srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
            srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
            item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
            secret: b"unsealed-luks-passphrase".to_vec(),
            session_key: None,
            commands: Vec::new(),
            tamper_hmac: false,
            fail_policy: false,
        }
    };
    let secret_out = unsealer
        .unseal_with_transport(&mut ok_wire, &blob, &[7, 11, 12])
        .unwrap();
    assert_eq!(secret_out.as_slice(), b"unsealed-luks-passphrase");
    assert_eq!(
        ok_wire.commands,
        vec![
            TPM_CC_CREATE_PRIMARY,
            TPM_CC_LOAD,
            TPM_CC_START_AUTH_SESSION,
            TPM_CC_POLICY_PCR,
            TPM_CC_UNSEAL,
            TPM_CC_FLUSH_CONTEXT,
            TPM_CC_FLUSH_CONTEXT,
            TPM_CC_FLUSH_CONTEXT,
        ]
    );

    let mut tamper_wire = {
        let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let srk_pub = srk_priv.compute_public_key().unwrap();
        let srk_bytes = srk_pub.as_ref();
        EncryptedMockTpm {
            srk_priv: Some(srk_priv),
            srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
            srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
            item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
            secret: b"unsealed-luks-passphrase".to_vec(),
            session_key: None,
            commands: Vec::new(),
            tamper_hmac: true,
            fail_policy: false,
        }
    };
    assert!(matches!(
        unsealer.unseal_with_transport(&mut tamper_wire, &blob, &[7, 11, 12]),
        Err(LuksError::MalformedTpmResponse(_))
    ));

    let mut fail_wire = {
        let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let srk_pub = srk_priv.compute_public_key().unwrap();
        let srk_bytes = srk_pub.as_ref();
        EncryptedMockTpm {
            srk_priv: Some(srk_priv),
            srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
            srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
            item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
            secret: b"unsealed-luks-passphrase".to_vec(),
            session_key: None,
            commands: Vec::new(),
            tamper_hmac: false,
            fail_policy: true,
        }
    };
    let err = unsealer
        .unseal_with_transport(&mut fail_wire, &blob, &[7, 11, 12])
        .unwrap_err();
    assert!(matches!(
        err,
        LuksError::TpmPolicyRejected(TPM_RC_POLICY_FAIL)
    ));
    assert_eq!(
        fail_wire
            .commands
            .iter()
            .filter(|&&c| c == TPM_CC_FLUSH_CONTEXT)
            .count(),
        3
    );
}

#[test]
fn rejects_header_tpm2_pcr_mismatch_and_non_chardev_tpm_and_trailing_bytes() {
    let dir = tempdir().unwrap();
    let dev = dir.path().join("vda6.img");
    let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    fs::write(
        &dev,
        build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true),
    )
    .unwrap();
    let blob_path = dir.path().join("state-luks.sealed");
    fs::write(&blob_path, build_v2_blob(&[7, 11], b"pub", b"priv")).unwrap();
    let cfg = LuksUnlockConfig {
        device: dev.clone(),
        sealed_blob_path: blob_path,
        mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
        expected_pcrs: vec![7, 11],
        status_path: dir.path().join("status.json"),
    };
    let activator = MockActivator {
        captured_len: std::sync::Mutex::new(None),
    };
    assert!(matches!(
        unlock_luks2_state_device(
            &cfg,
            &MockUnsealer {
                result: Ok(vec![0x42; 32]),
            },
            &activator,
        ),
        Err(LuksError::InvalidHeader(_))
    ));
    assert!(FileTpmTransport::open(&dev).is_err());

    // Exact TPM response length check rejects trailing bytes.
    let mut with_trailing = tpm_status_resp(TPM_ST_NO_SESSIONS, 0);
    with_trailing.push(0xAA);
    assert!(parse_tpm_header(&with_trailing, TPM_ST_NO_SESSIONS).is_err());
}

#[test]
fn live_swtpm_salted_encrypted_policy_pcr_unseal_interop() {
    let _sub_guard = crate::SUBPROCESS_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use std::os::unix::net::UnixStream;
    if !Path::new("/usr/bin/swtpm").exists() {
        return;
    }
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("tpmstate");
    fs::create_dir_all(&state_dir).unwrap();
    let data_sock = dir.path().join("swtpm.sock");
    let ctrl_sock = dir.path().join("swtpm.ctrl");

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = Command::new("/usr/bin/swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", state_dir.display()),
            "--server",
            &format!("type=unixio,path={}", data_sock.display()),
            "--ctrl",
            &format!("type=unixio,path={}", ctrl_sock.display()),
            "--flags",
            "not-need-init,startup-clear",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    for _ in 0..50 {
        if data_sock.exists() && ctrl_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Send CMD_INIT (0x00000001) on ctrl socket? With --flags startup-clear, swtpm is ready
    // on the data socket immediately for TPM_SEND_COMMAND (0x00000008).
    struct SwtpmSimTransport(UnixStream);
    impl TpmWireTransport for SwtpmSimTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
            let mut frame = Vec::with_capacity(9 + cmd.len());
            frame.extend_from_slice(&8u32.to_be_bytes()); // TPM_SEND_COMMAND
            frame.push(0); // locality 0
            frame.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
            frame.extend_from_slice(cmd);
            self.0.write_all(&frame).unwrap();
            self.0.flush().unwrap();
            let mut len_buf = [0u8; 4];
            self.0.read_exact(&mut len_buf).unwrap();
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            let mut resp = Zeroizing::new(vec![0u8; resp_len]);
            self.0.read_exact(resp.as_mut_slice()).unwrap();
            let mut ack = [0u8; 4];
            self.0.read_exact(&mut ack).unwrap();
            Ok(resp)
        }
    }
    let mut ctrl = UnixStream::connect(&ctrl_sock).unwrap();
    ctrl.write_all(&1u32.to_be_bytes()).unwrap(); // CMD_INIT
    ctrl.write_all(&0u32.to_be_bytes()).unwrap(); // init flags
    let mut init_ack = [0u8; 4];
    ctrl.read_exact(&mut init_ack).unwrap();

    let data = UnixStream::connect(&data_sock).unwrap();
    let mut wire = SwtpmSimTransport(data);

    // Exercise send_tpm2_startup_clear and seal_pcr_bound_v2 -> unseal round-trip.
    send_tpm2_startup_clear(&mut wire).unwrap();
    let zero_pcr = [0u8; 32];
    let secret = b"swtpm-luks2-interop-passphrase!!";
    let sealed_v2 = seal_pcr_bound_v2(
        &mut wire,
        secret,
        &[(7, zero_pcr), (11, zero_pcr), (12, zero_pcr)],
    )
    .unwrap();
    let unsealer = LinuxTpmrmUnsealer::new("/dev/tpmrm0");
    let recovered = unsealer
        .unseal_with_transport(&mut wire, &sealed_v2, &[7, 11, 12])
        .unwrap();
    assert_eq!(recovered.as_slice(), secret);

    // Drop the first single-client swtpm connection before reconnecting with UnixSocketTpmTransport.
    drop(wire);
    let mut unix_wire = UnixSocketTpmTransport::connect(&data_sock).unwrap();
    let sealed_unix = seal_pcr_bound_v2(
        &mut unix_wire,
        secret,
        &[(7, zero_pcr), (11, zero_pcr), (12, zero_pcr)],
    )
    .unwrap();
    let rec_unix = unsealer
        .unseal_with_transport(&mut unix_wire, &sealed_unix, &[7, 11, 12])
        .unwrap();
    assert_eq!(rec_unix.as_slice(), secret);

    // Wrong PCR value fails TPM2_PolicyPCR on unseal.
    let bad_sealed = seal_pcr_bound_v2(
        &mut unix_wire,
        secret,
        &[(7, [0xAA; 32]), (11, zero_pcr), (12, zero_pcr)],
    )
    .unwrap();
    assert!(matches!(
        unsealer.unseal_with_transport(&mut unix_wire, &bad_sealed, &[7, 11, 12]),
        Err(LuksError::TpmPolicyRejected(_))
    ));
}

#[test]
fn cryptsetup_activator_disables_udev_clears_env_bounds_stderr_and_times_out() {
    let _sub_guard = crate::SUBPROCESS_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let script = dir.path().join("mock-cryptsetup");
    let args_out = dir.path().join("args.txt");
    let env_out = dir.path().join("env.txt");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n/usr/bin/env > '{}'\nIFS= read -r _ || true\ni=0\nwhile [ \"$i\" -lt 512 ]; do\n  printf 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE' >&2\n  i=$((i + 1))\ndone\nexit 2\n",
            args_out.display(),
            env_out.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let activator = CryptsetupActivator {
        binary: script.clone(),
        timeout: Duration::from_secs(5),
    };
    let err = activator
        .open_luks2(Path::new("/dev/null"), "ibitus-state", b"secret\n")
        .unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("exited with"),
        "unexpected cryptsetup error: {err_msg}"
    );
    assert!(err_msg.len() <= MAX_CRYPTSETUP_STDERR_BYTES + 128);

    let recorded_args = fs::read_to_string(&args_out).unwrap();
    assert!(recorded_args.contains("--disable-udev"));
    let recorded_env = fs::read_to_string(&env_out).unwrap();
    assert!(recorded_env.contains("DM_DISABLE_UDEV=1"));
    assert!(!recorded_env.contains("HOME="));

    // Timeout kills and reaps hung subprocess.
    let sleeper = dir.path().join("mock-sleep");
    fs::write(&sleeper, "#!/bin/sh\n/bin/sleep 10\n").unwrap();
    fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o755)).unwrap();
    let slow = CryptsetupActivator {
        binary: sleeper,
        timeout: Duration::from_millis(120),
    };
    let timeout_err = slow
        .open_luks2(Path::new("/dev/null"), "ibitus-state", b"secret")
        .unwrap_err();
    assert!(timeout_err.to_string().contains("timed out"));
}

#[test]
fn loopback_mssim_unix_transport_seals_pcr_bound_v2_and_validates_inputs() {
    use std::os::unix::net::UnixListener;

    let dir = tempdir().unwrap();
    let sock = dir.path().join("mock-luks-swtpm.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let srv = std::thread::spawn(move || {
        use ibitus_tpm2_wire::{
            SWTPM_CMD_SEND_COMMAND, TPM_CC_CREATE, TPM_CC_POLICY_GET_DIGEST,
            TPM_CC_START_AUTH_SESSION, TPM_CC_STARTUP,
        };
        let (mut stream, _) = listener.accept().unwrap();
        loop {
            let mut hdr = [0u8; 9];
            if stream.read_exact(&mut hdr).is_err() {
                break;
            }
            assert_eq!(
                u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
                SWTPM_CMD_SEND_COMMAND
            );
            let cmd_len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
            let mut cmd = vec![0u8; cmd_len];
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
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&14u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                }
                TPM_CC_START_AUTH_SESSION => {
                    resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&14u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                }
                TPM_CC_POLICY_GET_DIGEST => {
                    let pol = [0x42u8; 32];
                    let total = u32::try_from(12 + pol.len()).unwrap();
                    resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&total.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&(pol.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&pol);
                }
                TPM_CC_CREATE => {
                    let priv_b = b"mock-priv-blob";
                    let pub_b = b"mock-pub-blob";
                    let total = u32::try_from(14 + 2 + priv_b.len() + 2 + pub_b.len()).unwrap();
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&total.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes()); // parameterSize placeholder
                    resp.extend_from_slice(&(priv_b.len() as u16).to_be_bytes());
                    resp.extend_from_slice(priv_b);
                    resp.extend_from_slice(&(pub_b.len() as u16).to_be_bytes());
                    resp.extend_from_slice(pub_b);
                }
                other => panic!("unexpected mock TPM command 0x{other:08x}"),
            }
            stream
                .write_all(&(u32::try_from(resp.len()).unwrap()).to_be_bytes())
                .unwrap();
            stream.write_all(&resp).unwrap();
            stream.write_all(&0u32.to_be_bytes()).unwrap();
        }
    });

    let mut wire = UnixSocketTpmTransport::connect(&sock).unwrap();
    send_tpm2_startup_clear(&mut wire).unwrap();

    let rng = SystemRandom::new();
    let secret = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();
    let pcr7 = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();
    let pcr11 = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();
    let pcr12 = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();

    // Input validation branches before touching wire.
    assert!(seal_pcr_bound_v2(&mut wire, b"", &[(7, pcr7)]).is_err());
    assert!(seal_pcr_bound_v2(&mut wire, &[0u8; 129], &[(7, pcr7)]).is_err());
    assert!(seal_pcr_bound_v2(&mut wire, &secret, &[]).is_err());
    assert!(seal_pcr_bound_v2(&mut wire, &secret, &[(7, pcr7), (7, pcr7)]).is_err());
    assert!(seal_pcr_bound_v2(&mut wire, &secret, &[(24, pcr7)]).is_err());

    let sealed =
        seal_pcr_bound_v2(&mut wire, &secret, &[(12, pcr12), (7, pcr7), (11, pcr11)]).unwrap();
    let (pcrs, pub_b, priv_b) = decode_sealed_blob_v2(&sealed).unwrap();
    assert_eq!(pcrs, vec![7, 11, 12]);
    assert_eq!(pub_b, b"mock-pub-blob");
    assert_eq!(priv_b, b"mock-priv-blob");

    drop(wire);
    srv.join().unwrap();
}
