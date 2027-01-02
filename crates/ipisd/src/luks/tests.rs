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

    // Exercise IBTPMv3 PolicyAuthorize seal + unseal + stage_arond_pcr_policy_bundle.
    let rng = SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let (entry_zero, pub_x, pub_y) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-a",
        &[11],
        &[(11, zero_pcr)],
        tpm2::DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let hex32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let bundle = tpm2::PcrPolicyBundle {
        version: 1,
        key_id: "luks-pcr-1".to_owned(),
        pub_x_hex: hex32(&pub_x),
        pub_y_hex: hex32(&pub_y),
        entries: vec![entry_zero],
    };
    let esp_pol = dir.path().join("esp-pcr-policy.json");
    let staged_pol = dir.path().join("run-arond/pcr-policy.json");
    fs::write(&esp_pol, serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert!(stage_arond_pcr_policy_bundle(&esp_pol, &staged_pol, None, None).unwrap());
    assert!(
        !stage_arond_pcr_policy_bundle(&dir.path().join("missing.json"), &staged_pol, None, None)
            .unwrap()
    );

    let sealed_v3 = seal_pcr_authorized_v3(
        &mut unix_wire,
        secret,
        &[(7, zero_pcr), (12, zero_pcr)],
        &bundle,
    )
    .unwrap();
    assert!(tpm2::is_sealed_blob_v3(&sealed_v3));
    assert!(
        unsealer
            .unseal_with_transport(&mut unix_wire, &sealed_v3, &[7, 11, 12])
            .is_err()
    );
    let unsealer_v3 = unsealer.with_pcr_policy_path(&staged_pol);
    let rec_v3 = unsealer_v3
        .unseal_with_transport(&mut unix_wire, &sealed_v3, &[7, 11, 12])
        .unwrap();
    assert_eq!(rec_v3.as_slice(), secret);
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
    let rng = SystemRandom::new();
    let secret = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .unwrap()
        .expose();
    let expected_secret = secret;

    let srv = std::thread::spawn(move || {
        use aws_lc_rs::cipher::{DecryptingKey, DecryptionContext};
        use aws_lc_rs::hmac;
        use ibitus_tpm2_wire::{
            SWTPM_CMD_SEND_COMMAND, TPM_CC_CREATE, TPM_CC_POLICY_GET_DIGEST,
            TPM_CC_START_AUTH_SESSION, TPM_CC_STARTUP,
        };
        let (mut stream, _) = listener.accept().unwrap();
        let mut srk_priv: Option<agreement::PrivateKey> = None;
        let mut srk_pub_x = [0u8; 32];
        let mut srk_pub_y = [0u8; 32];
        let mut session_key: Option<Zeroizing<[u8; 32]>> = None;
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
                    write_cmd_len(&mut resp).unwrap();
                }
                TPM_CC_START_AUTH_SESSION => {
                    let mut off = 18usize;
                    let nonce_caller = read_tpm2b(&cmd, &mut off).unwrap().to_vec();
                    let enc_salt = read_tpm2b(&cmd, &mut off).unwrap();
                    let session_type = cmd[off];
                    if session_type == TPM_SE_HMAC {
                        let mut soff = 0usize;
                        let eph_x =
                            copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff).unwrap()).unwrap();
                        let eph_y =
                            copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff).unwrap()).unwrap();
                        let mut eph_pt = Vec::with_capacity(65);
                        eph_pt.push(0x04);
                        eph_pt.extend_from_slice(&eph_x);
                        eph_pt.extend_from_slice(&eph_y);
                        let peer_pub =
                            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, eph_pt);
                        let priv_k = srk_priv.take().unwrap();
                        let salt = agreement::agree(
                            &priv_k,
                            &peer_pub,
                            LuksError::MalformedTpmResponse("mock ECDH".into()),
                            |z_x| {
                                let mut ctx = digest::Context::new(&digest::SHA256);
                                ctx.update(&1u32.to_be_bytes());
                                ctx.update(z_x);
                                ctx.update(b"SECRET\0");
                                ctx.update(&eph_x);
                                ctx.update(&srk_pub_x);
                                let arr: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                                Ok(Zeroizing::new(arr))
                            },
                        )
                        .unwrap();
                        start_nonce_tpm = [0x55u8; 16];
                        session_key = Some(
                            kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &nonce_caller)
                                .unwrap(),
                        );
                        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0x0300_0002u32.to_be_bytes());
                        resp.extend_from_slice(&16u16.to_be_bytes());
                        resp.extend_from_slice(&start_nonce_tpm);
                        write_cmd_len(&mut resp).unwrap();
                    } else {
                        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                        resp.extend_from_slice(&14u32.to_be_bytes());
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                    }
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
                    assert!(
                        !cmd.windows(expected_secret.len())
                            .any(|w| w == expected_secret.as_slice()),
                        "TPM2_Create must not transmit plaintext secret bytes on the wire"
                    );
                    let mut aoff = 22usize;
                    let nc = read_tpm2b(&cmd, &mut aoff).unwrap().to_vec();
                    let attrs = cmd[aoff];
                    let mut poff = 18 + read_u32_be(&cmd, 14).unwrap() as usize;
                    let mut sens = read_tpm2b(&cmd, &mut poff).unwrap().to_vec();
                    let sk = session_key.as_ref().unwrap();
                    let kv = kdfa_sha256(sk.as_slice(), b"CFB\0", &nc, &start_nonce_tpm).unwrap();
                    let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                    DecryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                        .unwrap()
                        .decrypt(&mut sens, DecryptionContext::Iv128(FixedLength::from(&iv)))
                        .unwrap();
                    let slen = usize::from(u16::from_be_bytes([sens[2], sens[3]]));
                    assert_eq!(&sens[4..4 + slen], expected_secret.as_slice());

                    let priv_b = b"mock-priv-blob";
                    let pub_b = b"mock-pub-blob";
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
                    write_cmd_len(&mut resp).unwrap();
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

#[test]
fn stage_arond_pcr_policy_bundle_and_v3_seal_unseal_offline() {
    use aws_lc_rs::cipher::DecryptingKey;
    use aws_lc_rs::cipher::DecryptionContext;
    use aws_lc_rs::cipher::EncryptingKey;
    use aws_lc_rs::cipher::EncryptionContext;
    use aws_lc_rs::hmac;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use ibitus_tpm2_wire::{
        self as tpm2, DEFAULT_PCR_POLICY_REF, PcrPolicyBundle, TPM_CC_CREATE, TPM_CC_LOAD_EXTERNAL,
        TPM_CC_PCR_READ, TPM_CC_POLICY_AUTHORIZE, TPM_CC_POLICY_GET_DIGEST,
        TPM_CC_START_AUTH_SESSION, TPM_CC_VERIFY_SIGNATURE, TPM_RH_NULL, TPM_RH_OWNER,
        TPM_ST_VERIFIED,
    };

    struct V3MockTpm {
        pcr11: [u8; 32],
        srk_priv: Option<agreement::PrivateKey>,
        srk_pub_x: [u8; 32],
        srk_pub_y: [u8; 32],
        session_key: Option<Zeroizing<[u8; 32]>>,
        start_nonce_tpm: [u8; 16],
        trial_policy: [u8; 32],
        sealed_secret: Vec<u8>,
    }

    impl V3MockTpm {
        fn resp_hmac(
            sk: &[u8; 32],
            cc: u32,
            params: &[u8],
            rn: &[u8; 16],
            nc: &[u8],
            attrs: u8,
        ) -> [u8; 32] {
            let mut rp = digest::Context::new(&digest::SHA256);
            rp.update(&0u32.to_be_bytes());
            rp.update(&cc.to_be_bytes());
            rp.update(params);
            let h = rp.finish();
            let mut m = Vec::with_capacity(32 + 16 + nc.len() + 1);
            m.extend_from_slice(h.as_ref());
            m.extend_from_slice(rn);
            m.extend_from_slice(nc);
            m.push(attrs);
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, sk), &m)
                .as_ref()
                .try_into()
                .unwrap()
        }
    }

    impl TpmWireTransport for V3MockTpm {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
            let cc = read_u32_be(cmd, 6).unwrap_or(0);
            match cc {
                TPM_CC_PCR_READ => {
                    let bm = [cmd[17], cmd[18], cmd[19]];
                    let mut digests = Vec::new();
                    let mut count = 0u32;
                    for idx in 0u8..24 {
                        if (bm[usize::from(idx / 8)] & (1 << (idx % 8))) != 0 {
                            let val = if idx == 11 { self.pcr11 } else { [0u8; 32] };
                            digests.extend_from_slice(&32u16.to_be_bytes());
                            digests.extend_from_slice(&val);
                            count += 1;
                        }
                    }
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&1u32.to_be_bytes());
                    out.extend_from_slice(&1u32.to_be_bytes());
                    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    out.push(3);
                    out.extend_from_slice(&bm);
                    out.extend_from_slice(&count.to_be_bytes());
                    out.extend_from_slice(&digests);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_START_AUTH_SESSION => {
                    let tpm_key = read_u32_be(cmd, 10)
                        .ok_or_else(|| LuksError::MalformedTpmResponse("tpmKey".to_owned()))?;
                    let mut off = 18usize;
                    let nc = read_tpm2b(cmd, &mut off)?.to_vec();
                    let salt_b = read_tpm2b(cmd, &mut off)?;
                    self.start_nonce_tpm = [0x66u8; 16];
                    if tpm_key == TPM_RH_NULL {
                        self.trial_policy = [0u8; 32];
                    } else {
                        let mut soff = 0usize;
                        let ex = copy_ecc_coord_32(read_tpm2b(salt_b, &mut soff)?)?;
                        let ey = copy_ecc_coord_32(read_tpm2b(salt_b, &mut soff)?)?;
                        let mut pt = Vec::with_capacity(65);
                        pt.push(0x04);
                        pt.extend_from_slice(&ex);
                        pt.extend_from_slice(&ey);
                        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, pt);
                        let pk = self.srk_priv.take().unwrap();
                        let salt = agreement::agree(
                            &pk,
                            &peer,
                            LuksError::MalformedTpmResponse("ecdh".to_owned()),
                            |zx| {
                                let mut c = digest::Context::new(&digest::SHA256);
                                c.update(&1u32.to_be_bytes());
                                c.update(zx);
                                c.update(b"SECRET\0");
                                c.update(&ex);
                                c.update(&self.srk_pub_x);
                                let arr: [u8; 32] = c.finish().as_ref().try_into().unwrap();
                                Ok(Zeroizing::new(arr))
                            },
                        )?;
                        self.session_key = Some(
                            kdfa_sha256(salt.as_slice(), b"ATH\0", &self.start_nonce_tpm, &nc)
                                .map_err(|e| map_wire_err(e, None))?,
                        );
                    }
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&self.start_nonce_tpm);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_POLICY_AUTHORIZE => {
                    let mut off = 14usize;
                    let _ = read_tpm2b(cmd, &mut off)?;
                    let pref = read_tpm2b(cmd, &mut off)?;
                    let ks: [u8; 34] = read_tpm2b(cmd, &mut off)?.try_into().unwrap();
                    self.trial_policy = tpm2::compute_policy_authorize_digest(&ks, pref);
                    Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0)))
                }
                TPM_CC_POLICY_PCR => {
                    let mut off = 14usize;
                    let dig = read_tpm2b(cmd, &mut off)?;
                    if dig.len() == 32 {
                        let bm = [cmd[off + 7], cmd[off + 8], cmd[off + 9]];
                        let mut idxs = Vec::new();
                        for idx in 0u8..24 {
                            if (bm[usize::from(idx / 8)] & (1 << (idx % 8))) != 0 {
                                idxs.push(idx);
                            }
                        }
                        let mut h = digest::Context::new(&digest::SHA256);
                        h.update(&self.trial_policy);
                        h.update(&TPM_CC_POLICY_PCR.to_be_bytes());
                        h.update(&1u32.to_be_bytes());
                        h.update(&TPM_ALG_SHA256.to_be_bytes());
                        h.update(&[3]);
                        h.update(&bm);
                        h.update(dig);
                        self.trial_policy = h.finish().as_ref().try_into().unwrap();
                    }
                    Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0)))
                }
                TPM_CC_POLICY_GET_DIGEST => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(&self.trial_policy);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_CREATE_PRIMARY => {
                    let pk = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
                    let pub_b = pk.compute_public_key().unwrap();
                    self.srk_pub_x.copy_from_slice(&pub_b.as_ref()[1..33]);
                    self.srk_pub_y.copy_from_slice(&pub_b.as_ref()[33..65]);
                    self.srk_priv = Some(pk);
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
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                    out.extend_from_slice(&((2 + public.len()) as u32).to_be_bytes());
                    out.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    out.extend_from_slice(&public);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_CREATE => {
                    let mut aoff = 22usize;
                    let nc = read_tpm2b(cmd, &mut aoff)?.to_vec();
                    let attrs = cmd[aoff];
                    let mut poff = 18
                        + read_u32_be(cmd, 14)
                            .ok_or_else(|| LuksError::MalformedTpmResponse("authLen".to_owned()))?
                            as usize;
                    let mut sens = read_tpm2b(cmd, &mut poff)?.to_vec();
                    let sk = self.session_key.as_ref().unwrap();
                    let kv = kdfa_sha256(sk.as_slice(), b"CFB\0", &nc, &self.start_nonce_tpm)
                        .map_err(|e| map_wire_err(e, None))?;
                    let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                    DecryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                        .unwrap()
                        .decrypt(&mut sens, DecryptionContext::Iv128(FixedLength::from(&iv)))
                        .unwrap();
                    let slen = usize::from(u16::from_be_bytes([sens[2], sens[3]]));
                    self.sealed_secret = sens[4..4 + slen].to_vec();
                    let params = [0, 4, b'p', b'r', b'i', b'v', 0, 3, b'p', b'u', b'b'];
                    let rn = [0xA9u8; 16];
                    let mac = Self::resp_hmac(sk, TPM_CC_CREATE, &params, &rn, &nc, attrs);
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&rn);
                    out.push(attrs);
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(&mac);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_LOAD_EXTERNAL => {
                    let mut off = 12usize;
                    let pub_area = read_tpm2b(cmd, &mut off)?;
                    let mut name = Vec::with_capacity(34);
                    name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    name.extend_from_slice(digest::digest(&digest::SHA256, pub_area).as_ref());
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x8000_0009u32.to_be_bytes());
                    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
                    out.extend_from_slice(&name);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_VERIFY_SIGNATURE => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&TPM_ST_VERIFIED.to_be_bytes());
                    out.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(&[0x33u8; 32]);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_LOAD => {
                    let name = [0x00u8, 0x0B, 0x01, 0x02];
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x8000_0002u32.to_be_bytes());
                    out.extend_from_slice(&((2 + name.len()) as u32).to_be_bytes());
                    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
                    out.extend_from_slice(&name);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_UNSEAL => {
                    let mut aoff = 22usize;
                    let nc = read_tpm2b(cmd, &mut aoff)?.to_vec();
                    let attrs = cmd[aoff];
                    let sk = self.session_key.as_ref().unwrap();
                    let rn = [0x88u8; 16];
                    let kv = kdfa_sha256(sk.as_slice(), b"CFB\0", &rn, &nc)
                        .map_err(|e| map_wire_err(e, None))?;
                    let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                    let mut ct = self.sealed_secret.clone();
                    EncryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                        .unwrap()
                        .less_safe_encrypt(
                            &mut ct,
                            EncryptionContext::Iv128(FixedLength::from(&iv)),
                        )
                        .unwrap();
                    let mut params = Vec::with_capacity(2 + ct.len());
                    params.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                    params.extend_from_slice(&ct);
                    let mac = Self::resp_hmac(sk, TPM_CC_UNSEAL, &params, &rn, &nc, attrs);
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&rn);
                    out.push(attrs);
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(&mac);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_FLUSH_CONTEXT => Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0))),
                other => Err(LuksError::MalformedTpmResponse(format!("cc 0x{other:08x}"))),
            }
        }
    }

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pcr11_a = [0x11u8; 32];
    let pcr11_b = [0x22u8; 32];
    let (ea, px, py) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-a",
        &[11],
        &[(11, pcr11_a)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let (eb, _, _) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-b",
        &[11],
        &[(11, pcr11_b)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let hex32 = |b: &[u8; 32]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let bundle = PcrPolicyBundle {
        version: 1,
        key_id: "ipisd-k1".to_owned(),
        pub_x_hex: hex32(&px),
        pub_y_hex: hex32(&py),
        entries: vec![ea, eb],
    };
    let dir = tempdir().unwrap();
    let src = dir.path().join("esp-policy.json");
    let dst = dir.path().join("run-policy.json");
    assert!(!stage_arond_pcr_policy_bundle(&src, &dst, None, None).unwrap());
    fs::write(&src, serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert!(stage_arond_pcr_policy_bundle(&src, &dst, None, None).unwrap());
    assert_eq!(PcrPolicyBundle::load_from_path(&dst).unwrap(), bundle);
    let bad = dir.path().join("bad.json");
    fs::write(&bad, b"nope").unwrap();
    assert!(stage_arond_pcr_policy_bundle(&bad, &dst, None, None).is_err());

    let mut mock = V3MockTpm {
        pcr11: pcr11_a,
        srk_priv: None,
        srk_pub_x: [0u8; 32],
        srk_pub_y: [0u8; 32],
        session_key: None,
        start_nonce_tpm: [0u8; 16],
        trial_policy: [0u8; 32],
        sealed_secret: Vec::new(),
    };
    let secret = b"ipisd-v3-offline-roundtrip-key!!";
    let sealed = seal_pcr_authorized_v3(&mut mock, secret, &[(7, [0u8; 32])], &bundle).unwrap();
    assert!(tpm2::is_sealed_blob_v3(&sealed));
    // Missing pcr_policy_path must fail closed.
    let no_pol = LinuxTpmrmUnsealer::new("/dev/null");
    assert!(
        no_pol
            .unseal_with_transport(&mut mock, &sealed, &[7, 11])
            .is_err()
    );
    // With pcr_policy_path, Slot B unseals cleanly.
    mock.pcr11 = pcr11_b;
    let unsealer = LinuxTpmrmUnsealer::new("/dev/null").with_pcr_policy_path(&dst);
    let rec = unsealer
        .unseal_with_transport(&mut mock, &sealed, &[7, 11])
        .unwrap();
    assert_eq!(rec.as_slice(), secret);
}
