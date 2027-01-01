// SPDX-License-Identifier: Apache-2.0
//! Offline mock-transport unit tests for `TPM2_PolicyAuthorize` (`IBTPMv3\0`, `#172`).

use std::collections::BTreeMap;

use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{
    AES_128, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use tempfile::tempdir;
use zeroize::Zeroizing;

use crate::{
    DEFAULT_PCR_POLICY_REF, MAX_PCR_POLICY_JSON_BYTES, PcrPolicyBundle, PolicyAuthorizeSealParams,
    TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_CREATE,
    TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT, TPM_CC_LOAD, TPM_CC_LOAD_EXTERNAL,
    TPM_CC_PCR_EXTEND, TPM_CC_PCR_READ, TPM_CC_POLICY_AUTHORIZE, TPM_CC_POLICY_GET_DIGEST,
    TPM_CC_POLICY_PCR, TPM_CC_START_AUTH_SESSION, TPM_CC_UNSEAL, TPM_CC_VERIFY_SIGNATURE,
    TPM_ECC_NIST_P256, TPM_RC_POLICY_FAIL, TPM_RH_NULL, TPM_RH_OWNER, TPM_ST_NO_SESSIONS,
    TPM_ST_SESSIONS, TPM_ST_VERIFIED, TpmWireError, TpmWireTransport, build_pcr_extend_sha256_cmd,
    compute_ecdsa_p256_key_sign_name, compute_policy_authorize_digest, kdfa_sha256,
    parse_load_external_response, parse_verify_signature_response, push_pcr_selection_list,
    read_tpm2b, read_u16_be, read_u32_be, seal_policy_authorized_v3,
    sign_pcr_policy_entry_ecdsa_p256, unseal_policy_authorized_v3, write_cmd_len,
};

struct MockPolicyAuthorizeTpm {
    pcrs: BTreeMap<u8, [u8; 32]>,
    srk_priv: Option<agreement::PrivateKey>,
    srk_pub_x: [u8; 32],
    srk_pub_y: [u8; 32],
    session_key: Option<Zeroizing<[u8; 32]>>,
    start_nonce_tpm: [u8; 16],
    trial_policy: [u8; 32],
    sealed_secret: Vec<u8>,
    item_name: Vec<u8>,
    commands: Vec<u32>,
    override_ext_name: Option<Vec<u8>>,
    override_trial_digest: Option<[u8; 32]>,
    fail_unseal_policy: bool,
}

impl MockPolicyAuthorizeTpm {
    fn new() -> Self {
        Self {
            pcrs: BTreeMap::new(),
            srk_priv: None,
            srk_pub_x: [0u8; 32],
            srk_pub_y: [0u8; 32],
            session_key: None,
            start_nonce_tpm: [0x5Au8; 16],
            trial_policy: [0u8; 32],
            sealed_secret: Vec::new(),
            item_name: vec![0x00, 0x0B, 0x12, 0x34, 0x56],
            commands: Vec::new(),
            override_ext_name: None,
            override_trial_digest: None,
            fail_unseal_policy: false,
        }
    }

    fn status_resp(tag: u16, rc: u32) -> Zeroizing<Vec<u8>> {
        let mut out = vec![0u8; 10];
        out[0..2].copy_from_slice(&tag.to_be_bytes());
        out[2..6].copy_from_slice(&10u32.to_be_bytes());
        out[6..10].copy_from_slice(&rc.to_be_bytes());
        Zeroizing::new(out)
    }

    fn resp_hmac(
        session_key: &[u8; 32],
        cc: u32,
        params: &[u8],
        nonce_tpm: &[u8; 16],
        nonce_caller: &[u8],
        attrs: u8,
    ) -> [u8; 32] {
        let mut rp = digest::Context::new(&digest::SHA256);
        rp.update(&0u32.to_be_bytes());
        rp.update(&cc.to_be_bytes());
        rp.update(params);
        let rp_hash = rp.finish();
        let mut msg = Vec::with_capacity(32 + 16 + nonce_caller.len() + 1);
        msg.extend_from_slice(rp_hash.as_ref());
        msg.extend_from_slice(nonce_tpm);
        msg.extend_from_slice(nonce_caller);
        msg.push(attrs);
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, session_key), &msg)
            .as_ref()
            .try_into()
            .unwrap()
    }
}

impl TpmWireTransport for MockPolicyAuthorizeTpm {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        let cc = read_u32_be(cmd, 6, "mock cc")?;
        self.commands.push(cc);
        match cc {
            TPM_CC_PCR_READ => {
                let bm = [cmd[17], cmd[18], cmd[19]];
                let mut digests = Vec::new();
                let mut count = 0u32;
                for idx in 0u8..24 {
                    if (bm[usize::from(idx / 8)] & (1 << (idx % 8))) != 0 {
                        let val = self.pcrs.get(&idx).copied().unwrap_or([0u8; 32]);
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
                let tpm_key = read_u32_be(cmd, 10, "tpmKey")?;
                let mut off = 18usize;
                let nonce_caller = read_tpm2b(cmd, &mut off, "nonceCaller")?.to_vec();
                let enc_salt = read_tpm2b(cmd, &mut off, "encSalt")?;
                self.start_nonce_tpm = [0x5Au8; 16];
                if tpm_key == TPM_RH_NULL {
                    self.trial_policy = [0u8; 32];
                } else {
                    let mut soff = 0usize;
                    let ex = read_tpm2b(enc_salt, &mut soff, "eph.x")?;
                    let ey = read_tpm2b(enc_salt, &mut soff, "eph.y")?;
                    let mut pt = Vec::with_capacity(65);
                    pt.push(0x04);
                    pt.extend_from_slice(ex);
                    pt.extend_from_slice(ey);
                    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, pt);
                    let priv_k = self.srk_priv.take().unwrap();
                    let ex_arr: [u8; 32] = ex.try_into().unwrap();
                    let salt = agreement::agree(
                        &priv_k,
                        &peer,
                        TpmWireError::MalformedResponse("mock ecdh".to_owned()),
                        |zx| {
                            let mut c = digest::Context::new(&digest::SHA256);
                            c.update(&1u32.to_be_bytes());
                            c.update(zx);
                            c.update(b"SECRET\0");
                            c.update(&ex_arr);
                            c.update(&self.srk_pub_x);
                            let arr: [u8; 32] = c.finish().as_ref().try_into().unwrap();
                            Ok(Zeroizing::new(arr))
                        },
                    )?;
                    self.session_key = Some(kdfa_sha256(
                        salt.as_slice(),
                        b"ATH\0",
                        &self.start_nonce_tpm,
                        &nonce_caller,
                    )?);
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
                let _approved = read_tpm2b(cmd, &mut off, "approved")?;
                let policy_ref = read_tpm2b(cmd, &mut off, "policyRef")?;
                let key_sign: [u8; 34] = read_tpm2b(cmd, &mut off, "keySign")?.try_into().unwrap();
                self.trial_policy = compute_policy_authorize_digest(&key_sign, policy_ref);
                Ok(Self::status_resp(TPM_ST_NO_SESSIONS, 0))
            }
            TPM_CC_POLICY_PCR => {
                let mut off = 14usize;
                let pcr_dig = read_tpm2b(cmd, &mut off, "pcrDigest")?;
                if pcr_dig.len() == 32 {
                    let bm = [cmd[off + 7], cmd[off + 8], cmd[off + 9]];
                    let mut idxs = Vec::new();
                    for idx in 0u8..24 {
                        if (bm[usize::from(idx / 8)] & (1 << (idx % 8))) != 0 {
                            idxs.push(idx);
                        }
                    }
                    let mut ctx = digest::Context::new(&digest::SHA256);
                    ctx.update(&self.trial_policy);
                    ctx.update(&TPM_CC_POLICY_PCR.to_be_bytes());
                    let mut sel = Vec::with_capacity(10);
                    push_pcr_selection_list(&mut sel, &idxs)?;
                    ctx.update(&sel);
                    ctx.update(pcr_dig);
                    self.trial_policy = ctx.finish().as_ref().try_into().unwrap();
                }
                Ok(Self::status_resp(TPM_ST_NO_SESSIONS, 0))
            }
            TPM_CC_POLICY_GET_DIGEST => {
                let dig = self.override_trial_digest.unwrap_or(self.trial_policy);
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&32u16.to_be_bytes());
                out.extend_from_slice(&dig);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_CREATE_PRIMARY => {
                let priv_k = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
                let pub_b = priv_k.compute_public_key().unwrap();
                self.srk_pub_x.copy_from_slice(&pub_b.as_ref()[1..33]);
                self.srk_pub_y.copy_from_slice(&pub_b.as_ref()[33..65]);
                self.srk_priv = Some(priv_k);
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
            TPM_CC_CREATE => {
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff, "create nonce")?.to_vec();
                let attrs = cmd[aoff];
                let mut poff = 18 + read_u32_be(cmd, 14, "authLen")? as usize;
                let mut sens = read_tpm2b(cmd, &mut poff, "inSensitive")?.to_vec();
                let sess_key = self.session_key.as_ref().unwrap();
                let key_iv = kdfa_sha256(
                    sess_key.as_slice(),
                    b"CFB\0",
                    &nonce_caller,
                    &self.start_nonce_tpm,
                )?;
                let iv: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                let dec =
                    DecryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap())
                        .unwrap();
                dec.decrypt(&mut sens, DecryptionContext::Iv128(FixedLength::from(&iv)))
                    .unwrap();
                let slen = usize::from(read_u16_be(&sens, 2, "secret len")?);
                self.sealed_secret = sens[4..4 + slen].to_vec();

                let mut params = Vec::new();
                params.extend_from_slice(&4u16.to_be_bytes());
                params.extend_from_slice(b"priv");
                params.extend_from_slice(&3u16.to_be_bytes());
                params.extend_from_slice(b"pub");
                let resp_nonce = [0xA5u8; 16];
                let mac = Self::resp_hmac(
                    sess_key,
                    TPM_CC_CREATE,
                    &params,
                    &resp_nonce,
                    &nonce_caller,
                    attrs,
                );
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                out.extend_from_slice(&params);
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&resp_nonce);
                out.push(attrs);
                out.extend_from_slice(&32u16.to_be_bytes());
                out.extend_from_slice(&mac);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_LOAD_EXTERNAL => {
                let mut off = 12usize;
                let pub_area = read_tpm2b(cmd, &mut off, "ext pub")?;
                let name = if let Some(ref ov) = self.override_ext_name {
                    ov.clone()
                } else {
                    let mut n = Vec::with_capacity(34);
                    n.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    n.extend_from_slice(digest::digest(&digest::SHA256, pub_area).as_ref());
                    n
                };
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
                out.extend_from_slice(&[0x77u8; 32]);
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
            TPM_CC_UNSEAL => {
                if self.fail_unseal_policy {
                    return Ok(Self::status_resp(TPM_ST_NO_SESSIONS, TPM_RC_POLICY_FAIL));
                }
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff, "unseal nonce")?.to_vec();
                let attrs = cmd[aoff];
                let sess_key = self.session_key.as_ref().unwrap();
                let resp_nonce = [0x33u8; 16];
                let key_iv =
                    kdfa_sha256(sess_key.as_slice(), b"CFB\0", &resp_nonce, &nonce_caller)?;
                let iv: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                let enc =
                    EncryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap())
                        .unwrap();
                let mut ct = self.sealed_secret.clone();
                enc.less_safe_encrypt(&mut ct, EncryptionContext::Iv128(FixedLength::from(&iv)))
                    .unwrap();
                let mut params = Vec::with_capacity(2 + ct.len());
                params.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                params.extend_from_slice(&ct);
                let mac = Self::resp_hmac(
                    sess_key,
                    TPM_CC_UNSEAL,
                    &params,
                    &resp_nonce,
                    &nonce_caller,
                    attrs,
                );
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                out.extend_from_slice(&params);
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&resp_nonce);
                out.push(attrs);
                out.extend_from_slice(&32u16.to_be_bytes());
                out.extend_from_slice(&mac);
                write_cmd_len(&mut out)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_FLUSH_CONTEXT => Ok(Self::status_resp(TPM_ST_NO_SESSIONS, 0)),
            other => Err(TpmWireError::MalformedResponse(format!(
                "unexpected cc 0x{other:08x}"
            ))),
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn offline_mock_policy_authorize_seal_unseal_and_error_paths() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pcr11_a = [0x11u8; 32];
    let pcr11_b = [0x22u8; 32];
    let pcr7 = [0x07u8; 32];
    let (entry_a, pub_x, pub_y) = sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-a",
        &[11],
        &[(11, pcr11_a)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let (entry_b, _, _) = sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-b",
        &[11],
        &[(11, pcr11_b)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let key_sign = compute_ecdsa_p256_key_sign_name(&pub_x, &pub_y);
    let bundle = PcrPolicyBundle {
        version: 1,
        key_id: "offline-k1".to_owned(),
        pub_x_hex: hex_lower(&pub_x),
        pub_y_hex: hex_lower(&pub_y),
        entries: vec![entry_a, entry_b],
    };

    // build_pcr_extend_sha256_cmd wire encoding + bounds.
    let ext_cmd = build_pcr_extend_sha256_cmd(11, &pcr11_a).unwrap();
    assert_eq!(read_u32_be(&ext_cmd, 6, "cc").unwrap(), TPM_CC_PCR_EXTEND);
    assert_eq!(read_u32_be(&ext_cmd, 10, "pcr").unwrap(), 11);
    assert!(build_pcr_extend_sha256_cmd(24, &pcr11_a).is_err());

    // Response parser rejections.
    assert!(parse_load_external_response(&[0u8; 4]).is_err());
    let mut bad_ext = vec![0u8; 10];
    bad_ext[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    bad_ext[2..6].copy_from_slice(&16u32.to_be_bytes());
    bad_ext.extend_from_slice(&0x8000_0009u32.to_be_bytes());
    bad_ext.extend_from_slice(&2u16.to_be_bytes());
    bad_ext.extend_from_slice(&[0x00, 0x01]);
    assert!(parse_load_external_response(&bad_ext).is_err());
    let mut bad_tag_ticket = vec![0u8; 10];
    bad_tag_ticket[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    bad_tag_ticket.extend_from_slice(&0x8021u16.to_be_bytes());
    bad_tag_ticket.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
    bad_tag_ticket.extend_from_slice(&32u16.to_be_bytes());
    bad_tag_ticket.extend_from_slice(&[1u8; 32]);
    write_cmd_len(&mut bad_tag_ticket).unwrap();
    assert!(parse_verify_signature_response(&bad_tag_ticket).is_err());
    let mut null_hier_ticket = bad_tag_ticket;
    null_hier_ticket[10..12].copy_from_slice(&TPM_ST_VERIFIED.to_be_bytes());
    null_hier_ticket[12..16].copy_from_slice(&TPM_RH_NULL.to_be_bytes());
    assert!(parse_verify_signature_response(&null_hier_ticket).is_err());

    // PcrPolicyBundle::load_from_path happy path & rejections.
    let dir = tempdir().unwrap();
    let bp = dir.path().join("pcr-policy.json");
    std::fs::write(&bp, serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert_eq!(PcrPolicyBundle::load_from_path(&bp).unwrap(), bundle);
    let sym = dir.path().join("sym.json");
    std::os::unix::fs::symlink(&bp, &sym).unwrap();
    assert!(PcrPolicyBundle::load_from_path(&sym).is_err());
    assert!(PcrPolicyBundle::load_from_path(&dir.path().join("missing.json")).is_err());
    let bad_json = dir.path().join("bad.json");
    std::fs::write(&bad_json, b"{invalid").unwrap();
    assert!(PcrPolicyBundle::load_from_path(&bad_json).is_err());
    let huge = dir.path().join("huge.json");
    std::fs::write(&huge, vec![b' '; MAX_PCR_POLICY_JSON_BYTES + 1]).unwrap();
    assert!(PcrPolicyBundle::load_from_path(&huge).is_err());

    // Seal & unseal WITH pinned PCR 7.
    let mut mock = MockPolicyAuthorizeTpm::new();
    mock.pcrs.insert(7, pcr7);
    mock.pcrs.insert(11, pcr11_a);
    let secret = *b"offline-v3-secret-with-pinned-7!";
    let sealed = seal_policy_authorized_v3(
        &mut mock,
        &secret,
        &PolicyAuthorizeSealParams {
            authorized_pcrs: &[11],
            pinned_pcrs: &[7],
            pinned_pcr_digest: Some(&pcr7),
            key_sign: &key_sign,
            policy_ref: DEFAULT_PCR_POLICY_REF,
        },
    )
    .unwrap();
    mock.pcrs.insert(11, pcr11_b);
    let rec = unseal_policy_authorized_v3(&mut mock, &sealed, &[7, 11], &bundle).unwrap();
    assert_eq!(rec.as_slice(), secret.as_slice());
    assert!(mock.commands.contains(&TPM_CC_LOAD_EXTERNAL));
    assert!(mock.commands.contains(&TPM_CC_VERIFY_SIGNATURE));
    assert!(mock.commands.contains(&TPM_CC_POLICY_AUTHORIZE));

    // Error branches on seal & unseal.
    assert!(
        seal_policy_authorized_v3(
            &mut mock,
            b"",
            &PolicyAuthorizeSealParams {
                authorized_pcrs: &[11],
                pinned_pcrs: &[],
                pinned_pcr_digest: None,
                key_sign: &key_sign,
                policy_ref: DEFAULT_PCR_POLICY_REF,
            },
        )
        .is_err()
    );
    assert!(
        seal_policy_authorized_v3(
            &mut mock,
            &secret,
            &PolicyAuthorizeSealParams {
                authorized_pcrs: &[11],
                pinned_pcrs: &[7],
                pinned_pcr_digest: None,
                key_sign: &key_sign,
                policy_ref: DEFAULT_PCR_POLICY_REF,
            },
        )
        .is_err()
    );
    mock.override_trial_digest = Some([0xEEu8; 32]);
    assert!(
        seal_policy_authorized_v3(
            &mut mock,
            &secret,
            &PolicyAuthorizeSealParams {
                authorized_pcrs: &[11],
                pinned_pcrs: &[],
                pinned_pcr_digest: None,
                key_sign: &key_sign,
                policy_ref: DEFAULT_PCR_POLICY_REF,
            },
        )
        .is_err()
    );
    mock.override_trial_digest = None;

    // Unseal WITHOUT pinned PCRs.
    let sealed_nopin = seal_policy_authorized_v3(
        &mut mock,
        &secret,
        &PolicyAuthorizeSealParams {
            authorized_pcrs: &[11],
            pinned_pcrs: &[],
            pinned_pcr_digest: None,
            key_sign: &key_sign,
            policy_ref: DEFAULT_PCR_POLICY_REF,
        },
    )
    .unwrap();
    assert_eq!(
        unseal_policy_authorized_v3(&mut mock, &sealed_nopin, &[11], &bundle)
            .unwrap()
            .as_slice(),
        secret.as_slice()
    );
    assert!(unseal_policy_authorized_v3(&mut mock, &sealed_nopin, &[7, 11], &bundle).is_err());

    // Mismatched LoadExternal Name and policy failure.
    mock.override_ext_name = Some(vec![0x99u8; 34]);
    assert!(unseal_policy_authorized_v3(&mut mock, &sealed_nopin, &[11], &bundle).is_err());
    mock.override_ext_name = None;
    mock.fail_unseal_policy = true;
    assert!(matches!(
        unseal_policy_authorized_v3(&mut mock, &sealed_nopin, &[11], &bundle),
        Err(TpmWireError::PolicyFailed(_))
    ));
    mock.fail_unseal_policy = false;
    mock.pcrs.insert(11, [0xCCu8; 32]);
    assert!(unseal_policy_authorized_v3(&mut mock, &sealed_nopin, &[11], &bundle).is_err());
}
