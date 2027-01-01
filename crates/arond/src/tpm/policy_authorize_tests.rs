// SPDX-License-Identifier: Apache-2.0
//! Offline unit tests for `LinuxTpmrmDevice` `IBTPMv3\0` `TPM2_PolicyAuthorize` paths (`#172`).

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
use ibitus_tpm2_wire::{
    self as tpm2, DEFAULT_PCR_POLICY_REF, PcrPolicyBundle, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC,
    TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_CREATE, TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT,
    TPM_CC_LOAD, TPM_CC_LOAD_EXTERNAL, TPM_CC_PCR_READ, TPM_CC_POLICY_AUTHORIZE,
    TPM_CC_POLICY_GET_DIGEST, TPM_CC_POLICY_PCR, TPM_CC_START_AUTH_SESSION, TPM_CC_UNSEAL,
    TPM_CC_VERIFY_SIGNATURE, TPM_ECC_NIST_P256, TPM_RH_NULL, TPM_RH_OWNER, TPM_ST_NO_SESSIONS,
    TPM_ST_SESSIONS, TPM_ST_VERIFIED, kdfa_sha256, read_tpm2b, read_u32_be, write_cmd_len,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

use super::{LinuxTpmrmDevice, TpmError, TpmTransport};

struct OfflineV3Tpm {
    pcrs: BTreeMap<u8, [u8; 32]>,
    srk_priv: Option<agreement::PrivateKey>,
    srk_pub_x: [u8; 32],
    srk_pub_y: [u8; 32],
    session_key: Option<Zeroizing<[u8; 32]>>,
    start_nonce_tpm: [u8; 16],
    trial_policy: [u8; 32],
    sealed_secret: Vec<u8>,
}

impl OfflineV3Tpm {
    fn new(pcrs: BTreeMap<u8, [u8; 32]>) -> Self {
        Self {
            pcrs,
            srk_priv: None,
            srk_pub_x: [0u8; 32],
            srk_pub_y: [0u8; 32],
            session_key: None,
            start_nonce_tpm: [0x44u8; 16],
            trial_policy: [0u8; 32],
            sealed_secret: Vec::new(),
        }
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

    fn ok_empty() -> Zeroizing<Vec<u8>> {
        let mut out = vec![0u8; 10];
        out[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        out[2..6].copy_from_slice(&10u32.to_be_bytes());
        Zeroizing::new(out)
    }
}

impl TpmTransport for OfflineV3Tpm {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let err = |e: tpm2::TpmWireError| TpmError::MalformedResponse(e.to_string());
        let cc = read_u32_be(cmd, 6, "cc").map_err(err)?;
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
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_START_AUTH_SESSION => {
                let tpm_key = read_u32_be(cmd, 10, "tpmKey").map_err(err)?;
                let mut off = 18usize;
                let nonce_caller = read_tpm2b(cmd, &mut off, "nonceCaller")
                    .map_err(err)?
                    .to_vec();
                let enc_salt = read_tpm2b(cmd, &mut off, "encSalt").map_err(err)?;
                self.start_nonce_tpm = [0x44u8; 16];
                if tpm_key == TPM_RH_NULL {
                    self.trial_policy = [0u8; 32];
                } else {
                    let mut soff = 0usize;
                    let ex = read_tpm2b(enc_salt, &mut soff, "ex").map_err(err)?;
                    let ey = read_tpm2b(enc_salt, &mut soff, "ey").map_err(err)?;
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
                        TpmError::MalformedResponse("ecdh".to_owned()),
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
                    self.session_key = Some(
                        kdfa_sha256(
                            salt.as_slice(),
                            b"ATH\0",
                            &self.start_nonce_tpm,
                            &nonce_caller,
                        )
                        .map_err(err)?,
                    );
                }
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&self.start_nonce_tpm);
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_POLICY_AUTHORIZE => {
                let mut off = 14usize;
                let _ = read_tpm2b(cmd, &mut off, "approved").map_err(err)?;
                let policy_ref = read_tpm2b(cmd, &mut off, "policyRef").map_err(err)?;
                let key_sign: [u8; 34] = read_tpm2b(cmd, &mut off, "keySign")
                    .map_err(err)?
                    .try_into()
                    .unwrap();
                self.trial_policy = tpm2::compute_policy_authorize_digest(&key_sign, policy_ref);
                Ok(Self::ok_empty())
            }
            TPM_CC_POLICY_PCR => {
                let mut off = 14usize;
                let pcr_dig = read_tpm2b(cmd, &mut off, "pcrDigest").map_err(err)?;
                if pcr_dig.len() == 32 {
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
                    h.push_sel(&bm);
                    h.update(pcr_dig);
                    self.trial_policy = h.finish().as_ref().try_into().unwrap();
                }
                Ok(Self::ok_empty())
            }
            TPM_CC_POLICY_GET_DIGEST => {
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&32u16.to_be_bytes());
                out.extend_from_slice(&self.trial_policy);
                write_cmd_len(&mut out).map_err(err)?;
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
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                out.extend_from_slice(&((2 + public.len()) as u32).to_be_bytes());
                out.extend_from_slice(&(public.len() as u16).to_be_bytes());
                out.extend_from_slice(&public);
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_CREATE => {
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff, "nonce").map_err(err)?.to_vec();
                let attrs = cmd[aoff];
                let mut poff = 18 + read_u32_be(cmd, 14, "authLen").map_err(err)? as usize;
                let mut sens = read_tpm2b(cmd, &mut poff, "sens").map_err(err)?.to_vec();
                let sk = self.session_key.as_ref().unwrap();
                let kv = kdfa_sha256(
                    sk.as_slice(),
                    b"CFB\0",
                    &nonce_caller,
                    &self.start_nonce_tpm,
                )
                .map_err(err)?;
                let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                DecryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                    .unwrap()
                    .decrypt(&mut sens, DecryptionContext::Iv128(FixedLength::from(&iv)))
                    .unwrap();
                let slen = usize::from(tpm2::read_u16_be(&sens, 2, "slen").map_err(err)?);
                self.sealed_secret = sens[4..4 + slen].to_vec();
                let params = [0, 4, b'p', b'r', b'i', b'v', 0, 3, b'p', b'u', b'b'];
                let rn = [0xA1u8; 16];
                let mac = Self::resp_hmac(sk, TPM_CC_CREATE, &params, &rn, &nonce_caller, attrs);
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
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_LOAD_EXTERNAL => {
                let mut off = 12usize;
                let pub_area = read_tpm2b(cmd, &mut off, "pub").map_err(err)?;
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
                write_cmd_len(&mut out).map_err(err)?;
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
                out.extend_from_slice(&[0x55u8; 32]);
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_LOAD => {
                let name = [0x00u8, 0x0B, 0xAA, 0xBB];
                let mut out = Vec::new();
                out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&0x8000_0002u32.to_be_bytes());
                out.extend_from_slice(&((2 + name.len()) as u32).to_be_bytes());
                out.extend_from_slice(&(name.len() as u16).to_be_bytes());
                out.extend_from_slice(&name);
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_UNSEAL => {
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff, "nonce").map_err(err)?.to_vec();
                let attrs = cmd[aoff];
                let sk = self.session_key.as_ref().unwrap();
                let rn = [0x22u8; 16];
                let kv = kdfa_sha256(sk.as_slice(), b"CFB\0", &rn, &nonce_caller).map_err(err)?;
                let iv: [u8; IV_LEN_128_BIT] = kv[16..32].try_into().unwrap();
                let mut ct = self.sealed_secret.clone();
                EncryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &kv[0..16]).unwrap())
                    .unwrap()
                    .less_safe_encrypt(&mut ct, EncryptionContext::Iv128(FixedLength::from(&iv)))
                    .unwrap();
                let mut params = Vec::with_capacity(2 + ct.len());
                params.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                params.extend_from_slice(&ct);
                let mac = Self::resp_hmac(sk, TPM_CC_UNSEAL, &params, &rn, &nonce_caller, attrs);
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
                write_cmd_len(&mut out).map_err(err)?;
                Ok(Zeroizing::new(out))
            }
            TPM_CC_FLUSH_CONTEXT => Ok(Self::ok_empty()),
            other => Err(TpmError::MalformedResponse(format!("cc 0x{other:08x}"))),
        }
    }
}

trait PushSel {
    fn push_sel(&mut self, bm: &[u8; 3]);
}

impl PushSel for digest::Context {
    fn push_sel(&mut self, bm: &[u8; 3]) {
        self.update(&[3]);
        self.update(bm);
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn linux_tpmrm_device_policy_authorize_v3_offline_seal_unseal_and_errors() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pcr7 = [0x07u8; 32];
    let pcr11_a = [0x11u8; 32];
    let pcr11_b = [0x22u8; 32];
    let pcr12 = [0x12u8; 32];
    let (ea, px, py) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "a",
        &[11],
        &[(11, pcr11_a)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let (eb, _, _) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "b",
        &[11],
        &[(11, pcr11_b)],
        DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let bundle = PcrPolicyBundle {
        version: 1,
        key_id: "arond-k1".to_owned(),
        pub_x_hex: hex_lower(&px),
        pub_y_hex: hex_lower(&py),
        entries: vec![ea, eb],
    };
    let dir = tempdir().unwrap();
    let bp = dir.path().join("pcr-policy.json");
    std::fs::write(&bp, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let mut pcrs = BTreeMap::new();
    pcrs.insert(7, pcr7);
    pcrs.insert(11, pcr11_a);
    pcrs.insert(12, pcr12);
    let mut tpm = OfflineV3Tpm::new(pcrs);
    let secret = b"arond-offline-v3-seal-unseal-ok!";

    // With pinned PCRs [7, 12] + authorized [11].
    let dev = LinuxTpmrmDevice::new("/dev/null").with_pcr_policy_path(&bp);
    let sealed = dev.seal_secret_with_transport(&mut tpm, secret).unwrap();
    assert!(tpm2::is_sealed_blob_v3(&sealed));
    tpm.pcrs.insert(11, pcr11_b);
    let out = dev.unseal_secret_with_transport(&mut tpm, &sealed).unwrap();
    assert_eq!(out.as_slice(), secret);

    // Without pinned PCRs (configured PCRs = [11]).
    let dev_11 = LinuxTpmrmDevice::new("/dev/null")
        .with_pcr_indices(vec![11])
        .with_pcr_policy_path(&bp);
    let sealed_11 = dev_11.seal_secret_with_transport(&mut tpm, secret).unwrap();
    assert_eq!(
        dev_11
            .unseal_secret_with_transport(&mut tpm, &sealed_11)
            .unwrap()
            .as_slice(),
        secret
    );

    // authorized_pcrs not a subset of configured PCRs.
    let dev_bad = LinuxTpmrmDevice::new("/dev/null")
        .with_pcr_indices(vec![7])
        .with_pcr_policy_path(&bp);
    assert!(
        dev_bad
            .seal_secret_with_transport(&mut tpm, secret)
            .is_err()
    );

    // Unsealing IBTPMv3 without pcr_policy_path or with empty pcr_indices must fail closed.
    let dev_nopol = LinuxTpmrmDevice::new("/dev/null");
    assert!(
        dev_nopol
            .unseal_secret_with_transport(&mut tpm, &sealed)
            .is_err()
    );
    let dev_empty = LinuxTpmrmDevice::new("/dev/null")
        .with_pcr_indices(vec![])
        .with_pcr_policy_path(&bp);
    assert!(
        dev_empty
            .unseal_secret_with_transport(&mut tpm, &sealed)
            .is_err()
    );
}
