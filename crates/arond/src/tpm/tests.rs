// SPDX-License-Identifier: Apache-2.0
//! Unit and live `swtpm` interop tests for `arond::tpm`.

use super::mock::{MOCK_SEALED_MAGIC, MockAk, derive_mock_pcrs, generate_mock_ak};
use std::collections::HashMap;
use std::io;
use std::time::Duration;

use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{AES_128, DecryptingKey, DecryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use ibitus_tpm2_wire::{
    SEALED_BLOB_MAGIC, SEALED_BLOB_V2_MAGIC, TPM_ALG_CFB, TPM_CC_CREATE_PRIMARY,
    TPM_CC_FLUSH_CONTEXT, TPM_CC_GET_CAPABILITY, TPM_CC_GET_RANDOM, TPM_CC_LOAD, TPM_CC_PCR_READ,
    TPM_CC_POLICY_GET_DIGEST, TPM_CC_POLICY_PCR, TPM_CC_START_AUTH_SESSION, TPM_CC_UNSEAL,
    TPM_RH_NULL, TPMA_SESSION_DECRYPT, read_tpm2b,
};

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnsealTamper {
    None,
    FlipHmac,
    FlipCiphertext,
    FlipAttrs,
    FlipCreateHmac,
    FlipCreateAttrs,
    FlipCreateParams,
}

type SealedEntry = (Vec<u8>, Vec<u8>, Vec<u8>);

struct InMemoryTpmRmTransport {
    pcr_values: HashMap<u8, [u8; 32]>,
    next_handle: u32,
    live_handles: HashMap<u32, String>,
    sealed_store: HashMap<u32, SealedEntry>,
    session_digests: HashMap<u32, Vec<u8>>,
    session_keys: HashMap<u32, (Zeroizing<[u8; 32]>, Vec<u8>)>,
    srk_priv: agreement::PrivateKey,
    srk_pub_x: [u8; 32],
    srk_pub_y: [u8; 32],
    last_object_attrs: Option<u32>,
    flushed_handles: Vec<u32>,
    transact_calls: usize,
    last_create_cmd: Vec<u8>,
    last_unseal_resp: Vec<u8>,
    tamper: UnsealTamper,
}

impl InMemoryTpmRmTransport {
    fn new(seed: u8) -> Self {
        let mut pcr_values = HashMap::new();
        for pcr in [7u8, 11u8, 12u8] {
            pcr_values.insert(pcr, [pcr.wrapping_add(seed); 32]);
        }
        let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let srk_pub = srk_priv.compute_public_key().unwrap();
        let srk_bytes = srk_pub.as_ref();
        let srk_pub_x: [u8; 32] = srk_bytes[1..33].try_into().unwrap();
        let srk_pub_y: [u8; 32] = srk_bytes[33..65].try_into().unwrap();
        Self {
            pcr_values,
            next_handle: 0x8000_0001,
            live_handles: HashMap::new(),
            sealed_store: HashMap::new(),
            session_digests: HashMap::new(),
            session_keys: HashMap::new(),
            srk_priv,
            srk_pub_x,
            srk_pub_y,
            last_object_attrs: None,
            flushed_handles: Vec::new(),
            transact_calls: 0,
            last_create_cmd: Vec::new(),
            last_unseal_resp: Vec::new(),
            tamper: UnsealTamper::None,
        }
    }

    fn build_srk_public(&self) -> Vec<u8> {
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
        public
    }

    fn alloc_handle(&mut self, kind: &str) -> u32 {
        let h = self.next_handle;
        self.next_handle += 1;
        self.live_handles.insert(h, kind.to_owned());
        h
    }

    fn pcr_digest_for(&self, pcrs: &[u8]) -> [u8; 32] {
        let mut ctx = digest::Context::new(&digest::SHA256);
        for pcr in pcrs {
            ctx.update(self.pcr_values.get(pcr).unwrap_or(&[0u8; 32]));
        }
        ctx.finish().as_ref().try_into().unwrap()
    }

    fn resp_error(rc: u32) -> Zeroizing<Vec<u8>> {
        let mut out = vec![0x80, 0x01, 0, 0, 0, 10];
        out.extend_from_slice(&rc.to_be_bytes());
        Zeroizing::new(out)
    }
}

impl TpmTransport for InMemoryTpmRmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        self.transact_calls += 1;
        let cc = read_u32_be(cmd, 6, "cc").unwrap();
        match cc {
            TPM_CC_PCR_READ => {
                let bitmap = &cmd[17..20];
                let mut selected = Vec::new();
                for idx in 0u8..24 {
                    if (bitmap[(idx / 8) as usize] & (1u8 << (idx % 8))) != 0 {
                        selected.push(idx);
                    }
                }
                let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&1u32.to_be_bytes());
                out.extend_from_slice(&cmd[10..20]);
                out.extend_from_slice(&(selected.len() as u32).to_be_bytes());
                for pcr in selected {
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(self.pcr_values.get(&pcr).unwrap_or(&[0u8; 32]));
                }
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_START_AUTH_SESSION => {
                let tpm_key = read_u32_be(cmd, 10, "tpm_key").unwrap();
                let h = self.alloc_handle("session");
                self.session_digests.insert(h, Vec::new());
                if tpm_key == TPM_RH_NULL {
                    let mut out = vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    return Ok(Zeroizing::new(out));
                }
                let mut off = 18usize;
                let nonce_caller = read_tpm2b(cmd, &mut off, "nonceCaller").unwrap().to_vec();
                let enc_salt = read_tpm2b(cmd, &mut off, "encSalt").unwrap();
                let mut eoff = 0usize;
                let eph_x = read_tpm2b(enc_salt, &mut eoff, "eph_x").unwrap();
                let eph_y = read_tpm2b(enc_salt, &mut eoff, "eph_y").unwrap();
                let mut peer = Vec::with_capacity(65);
                peer.push(0x04);
                peer.extend_from_slice(eph_x);
                peer.extend_from_slice(eph_y);
                let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer);
                let salt = agreement::agree(
                    &self.srk_priv,
                    &peer_pub,
                    TpmError::Io("ecdh".into()),
                    |z_x| {
                        let mut ctx = digest::Context::new(&digest::SHA256);
                        ctx.update(&1u32.to_be_bytes());
                        ctx.update(z_x);
                        ctx.update(b"SECRET\0");
                        ctx.update(eph_x);
                        ctx.update(&self.srk_pub_x);
                        let arr: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                        Ok(Zeroizing::new(arr))
                    },
                )
                .unwrap();
                let rng = SystemRandom::new();
                let nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .unwrap()
                    .expose();
                let sk = kdfa_sha256(salt.as_slice(), b"ATH\0", &nonce_tpm, &nonce_caller).unwrap();
                self.session_keys.insert(h, (sk, nonce_tpm.to_vec()));
                let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&h.to_be_bytes());
                out.extend_from_slice(&(nonce_tpm.len() as u16).to_be_bytes());
                out.extend_from_slice(&nonce_tpm);
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_POLICY_PCR => {
                let h = read_u32_be(cmd, 10, "session").unwrap();
                if !self.live_handles.contains_key(&h) {
                    return Ok(Self::resp_error(0x0000_008B));
                }
                let d_len = usize::from(read_u16_be(cmd, 14, "dlen").unwrap());
                let bitmap_off = 16 + d_len + 7;
                let bitmap = &cmd[bitmap_off..bitmap_off + 3];
                let mut selected = Vec::new();
                for idx in 0u8..24 {
                    if (bitmap[(idx / 8) as usize] & (1u8 << (idx % 8))) != 0 {
                        selected.push(idx);
                    }
                }
                let actual_digest = self.pcr_digest_for(&selected);
                if d_len > 0 && &cmd[16..16 + d_len] != actual_digest.as_slice() {
                    return Ok(Self::resp_error(0x0000_099D));
                }
                let mut pctx = digest::Context::new(&digest::SHA256);
                pctx.update(b"policy-pcr|");
                pctx.update(&actual_digest);
                self.session_digests
                    .insert(h, pctx.finish().as_ref().to_vec());
                Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
            }
            TPM_CC_POLICY_GET_DIGEST => {
                let h = read_u32_be(cmd, 10, "session").unwrap();
                let d = self.session_digests.get(&h).cloned().unwrap_or_default();
                let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&(d.len() as u16).to_be_bytes());
                out.extend_from_slice(&d);
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_CREATE_PRIMARY => {
                let h = self.alloc_handle("srk");
                let public = self.build_srk_public();
                let mut params = Vec::new();
                params.extend_from_slice(&(public.len() as u16).to_be_bytes());
                params.extend_from_slice(&public);
                let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&h.to_be_bytes());
                out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                out.extend_from_slice(&params);
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_CREATE => {
                self.last_create_cmd = cmd.to_vec();
                let srk = read_u32_be(cmd, 10, "srk").unwrap();
                if self.live_handles.get(&srk).map(String::as_str) != Some("srk") {
                    return Ok(Self::resp_error(0x0000_008B));
                }
                let auth_size =
                    usize::try_from(read_u32_be(cmd, 14, "auth_size").unwrap()).unwrap();
                let sess = read_u32_be(cmd, 18, "sess").unwrap();
                let params = &cmd[18 + auth_size..];

                let (secret, public, resp_auth_opt) = if sess == TPM_RH_PW {
                    let sens_len = usize::from(read_u16_be(params, 0, "sens_len").unwrap());
                    let data_len = usize::from(read_u16_be(params, 4, "data_len").unwrap());
                    let secret = params[6..6 + data_len].to_vec();
                    let pub_off = 2 + sens_len;
                    let pub_len = usize::from(read_u16_be(params, pub_off, "pub_len").unwrap());
                    let public = params[pub_off + 2..pub_off + 2 + pub_len].to_vec();
                    (secret, public, None)
                } else {
                    let Some((session_key, old_nonce_tpm)) = self.session_keys.get(&sess) else {
                        return Ok(Self::resp_error(0x0000_098E));
                    };
                    let mut aoff = 22usize;
                    let nonce_caller = read_tpm2b(cmd, &mut aoff, "nonceCaller").unwrap().to_vec();
                    let attrs = cmd[aoff];
                    aoff += 1;
                    let got_hmac = read_tpm2b(cmd, &mut aoff, "cmdHmac").unwrap();
                    assert_eq!(attrs & TPMA_SESSION_DECRYPT, TPMA_SESSION_DECRYPT);

                    let srk_pub = self.build_srk_public();
                    let mut srk_name = vec![0x00, 0x0B];
                    srk_name.extend_from_slice(digest::digest(&digest::SHA256, &srk_pub).as_ref());
                    let mut cp_ctx = digest::Context::new(&digest::SHA256);
                    cp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
                    cp_ctx.update(&srk_name);
                    cp_ctx.update(params);
                    let cp_hash: [u8; 32] = cp_ctx.finish().as_ref().try_into().unwrap();
                    let want_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &cp_hash,
                        &nonce_caller,
                        old_nonce_tpm,
                        attrs,
                    )
                    .unwrap();
                    assert_eq!(got_hmac, want_hmac.as_slice());

                    let sens_len = usize::from(read_u16_be(params, 0, "sens_len").unwrap());
                    let mut sens_body = params[2..2 + sens_len].to_vec();
                    let key_iv = kdfa_sha256(
                        session_key.as_slice(),
                        b"CFB\0",
                        &nonce_caller,
                        old_nonce_tpm,
                    )
                    .unwrap();
                    let iv_bytes: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                    let unbound = UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap();
                    let dec = DecryptingKey::cfb128(unbound).unwrap();
                    dec.decrypt(
                        &mut sens_body,
                        DecryptionContext::Iv128(FixedLength::from(&iv_bytes)),
                    )
                    .unwrap();
                    let data_len = usize::from(read_u16_be(&sens_body, 2, "data_len").unwrap());
                    let secret = sens_body[4..4 + data_len].to_vec();
                    let pub_off = 2 + sens_len;
                    let pub_len = usize::from(read_u16_be(params, pub_off, "pub_len").unwrap());
                    let public = params[pub_off + 2..pub_off + 2 + pub_len].to_vec();
                    (
                        secret,
                        public,
                        Some((session_key.clone(), nonce_caller, attrs)),
                    )
                };

                let attrs = read_u32_be(&public, 4, "attrs").unwrap();
                self.last_object_attrs = Some(attrs);
                let pol_len = usize::from(read_u16_be(&public, 8, "pol_len").unwrap());
                let policy = public[10..10 + pol_len].to_vec();
                let mut priv_b = Vec::new();
                priv_b.extend_from_slice(&(policy.len() as u16).to_be_bytes());
                priv_b.extend_from_slice(&policy);
                priv_b.extend_from_slice(&secret);
                let mut resp_params = Vec::new();
                resp_params.extend_from_slice(&(priv_b.len() as u16).to_be_bytes());
                resp_params.extend_from_slice(&priv_b);
                resp_params.extend_from_slice(&(public.len() as u16).to_be_bytes());
                resp_params.extend_from_slice(&public);
                let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&(resp_params.len() as u32).to_be_bytes());
                if let Some((session_key, nonce_caller, sess_attrs)) = resp_auth_opt {
                    let rng = SystemRandom::new();
                    let resp_nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .unwrap()
                        .expose();
                    let mut rp_ctx = digest::Context::new(&digest::SHA256);
                    rp_ctx.update(&0u32.to_be_bytes());
                    rp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
                    rp_ctx.update(&resp_params);
                    let rp_hash: [u8; 32] = rp_ctx.finish().as_ref().try_into().unwrap();
                    let mut resp_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &rp_hash,
                        &resp_nonce_tpm,
                        &nonce_caller,
                        sess_attrs,
                    )
                    .unwrap();
                    let mut resp_attrs = sess_attrs;
                    match self.tamper {
                        UnsealTamper::FlipCreateHmac => resp_hmac[0] ^= 0x01,
                        UnsealTamper::FlipCreateAttrs => resp_attrs ^= 0x01,
                        UnsealTamper::FlipCreateParams => {
                            if let Some(b) = resp_params.get_mut(2) {
                                *b ^= 0x01;
                            }
                        }
                        _ => {}
                    }
                    out.extend_from_slice(&resp_params);
                    out.extend_from_slice(&(resp_nonce_tpm.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp_nonce_tpm);
                    out.push(resp_attrs);
                    out.extend_from_slice(&(resp_hmac.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp_hmac);
                } else {
                    out.extend_from_slice(&resp_params);
                }
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_LOAD => {
                let srk = read_u32_be(cmd, 10, "srk").unwrap();
                if self.live_handles.get(&srk).map(String::as_str) != Some("srk") {
                    return Ok(Self::resp_error(0x0000_008B));
                }
                let priv_len = usize::from(read_u16_be(cmd, 27, "priv_len").unwrap());
                let priv_b = &cmd[29..29 + priv_len];
                let pol_len = usize::from(read_u16_be(priv_b, 0, "pol_len").unwrap());
                let policy = priv_b[2..2 + pol_len].to_vec();
                let secret = priv_b[2 + pol_len..].to_vec();
                let mut name_ctx = digest::Context::new(&digest::SHA256);
                name_ctx.update(priv_b);
                let mut item_name = vec![0x00, 0x0B];
                item_name.extend_from_slice(name_ctx.finish().as_ref());
                let h = self.alloc_handle("item");
                self.sealed_store
                    .insert(h, (policy, secret, item_name.clone()));
                let mut params = Vec::new();
                params.extend_from_slice(&(item_name.len() as u16).to_be_bytes());
                params.extend_from_slice(&item_name);
                let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&h.to_be_bytes());
                out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                out.extend_from_slice(&params);
                write_cmd_len(&mut out).unwrap();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_UNSEAL => {
                let item = read_u32_be(cmd, 10, "item").unwrap();
                let sess = read_u32_be(cmd, 18, "sess").unwrap();
                let Some((policy, secret, item_name)) = self.sealed_store.get(&item) else {
                    return Ok(Self::resp_error(0x0000_008B));
                };
                if !policy.is_empty() {
                    let actual = self.session_digests.get(&sess).cloned().unwrap_or_default();
                    if &actual != policy {
                        return Ok(Self::resp_error(0x0000_099D));
                    }
                }
                let Some((session_key, old_nonce_tpm)) = self.session_keys.get(&sess) else {
                    return Ok(Self::resp_error(0x0000_098E));
                };
                let mut aoff = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut aoff, "nonceCaller").unwrap();
                let attrs = cmd[aoff];
                aoff += 1;
                let got_hmac = read_tpm2b(cmd, &mut aoff, "cmdHmac").unwrap();
                let cp_hash = compute_unseal_cp_hash(item_name).unwrap();
                let want_hmac = compute_session_hmac(
                    session_key.as_slice(),
                    &cp_hash,
                    nonce_caller,
                    old_nonce_tpm,
                    attrs,
                )
                .unwrap();
                assert_eq!(got_hmac, want_hmac.as_slice());

                let rng = SystemRandom::new();
                let resp_nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .unwrap()
                    .expose();
                let key_iv = kdfa_sha256(
                    session_key.as_slice(),
                    b"CFB\0",
                    &resp_nonce_tpm,
                    nonce_caller,
                )
                .unwrap();
                let iv_bytes: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                let unbound = UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap();
                let enc = aws_lc_rs::cipher::EncryptingKey::cfb128(unbound).unwrap();
                let mut ciphertext = secret.clone();
                enc.less_safe_encrypt(
                    &mut ciphertext,
                    aws_lc_rs::cipher::EncryptionContext::Iv128(FixedLength::from(&iv_bytes)),
                )
                .unwrap();

                let mut enc_params = Vec::new();
                enc_params.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
                enc_params.extend_from_slice(&ciphertext);
                let mut rp_ctx = digest::Context::new(&digest::SHA256);
                rp_ctx.update(&0u32.to_be_bytes());
                rp_ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
                rp_ctx.update(&enc_params);
                let rp_hash: [u8; 32] = rp_ctx.finish().as_ref().try_into().unwrap();
                let mut resp_hmac = compute_session_hmac(
                    session_key.as_slice(),
                    &rp_hash,
                    &resp_nonce_tpm,
                    nonce_caller,
                    attrs,
                )
                .unwrap();
                let mut resp_attrs = attrs;
                match self.tamper {
                    UnsealTamper::None => {}
                    UnsealTamper::FlipHmac => resp_hmac[0] ^= 0x01,
                    UnsealTamper::FlipCiphertext => {
                        if let Some(b) = enc_params.get_mut(2) {
                            *b ^= 0x01;
                        }
                    }
                    UnsealTamper::FlipAttrs => resp_attrs ^= 0x01,
                    UnsealTamper::FlipCreateHmac
                    | UnsealTamper::FlipCreateAttrs
                    | UnsealTamper::FlipCreateParams => {}
                }

                let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                out.extend_from_slice(&(enc_params.len() as u32).to_be_bytes());
                out.extend_from_slice(&enc_params);
                out.extend_from_slice(&(resp_nonce_tpm.len() as u16).to_be_bytes());
                out.extend_from_slice(&resp_nonce_tpm);
                out.push(resp_attrs);
                out.extend_from_slice(&(resp_hmac.len() as u16).to_be_bytes());
                out.extend_from_slice(&resp_hmac);
                write_cmd_len(&mut out).unwrap();
                self.last_unseal_resp = out.clone();
                Ok(Zeroizing::new(out))
            }
            TPM_CC_FLUSH_CONTEXT => {
                let h = read_u32_be(cmd, 10, "flush").unwrap();
                self.live_handles.remove(&h);
                self.sealed_store.remove(&h);
                self.session_digests.remove(&h);
                self.session_keys.remove(&h);
                self.flushed_handles.push(h);
                Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
            }
            _ => Ok(Self::resp_error(0x0000_0143)),
        }
    }
}

#[test]
fn single_fd_pcr_bound_seal_and_unseal_enforce_policy_and_flush_handles() {
    let dev = LinuxTpmrmDevice::new("/dev/tpmrm0");
    assert_eq!(dev.pcr_indices, vec![7, 11, 12]);
    let mut rm = InMemoryTpmRmTransport::new(0x10);
    let secret = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
        .unwrap()
        .expose();

    let sealed = dev.seal_secret_with_transport(&mut rm, &secret).unwrap();
    assert_eq!(&sealed[..8], SEALED_BLOB_V2_MAGIC);
    assert!(
        !rm.last_create_cmd
            .windows(secret.len())
            .any(|w| w == secret.as_slice()),
        "plaintext secret must never appear on TPM bus during TPM2_Create"
    );
    // Must clear userWithAuth (0x40) and set adminWithPolicy (0x80) => 0x92.
    assert_eq!(rm.last_object_attrs, Some(0x0000_0092));
    assert!(
        rm.live_handles.is_empty(),
        "all seal handles must be flushed"
    );

    // Tampering TPM2_Create response HMAC, attrs, or params must fail closed.
    for mode in [
        UnsealTamper::FlipCreateHmac,
        UnsealTamper::FlipCreateAttrs,
        UnsealTamper::FlipCreateParams,
    ] {
        rm.tamper = mode;
        assert!(matches!(
            dev.seal_secret_with_transport(&mut rm, &secret),
            Err(TpmError::MalformedResponse(_))
        ));
        assert!(rm.live_handles.is_empty());
    }
    rm.tamper = UnsealTamper::None;

    let unsealed = dev.unseal_secret_with_transport(&mut rm, &sealed).unwrap();
    assert_eq!(&*unsealed, &secret);
    assert!(
        !rm.last_unseal_resp
            .windows(secret.len())
            .any(|w| w == secret.as_slice()),
        "plaintext secret must never appear on TPM bus during TPM2_Unseal"
    );
    assert!(
        rm.live_handles.is_empty(),
        "all unseal handles must be flushed"
    );

    // Tampering HMAC, ciphertext, or response session attributes must fail closed.
    for mode in [
        UnsealTamper::FlipHmac,
        UnsealTamper::FlipCiphertext,
        UnsealTamper::FlipAttrs,
    ] {
        rm.tamper = mode;
        assert!(matches!(
            dev.unseal_secret_with_transport(&mut rm, &sealed),
            Err(TpmError::MalformedResponse(_))
        ));
        assert!(rm.live_handles.is_empty());
    }
    rm.tamper = UnsealTamper::None;

    // Empty-PCR IBTPMv1 blob uses salted TPM_SE_HMAC encrypted session when PCR policy is empty.
    let no_pcr_dev = LinuxTpmrmDevice::new("/dev/tpmrm0").with_pcr_indices(Vec::new());
    let v1_sealed = no_pcr_dev
        .seal_secret_with_transport(&mut rm, &secret)
        .unwrap();
    assert_eq!(&v1_sealed[..8], SEALED_BLOB_MAGIC);
    let v1_unsealed = no_pcr_dev
        .unseal_secret_with_transport(&mut rm, &v1_sealed)
        .unwrap();
    assert_eq!(&*v1_unsealed, &secret);
    assert!(
        !rm.last_unseal_resp
            .windows(secret.len())
            .any(|w| w == secret.as_slice())
    );

    // Changing PCR 7 must fail unsealing with TPM_RC_POLICY_FAIL (0x099D).
    rm.pcr_values.insert(7, [0xEEu8; 32]);
    assert_eq!(
        dev.unseal_secret_with_transport(&mut rm, &sealed),
        Err(TpmError::ResponseCode(0x0000_099D))
    );

    // Downgrading to unauthenticated IBTPMv1 blob must fail closed when PCRs are configured.
    let v1_blob = encode_sealed_blob(b"pub", b"priv").unwrap();
    assert!(matches!(
        dev.unseal_secret_with_transport(&mut rm, &v1_blob),
        Err(TpmError::MalformedResponse(_))
    ));
}

#[test]
fn file_transport_rejects_non_char_devices_and_reassembles_short_reads() {
    let dir = tempfile::tempdir().unwrap();
    let regular = dir.path().join("not-tpm");
    fs::write(&regular, b"x").unwrap();
    assert!(FileTransport::open(&regular).is_err());

    let sym = dir.path().join("sym-tpm");
    std::os::unix::fs::symlink(&regular, &sym).unwrap();
    assert!(FileTransport::open(&sym).is_err());

    assert!(FileTransport::open(dir.path()).is_err());

    let fifo = dir.path().join("fifo-tpm");
    if std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|s| s.success())
    {
        assert!(FileTransport::open(&fifo).is_err());
    }

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ChunkedReader<'a> {
        data: &'a [u8],
        chunks: &'a [usize],
        pos: usize,
        idx: usize,
        ready: Arc<AtomicBool>,
    }
    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // Simulate Linux `/dev/tpmrm0` `O_NONBLOCK` returning Ok(0) before POLLIN.
            if !self.ready.load(Ordering::Acquire) || self.pos >= self.data.len() {
                return Ok(0);
            }
            let step = self
                .chunks
                .get(self.idx)
                .copied()
                .unwrap_or(self.data.len());
            self.idx += 1;
            if step == 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "retry"));
            }
            let take = step.min(buf.len()).min(self.data.len() - self.pos);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    let mut frame = vec![0x80, 0x01, 0, 0, 0, 20, 0, 0, 0, 0];
    frame.extend_from_slice(&[0x5Au8; 10]);
    let ready = Arc::new(AtomicBool::new(false));
    let ready_cb = Arc::clone(&ready);
    let mut r = ChunkedReader {
        data: &frame,
        chunks: &[3, 0, 7, 5, 5],
        pos: 0,
        idx: 0,
        ready,
    };
    let mut waits = 0usize;
    let out = read_exact_tpm_response(
        &mut r,
        || {
            waits += 1;
            ready_cb.store(true, Ordering::Release);
            Ok(())
        },
        Path::new("/dev/tpmrm0"),
    )
    .unwrap();
    assert_eq!(out.as_slice(), frame.as_slice());
    assert_eq!(waits, 2);

    // Premature EOF fails closed after reading available bytes.
    let truncated = &frame[..12];
    let ready_eof = Arc::new(AtomicBool::new(true));
    let mut r_eof = ChunkedReader {
        data: truncated,
        chunks: &[12],
        pos: 0,
        idx: 0,
        ready: ready_eof,
    };
    assert!(matches!(
        read_exact_tpm_response(&mut r_eof, || Ok(()), Path::new("/dev/tpmrm0")),
        Err(TpmError::MalformedResponse(_))
    ));

    // Declared size < 10 and > 4096 fail closed.
    for bad_len in [9u32, 4_097u32] {
        let mut bad_hdr = vec![0x80, 0x01];
        bad_hdr.extend_from_slice(&bad_len.to_be_bytes());
        bad_hdr.extend_from_slice(&0u32.to_be_bytes());
        let mut r_bad = ChunkedReader {
            data: &bad_hdr,
            chunks: &[10],
            pos: 0,
            idx: 0,
            ready: Arc::new(AtomicBool::new(true)),
        };
        assert!(matches!(
            read_exact_tpm_response(&mut r_bad, || Ok(()), Path::new("/dev/tpmrm0")),
            Err(TpmError::MalformedResponse(_))
        ));
    }
}

#[test]
fn encodes_and_parses_tpm_capability_random_and_seal_frames() {
    let cap = build_get_capability_cmd();
    assert_eq!(cap.len(), 22);
    assert_eq!(&cap[0..2], &0x8001u16.to_be_bytes());
    assert_eq!(&cap[6..10], &TPM_CC_GET_CAPABILITY.to_be_bytes());

    let mut resp = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
    resp.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    resp.extend_from_slice(&1u32.to_be_bytes());
    resp.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    resp.extend_from_slice(b"SWTP");
    assert_eq!(parse_get_capability_manufacturer(&resp).unwrap(), "SWTP");

    let mut err_resp = resp.clone();
    err_resp[9] = 0x1e;
    assert_eq!(
        parse_get_capability_manufacturer(&err_resp),
        Err(TpmError::ResponseCode(0x1e))
    );
    assert_eq!(
        parse_get_capability_manufacturer(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0x1e]),
        Err(TpmError::ResponseCode(0x1e))
    );
    assert!(matches!(
        parse_get_capability_manufacturer(&[0u8; 4]),
        Err(TpmError::MalformedResponse(_))
    ));
    let mut bad_tag = resp.clone();
    bad_tag[0] = 0x00;
    assert!(matches!(
        parse_get_capability_manufacturer(&bad_tag),
        Err(TpmError::MalformedResponse(_))
    ));
    let mut mismatch_cap = resp.clone();
    mismatch_cap[14] = 0x01;
    assert!(matches!(
        parse_get_capability_manufacturer(&mismatch_cap),
        Err(TpmError::MalformedResponse(_))
    ));
    let mut mismatch_prop = resp.clone();
    mismatch_prop[22] = 0x01;
    assert!(matches!(
        parse_get_capability_manufacturer(&mismatch_prop),
        Err(TpmError::MalformedResponse(_))
    ));
    let mut trunc_cap = resp[..26].to_vec();
    trunc_cap[5] = 26;
    assert!(matches!(
        parse_get_capability_manufacturer(&trunc_cap),
        Err(TpmError::MalformedResponse(_))
    ));
    let mut size_mismatch = resp.clone();
    size_mismatch.push(0);
    assert!(matches!(
        parse_get_capability_manufacturer(&size_mismatch),
        Err(TpmError::MalformedResponse(_))
    ));

    assert_eq!(
        parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01]),
        Err(TpmError::ResponseCode(0x0101))
    );
    assert_eq!(
        parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x22]),
        Err(TpmError::ResponseCode(0x0922))
    );

    let rng_cmd = build_get_random_cmd(8);
    assert_eq!(&rng_cmd[6..10], &TPM_CC_GET_RANDOM.to_be_bytes());
    let mut rng_resp = vec![0x80, 0x01, 0, 0, 0, 16, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4];
    assert_eq!(
        parse_get_random_response(&rng_resp).unwrap(),
        vec![1, 2, 3, 4]
    );
    assert!(
        parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0])
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]),
        Err(TpmError::MalformedResponse(_))
    ));
    rng_resp[5] = 15;
    rng_resp.pop();
    assert!(matches!(
        parse_get_random_response(&rng_resp),
        Err(TpmError::MalformedResponse(_))
    ));

    // PCR selection and wire builders.
    assert_eq!(
        encode_pcr_selection(&[12, 7, 11, 7]).unwrap(),
        [0x80, 0x18, 0x00]
    );
    assert!(encode_pcr_selection(&[24]).is_err());
    let pcr_cmd = build_pcr_read_cmd(&[7, 11, 12]).unwrap();
    assert_eq!(&pcr_cmd[6..10], &TPM_CC_PCR_READ.to_be_bytes());
    let start_cmd = build_start_auth_session_cmd(TPM_SE_TRIAL, &[1u8; 16]);
    assert_eq!(&start_cmd[6..10], &TPM_CC_START_AUTH_SESSION.to_be_bytes());
    let pol_cmd = build_policy_pcr_cmd(0x0300_0001, Some(&[2u8; 32]), &[7, 11, 12]).unwrap();
    assert_eq!(&pol_cmd[6..10], &TPM_CC_POLICY_PCR.to_be_bytes());
    let getd_cmd = build_policy_get_digest_cmd(0x0300_0001);
    assert_eq!(&getd_cmd[6..10], &TPM_CC_POLICY_GET_DIGEST.to_be_bytes());

    let srk_cmd = build_create_primary_srk_cmd();
    assert_eq!(&srk_cmd[0..2], &TPM_ST_SESSIONS.to_be_bytes());
    assert_eq!(&srk_cmd[6..10], &TPM_CC_CREATE_PRIMARY.to_be_bytes());
    let srk_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 1];
    assert_eq!(
        parse_create_primary_response(&srk_resp).unwrap(),
        0x8000_0001
    );
    assert_eq!(
        parse_create_primary_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01]),
        Err(TpmError::ResponseCode(0x0101))
    );

    let create_cmd = build_create_sealed_cmd(0x8000_0001, b"secret-kek", &[]).unwrap();
    assert_eq!(&create_cmd[6..10], &TPM_CC_CREATE.to_be_bytes());
    assert_eq!(
        u32::from_be_bytes([create_cmd[2], create_cmd[3], create_cmd[4], create_cmd[5]]) as usize,
        create_cmd.len()
    );
    assert_eq!(&create_cmd[14..18], &9u32.to_be_bytes());
    assert_eq!(&create_cmd[18..22], &TPM_RH_PW.to_be_bytes());
    let mut create_resp = vec![0x80, 0x02, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 10];
    create_resp.extend_from_slice(&[0, 3, 1, 2, 3, 0, 3, 4, 5, 6]);
    let (priv_b, pub_b) = parse_create_response(&create_resp).unwrap();
    assert_eq!(priv_b, vec![1, 2, 3]);
    assert_eq!(pub_b, vec![4, 5, 6]);
    assert!(
        parse_create_primary_response(&[0x80, 0x02, 0, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]).is_err()
    );
    assert!(parse_create_response(&[0x80, 0x02, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 1, 0]).is_err());
    assert!(
        parse_create_response(&[0x80, 0x02, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 10, 0, 0])
            .is_err()
    );
    assert!(
        parse_create_response(&[
            0x80, 0x02, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 5, 0, 1, 9, 0, 9
        ])
        .is_err()
    );

    let load_cmd = build_load_cmd(0x8000_0001, &priv_b, &pub_b).unwrap();
    assert_eq!(&load_cmd[6..10], &TPM_CC_LOAD.to_be_bytes());
    let load_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 2];
    assert_eq!(parse_load_response(&load_resp).unwrap(), 0x8000_0002);
    assert!(parse_load_response(&[0x80, 0x02, 0, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]).is_err());

    let unseal_cmd = build_unseal_cmd(0x8000_0002, TPM_RH_PW);
    assert_eq!(&unseal_cmd[6..10], &TPM_CC_UNSEAL.to_be_bytes());
    let mut unseal_resp = vec![0x80, 0x02, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 6];
    unseal_resp.extend_from_slice(&[0, 4, 9, 8, 7, 6]);
    assert_eq!(
        &*parse_unseal_response(&unseal_resp).unwrap(),
        &[9, 8, 7, 6]
    );
    assert!(parse_unseal_response(&[0x80, 0x02, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 1, 0]).is_err());
    assert!(
        parse_unseal_response(&[0x80, 0x02, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 3, 0, 10, 0])
            .is_err()
    );

    let flush_cmd = build_flush_context_cmd(0x8000_0001);
    assert_eq!(&flush_cmd[6..10], &TPM_CC_FLUSH_CONTEXT.to_be_bytes());

    let blob = encode_sealed_blob(&pub_b, &priv_b).unwrap();
    assert_eq!(
        decode_sealed_blob(&blob).unwrap(),
        (vec![], pub_b.clone(), priv_b.clone())
    );
    let blob2 = encode_sealed_blob_v2(&[12, 7], &pub_b, &priv_b).unwrap();
    assert_eq!(
        decode_sealed_blob(&blob2).unwrap(),
        (vec![7, 12], pub_b, priv_b)
    );
    assert!(decode_sealed_blob(b"BADMAGIC\x00\x01\x00\x01").is_err());
    assert!(decode_sealed_blob(&blob[..blob.len() - 1]).is_err());
    assert!(decode_sealed_blob(b"IBTPMv1\0\x00\x10").is_err());
    let mut trunc_priv_hdr = encode_sealed_blob(b"pub", b"priv").unwrap();
    trunc_priv_hdr.truncate(8 + 2 + 3 + 1);
    assert!(decode_sealed_blob(&trunc_priv_hdr).is_err());
}

#[test]
fn mock_tpm_and_missing_device_behave_cleanly() {
    let ok = MockTpmDevice::healthy();
    assert_eq!(ok.probe_manufacturer().unwrap(), "SWTP");
    assert_eq!(ok.get_random(16).unwrap().len(), 16);

    let secret = [0x42u8; 32];
    let mut sealed = ok.seal_secret(&secret).unwrap();
    assert_ne!(&sealed[sealed.len() - 32..], &secret);
    assert_eq!(&*ok.unseal_secret(&sealed).unwrap(), &secret);

    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;
    assert!(matches!(
        ok.unseal_secret(&sealed),
        Err(TpmError::ResponseCode(_))
    ));

    let other_tpm = MockTpmDevice::healthy().with_manufacturer(Ok("OTHR".to_owned()));
    let sealed_ok = ok.seal_secret(&secret).unwrap();
    assert!(other_tpm.unseal_secret(&sealed_ok).is_err());

    let fail = MockTpmDevice::failing("no tpm");
    assert!(fail.probe_manufacturer().is_err());
    assert!(fail.get_random(4).is_err());
    assert!(fail.seal_secret(&secret).is_err());
    assert!(fail.unseal_secret(&sealed_ok).is_err());

    let missing = LinuxTpmrmDevice::new("/dev/does-not-exist-tpmrm0");
    assert!(matches!(missing.probe_manufacturer(), Err(TpmError::Io(_))));
    assert!(matches!(missing.get_random(4), Err(TpmError::Io(_))));
    assert!(matches!(
        missing.get_random(0),
        Err(TpmError::MalformedResponse(_))
    ));
    assert!(matches!(
        missing.seal_secret(&[]),
        Err(TpmError::MalformedResponse(_))
    ));
    assert!(matches!(
        missing.seal_secret(&[0u8; MAX_SEALED_SECRET_LEN + 1]),
        Err(TpmError::MalformedResponse(_))
    ));
    assert!(matches!(missing.seal_secret(&secret), Err(TpmError::Io(_))));
    assert!(matches!(
        missing.unseal_secret(&encode_sealed_blob(b"pub", b"priv").unwrap()),
        Err(TpmError::Io(_))
    ));
    assert!(ok.unseal_secret(b"BAD").is_err());
    assert!(ok.unseal_secret(MOCK_SEALED_MAGIC).is_err());

    let mut zero_count = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
    zero_count.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    zero_count.extend_from_slice(&0u32.to_be_bytes());
    zero_count.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    zero_count.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        parse_get_capability_manufacturer(&zero_count),
        Err(TpmError::MalformedResponse(_))
    ));

    let mut raw_vendor = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
    raw_vendor.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    raw_vendor.extend_from_slice(&1u32.to_be_bytes());
    raw_vendor.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    raw_vendor.extend_from_slice(&[0x00, 0x10, 0x20, 0x30]);
    assert_eq!(
        parse_get_capability_manufacturer(&raw_vendor).unwrap(),
        "0x00102030"
    );
}

fn asn1_der_to_raw_rs(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(der[0], 0x30);
    let r_len = usize::from(der[3]);
    let r_start = 4;
    let r_raw = &der[r_start..r_start + r_len];
    let s_len_idx = r_start + r_len + 1;
    let s_len = usize::from(der[s_len_idx]);
    let s_raw = &der[s_len_idx + 1..s_len_idx + 1 + s_len];
    let trim = |v: &[u8]| {
        let s = v.strip_prefix(&[0]).unwrap_or(v);
        assert!(s.len() <= 32);
        s.to_vec()
    };
    (trim(r_raw), trim(s_raw))
}

fn build_mock_ak_public_area(spki_der: &[u8]) -> Vec<u8> {
    let mut pub_area = Vec::new();
    pub_area.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_area.extend_from_slice(&0x0005_0072u32.to_be_bytes());
    pub_area.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    pub_area.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    let x = &spki_der[27..59];
    let y = &spki_der[59..91];
    pub_area.extend_from_slice(&32u16.to_be_bytes());
    pub_area.extend_from_slice(x);
    pub_area.extend_from_slice(&32u16.to_be_bytes());
    pub_area.extend_from_slice(y);
    pub_area
}

struct QuoteWireTransport {
    ak: Arc<MockAk>,
    pcrs: BTreeMap<u8, [u8; 32]>,
    pcr_read_calls: usize,
    create_ak_calls: usize,
    next_handle: u32,
    flushed: Vec<u32>,
}

impl TpmTransport for QuoteWireTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let cc = read_u32_be(cmd, 6, "cc")?;
        match cc {
            TPM_CC_PCR_READ => {
                self.pcr_read_calls = self.pcr_read_calls.saturating_add(1);
                let bitmap = read_slice(cmd, 17, 3, "bitmap")?;
                let mut indices = Vec::new();
                for i in 0..=MAX_PCR_INDEX {
                    if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                        indices.push(i);
                    }
                }
                assert!(indices.len() <= MAX_PCR_READ_CHUNK);
                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&1u32.to_be_bytes()); // pcrUpdateCounter
                push_pcr_selection_list(&mut resp, &indices)?;
                resp.extend_from_slice(&(u32::try_from(indices.len()).unwrap()).to_be_bytes());
                for i in indices {
                    let d = self.pcrs.get(&i).unwrap();
                    resp.extend_from_slice(&32u16.to_be_bytes());
                    resp.extend_from_slice(d);
                }
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
            TPM_CC_CREATE_PRIMARY => {
                self.next_handle = self.next_handle.saturating_add(1);
                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&self.next_handle.to_be_bytes());
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
            TPM_CC_CREATE => {
                self.create_ak_calls = self.create_ak_calls.saturating_add(1);
                let pub_area = build_mock_ak_public_area(&self.ak.spki_der);
                let priv_area = b"opaque-tpm-ak-priv".to_vec();
                let mut params = Vec::new();
                params.extend_from_slice(&(u16::try_from(priv_area.len()).unwrap()).to_be_bytes());
                params.extend_from_slice(&priv_area);
                params.extend_from_slice(&(u16::try_from(pub_area.len()).unwrap()).to_be_bytes());
                params.extend_from_slice(&pub_area);
                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&(u32::try_from(params.len()).unwrap()).to_be_bytes());
                resp.extend_from_slice(&params);
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
            TPM_CC_LOAD => {
                self.next_handle = self.next_handle.saturating_add(1);
                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&self.next_handle.to_be_bytes());
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
            TPM_CC_QUOTE => {
                // Header(10) + akHandle(4) + authSize(4) + auth(9) = 27
                let qualifying_len = usize::from(read_u16_be(cmd, 27, "qualifyingData.size")?);
                let qualifying_data = read_slice(cmd, 29, qualifying_len, "qualifyingData")?;
                let sel_off = 29 + qualifying_len + 2 + 4 + 2 + 1;
                let bitmap = read_slice(cmd, sel_off, 3, "bitmap")?;
                let mut indices = Vec::new();
                for i in 0..=MAX_PCR_INDEX {
                    if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                        indices.push(i);
                    }
                }
                let mut ctx = digest::Context::new(&digest::SHA256);
                for i in &indices {
                    ctx.update(self.pcrs.get(i).unwrap());
                }
                let pcr_digest: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                let attest = build_tpms_attest_quote(qualifying_data, &indices, &pcr_digest)?;
                let der_sig = self
                    .ak
                    .key_pair
                    .sign(&SystemRandom::new(), &attest)
                    .unwrap();
                let (r, s) = asn1_der_to_raw_rs(der_sig.as_ref());

                let mut params = Vec::new();
                params.extend_from_slice(&(u16::try_from(attest.len()).unwrap()).to_be_bytes());
                params.extend_from_slice(&attest);
                params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
                params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                params.extend_from_slice(&(u16::try_from(r.len()).unwrap()).to_be_bytes());
                params.extend_from_slice(&r);
                params.extend_from_slice(&(u16::try_from(s.len()).unwrap()).to_be_bytes());
                params.extend_from_slice(&s);

                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&(u32::try_from(params.len()).unwrap()).to_be_bytes());
                resp.extend_from_slice(&params);
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
            TPM_CC_FLUSH_CONTEXT => {
                let handle = read_u32_be(cmd, 10, "flush handle")?;
                self.flushed.push(handle);
                Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
            }
            other => Err(TpmError::MalformedResponse(format!(
                "unexpected cc 0x{other:08x}"
            ))),
        }
    }
}

#[test]
fn quote_wire_protocol_chunks_gt_8_pcrs_persists_ak_and_verifies_strictly() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ak_path = dir.path().join("aron/ak.blob");
    let dev = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&ak_path);
    let mut wire = QuoteWireTransport {
        ak: generate_mock_ak().unwrap(),
        pcrs: derive_mock_pcrs(0x73),
        pcr_read_calls: 0,
        create_ak_calls: 0,
        next_handle: 0x8000_0000,
        flushed: Vec::new(),
    };

    // 10 selected PCRs MUST chunk across two TPM2_PCR_Read calls (<= 8 per call).
    let mask_10: u32 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 11)
        | (1 << 12);
    let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
        .unwrap()
        .expose();

    let quote1 = dev
        .generate_quote_with_transport(&mut wire, &nonce, mask_10)
        .unwrap();
    assert_eq!(wire.pcr_read_calls, 2);
    assert_eq!(wire.create_ak_calls, 1);
    assert_eq!(wire.flushed.len(), 2);
    assert_eq!(
        fs::metadata(&ak_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let verified =
        verify_attestation_quote(&quote1, &nonce, mask_10, Some(&quote1.pcr_values)).unwrap();
    assert_eq!(verified.ak_key_id, quote1.ak_key_id);
    assert_eq!(verified.pcr_mask, mask_10);

    // Second quote reloads persisted AK without calling TPM2_Create again.
    let quote2 = dev
        .generate_quote_with_transport(&mut wire, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
        .unwrap();
    assert_eq!(wire.create_ak_calls, 1);
    assert_eq!(quote2.ak_key_id, quote1.ak_key_id);

    // Replay nonce mismatch.
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 0xFF;
    assert!(matches!(
        verify_attestation_quote(&quote1, &wrong_nonce, mask_10, None),
        Err(QuoteVerifyError::NonceMismatch)
    ));

    // Tampered signature rejected.
    let mut bad_sig_quote = quote1.clone();
    let last = bad_sig_quote.signature.len() - 1;
    bad_sig_quote.signature[last] ^= 0x01;
    assert!(matches!(
        verify_attestation_quote(&bad_sig_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::InvalidSignature)
    ));

    // Tampered PCR value rejected.
    let mut bad_pcr_quote = quote1.clone();
    bad_pcr_quote.pcr_values.get_mut(&7).unwrap()[0] ^= 0xFF;
    assert!(matches!(
        verify_attestation_quote(&bad_pcr_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::PcrMismatch(_))
    ));

    // Bad ak_key_id rejected.
    let mut bad_ak_quote = quote1.clone();
    bad_ak_quote.ak_key_id = "f".repeat(64);
    assert!(matches!(
        verify_attestation_quote(&bad_ak_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::InvalidAttestationKey(_))
    ));

    // Bad magic inside signed attest rejected.
    let mut bad_magic_quote = quote1.clone();
    bad_magic_quote.tpms_attest[0] ^= 0xFF;
    let bad_magic_sig = wire
        .ak
        .key_pair
        .sign(&SystemRandom::new(), &bad_magic_quote.tpms_attest)
        .unwrap();
    bad_magic_quote.signature = bad_magic_sig.as_ref().to_vec();
    assert!(matches!(
        verify_attestation_quote(&bad_magic_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::MalformedAttest(_))
    ));

    // Expected PCR mismatch rejected.
    let mut pinned = quote1.pcr_values.clone();
    pinned.get_mut(&11).unwrap()[0] ^= 0xAA;
    assert!(matches!(
        verify_attestation_quote(&quote1, &nonce, mask_10, Some(&pinned)),
        Err(QuoteVerifyError::PcrMismatch(_))
    ));

    // Bounds rejections.
    assert!(verify_attestation_quote(&quote1, b"short", mask_10, None).is_err());
    assert!(verify_attestation_quote(&quote1, &nonce, 1 << 24, None).is_err());

    // MockTpmDevice healthy & failing quote behavior.
    let mock = MockTpmDevice::healthy();
    let mq = mock
        .generate_quote(&nonce, DEFAULT_ATTESTATION_PCR_MASK)
        .unwrap();
    assert!(verify_attestation_quote(&mq, &nonce, DEFAULT_ATTESTATION_PCR_MASK, None).is_ok());
    assert!(
        MockTpmDevice::failing("no tpm")
            .generate_quote(&nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .is_err()
    );

    // Hardened verify_attestation_quote_with_pins & M6 negative cases.
    let qs_len = usize::from(read_u16_be(&quote1.tpms_attest, 6, "qs_len").unwrap());
    let valid_qs = quote1.tpms_attest[8..8 + qs_len].to_vec();
    let ak_id_ref = quote1.ak_key_id.as_str();
    assert!(
        verify_attestation_quote_with_pins(
            &quote1,
            &nonce,
            mask_10,
            None,
            Some(&[ak_id_ref]),
            Some(&valid_qs),
        )
        .is_ok()
    );
    // Empty or untrusted AK pin list rejected.
    assert!(matches!(
        verify_attestation_quote_with_pins(&quote1, &nonce, mask_10, None, Some(&[]), None),
        Err(QuoteVerifyError::InvalidAttestationKey(_))
    ));
    assert!(matches!(
        verify_attestation_quote_with_pins(
            &quote1,
            &nonce,
            mask_10,
            None,
            Some(&["deadbeef"]),
            None,
        ),
        Err(QuoteVerifyError::InvalidAttestationKey(_))
    ));
    assert!(matches!(
        verify_attestation_quote_with_pins(
            &quote1,
            &nonce,
            mask_10,
            None,
            None,
            Some(&[0x00, 0x0B, 0xAA, 0xBB]),
        ),
        Err(QuoteVerifyError::InvalidAttestationKey(_))
    ));
    // Mismatched quote.pcr_mask field rejected.
    let mut wrong_mask_quote = quote1.clone();
    wrong_mask_quote.pcr_mask = DEFAULT_ATTESTATION_PCR_MASK;
    assert!(matches!(
        verify_attestation_quote(&wrong_mask_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::PcrMaskMismatch { .. })
    ));
    // Trailing bytes appended to signed tpms_attest rejected.
    let mut trailing_quote = quote1.clone();
    trailing_quote.tpms_attest.push(0x42);
    trailing_quote.signature = wire
        .ak
        .key_pair
        .sign(&SystemRandom::new(), &trailing_quote.tpms_attest)
        .unwrap()
        .as_ref()
        .to_vec();
    assert!(matches!(
        verify_attestation_quote(&trailing_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::MalformedAttest(_))
    ));
    // TPMS_CLOCK_INFO.safe == 0 rejected.
    let mut unsafe_clock_quote = quote1.clone();
    let extra_len_off = 8 + qs_len;
    let extra_len =
        usize::from(read_u16_be(&unsafe_clock_quote.tpms_attest, extra_len_off, "el").unwrap());
    let safe_off = extra_len_off + 2 + extra_len + 16;
    unsafe_clock_quote.tpms_attest[safe_off] = 0;
    unsafe_clock_quote.signature = wire
        .ak
        .key_pair
        .sign(&SystemRandom::new(), &unsafe_clock_quote.tpms_attest)
        .unwrap()
        .as_ref()
        .to_vec();
    assert!(matches!(
        verify_attestation_quote(&unsafe_clock_quote, &nonce, mask_10, None),
        Err(QuoteVerifyError::MalformedAttest(_))
    ));
    // Empty qualifiedSigner rejected.
    let mut empty_qs = quote1.clone();
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(&empty_qs.tpms_attest[..6]);
    rebuilt.extend_from_slice(&0u16.to_be_bytes());
    rebuilt.extend_from_slice(&empty_qs.tpms_attest[8 + qs_len..]);
    empty_qs.tpms_attest = rebuilt;
    empty_qs.signature = wire
        .ak
        .key_pair
        .sign(&SystemRandom::new(), &empty_qs.tpms_attest)
        .unwrap()
        .as_ref()
        .to_vec();
    assert!(matches!(
        verify_attestation_quote(&empty_qs, &nonce, mask_10, None),
        Err(QuoteVerifyError::MalformedAttest(_))
    ));
}

#[test]
fn ak_blob_hardening_pcr_counter_race_and_concurrent_ak_creation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    // load_ak_blob rejects symlink, directory, overly permissive mode, and >16 KiB blob.
    let good_path = dir.path().join("ak.blob");
    save_ak_blob_atomic(&good_path, b"pub", b"priv").unwrap();
    assert!(load_ak_blob(dir.path()).is_err());

    let sym_path = dir.path().join("ak.sym");
    std::os::unix::fs::symlink(&good_path, &sym_path).unwrap();
    assert!(load_ak_blob(&sym_path).is_err());

    let world_path = dir.path().join("ak-world.blob");
    save_ak_blob_atomic(&world_path, b"pub", b"priv").unwrap();
    fs::set_permissions(&world_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_ak_blob(&world_path).is_err());

    let big_path = dir.path().join("ak-big.blob");
    fs::write(&big_path, vec![0u8; MAX_AK_BLOB_BYTES + 1]).unwrap();
    fs::set_permissions(&big_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_ak_blob(&big_path).is_err());

    // read_pcrs_chunked rejects changing pcrUpdateCounter across chunks.
    struct FlipCounterTransport {
        pcrs: BTreeMap<u8, [u8; 32]>,
        counter: u32,
    }
    impl TpmTransport for FlipCounterTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
            self.counter = self.counter.saturating_add(1);
            let bitmap = read_slice(cmd, 17, 3, "bitmap")?;
            let mut indices = Vec::new();
            for i in 0..=MAX_PCR_INDEX {
                if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                    indices.push(i);
                }
            }
            let mut resp = Vec::new();
            resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
            resp.extend_from_slice(&0u32.to_be_bytes());
            resp.extend_from_slice(&0u32.to_be_bytes());
            resp.extend_from_slice(&self.counter.to_be_bytes());
            push_pcr_selection_list(&mut resp, &indices)?;
            resp.extend_from_slice(&(u32::try_from(indices.len()).unwrap()).to_be_bytes());
            for i in indices {
                resp.extend_from_slice(&32u16.to_be_bytes());
                resp.extend_from_slice(self.pcrs.get(&i).unwrap());
            }
            write_cmd_len(&mut resp)?;
            Ok(Zeroizing::new(resp))
        }
    }
    let pcrs = derive_mock_pcrs(0x21);
    let mut flipper = FlipCounterTransport {
        pcrs: pcrs.clone(),
        counter: 0,
    };
    let ten_pcrs = [0, 1, 2, 3, 4, 5, 6, 7, 11, 12];
    assert!(matches!(
        read_pcrs_chunked(&mut flipper, &ten_pcrs),
        Err(TpmError::MalformedResponse(_))
    ));

    // generate_quote_with_transport fails closed if post-quote PCR read mismatches pcrDigest.
    struct DriftingPcrQuoteTransport {
        ak: Arc<MockAk>,
        pcrs: BTreeMap<u8, [u8; 32]>,
        next_handle: u32,
    }
    impl TpmTransport for DriftingPcrQuoteTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
            let cc = read_u32_be(cmd, 6, "cc")?;
            match cc {
                TPM_CC_CREATE_PRIMARY | TPM_CC_LOAD => {
                    self.next_handle += 1;
                    let mut r = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0];
                    r.extend_from_slice(&self.next_handle.to_be_bytes());
                    Ok(Zeroizing::new(r))
                }
                TPM_CC_CREATE => {
                    let pub_area = build_mock_ak_public_area(&self.ak.spki_der);
                    let priv_area = b"p".to_vec();
                    let mut params = Vec::new();
                    params.extend_from_slice(&(priv_area.len() as u16).to_be_bytes());
                    params.extend_from_slice(&priv_area);
                    params.extend_from_slice(&(pub_area.len() as u16).to_be_bytes());
                    params.extend_from_slice(&pub_area);
                    let mut r = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    r.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    r.extend_from_slice(&params);
                    write_cmd_len(&mut r)?;
                    Ok(Zeroizing::new(r))
                }
                TPM_CC_QUOTE => {
                    let qlen = usize::from(read_u16_be(cmd, 27, "ql")?);
                    let qd = read_slice(cmd, 29, qlen, "qd")?;
                    let attest = build_tpms_attest_quote(qd, &[7, 11, 12], &[0xAAu8; 32])?;
                    let sig = self
                        .ak
                        .key_pair
                        .sign(&SystemRandom::new(), &attest)
                        .unwrap();
                    let (r_bytes, s_bytes) = asn1_der_to_raw_rs(sig.as_ref());
                    let mut params = Vec::new();
                    params.extend_from_slice(&(attest.len() as u16).to_be_bytes());
                    params.extend_from_slice(&attest);
                    params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
                    params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    params.extend_from_slice(&(r_bytes.len() as u16).to_be_bytes());
                    params.extend_from_slice(&r_bytes);
                    params.extend_from_slice(&(s_bytes.len() as u16).to_be_bytes());
                    params.extend_from_slice(&s_bytes);
                    let mut r = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    r.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    r.extend_from_slice(&params);
                    write_cmd_len(&mut r)?;
                    Ok(Zeroizing::new(r))
                }
                TPM_CC_PCR_READ => {
                    let mut r = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                    r.extend_from_slice(&1u32.to_be_bytes());
                    push_pcr_selection_list(&mut r, &[7, 11, 12])?;
                    r.extend_from_slice(&3u32.to_be_bytes());
                    for i in [7u8, 11, 12] {
                        r.extend_from_slice(&32u16.to_be_bytes());
                        r.extend_from_slice(self.pcrs.get(&i).unwrap());
                    }
                    write_cmd_len(&mut r)?;
                    Ok(Zeroizing::new(r))
                }
                TPM_CC_FLUSH_CONTEXT => {
                    Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
                }
                other => Err(TpmError::MalformedResponse(format!("cc 0x{other:08x}"))),
            }
        }
    }
    let dev = LinuxTpmrmDevice::new("/dev/tpmrm0");
    let mut drifter = DriftingPcrQuoteTransport {
        ak: generate_mock_ak().unwrap(),
        pcrs: pcrs.clone(),
        next_handle: 0x8000_0000,
    };
    let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
        .unwrap()
        .expose();
    assert!(matches!(
        dev.generate_quote_with_transport(&mut drifter, &nonce, DEFAULT_ATTESTATION_PCR_MASK),
        Err(TpmError::MalformedResponse(_))
    ));

    // Concurrent quote generation sharing cloned LinuxTpmrmDevice serializes AK creation.
    let conc_ak = dir.path().join("conc/ak.blob");
    let dev1 = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&conc_ak);
    let dev2 = dev1.clone();
    let shared_ak = generate_mock_ak().unwrap();
    let shared_creates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sc1 = Arc::clone(&shared_creates);
    let sc2 = Arc::clone(&shared_creates);
    let ak1 = Arc::clone(&shared_ak);
    let ak2 = Arc::clone(&shared_ak);
    let pcrs1 = pcrs.clone();
    let pcrs2 = pcrs;

    let t1 = std::thread::spawn(move || {
        let mut w = QuoteWireTransport {
            ak: ak1,
            pcrs: pcrs1,
            pcr_read_calls: 0,
            create_ak_calls: 0,
            next_handle: 0x8000_0000,
            flushed: Vec::new(),
        };
        let q = dev1
            .generate_quote_with_transport(&mut w, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .unwrap();
        sc1.fetch_add(w.create_ak_calls, std::sync::atomic::Ordering::SeqCst);
        q.ak_key_id
    });
    let t2 = std::thread::spawn(move || {
        let mut w = QuoteWireTransport {
            ak: ak2,
            pcrs: pcrs2,
            pcr_read_calls: 0,
            create_ak_calls: 0,
            next_handle: 0x8000_1000,
            flushed: Vec::new(),
        };
        let q = dev2
            .generate_quote_with_transport(&mut w, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .unwrap();
        sc2.fetch_add(w.create_ak_calls, std::sync::atomic::Ordering::SeqCst);
        q.ak_key_id
    });
    let id1 = t1.join().unwrap();
    let id2 = t2.join().unwrap();
    assert_eq!(id1, id2);
    assert_eq!(
        shared_creates.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "ak_lock must serialize first-boot AK creation so only 1 thread calls TPM2_Create"
    );
}

#[test]
fn live_swtpm_salted_encrypted_create_unseal_and_quote_interop() {
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    if !Path::new("/usr/bin/swtpm").exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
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

    let mut ctrl = UnixStream::connect(&ctrl_sock).unwrap();
    ctrl.write_all(&1u32.to_be_bytes()).unwrap(); // CMD_INIT
    ctrl.write_all(&0u32.to_be_bytes()).unwrap();
    let mut init_ack = [0u8; 4];
    ctrl.read_exact(&mut init_ack).unwrap();

    struct CapturingSwtpmTransport {
        stream: UnixStream,
        last_create_cmd: Vec<u8>,
    }
    impl TpmTransport for CapturingSwtpmTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
            if cmd.len() >= 10 && read_u32_be(cmd, 6, "cc").ok() == Some(TPM_CC_CREATE) {
                self.last_create_cmd = cmd.to_vec();
            }
            let mut frame = Vec::with_capacity(9 + cmd.len());
            frame.extend_from_slice(&8u32.to_be_bytes()); // TPM_SEND_COMMAND
            frame.push(0); // locality 0
            frame.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
            frame.extend_from_slice(cmd);
            self.stream.write_all(&frame).unwrap();
            self.stream.flush().unwrap();
            let mut len_buf = [0u8; 4];
            self.stream.read_exact(&mut len_buf).unwrap();
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            let mut resp = Zeroizing::new(vec![0u8; resp_len]);
            self.stream.read_exact(resp.as_mut_slice()).unwrap();
            let mut ack = [0u8; 4];
            self.stream.read_exact(&mut ack).unwrap();
            Ok(resp)
        }
    }

    let data = UnixStream::connect(&data_sock).unwrap();
    let mut wire = CapturingSwtpmTransport {
        stream: data,
        last_create_cmd: Vec::new(),
    };
    let startup = [
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00,
    ];
    let startup_resp = wire.transact(&startup).unwrap();
    let rc = read_u32_be(&startup_resp, 6, "startup_rc").unwrap();
    assert!(
        rc == 0 || rc == 0x0000_0100,
        "unexpected startup rc 0x{rc:08x}"
    );

    let secret = *b"swtpm-encrypted-factotum-kek-32b";

    // 1. PCR-bound IBTPMv2 seal/unseal over ECDH-salted TPMA_SESSION_DECRYPT/ENCRYPT.
    let dev_v2 = LinuxTpmrmDevice::new("/dev/tpmrm0");
    let sealed_v2 = dev_v2
        .seal_secret_with_transport(&mut wire, &secret)
        .unwrap();
    assert_eq!(&sealed_v2[..8], SEALED_BLOB_V2_MAGIC);
    assert!(
        !wire
            .last_create_cmd
            .windows(secret.len())
            .any(|w| w == secret.as_slice()),
        "plaintext KEK leaked on swtpm TPM2_Create wire!"
    );
    let recovered_v2 = dev_v2
        .unseal_secret_with_transport(&mut wire, &sealed_v2)
        .unwrap();
    assert_eq!(recovered_v2.as_slice(), secret.as_slice());

    // 2. Empty-PCR IBTPMv1 seal/unseal over ECDH-salted TPMA_SESSION_DECRYPT/ENCRYPT.
    let dev_v1 = LinuxTpmrmDevice::new("/dev/tpmrm0").with_pcr_indices(Vec::new());
    let sealed_v1 = dev_v1
        .seal_secret_with_transport(&mut wire, &secret)
        .unwrap();
    assert_eq!(&sealed_v1[..8], SEALED_BLOB_MAGIC);
    assert!(
        !wire
            .last_create_cmd
            .windows(secret.len())
            .any(|w| w == secret.as_slice()),
        "plaintext KEK leaked on swtpm v1 TPM2_Create wire!"
    );
    let recovered_v1 = dev_v1
        .unseal_secret_with_transport(&mut wire, &sealed_v1)
        .unwrap();
    assert_eq!(recovered_v1.as_slice(), secret.as_slice());

    // 3. Live swtpm quote generation and strict verification.
    let ak_path = dir.path().join("aron/ak.blob");
    let dev_q = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&ak_path);
    let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
        .unwrap()
        .expose();
    let quote = dev_q
        .generate_quote_with_transport(&mut wire, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
        .unwrap();
    let qs_len = usize::from(read_u16_be(&quote.tpms_attest, 6, "qs_len").unwrap());
    let qs = &quote.tpms_attest[8..8 + qs_len];
    let verified = verify_attestation_quote_with_pins(
        &quote,
        &nonce,
        DEFAULT_ATTESTATION_PCR_MASK,
        Some(&quote.pcr_values),
        Some(&[quote.ak_key_id.as_str()]),
        Some(qs),
    )
    .unwrap();
    assert_eq!(verified.ak_key_id, quote.ak_key_id);

    // 4. IBTPMv3 PolicyAuthorize: seal on Slot A PCR 11, unseal on Slot B, reject tampered PCR 7.
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
    let ext_a = [0x11u8; 32];
    let ext_b = [0x22u8; 32];
    let pcr11_a: [u8; 32] = {
        let mut c = digest::Context::new(&digest::SHA256);
        c.update(&[0u8; 32]);
        c.update(&ext_a);
        c.finish().as_ref().try_into().unwrap()
    };
    let pcr11_b: [u8; 32] = {
        let mut c = digest::Context::new(&digest::SHA256);
        c.update(&pcr11_a);
        c.update(&ext_b);
        c.finish().as_ref().try_into().unwrap()
    };
    let (entry_a, px, py) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-a",
        &[11],
        &[(11, pcr11_a)],
        tpm2::DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let (entry_b, _, _) = tpm2::sign_pcr_policy_entry_ecdsa_p256(
        pkcs8.as_ref(),
        "slot-b",
        &[11],
        &[(11, pcr11_b)],
        tpm2::DEFAULT_PCR_POLICY_REF,
    )
    .unwrap();
    let hex32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let bundle = tpm2::PcrPolicyBundle {
        version: 1,
        key_id: "arond-pcr-1".to_owned(),
        pub_x_hex: hex32(&px),
        pub_y_hex: hex32(&py),
        entries: vec![entry_a, entry_b],
    };
    let pol_path = dir.path().join("pcr-policy.json");
    fs::write(&pol_path, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let dev_v3 = LinuxTpmrmDevice::new("/dev/tpmrm0").with_pcr_policy_path(&pol_path);
    // Current PCR 11 is zero (unauthorized) -> sealing must fail closed.
    assert!(
        dev_v3
            .seal_secret_with_transport(&mut wire, &secret)
            .is_err()
    );
    // Extend PCR 11 to Slot A -> seal IBTPMv3 OK.
    parse_tpm_header(
        &wire
            .transact(&tpm2::build_pcr_extend_sha256_cmd(11, &ext_a).unwrap())
            .unwrap(),
        TPM_ST_SESSIONS,
    )
    .unwrap();
    let sealed_v3 = dev_v3
        .seal_secret_with_transport(&mut wire, &secret)
        .unwrap();
    assert!(tpm2::is_sealed_blob_v3(&sealed_v3));
    // Extend PCR 11 further to Slot B -> same IBTPMv3 blob still unseals!
    parse_tpm_header(
        &wire
            .transact(&tpm2::build_pcr_extend_sha256_cmd(11, &ext_b).unwrap())
            .unwrap(),
        TPM_ST_SESSIONS,
    )
    .unwrap();
    let rec_v3 = dev_v3
        .unseal_secret_with_transport(&mut wire, &sealed_v3)
        .unwrap();
    assert_eq!(rec_v3.as_slice(), secret.as_slice());
    // Tampering PCR 7 must reject unseal.
    parse_tpm_header(
        &wire
            .transact(&tpm2::build_pcr_extend_sha256_cmd(7, &[0x99u8; 32]).unwrap())
            .unwrap(),
        TPM_ST_SESSIONS,
    )
    .unwrap();
    assert!(
        dev_v3
            .unseal_secret_with_transport(&mut wire, &sealed_v3)
            .is_err()
    );
}

#[test]
fn validates_pcr_selection_out_ak_blob_symlink_and_reloaded_ak_attributes() {
    // Valid single-PCR SHA-256 TPM2_PCR_Read response for PCR 7.
    let mut valid_read = Vec::new();
    valid_read.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    valid_read.extend_from_slice(&0u32.to_be_bytes());
    valid_read.extend_from_slice(&0u32.to_be_bytes()); // RC = 0
    valid_read.extend_from_slice(&1u32.to_be_bytes()); // pcrUpdateCounter
    valid_read.extend_from_slice(&1u32.to_be_bytes()); // sel_count = 1
    valid_read.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    valid_read.push(3);
    valid_read.extend_from_slice(&encode_pcr_selection(&[7]).unwrap());
    valid_read.extend_from_slice(&1u32.to_be_bytes()); // digest count = 1
    valid_read.extend_from_slice(&32u16.to_be_bytes());
    valid_read.extend_from_slice(&[0x11u8; 32]);
    let total_len = u32::try_from(valid_read.len()).unwrap();
    valid_read[2..6].copy_from_slice(&total_len.to_be_bytes());

    assert!(parse_pcr_read_digest_for_indices(&valid_read, &[7]).is_ok());
    assert!(parse_pcr_read_digest_for_indices(&valid_read, &[8]).is_err());
    assert!(parse_pcr_read_values_with_counter(&valid_read, &[7]).is_ok());
    assert!(parse_pcr_read_values_with_counter(&valid_read, &[8]).is_err());

    // Wrong hash algorithm (SHA-1) rejected.
    let mut bad_hash = valid_read.clone();
    bad_hash[18..20].copy_from_slice(&0x0004u16.to_be_bytes());
    assert!(parse_pcr_read_digest_for_indices(&bad_hash, &[7]).is_err());
    assert!(parse_pcr_read_values_with_counter(&bad_hash, &[7]).is_err());

    // Trailing byte rejected.
    let mut trailing = valid_read.clone();
    trailing.push(0xAA);
    let t_len = u32::try_from(trailing.len()).unwrap();
    trailing[2..6].copy_from_slice(&t_len.to_be_bytes());
    assert!(parse_pcr_read_digest_for_indices(&trailing, &[7]).is_err());
    assert!(parse_pcr_read_values_with_counter(&trailing, &[7]).is_err());

    // Non-32-byte digest rejected in ibitus-tpm2-wire.
    let mut bad_dlen = valid_read.clone();
    bad_dlen[28..30].copy_from_slice(&20u16.to_be_bytes());
    bad_dlen.truncate(valid_read.len() - 12);
    let b_len = u32::try_from(bad_dlen.len()).unwrap();
    bad_dlen[2..6].copy_from_slice(&b_len.to_be_bytes());
    assert!(parse_pcr_read_digest(&bad_dlen, 1).is_err());

    // save_ak_blob_atomic refuses symlink parent and symlink target.
    let dir = tempfile::tempdir().unwrap();
    let real_dir = dir.path().join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let sym_dir = dir.path().join("symdir");
    std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
    assert!(save_ak_blob_atomic(&sym_dir.join("ak.blob"), &[0u8; 32], &[1u8; 16]).is_err());
    let sym_target = real_dir.join("ak.blob");
    std::os::unix::fs::symlink(dir.path().join("victim"), &sym_target).unwrap();
    assert!(save_ak_blob_atomic(&sym_target, &[0u8; 32], &[1u8; 16]).is_err());

    // Reloading an AK blob with stripped RESTRICTED attribute fails closed in read_ak_blob_fd.
    let weak_ak = dir.path().join("weak-ak.blob");
    let mut weak_pub = Vec::new();
    weak_pub.extend_from_slice(&0x0023u16.to_be_bytes()); // TPM_ALG_ECC
    weak_pub.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    weak_pub.extend_from_slice(&TPM_OBJ_ATTR_SIGN_ENCRYPT.to_be_bytes()); // missing RESTRICTED/FIXED_TPM
    weak_pub.extend_from_slice(&[0u8; 16]);
    save_ak_blob_atomic(&weak_ak, &weak_pub, &[0x22u8; 16]).unwrap();
    assert!(load_ak_blob(&weak_ak).is_err());
}
