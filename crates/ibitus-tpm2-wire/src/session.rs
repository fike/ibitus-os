// SPDX-License-Identifier: Apache-2.0
//! TPM 2.0 salted ECDH P-256 session cryptography (`KDFe`, `KDFa`, `cpHash`, and HMAC-SHA256).

use aws_lc_rs::agreement;
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use zeroize::Zeroizing;

use crate::{TPM_CC_CREATE, TPM_CC_UNSEAL, TpmWireError, read_slice};

/// Output of [`derive_ecc_session_salt`]: `(ephemeral_x, ephemeral_y, zeroizing_salt)`.
pub type EccSessionSalt = ([u8; 32], [u8; 32], Zeroizing<[u8; 32]>);

/// Derives an ephemeral NIST P-256 ECDH session salt bound to the SRK public point using
/// TPM 2.0 Part 1 §11.4.10.3 `KDFe(SHA-256, Z, "SECRET\0", eph_x, srk_x, 256)`.
pub fn derive_ecc_session_salt(
    rng: &SystemRandom,
    srk_pub_x: &[u8; 32],
    srk_pub_y: &[u8; 32],
) -> Result<EccSessionSalt, TpmWireError> {
    let eph_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng)
        .map_err(|_| TpmWireError::MalformedResponse("ECDH P-256 keygen failed".to_owned()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| TpmWireError::MalformedResponse("ECDH P-256 pubkey failed".to_owned()))?;
    let eph_bytes = eph_pub.as_ref();
    if eph_bytes.len() != 65 || eph_bytes.first().copied() != Some(0x04) {
        return Err(TpmWireError::MalformedResponse(
            "unexpected ephemeral P-256 public key encoding".to_owned(),
        ));
    }
    let eph_x: [u8; 32] = read_slice(eph_bytes, 1, 32, "eph_x")?
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("eph_x slice".to_owned()))?;
    let eph_y: [u8; 32] = read_slice(eph_bytes, 33, 32, "eph_y")?
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("eph_y slice".to_owned()))?;

    let mut peer_point = Vec::with_capacity(65);
    peer_point.push(0x04);
    peer_point.extend_from_slice(srk_pub_x);
    peer_point.extend_from_slice(srk_pub_y);
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer_point);

    let salt = agreement::agree_ephemeral(
        eph_priv,
        &peer_pub,
        TpmWireError::MalformedResponse("ECDH agreement with SRK failed".to_owned()),
        |z_x| {
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(&1u32.to_be_bytes());
            ctx.update(z_x);
            ctx.update(b"SECRET\0");
            ctx.update(&eph_x);
            ctx.update(srk_pub_x);
            let d = ctx.finish();
            let arr: [u8; 32] = d
                .as_ref()
                .try_into()
                .map_err(|_| TpmWireError::MalformedResponse("KDFe digest length".to_owned()))?;
            Ok(Zeroizing::new(arr))
        },
    )?;
    Ok((eph_x, eph_y, salt))
}

/// Computes TPM 2.0 `KDFa(SHA-256, key, label_with_nul, context_u, context_v, 256)`.
pub fn kdfa_sha256(
    key: &[u8],
    label_with_nul: &[u8],
    context_u: &[u8],
    context_v: &[u8],
) -> Result<Zeroizing<[u8; 32]>, TpmWireError> {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(&1u32.to_be_bytes());
    ctx.update(label_with_nul);
    ctx.update(context_u);
    ctx.update(context_v);
    ctx.update(&256u32.to_be_bytes());
    let tag = ctx.sign();
    let arr: [u8; 32] = tag
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("KDFa digest length".to_owned()))?;
    Ok(Zeroizing::new(arr))
}

/// Computes `cpHash(SHA-256)` for `TPM2_Create` over the SRK name and encrypted parameter buffer.
pub fn compute_create_cp_hash(srk_name: &[u8], params: &[u8]) -> Result<[u8; 32], TpmWireError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&TPM_CC_CREATE.to_be_bytes());
    ctx.update(srk_name);
    ctx.update(params);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("create cpHash length".to_owned()))
}

/// Computes `cpHash(SHA-256)` for `TPM2_Unseal` targeting `item_name`.
pub fn compute_unseal_cp_hash(item_name: &[u8]) -> Result<[u8; 32], TpmWireError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
    ctx.update(item_name);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("cpHash digest length".to_owned()))
}

/// Computes the TPM 2.0 session HMAC-SHA256 over `(pHash, nonceNewer, nonceOlder, sessionAttrs)`.
pub fn compute_session_hmac(
    session_key: &[u8],
    p_hash: &[u8; 32],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    session_attrs: u8,
) -> Result<[u8; 32], TpmWireError> {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, session_key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(p_hash);
    ctx.update(nonce_newer);
    ctx.update(nonce_older);
    ctx.update(&[session_attrs]);
    ctx.sign()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("session HMAC length".to_owned()))
}
