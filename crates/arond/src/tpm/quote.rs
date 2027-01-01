// SPDX-License-Identifier: Apache-2.0
//! Attestation Key creation, atomic persistence, quote framing, and offline verification.

use super::*;

/// Converts a validated non-zero 24-bit TPM PCR selection mask into sorted ascending indices `0..=23`.
pub fn pcr_mask_to_indices(mask: u32) -> Result<Vec<u8>, TpmError> {
    validate_pcr_mask(mask).map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
    let mut indices = Vec::new();
    for idx in 0..=MAX_PCR_INDEX {
        if (mask & (1u32 << idx)) != 0 {
            indices.push(idx);
        }
    }
    Ok(indices)
}

/// Computes the lowercase hex SHA-256 fingerprint of an X.509 SPKI DER attestation key.
#[must_use]
pub fn compute_ak_key_id(ak_public_der: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, ak_public_der);
    let mut hex = String::with_capacity(64);
    for b in sum.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Encodes a `TPM2_Create` command producing a restricted ECC NIST P-256 ECDSA-SHA256 Attestation Key.
pub fn build_create_ak_cmd(srk_handle: u32) -> Result<Vec<u8>, TpmError> {
    let mut cmd = Vec::with_capacity(96);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);

    // inSensitive: empty userAuth + empty data
    cmd.extend_from_slice(&4u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());

    let obj_attrs = TPM_OBJ_ATTR_FIXED_TPM
        | TPM_OBJ_ATTR_FIXED_PARENT
        | TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN
        | TPM_OBJ_ATTR_USER_WITH_AUTH
        | TPM_OBJ_ATTR_RESTRICTED
        | TPM_OBJ_ATTR_SIGN_ENCRYPT;
    let mut public = Vec::with_capacity(32);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&obj_attrs.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    public.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes()); // scheme
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // scheme hashAlg
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.x
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.y

    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("AK public template overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Extracts the 91-byte X.509 `SubjectPublicKeyInfo` DER key from a `TPMT_PUBLIC` ECC P-256 blob.
pub fn extract_ecc_p256_spki_from_tpm2b_public(pub_blob: &[u8]) -> Result<Vec<u8>, TpmError> {
    let key_type = read_u16_be(pub_blob, 0, "TPMT_PUBLIC.type")?;
    if key_type != TPM_ALG_ECC {
        return Err(TpmError::MalformedResponse(format!(
            "expected TPM_ALG_ECC AK, got 0x{key_type:04x}"
        )));
    }
    let mut pos = 8usize; // type(2) + nameAlg(2) + objectAttributes(4)
    let policy_len = usize::from(read_u16_be(pub_blob, pos, "authPolicy.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(policy_len))
        .ok_or_else(|| TpmError::MalformedResponse("authPolicy offset overflow".to_owned()))?;

    let sym_alg = read_u16_be(pub_blob, pos, "symmetric.algorithm")?;
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("symmetric offset overflow".to_owned()))?;
    match sym_alg {
        TPM_ALG_NULL => {}
        TPM_ALG_AES => {
            pos = pos
                .checked_add(4)
                .ok_or_else(|| TpmError::MalformedResponse("AES params overflow".to_owned()))?;
        }
        other => {
            return Err(TpmError::MalformedResponse(format!(
                "unsupported AK symmetric alg 0x{other:04x}"
            )));
        }
    }

    let scheme = read_u16_be(pub_blob, pos, "scheme.scheme")?;
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("scheme offset overflow".to_owned()))?;
    match scheme {
        TPM_ALG_NULL => {}
        TPM_ALG_ECDSA => {
            pos = pos
                .checked_add(2)
                .ok_or_else(|| TpmError::MalformedResponse("ECDSA hash overflow".to_owned()))?;
        }
        other => {
            return Err(TpmError::MalformedResponse(format!(
                "unsupported AK ECC scheme 0x{other:04x}"
            )));
        }
    }

    let curve_id = read_u16_be(pub_blob, pos, "curveID")?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported AK curve 0x{curve_id:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("curveID offset overflow".to_owned()))?;

    let kdf = read_u16_be(pub_blob, pos, "kdf.scheme")?;
    if kdf != TPM_ALG_NULL {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported AK KDF scheme 0x{kdf:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("kdf offset overflow".to_owned()))?;

    let x_len = usize::from(read_u16_be(pub_blob, pos, "unique.x.size")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("unique.x offset overflow".to_owned()))?;
    let x_bytes = read_slice(pub_blob, pos, x_len, "unique.x")?;
    pos = pos
        .checked_add(x_len)
        .ok_or_else(|| TpmError::MalformedResponse("unique.x advance overflow".to_owned()))?;

    let y_len = usize::from(read_u16_be(pub_blob, pos, "unique.y.size")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("unique.y offset overflow".to_owned()))?;
    let y_bytes = read_slice(pub_blob, pos, y_len, "unique.y")?;

    if x_len > 32 || y_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECC P-256 coordinate exceeds 32 bytes".to_owned(),
        ));
    }

    let mut spki = Vec::with_capacity(91);
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.push(0x04);
    let mut x_pad = [0u8; 32];
    if let Some(dst) = x_pad.get_mut(32usize.saturating_sub(x_len)..) {
        dst.copy_from_slice(x_bytes);
    }
    let mut y_pad = [0u8; 32];
    if let Some(dst) = y_pad.get_mut(32usize.saturating_sub(y_len)..) {
        dst.copy_from_slice(y_bytes);
    }
    spki.extend_from_slice(&x_pad);
    spki.extend_from_slice(&y_pad);
    Ok(spki)
}

/// Encodes a `TPM2_Quote` command signed by `ak_handle` with `qualifyingData`.
pub fn build_quote_cmd(
    ak_handle: u32,
    qualifying_data: &[u8],
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let qd_len = u16::try_from(qualifying_data.len())
        .map_err(|_| TpmError::MalformedResponse("qualifyingData exceeds u16".to_owned()))?;
    let mut cmd = Vec::with_capacity(48usize.saturating_add(qualifying_data.len()));
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_QUOTE.to_be_bytes());
    cmd.extend_from_slice(&ak_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    cmd.extend_from_slice(&qd_len.to_be_bytes());
    cmd.extend_from_slice(qualifying_data);
    // Use the restricted AK's built-in ECDSA-SHA256 signing scheme.
    cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    push_pcr_selection_list(&mut cmd, pcr_indices)?;
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

pub(super) fn encode_asn1_unsigned_int(raw: &[u8]) -> Result<Vec<u8>, TpmError> {
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = raw
        .get(first_nz..)
        .ok_or_else(|| TpmError::MalformedResponse("ECDSA coordinate slice error".to_owned()))?;
    let mut body = Vec::with_capacity(trimmed.len().saturating_add(1));
    if trimmed.is_empty() {
        body.push(0);
    } else {
        if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
    }
    Ok(body)
}

pub(super) fn encode_ecdsa_rs_to_asn1_der(r: &[u8], s: &[u8]) -> Result<Vec<u8>, TpmError> {
    let r_int = encode_asn1_unsigned_int(r)?;
    let s_int = encode_asn1_unsigned_int(s)?;
    let r_len = u8::try_from(r_int.len())
        .map_err(|_| TpmError::MalformedResponse("ECDSA r INTEGER length overflow".to_owned()))?;
    let s_len = u8::try_from(s_int.len())
        .map_err(|_| TpmError::MalformedResponse("ECDSA s INTEGER length overflow".to_owned()))?;
    let seq_len = 2usize
        .saturating_add(r_int.len())
        .saturating_add(2)
        .saturating_add(s_int.len());
    let seq_len_u8 = u8::try_from(seq_len).map_err(|_| {
        TpmError::MalformedResponse("ECDSA DER SEQUENCE length overflow".to_owned())
    })?;

    let mut der = Vec::with_capacity(2usize.saturating_add(seq_len));
    der.push(0x30);
    der.push(seq_len_u8);
    der.push(0x02);
    der.push(r_len);
    der.extend_from_slice(&r_int);
    der.push(0x02);
    der.push(s_len);
    der.extend_from_slice(&s_int);
    Ok(der)
}

/// Parses `(tpms_attest, asn1_der_signature)` from a `TPM2_Quote` response.
pub fn parse_quote_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Quote parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("Quote parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 14, param_size, "Quote parameter slice")?;

    let quoted_len = usize::from(read_u16_be(params, 0, "quoted.size")?);
    let tpms_attest = read_slice(params, 2, quoted_len, "quoted.attestationData")?.to_vec();
    let mut pos = 2usize
        .checked_add(quoted_len)
        .ok_or_else(|| TpmError::MalformedResponse("Quote signature offset overflow".to_owned()))?;

    let sig_alg = read_u16_be(params, pos, "signature.sigAlg")?;
    if sig_alg != TPM_ALG_ECDSA {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported quote signature alg 0x{sig_alg:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.hash offset overflow".to_owned()))?;
    let hash_alg = read_u16_be(params, pos, "signature.hash")?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported quote hash alg 0x{hash_alg:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.r offset overflow".to_owned()))?;

    let r_len = usize::from(read_u16_be(params, pos, "signature.r.size")?);
    if r_len == 0 || r_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECDSA signature.r length outside 1..=32".to_owned(),
        ));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.r data overflow".to_owned()))?;
    let r = read_slice(params, pos, r_len, "signature.r")?;
    pos = pos
        .checked_add(r_len)
        .ok_or_else(|| TpmError::MalformedResponse("signature.s offset overflow".to_owned()))?;

    let s_len = usize::from(read_u16_be(params, pos, "signature.s.size")?);
    if s_len == 0 || s_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECDSA signature.s length outside 1..=32".to_owned(),
        ));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.s data overflow".to_owned()))?;
    let s = read_slice(params, pos, s_len, "signature.s")?;

    let der_sig = encode_ecdsa_rs_to_asn1_der(r, s)?;
    Ok((tpms_attest, der_sig))
}

pub(super) fn validate_ak_object_attributes(pub_blob: &[u8]) -> Result<(), TpmError> {
    let attrs = read_u32_be(pub_blob, 4, "AK objectAttributes")?;
    let required = TPM_OBJ_ATTR_RESTRICTED | TPM_OBJ_ATTR_FIXED_TPM | TPM_OBJ_ATTR_SIGN_ENCRYPT;
    if (attrs & required) != required {
        return Err(TpmError::MalformedResponse(format!(
            "AK objectAttributes 0x{attrs:08x} missing required bits (0x{required:08x})"
        )));
    }
    Ok(())
}

/// Parses individual SHA-256 PCR digests from a `TPM2_PCR_Read` response in ascending index order.
pub fn parse_pcr_read_values(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<BTreeMap<u32, Vec<u8>>, TpmError> {
    parse_pcr_read_values_with_counter(resp, expected_indices).map(|(_, values)| values)
}

pub(super) fn parse_pcr_read_values_with_counter(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<(u32, BTreeMap<u32, Vec<u8>>), TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let update_counter = read_u32_be(resp, 10, "pcrUpdateCounter")?;
    let mut pos = 14usize; // 10-byte header + 4-byte pcrUpdateCounter
    let expected_bitmap = encode_pcr_selection(expected_indices)?;
    let sel_count = usize::try_from(read_u32_be(resp, pos, "pcrSelectionOut.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrSelectionOut.count overflow".to_owned()))?;
    if sel_count != 1 {
        return Err(TpmError::MalformedResponse(format!(
            "pcrSelectionOut.count {sel_count} != 1"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrSelectionOut offset overflow".to_owned()))?;
    let hash_alg = read_u16_be(resp, pos, "pcrSelectionOut.hash")?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(TpmError::MalformedResponse(format!(
            "pcrSelectionOut.hash 0x{hash_alg:04x} != TPM_ALG_SHA256"
        )));
    }
    let sizeof_select = usize::from(
        *read_slice(
            resp,
            pos.checked_add(2).ok_or_else(|| {
                TpmError::MalformedResponse("selection offset overflow".to_owned())
            })?,
            1,
            "sizeofSelect",
        )?
        .first()
        .ok_or_else(|| TpmError::MalformedResponse("sizeofSelect missing".to_owned()))?,
    );
    if sizeof_select != 3 {
        return Err(TpmError::MalformedResponse(format!(
            "pcrSelectionOut.sizeofSelect {sizeof_select} != 3"
        )));
    }
    let select_bytes = read_slice(
        resp,
        pos.checked_add(3)
            .ok_or_else(|| TpmError::MalformedResponse("pcrSelect offset overflow".to_owned()))?,
        3,
        "pcrSelect",
    )?;
    if [select_bytes[0], select_bytes[1], select_bytes[2]] != expected_bitmap {
        return Err(TpmError::MalformedResponse(format!(
            "pcrSelectionOut bitmap {select_bytes:?} != expected {expected_bitmap:?}"
        )));
    }
    pos = pos
        .checked_add(6)
        .ok_or_else(|| TpmError::MalformedResponse("selection entry overflow".to_owned()))?;
    let digest_count = usize::try_from(read_u32_be(resp, pos, "pcrValues.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrValues.count overflow".to_owned()))?;
    if digest_count != expected_indices.len() {
        return Err(TpmError::MalformedResponse(format!(
            "PCR read returned {digest_count} digests, expected {}",
            expected_indices.len()
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrValues offset overflow".to_owned()))?;

    let mut out = BTreeMap::new();
    for &idx in expected_indices {
        let d_len = usize::from(read_u16_be(resp, pos, "pcrDigest.size")?);
        if d_len != 32 {
            return Err(TpmError::MalformedResponse(format!(
                "PCR {idx} digest length {d_len} != 32"
            )));
        }
        pos = pos
            .checked_add(2)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest size overflow".to_owned()))?;
        let d_bytes = read_slice(resp, pos, d_len, "pcrDigest.buffer")?;
        out.insert(u32::from(idx), d_bytes.to_vec());
        pos = pos
            .checked_add(d_len)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest advance overflow".to_owned()))?;
    }
    if pos != resp.len() {
        return Err(TpmError::MalformedResponse(format!(
            "TPM2_PCR_Read response has {} trailing byte(s)",
            resp.len().saturating_sub(pos)
        )));
    }
    Ok((update_counter, out))
}

pub(super) fn read_pcrs_chunked(
    transport: &mut dyn TpmTransport,
    indices: &[u8],
) -> Result<BTreeMap<u32, Vec<u8>>, TpmError> {
    for _attempt in 0..3 {
        let mut out = BTreeMap::new();
        let mut expected_counter: Option<u32> = None;
        let mut counter_changed = false;
        for chunk in indices.chunks(MAX_PCR_READ_CHUNK) {
            let cmd = build_pcr_read_cmd(chunk)?;
            let resp = transport.transact(&cmd)?;
            let (counter, values) = parse_pcr_read_values_with_counter(&resp, chunk)?;
            if let Some(prev) = expected_counter {
                if counter != prev {
                    counter_changed = true;
                    break;
                }
            } else {
                expected_counter = Some(counter);
            }
            out.extend(values);
        }
        if !counter_changed {
            return Ok(out);
        }
    }
    Err(TpmError::MalformedResponse(
        "TPM PCR update counter changed mid-read".to_owned(),
    ))
}

pub(super) fn extract_tpms_attest_pcr_digest(tpms_attest: &[u8]) -> Result<[u8; 32], TpmError> {
    let magic = read_u32_be(tpms_attest, 0, "magic")?;
    if magic != TPM_GENERATED_VALUE {
        return Err(TpmError::MalformedResponse(format!(
            "bad TPMS_ATTEST magic 0x{magic:08x}"
        )));
    }
    let attest_type = read_u16_be(tpms_attest, 4, "type")?;
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(TpmError::MalformedResponse(format!(
            "bad TPMS_ATTEST type 0x{attest_type:04x}"
        )));
    }
    let mut pos = 6usize;
    let qs_len = usize::from(read_u16_be(tpms_attest, pos, "qualifiedSigner.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(qs_len))
        .ok_or_else(|| TpmError::MalformedResponse("qualifiedSigner overflow".to_owned()))?;
    let extra_len = usize::from(read_u16_be(tpms_attest, pos, "extraData.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(extra_len))
        .and_then(|v| v.checked_add(17))
        .and_then(|v| v.checked_add(8))
        .ok_or_else(|| TpmError::MalformedResponse("clock/firmware overflow".to_owned()))?;
    let sel_count = usize::try_from(read_u32_be(tpms_attest, pos, "pcrSelect.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrSelect.count overflow".to_owned()))?;
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrSelect offset overflow".to_owned()))?;
    for _ in 0..sel_count {
        let sizeof_select = usize::from(
            *read_slice(
                tpms_attest,
                pos.checked_add(2).ok_or_else(|| {
                    TpmError::MalformedResponse("sizeofSelect offset overflow".to_owned())
                })?,
                1,
                "sizeofSelect",
            )?
            .first()
            .ok_or_else(|| TpmError::MalformedResponse("sizeofSelect missing".to_owned()))?,
        );
        pos = pos
            .checked_add(3)
            .and_then(|v| v.checked_add(sizeof_select))
            .ok_or_else(|| TpmError::MalformedResponse("pcrSelect entry overflow".to_owned()))?;
    }
    let digest_len = usize::from(read_u16_be(tpms_attest, pos, "pcrDigest.size")?);
    if digest_len != 32 {
        return Err(TpmError::MalformedResponse(format!(
            "expected 32-byte TPMS_ATTEST pcrDigest, got {digest_len}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("pcrDigest offset overflow".to_owned()))?;
    let digest_slice = read_slice(tpms_attest, pos, 32, "pcrDigest.buffer")?;
    digest_slice
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("pcrDigest length mismatch".to_owned()))
}

pub(super) fn save_ak_blob_atomic(
    path: &Path,
    pub_blob: &[u8],
    priv_blob: &[u8],
) -> Result<(), TpmError> {
    use std::os::fd::AsFd;
    use std::path::Component;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .components()
        .next_back()
        .and_then(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .ok_or_else(|| TpmError::Io(format!("invalid AK blob path '{}'", path.display())))?;
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(TpmError::Io(format!(
                "refusing symlink or non-directory AK parent '{}'",
                parent.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .recursive(true)
                .create(parent)
                .map_err(|e| TpmError::Io(format!("create AK dir {}: {e}", parent.display())))?;
        }
        Err(err) => {
            return Err(TpmError::Io(format!(
                "stat AK dir {}: {err}",
                parent.display()
            )));
        }
    }
    let dir_fd = ibitus_cotis_rt::dirfs::open_dir_nofollow(parent)
        .map_err(|e| TpmError::Io(format!("open AK dir {}: {e}", parent.display())))?;
    match ibitus_cotis_rt::dirfs::statat_nofollow(dir_fd.as_fd(), file_name) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Err(TpmError::Io(format!(
                "refusing symlink or non-regular AK blob target '{}'",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(TpmError::Io(format!(
                "stat AK blob {}: {err}",
                path.display()
            )));
        }
    }

    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("AK pub blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("AK priv blob overflow".to_owned()))?;
    let mut encoded = Vec::with_capacity(
        AK_BLOB_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(pub_blob.len())
            .saturating_add(priv_blob.len()),
    );
    encoded.extend_from_slice(AK_BLOB_MAGIC);
    encoded.extend_from_slice(&pub_len.to_be_bytes());
    encoded.extend_from_slice(pub_blob);
    encoded.extend_from_slice(&priv_len.to_be_bytes());
    encoded.extend_from_slice(priv_blob);

    let mut suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|e| TpmError::Io(format!("AK tmp suffix RNG: {e}")))?;
    let mut hex_suffix = String::with_capacity(16);
    for b in suffix {
        let _ = write!(hex_suffix, "{b:02x}");
    }
    let tmp_name = format!(
        ".{}.{}.{hex_suffix}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    );

    let mode = Mode::from_raw_mode(0o600);
    let fd = rustix::fs::openat(
        dir_fd.as_fd(),
        tmp_name.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| TpmError::Io(format!("create AK tmp: {e}")))?;
    if let Err(err) = fchmod(&fd, mode) {
        drop(fd);
        let _ = ibitus_cotis_rt::dirfs::unlinkat_in_dir(
            dir_fd.as_fd(),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(TpmError::Io(format!("fchmod AK tmp: {err}")));
    }
    let mut f = File::from(fd);
    if let Err(err) = f.write_all(&encoded).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = ibitus_cotis_rt::dirfs::unlinkat_in_dir(
            dir_fd.as_fd(),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(TpmError::Io(format!("write AK tmp: {err}")));
    }
    drop(f);
    if let Err(err) =
        rustix::fs::renameat(dir_fd.as_fd(), tmp_name.as_str(), dir_fd.as_fd(), file_name)
    {
        let _ = ibitus_cotis_rt::dirfs::unlinkat_in_dir(
            dir_fd.as_fd(),
            std::ffi::OsStr::new(&tmp_name),
            false,
        );
        return Err(TpmError::Io(format!("rename AK blob: {err}")));
    }
    ibitus_cotis_rt::dirfs::fsync_dir(dir_fd.as_fd())
        .map_err(|e| TpmError::Io(format!("fsync AK dir: {e}")))?;
    Ok(())
}

pub(super) fn load_ak_blob_if_present(path: &Path) -> Result<Option<AkKeyBlobs>, TpmError> {
    match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => read_ak_blob_fd(fd, path).map(Some),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(err) => Err(TpmError::Io(format!(
            "open AK blob {}: {err}",
            path.display()
        ))),
    }
}

#[cfg(test)]
pub(super) fn load_ak_blob(path: &Path) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TpmError::Io(format!("open AK blob {}: {e}", path.display())))?;
    read_ak_blob_fd(fd, path)
}

pub(super) fn read_ak_blob_fd(
    fd: rustix::fd::OwnedFd,
    path: &Path,
) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let st =
        fstat(&fd).map_err(|e| TpmError::Io(format!("fstat AK blob {}: {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TpmError::Io(format!(
            "refused non-regular AK blob {}",
            path.display()
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(TpmError::Io(format!(
            "refused overly permissive AK blob {} mode {:o}",
            path.display(),
            st.st_mode & 0o777
        )));
    }
    if st.st_uid != rustix::process::geteuid().as_raw() {
        return Err(TpmError::Io(format!(
            "refused AK blob {} not owned by effective uid",
            path.display()
        )));
    }
    let max_u64 = u64::try_from(MAX_AK_BLOB_BYTES).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(TpmError::MalformedResponse(format!(
            "AK blob {} exceeds {MAX_AK_BLOB_BYTES} bytes",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut raw = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| TpmError::Io(format!("read AK blob {}: {e}", path.display())))?;
    if raw.len() > MAX_AK_BLOB_BYTES {
        return Err(TpmError::MalformedResponse(format!(
            "AK blob {} exceeded {MAX_AK_BLOB_BYTES} bytes",
            path.display()
        )));
    }
    let magic = read_slice(&raw, 0, AK_BLOB_MAGIC.len(), "AK blob magic")?;
    if magic != AK_BLOB_MAGIC {
        return Err(TpmError::MalformedResponse(
            "invalid AK blob magic".to_owned(),
        ));
    }
    let mut pos = AK_BLOB_MAGIC.len();
    let pub_len = usize::from(read_u16_be(&raw, pos, "AK pub len")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("AK pub offset overflow".to_owned()))?;
    let pub_blob = read_slice(&raw, pos, pub_len, "AK pub blob")?.to_vec();
    pos = pos
        .checked_add(pub_len)
        .ok_or_else(|| TpmError::MalformedResponse("AK priv offset overflow".to_owned()))?;
    let priv_len = usize::from(read_u16_be(&raw, pos, "AK priv len")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("AK priv data overflow".to_owned()))?;
    let end = pos
        .checked_add(priv_len)
        .ok_or_else(|| TpmError::MalformedResponse("AK blob end overflow".to_owned()))?;
    if end != raw.len() {
        return Err(TpmError::MalformedResponse(
            "AK blob length mismatch".to_owned(),
        ));
    }
    let priv_blob = read_slice(&raw, pos, priv_len, "AK priv blob")?.to_vec();
    validate_ak_object_attributes(&pub_blob)?;
    Ok((pub_blob, priv_blob))
}

/// Builds a TPM 2.0 spec-compliant `TPMS_ATTEST` quote payload for tests and mock attestation.
pub fn build_tpms_attest_quote(
    extra_data: &[u8],
    pcr_indices: &[u8],
    pcr_digest: &[u8; 32],
) -> Result<Vec<u8>, TpmError> {
    let extra_len = u16::try_from(extra_data.len())
        .map_err(|_| TpmError::MalformedResponse("extraData exceeds u16".to_owned()))?;
    let qs_digest = digest::digest(&digest::SHA256, b"ibitus-mock-ak-qualified-signer");
    let mut out = Vec::with_capacity(130usize.saturating_add(extra_data.len()));
    out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    // qualifiedSigner: 34-byte SHA-256 TPM2B_NAME matching real TPM 2.0 firmware.
    out.extend_from_slice(&34u16.to_be_bytes());
    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    out.extend_from_slice(qs_digest.as_ref());
    // extraData: TPM2B_DATA qualifying value
    out.extend_from_slice(&extra_len.to_be_bytes());
    out.extend_from_slice(extra_data);
    // clockInfo: clock(8) + resetCount(4) + restartCount(4) + safe(1) = 17 bytes
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(1);
    // firmwareVersion: 8 bytes
    out.extend_from_slice(&1u64.to_be_bytes());
    // TPMS_QUOTE_INFO.pcrSelect
    push_pcr_selection_list(&mut out, pcr_indices)?;
    // TPMS_QUOTE_INFO.pcrDigest
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(pcr_digest);
    Ok(out)
}

/// Offline verifier validating an attestation quote's AK fingerprint, ECDSA P-256 signature,
/// `TPMS_ATTEST` magic/type, `qualifiedSigner`, replay nonce, `TPMS_CLOCK_INFO.safe`, PCR mask,
/// trailing bytes, SHA-256 `pcrDigest`, and optional pinned PCRs.
///
/// # Security Note (TOFU)
/// This convenience wrapper passes **no** AK key-ID allowlist and **no** expected
/// `qualifiedSigner`, so it provides Trust-On-First-Use (TOFU) verification only. Production
/// verifiers MUST prefer [`verify_attestation_quote_with_pins`] with pinned
/// `trusted_ak_key_ids` and `expected_qualified_signer`.
pub fn verify_attestation_quote(
    quote: &AttestationQuote,
    expected_nonce: &[u8],
    expected_pcr_mask: u32,
    expected_pcrs: Option<&BTreeMap<u32, Vec<u8>>>,
) -> Result<VerifiedQuote, QuoteVerifyError> {
    verify_attestation_quote_with_pins(
        quote,
        expected_nonce,
        expected_pcr_mask,
        expected_pcrs,
        None,
        None,
    )
}

/// Offline verifier extending [`verify_attestation_quote`] with optional trusted AK key-ID and
/// `qualifiedSigner` pinning.
pub fn verify_attestation_quote_with_pins(
    quote: &AttestationQuote,
    expected_nonce: &[u8],
    expected_pcr_mask: u32,
    expected_pcrs: Option<&BTreeMap<u32, Vec<u8>>>,
    trusted_ak_key_ids: Option<&[&str]>,
    expected_qualified_signer: Option<&[u8]>,
) -> Result<VerifiedQuote, QuoteVerifyError> {
    let ak_public_der = quote.ak_public_der.as_slice();
    let ak_key_id = quote.ak_key_id.as_str();
    let tpms_attest = quote.tpms_attest.as_slice();
    let signature = quote.signature.as_slice();
    let signature_algorithm = quote.signature_algorithm.as_str();
    let pcr_values = &quote.pcr_values;
    validate_attestation_nonce(expected_nonce)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;
    validate_pcr_mask(expected_pcr_mask)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;

    if quote.pcr_mask != expected_pcr_mask {
        return Err(QuoteVerifyError::PcrMaskMismatch {
            expected: expected_pcr_mask,
            actual: quote.pcr_mask,
        });
    }

    if signature_algorithm != ATTESTATION_SIG_ALG {
        return Err(QuoteVerifyError::UnsupportedAlgorithm(
            signature_algorithm.to_owned(),
        ));
    }
    if ak_public_der.len() != 91
        || ak_public_der.get(..P256_SPKI_PREFIX.len()) != Some(&P256_SPKI_PREFIX)
        || ak_public_der.get(P256_SPKI_PREFIX.len()).copied() != Some(0x04)
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "expected 91-byte uncompressed NIST P-256 SPKI DER".to_owned(),
        ));
    }
    let expected_key_id = compute_ak_key_id(ak_public_der);
    if !ak_key_id.eq_ignore_ascii_case(&expected_key_id) {
        return Err(QuoteVerifyError::InvalidAttestationKey(format!(
            "ak_key_id mismatch (expected {expected_key_id}, got {ak_key_id})"
        )));
    }
    if let Some(trusted) = trusted_ak_key_ids
        && (trusted.is_empty()
            || !trusted
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&expected_key_id)))
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "ak_key_id is not in trusted AK allowlist".to_owned(),
        ));
    }
    let sec1_point = ak_public_der
        .get(P256_SPKI_PREFIX.len()..)
        .ok_or_else(|| QuoteVerifyError::InvalidAttestationKey("missing SEC1 point".to_owned()))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, sec1_point)
        .verify(tpms_attest, signature)
        .map_err(|_| QuoteVerifyError::InvalidSignature)?;

    let magic = read_u32_be(tpms_attest, 0, "magic")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if magic != TPM_GENERATED_VALUE {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "bad magic 0x{magic:08x} (expected 0x{TPM_GENERATED_VALUE:08x})"
        )));
    }
    let attest_type = read_u16_be(tpms_attest, 4, "type")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "bad attest type 0x{attest_type:04x} (expected 0x{TPM_ST_ATTEST_QUOTE:04x})"
        )));
    }

    let mut pos = 6usize;
    let qs_len = usize::from(
        read_u16_be(tpms_attest, pos, "qualifiedSigner.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    if !(4..=68).contains(&qs_len) {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "qualifiedSigner length {qs_len} outside 4..=68"
        )));
    }
    let qs_start = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("qualifiedSigner overflow".to_owned()))?;
    let qualified_signer = read_slice(tpms_attest, qs_start, qs_len, "qualifiedSigner")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if let Some(exp_qs) = expected_qualified_signer
        && qualified_signer != exp_qs
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "TPMS_ATTEST qualifiedSigner mismatch".to_owned(),
        ));
    }
    pos = qs_start
        .checked_add(qs_len)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("qualifiedSigner overflow".to_owned()))?;

    let extra_len = usize::from(
        read_u16_be(tpms_attest, pos, "extraData.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    pos = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("extraData offset overflow".to_owned()))?;
    let extra_data = read_slice(tpms_attest, pos, extra_len, "extraData")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if extra_data != expected_nonce {
        return Err(QuoteVerifyError::NonceMismatch);
    }
    let clock_pos = pos
        .checked_add(extra_len)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock offset overflow".to_owned()))?;
    let clock_safe = *read_slice(
        tpms_attest,
        clock_pos
            .checked_add(16)
            .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock safe overflow".to_owned()))?,
        1,
        "TPMS_CLOCK_INFO.safe",
    )
    .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?
    .first()
    .ok_or_else(|| QuoteVerifyError::MalformedAttest("TPMS_CLOCK_INFO.safe missing".to_owned()))?;
    if clock_safe != 1 {
        return Err(QuoteVerifyError::MalformedAttest(
            "TPMS_CLOCK_INFO.safe must be 1 (clock unsafe)".to_owned(),
        ));
    }
    pos = clock_pos
        .checked_add(17) // TPMS_CLOCK_INFO
        .and_then(|v| v.checked_add(8)) // firmwareVersion
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock/firmware overflow".to_owned()))?;

    let sel_count = read_u32_be(tpms_attest, pos, "pcrSelect.count")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if sel_count != 1 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected exactly 1 PCR selection bank, got {sel_count}"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrSelect offset overflow".to_owned()))?;
    let sel_alg = read_u16_be(tpms_attest, pos, "pcrSelect.hash")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if sel_alg != TPM_ALG_SHA256 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected SHA-256 PCR bank, got 0x{sel_alg:04x}"
        )));
    }
    let sizeof_select = usize::from(
        *read_slice(
            tpms_attest,
            pos.checked_add(2).ok_or_else(|| {
                QuoteVerifyError::MalformedAttest("sizeofSelect offset overflow".to_owned())
            })?,
            1,
            "pcrSelect.sizeofSelect",
        )
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?
        .first()
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("sizeofSelect missing".to_owned()))?,
    );
    if sizeof_select != 3 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected sizeofSelect=3, got {sizeof_select}"
        )));
    }
    let bitmap = read_slice(
        tpms_attest,
        pos.checked_add(3).ok_or_else(|| {
            QuoteVerifyError::MalformedAttest("bitmap offset overflow".to_owned())
        })?,
        3,
        "pcrSelect.pcrSelect",
    )
    .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    let actual_mask = u32::from(bitmap.first().copied().unwrap_or(0))
        | (u32::from(bitmap.get(1).copied().unwrap_or(0)) << 8)
        | (u32::from(bitmap.get(2).copied().unwrap_or(0)) << 16);
    if actual_mask != expected_pcr_mask {
        return Err(QuoteVerifyError::PcrMaskMismatch {
            expected: expected_pcr_mask,
            actual: actual_mask,
        });
    }
    pos = pos
        .checked_add(6)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest offset overflow".to_owned()))?;

    let digest_len = usize::from(
        read_u16_be(tpms_attest, pos, "pcrDigest.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    if digest_len != 32 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected 32-byte pcrDigest, got {digest_len}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest data overflow".to_owned()))?;
    let end = pos
        .checked_add(32)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest end overflow".to_owned()))?;
    if end != tpms_attest.len() {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "unexpected trailing bytes in TPMS_ATTEST ({} vs expected {end})",
            tpms_attest.len()
        )));
    }
    let pcr_digest_slice = read_slice(tpms_attest, pos, 32, "pcrDigest.buffer")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    let pcr_digest: [u8; 32] = pcr_digest_slice
        .try_into()
        .map_err(|_| QuoteVerifyError::MalformedAttest("pcrDigest length mismatch".to_owned()))?;

    let expected_indices = pcr_mask_to_indices(expected_pcr_mask)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;
    if pcr_values.len() != expected_indices.len() {
        return Err(QuoteVerifyError::PcrMismatch(format!(
            "received {} PCR values, expected {}",
            pcr_values.len(),
            expected_indices.len()
        )));
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    for idx in expected_indices {
        let key = u32::from(idx);
        let val = pcr_values
            .get(&key)
            .ok_or_else(|| QuoteVerifyError::PcrMismatch(format!("missing PCR {idx}")))?;
        if val.len() != 32 {
            return Err(QuoteVerifyError::PcrMismatch(format!(
                "PCR {idx} length {} != 32",
                val.len()
            )));
        }
        ctx.update(val);
    }
    let computed = ctx.finish();
    if computed.as_ref() != pcr_digest {
        return Err(QuoteVerifyError::PcrMismatch(
            "computed SHA-256 over PCR values does not match TPMS_ATTEST pcrDigest".to_owned(),
        ));
    }

    if let Some(pinned) = expected_pcrs {
        for (idx, exp_val) in pinned {
            let actual = pcr_values.get(idx).ok_or_else(|| {
                QuoteVerifyError::PcrMismatch(format!("expected PCR {idx} absent"))
            })?;
            if actual != exp_val {
                return Err(QuoteVerifyError::PcrMismatch(format!(
                    "PCR {idx} value differs from expected digest"
                )));
            }
        }
    }

    Ok(VerifiedQuote {
        ak_key_id: expected_key_id,
        pcr_mask: actual_mask,
        nonce: expected_nonce.to_vec(),
        pcr_digest,
        pcr_values: pcr_values.clone(),
    })
}
