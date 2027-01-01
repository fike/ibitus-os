// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeMap;

use arond::tpm::{
    AttestationQuote, extract_ecc_p256_spki_from_tpm2b_public, parse_pcr_read_digest,
    parse_quote_response, parse_start_auth_session_response, parse_tpm_header,
    verify_attestation_quote,
};
use libfuzzer_sys::fuzz_target;

fn decode_hex_or_raw(data: &[u8]) -> Cow<'_, [u8]> {
    let Some(hex_body) = data.strip_prefix(b"HEX:") else {
        return Cow::Borrowed(data);
    };
    let mut out = Vec::with_capacity(hex_body.len() / 2);
    let mut hi: Option<u8> = None;
    for &b in hex_body {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return Cow::Borrowed(data),
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | nibble);
        } else {
            hi = Some(nibble);
        }
    }
    Cow::Owned(out)
}

fuzz_target!(|data: &[u8]| {
    let buf = decode_hex_or_raw(data);
    let _ = parse_tpm_header(&buf, 0x8001);
    let _ = parse_pcr_read_digest(&buf, 1);
    let _ = parse_start_auth_session_response(&buf);
    let _ = extract_ecc_p256_spki_from_tpm2b_public(&buf);
    let _ = parse_quote_response(&buf);

    let quote = AttestationQuote {
        ak_public_der: buf.to_vec(),
        ak_key_id: "00".repeat(32),
        tpms_attest: buf.to_vec(),
        signature: buf.to_vec(),
        signature_algorithm: "ecdsa-p256-sha256".to_owned(),
        pcr_mask: 1 << 7,
        pcr_values: BTreeMap::new(),
    };
    assert!(verify_attestation_quote(&quote, b"nonce", 1 << 7, None).is_err());
});
