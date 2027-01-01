// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay tests for `arond` fuzz seed corpora (`#121`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use arond::svid::{RenewedSvidBundle, inspect_leaf_validity, validate_renewed_bundle_strict};
use arond::tpm::{
    AttestationQuote, extract_ecc_p256_spki_from_tpm2b_public, parse_pcr_read_digest,
    parse_quote_response, parse_start_auth_session_response, parse_tpm_header,
    verify_attestation_quote,
};
use ibitus_cotis_rt::http1::{find_header_end, parse_http1_head};
use quatiara::spiffe::SpiffeId;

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

fn collect_seeds(target: &str, embedded: &[&[u8]]) -> Result<Vec<Vec<u8>>, std::io::Error> {
    let mut out: Vec<Vec<u8>> = embedded.iter().map(|s| s.to_vec()).collect();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    if dir.is_dir() {
        let mut disk = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("seed_"))
            {
                disk.push(fs::read(entry.path())?);
            }
        }
        assert!(disk.len() >= 2, "expected >=2 tracked seeds for {target}");
        out.extend(disk);
    }
    Ok(out)
}

#[test]
fn replays_tpm_and_svid_http1_fuzz_corpora() {
    let tpm_seeds = collect_seeds(
        "fuzz_tpm",
        &[b"HEX:80010000000a00000000", b"HEX:80010000002000000000"],
    )
    .unwrap();
    for data in tpm_seeds {
        let buf = decode_hex_or_raw(&data);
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
    }

    let svid_seeds = collect_seeds(
        "fuzz_svid_http1",
        &[
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"not-a-certificate-pem",
        ],
    )
    .unwrap();
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    for data in svid_seeds {
        if let Some(end) = find_header_end(&data) {
            assert!(end <= data.len());
        }
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = parse_http1_head(text);
        }
        let _ = inspect_leaf_validity(&data);
        let bundle = RenewedSvidBundle {
            cert_pem: data.clone(),
            ca_pem: data,
            expires_unix_ms: 0,
        };
        assert!(
            validate_renewed_bundle_strict(
                &bundle,
                &[],
                &spiffe,
                &[],
                &[],
                true,
                None,
                1_700_000_000
            )
            .is_err()
        );
    }
}
