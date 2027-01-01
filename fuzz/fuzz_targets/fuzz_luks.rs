// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::borrow::Cow;

use ipisd::luks::parse_luks2_header;
use ipisd::luks2_crypto::af_merge_sha256;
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
    if let Ok(hdr) = parse_luks2_header(&buf) {
        assert!(hdr.hdr_size.is_power_of_two());
        assert!(!hdr.uuid.is_empty());
    }
    if buf.len() <= 4096 {
        let _ = af_merge_sha256(&buf, 32, 4);
    }
});
