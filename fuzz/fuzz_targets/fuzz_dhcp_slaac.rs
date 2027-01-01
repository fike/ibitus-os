// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use pisand::dhcp::DhcpMessage;
use pisand::slaac::{parse_router_advertisement, validate_ra_metadata};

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
    let _ = DhcpMessage::decode(&buf);
    if let Ok(ra) = parse_router_advertisement(&buf) {
        for pio in &ra.prefixes {
            assert!(
                pio.prefix_len <= 128,
                "RA prefix length exceeded 128: {}",
                pio.prefix_len
            );
        }
        let _ = validate_ra_metadata(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 2, 2, Some(255));
    }
});
