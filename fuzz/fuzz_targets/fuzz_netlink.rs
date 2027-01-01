// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use pisand::netlink::{
    parse_netlink_ack, parse_rtm_link_details_for_seq, parse_rtm_link_info_for_seq,
};
use pisand::wg_netlink::{
    WireGuardDeviceInfo, parse_ctrl_getfamily_reply, parse_wg_get_device_chunk_for_seq,
    resolve_wg_endpoint,
};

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
    let _ = parse_netlink_ack(&buf);
    let _ = parse_rtm_link_info_for_seq(&buf, None);
    let _ = parse_rtm_link_details_for_seq(&buf, Some(1));
    let _ = parse_ctrl_getfamily_reply(&buf, None);
    let mut info = WireGuardDeviceInfo {
        ifindex: 0,
        public_key: None,
        listen_port: 0,
        peers: Vec::new(),
    };
    let _ = parse_wg_get_device_chunk_for_seq(&buf, 27, Some(1), &mut info);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = resolve_wg_endpoint(text);
    }
});
