// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay tests for `pisand` fuzz seed corpora (`#121`).

use std::borrow::Cow;
use std::fs;
use std::net::Ipv6Addr;
use std::path::Path;

use pisand::dhcp::DhcpMessage;
use pisand::netlink::{
    parse_netlink_ack, parse_rtm_link_details_for_seq, parse_rtm_link_info_for_seq,
};
use pisand::slaac::{parse_router_advertisement, validate_ra_metadata};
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
fn replays_netlink_and_dhcp_slaac_fuzz_corpora() {
    let nl_seeds = collect_seeds(
        "fuzz_netlink",
        &[
            b"HEX:2400000002000000010000000000000000000000",
            b"127.0.0.1:51820",
        ],
    )
    .unwrap();
    for data in nl_seeds {
        let buf = decode_hex_or_raw(&data);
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
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = resolve_wg_endpoint(text);
        }
    }

    let ds_seeds = collect_seeds(
        "fuzz_dhcp_slaac",
        &[b"HEX:0201060012345678", b"HEX:8600000040c00708", b""],
    )
    .unwrap();
    for data in ds_seeds {
        let buf = decode_hex_or_raw(&data);
        let _ = DhcpMessage::decode(&buf);
        if let Ok(ra) = parse_router_advertisement(&buf) {
            for pio in &ra.prefixes {
                assert!(pio.prefix_len <= 128);
            }
            let _ =
                validate_ra_metadata(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 2, 2, Some(255));
        }
    }
}
