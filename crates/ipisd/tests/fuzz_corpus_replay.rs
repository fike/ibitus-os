// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay tests for `ipisd` fuzz seed corpora (`#121`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

use ipisd::SystemManifest;
use ipisd::bootstrap::sysctl_path;
use ipisd::day0::{
    Day0TrustAnchors, extract_smbios_day0_json, parse_smbios_type11_strings,
    verify_signed_day0_seed,
};
use ipisd::luks::parse_luks2_header;
use ipisd::luks2_crypto::af_merge_sha256;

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
fn replays_manifest_day0_and_luks_fuzz_corpora() {
    let manifest_seeds = collect_seeds(
        "fuzz_manifest_and_sysctl",
        &[
            br#"[[cotes]]
name = "oquenad"
exec = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 67108864
pids_max = 64
"#,
            br#"{"cotes":[{"name":"arond","exec":"/usr/libexec/ibitus/arond","memory_max_bytes":33554432,"pids_max":32}]}"#,
            b"net.ipv4.ip_forward",
        ],
    )
    .unwrap();
    for data in manifest_seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            if let Ok(m) = SystemManifest::from_toml_str(text) {
                assert!(!m.cotes.is_empty());
            }
            if let Ok(m) = SystemManifest::from_json_str(text) {
                assert!(!m.cotes.is_empty());
            }
            if let Ok(p) = sysctl_path(Path::new("/proc/sys"), text) {
                assert!(p.starts_with("/proc/sys"));
                assert!(!p.components().any(|c| matches!(c, Component::ParentDir)));
            }
        }
    }

    let day0_seeds = collect_seeds(
        "fuzz_day0",
        &[
            br#"IBITUS_DAY0={"schema_version":1,"node_id":"n1"}"#,
            b"{not-valid-json",
            b"",
        ],
    )
    .unwrap();
    let anchors = Day0TrustAnchors {
        signers: BTreeMap::from([(
            "pin".to_owned(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        )]),
    };
    for data in day0_seeds {
        let strings = parse_smbios_type11_strings(&data);
        let _ = extract_smbios_day0_json(&strings);
        assert!(verify_signed_day0_seed(&data, &anchors, 1_700_000_000_000).is_err());
    }

    let luks_seeds = collect_seeds(
        "fuzz_luks",
        &[b"HEX:4c554b53babe00020000000000004000", b"HEX:4c554b53"],
    )
    .unwrap();
    for data in luks_seeds {
        let buf = decode_hex_or_raw(&data);
        if let Ok(hdr) = parse_luks2_header(&buf) {
            assert!(hdr.hdr_size.is_power_of_two());
            assert!(!hdr.uuid.is_empty());
        }
        if buf.len() <= 4096 {
            let _ = af_merge_sha256(&buf, 32, 4);
        }
    }
}
