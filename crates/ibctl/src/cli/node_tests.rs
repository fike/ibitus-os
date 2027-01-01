// SPDX-License-Identifier: Apache-2.0
//! Additional unit tests covering `ibctl::cli::node` manifest parsing and validation errors.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tempfile::tempdir;

use super::{
    BytesOrBase64, SpiffeIdInput, convert_spiffe_input, decode_signature_bytes,
    load_node_config_manifest, load_policy_bundle_manifest,
};

#[test]
fn covers_node_manifest_and_signature_decoder_error_branches() {
    // decode_signature_bytes: mutually exclusive, invalid base64, raw bytes, None.
    assert!(
        decode_signature_bytes(
            Some(BytesOrBase64::Base64("AA==".to_owned())),
            Some("AA==".to_owned()),
            "lbl"
        )
        .is_err()
    );
    assert!(decode_signature_bytes(None, Some("!!!".to_owned()), "lbl").is_err());
    assert!(
        decode_signature_bytes(Some(BytesOrBase64::Base64("!!!".to_owned())), None, "lbl").is_err()
    );
    assert_eq!(
        decode_signature_bytes(Some(BytesOrBase64::Bytes(vec![1, 2, 3])), None, "lbl").unwrap(),
        vec![1, 2, 3]
    );
    assert!(
        decode_signature_bytes(None, None, "lbl")
            .unwrap()
            .is_empty()
    );

    // convert_spiffe_input: URI & Parts valid and invalid.
    let ok_uri = convert_spiffe_input(SpiffeIdInput::Uri(
        "spiffe://ibitus.internal/role/operator/alice".to_owned(),
    ))
    .unwrap();
    assert_eq!(ok_uri.trust_domain, "ibitus.internal");
    assert_eq!(ok_uri.path, "/role/operator/alice");
    let ok_parts = convert_spiffe_input(SpiffeIdInput::Parts {
        trust_domain: "ibitus.internal".to_owned(),
        path: "/role/operator/alice".to_owned(),
    })
    .unwrap();
    assert_eq!(ok_parts.path, "/role/operator/alice");
    assert!(convert_spiffe_input(SpiffeIdInput::Uri("http://bad".to_owned())).is_err());
    assert!(
        convert_spiffe_input(SpiffeIdInput::Parts {
            trust_domain: "bad domain".to_owned(),
            path: "/a".to_owned(),
        })
        .is_err()
    );

    // Invalid TOML, invalid JSON, non-UTF-8, extensionless auto-detect JSON, and missing file.
    let dir = tempdir().unwrap();
    assert!(load_node_config_manifest(Path::new("/nonexistent/node.toml")).is_err());
    let bad_utf8 = dir.path().join("bad.toml");
    fs::write(&bad_utf8, [0xFF, 0xFE]).unwrap();
    assert!(load_node_config_manifest(&bad_utf8).is_err());

    let bad_json = dir.path().join("bad.json");
    fs::write(&bad_json, "{not-json").unwrap();
    assert!(load_node_config_manifest(&bad_json).is_err());

    let bad_toml = dir.path().join("bad2.toml");
    fs::write(&bad_toml, "[[[broken").unwrap();
    assert!(load_policy_bundle_manifest(&bad_toml).is_err());

    let extless = dir.path().join("node_cfg");
    fs::write(
        &extless,
        serde_json::json!({
            "schema_version": 1,
            "node_id": "n-extless",
            "trust_domain": "ibitus.internal",
            "interfaces": [{ "name": "eth0", "mtu": 1500, "vlan_id": 100 }],
            "wireguard_peers": [{
                "interface_name": "wg0",
                "peer_public_key_b64": STANDARD.encode([7u8; 32]),
                "endpoint": "10.0.0.1:51820",
                "allowed_ips": ["10.99.0.0/24"],
                "persistent_keepalive_secs": 25
            }]
        })
        .to_string(),
    )
    .unwrap();
    let cfg = load_node_config_manifest(&extless).unwrap();
    assert_eq!(cfg.node_id, "n-extless");
    assert_eq!(cfg.interfaces[0].vlan_id, 100);
    assert_eq!(cfg.wireguard_peers.len(), 1);
}
