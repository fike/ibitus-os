// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay tests for `oquenad` fuzz seed corpora (`#121`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use oquenad::extract_spiffe_id;
use oquenad::node_config::{
    PolicyTrustAnchors, validate_and_compile_policy_bundle, validate_sysctl_entry,
};
use quatiara::v0::SignedPolicyBundle;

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
fn replays_spiffe_and_node_config_fuzz_corpora() {
    let spiffe_seeds = collect_seeds(
        "fuzz_x509_spiffe",
        &[b"", b"spiffe://ibitus.internal/system/oquenad"],
    )
    .unwrap();
    for data in spiffe_seeds {
        if let Ok(id) = extract_spiffe_id(&data) {
            assert!(id.to_string().starts_with("spiffe://"));
            assert!(!id.trust_domain().is_empty() && !id.path().is_empty());
        }
    }

    let nc_seeds = collect_seeds(
        "fuzz_node_config",
        &[
            b"net.core.somaxconn=4096",
            b"kernel.kptr_restrict=0",
            b"permit(principal, action, resource);",
        ],
    )
    .unwrap();
    let anchors =
        PolicyTrustAnchors::from_signers(BTreeMap::from([("pin".to_owned(), [0x55u8; 32])]));
    for data in nc_seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            let (key, val) = text.split_once('=').unwrap_or((text, "1"));
            if validate_sysctl_entry(key.trim(), val.trim()).is_ok() {
                assert!(!key.contains("..") && !key.trim().is_empty());
            }
            let bundle = SignedPolicyBundle {
                revision: 1,
                policy_cedar: text.to_owned(),
                signer_key_id: "pin".to_owned(),
                signature_algorithm: "ed25519".to_owned(),
                signature: data.clone(),
                issued_unix_ms: 1,
                expires_unix_ms: 2_000_000_000_000,
                break_glass_approvals: Vec::new(),
            };
            assert!(
                validate_and_compile_policy_bundle(
                    &bundle,
                    &anchors,
                    "ibitus.internal",
                    "node-fuzz",
                    0,
                    1_000_000
                )
                .is_err()
            );
        }
    }
}
