// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay tests for `pisasud` fuzz seed corpora (`#121`).

use std::fs;
use std::path::{Component, Path};

use pisasud::oci::{
    CosignSignatureBundle, CosignTrustConfig, parse_oci_reference, resolve_effective_cosign_policy,
    verify_cosign_policy,
};
use pisasud::sysext::{canonical_sysext_signing_message, confine_sysext_image_path};
use quatiara::v0::CosignVerificationPolicy;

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
fn replays_oci_and_sysext_fuzz_corpora() {
    let oci_seeds = collect_seeds(
        "fuzz_oci",
        &[
            b"oci://127.0.0.1:5000/org/app:v0.3.0",
            b"http://../escape#frag",
        ],
    )
    .unwrap();
    let min_pol = CosignVerificationPolicy {
        required: true,
        require_rekor_tlog: true,
        trusted_public_key_pem: b"pinned".to_vec(),
        ..Default::default()
    };
    let req_pol = CosignVerificationPolicy {
        required: false,
        ..Default::default()
    };
    let trust = CosignTrustConfig {
        fulcio_ca_pem: Vec::new(),
        rekor_pubkeys_pem: Vec::new(),
        min_policy: Some(min_pol.clone()),
    };
    for data in oci_seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            if let Ok(r) = parse_oci_reference(text) {
                assert!(!r.host.is_empty() && !r.repo.is_empty());
            }
            assert!(resolve_effective_cosign_policy(Some(&min_pol), Some(&req_pol)).is_err());
            let bundle = CosignSignatureBundle {
                payload_json: data.clone(),
                signature_b64: text.to_owned(),
                cert_pem: Some(text.to_owned()),
                rekor_bundle_json: Some(text.to_owned()),
            };
            assert!(
                verify_cosign_policy(
                    &format!("sha256:{}", "a".repeat(64)),
                    &bundle,
                    &min_pol,
                    &trust
                )
                .is_err()
            );
        }
    }

    let sysext_seeds = collect_seeds(
        "fuzz_sysext",
        &[
            b"/var/lib/ibitus/sysexts/gpu.erofs",
            b"/var/lib/ibitus/../../etc/shadow",
        ],
    )
    .unwrap();
    let root = Path::new("/tmp");
    for data in sysext_seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            if let Ok(confined) = confine_sysext_image_path(Path::new(text), root) {
                assert!(confined.starts_with(root));
                assert!(
                    !confined
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                );
            }
            assert!(
                canonical_sysext_signing_message(text, &"a".repeat(64), &data)
                    .starts_with(b"ibitus-sysext-v1\0")
            );
        }
    }
}
