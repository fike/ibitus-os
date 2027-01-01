// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use pisasud::oci::{
    CosignSignatureBundle, CosignTrustConfig, parse_oci_reference,
    resolve_effective_cosign_policy, verify_cosign_policy,
};
use quatiara::v0::CosignVerificationPolicy;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(oci_ref) = parse_oci_reference(text) {
        assert!(
            !oci_ref.host.is_empty() && !oci_ref.repo.is_empty(),
            "parsed OCI reference missing host/repo"
        );
    }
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
    assert!(
        resolve_effective_cosign_policy(Some(&min_pol), Some(&req_pol)).is_err(),
        "caller must never disable daemon-required Cosign policy"
    );
    let trust = CosignTrustConfig {
        fulcio_ca_pem: Vec::new(),
        rekor_pubkeys_pem: Vec::new(),
        min_policy: Some(min_pol.clone()),
    };
    let bundle = CosignSignatureBundle {
        payload_json: data.to_vec(),
        signature_b64: text.to_owned(),
        cert_pem: Some(text.to_owned()),
        rekor_bundle_json: Some(text.to_owned()),
    };
    assert!(
        verify_cosign_policy(&format!("sha256:{}", "a".repeat(64)), &bundle, &min_pol, &trust)
            .is_err()
    );
});
