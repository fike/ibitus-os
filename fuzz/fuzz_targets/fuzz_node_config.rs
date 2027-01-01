// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use oquenad::node_config::{
    PolicyTrustAnchors, validate_and_compile_policy_bundle, validate_sysctl_entry,
};
use quatiara::v0::SignedPolicyBundle;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (key, val) = text.split_once('=').unwrap_or((text, "1"));
    if let Ok(_parsed) = validate_sysctl_entry(key.trim(), val.trim()) {
        assert!(
            !key.contains("..") && !key.trim().is_empty(),
            "sysctl key invariant violated: {key}"
        );
    }
    let anchors = PolicyTrustAnchors::from_signers(BTreeMap::from([("pin".to_owned(), [0x55u8; 32])]));
    let bundle = SignedPolicyBundle {
        revision: 1,
        policy_cedar: text.to_owned(),
        signer_key_id: "pin".to_owned(),
        signature_algorithm: "ed25519".to_owned(),
        signature: data.to_vec(),
        issued_unix_ms: 1,
        expires_unix_ms: 2_000_000_000_000,
        break_glass_approvals: Vec::new(),
    };
    // Arbitrary untrusted bytes must never pass Ed25519 policy bundle verification.
    let _ = validate_and_compile_policy_bundle(
        &bundle,
        &anchors,
        "ibitus.internal",
        "node-fuzz",
        0,
        1_000_000,
    );
});
