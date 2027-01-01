// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use arond::svid::{RenewedSvidBundle, inspect_leaf_validity, validate_renewed_bundle_strict};
use ibitus_cotis_rt::http1::{find_header_end, parse_http1_head};
use libfuzzer_sys::fuzz_target;
use quatiara::spiffe::SpiffeId;

fuzz_target!(|data: &[u8]| {
    if let Some(end) = find_header_end(data) {
        assert!(end <= data.len(), "find_header_end exceeded buffer len");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_http1_head(text);
    }
    let _ = inspect_leaf_validity(data);
    if let Ok(spiffe) = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad") {
        let bundle = RenewedSvidBundle {
            cert_pem: data.to_vec(),
            ca_pem: data.to_vec(),
            expires_unix_ms: 0,
        };
        assert!(
            validate_renewed_bundle_strict(
                &bundle,
                &[],
                &spiffe,
                &[],
                &[],
                true,
                None,
                1_700_000_000
            )
            .is_err()
        );
    }
});
