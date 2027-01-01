// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `pisasud::oci` Distribution v2 pull, framing, and Cosign/Fulcio/Rekor verification.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SigningKey as _,
};
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use tokio::net::TcpListener;

use super::client::{
    decode_chunked_body, format_host_port, is_loopback_host, now_unix_secs, parse_http_headers,
    parse_http_url,
};
use super::cosign::{
    canonicalize_jcs, decode_public_key_spki_der, matches_simple_pattern,
    verify_fulcio_keyless_cert_at,
};
use super::*;

fn der_utf8_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = vec![0x0C];
    if b.len() < 128 {
        out.push(u8::try_from(b.len()).unwrap());
    } else {
        out.push(0x81);
        out.push(u8::try_from(b.len()).unwrap());
    }
    out.extend_from_slice(b);
    out
}

fn build_fulcio_chain(
    issuer_oid_v2: &[u8],
    leaf_is_ca: bool,
    with_code_signing_eku: bool,
    san_uris: &[&str],
) -> (String, String, KeyPair, String) {
    let root_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_p = CertificateParams::default();
    root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_p
        .distinguished_name
        .push(DnType::CommonName, "test-fulcio-root");
    root_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_cert = root_p.self_signed(&root_kp).unwrap();
    let root_issuer = Issuer::from_params(&root_p, &root_kp);

    let inter_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut inter_p = CertificateParams::default();
    inter_p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_p
        .distinguished_name
        .push(DnType::CommonName, "test-fulcio-inter");
    inter_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inter_cert = inter_p.signed_by(&inter_kp, &root_issuer).unwrap();
    let inter_issuer = Issuer::from_params(&inter_p, &inter_kp);

    let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_p = CertificateParams::new(Vec::<String>::new()).unwrap();
    if leaf_is_ca {
        leaf_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    leaf_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    if with_code_signing_eku {
        leaf_p
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::CodeSigning);
    } else {
        leaf_p
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
    }
    for u in san_uris {
        leaf_p
            .subject_alt_names
            .push(rcgen::SanType::URI((*u).try_into().unwrap()));
    }
    if !issuer_oid_v2.is_empty() {
        leaf_p
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_oid_v2.to_vec(),
            ));
    }
    let leaf_cert = leaf_p.signed_by(&leaf_kp, &inter_issuer).unwrap();
    let chain_pem = format!("{}{}", leaf_cert.pem(), inter_cert.pem());
    (root_cert.pem(), chain_pem, leaf_kp, leaf_cert.pem())
}

fn build_signed_rekor_bundle(
    rekor_kp: &KeyPair,
    payload_json: &[u8],
    sig_bytes: &[u8],
    signer_pub_pem: &[u8],
    integrated_time: i64,
) -> String {
    let rekor_spki = decode_public_key_spki_der(rekor_kp.public_key_pem().as_bytes()).unwrap();
    let log_id = sha256_hex_lower(&rekor_spki);
    let body = serde_json::json!({
        "kind": "hashedrekord",
        "apiVersion": "0.0.1",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": sha256_hex_lower(payload_json),
                }
            },
            "signature": {
                "content": STANDARD.encode(sig_bytes),
                "publicKey": {
                    "content": STANDARD.encode(signer_pub_pem),
                }
            }
        }
    });
    let payload = serde_json::json!({
        "body": STANDARD.encode(serde_json::to_vec(&body).unwrap()),
        "integratedTime": integrated_time,
        "logIndex": 42,
        "logID": log_id,
    });
    let jcs = canonicalize_jcs(&payload).unwrap();
    let set_sig = rekor_kp.sign(jcs.as_bytes()).unwrap();
    serde_json::json!({
        "SignedEntryTimestamp": STANDARD.encode(set_sig),
        "Payload": payload,
    })
    .to_string()
}

#[tokio::test]
async fn pulls_verified_cosign_oci_v2_image_from_loopback_and_rejects_unsigned() {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pub_pem = kp.public_key_pem();
    let cfg_bytes = br#"{"architecture":"amd64"}"#.to_vec();
    let layer_bytes = b"layer-tar-payload".to_vec();
    let cfg_hex = sha256_hex_lower(&cfg_bytes);
    let layer_hex = sha256_hex_lower(&layer_bytes);

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "digest": format!("sha256:{cfg_hex}"), "size": cfg_bytes.len() },
        "layers": [{ "digest": format!("sha256:{layer_hex}"), "size": layer_bytes.len() }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_hex = sha256_hex_lower(&manifest_bytes);
    let manifest_digest = format!("sha256:{manifest_hex}");

    let simple_signing = serde_json::to_vec(&serde_json::json!({
        "critical": {
            "identity": { "docker-reference": "127.0.0.1/org/app" },
            "image": { "docker-manifest-digest": manifest_digest },
            "type": "cosign container image signature"
        }
    }))
    .unwrap();
    let sig_bytes = kp.sign(&simple_signing).unwrap();
    let ss_hex = sha256_hex_lower(&simple_signing);

    let sig_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "digest": format!("sha256:{ss_hex}"),
            "size": simple_signing.len(),
            "annotations": {
                "dev.cosignproject.cosign/signature": STANDARD.encode(&sig_bytes)
            }
        }]
    }))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let m_bytes = manifest_bytes.clone();
    let c_bytes = cfg_bytes.clone();
    let l_bytes = layer_bytes.clone();
    let sm_bytes = sig_manifest.clone();
    let ss_bytes = simple_signing.clone();
    let l_hex = layer_hex.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let first = String::from_utf8_lossy(&req_buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let path = first.split_whitespace().nth(1).unwrap_or("");
            let (code, body) = if path == "/v2/org/app/manifests/v1" {
                (200, m_bytes.as_slice())
            } else if path == format!("/v2/org/app/manifests/sha256-{manifest_hex}.sig") {
                (200, sm_bytes.as_slice())
            } else if path == format!("/v2/org/app/blobs/sha256:{cfg_hex}") {
                (200, c_bytes.as_slice())
            } else if path == format!("/v2/org/app/blobs/sha256:{l_hex}") {
                (200, l_bytes.as_slice())
            } else if path == format!("/v2/org/app/blobs/sha256:{ss_hex}") {
                (200, ss_bytes.as_slice())
            } else {
                (404, b"not found".as_slice())
            };
            let hdr = format!(
                "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });

    let dir = tempdir().unwrap();
    let oci_ref = parse_oci_reference(&format!("http://{addr}/org/app:v1")).unwrap();
    let policy = CosignVerificationPolicy {
        required: true,
        trusted_public_key_pem: pub_pem.into_bytes(),
        ..CosignVerificationPolicy::default()
    };
    let trust = CosignTrustConfig::default();
    let res = pull_oci_distribution_v2(
        &oci_ref,
        &manifest_digest,
        Some(&policy),
        &trust,
        dir.path(),
        &OciHttpClient::default(),
    )
    .await
    .unwrap();
    assert!(res.signature_verified);
    assert!(res.verified_signer.starts_with("key:sha256:"));
    let layer_blob = dir.path().join("sha256").join(&layer_hex);
    assert_eq!(
        fs::metadata(&layer_blob).unwrap().permissions().mode() & 0o777,
        0o444
    );

    // Wrong key rejects pull fail-closed.
    let other_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let bad_policy = CosignVerificationPolicy {
        required: true,
        trusted_public_key_pem: other_kp.public_key_pem().into_bytes(),
        ..CosignVerificationPolicy::default()
    };
    assert!(
        pull_oci_distribution_v2(
            &oci_ref,
            &manifest_digest,
            Some(&bad_policy),
            &trust,
            dir.path(),
            &OciHttpClient::default(),
        )
        .await
        .is_err()
    );

    // Daemon minimum Cosign policy blocks omitting or weakening caller policy.
    let min_trust = CosignTrustConfig {
        min_policy: Some(policy.clone()),
        ..CosignTrustConfig::default()
    };
    assert!(resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), None).is_err());
    assert!(
        resolve_effective_cosign_policy(
            min_trust.min_policy.as_ref(),
            Some(&CosignVerificationPolicy {
                required: false,
                ..policy.clone()
            }),
        )
        .is_err()
    );
    assert!(
        resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), Some(&bad_policy)).is_err()
    );
    assert!(resolve_effective_cosign_policy(min_trust.min_policy.as_ref(), Some(&policy)).is_ok());

    // Static-key minimum policy rejects empty caller key as well as mismatched key.
    assert!(
        resolve_effective_cosign_policy(
            min_trust.min_policy.as_ref(),
            Some(&CosignVerificationPolicy {
                trusted_public_key_pem: Vec::new(),
                ..policy.clone()
            }),
        )
        .is_err()
    );

    // Keyless minimum policy must reject any caller-supplied static public key so Fulcio
    // CA chain, OIDC issuer, and identity regexp pinning cannot be bypassed.
    let keyless_min = CosignVerificationPolicy {
        required: true,
        trusted_public_key_pem: Vec::new(),
        certificate_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
        certificate_identity_regexp: "^https://github\\.com/fike/.*".to_owned(),
        require_rekor_tlog: true,
    };
    assert!(
        resolve_effective_cosign_policy(Some(&keyless_min), Some(&keyless_min)).is_ok(),
        "matching keyless caller policy must be accepted"
    );
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyless_min),
            Some(&CosignVerificationPolicy {
                trusted_public_key_pem:
                    b"-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n".to_vec(),
                ..keyless_min.clone()
            }),
        )
        .is_err(),
        "keyless minimum policy must reject caller-supplied static key"
    );

    // Reject > 64 layers manifest.
    let many_layers: Vec<serde_json::Value> = (0..=MAX_MANIFEST_LAYERS)
        .map(|_| serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }))
        .collect();
    let many_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "layers": many_layers,
    }))
    .unwrap();
    let many_hex = sha256_hex_lower(&many_manifest);
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener2.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                many_manifest.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&many_manifest).await;
        }
    });
    let many_ref = parse_oci_reference(&format!("http://{addr2}/org/big:v1")).unwrap();
    assert!(
        pull_oci_distribution_v2(
            &many_ref,
            &format!("sha256:{many_hex}"),
            None,
            &trust,
            dir.path(),
            &OciHttpClient::default(),
        )
        .await
        .is_err()
    );
    srv2.abort();
    srv.abort();
}

#[test]
fn enforces_fulcio_chain_rekor_set_der_issuer_patterns_url_and_framing() {
    // Chunked framing strict checks.
    assert_eq!(
        decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", 32).unwrap(),
        b"hello world"
    );
    assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
    assert!(decode_chunked_body(b"zz\r\n", 16).is_err());
    assert!(decode_chunked_body(b" 5\r\nhello\r\n0\r\n\r\n", 16).is_err());
    assert!(decode_chunked_body(b"5\r\nhelloxx0\r\n\r\n", 16).is_err());
    assert!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\njunk", 16).is_err());

    // Header framing rejects bare LF, conflicting CL, and CL+TE.
    assert!(parse_http_headers("HTTP/1.1 200 OK\nContent-Length: 0").is_err());
    assert!(
        parse_http_headers("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2").is_err()
    );
    assert!(
        parse_http_headers("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked")
            .is_err()
    );
    assert!(parse_http_headers("HTTP/1.1 200 OK\r\nContent-Length: 5").is_ok());

    // Pattern matching rejects overlap, empty, and regex syntax.
    assert!(matches_simple_pattern(
        "^https://github.com/fike/.*$",
        "https://github.com/fike/ibitus-os"
    ));
    assert!(matches_simple_pattern("^exact", "exact"));
    assert!(!matches_simple_pattern("^exact", "exact-extra"));
    assert!(!matches_simple_pattern("ab.*ba", "aba"));
    assert!(!matches_simple_pattern("a(b|c)", "ab"));
    assert!(!matches_simple_pattern("", "abc"));
    assert!(!matches_simple_pattern("a.*b.*c", "abc"));

    // Numeric loopback only; IPv6 literal & CRLF validation.
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(!is_loopback_host("localhost"));
    assert!(parse_oci_reference("http://localhost:5000/org/app:1").is_err());
    assert!(parse_oci_reference("http://registry.example.com/org/app:1").is_err());
    let v6_ref = parse_oci_reference("http://[::1]:5000/org/app:v1").unwrap();
    assert_eq!(v6_ref.host, "::1");
    assert_eq!(v6_ref.port, 5000);
    assert_eq!(format_host_port(&v6_ref.host, v6_ref.port), "[::1]:5000");
    assert!(parse_http_url("http://127.0.0.1:8080/a\r\nX-Evil: 1").is_err());
    assert!(parse_http_url("ftp://example.com/a").is_err());
    assert!(parse_http_url("https://user:pass@example.com/a").is_err());
    assert!(looks_like_remote_registry("oci://ghcr.io/fike/app:1"));
    assert!(!looks_like_remote_registry("oci://local/test:1"));

    // Full Fulcio root -> intermediate -> leaf + Rekor SET cryptographic verify.
    let issuer_url = "https://token.actions.githubusercontent.com";
    let (root_pem, chain_pem, leaf_kp, leaf_pem) = build_fulcio_chain(
        &der_utf8_string(issuer_url),
        false,
        true,
        &[
            "https://other.example/skip",
            "https://github.com/fike/ibitus-os/.github/workflows/release.yml",
        ],
    );
    assert!(OciHttpClient::with_tls_pem(root_pem.as_bytes(), None, None).is_ok());
    assert!(OciHttpClient::with_tls_pem(b"", None, None).is_err());
    assert!(
        OciHttpClient::with_tls_pem(root_pem.as_bytes(), Some(leaf_pem.as_bytes()), None).is_err()
    );

    let rekor_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let manifest_digest = format!("sha256:{}", "d".repeat(64));
    let payload_json = serde_json::to_vec(&serde_json::json!({
        "critical": {
            "identity": { "docker-reference": "ghcr.io/fike/ibitus-os" },
            "image": { "docker-manifest-digest": manifest_digest },
            "type": "cosign container image signature"
        }
    }))
    .unwrap();
    let sig = leaf_kp.sign(&payload_json).unwrap();
    let rekor_json = build_signed_rekor_bundle(
        &rekor_kp,
        &payload_json,
        &sig,
        leaf_pem.as_bytes(),
        now_unix_secs(),
    );
    let policy = CosignVerificationPolicy {
        required: true,
        certificate_identity_regexp: "^https://github.com/fike/.*$".to_owned(),
        certificate_oidc_issuer: issuer_url.to_owned(),
        trusted_public_key_pem: Vec::new(),
        require_rekor_tlog: true,
    };
    let trust = CosignTrustConfig {
        fulcio_ca_pem: root_pem.into_bytes(),
        rekor_pubkeys_pem: vec![rekor_kp.public_key_pem().into_bytes()],
        min_policy: None,
    };
    let bundle = CosignSignatureBundle {
        payload_json: payload_json.clone(),
        signature_b64: STANDARD.encode(&sig),
        cert_pem: Some(chain_pem.clone()),
        rekor_bundle_json: Some(rekor_json),
    };
    let signer = verify_cosign_policy(&manifest_digest, &bundle, &policy, &trust).unwrap();
    assert!(signer.starts_with("https://github.com/fike/ibitus-os/"));

    // Reject forged Rekor bundle (missing SET crypto signature).
    let forged = CosignSignatureBundle {
        rekor_bundle_json: Some(
            r#"{"SignedEntryTimestamp":"abc","Payload":{"logID":"deadbeef"}}"#.to_owned(),
        ),
        ..bundle.clone()
    };
    assert!(verify_cosign_policy(&manifest_digest, &forged, &policy, &trust).is_err());

    // Reject Rekor Payload.body mismatch.
    let wrong_body_rekor = build_signed_rekor_bundle(
        &rekor_kp,
        b"different-payload",
        &sig,
        leaf_pem.as_bytes(),
        now_unix_secs(),
    );
    assert!(
        verify_cosign_policy(
            &manifest_digest,
            &CosignSignatureBundle {
                rekor_bundle_json: Some(wrong_body_rekor),
                ..bundle.clone()
            },
            &policy,
            &trust,
        )
        .is_err()
    );

    // Reject self-signed leaf certificate (no root CA chain).
    let (_, _, self_kp, self_leaf_pem) = build_fulcio_chain(
        &der_utf8_string(issuer_url),
        false,
        true,
        &["https://github.com/fike/ibitus-os/rel"],
    );
    let self_sig = self_kp.sign(&payload_json).unwrap();
    assert!(
        verify_fulcio_keyless_cert_at(
            self_leaf_pem.as_bytes(),
            &payload_json,
            &self_sig,
            &policy,
            self_leaf_pem.as_bytes(),
            now_unix_secs(),
        )
        .is_err()
    );

    // Reject CA=TRUE leaf and non-codeSigning EKU.
    let (ca_root, ca_chain, ca_leaf_kp, _) = build_fulcio_chain(
        &der_utf8_string(issuer_url),
        true,
        true,
        &["https://github.com/fike/ibitus-os/rel"],
    );
    assert!(
        verify_fulcio_keyless_cert_at(
            ca_chain.as_bytes(),
            &payload_json,
            &ca_leaf_kp.sign(&payload_json).unwrap(),
            &policy,
            ca_root.as_bytes(),
            now_unix_secs(),
        )
        .is_err()
    );
    let (eku_root, eku_chain, eku_leaf_kp, _) = build_fulcio_chain(
        &der_utf8_string(issuer_url),
        false,
        false,
        &["https://github.com/fike/ibitus-os/rel"],
    );
    assert!(
        verify_fulcio_keyless_cert_at(
            eku_chain.as_bytes(),
            &payload_json,
            &eku_leaf_kp.sign(&payload_json).unwrap(),
            &policy,
            eku_root.as_bytes(),
            now_unix_secs(),
        )
        .is_err()
    );

    // Reject raw non-DER issuer v2 extension and substring issuer match.
    let (raw_root, raw_chain, raw_kp, _) = build_fulcio_chain(
        issuer_url.as_bytes(),
        false,
        true,
        &["https://github.com/fike/ibitus-os/rel"],
    );
    assert!(
        verify_fulcio_keyless_cert_at(
            raw_chain.as_bytes(),
            &payload_json,
            &raw_kp.sign(&payload_json).unwrap(),
            &policy,
            raw_root.as_bytes(),
            now_unix_secs(),
        )
        .is_err()
    );
    let sub_issuer_policy = CosignVerificationPolicy {
        certificate_oidc_issuer: "https://token.actions".to_owned(),
        ..policy.clone()
    };
    assert!(verify_cosign_policy(&manifest_digest, &bundle, &sub_issuer_policy, &trust).is_err());

    // Reject empty identity or issuer constraints.
    assert!(
        verify_fulcio_keyless_cert_at(
            chain_pem.as_bytes(),
            &payload_json,
            &sig,
            &CosignVerificationPolicy {
                certificate_identity_regexp: String::new(),
                ..policy
            },
            &trust.fulcio_ca_pem,
            now_unix_secs(),
        )
        .is_err()
    );

    assert!(decode_public_key_spki_der(b"not-a-pem").is_err());
}

#[tokio::test]
async fn streaming_writer_surfaces_disk_error_instead_of_closed_channel() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let body = vec![b'x'; 4096];
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let missing_parent_dst = dir.path().join("no-such-dir/artifact.bin");
    let err = OciHttpClient::default()
        .get_url_to_hashed_file(
            &format!("http://{addr}/artifact.bin"),
            65_536,
            &[],
            &missing_parent_dst,
        )
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        !msg.contains("terminated early"),
        "writer error was masked by channel close: {msg}"
    );
    assert!(
        msg.contains("No such file") || msg.contains("os error 2"),
        "unexpected disk error message: {msg}"
    );
    let _ = srv.await;
}

#[test]
fn resolves_cosign_policy_fail_closed_and_validates_http_urls_and_errors() {
    use super::client::{
        map_http1_error, parse_host_port, parse_nonzero_port, validate_request_components,
    };
    use super::cosign::resolve_effective_cosign_policy;

    // Keyed daemon minimum rejects missing, disabled, no-rekor, or mismatched key.
    let keyed_min = CosignVerificationPolicy {
        required: true,
        require_rekor_tlog: true,
        trusted_public_key_pem: b"pinned-key".to_vec(),
        certificate_oidc_issuer: "https://issuer.example".to_owned(),
        certificate_identity_regexp: "^https://github.com/fike/.*$".to_owned(),
    };
    assert!(resolve_effective_cosign_policy(Some(&keyed_min), None).is_err());
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyed_min),
            Some(&CosignVerificationPolicy {
                required: false,
                ..keyed_min.clone()
            })
        )
        .is_err()
    );
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyed_min),
            Some(&CosignVerificationPolicy {
                require_rekor_tlog: false,
                ..keyed_min.clone()
            })
        )
        .is_err()
    );
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyed_min),
            Some(&CosignVerificationPolicy {
                trusted_public_key_pem: b"other-key".to_vec(),
                ..keyed_min.clone()
            })
        )
        .is_err()
    );
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyed_min),
            Some(&CosignVerificationPolicy {
                certificate_oidc_issuer: "https://evil.example".to_owned(),
                ..keyed_min.clone()
            })
        )
        .is_err()
    );
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyed_min),
            Some(&CosignVerificationPolicy {
                certificate_identity_regexp: "^other$".to_owned(),
                ..keyed_min.clone()
            })
        )
        .is_err()
    );
    assert_eq!(
        resolve_effective_cosign_policy(Some(&keyed_min), Some(&keyed_min))
            .unwrap()
            .unwrap(),
        keyed_min
    );

    // Keyless daemon minimum rejects caller supplying a static trusted_public_key_pem.
    let keyless_min = CosignVerificationPolicy {
        required: true,
        require_rekor_tlog: true,
        trusted_public_key_pem: Vec::new(),
        certificate_oidc_issuer: "https://issuer.example".to_owned(),
        certificate_identity_regexp: String::new(),
    };
    assert!(
        resolve_effective_cosign_policy(
            Some(&keyless_min),
            Some(&CosignVerificationPolicy {
                trusted_public_key_pem: b"injected".to_vec(),
                ..keyless_min.clone()
            })
        )
        .is_err()
    );

    // validate_request_components error branches.
    assert!(validate_request_components("", 443, true, "/", &[]).is_err());
    assert!(validate_request_components("reg.example", 0, true, "/", &[]).is_err());
    assert!(validate_request_components("user@reg.example", 443, true, "/", &[]).is_err());
    assert!(validate_request_components("bad:ipv6", 443, true, "/", &[]).is_err());
    assert!(validate_request_components("reg.example", 80, false, "/", &[]).is_err());
    assert!(validate_request_components("127.0.0.1", 80, false, "relative", &[]).is_err());
    assert!(validate_request_components("127.0.0.1", 80, false, "/a#frag", &[]).is_err());
    assert!(validate_request_components("127.0.0.1", 80, false, "/", &[""]).is_err());
    assert!(validate_request_components("127.0.0.1", 80, false, "/", &["bad\r\nhdr"]).is_err());
    assert!(validate_request_components("::1", 5000, false, "/v2/", &["application/json"]).is_ok());

    // parse_http_url, parse_host_port, parse_nonzero_port edge cases.
    assert!(parse_http_url("").is_err());
    assert!(parse_http_url("ftp://example.com/a").is_err());
    assert!(parse_http_url("https://u:p@example.com/a").is_err());
    assert!(parse_http_url("https://example.com/a#frag").is_err());
    assert_eq!(
        parse_http_url("https://example.com").unwrap(),
        (true, "example.com".to_owned(), 443, "/".to_owned())
    );
    assert!(parse_host_port("[::1", 443).is_err());
    assert!(parse_host_port("[not-ipv6]", 443).is_err());
    assert!(parse_host_port("[::1]junk", 443).is_err());
    assert!(parse_host_port("host]", 443).is_err());
    assert!(parse_host_port(":80", 443).is_err());
    assert!(parse_host_port("a:b:c", 443).is_err());
    assert_eq!(
        parse_host_port("[::1]", 443).unwrap(),
        ("::1".to_owned(), 443)
    );
    assert_eq!(
        parse_host_port("[::1]:5000", 443).unwrap(),
        ("::1".to_owned(), 5000)
    );
    assert!(parse_nonzero_port("", "h:0").is_err());
    assert!(parse_nonzero_port("0", "h:0").is_err());
    assert!(parse_nonzero_port("abc", "h:abc").is_err());
    assert!(parse_nonzero_port("99999", "h:99999").is_err());
    assert_eq!(parse_nonzero_port("5000", "h:5000").unwrap(), 5000);

    // map_http1_error preserves PreconditionFailed vs Io mapping.
    assert!(matches!(
        map_http1_error(Http1Error::LimitExceeded("too big".to_owned())),
        StateError::PreconditionFailed(_)
    ));
    assert!(matches!(
        map_http1_error(Http1Error::UnexpectedStatus(404)),
        StateError::PreconditionFailed(_)
    ));
    assert!(matches!(
        map_http1_error(Http1Error::Io("eof".to_owned())),
        StateError::Io(_)
    ));
    assert!(matches!(
        map_http1_error(Http1Error::Timeout("late".to_owned())),
        StateError::Io(_)
    ));
    assert!(matches!(
        map_http1_error(Http1Error::Protocol("bad".to_owned())),
        StateError::Io(_)
    ));
}

#[test]
fn canonicalizes_jcs_decodes_der_utf8_and_validates_simple_patterns() {
    use super::cosign::decode_der_utf8_string;

    // JCS covers nested objects with UTF-16 key ordering, arrays, bools, null, ints, and escapes.
    let val = serde_json::json!({
        "z": [true, false, null, 42, "a\"b\\c\n\t\r"],
        "a": { "b": 1, "a": 2 }
    });
    assert_eq!(
        canonicalize_jcs(&val).unwrap(),
        r#"{"a":{"a":2,"b":1},"z":[true,false,null,42,"a\"b\\c\n\t\r"]}"#
    );

    // DER UTF8String: short form, 0x81 long form, 0x82 long form, and strict rejections.
    let mut long_81 = vec![0x0C, 0x81, 130];
    long_81.extend(std::iter::repeat_n(b'a', 130));
    assert_eq!(decode_der_utf8_string(&long_81).unwrap().len(), 130);

    let mut long_82 = vec![0x0C, 0x82, 0x01, 0x04];
    long_82.extend(std::iter::repeat_n(b'b', 260));
    assert_eq!(decode_der_utf8_string(&long_82).unwrap().len(), 260);

    assert_eq!(
        decode_der_utf8_string(&[0x0C, 0x02, b'o', b'k']).unwrap(),
        "ok"
    );
    for bad in [
        &[0x04, 0x01, b'a'][..],
        &[0x0C][..],
        &[0x0C, 0x81][..],
        &[0x0C, 0x81, 0x7F][..],
        &[0x0C, 0x82, 0x00][..],
        &[0x0C, 0x82, 0x00, 0xFF][..],
        &[0x0C, 0x83, 0x01, 0x00, 0x00][..],
        &[0x0C, 0x03, b'o', b'k'][..],
        &[0x0C, 0x02, 0xFF, 0xFE][..],
    ] {
        assert!(
            decode_der_utf8_string(bad).is_err(),
            "should reject {bad:?}"
        );
    }

    // Pattern matching: empty, escaped dot, invalid escapes/tokens, double wildcard.
    assert!(!matches_simple_pattern("", "a"));
    assert!(!matches_simple_pattern("a", ""));
    assert!(matches_simple_pattern(
        r"^https://a\.b/.*\.sig$",
        "https://a.b/x.sig"
    ));
    assert!(!matches_simple_pattern(r"^a\x$", "ax"));
    assert!(!matches_simple_pattern("^a.*b.*c$", "abc"));
    for bad in ["a+b", "a?b", "a[0]b", "a|b", "(ab)", "{1}"] {
        assert!(!matches_simple_pattern(bad, "ab"), "should reject {bad}");
    }
}

#[test]
fn covers_cosign_policy_rekor_and_spki_pem_rejection_branches() {
    use super::cosign::{decode_public_key_spki_der, validate_rekor_bundle, verify_spki_signature};

    let begin_pub = concat!("-----BEGIN ", "PUBLIC KEY-----");
    let end_pub = concat!("-----END ", "PUBLIC KEY-----");

    // decode_public_key_spki_der strict rejections.
    assert!(decode_public_key_spki_der(&[0xFF, 0xFE]).is_err());
    assert!(decode_public_key_spki_der(b"garbage").is_err());
    assert!(decode_public_key_spki_der(format!("{begin_pub}\nAAAA\n").as_bytes()).is_err());
    assert!(decode_public_key_spki_der(format!("{begin_pub}\n{end_pub}\n").as_bytes()).is_err());
    assert!(
        decode_public_key_spki_der(format!("{begin_pub}\n!!!\n{end_pub}\n").as_bytes()).is_err()
    );
    assert!(verify_spki_signature(&[0x30; 10], b"p", b"s").is_err());

    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pub_pem = kp.public_key_pem().into_bytes();
    let spki = decode_public_key_spki_der(&pub_pem).unwrap();
    let log_id = sha256_hex_lower(&spki);
    let want_digest = format!("sha256:{}", "a".repeat(64));
    let good_payload = serde_json::json!({
        "critical": {
            "type": "cosign container image signature",
            "image": { "docker-manifest-digest": want_digest }
        }
    })
    .to_string()
    .into_bytes();
    let trust = CosignTrustConfig {
        fulcio_ca_pem: Vec::new(),
        rekor_pubkeys_pem: vec![pub_pem.clone()],
        min_policy: None,
    };
    let policy_keyed = CosignVerificationPolicy {
        required: true,
        trusted_public_key_pem: pub_pem.clone(),
        require_rekor_tlog: false,
        ..Default::default()
    };

    // Payload JSON, type, digest, signature base64, and missing cert_pem errors.
    let bad_bundle = |payload: Vec<u8>, sig: &str, cert: Option<String>| CosignSignatureBundle {
        payload_json: payload,
        signature_b64: sig.to_owned(),
        cert_pem: cert,
        rekor_bundle_json: None,
    };
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(b"{bad".to_vec(), "AA==", None),
            &policy_keyed,
            &trust
        )
        .is_err()
    );
    let wrong_type = serde_json::json!({"critical": {"type": "other"}})
        .to_string()
        .into_bytes();
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(wrong_type, "AA==", None),
            &policy_keyed,
            &trust
        )
        .is_err()
    );
    let wrong_dig = serde_json::json!({
        "critical": {
            "type": "cosign container image signature",
            "image": { "docker-manifest-digest": format!("sha256:{}", "b".repeat(64)) }
        }
    })
    .to_string()
    .into_bytes();
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(wrong_dig, "AA==", None),
            &policy_keyed,
            &trust
        )
        .is_err()
    );
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(good_payload.clone(), "!!!", None),
            &policy_keyed,
            &trust
        )
        .is_err()
    );
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(good_payload.clone(), &STANDARD.encode([0x30u8; 8]), None),
            &policy_keyed,
            &trust
        )
        .is_err()
    );
    let policy_keyless = CosignVerificationPolicy {
        required: true,
        require_rekor_tlog: false,
        ..Default::default()
    };
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(good_payload.clone(), &STANDARD.encode([0x30u8; 8]), None),
            &policy_keyless,
            &trust
        )
        .is_err()
    );
    assert!(
        verify_cosign_policy(
            &want_digest,
            &bad_bundle(
                good_payload.clone(),
                &STANDARD.encode([0x30u8; 8]),
                Some("not-a-cert".to_owned())
            ),
            &policy_keyless,
            &trust
        )
        .is_err()
    );

    // Rekor bundle structural error branches.
    assert!(validate_rekor_bundle(None, &[], b"p", b"s", &spki, None).is_err());
    assert!(
        validate_rekor_bundle(None, &trust.rekor_pubkeys_pem, b"p", b"s", &spki, None).is_err()
    );
    let big_rekor = "x".repeat(MAX_REKOR_BUNDLE_BYTES + 1);
    assert!(
        validate_rekor_bundle(
            Some(&big_rekor),
            &trust.rekor_pubkeys_pem,
            b"p",
            b"s",
            &spki,
            None
        )
        .is_err()
    );
    for raw in [
        "{bad".to_owned(),
        serde_json::json!({}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "!!!"}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA=="}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": "short"}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": log_id, "integratedTime": 0}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": log_id, "integratedTime": 1, "logIndex": -1}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": log_id, "integratedTime": 1, "logIndex": 0}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": "0".repeat(64), "integratedTime": 1, "logIndex": 0, "body": "AA=="}}).to_string(),
        serde_json::json!({"SignedEntryTimestamp": "AA==", "Payload": {"logID": log_id, "integratedTime": 1, "logIndex": 0, "body": "AA=="}}).to_string(),
    ] {
        assert!(
            validate_rekor_bundle(Some(&raw), &trust.rekor_pubkeys_pem, b"p", b"s", &spki, None)
                .is_err(),
            "raw={raw}"
        );
    }

    // Valid Rekor SET signature wrapping invalid/mismatched body entries.
    let rekor_sig_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let rekor_pkcs8 = rekor_sig_kp.serialize_der();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let signer = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &rekor_pkcs8,
    )
    .unwrap();
    let r_pub_pem = rekor_sig_kp.public_key_pem().into_bytes();
    let r_spki = decode_public_key_spki_der(&r_pub_pem).unwrap();
    let r_log_id = sha256_hex_lower(&r_spki);
    let r_keys = vec![r_pub_pem];
    for bad_body in [
        "!!!".to_owned(),
        STANDARD.encode(b"{bad"),
        STANDARD.encode(serde_json::json!({"kind": "intoto"}).to_string()),
        STANDARD.encode(
            serde_json::json!({
                "kind": "hashedrekord",
                "spec": {"data": {"hash": {"algorithm": "sha256", "value": "0".repeat(64)}}}
            })
            .to_string(),
        ),
        STANDARD.encode(
            serde_json::json!({
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": sha256_hex_lower(b"p")}},
                    "signature": {"content": STANDARD.encode(b"wrong")}
                }
            })
            .to_string(),
        ),
        STANDARD.encode(
            serde_json::json!({
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": sha256_hex_lower(b"p")}},
                    "signature": {
                        "content": STANDARD.encode(b"s"),
                        "publicKey": {"content": STANDARD.encode(&pub_pem)}
                    }
                }
            })
            .to_string(),
        ),
    ] {
        let p_obj = serde_json::json!({
            "logID": r_log_id,
            "integratedTime": 1_700_000_000i64,
            "logIndex": 1,
            "body": bad_body,
        });
        let canon = canonicalize_jcs(&p_obj).unwrap();
        let set = signer.sign(&rng, canon.as_bytes()).unwrap();
        let bundle = serde_json::json!({
            "SignedEntryTimestamp": STANDARD.encode(set.as_ref()),
            "Payload": p_obj,
        })
        .to_string();
        assert!(validate_rekor_bundle(Some(&bundle), &r_keys, b"p", b"s", &r_spki, None).is_err());
    }
}
