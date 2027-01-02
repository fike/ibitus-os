// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `NodeConfig` validation, sysctl allowlist, policy bundles, break-glass, and sagas.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;

use super::*;

fn test_signer(key_id: &str) -> (Ed25519KeyPair, PolicyTrustAnchors) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut signers = BTreeMap::new();
    let raw_pub: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    signers.insert(key_id.to_owned(), raw_pub);
    (kp, PolicyTrustAnchors::from_signers(signers))
}

fn sign_bundle(
    key_id: &str,
    kp: &Ed25519KeyPair,
    node_id: &str,
    revision: u64,
    policy_cedar: &str,
    times: (u64, u64),
    requires_break_glass: bool,
) -> SignedPolicyBundle {
    let msg = canonical_policy_bundle_signing_message(
        "ibitus.internal",
        node_id,
        revision,
        policy_cedar,
        times.0,
        times.1,
        requires_break_glass,
    )
    .unwrap();
    let sig = kp.sign(&msg);
    SignedPolicyBundle {
        revision,
        policy_cedar: policy_cedar.to_owned(),
        signer_key_id: key_id.to_owned(),
        signature_algorithm: "ed25519".to_owned(),
        signature: sig.as_ref().to_vec(),
        issued_unix_ms: times.0,
        expires_unix_ms: times.1,
        break_glass_approvals: Vec::new(),
    }
}

fn sign_bundle_default(
    key_id: &str,
    kp: &Ed25519KeyPair,
    revision: u64,
    policy_cedar: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
) -> SignedPolicyBundle {
    sign_bundle(
        key_id,
        kp,
        "node-1",
        revision,
        policy_cedar,
        (issued_unix_ms, expires_unix_ms),
        false,
    )
}

#[test]
fn sysctl_allowlist_permits_bounded_keys_and_rejects_security_critical_and_symlinks() {
    assert_eq!(
        validate_sysctl_entry("net.ipv4.ip_forward", "1").unwrap(),
        1
    );
    assert_eq!(
        validate_sysctl_entry("net.ipv4.conf.all.rp_filter", "2").unwrap(),
        2
    );
    assert!(validate_sysctl_entry("net.ipv4.conf.all.rp_filter", "3").is_err());
    assert_eq!(
        validate_sysctl_entry("net.bridge.bridge-nf-call-iptables", "1").unwrap(),
        1
    );
    assert!(validate_sysctl_entry("net.bridge.bridge-nf-call-iptables", "2").is_err());
    assert_eq!(
        validate_sysctl_entry("net.bridge.bridge-nf-call-ip6tables", "1").unwrap(),
        1
    );
    assert!(validate_sysctl_entry("net.bridge.bridge-nf-call-ip6tables", "2").is_err());
    assert_eq!(validate_sysctl_entry("vm.swappiness", "10").unwrap(), 10);
    assert_eq!(
        validate_sysctl_entry("vm.max_map_count", "262144").unwrap(),
        262_144
    );
    assert!(validate_sysctl_entry("net.ipv4.ip_forward", "2").is_err());
    assert!(validate_sysctl_entry("vm.swappiness", "101").is_err());
    assert!(validate_sysctl_entry("vm.swappiness", "-1").is_err());
    assert!(validate_sysctl_entry("vm.swappiness", " 10").is_err());

    for forbidden in [
        "kernel.io_uring_disabled",
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "kernel.unprivileged_bpf_disabled",
        "kernel.modules_disabled",
        "kernel.sysrq",
        "kernel.core_pattern",
        "kernel.modprobe",
        "../vm.swappiness",
        "net/ipv4/ip_forward",
    ] {
        assert!(
            validate_sysctl_entry(forbidden, "1").is_err(),
            "must reject {forbidden}"
        );
    }

    let dir = tempdir().unwrap();
    let target = dir.path().join("outside");
    fs::write(&target, "0\n").unwrap();
    fs::create_dir_all(dir.path().join("proc/sys/net/ipv4")).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("proc/sys/net/ipv4/ip_forward")).unwrap();
    assert!(read_sysctl_value(dir.path(), "net.ipv4.ip_forward").is_err());
    assert!(write_sysctl_value(dir.path(), "net.ipv4.ip_forward", "1").is_err());
}

#[test]
fn base64_and_trust_anchors_roundtrip_and_validate() {
    let payload = b"ibitus-ed25519-test-payload";
    let enc = encode_base64_standard(payload);
    assert_eq!(enc, STANDARD.encode(payload));
    assert_eq!(decode_base64_standard(&enc).unwrap(), payload);

    let dir = tempdir().unwrap();
    let (kp, expected_anchors) = test_signer("pol-1");
    let anchors_path = dir.path().join("anchors.json");
    fs::write(
        &anchors_path,
        serde_json::json!({
            "signers": {
                "pol-1": STANDARD.encode(kp.public_key().as_ref()),
            }
        })
        .to_string(),
    )
    .unwrap();
    let loaded = PolicyTrustAnchors::load_from_path(&anchors_path).unwrap();
    assert_eq!(loaded, expected_anchors);

    let link_path = dir.path().join("anchors-link.json");
    std::os::unix::fs::symlink(&anchors_path, &link_path).unwrap();
    assert!(PolicyTrustAnchors::load_from_path(&link_path).is_err());
}

#[test]
fn policy_bundle_verification_enforces_anchors_signatures_revisions_and_immutable_forbids() {
    let (kp, anchors) = test_signer("pol-k1");
    let now = 1_750_000_000_000u64;
    let bundle = sign_bundle_default(
        "pol-k1",
        &kp,
        1,
        "permit(principal, action == Ibitus::Action::\"NodeRead\", resource is Ibitus::Node);",
        now - 1_000,
        now + 60_000,
    );

    // Unconfigured anchors fail closed (FailedPrecondition).
    let err_no_anchors = validate_and_compile_policy_bundle(
        &bundle,
        &PolicyTrustAnchors::default(),
        "ibitus.internal",
        "node-1",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_no_anchors.code(), tonic::Code::FailedPrecondition);

    // Valid bundle compiles and preserves IMMUTABLE_FORBID_POLICY_SRC invariants.
    let eval =
        validate_and_compile_policy_bundle(&bundle, &anchors, "ibitus.internal", "node-1", 0, now)
            .unwrap();
    let op = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap();
    let sys_cotis = TargetResource::system_cotis("oquenad", "ibitus.internal");
    assert!(
        !eval
            .authorize_spiffe_principal(
                &op,
                Action::CotisDebug,
                &sys_cotis,
                RequestContext::with_ttl(60),
            )
            .unwrap()
            .allowed
    );

    // Cross-node and cross-trust-domain replay fail signature verification.
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "other-node",
            0,
            now,
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        validate_and_compile_policy_bundle(&bundle, &anchors, "other.internal", "node-1", 0, now,)
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // Rollback revision (<= active) rejected.
    let err_rev =
        validate_and_compile_policy_bundle(&bundle, &anchors, "ibitus.internal", "node-1", 1, now)
            .unwrap_err();
    assert_eq!(err_rev.code(), tonic::Code::FailedPrecondition);

    // Expired bundle rejected.
    let err_exp = validate_and_compile_policy_bundle(
        &bundle,
        &anchors,
        "ibitus.internal",
        "node-1",
        0,
        now + 120_000,
    )
    .unwrap_err();
    assert_eq!(err_exp.code(), tonic::Code::FailedPrecondition);

    // Future issued_unix_ms beyond MAX_CLOCK_SKEW_MS rejected.
    let future_bundle = sign_bundle_default(
        "pol-k1",
        &kp,
        1,
        "",
        now + MAX_CLOCK_SKEW_MS + 1,
        now + MAX_CLOCK_SKEW_MS + 60_000,
    );
    assert_eq!(
        validate_and_compile_policy_bundle(
            &future_bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            0,
            now,
        )
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );

    // Stripping break_glass_approvals from a bundle signed with requires_break_glass=true fails.
    let bg_signed = sign_bundle(
        "pol-k1",
        &kp,
        "node-1",
        3,
        "",
        (now - 1_000, now + 60_000),
        true,
    );
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bg_signed,
            &anchors,
            "ibitus.internal",
            "node-1",
            0,
            now,
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    // Tampered policy_cedar fails Ed25519 signature check.
    let mut tampered = bundle.clone();
    tampered.policy_cedar.push_str("\n// tampered");
    let err_sig = validate_and_compile_policy_bundle(
        &tampered,
        &anchors,
        "ibitus.internal",
        "node-1",
        0,
        now,
    )
    .unwrap_err();
    assert_eq!(err_sig.code(), tonic::Code::PermissionDenied);

    // Bundle trying to permit System Cotis debug still cannot bypass IMMUTABLE_FORBID_POLICY_SRC.
    let bypass = sign_bundle_default(
        "pol-k1",
        &kp,
        2,
        "permit(principal, action == Ibitus::Action::\"CotisDebug\", resource is Ibitus::Cotis);",
        now - 1_000,
        now + 60_000,
    );
    let bypass_eval =
        validate_and_compile_policy_bundle(&bypass, &anchors, "ibitus.internal", "node-1", 1, now)
            .unwrap();
    assert!(
        !bypass_eval
            .authorize_spiffe_principal(
                &op,
                Action::CotisDebug,
                &sys_cotis,
                RequestContext::with_ttl(60),
            )
            .unwrap()
            .allowed
    );
}

#[test]
fn break_glass_verification_counts_only_verified_distinct_same_domain_approvers() {
    let dir = tempdir().unwrap();
    let pkcs_pol = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp_pol = Ed25519KeyPair::from_pkcs8(pkcs_pol.as_ref()).unwrap();
    let pkcs1 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp1 = Ed25519KeyPair::from_pkcs8(pkcs1.as_ref()).unwrap();
    let pkcs2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp2 = Ed25519KeyPair::from_pkcs8(pkcs2.as_ref()).unwrap();

    let signers = BTreeMap::from([(
        "pol-root".to_owned(),
        kp_pol.public_key().as_ref().try_into().unwrap(),
    )]);
    let bg_approvers = BTreeMap::from([
        (
            "op-alice".to_owned(),
            BreakGlassApproverKey {
                spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
                public_key: kp1.public_key().as_ref().try_into().unwrap(),
            },
        ),
        (
            "op-alice-alias".to_owned(),
            BreakGlassApproverKey {
                spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
                public_key: kp1.public_key().as_ref().try_into().unwrap(),
            },
        ),
        (
            "op-bob".to_owned(),
            BreakGlassApproverKey {
                spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/bob").unwrap(),
                public_key: kp2.public_key().as_ref().try_into().unwrap(),
            },
        ),
        (
            "pol-reused".to_owned(),
            BreakGlassApproverKey {
                spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/carol").unwrap(),
                public_key: kp_pol.public_key().as_ref().try_into().unwrap(),
            },
        ),
    ]);
    let anchors = PolicyTrustAnchors::from_keyrings(signers, bg_approvers);

    let now = now_unix_ms();
    let mut bundle = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        5,
        "",
        (now - 5_000, now + 300_000),
        true,
    );

    let mk_approval = |target_bundle: &SignedPolicyBundle,
                       td_node: (&str, &str),
                       path: &str,
                       key_id: &str,
                       ticket_id: &str,
                       approved_ms: u64,
                       kp: &Ed25519KeyPair| {
        let (spiffe_td, node_id) = td_node;
        let full = format!("spiffe://{spiffe_td}{path}");
        let msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
            trust_domain: spiffe_td,
            node_id,
            revision: target_bundle.revision,
            policy_cedar: &target_bundle.policy_cedar,
            issued_unix_ms: target_bundle.issued_unix_ms,
            expires_unix_ms: target_bundle.expires_unix_ms,
            approver_spiffe: &full,
            key_id,
            ticket_id,
            approved_unix_ms: approved_ms,
        })
        .unwrap();
        BreakGlassApproval {
            approver: Some(ProtoSpiffeId {
                trust_domain: spiffe_td.to_owned(),
                path: path.to_owned(),
            }),
            key_id: key_id.to_owned(),
            ticket_id: ticket_id.to_owned(),
            approved_unix_ms: approved_ms,
            signature: kp.sign(&msg).as_ref().to_vec(),
        }
    };

    let a_alice = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/operator/alice",
        "op-alice",
        "INC-100",
        now - 1_000,
        &kp1,
    );
    let a_alice_alias = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/operator/alice-2",
        "op-alice-alias",
        "INC-100",
        now - 1_000,
        &kp1,
    );
    let a_bob = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/operator/bob",
        "op-bob",
        "INC-100",
        now - 1_000,
        &kp2,
    );
    let a_xdomain = mk_approval(
        &bundle,
        ("evil.internal", "node-1"),
        "/role/operator/mallory",
        "op-bob",
        "INC-100",
        now - 1_000,
        &kp2,
    );
    let a_wrong_node = mk_approval(
        &bundle,
        ("ibitus.internal", "other-node"),
        "/role/operator/bob",
        "op-bob",
        "INC-100",
        now - 1_000,
        &kp2,
    );
    let a_non_operator = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/auditor/bob",
        "op-bob",
        "INC-100",
        now - 1_000,
        &kp2,
    );
    let a_signer_key_reused = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/operator/bob",
        "pol-reused",
        "INC-100",
        now - 1_000,
        &kp_pol,
    );
    let a_stale = mk_approval(
        &bundle,
        ("ibitus.internal", "node-1"),
        "/role/operator/bob",
        "op-bob",
        "INC-100",
        now - MAX_BREAK_GLASS_APPROVAL_AGE_MS - 1_000,
        &kp2,
    );
    let mut a_forged = a_bob.clone();
    a_forged.signature[0] ^= 0xFF;

    assert!(
        verify_single_break_glass_approval(
            &a_alice,
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            now
        )
        .is_some()
    );
    assert!(
        verify_single_break_glass_approval(
            &a_bob,
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-1",
            now
        )
        .is_some()
    );
    for bad in [
        &a_xdomain,
        &a_wrong_node,
        &a_non_operator,
        &a_signer_key_reused,
        &a_stale,
        &a_forged,
    ] {
        assert!(
            verify_single_break_glass_approval(
                bad,
                &bundle,
                &anchors,
                "ibitus.internal",
                "node-1",
                now
            )
            .is_none()
        );
    }

    let store = Arc::new(InMemorySagaStore::new());
    let state = NodeState::new_synthetic("node-1", "ibitus.internal", SagaRunner::new(store))
        .unwrap()
        .with_state_dir(dir.path().join("state"))
        .with_policy_trust_anchors(anchors);
    let mut ext = tonic::Extensions::new();
    ext.insert(crate::tls::PeerIdentity::from_spiffe_id(
        SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
    ));

    // Alias-key Sybil (same pubkey under two key_ids + two SPIFFE IDs) counts as 1 -> denied!
    bundle.break_glass_approvals = vec![
        a_alice.clone(),
        a_alice_alias,
        a_forged,
        a_xdomain,
        a_non_operator,
        a_signer_key_reused,
        a_stale,
    ];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &bundle, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // Over MAX_BREAK_GLASS_APPROVALS rejected before Ed25519 verification.
    let mut too_many = bundle.clone();
    too_many.break_glass_approvals = vec![a_alice.clone(); MAX_BREAK_GLASS_APPROVALS + 1];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &too_many, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );

    // Two distinct verified approvers within TTL -> Cedar allows!
    bundle.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
    let verified = authorize_break_glass_if_present(&state, &ext, &bundle, now, false).unwrap();
    assert_eq!(verified.len(), 2);

    // Persisting replay store blocks replaying INC-100 on any subsequent check.
    record_break_glass_replay(
        &state.state_dir,
        &verified,
        bundle.revision,
        bundle.expires_unix_ms,
        now,
    )
    .unwrap();
    let replay_mode = fs::metadata(break_glass_replay_path(&state.state_dir))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(replay_mode, 0o600);
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &bundle, now, false)
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    // Exact 900_000 ms (900.000s) is accepted.
    let mut exact_900s = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        6,
        "",
        (now - 5_000, now - 5_000 + 900_000),
        true,
    );
    exact_900s.break_glass_approvals = vec![
        mk_approval(
            &exact_900s,
            ("ibitus.internal", "node-1"),
            "/role/operator/alice",
            "op-alice",
            "INC-101",
            now - 1_000,
            &kp1,
        ),
        mk_approval(
            &exact_900s,
            ("ibitus.internal", "node-1"),
            "/role/operator/bob",
            "op-bob",
            "INC-101",
            now - 1_000,
            &kp2,
        ),
    ];
    authorize_break_glass_if_present(&state, &ext, &exact_900s, now, true).unwrap();

    // Regression test: 900_500 ms (> 900s) MUST round up to 901s and be rejected by Cedar!
    let mut over_900s_subsec = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        7,
        "",
        (now - 5_000, now - 5_000 + 900_500),
        true,
    );
    over_900s_subsec.break_glass_approvals = vec![
        mk_approval(
            &over_900s_subsec,
            ("ibitus.internal", "node-1"),
            "/role/operator/alice",
            "op-alice",
            "INC-102",
            now - 1_000,
            &kp1,
        ),
        mk_approval(
            &over_900s_subsec,
            ("ibitus.internal", "node-1"),
            "/role/operator/bob",
            "op-bob",
            "INC-102",
            now - 1_000,
            &kp2,
        ),
    ];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &over_900s_subsec, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // Future issued_unix_ms beyond clock skew cannot bypass the 900s TTL check.
    let mut future_bg = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        8,
        "",
        (now + 60_000, now + 600_000),
        true,
    );
    future_bg.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &future_bg, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );

    // Expired or inverted break-glass timestamps fail closed.
    let mut expired_bg = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        9,
        "",
        (now - 10_000, now - 1_000),
        true,
    );
    expired_bg.break_glass_approvals = vec![a_alice.clone(), a_bob.clone()];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &expired_bg, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    let mut inverted_bg = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-1",
        10,
        "",
        (now + 20_000, now + 10_000),
        true,
    );
    inverted_bg.break_glass_approvals = vec![a_alice, a_bob];
    assert_eq!(
        authorize_break_glass_if_present(&state, &ext, &inverted_bg, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );

    let no_anchor_state = NodeState::new_synthetic(
        "node-no-anc",
        "ibitus.internal",
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap();
    assert_eq!(
        authorize_break_glass_if_present(&no_anchor_state, &ext, &exact_900s, now, true)
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    // Keyring loader rejects wrapper containing only signers when loading break-glass keyring.
    let only_signers_path = dir.path().join("only-signers.json");
    fs::write(
        &only_signers_path,
        serde_json::json!({
            "signers": { "pol-root": STANDARD.encode(kp_pol.public_key().as_ref()) }
        })
        .to_string(),
    )
    .unwrap();
    assert!(PolicyTrustAnchors::load_break_glass_from_path(&only_signers_path).is_err());

    let bg_only_path = dir.path().join("bg-approvers.json");
    fs::write(
        &bg_only_path,
        serde_json::json!({
            "break_glass_approvers": {
                "op-alice": {
                    "spiffe_id": "spiffe://ibitus.internal/role/operator/alice",
                    "public_key": STANDARD.encode(kp1.public_key().as_ref())
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        PolicyTrustAnchors::load_break_glass_from_path(&bg_only_path)
            .unwrap()
            .len(),
        1
    );

    // Legacy unbound string-only break-glass keyring must be rejected (M4).
    let legacy_bg_path = dir.path().join("bg-legacy.json");
    fs::write(
        &legacy_bg_path,
        serde_json::json!({
            "break_glass_approvers": { "op-alice": STANDARD.encode(kp1.public_key().as_ref()) }
        })
        .to_string(),
    )
    .unwrap();
    assert!(PolicyTrustAnchors::load_break_glass_from_path(&legacy_bg_path).is_err());
}

#[test]
fn validates_node_config_fields_and_drifts_thoroughly() {
    let store = Arc::new(InMemorySagaStore::new());
    let state =
        NodeState::new_synthetic("node-01", "ibitus.internal", SagaRunner::new(store)).unwrap();

    let base_cfg = || NodeConfig {
        schema_version: 1,
        node_id: "node-01".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sysctls: vec![SysctlEntry {
            key: "vm.swappiness".to_owned(),
            value: "10".to_owned(),
        }],
        interfaces: vec![NodeConfigInterface {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
            vlan_id: 0,
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: vec!["1.1.1.1".to_owned()],
        }],
        wireguard_peers: vec![NodeConfigWireGuardPeer {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: STANDARD.encode([9u8; 32]),
            endpoint: "[::1]:51820".to_owned(),
            allowed_ips: vec!["fd00::/64".to_owned()],
            persistent_keepalive_secs: 25,
        }],
        volumes: vec![NodeConfigVolume {
            volume_id: "vol-1".to_owned(),
            size_bytes: 4096,
        }],
        policy_bundle: None,
    };

    validate_node_config(&base_cfg(), &state).unwrap();

    let mut bad = base_cfg();
    bad.schema_version = 2;
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.node_id = "other".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.trust_domain = "other.internal".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.sysctls.push(bad.sysctls[0].clone());
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces[0].name = "../eth0".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces.push(bad.interfaces[0].clone());
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces[0].mtu = 100;
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces[0].vlan_id = 5000;
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces[0].cidr_addrs = vec!["10.0.0.1/33".to_owned()];
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.interfaces[0].dns_servers = vec!["not-an-ip".to_owned()];
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.wireguard_peers[0].peer_public_key_b64 =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.wireguard_peers[0].endpoint = "bad..host:51820".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.wireguard_peers[0].endpoint = "10.0.0.1:0".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.wireguard_peers[0].persistent_keepalive_secs = 70_000;
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.wireguard_peers.push(bad.wireguard_peers[0].clone());
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.volumes[0].volume_id = "Bad/Vol".to_owned();
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.volumes[0].size_bytes = 0;
    assert!(validate_node_config(&bad, &state).is_err());

    let mut bad = base_cfg();
    bad.volumes.push(bad.volumes[0].clone());
    assert!(validate_node_config(&bad, &state).is_err());

    // Exercise interface, WireGuard, and volume drift helpers.
    let mut drifts = Vec::new();
    let des_ifaces = vec![
        NodeConfigInterface {
            name: "eth0".to_owned(),
            mtu: 1400,
            cidr_addrs: vec!["10.0.2.16/24".to_owned()],
            vlan_id: 0,
            dhcp_v4: true,
            slaac_v6: true,
            dns_servers: vec!["9.9.9.9".to_owned()],
        },
        NodeConfigInterface {
            name: "eth1".to_owned(),
            mtu: 1500,
            cidr_addrs: vec![],
            vlan_id: 100,
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: vec![],
        },
    ];
    let live_ifaces = vec![NetworkInterface {
        name: "eth0".to_owned(),
        ifindex: 2,
        up: true,
        mtu: 1500,
        cidr_addrs: vec!["10.0.2.15/24".to_owned()],
    }];
    compute_interface_drifts(&des_ifaces, &live_ifaces, None, &mut drifts);
    assert!(drifts.iter().any(|d| d.field_path == "interfaces.eth0.mtu"));
    assert!(
        drifts
            .iter()
            .any(|d| d.field_path == "interfaces.eth0.cidr_addrs")
    );
    assert!(
        drifts
            .iter()
            .any(|d| d.field_path == "interfaces.eth0.dynamic")
    );
    assert!(drifts.iter().any(|d| d.field_path == "interfaces.eth1"));

    let mut wg_drifts = Vec::new();
    let peer_k = STANDARD.encode([3u8; 32]);
    let prev_cfg = PersistedNodeConfig {
        wireguard_peers: vec![PersistedWgPeer {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: peer_k.clone(),
            endpoint: "198.51.100.1:51820".to_owned(),
            allowed_ips: vec!["10.0.0.0/8".to_owned()],
            persistent_keepalive_secs: 25,
        }],
        ..PersistedNodeConfig::default()
    };
    let upd_peers = vec![NodeConfigWireGuardPeer {
        interface_name: "wg0".to_owned(),
        peer_public_key_b64: peer_k,
        endpoint: "198.51.100.2:51820".to_owned(),
        allowed_ips: vec!["10.0.0.0/8".to_owned()],
        persistent_keepalive_secs: 25,
    }];
    compute_wireguard_drifts(&upd_peers, Some(&prev_cfg), &mut wg_drifts);
    assert_eq!(wg_drifts.len(), 1);
    assert_eq!(wg_drifts[0].action, "update");

    let mut vol_drifts = Vec::new();
    compute_volume_drifts(
        &[NodeConfigVolume {
            volume_id: "vol-1".to_owned(),
            size_bytes: 8192,
        }],
        &[VolumeRecord {
            volume_id: "vol-1".to_owned(),
            size_bytes: 4096,
            mount_path: "/var/lib/ibitus/volumes/vol-1".to_owned(),
            encrypted: true,
        }],
        &mut vol_drifts,
    );
    assert_eq!(vol_drifts[0].action, "mismatch");
}

#[test]
fn exercises_base64_hex_policy_bundle_errors_and_recovery_compensation() {
    // Base64 1-pad, 2-pad, empty, and negative paths + hex Ed25519 decoding.
    for sample in [&b""[..], &b"a"[..], &b"ab"[..], &b"abc"[..], &b"abcd"[..]] {
        let enc = encode_base64_standard(sample);
        assert_eq!(enc, STANDARD.encode(sample));
        assert_eq!(decode_base64_standard(&enc).unwrap(), sample);
    }
    for bad_b64 in ["abc", "====", "ab=a", "AR==", "AAB=", "ab$d"] {
        assert!(decode_base64_standard(bad_b64).is_err(), "{bad_b64}");
    }
    let hex_key = "ab".repeat(32);
    assert_eq!(decode_ed25519_pubkey(&hex_key).unwrap(), [0xABu8; 32]);
    assert!(decode_ed25519_pubkey("zz").is_err());

    // Policy bundle validation edge cases.
    let (kp, anchors) = test_signer("pol-k1");
    let now = now_unix_ms();
    let mut bundle = sign_bundle(
        "pol-k1",
        &kp,
        "node-rec",
        1,
        "",
        (now - 1000, now + 60_000),
        false,
    );
    bundle.signature_algorithm = "rsa".to_owned();
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );

    bundle.signature_algorithm = "ed25519".to_owned();
    bundle.signer_key_id = "missing".to_owned();
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    bundle.signer_key_id = "pol-k1".to_owned();
    bundle.signature = vec![1, 2, 3];
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bundle,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );

    let mut zero_exp = sign_bundle("pol-k1", &kp, "node-rec", 1, "", (now - 1000, 0), false);
    assert_eq!(
        validate_and_compile_policy_bundle(
            &zero_exp,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );
    zero_exp.issued_unix_ms = now + 20_000;
    zero_exp.expires_unix_ms = now + 10_000;
    assert_eq!(
        validate_and_compile_policy_bundle(
            &zero_exp,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );

    let bad_cedar = sign_bundle(
        "pol-k1",
        &kp,
        "node-rec",
        2,
        "not valid cedar {",
        (now - 1000, now + 60_000),
        false,
    );
    assert_eq!(
        validate_and_compile_policy_bundle(
            &bad_cedar,
            &anchors,
            "ibitus.internal",
            "node-rec",
            0,
            now
        )
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );

    // atomic_write_bytes_0600 rejects oversized payloads before touching disk.
    let dir = tempdir().unwrap();
    let oversized_path = dir.path().join("too-big.json");
    let oversized = vec![b'x'; MAX_PERSISTED_CONFIG_BYTES + 1];
    assert!(atomic_write_bytes_0600(&oversized_path, &oversized).is_err());
    assert!(!oversized_path.exists());

    // InstallPolicyBundleStep prepare captures pre-mutation state BEFORE execute/StepStarted,
    // and compensate restores previous policy file, revision floor, and expiry.
    let state_dir = dir.path().join("state");
    let sysroot = dir.path().join("sysroot");
    let store = Arc::new(InMemorySagaStore::new());
    let state = Arc::new(
        NodeState::new_synthetic("node-rec", "ibitus.internal", SagaRunner::new(store))
            .unwrap()
            .with_state_dir(&state_dir)
            .with_sysroot(&sysroot)
            .with_policy_trust_anchors(anchors),
    );

    let b1 = sign_bundle(
        "pol-k1",
        &kp,
        "node-rec",
        1,
        "permit(principal, action == Ibitus::Action::\"NodeRead\", resource is Ibitus::Node) when { principal.roles.contains(\"customread\") };",
        (now - 1000, now + 60_000),
        false,
    );
    let c1 = validate_and_compile_policy_bundle(
        &b1,
        &state.policy_trust_anchors,
        "ibitus.internal",
        "node-rec",
        0,
        now,
    )
    .unwrap();
    let step1 =
        InstallPolicyBundleStep::prepare(Arc::clone(&state), b1.clone(), c1, Vec::new()).unwrap();
    let mut ctx1 = ApplySagaCtx::default();
    assert_eq!(step1.context_json(&ctx1).unwrap()["previous_revision"], 0);
    step1.execute(&mut ctx1).unwrap();
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

    // Runtime expiry reverts evaluator to baseline while preserving revision floor 1!
    let custom_principal =
        SpiffeId::parse("spiffe://ibitus.internal/role/customread/alice").unwrap();
    let target = TargetResource::node("node-rec", "ibitus.internal");
    assert!(
        state
            .active_evaluator_at(now)
            .authorize_spiffe_principal(
                &custom_principal,
                Action::NodeRead,
                &target,
                RequestContext::none(),
            )
            .unwrap()
            .allowed
    );
    assert!(
        !state
            .active_evaluator_at(b1.expires_unix_ms + 1)
            .authorize_spiffe_principal(
                &custom_principal,
                Action::NodeRead,
                &target,
                RequestContext::none(),
            )
            .unwrap()
            .allowed
    );
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);
    assert_eq!(
        state.active_policy_expires_unix_ms.load(Ordering::SeqCst),
        0
    );

    let prev_bundle_json = fs::read_to_string(policy_bundle_path(&state_dir)).unwrap();
    let b2 = sign_bundle(
        "pol-k1",
        &kp,
        "node-rec",
        2,
        "",
        (now - 1000, now + 60_000),
        false,
    );
    let c2 = validate_and_compile_policy_bundle(
        &b2,
        &state.policy_trust_anchors,
        "ibitus.internal",
        "node-rec",
        1,
        now,
    )
    .unwrap();
    let step2 = InstallPolicyBundleStep::prepare(Arc::clone(&state), b2, c2, Vec::new()).unwrap();
    let mut ctx2 = ApplySagaCtx::default();
    // Pre-mutation context_json MUST already contain previous_revision == 1 and previous_json BEFORE execute().
    let pre_ctx_json = step2.context_json(&ctx2).unwrap();
    assert_eq!(pre_ctx_json["previous_revision"], 1);
    assert_eq!(pre_ctx_json["previous_revision_floor"], 1);
    assert!(pre_ctx_json["previous_json"].as_str().is_some());

    step2.execute(&mut ctx2).unwrap();
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 2);
    step2.compensate(&mut ctx2).unwrap();
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

    // Pre-mutation context_json for ApplySysctlsStep and PersistNodeConfigStep populated before execute().
    let sysctl_step = ApplySysctlsStep {
        sysroot: sysroot.clone(),
        entries: vec![(
            "net.ipv4.ip_forward".to_owned(),
            "0".to_owned(),
            "1".to_owned(),
        )],
    };
    assert_eq!(
        sysctl_step.context_json(&ApplySagaCtx::default()).unwrap()["applied"][0]["key"],
        "net.ipv4.ip_forward"
    );
    let cfg_path = node_config_path(&state_dir);
    fs::write(&cfg_path, "{\"schema_version\":1}\n").unwrap();
    let persist_step =
        PersistNodeConfigStep::prepare(state_dir.clone(), PersistedNodeConfig::default()).unwrap();
    assert_eq!(
        persist_step.context_json(&ApplySagaCtx::default()).unwrap()["previous_json"],
        "{\"schema_version\":1}\n"
    );

    // Startup reload failure (corrupt policy-bundle.json) preserves persisted revision floor!
    fs::write(policy_bundle_path(&state_dir), "{\"corrupt\":true}\n").unwrap();
    let restarted = NodeState::new_synthetic(
        "node-rec",
        "ibitus.internal",
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap()
    .with_state_dir(&state_dir)
    .with_policy_trust_anchors(state.policy_trust_anchors.clone());
    assert!(restarted.reload_persisted_policy_bundle().is_err());
    assert_eq!(restarted.active_policy_revision.load(Ordering::SeqCst), 1);

    // Recovery rejects mismatched WAL bundle_path and tampered previous_json.
    let rec_pol = PolicyBundleRecoveryStep { state: &state };
    rec_pol.execute(&mut ()).unwrap();
    rec_pol.compensate(&mut ()).unwrap();
    assert!(
        rec_pol
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "bundle_path": dir.path().join("evil.json").display().to_string(),
                    "previous_revision": 1,
                    "previous_json": prev_bundle_json,
                })),
            )
            .is_err()
    );
    let mut tampered_prev: serde_json::Value = serde_json::from_str(&prev_bundle_json).unwrap();
    tampered_prev["policy_cedar"] = serde_json::json!("// tampered");
    assert!(
        rec_pol
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                    "previous_revision": 1,
                    "previous_json": tampered_prev.to_string(),
                })),
            )
            .is_err()
    );
    // Valid signed previous_json restores cleanly.
    rec_pol
        .compensate_recovered(
            &mut (),
            Some(&serde_json::json!({
                "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                "previous_revision": 1,
                "previous_revision_floor": 1,
                "previous_json": prev_bundle_json,
            })),
        )
        .unwrap();
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);

    // PersistNodeConfigRecoveryStep rejects mismatched WAL config_path and restores valid path.
    let rec_cfg = PersistNodeConfigRecoveryStep {
        state_dir: &state_dir,
    };
    rec_cfg.execute(&mut ()).unwrap();
    rec_cfg.compensate(&mut ()).unwrap();
    assert!(
        rec_cfg
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "config_path": dir.path().join("evil-cfg.json").display().to_string(),
                    "previous_json": "{\"schema_version\":1}\n",
                })),
            )
            .is_err()
    );
    rec_cfg
        .compensate_recovered(
            &mut (),
            Some(&serde_json::json!({
                "config_path": node_config_path(&state_dir).display().to_string(),
                "previous_json": "{\"schema_version\":1}\n",
            })),
        )
        .unwrap();
    assert_eq!(
        fs::read_to_string(node_config_path(&state_dir)).unwrap(),
        "{\"schema_version\":1}\n"
    );

    // SysctlRecoveryStep rejects mismatched WAL sysroot.
    let rec_sysctl = SysctlRecoveryStep { sysroot: &sysroot };
    rec_sysctl.execute(&mut ()).unwrap();
    rec_sysctl.compensate(&mut ()).unwrap();
    assert!(
        rec_sysctl
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "sysroot": dir.path().join("other-sysroot").display().to_string(),
                    "applied": [{ "key": "net.ipv4.ip_forward", "previous": "0" }],
                })),
            )
            .is_err()
    );
    let dummy_backends = BackendEndpoints::empty();
    let rec_vols = VolumeRecoveryStep {
        backends: &dummy_backends,
    };
    assert_eq!(rec_vols.name(), "reconcile_volumes");
    rec_vols.execute(&mut ()).unwrap();
    rec_vols.compensate(&mut ()).unwrap();
    assert!(rec_vols.compensate_recovered(&mut (), None).is_ok());

    let rec_ifaces = InterfaceRecoveryStep {
        backends: &dummy_backends,
    };
    assert_eq!(rec_ifaces.name(), "reconcile_interfaces");
    rec_ifaces.execute(&mut ()).unwrap();
    rec_ifaces.compensate(&mut ()).unwrap();
    assert!(rec_ifaces.compensate_recovered(&mut (), None).is_ok());

    let rec_wg = WireGuardRecoveryStep {
        backends: &dummy_backends,
    };
    assert_eq!(rec_wg.name(), "reconcile_wireguard_peers");
    rec_wg.execute(&mut ()).unwrap();
    rec_wg.compensate(&mut ()).unwrap();
    assert!(rec_wg.compensate_recovered(&mut (), None).is_ok());
}

#[tokio::test]
async fn h1_toctou_h2_floor_rollback_m3_m4_break_glass_and_m8_caps() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("oquenad")).unwrap();

    let pkcs_pol = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp_pol = Ed25519KeyPair::from_pkcs8(pkcs_pol.as_ref()).unwrap();
    let pkcs1 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp1 = Ed25519KeyPair::from_pkcs8(pkcs1.as_ref()).unwrap();
    let pkcs2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp2 = Ed25519KeyPair::from_pkcs8(pkcs2.as_ref()).unwrap();

    let alice_spiffe = SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap();
    let bob_spiffe = SpiffeId::parse("spiffe://ibitus.internal/role/operator/bob").unwrap();
    let anchors = PolicyTrustAnchors::from_keyrings(
        BTreeMap::from([(
            "pol-root".to_owned(),
            kp_pol.public_key().as_ref().try_into().unwrap(),
        )]),
        BTreeMap::from([
            (
                "op-alice".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: alice_spiffe.clone(),
                    public_key: kp1.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                "op-bob".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: bob_spiffe.clone(),
                    public_key: kp2.public_key().as_ref().try_into().unwrap(),
                },
            ),
        ]),
    );

    let now = now_unix_ms();
    let state = Arc::new(
        NodeState::new_synthetic(
            "node-sec",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors.clone()),
    );

    // H1: hold config_mutation_lock while bob queues apply_node_config + install_policy_bundle,
    // swap in a Cedar policy forbidding bob, then release the lock -> both must fail PermissionDenied.
    let forbid_bob = r#"forbid(principal == Ibitus::Principal::"spiffe://ibitus.internal/role/operator/bob", action, resource);"#;
    let bundle_forbid_bob = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-sec",
        1,
        forbid_bob,
        (now - 1_000, now + 600_000),
        false,
    );
    let compiled_forbid_bob = validate_and_compile_policy_bundle(
        &bundle_forbid_bob,
        &anchors,
        "ibitus.internal",
        "node-sec",
        0,
        now,
    )
    .unwrap();
    let mut bob_ext = tonic::Extensions::new();
    bob_ext.insert(crate::PeerIdentity::from_spiffe_id(bob_spiffe.clone()));

    let guard = state.config_mutation_lock.lock().await;
    let st_apply = Arc::clone(&state);
    let ext_apply = bob_ext.clone();
    let apply_task = tokio::spawn(async move {
        apply_node_config(
            &st_apply,
            &ext_apply,
            ApplyNodeConfigRequest {
                desired: Some(NodeConfig {
                    schema_version: 1,
                    node_id: "node-sec".to_owned(),
                    trust_domain: "ibitus.internal".to_owned(),
                    ..Default::default()
                }),
                dry_run: true,
            },
        )
        .await
    });
    let bundle_next = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-sec",
        2,
        "",
        (now - 1_000, now + 600_000),
        false,
    );
    let st_pol = Arc::clone(&state);
    let pol_task = tokio::spawn(async move {
        install_policy_bundle(
            &st_pol,
            &bob_ext,
            InstallPolicyBundleRequest {
                bundle: Some(bundle_next),
                dry_run: true,
            },
        )
        .await
    });
    tokio::task::yield_now().await;
    swap_evaluator(&state, compiled_forbid_bob, 1, now + 600_000).unwrap();
    drop(guard);
    assert_eq!(
        apply_task.await.unwrap().unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        pol_task.await.unwrap().unwrap_err().code(),
        tonic::Code::PermissionDenied
    );

    // H2: compensating incomplete rev 5 saga back to rev 4 lowers policy-revision.json to 4,
    // allowing fresh NodeState::reload_persisted_policy_bundle() to succeed at rev 4.
    let bundle_rev4 = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-sec",
        4,
        "",
        (now - 1_000, now + 600_000),
        false,
    );
    let prev_rev4_json = serde_json::to_string(&PersistedPolicyBundle::from(&bundle_rev4)).unwrap();
    persist_policy_revision_floor(&state_dir, 5, false).unwrap();
    let rec_step = PolicyBundleRecoveryStep { state: &state };
    rec_step
        .compensate_recovered(
            &mut (),
            Some(&serde_json::json!({
                "bundle_path": policy_bundle_path(&state_dir).display().to_string(),
                "previous_revision": 4,
                "previous_revision_floor": 4,
                "previous_json": prev_rev4_json,
            })),
        )
        .unwrap();
    assert_eq!(load_policy_revision_floor(&state_dir).unwrap(), 4);
    let restarted = NodeState::new_synthetic(
        "node-sec",
        "ibitus.internal",
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap()
    .with_state_dir(&state_dir)
    .with_policy_trust_anchors(anchors.clone());
    assert!(restarted.reload_persisted_policy_bundle().unwrap());
    assert_eq!(restarted.active_policy_revision.load(Ordering::SeqCst), 4);

    // M4: key holder op-alice signing an approval naming bob's SPIFFE ID must be rejected.
    let mut bg_bundle = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-sec",
        6,
        "",
        (now - 1_000, now + 300_000),
        true,
    );
    let spoof_msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
        trust_domain: "ibitus.internal",
        node_id: "node-sec",
        revision: 6,
        policy_cedar: &bg_bundle.policy_cedar,
        issued_unix_ms: bg_bundle.issued_unix_ms,
        expires_unix_ms: bg_bundle.expires_unix_ms,
        approver_spiffe: "spiffe://ibitus.internal/role/operator/bob",
        key_id: "op-alice",
        ticket_id: "INC-SPOOF",
        approved_unix_ms: now - 500,
    })
    .unwrap();
    bg_bundle.break_glass_approvals = vec![BreakGlassApproval {
        approver: Some(quatiara::v0::SpiffeId {
            trust_domain: bob_spiffe.trust_domain().to_owned(),
            path: bob_spiffe.path().to_owned(),
        }),
        key_id: "op-alice".to_owned(),
        ticket_id: "INC-SPOOF".to_owned(),
        approved_unix_ms: now - 500,
        signature: kp1.sign(&spoof_msg).as_ref().to_vec(),
    }];
    assert!(
        verify_persisted_break_glass_if_present(
            &bg_bundle,
            &anchors,
            "ibitus.internal",
            "node-sec",
            now
        )
        .is_err()
    );

    // M3: persisted break-glass bundle with insufficient quorum (< 2) or TTL > 900s rejected on reload.
    let bg_json = serde_json::to_string(&PersistedPolicyBundle::from(&bg_bundle)).unwrap();
    fs::write(policy_bundle_path(&state_dir), &bg_json).unwrap();
    persist_policy_revision_floor(&state_dir, 6, false).unwrap();
    assert!(restarted.reload_persisted_policy_bundle().is_err());

    // M8: collection caps enforced in validate_node_config.
    let mut too_many_sysctls = NodeConfig {
        schema_version: 1,
        node_id: "node-sec".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        ..Default::default()
    };
    too_many_sysctls.sysctls = (0..65)
        .map(|i| quatiara::v0::SysctlEntry {
            key: format!("net.ipv4.ip_forward.{i}"),
            value: "1".to_owned(),
        })
        .collect();
    assert_eq!(
        validate_node_config(&too_many_sysctls, &state)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let too_many_ifaces = NodeConfig {
        schema_version: 1,
        node_id: "node-sec".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        interfaces: (0..33)
            .map(|i| quatiara::v0::NodeConfigInterface {
                name: format!("eth{i}"),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    assert_eq!(
        validate_node_config(&too_many_ifaces, &state)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let too_many_vols = NodeConfig {
        schema_version: 1,
        node_id: "node-sec".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        volumes: (0..65)
            .map(|i| NodeConfigVolume {
                volume_id: format!("vol-{i}"),
                size_bytes: 4_096,
            })
            .collect(),
        ..Default::default()
    };
    assert_eq!(
        validate_node_config(&too_many_vols, &state)
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
}

#[tokio::test]
async fn hardening_97_2_sr11_interface_undo_vlan_drifts_dirfs_remove_and_break_glass_key_id() {
    let dir = tempdir().unwrap();

    // 1. remove_file_if_exists refuses symlinks and unlinks regular files with parent fsync.
    let target = dir.path().join("cfg/policy-bundle.json");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"{}").unwrap();
    let sym = dir.path().join("cfg/sym.json");
    std::os::unix::fs::symlink(&target, &sym).unwrap();
    assert!(remove_file_if_exists(&sym).is_err());
    assert!(target.exists());
    remove_file_if_exists(&target).unwrap();
    assert!(!target.exists());
    remove_file_if_exists(&target).unwrap();

    // 2. parse_break_glass_key_map rejects untrimmed and control-char key_ids.
    let kp = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(kp.as_ref()).unwrap();
    let pub_b64 = STANDARD.encode(kp.public_key().as_ref());
    let mk_entry = || DiskBreakGlassApproverEntry {
        spiffe_id: "spiffe://ibitus.internal/role/operator/alice".to_owned(),
        public_key: pub_b64.clone(),
    };
    assert!(
        parse_break_glass_key_map(BTreeMap::from([(" op-1 ".to_owned(), mk_entry())])).is_err()
    );
    assert!(parse_break_glass_key_map(BTreeMap::from([("op\n1".to_owned(), mk_entry())])).is_err());
    assert!(parse_break_glass_key_map(BTreeMap::from([("op-1".to_owned(), mk_entry())])).is_ok());

    // 3. compute_interface_drifts detects VLAN names and dhcp_v4/slaac_v6/dns true->false transitions.
    let live = vec![
        NetworkInterface {
            name: "eth0".to_owned(),
            ifindex: 2,
            up: true,
            mtu: 1500,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
        },
        NetworkInterface {
            name: "eth0.100".to_owned(),
            ifindex: 3,
            up: true,
            mtu: 1400,
            cidr_addrs: vec!["10.100.0.2/24".to_owned()],
        },
    ];
    let previous = PersistedNodeConfig {
        schema_version: 1,
        node_id: "n1".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sysctls: vec![],
        interfaces: vec![PersistedInterface {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
            vlan_id: 0,
            dhcp_v4: true,
            slaac_v6: true,
            dns_servers: vec!["1.1.1.1".to_owned()],
        }],
        wireguard_peers: vec![],
        volumes: vec![],
        policy_revision: 0,
    };
    let mut drifts = Vec::new();
    compute_interface_drifts(
        &[
            NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1500,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec![],
            },
            NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1500,
                cidr_addrs: vec!["10.100.0.2/24".to_owned()],
                vlan_id: 100,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec![],
            },
        ],
        &live,
        Some(&previous),
        &mut drifts,
    );
    assert!(
        drifts
            .iter()
            .any(|d| d.field_path == "interfaces.eth0.dynamic")
    );
    assert!(
        drifts
            .iter()
            .any(|d| d.field_path == "interfaces.eth0.100.mtu")
    );

    // 4. ReconcileInterfacesStep context_json preserves full prior config and clearing VLAN undo.
    let bridge = Arc::new(BackendBridge::spawn(
        BackendEndpoints::empty(),
        Arc::new(BackendPool::new()),
    ));
    let iface_step = ReconcileInterfacesStep {
        bridge,
        desired: vec![
            NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1420,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec![],
            },
            NodeConfigInterface {
                name: "eth0".to_owned(),
                mtu: 1400,
                cidr_addrs: vec!["10.200.0.2/24".to_owned()],
                vlan_id: 200,
                dhcp_v4: true,
                slaac_v6: false,
                dns_servers: vec!["9.9.9.9".to_owned()],
            },
        ],
        live_map: HashMap::from([("eth0".to_owned(), live[0].clone())]),
        prev_persisted: previous.interfaces,
    };
    let wal_ctx = iface_step.context_json(&ApplySagaCtx::default()).unwrap();
    let restore = wal_ctx["restore_interfaces"].as_array().unwrap();
    assert_eq!(restore.len(), 2);
    assert_eq!(restore[0]["name"], "eth0");
    assert_eq!(restore[0]["dhcp_v4"], true);
    assert_eq!(restore[0]["slaac_v6"], true);
    assert_eq!(restore[0]["dns_servers"][0], "1.1.1.1");
    assert_eq!(restore[1]["vlan_id"], 200);
    assert_eq!(restore[1]["dhcp_v4"], false);

    // 5. WAL recovery validation rejects oversized/malformed contexts cleanly without dialing.
    let empty_ep = BackendEndpoints::empty();
    let rec_vols = VolumeRecoveryStep {
        backends: &empty_ep,
    };
    assert!(
        rec_vols
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({ "delete_volumes": ["../bad"] }))
            )
            .is_err()
    );
    let rec_ifaces = InterfaceRecoveryStep {
        backends: &empty_ep,
    };
    assert!(
        rec_ifaces
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({ "restore_interfaces": [{ "name": "bad/name" }] }))
            )
            .is_err()
    );
    let rec_wg = WireGuardRecoveryStep {
        backends: &empty_ep,
    };
    assert!(
        rec_wg
            .compensate_recovered(
                &mut (),
                Some(&serde_json::json!({
                    "remove_peers": [{ "interface_name": "wg0", "peer_public_key_b64": "short" }]
                }))
            )
            .is_err()
    );

    // 6. InstallPolicyBundleStep::compensate restores file + evaluator even when floor write fails.
    let store = Arc::new(tecus::InMemorySagaStore::new());
    let state = Arc::new(
        NodeState::new_synthetic("node-sec", "ibitus.internal", tecus::SagaRunner::new(store))
            .unwrap()
            .with_state_dir(dir.path()),
    );
    let p_path = policy_bundle_path(dir.path());
    fs::create_dir_all(p_path.parent().unwrap()).unwrap();
    fs::write(&p_path, b"{\"new\":true}\n").unwrap();
    state.active_policy_revision.store(5, Ordering::SeqCst);
    let floor_path = dir.path().join("oquenad/policy-revision.json");
    fs::create_dir_all(&floor_path).unwrap();
    let compiled = state.active_evaluator();
    let dummy_bundle = SignedPolicyBundle {
        revision: 5,
        policy_cedar: "forbid(principal, action, resource);".to_owned(),
        ..Default::default()
    };
    let step = InstallPolicyBundleStep {
        state: Arc::clone(&state),
        bundle: dummy_bundle,
        compiled,
        verified_break_glass: vec![],
        prev_policy_file: Some(b"{\"old\":true}\n".to_vec()),
        prev_policy_eval: Arc::clone(&state.baseline_evaluator),
        prev_policy_rev: 0,
        prev_policy_expires_ms: 0,
        prev_revision_floor: 0,
    };
    let mut s_ctx = ApplySagaCtx::default();
    s_ctx.policy_step_mutated = true;
    let err = step.compensate(&mut s_ctx).unwrap_err();
    assert!(!err.is_empty());
    assert!(!s_ctx.policy_step_mutated);
    assert_eq!(fs::read(&p_path).unwrap(), b"{\"old\":true}\n");
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 0);
}

#[test]
fn reload_persisted_policy_bundle_keeps_baseline_on_expired_and_fails_on_tampered() {
    let dir = tempdir().unwrap();
    let (kp, anchors) = test_signer("pol-exp");
    let bg_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let bg_kp = Ed25519KeyPair::from_pkcs8(bg_pkcs8.as_ref()).unwrap();
    let mut bg_map = BTreeMap::new();
    bg_map.insert(
        "op-1".to_owned(),
        BreakGlassApproverKey {
            spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice").unwrap(),
            public_key: bg_kp.public_key().as_ref().try_into().unwrap(),
        },
    );
    let anchors = anchors.with_break_glass_approvers(bg_map);
    let state = NodeState::new_synthetic(
        "node-1",
        "ibitus.internal",
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap()
    .with_state_dir(dir.path())
    .with_policy_trust_anchors(anchors);

    let bundle_path = policy_bundle_path(dir.path());
    fs::create_dir_all(bundle_path.parent().unwrap()).unwrap();

    let now = now_unix_ms();
    // 1. Expired normal bundle (signed cleanly, non-regressing revision) -> Ok(false), keeps baseline & floor.
    let exp_normal = sign_bundle_default(
        "pol-exp",
        &kp,
        4,
        "forbid(principal, action, resource);",
        now.saturating_sub(120_000),
        now.saturating_sub(60_000),
    );
    fs::write(
        &bundle_path,
        serde_json::to_vec(&PersistedPolicyBundle::from(&exp_normal)).unwrap(),
    )
    .unwrap();
    assert!(!state.reload_persisted_policy_bundle().unwrap());
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 4);
    assert_eq!(
        state.active_policy_expires_unix_ms.load(Ordering::SeqCst),
        0
    );

    // 2. Expired break-glass bundle -> Ok(false), no crash-loop, floor raised to 5.
    let mut exp_bg = sign_bundle(
        "pol-exp",
        &kp,
        "node-1",
        5,
        "forbid(principal, action, resource);",
        (now.saturating_sub(120_000), now.saturating_sub(60_000)),
        true,
    );
    let bg_msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
        trust_domain: "ibitus.internal",
        node_id: "node-1",
        revision: 5,
        policy_cedar: &exp_bg.policy_cedar,
        issued_unix_ms: exp_bg.issued_unix_ms,
        expires_unix_ms: exp_bg.expires_unix_ms,
        approver_spiffe: "spiffe://ibitus.internal/role/operator/alice",
        key_id: "op-1",
        ticket_id: "INC-EXP-1",
        approved_unix_ms: now.saturating_sub(90_000),
    })
    .unwrap();
    exp_bg.break_glass_approvals.push(BreakGlassApproval {
        approver: Some(ProtoSpiffeId {
            trust_domain: "ibitus.internal".to_owned(),
            path: "/role/operator/alice".to_owned(),
        }),
        key_id: "op-1".to_owned(),
        ticket_id: "INC-EXP-1".to_owned(),
        approved_unix_ms: now.saturating_sub(90_000),
        signature: bg_kp.sign(&bg_msg).as_ref().to_vec(),
    });
    fs::write(
        &bundle_path,
        serde_json::to_vec(&PersistedPolicyBundle::from(&exp_bg)).unwrap(),
    )
    .unwrap();
    assert!(!state.reload_persisted_policy_bundle().unwrap());
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 5);
    assert_eq!(
        state.active_policy_expires_unix_ms.load(Ordering::SeqCst),
        0
    );

    // 3. Revision regression fails closed even if expired.
    let regressed = sign_bundle_default(
        "pol-exp",
        &kp,
        4,
        "forbid(principal, action, resource);",
        now.saturating_sub(120_000),
        now.saturating_sub(60_000),
    );
    fs::write(
        &bundle_path,
        serde_json::to_vec(&PersistedPolicyBundle::from(&regressed)).unwrap(),
    )
    .unwrap();
    assert!(state.reload_persisted_policy_bundle().is_err());

    // 4. Tampered signature fails closed.
    let mut tampered = sign_bundle_default(
        "pol-exp",
        &kp,
        6,
        "forbid(principal, action, resource);",
        now.saturating_sub(120_000),
        now.saturating_sub(60_000),
    );
    tampered.signature[0] ^= 0xFF;
    fs::write(
        &bundle_path,
        serde_json::to_vec(&PersistedPolicyBundle::from(&tampered)).unwrap(),
    )
    .unwrap();
    assert!(state.reload_persisted_policy_bundle().is_err());
}

#[tokio::test]
async fn policy_rs_mutation_boundaries_kill_all_viable_mutants() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("oquenad")).unwrap();

    // 1. hex_encode_lower exact output.
    assert_eq!(hex_encode_lower(&[0x00, 0x0f, 0x1a, 0xff]), "000f1aff");

    // 2. load_persisted_node_config: missing -> None, present -> exact fields, corrupt -> Internal.
    assert!(load_persisted_node_config(&state_dir).unwrap().is_none());
    let sample_cfg = PersistedNodeConfig {
        schema_version: 1,
        node_id: "node-mut-cfg".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        policy_revision: 7,
        ..PersistedNodeConfig::default()
    };
    fs::write(
        node_config_path(&state_dir),
        serde_json::to_vec(&sample_cfg).unwrap(),
    )
    .unwrap();
    let loaded_cfg = load_persisted_node_config(&state_dir).unwrap().unwrap();
    assert_eq!(loaded_cfg.node_id, "node-mut-cfg");
    assert_eq!(loaded_cfg.policy_revision, 7);
    fs::write(node_config_path(&state_dir), b"{bad json").unwrap();
    assert_eq!(
        load_persisted_node_config(&state_dir).unwrap_err().code(),
        tonic::Code::Internal
    );

    // 3. Replay store boundaries: exact expiry == now_ms, retention pruning, duplicate rejection, capacity == MAX.
    let now = 1_760_000_000_000u64;
    let pkcs_pol = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp_pol = Ed25519KeyPair::from_pkcs8(pkcs_pol.as_ref()).unwrap();
    let pkcs1 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp1 = Ed25519KeyPair::from_pkcs8(pkcs1.as_ref()).unwrap();
    let pkcs2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp2 = Ed25519KeyPair::from_pkcs8(pkcs2.as_ref()).unwrap();
    let long_key_id = "k".repeat(128);
    let anchors = PolicyTrustAnchors::from_keyrings(
        BTreeMap::from([(
            "pol-root".to_owned(),
            kp_pol.public_key().as_ref().try_into().unwrap(),
        )]),
        BTreeMap::from([
            (
                "op-alice".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                        .unwrap(),
                    public_key: kp1.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                long_key_id.clone(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                        .unwrap(),
                    public_key: kp1.public_key().as_ref().try_into().unwrap(),
                },
            ),
            (
                "op-bob".to_owned(),
                BreakGlassApproverKey {
                    spiffe_id: SpiffeId::parse("spiffe://ibitus.internal/role/operator/bob")
                        .unwrap(),
                    public_key: kp2.public_key().as_ref().try_into().unwrap(),
                },
            ),
        ]),
    );

    // Helper to sign break-glass approval for tests.
    let mk_bg = |bundle: &SignedPolicyBundle,
                 path: &str,
                 key_id: &str,
                 ticket_id: &str,
                 approved_ms: u64,
                 kp: &Ed25519KeyPair| {
        let full = format!("spiffe://ibitus.internal{path}");
        let msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
            trust_domain: "ibitus.internal",
            node_id: "node-mut",
            revision: bundle.revision,
            policy_cedar: &bundle.policy_cedar,
            issued_unix_ms: bundle.issued_unix_ms,
            expires_unix_ms: bundle.expires_unix_ms,
            approver_spiffe: &full,
            key_id,
            ticket_id,
            approved_unix_ms: approved_ms,
        })
        .unwrap();
        BreakGlassApproval {
            approver: Some(ProtoSpiffeId {
                trust_domain: "ibitus.internal".to_owned(),
                path: path.to_owned(),
            }),
            key_id: key_id.to_owned(),
            ticket_id: ticket_id.to_owned(),
            approved_unix_ms: approved_ms,
            signature: kp.sign(&msg).as_ref().to_vec(),
        }
    };

    let seed_bundle = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        1,
        "",
        (now - 1_000, now + 60_000),
        true,
    );
    let mk_verified = |ticket: &str| {
        let approval = mk_bg(
            &seed_bundle,
            "/role/operator/alice",
            "op-alice",
            ticket,
            now,
            &kp1,
        );
        verify_single_break_glass_approval(
            &approval,
            &seed_bundle,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .unwrap()
    };

    let replay_path = break_glass_replay_path(&state_dir);
    let seed_entries = serde_json::json!({
        "entries": [
            { "ticket_id": "T-EXPIRED", "approver_pubkey_hex": "aa", "bundle_revision": 1, "expires_unix_ms": now - 1 },
            { "ticket_id": "T-EXACT", "approver_pubkey_hex": "bb", "bundle_revision": 1, "expires_unix_ms": now },
            { "ticket_id": "T-ACTIVE", "approver_pubkey_hex": "cc", "bundle_revision": 1, "expires_unix_ms": now + 10_000 }
        ]
    });
    fs::write(&replay_path, serde_json::to_vec(&seed_entries).unwrap()).unwrap();
    // Exact expiry == now_ms must NOT block replay check.
    check_break_glass_replay(&state_dir, &[mk_verified("T-EXACT")], now).unwrap();
    // Active entry MUST block replay check.
    assert_eq!(
        check_break_glass_replay(&state_dir, &[mk_verified("T-ACTIVE")], now)
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    // Recording a new ticket prunes both T-EXPIRED and T-EXACT while keeping T-ACTIVE.
    record_break_glass_replay(&state_dir, &[mk_verified("T-NEW")], 2, now + 60_000, now).unwrap();
    let after_store: serde_json::Value =
        serde_json::from_slice(&fs::read(&replay_path).unwrap()).unwrap();
    let tickets: Vec<&str> = after_store["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["ticket_id"].as_str().unwrap())
        .collect();
    assert_eq!(tickets, vec!["T-ACTIVE", "T-NEW"]);
    assert_eq!(
        after_store["entries"][1]["approver_pubkey_hex"].as_str(),
        Some(hex_encode_lower(kp1.public_key().as_ref()).as_str())
    );
    // Duplicate active ticket in record_break_glass_replay fails.
    assert!(
        record_break_glass_replay(&state_dir, &[mk_verified("T-ACTIVE")], 3, now + 60_000, now)
            .is_err()
    );

    // Capacity boundary: MAX_BREAK_GLASS_REPLAY_ENTRIES exact succeeds; +1 fails.
    let cap_entries: Vec<serde_json::Value> = (0..(MAX_BREAK_GLASS_REPLAY_ENTRIES - 1))
        .map(|i| {
            serde_json::json!({
                "ticket_id": format!("CAP-{i}"),
                "approver_pubkey_hex": "00",
                "bundle_revision": 1,
                "expires_unix_ms": now + 60_000
            })
        })
        .collect();
    fs::write(
        &replay_path,
        serde_json::to_vec(&serde_json::json!({ "entries": cap_entries })).unwrap(),
    )
    .unwrap();
    record_break_glass_replay(&state_dir, &[mk_verified("CAP-LAST")], 2, now + 60_000, now)
        .unwrap();
    assert!(
        record_break_glass_replay(
            &state_dir,
            &[mk_verified("CAP-OVERFLOW")],
            3,
            now + 60_000,
            now,
        )
        .is_err()
    );

    // 4. Policy bundle signing, size, skew, zero-timestamp, and non-expiring boundaries.

    // Exact MAX_POLICY_CEDAR_BYTES succeeds; +1 fails.
    let exact_cedar = format!("// {}", "a".repeat(MAX_POLICY_CEDAR_BYTES - 3));
    assert_eq!(exact_cedar.len(), MAX_POLICY_CEDAR_BYTES);
    let exact_size_bundle = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        1,
        &exact_cedar,
        (now - 1_000, now + 60_000),
        false,
    );
    assert!(matches!(
        verify_policy_bundle_signature_and_compile(
            &exact_size_bundle,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .unwrap(),
        CompiledBundleStatus::Active(_)
    ));
    let over_cedar = format!("{exact_cedar}a");
    let over_size_bundle = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        1,
        &over_cedar,
        (now - 1_000, now + 60_000),
        false,
    );
    assert_eq!(
        verify_policy_bundle_signature_and_compile(
            &over_size_bundle,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .err()
        .unwrap()
        .code(),
        tonic::Code::InvalidArgument
    );

    // Exact issued_unix_ms == now + MAX_CLOCK_SKEW_MS succeeds.
    let exact_skew = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        2,
        "",
        (now + MAX_CLOCK_SKEW_MS, now + MAX_CLOCK_SKEW_MS + 60_000),
        false,
    );
    assert!(matches!(
        verify_policy_bundle_signature_and_compile(
            &exact_skew,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .unwrap(),
        CompiledBundleStatus::Active(_)
    ));

    // Normal bundle with issued_unix_ms == 0 && expires_unix_ms == 0 stays Active (not Expired).
    let permanent_bundle = sign_bundle("pol-root", &kp_pol, "node-mut", 3, "", (0, 0), false);
    assert!(matches!(
        verify_policy_bundle_signature_and_compile(
            &permanent_bundle,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .unwrap(),
        CompiledBundleStatus::Active(_)
    ));
    // verify_persisted_break_glass_if_present succeeds immediately for empty approvals.
    verify_persisted_break_glass_if_present(
        &permanent_bundle,
        &anchors,
        "ibitus.internal",
        "node-mut",
        now,
    )
    .unwrap();

    // Break-glass bundle with issued_unix_ms == 0 && expires_unix_ms > 0 MUST fail (kills || -> &&).
    let mut bg_zero_issued = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        4,
        "",
        (0, now + 60_000),
        true,
    );
    bg_zero_issued.break_glass_approvals.push(mk_bg(
        &bg_zero_issued,
        "/role/operator/alice",
        "op-alice",
        "INC-ZERO",
        now,
        &kp1,
    ));
    assert_eq!(
        verify_policy_bundle_signature_and_compile(
            &bg_zero_issued,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .err()
        .unwrap()
        .code(),
        tonic::Code::InvalidArgument
    );

    // 5. verify_break_glass_approvals_sync: exact MAX_BREAK_GLASS_APPROVALS, exact MAX_CLOCK_SKEW_MS,
    // and effective_ttl_ms using (expires - now_ms) when issued_unix_ms is in the future within skew.
    let mut bg_exact_caps = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        5,
        "",
        (now + MAX_CLOCK_SKEW_MS, now + MAX_CLOCK_SKEW_MS + 60_000),
        true,
    );
    let a_valid = mk_bg(
        &bg_exact_caps,
        "/role/operator/alice",
        "op-alice",
        "INC-CAP",
        now,
        &kp1,
    );
    let b_valid = mk_bg(
        &bg_exact_caps,
        "/role/operator/bob",
        "op-bob",
        "INC-CAP",
        now,
        &kp2,
    );
    bg_exact_caps.break_glass_approvals = vec![b_valid];
    bg_exact_caps
        .break_glass_approvals
        .resize(MAX_BREAK_GLASS_APPROVALS, a_valid);
    // Exact MAX_BREAK_GLASS_APPROVALS, exact MAX_CLOCK_SKEW_MS, and exact quorum == 2 accepted (kills >, >, <).
    verify_persisted_break_glass_if_present(
        &bg_exact_caps,
        &anchors,
        "ibitus.internal",
        "node-mut",
        now,
    )
    .unwrap();

    // Future issued_unix_ms within skew where (expires - issued) = 896s <= 900s but (expires - now) = 901s > 900s
    // MUST fail TTL check (kills policy.rs:476:85 `-` -> `/`).
    let mut bg_skew_ttl = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        5,
        "",
        (now + 5_000, now + 901_000),
        true,
    );
    bg_skew_ttl.break_glass_approvals = vec![
        mk_bg(
            &bg_skew_ttl,
            "/role/operator/alice",
            "op-alice",
            "INC-SKEW-TTL",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_skew_ttl,
            "/role/operator/bob",
            "op-bob",
            "INC-SKEW-TTL",
            now,
            &kp2,
        ),
    ];
    assert!(
        verify_persisted_break_glass_if_present(
            &bg_skew_ttl,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .is_err()
    );

    // 6. verify_single_break_glass_approval individual guard matrix.
    let mut bg_single = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        6,
        "",
        (now - 1_000, now + 60_000),
        true,
    );
    bg_single.break_glass_approvals.clear();
    let long_ticket = "t".repeat(128);
    let exact_ticket = mk_bg(
        &bg_single,
        "/role/operator/alice",
        "op-alice",
        &long_ticket,
        now,
        &kp1,
    );
    let exact_key = mk_bg(
        &bg_single,
        "/role/operator/alice",
        &long_key_id,
        "INC-OK",
        now - MAX_BREAK_GLASS_APPROVAL_AGE_MS,
        &kp1,
    );
    assert!(
        verify_single_break_glass_approval(
            &exact_ticket,
            &bg_single,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .is_some()
    );
    assert!(
        verify_single_break_glass_approval(
            &exact_key,
            &bg_single,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .is_some()
    );
    let mut empty_key_id = mk_bg(
        &bg_single,
        "/role/operator/alice",
        "op-alice",
        "INC-1",
        now,
        &kp1,
    );
    empty_key_id.key_id.clear();
    let invalid_approvals = [
        empty_key_id,
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op-alice",
            &"t".repeat(129),
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            &"k".repeat(129),
            "INC-1",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op-alice",
            " INC-1 ",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            " op-alice ",
            "INC-1",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op-alice",
            "INC\x071",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op\x07alice",
            "INC-1",
            now,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op-alice",
            "INC-1",
            0,
            &kp1,
        ),
        mk_bg(
            &bg_single,
            "/role/operator/alice",
            "op-alice",
            "INC-1",
            now + 1,
            &kp1,
        ),
    ];
    for (idx, bad) in invalid_approvals.iter().enumerate() {
        assert!(
            verify_single_break_glass_approval(
                bad,
                &bg_single,
                &anchors,
                "ibitus.internal",
                "node-mut",
                now,
            )
            .is_none(),
            "expected invalid_approvals[{idx}] to be rejected"
        );
    }

    // Kill subtle trimmed-signature and zero-timestamp mutants (policy.rs:609, 610, 613).
    let mut padded_ticket = mk_bg(
        &bg_single,
        "/role/operator/alice",
        "op-alice",
        "INC-1",
        now,
        &kp1,
    );
    padded_ticket.ticket_id = " INC-1 ".to_owned();
    assert!(
        verify_single_break_glass_approval(
            &padded_ticket,
            &bg_single,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .is_none()
    );
    let mut padded_key = mk_bg(
        &bg_single,
        "/role/operator/alice",
        "op-alice",
        "INC-1",
        now,
        &kp1,
    );
    padded_key.key_id = " op-alice ".to_owned();
    assert!(
        verify_single_break_glass_approval(
            &padded_key,
            &bg_single,
            &anchors,
            "ibitus.internal",
            "node-mut",
            now,
        )
        .is_none()
    );
    let small_now = 500_000u64;
    let bg_small = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        6,
        "",
        (small_now - 1_000, small_now + 60_000),
        true,
    );
    let zero_ts_small_now = mk_bg(
        &bg_small,
        "/role/operator/alice",
        "op-alice",
        "INC-1",
        0,
        &kp1,
    );
    assert!(
        verify_single_break_glass_approval(
            &zero_ts_small_now,
            &bg_small,
            &anchors,
            "ibitus.internal",
            "node-mut",
            small_now,
        )
        .is_none()
    );

    // 7. verify_and_compile_policy_for_rpc: normal bundle succeeds (kills ! deletion on line 781).
    let state = Arc::new(
        NodeState::new_synthetic(
            "node-mut",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors),
    );
    let real_now = now_unix_ms();
    let rpc_normal = sign_bundle(
        "pol-root",
        &kp_pol,
        "node-mut",
        10,
        "",
        (real_now - 1_000, real_now + 60_000),
        false,
    );
    let ext = tonic::Extensions::new();
    let (_, verified_bg) = verify_and_compile_policy_for_rpc(&state, &ext, &rpc_normal, true)
        .await
        .unwrap();
    assert!(verified_bg.is_empty());
}
