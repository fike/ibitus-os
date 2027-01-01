// SPDX-License-Identifier: Apache-2.0
//! Additional unit tests lifting `pisasud::sysext` branch and error coverage.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tempfile::tempdir;

use super::{
    DM_VERITY_SUPER_MAGIC, EROFS_SUPER_MAGIC_LE, EROFS_SUPER_OFFSET, SysextVerifyRequest,
    canonical_sysext_signing_message, confine_sysext_image_path, decode_ed25519_pub,
    decode_sha256_hex, discover_dm_loop_slaves, ensure_private_staged_dir,
    ensure_safe_mountpoint_dir, is_mountpoint_active, is_valid_loop_device,
    is_valid_loop_slave_name, open_erofs_regular_nofollow, open_verity_regular_nofollow,
    read_u32_le, sysext_mount_path, verify_and_seal_sysext_artifact, verify_detached_verity_tree,
    verify_sysext_artifact, verify_sysext_signature,
};
use crate::ota::OtaTrustAnchors;

fn make_erofs(blocks: usize, fill: u8) -> Vec<u8> {
    let mut img = vec![fill; blocks * 4_096];
    img[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
    img
}

fn valid_sb(data_blocks: u64, salt: &[u8]) -> Vec<u8> {
    let mut sb = vec![0u8; 4_096];
    sb[0..8].copy_from_slice(DM_VERITY_SUPER_MAGIC);
    sb[8..12].copy_from_slice(&1u32.to_le_bytes());
    sb[12..16].copy_from_slice(&1u32.to_le_bytes());
    sb[32..38].copy_from_slice(b"sha256");
    sb[64..68].copy_from_slice(&4_096u32.to_le_bytes());
    sb[68..72].copy_from_slice(&4_096u32.to_le_bytes());
    sb[72..80].copy_from_slice(&data_blocks.to_le_bytes());
    sb[80..82].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    sb[88..88 + salt.len()].copy_from_slice(salt);
    sb
}

#[test]
fn covers_sysext_path_confinement_staging_loop_and_mountinfo_guards() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    let staged = dir.path().join("staged");
    fs::create_dir_all(&root).unwrap();

    let img = root.join("ok.erofs");
    fs::write(&img, make_erofs(1, 0x11)).unwrap();

    // Confinement rejects relative paths, traversal, NUL bytes, missing root/parent, escapes.
    assert!(confine_sysext_image_path(Path::new("rel.erofs"), &root).is_err());
    assert!(confine_sysext_image_path(&root.join("../ok.erofs"), &root).is_err());
    assert!(confine_sysext_image_path(Path::new("/tmp/a\0b"), &root).is_err());
    assert!(confine_sysext_image_path(&img, &dir.path().join("no-root")).is_err());
    assert!(confine_sysext_image_path(&dir.path().join("outside/a.erofs"), &root).is_err());
    assert_eq!(confine_sysext_image_path(&img, &root).unwrap(), img);

    // Mountpoint directory safety.
    let mnt = dir.path().join("mnt/ext-a");
    ensure_safe_mountpoint_dir(&mnt).unwrap();
    ensure_safe_mountpoint_dir(&mnt).unwrap();
    let reg = dir.path().join("not-a-dir");
    fs::write(&reg, b"x").unwrap();
    assert!(ensure_safe_mountpoint_dir(&reg).is_err());
    assert!(ensure_safe_mountpoint_dir(&reg.join("child")).is_err());
    let sym = dir.path().join("sym-mnt");
    symlink(&mnt, &sym).unwrap();
    assert!(ensure_safe_mountpoint_dir(&sym).is_err());
    assert!(ensure_safe_mountpoint_dir(&sym.join("child")).is_err());

    // Staging dir rejects regular file and symlink.
    ensure_private_staged_dir(&staged).unwrap();
    ensure_private_staged_dir(&staged).unwrap();
    assert!(ensure_private_staged_dir(&reg).is_err());
    let sym_staged = dir.path().join("sym-staged");
    symlink(&staged, &sym_staged).unwrap();
    assert!(ensure_private_staged_dir(&sym_staged).is_err());

    // open_erofs_regular_nofollow & open_verity_regular_nofollow bounds.
    let tiny = root.join("tiny.erofs");
    fs::write(&tiny, b"short").unwrap();
    assert!(open_erofs_regular_nofollow(&tiny).is_err());
    assert!(open_erofs_regular_nofollow(&root).is_err());
    let sym_img = root.join("sym.erofs");
    symlink(&img, &sym_img).unwrap();
    assert!(open_erofs_regular_nofollow(&sym_img).is_err());

    let tiny_v = root.join("tiny.verity");
    fs::write(&tiny_v, b"short").unwrap();
    assert!(open_verity_regular_nofollow(&tiny_v).is_err());
    assert!(open_verity_regular_nofollow(&root).is_err());
    let sym_v = root.join("sym.verity");
    symlink(&tiny_v, &sym_v).unwrap();
    assert!(open_verity_regular_nofollow(&sym_v).is_err());

    // Loop & slave helpers, mountinfo edge cases, canonical mount path.
    assert!(is_valid_loop_slave_name("loop0"));
    assert!(!is_valid_loop_slave_name("loop"));
    assert!(!is_valid_loop_slave_name("vda"));
    assert!(!is_valid_loop_device("/dev/loop"));
    assert_eq!(
        sysext_mount_path(Path::new("/var/lib/ibitus"), "gpu"),
        PathBuf::from("/var/lib/ibitus/pisasu/sysexts/gpu")
    );
    assert!(discover_dm_loop_slaves(&dir.path().join("missing-sys"), "x").is_empty());
    assert!(!is_mountpoint_active(&dir.path().join("missing-mi"), &mnt));
    let bad_mi = dir.path().join("bad-mi");
    fs::write(&bad_mi, "malformed-line-without-dash\n").unwrap();
    assert!(!is_mountpoint_active(&bad_mi, &mnt));

    // decode_ed25519_pub & decode_sha256_hex & read_u32_le.
    assert!(decode_ed25519_pub("!!!").is_err());
    assert!(decode_ed25519_pub(&STANDARD.encode([0u8; 16])).is_err());
    assert!(decode_sha256_hex("bad").is_err());
    assert!(read_u32_le(&[1, 2], 0).is_err());
}

#[test]
fn covers_sysext_signature_and_verity_superblock_error_branches() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    let staged = dir.path().join("staged");
    fs::create_dir_all(&root).unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut signers = BTreeMap::new();
    signers.insert("k1".to_owned(), STANDARD.encode(kp.public_key().as_ref()));
    let anchors = OtaTrustAnchors { signers };
    let empty_anchors = OtaTrustAnchors {
        signers: BTreeMap::new(),
    };
    let root_hash = "a".repeat(64);
    let erofs = make_erofs(1, 0x22);
    let img = root.join("sig.erofs");
    fs::write(&img, &erofs).unwrap();
    let img_digest = digest::digest(&digest::SHA256, &erofs);
    let msg = canonical_sysext_signing_message("sig", &root_hash, img_digest.as_ref());
    let sig = kp.sign(&msg);

    // Named JSON signature envelope: valid, unknown key, invalid b64, tampered sig.
    let named_ok = serde_json::json!({
        "key_id": "k1",
        "signature_b64": STANDARD.encode(sig.as_ref()),
    });
    assert_eq!(
        verify_sysext_signature(
            "sig",
            &root_hash,
            img_digest.as_ref(),
            named_ok.to_string().as_bytes(),
            &anchors
        )
        .unwrap(),
        "k1"
    );
    let named_unknown = serde_json::json!({
        "key_id": "missing",
        "signature_b64": STANDARD.encode(sig.as_ref()),
    });
    assert!(
        verify_sysext_signature(
            "sig",
            &root_hash,
            img_digest.as_ref(),
            named_unknown.to_string().as_bytes(),
            &anchors
        )
        .is_err()
    );
    let named_bad_b64 = serde_json::json!({
        "key_id": "k1",
        "signature_b64": "!!!not-b64!!!",
    });
    assert!(
        verify_sysext_signature(
            "sig",
            &root_hash,
            img_digest.as_ref(),
            named_bad_b64.to_string().as_bytes(),
            &anchors
        )
        .is_err()
    );
    let named_bad_sig = serde_json::json!({
        "key_id": "k1",
        "signature_b64": STANDARD.encode([0x55u8; 64]),
    });
    assert!(
        verify_sysext_signature(
            "sig",
            &root_hash,
            img_digest.as_ref(),
            named_bad_sig.to_string().as_bytes(),
            &anchors
        )
        .is_err()
    );
    assert!(
        verify_sysext_signature("sig", &root_hash, img_digest.as_ref(), &[0u8; 64], &anchors)
            .is_err()
    );
    assert!(
        verify_sysext_signature("sig", &root_hash, img_digest.as_ref(), b"short", &anchors)
            .is_err()
    );

    // Empty signature and empty trust anchors fail closed.
    assert!(
        verify_and_seal_sysext_artifact(&SysextVerifyRequest {
            name: "sig",
            image_path: &img,
            allowed_root: &root,
            staged_dir: &staged,
            expected_verity_root_hash: &root_hash,
            signature: &[],
            anchors: &anchors,
        })
        .is_err()
    );
    assert!(
        verify_and_seal_sysext_artifact(&SysextVerifyRequest {
            name: "sig",
            image_path: &img,
            allowed_root: &root,
            staged_dir: &staged,
            expected_verity_root_hash: &root_hash,
            signature: sig.as_ref(),
            anchors: &empty_anchors,
        })
        .is_err()
    );
    assert!(verify_sysext_artifact("sig", &img, &root_hash, sig.as_ref(), &empty_anchors).is_err());

    // Exhaustive dm-verity superblock validation failures.
    let vpath = root.join("bad.verity");
    let rng = SystemRandom::new();
    let salt_rand: aws_lc_rs::rand::Random<[u8; 16]> = aws_lc_rs::rand::generate(&rng).unwrap();
    let salt = salt_rand.expose();
    let check_bad = |bytes: Vec<u8>| {
        fs::write(&vpath, bytes).unwrap();
        assert!(verify_detached_verity_tree(&img, &vpath, &root_hash).is_err());
    };
    check_bad(vec![0u8; 100]);
    check_bad(vec![0u8; 512]);
    let mut bad = valid_sb(1, &salt);
    bad[8] = 2; // version != 1
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[12] = 0; // hash_type != 1
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[32..38].copy_from_slice(b"sha512");
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[64..68].copy_from_slice(&3000u32.to_le_bytes()); // non-pow2 data_block_size
    check_bad(bad);
    let bad = valid_sb(0, &salt); // data_blocks == 0
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[80..82].copy_from_slice(&300u16.to_le_bytes()); // salt_size > 256
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[82] = 1; // non-zero reserved padding
    check_bad(bad);
    let mut bad = valid_sb(1, &salt);
    bad[600] = 1; // non-zero tail padding
    check_bad(bad);
    check_bad(valid_sb(2, &salt)); // erofs size mismatch (1 block vs 2)
    let mut bad = valid_sb(1, &salt);
    bad.extend_from_slice(&[0u8; 4_096]); // single-block verity size mismatch
    check_bad(bad);
    check_bad(valid_sb(1, &salt)); // single-block root hash mismatch

    // Multi-block verity size mismatch, leaf hash mismatch, internal/root mismatch.
    let img2 = root.join("two.erofs");
    fs::write(&img2, make_erofs(2, 0x33)).unwrap();
    fs::write(&vpath, valid_sb(2, &salt)).unwrap(); // missing hash block
    assert!(verify_detached_verity_tree(&img2, &vpath, &root_hash).is_err());
    let mut two_bad_leaf = valid_sb(2, &salt);
    two_bad_leaf.extend_from_slice(&[0u8; 4_096]);
    fs::write(&vpath, two_bad_leaf).unwrap();
    assert!(verify_detached_verity_tree(&img2, &vpath, &root_hash).is_err());
}
