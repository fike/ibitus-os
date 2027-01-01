// SPDX-License-Identifier: Apache-2.0
//! Compatibility tests for `system-cotes.toml` and `/var/lib/ibitus` rollback safety (`#159`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use aws_lc_rs::digest;
use ipisd::day0::{
    DEFAULT_DAY0_BOOTSTRAP_PATH, DEFAULT_DAY0_CONSUMED_MARKER_PATH, DEFAULT_DAY0_STATUS_PATH,
    discover_and_verify_day0_seed_with_replay_guard,
};
use ipisd::manifest::{SUPPORTED_SCHEMA_VERSION, SystemManifest};
use tempfile::tempdir;

fn sha256_tree(root: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            if p.is_dir() {
                walk(base, &p, out)?;
            } else {
                let rel = p
                    .strip_prefix(base)
                    .map_err(std::io::Error::other)?
                    .display()
                    .to_string();
                let data = fs::read(&p)?;
                let sum = digest::digest(&digest::SHA256, &data);
                out.insert(rel, sum.as_ref().to_vec());
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

#[test]
fn system_cotes_toml_v020_and_v030_manifests_remain_schema_v1_compatible() {
    let v020 = r#"
schema_version = 1

[[cotes]]
name = "ntp-daemon"
exec_path = "/usr/sbin/ntp-daemon"
memory_max_bytes = 33554432
pids_max = 16

[[cotes]]
name = "arond"
exec_path = "/usr/sbin/arond"
memory_max_bytes = 67108864
pids_max = 32
after = ["ntp-daemon"]
ready_path = "/run/ibitus/arond.sock"

[[cotes]]
name = "pisasud"
exec_path = "/usr/sbin/pisasud"
memory_max_bytes = 134217728
pids_max = 32
ready_path = "/run/ibitus/pisasud.sock"

[[cotes]]
name = "pisand"
exec_path = "/usr/sbin/pisand"
memory_max_bytes = 67108864
pids_max = 24
capabilities = ["CAP_NET_ADMIN"]
ready_path = "/run/ibitus/pisand.sock"

[[cotes]]
name = "ocad"
exec_path = "/usr/sbin/ocad"
memory_max_bytes = 134217728
pids_max = 64
capabilities = ["CAP_SYS_ADMIN"]
ready_path = "/run/ibitus/ocad.sock"

[[cotes]]
name = "maiand"
exec_path = "/usr/sbin/maiand"
memory_max_bytes = 67108864
pids_max = 32
ready_path = "/run/ibitus/maiand.sock"

[[cotes]]
name = "oquenad"
exec_path = "/usr/sbin/oquenad"
memory_max_bytes = 134217728
pids_max = 64
after = ["arond", "pisasud", "pisand", "ocad", "maiand"]
ready_path = "/run/ibitus/oquenad.sock"
"#;

    let v030 = r#"
schema_version = 1

[[cotes]]
name = "ntp-daemon"
exec_path = "/usr/sbin/ntp-daemon"
memory_max_bytes = 33554432
pids_max = 16

[[cotes]]
name = "arond"
exec_path = "/usr/sbin/arond"
args = ["--pcr-policy", "/usr/lib/ibitus/pcr-policy.json"]
memory_max_bytes = 67108864
pids_max = 32
after = ["ntp-daemon"]
ready_path = "/run/ibitus/arond.sock"
future_v030_hint = "ignored-by-v020"

[[cotes]]
name = "pisasud"
exec_path = "/usr/sbin/pisasud"
args = ["--pcr-policy", "/usr/lib/ibitus/pcr-policy.json"]
memory_max_bytes = 134217728
pids_max = 32
ready_path = "/run/ibitus/pisasud.sock"

[[cotes]]
name = "oquenad"
exec_path = "/usr/sbin/oquenad"
args = ["--maintenance-marker", "/run/ibitus/maintenance.mode"]
memory_max_bytes = 134217728
pids_max = 64
after = ["arond", "pisasud"]
ready_path = "/run/ibitus/oquenad.sock"

[[cotes]]
name = "boasaba-cri"
exec_path = "/usr/sbin/boasaba-cri"
memory_max_bytes = 67108864
pids_max = 32
after = ["oquenad"]
ready_path = "/run/ibitus/boasaba-cri.sock"
"#;

    let m020 = SystemManifest::from_toml_str(v020).unwrap();
    let m030 = SystemManifest::from_toml_str(v030).unwrap();
    assert_eq!(m020.schema_version, SUPPORTED_SCHEMA_VERSION);
    assert_eq!(m030.schema_version, SUPPORTED_SCHEMA_VERSION);
    assert_eq!(m020.cotes.len(), 7);
    assert_eq!(m030.cotes.len(), 5);
    assert_eq!(m030.cotes[4].name, "boasaba-cri");
}

#[test]
fn rolled_back_ipisd_preserves_v030_var_lib_ibitus_state_untouched() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("var/lib/ibitus");
    let run_dir = dir.path().join("run/ibitus");
    let etc_dir = dir.path().join("etc/ibitus");
    fs::create_dir_all(&run_dir).unwrap();
    fs::create_dir_all(&etc_dir).unwrap();

    for (rel, body) in [
        (
            "pisasu/slots.json",
            r#"{"schema_version":2,"active_slot":1,"boot_confirmed":true,"staged_slot":0,"slots":[]}"#,
        ),
        (
            "pisasu/pcr-policy.json",
            r#"{"schema_version":1,"entries":[]}"#,
        ),
        (
            "pisasu/recovery-escrow.json",
            r#"{"key_fingerprint_sha256":"abc","luks_keyslot":1,"created_unix_ms":1765700000000}"#,
        ),
        (
            "images/registry.json",
            r#"{"schema_version":3,"images":[]}"#,
        ),
        (
            "volumes/vol-01.json",
            r#"{"schema_version":2,"volume_id":"vol-01","size_bytes":4096,"mount_path":"/var/lib/ibitus/volumes/vol-01","encrypted":true}"#,
        ),
        (
            "oquenad/node-config.json",
            r#"{"schema_version":2,"node_id":"node-01","trust_domain":"ibitus.internal"}"#,
        ),
        ("tecus/pisasud.jsonl", "{\"crc32c\":0}\n"),
        (
            "ipis/day0-consumed.json",
            r#"{"schema_version":1,"key_id":"day0-k1","consumed_unix_ms":1765700000000}"#,
        ),
    ] {
        let p = state.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
    }

    let before = sha256_tree(&state).unwrap();

    let efi_seed = dir.path().join("efi/day0-seed.json");
    let smbios = dir.path().join("smbios");
    let anchors = dir.path().join("day0-signers.json");
    let status_path = run_dir.join("day0-status.json");
    let bootstrap_path = run_dir.join("day0-bootstrap.json");
    let consumed_marker = state.join("ipis/day0-consumed.json");
    assert!(!DEFAULT_DAY0_BOOTSTRAP_PATH.is_empty());
    assert!(!DEFAULT_DAY0_CONSUMED_MARKER_PATH.is_empty());
    assert!(!DEFAULT_DAY0_STATUS_PATH.is_empty());

    let _status = discover_and_verify_day0_seed_with_replay_guard(
        &efi_seed,
        &smbios,
        &anchors,
        &status_path,
        &bootstrap_path,
        1_765_700_005_000,
        Some(&consumed_marker),
    );

    let after = sha256_tree(&state).unwrap();
    assert_eq!(
        before, after,
        "rolled-back ipisd must not mutate any v0.3.0 /var/lib/ibitus file"
    );
}
