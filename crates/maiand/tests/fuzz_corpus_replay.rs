// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay test for `maiand` fuzz seed corpus (`#121`).

use std::fs;
use std::path::Path;

use maiand::kmsg::{parse_kmsg_line, parse_kmsg_record};
use maiand::procfs::parse_cotis_from_cgroup;

#[test]
fn replays_metrics_fuzz_corpus() {
    let mut seeds: Vec<Vec<u8>> = vec![
        b"6,100,123456,-;systemd-journald: ready\n".to_vec(),
        b"0::/workloads/app-1\n".to_vec(),
        b"not-a-kmsg-line\n".to_vec(),
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_metrics");
    if dir.is_dir() {
        let mut disk = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("seed_"))
            {
                disk.push(fs::read(entry.path()).unwrap());
            }
        }
        assert!(disk.len() >= 2);
        seeds.extend(disk);
    }
    for data in seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            for line in text.lines() {
                let _ = parse_kmsg_record(line, 1_700_000_000_000);
                let _ = parse_kmsg_line(line, 1_700_000_000_000);
            }
            let cotis = parse_cotis_from_cgroup(text);
            assert!(!cotis.contains('\0') && !cotis.contains('\n'));
        }
    }
}
