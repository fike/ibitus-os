// SPDX-License-Identifier: Apache-2.0
//! Cgroup v2 and per-namespace network statistics collector for `CotisService` (`#20`).

use std::fs;
use std::path::Path;

use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{
    CotisBlkioStats, CotisCpuStats, CotisMemoryStats, CotisNetworkStats, CotisStats,
};

fn read_opt(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn parse_kv_u64(raw: &str, key: &str) -> u64 {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key)
            && let Some(val) = parts.next()
            && let Ok(n) = val.parse::<u64>()
        {
            return n;
        }
    }
    0
}

/// Parses Linux cgroup v2 `cpu.stat` (converting microsecond counters to nanoseconds).
#[must_use]
pub fn parse_cpu_stat(raw: &str) -> CotisCpuStats {
    CotisCpuStats {
        usage_nanos: parse_kv_u64(raw, "usage_usec").saturating_mul(1_000),
        user_nanos: parse_kv_u64(raw, "user_usec").saturating_mul(1_000),
        system_nanos: parse_kv_u64(raw, "system_usec").saturating_mul(1_000),
        throttled_periods: parse_kv_u64(raw, "nr_throttled"),
        throttled_nanos: parse_kv_u64(raw, "throttled_usec").saturating_mul(1_000),
    }
}

/// Parses Linux cgroup v2 `memory.current`, `memory.stat`, and `memory.events`.
#[must_use]
pub fn parse_memory_stats(
    current_raw: Option<&str>,
    stat_raw: Option<&str>,
    events_raw: Option<&str>,
) -> CotisMemoryStats {
    let current_bytes = current_raw
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let (rss_bytes, cache_bytes, inactive_file) = stat_raw.map_or((0, 0, 0), |s| {
        (
            parse_kv_u64(s, "anon"),
            parse_kv_u64(s, "file"),
            parse_kv_u64(s, "inactive_file"),
        )
    });
    let oom_kills = events_raw.map_or(0, |s| parse_kv_u64(s, "oom_kill"));
    CotisMemoryStats {
        current_bytes,
        working_set_bytes: current_bytes.saturating_sub(inactive_file),
        rss_bytes,
        cache_bytes,
        oom_kills,
    }
}

/// Parses Linux cgroup v2 `io.stat`, summing byte and I/O operation counters across block devices.
#[must_use]
pub fn parse_io_stat(raw: &str) -> CotisBlkioStats {
    let mut out = CotisBlkioStats::default();
    for line in raw.lines() {
        for tok in line.split_whitespace().skip(1) {
            if let Some(v) = tok
                .strip_prefix("rbytes=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                out.read_bytes = out.read_bytes.saturating_add(v);
            } else if let Some(v) = tok
                .strip_prefix("wbytes=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                out.write_bytes = out.write_bytes.saturating_add(v);
            } else if let Some(v) = tok
                .strip_prefix("rios=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                out.read_ops = out.read_ops.saturating_add(v);
            } else if let Some(v) = tok
                .strip_prefix("wios=")
                .and_then(|s| s.parse::<u64>().ok())
            {
                out.write_ops = out.write_ops.saturating_add(v);
            }
        }
    }
    out
}

/// Parses `/proc/<pid>/net/dev`, skipping `lo` and summing RX/TX bytes, packets, and errors.
#[must_use]
pub fn parse_proc_net_dev(raw: &str) -> CotisNetworkStats {
    let mut out = CotisNetworkStats::default();
    for line in raw.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 11 {
            out.rx_bytes = out.rx_bytes.saturating_add(cols[0]);
            out.rx_packets = out.rx_packets.saturating_add(cols[1]);
            out.rx_errors = out.rx_errors.saturating_add(cols[2]);
            out.tx_bytes = out.tx_bytes.saturating_add(cols[8]);
            out.tx_packets = out.tx_packets.saturating_add(cols[9]);
            out.tx_errors = out.tx_errors.saturating_add(cols[10]);
        }
    }
    out
}

/// Collects live [`CotisStats`] for `cotis_id` from `cgroup_dir` and optionally `<proc_root>/<pid>/net/dev`.
#[must_use]
pub fn collect_cotis_stats(
    cotis_id: &str,
    cgroup_dir: &Path,
    pid: Option<u32>,
    proc_root: &Path,
) -> CotisStats {
    let cpu = read_opt(&cgroup_dir.join("cpu.stat")).map(|s| parse_cpu_stat(&s));
    let memory = parse_memory_stats(
        read_opt(&cgroup_dir.join("memory.current")).as_deref(),
        read_opt(&cgroup_dir.join("memory.stat")).as_deref(),
        read_opt(&cgroup_dir.join("memory.events")).as_deref(),
    );
    let pids_current = read_opt(&cgroup_dir.join("pids.current"))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let blkio = read_opt(&cgroup_dir.join("io.stat")).map(|s| parse_io_stat(&s));
    let network = pid
        .and_then(|p| read_opt(&proc_root.join(format!("{p}/net/dev"))))
        .map(|s| parse_proc_net_dev(&s));
    CotisStats {
        cotis_id: cotis_id.to_owned(),
        timestamp_unix_ms: now_unix_ms(),
        cpu,
        memory: Some(memory),
        pids_current,
        blkio,
        network,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_cgroup_v2_and_proc_net_dev_fixtures() {
        let dir = tempdir().unwrap();
        let cg = dir.path().join("cg");
        let proc_dir = dir.path().join("proc/42/net");
        fs::create_dir_all(&cg).unwrap();
        fs::create_dir_all(&proc_dir).unwrap();

        fs::write(
            cg.join("cpu.stat"),
            "usage_usec 2500\nuser_usec 1500\nsystem_usec 1000\nnr_throttled 3\nthrottled_usec 500\n",
        )
        .unwrap();
        fs::write(cg.join("memory.current"), "10485760\n").unwrap();
        fs::write(
            cg.join("memory.stat"),
            "anon 4194304\nfile 6291456\ninactive_file 2097152\n",
        )
        .unwrap();
        fs::write(cg.join("memory.events"), "low 0\noom_kill 2\n").unwrap();
        fs::write(cg.join("pids.current"), "7\n").unwrap();
        fs::write(
            cg.join("io.stat"),
            "259:0 rbytes=1024 wbytes=2048 rios=4 wios=8 dbytes=0\n\
             8:0 rbytes=512 wbytes=256 rios=1 wios=2\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("dev"),
            "Inter-|   Receive                                                |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
             lo: 9999 10 0 0 0 0 0 0 9999 10 0 0 0 0 0 0\n\
             eth0: 1000 10 1 0 0 0 0 0 2000 20 2 0 0 0 0 0\n",
        )
        .unwrap();

        let stats = collect_cotis_stats("app-01", &cg, Some(42), &dir.path().join("proc"));
        let cpu = stats.cpu.unwrap();
        assert_eq!(cpu.usage_nanos, 2_500_000);
        assert_eq!(cpu.throttled_periods, 3);
        let mem = stats.memory.unwrap();
        assert_eq!(mem.current_bytes, 10_485_760);
        assert_eq!(mem.working_set_bytes, 8_388_608);
        assert_eq!(mem.rss_bytes, 4_194_304);
        assert_eq!(mem.oom_kills, 2);
        assert_eq!(stats.pids_current, 7);
        let io = stats.blkio.unwrap();
        assert_eq!(io.read_bytes, 1_536);
        assert_eq!(io.write_bytes, 2_304);
        assert_eq!(io.read_ops, 5);
        assert_eq!(io.write_ops, 10);
        let net = stats.network.unwrap();
        assert_eq!(net.rx_bytes, 1_000);
        assert_eq!(net.tx_bytes, 2_000);
        assert_eq!(net.rx_errors, 1);
        assert_eq!(net.tx_errors, 2);
    }
}
