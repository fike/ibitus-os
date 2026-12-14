// SPDX-License-Identifier: Apache-2.0
//! Non-blocking Linux `/dev/kmsg` kernel log parser & bounded reader plus LSM JSONL audit reader.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use quatiara::v0::{LogEntry, LsmEvent};
use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;

/// Parses one Linux `/dev/kmsg` record (`<prio>,<seq>,<usec>,...;<msg>`) into a `LogEntry`.
#[must_use]
pub fn parse_kmsg_line(line: &str, boot_epoch_ms: u64) -> Option<LogEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some((header, message)) = trimmed.split_once(';') else {
        return Some(LogEntry {
            timestamp_unix_ms: boot_epoch_ms,
            severity: "info".to_owned(),
            facility: "kernel".to_owned(),
            message: trimmed.to_owned(),
        });
    };

    let mut cols = header.split(',');
    let prio = cols.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(6);
    let _seq = cols.next();
    let usec = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);

    let level = prio & 0x07;
    let severity = match level {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warn",
        5 => "notice",
        6 => "info",
        _ => "debug",
    };

    Some(LogEntry {
        timestamp_unix_ms: boot_epoch_ms.saturating_add(usec / 1000),
        severity: severity.to_owned(),
        facility: "kernel".to_owned(),
        message: message.trim().to_owned(),
    })
}

/// Reads buffered kernel log entries non-blockingly from `path` (e.g. `/dev/kmsg` or synthetic log file).
pub fn read_kmsg_tail(path: &Path, tail_lines: usize) -> Result<Vec<LogEntry>, String> {
    let fd = open(path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut file = File::from(fd);

    let boot_epoch_ms = now_unix_ms();
    let mut entries = Vec::new();
    let mut buf = [0u8; 8192];
    let mut remainder = String::new();

    // Bound total iterations so a noisy device cannot stall snapshot collection indefinitely.
    for _ in 0..512 {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                remainder.push_str(&String::from_utf8_lossy(&buf[..n]));
                while let Some(pos) = remainder.find('\n') {
                    let line: String = remainder.drain(..=pos).collect();
                    if let Some(entry) = parse_kmsg_line(&line, boot_epoch_ms) {
                        entries.push(entry);
                    }
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::BrokenPipe) => {
                break;
            }
            Err(err) => return Err(format!("read {}: {err}", path.display())),
        }
    }

    if !remainder.trim().is_empty()
        && let Some(entry) = parse_kmsg_line(&remainder, boot_epoch_ms)
    {
        entries.push(entry);
    }

    if tail_lines > 0 && entries.len() > tail_lines {
        let start = entries.len() - tail_lines;
        entries.drain(0..start);
    }
    Ok(entries)
}

#[derive(Deserialize)]
struct RawAuditEvent {
    timestamp_unix_ms: u64,
    cotis_id: String,
    hook: String,
    action: String,
    allowed: bool,
    detail: String,
}

/// Reads persisted JSONL audit/LSM denial events recorded by `oquenad` / `ocad`.
#[must_use]
pub fn read_audit_events(path: &Path, cotis_filter: &str, denied_only: bool) -> Vec<LsmEvent> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut events = Vec::new();
    for line in raw.lines() {
        let Ok(rec) = serde_json::from_str::<RawAuditEvent>(line) else {
            continue;
        };
        if !cotis_filter.is_empty() && rec.cotis_id != cotis_filter {
            continue;
        }
        if denied_only && rec.allowed {
            continue;
        }
        events.push(LsmEvent {
            timestamp_unix_ms: rec.timestamp_unix_ms,
            cotis_id: rec.cotis_id,
            hook: rec.hook,
            action: rec.action,
            allowed: rec.allowed,
            detail: rec.detail,
        });
    }
    events
}

#[must_use]
fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_kmsg_priorities_tails_files_and_filters_audit_jsonl() {
        let dir = tempdir().unwrap();
        let kmsg = dir.path().join("kmsg");
        fs::write(
            &kmsg,
            "6,1,1200,-;Booting IbitusOS kernel\n3,2,2500,-;sample err line\n4,3,3500,-;sample warn\n",
        )
        .unwrap();

        let tail = read_kmsg_tail(&kmsg, 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].severity, "err");
        assert_eq!(tail[1].severity, "warn");
        assert_eq!(tail[1].message, "sample warn");

        assert!(read_kmsg_tail(&dir.path().join("absent"), 5).is_err());
        assert_eq!(parse_kmsg_line("   \n", 0), None);
        assert_eq!(
            parse_kmsg_line("plain raw text", 5).unwrap().severity,
            "info"
        );
        for (prio, expected) in [
            (0, "emerg"),
            (1, "alert"),
            (2, "crit"),
            (5, "notice"),
            (7, "debug"),
        ] {
            let entry = parse_kmsg_line(&format!("{prio},1,0,-;msg"), 0).unwrap();
            assert_eq!(entry.severity, expected);
        }

        let audit = dir.path().join("audit.jsonl");
        fs::write(
            &audit,
            "{\"timestamp_unix_ms\":10,\"cotis_id\":\"a\",\"hook\":\"cedar\",\"action\":\"NodeRead\",\"allowed\":true,\"detail\":\"ok\"}\n\
             {\"timestamp_unix_ms\":11,\"cotis_id\":\"b\",\"hook\":\"cedar\",\"action\":\"CotisManage\",\"allowed\":false,\"detail\":\"denied\"}\n",
        )
        .unwrap();

        let denied = read_audit_events(&audit, "", true);
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].cotis_id, "b");
    }
}
