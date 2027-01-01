// SPDX-License-Identifier: Apache-2.0
//! Non-blocking Linux `/dev/kmsg` kernel log parser & bounded reader plus LSM JSONL audit reader.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};

use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{LogEntry, LsmEvent};
use rustix::fs::{Mode, OFlags, open};
use rustix::time::{ClockId, clock_gettime};
use serde::Deserialize;

/// Maximum kernel log records returned by an unbounded snapshot read.
pub const MAX_KMSG_SNAPSHOT_ENTRIES: usize = 4096;
/// Maximum `tail_lines` accepted per kernel log stream request.
pub const MAX_KMSG_TAIL_LINES: usize = MAX_KMSG_SNAPSHOT_ENTRIES;
/// Maximum `read()` loop iterations when draining `/dev/kmsg`.
pub const MAX_KMSG_READ_ITERATIONS: usize = 16_384;
/// Maximum un-terminated remainder bytes retained for a single kmsg record.
pub const MAX_KMSG_LINE_BYTES: usize = 64 * 1024;
/// Maximum audit JSONL bytes read per query/bundle export (`4 MiB`).
pub const MAX_AUDIT_READ_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum audit events buffered in memory per query/bundle export.
pub const MAX_AUDIT_EVENTS: usize = 10_000;
const MAX_EPIPE_RETRIES: usize = 8;

/// Parsed `/dev/kmsg` record preserving kernel monotonic sequence number for deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKmsg {
    /// Kernel `/dev/kmsg` sequence number when present in header.
    pub seq: Option<u64>,
    /// Normalized `LogEntry`.
    pub entry: LogEntry,
}

/// Computes wall-clock epoch time of kernel boot (`now_unix_ms - CLOCK_BOOTTIME`).
#[must_use]
pub fn current_boot_epoch_ms() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
    let secs_ms = u64::try_from(ts.tv_sec).unwrap_or(0).saturating_mul(1000);
    let sub_ms = u64::try_from(ts.tv_nsec / 1_000_000).unwrap_or(0);
    now_unix_ms().saturating_sub(secs_ms.saturating_add(sub_ms))
}

/// Parses one Linux `/dev/kmsg` record (`<prio>,<seq>,<usec>,...;<msg>`), skipping leading-space continuations.
#[must_use]
pub fn parse_kmsg_record(line: &str, boot_epoch_ms: u64) -> Option<ParsedKmsg> {
    if line.starts_with(' ') {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some((header, message)) = trimmed.split_once(';') else {
        return Some(ParsedKmsg {
            seq: None,
            entry: LogEntry {
                timestamp_unix_ms: boot_epoch_ms,
                severity: "info".to_owned(),
                facility: "kernel".to_owned(),
                message: trimmed.to_owned(),
            },
        });
    };

    let mut cols = header.split(',');
    let prio = cols.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(6);
    let seq = cols.next().and_then(|s| s.trim().parse::<u64>().ok());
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

    Some(ParsedKmsg {
        seq,
        entry: LogEntry {
            timestamp_unix_ms: boot_epoch_ms.saturating_add(usec / 1000),
            severity: severity.to_owned(),
            facility: "kernel".to_owned(),
            message: message.trim().to_owned(),
        },
    })
}

/// Parses one Linux `/dev/kmsg` record into a `LogEntry`.
#[must_use]
pub fn parse_kmsg_line(line: &str, boot_epoch_ms: u64) -> Option<LogEntry> {
    parse_kmsg_record(line, boot_epoch_ms).map(|rec| rec.entry)
}

/// Incremental non-blocking `/dev/kmsg` reader tracking kernel sequence numbers across live polls.
pub struct KmsgReader {
    file: File,
    boot_epoch_ms: u64,
    remainder: String,
    last_seq: Option<u64>,
}

impl KmsgReader {
    /// Opens `path` non-blockingly (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`) anchored to
    /// `current_boot_epoch_ms()`.
    pub fn open(path: &Path) -> Result<Self, String> {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("open {}: {e}", path.display()))?;
        Ok(Self {
            file: File::from(fd),
            boot_epoch_ms: current_boot_epoch_ms(),
            remainder: String::new(),
            last_seq: None,
        })
    }

    fn push_parsed(&mut self, rec: ParsedKmsg, ring: &mut VecDeque<LogEntry>, cap: usize) {
        if let (Some(prev), Some(cur)) = (self.last_seq, rec.seq)
            && cur <= prev
        {
            return;
        }
        if let Some(cur) = rec.seq {
            self.last_seq = Some(cur);
        }
        if ring.len() >= cap {
            ring.pop_front();
        }
        ring.push_back(rec.entry);
    }

    /// Drains currently available kernel records keeping at most the newest `max_keep` entries
    /// (clamped to `MAX_KMSG_TAIL_LINES`; defaults to `MAX_KMSG_SNAPSHOT_ENTRIES` when `max_keep == 0`),
    /// recovering from `EPIPE` ring overwrites.
    pub fn drain_available(&mut self, max_keep: usize) -> Result<Vec<LogEntry>, String> {
        let cap = if max_keep > 0 {
            max_keep.min(MAX_KMSG_TAIL_LINES)
        } else {
            MAX_KMSG_SNAPSHOT_ENTRIES
        };
        let mut ring = VecDeque::new();
        let mut buf = [0u8; 8192];
        let mut epipe_retries = 0usize;
        let mut reached_eof = false;

        for _ in 0..MAX_KMSG_READ_ITERATIONS {
            match self.file.read(&mut buf) {
                Ok(0) => {
                    reached_eof = true;
                    break;
                }
                Ok(n) => {
                    epipe_retries = 0;
                    self.remainder.push_str(&String::from_utf8_lossy(&buf[..n]));
                    while let Some(pos) = self.remainder.find('\n') {
                        let line: String = self.remainder.drain(..=pos).collect();
                        if let Some(rec) = parse_kmsg_record(&line, self.boot_epoch_ms) {
                            self.push_parsed(rec, &mut ring, cap);
                        }
                    }
                    if self.remainder.len() > MAX_KMSG_LINE_BYTES {
                        self.remainder.clear();
                    }
                }
                Err(err) if err.kind() == ErrorKind::BrokenPipe => {
                    epipe_retries = epipe_retries.saturating_add(1);
                    if epipe_retries > MAX_EPIPE_RETRIES {
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) => return Err(format!("read kmsg: {err}")),
            }
        }

        if reached_eof && !self.remainder.is_empty() {
            let tail = std::mem::take(&mut self.remainder);
            if let Some(rec) = parse_kmsg_record(&tail, self.boot_epoch_ms) {
                self.push_parsed(rec, &mut ring, cap);
            }
        }

        Ok(ring.into_iter().collect())
    }
}

/// Reads the newest `tail_lines` kernel log entries non-blockingly from `path`.
pub fn read_kmsg_tail(path: &Path, tail_lines: usize) -> Result<Vec<LogEntry>, String> {
    KmsgReader::open(path)?.drain_available(tail_lines)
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

fn read_single_audit_file(
    path: &Path,
    cotis_filter: &str,
    denied_only: bool,
    redact_detail: bool,
    events: &mut VecDeque<LsmEvent>,
) {
    let Ok(fd) = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return;
    };
    if !meta.file_type().is_file() {
        return;
    }
    let mut reader = BufReader::new(file.take(MAX_AUDIT_READ_BYTES));
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let Ok(rec) = serde_json::from_str::<RawAuditEvent>(&line) else {
                    continue;
                };
                if !cotis_filter.is_empty() && rec.cotis_id != cotis_filter {
                    continue;
                }
                if denied_only && rec.allowed {
                    continue;
                }
                if events.len() >= MAX_AUDIT_EVENTS {
                    events.pop_front();
                }
                let detail = if redact_detail {
                    crate::bundle::sanitize_single_line(&rec.detail)
                } else {
                    rec.detail
                };
                events.push_back(LsmEvent {
                    timestamp_unix_ms: rec.timestamp_unix_ms,
                    cotis_id: rec.cotis_id,
                    hook: rec.hook,
                    action: rec.action,
                    allowed: rec.allowed,
                    detail,
                });
            }
        }
    }
}

/// Reads bounded persisted JSONL audit/LSM denial events with configurable secret redaction,
/// reading rotated `<path>.1` before `<path>` while rejecting symlinks and non-regular files.
#[must_use]
pub(crate) fn read_audit_events_with_redaction(
    path: &Path,
    cotis_filter: &str,
    denied_only: bool,
    redact_detail: bool,
) -> Vec<LsmEvent> {
    let mut events = VecDeque::new();
    let rotated = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".1");
        PathBuf::from(os)
    };
    read_single_audit_file(
        &rotated,
        cotis_filter,
        denied_only,
        redact_detail,
        &mut events,
    );
    read_single_audit_file(path, cotis_filter, denied_only, redact_detail, &mut events);
    events.into_iter().collect()
}

/// Reads bounded persisted JSONL audit/LSM denial events recorded by `oquenad` / `ocad` with
/// fail-closed secret redaction applied to `detail`, reading rotated `<path>.1` before `<path>`
/// in chronological order while rejecting symlinks and non-regular files.
#[must_use]
pub fn read_audit_events(path: &Path, cotis_filter: &str, denied_only: bool) -> Vec<LsmEvent> {
    read_audit_events_with_redaction(path, cotis_filter, denied_only, true)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_kmsg_priorities_tails_files_and_filters_audit_jsonl() {
        assert!(current_boot_epoch_ms() <= now_unix_ms());
        assert_eq!(parse_kmsg_line(" SUBSYSTEM=pci\n", 100), None);
        assert_eq!(parse_kmsg_line(" DEVICE=+pci:0000:00:01.0\n", 100), None);

        let dir = tempdir().unwrap();
        let kmsg = dir.path().join("kmsg");
        fs::write(
            &kmsg,
            "6,1,1200,-;Booting IbitusOS kernel\n\
             SUBSYSTEM=pci\n\
             DEVICE=+pci:0000:00:01.0\n\
             3,2,2500,-;sample err line\n\
             4,3,3500,-;sample warn\n",
        )
        .unwrap();

        let tail = read_kmsg_tail(&kmsg, 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].severity, "err");
        assert_eq!(tail[1].severity, "warn");
        assert_eq!(tail[1].message, "sample warn");

        // Verify KmsgReader keeps newest entries across >512 lines and streams only newly appended seqs.
        let large_kmsg = dir.path().join("large-kmsg");
        let content: String = (1..=700u64)
            .map(|seq| format!("6,{seq},{},-;line-{seq}\n", seq * 1000))
            .collect();
        fs::write(&large_kmsg, content).unwrap();
        let mut reader = KmsgReader::open(&large_kmsg).unwrap();
        let initial = reader.drain_available(2).unwrap();
        assert_eq!(initial.len(), 2);
        assert_eq!(initial[0].message, "line-699");
        assert_eq!(initial[1].message, "line-700");

        let mut append_f = OpenOptions::new().append(true).open(&large_kmsg).unwrap();
        writeln!(append_f, "4,700,700000,-;duplicate-seq").unwrap();
        writeln!(append_f, "4,701,701000,-;fresh-line").unwrap();
        drop(append_f);
        let streamed = reader.drain_available(0).unwrap();
        assert_eq!(streamed.len(), 1);
        assert_eq!(streamed[0].message, "fresh-line");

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

        // Rotated audit.jsonl.1 is read oldest-first before current audit.jsonl.
        let rotated = dir.path().join("audit.jsonl.1");
        fs::write(
            &rotated,
            "{\"timestamp_unix_ms\":5,\"cotis_id\":\"old\",\"hook\":\"cedar\",\"action\":\"NodeRead\",\"allowed\":false,\"detail\":\"rotated\"}\n",
        )
        .unwrap();
        let combined = read_audit_events(&audit, "", true);
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[0].cotis_id, "old");
        assert_eq!(combined[1].cotis_id, "b");

        // Symlink audit log and kmsg files are refused fail-closed.
        let sym_audit = dir.path().join("sym-audit.jsonl");
        std::os::unix::fs::symlink(&audit, &sym_audit).unwrap();
        assert!(read_audit_events(&sym_audit, "", false).is_empty());
        let sym_kmsg = dir.path().join("sym-kmsg");
        std::os::unix::fs::symlink(&audit, &sym_kmsg).unwrap();
        assert!(KmsgReader::open(&sym_kmsg).is_err());

        // Tail requests exceeding MAX_KMSG_TAIL_LINES are clamped safely.
        let many_kmsg = dir.path().join("many-kmsg");
        let mut many_buf = String::new();
        for seq in 1..=(MAX_KMSG_TAIL_LINES + 50) {
            many_buf.push_str(&format!("6,{seq},1000,-;m-{seq}\n"));
        }
        fs::write(&many_kmsg, many_buf).unwrap();
        let clamped = read_kmsg_tail(&many_kmsg, usize::MAX).unwrap();
        assert_eq!(clamped.len(), MAX_KMSG_TAIL_LINES);
        assert_eq!(
            clamped.last().unwrap().message,
            format!("m-{}", MAX_KMSG_TAIL_LINES + 50)
        );

        // Audit detail redacts secrets fail-closed in StreamLsmEvents.
        let secret_audit = dir.path().join("secret-audit.jsonl");
        fs::write(
            &secret_audit,
            "{\"timestamp_unix_ms\":42,\"cotis_id\":\"app-01\",\"hook\":\"cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"Bearer secret-tok password=hunter2\"}\n",
        )
        .unwrap();
        let redacted = read_audit_events(&secret_audit, "", false);
        assert_eq!(redacted.len(), 1);
        assert!(!redacted[0].detail.contains("secret-tok"));
        assert!(!redacted[0].detail.contains("hunter2"));
        assert!(redacted[0].detail.contains("[REDACTED]"));
    }
}
