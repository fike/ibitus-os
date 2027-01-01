// SPDX-License-Identifier: Apache-2.0
//! ANSI-safe aligned table rendering, JSON output, and human-readable protobuf enum labels.

use std::ffi::OsStr;

use clap::ValueEnum;
use quatiara::v0::{CotisState, CotisTier, DiskCacheMode, HealthState, SlotId};
use serde::Serialize;

use crate::error::IbctlError;

/// Output formatting mode for ibctl.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable space-aligned table.
    #[default]
    Table,
    /// Extended space-aligned table including secondary fields.
    Wide,
    /// Structured JSON payload.
    Json,
}

/// Terminal rendering options applied to formatted output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderOptions {
    /// Selected output format.
    pub format: OutputFormat,
    /// Omit header line in table and wide modes.
    pub no_header: bool,
    /// Apply ANSI status coloring on interactive color-capable TTYs.
    pub color: bool,
}

impl From<OutputFormat> for RenderOptions {
    fn from(format: OutputFormat) -> Self {
        Self {
            format,
            no_header: false,
            color: false,
        }
    }
}

/// Determines whether ANSI color output should be enabled based on TTY and env settings.
#[must_use]
pub fn should_use_color(
    stdout_is_tty: bool,
    no_color: Option<&OsStr>,
    term: Option<&OsStr>,
) -> bool {
    stdout_is_tty && no_color.is_none_or(OsStr::is_empty) && term.is_none_or(|t| t != "dumb")
}

/// Detects whether ANSI status coloring should be enabled on stdout.
#[must_use]
pub fn detect_color_enabled() -> bool {
    let is_tty = rustix::termios::isatty(std::io::stdout());
    should_use_color(
        is_tty,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("TERM").as_deref(),
    )
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut scaled = bytes as f64;
    let mut idx = 0usize;
    while scaled >= 1024.0 && idx < UNITS.len() - 1 {
        scaled /= 1024.0;
        idx += 1;
    }
    format!("{scaled:.1} {}", UNITS[idx])
}

/// Formats a duration in seconds into compact human units (for example `45s`, `2m 0s`, `3h 15m`, `2d 4h`).
#[must_use]
pub fn format_duration_human(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    let rem_secs = secs % 60;
    if mins < 60 {
        return format!("{mins}m {rem_secs}s");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    if hours < 24 {
        return format!("{hours}h {rem_mins}m");
    }
    let days = hours / 24;
    let rem_hours = hours % 24;
    format!("{days}d {rem_hours}h")
}

/// Formats a Unix millisecond timestamp as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`), or `"-"` when zero.
#[must_use]
pub fn format_unix_ms_rfc3339(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "-".to_owned();
    }
    let total_secs = i64::try_from(unix_ms / 1_000).unwrap_or(i64::MAX);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Strips ANSI CSI/OSC escape sequences and control characters so server strings cannot tamper with
/// terminal state or inject misleading tabular separators.
#[must_use]
pub fn sanitize_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if matches!(ch, '\t' | '\r' | '\n') {
            out.push(' ');
            continue;
        }
        let code = ch as u32;
        if code < 0x20
            || code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || code == 0x061c
            || code == 0x200e
            || code == 0x200f
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
        {
            continue;
        }
        out.push(ch);
    }
    out
}

fn colorize_status_cell(clean: &str, padded: &str) -> String {
    let code = match clean {
        "PASS" | "HEALTHY" | "RUNNING" => Some("32"),
        "FAIL" | "UNHEALTHY" | "FAILED" => Some("31"),
        "WAIVED" | "DEGRADED" | "FROZEN" => Some("33"),
        _ => None,
    };
    match code {
        Some(c) => format!("\x1b[{c}m{padded}\x1b[0m"),
        None => padded.to_owned(),
    }
}

/// Renders an ANSI-sanitized, space-aligned table with optional header omission and status colors.
#[must_use]
pub fn render_table_with_options(
    headers: &[&str],
    rows: &[Vec<String>],
    opts: RenderOptions,
) -> String {
    let clean_headers: Vec<String> = headers.iter().map(|h| sanitize_cell(h)).collect();
    let clean_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| sanitize_cell(cell)).collect())
        .collect();

    if opts.no_header && clean_rows.is_empty() {
        return String::new();
    }

    let mut widths: Vec<usize> = if opts.no_header {
        vec![0usize; clean_headers.len()]
    } else {
        clean_headers.iter().map(|h| h.chars().count()).collect()
    };
    for row in &clean_rows {
        for (idx, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(idx) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let format_row = |cells: &[String], allow_color: bool| -> String {
        let mut line = String::new();
        let last_idx = widths.len().saturating_sub(1);
        for (idx, width) in widths.iter().enumerate() {
            if idx > 0 {
                line.push_str("  ");
            }
            let cell = cells.get(idx).map_or("", String::as_str);
            let formatted = if idx == last_idx && !allow_color {
                cell.to_owned()
            } else {
                format!("{cell:<width$}")
            };
            if allow_color {
                line.push_str(&colorize_status_cell(cell, &formatted));
            } else {
                line.push_str(&formatted);
            }
        }
        line.trim_end().to_owned()
    };

    let cap = clean_rows
        .len()
        .saturating_add(usize::from(!opts.no_header));
    let mut lines = Vec::with_capacity(cap);
    if !opts.no_header {
        lines.push(format_row(&clean_headers, false));
    }
    for row in &clean_rows {
        lines.push(format_row(row, opts.color));
    }
    lines.join("\n")
}

/// Renders an ANSI-sanitized, space-aligned table separated by two spaces (`  `) per column.
#[must_use]
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    render_table_with_options(headers, rows, RenderOptions::default())
}

/// Converts a raw `SlotId` protobuf enum value into a human-readable label.
#[must_use]
pub fn format_slot_id(raw: i32) -> &'static str {
    match SlotId::try_from(raw).unwrap_or(SlotId::Unspecified) {
        SlotId::A => "A",
        SlotId::B => "B",
        SlotId::Unspecified => "UNSPECIFIED",
    }
}

/// Converts a raw `HealthState` protobuf enum value into a human-readable label.
#[must_use]
pub fn format_health_state(raw: i32) -> &'static str {
    match HealthState::try_from(raw).unwrap_or(HealthState::Unspecified) {
        HealthState::Healthy => "HEALTHY",
        HealthState::Degraded => "DEGRADED",
        HealthState::Unhealthy => "UNHEALTHY",
        HealthState::Unspecified => "UNSPECIFIED",
    }
}

/// Converts a raw `CotisState` protobuf enum value into a human-readable label.
#[must_use]
pub fn format_cotis_state(raw: i32) -> &'static str {
    match CotisState::try_from(raw).unwrap_or(CotisState::Unspecified) {
        CotisState::Allocated => "ALLOCATED",
        CotisState::Running => "RUNNING",
        CotisState::Frozen => "FROZEN",
        CotisState::Stopped => "STOPPED",
        CotisState::Failed => "FAILED",
        CotisState::Unspecified => "UNSPECIFIED",
    }
}

/// Converts a raw `CotisTier` protobuf enum value into a human-readable label.
#[must_use]
pub fn format_cotis_tier(raw: i32) -> &'static str {
    match CotisTier::try_from(raw).unwrap_or(CotisTier::Unspecified) {
        CotisTier::Oci => "OCI",
        CotisTier::MicrovmEphemeral => "MICROVM_EPHEMERAL",
        CotisTier::MicrovmStateful => "MICROVM_STATEFUL",
        CotisTier::WasiCapability => "WASI_CAPABILITY",
        CotisTier::Unspecified => "UNSPECIFIED",
    }
}

/// Converts a raw `DiskCacheMode` protobuf enum value into a human-readable label.
#[must_use]
pub fn format_disk_cache_mode(raw: i32) -> &'static str {
    match DiskCacheMode::try_from(raw).unwrap_or(DiskCacheMode::Unspecified) {
        DiskCacheMode::Writeback => "WRITEBACK",
        DiskCacheMode::Writethrough => "WRITETHROUGH",
        DiskCacheMode::DirectSync => "DIRECT_SYNC",
        DiskCacheMode::Unspecified => "UNSPECIFIED",
    }
}

/// Serializes pretty JSON, standard table, or wide table according to `opts.format`.
pub fn format_output_with_wide<T: Serialize, FT: FnOnce() -> String, FW: FnOnce() -> String>(
    opts: RenderOptions,
    payload: &T,
    table_fn: FT,
    wide_fn: FW,
) -> Result<String, IbctlError> {
    match opts.format {
        OutputFormat::Table => Ok(table_fn()),
        OutputFormat::Wide => Ok(wide_fn()),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(payload)?),
    }
}

/// Serializes either pretty JSON or an aligned table (`Wide` defaults to `table_fn`) according to `fmt`.
pub fn format_output<T: Serialize, F: FnOnce() -> String>(
    fmt: OutputFormat,
    payload: &T,
    table_fn: F,
) -> Result<String, IbctlError> {
    match fmt {
        OutputFormat::Table | OutputFormat::Wide => Ok(table_fn()),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(payload)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_ansi_controls_renders_aligned_tables_and_maps_enum_labels() {
        let dirty =
            "\x1b[31mred\x1b[0m\tcol\nline2\x00\x7f\u{0085}\x1b]0;title\x07ok\x1b]1;b\x1b\\done";
        assert_eq!(sanitize_cell(dirty), "red col line2okdone");
        assert_eq!(sanitize_cell("bare\x1besc"), "bareesc");
        assert_eq!(sanitize_cell("hello world"), "hello world");
        assert_eq!(sanitize_cell("\x1b]1;a\\b\x07done"), "done");
        assert_eq!(
            sanitize_cell("a\u{202E}b\u{2066}c\u{2069}d\u{200E}e\u{200F}f\u{061C}g"),
            "abcdefg"
        );

        let rendered = render_table(
            &["ID", "DETAIL"],
            &[
                vec!["a".to_owned(), "short".to_owned()],
                vec![
                    "longer-id".to_owned(),
                    "\x1b[33mwarn\x1b[0m\tmsg".to_owned(),
                ],
            ],
        );
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "ID         DETAIL");
        assert_eq!(lines[1], "a          short");
        assert_eq!(lines[2], "longer-id  warn msg");

        assert_eq!(format_slot_id(SlotId::A as i32), "A");
        assert_eq!(format_slot_id(SlotId::B as i32), "B");
        assert_eq!(format_slot_id(99), "UNSPECIFIED");

        assert_eq!(format_health_state(HealthState::Healthy as i32), "HEALTHY");
        assert_eq!(
            format_health_state(HealthState::Degraded as i32),
            "DEGRADED"
        );
        assert_eq!(
            format_health_state(HealthState::Unhealthy as i32),
            "UNHEALTHY"
        );
        assert_eq!(format_health_state(0), "UNSPECIFIED");

        assert_eq!(
            format_cotis_state(CotisState::Allocated as i32),
            "ALLOCATED"
        );
        assert_eq!(format_cotis_state(CotisState::Running as i32), "RUNNING");
        assert_eq!(format_cotis_state(CotisState::Frozen as i32), "FROZEN");
        assert_eq!(format_cotis_state(CotisState::Stopped as i32), "STOPPED");
        assert_eq!(format_cotis_state(CotisState::Failed as i32), "FAILED");
        assert_eq!(format_cotis_state(-1), "UNSPECIFIED");

        assert_eq!(format_cotis_tier(CotisTier::Oci as i32), "OCI");
        assert_eq!(
            format_cotis_tier(CotisTier::MicrovmEphemeral as i32),
            "MICROVM_EPHEMERAL"
        );
        assert_eq!(
            format_cotis_tier(CotisTier::MicrovmStateful as i32),
            "MICROVM_STATEFUL"
        );
        assert_eq!(
            format_cotis_tier(CotisTier::WasiCapability as i32),
            "WASI_CAPABILITY"
        );
        assert_eq!(format_cotis_tier(0), "UNSPECIFIED");

        assert_eq!(
            format_disk_cache_mode(DiskCacheMode::Writeback as i32),
            "WRITEBACK"
        );
        assert_eq!(
            format_disk_cache_mode(DiskCacheMode::Writethrough as i32),
            "WRITETHROUGH"
        );
        assert_eq!(
            format_disk_cache_mode(DiskCacheMode::DirectSync as i32),
            "DIRECT_SYNC"
        );
        assert_eq!(format_disk_cache_mode(0), "UNSPECIFIED");

        let json = format_output(OutputFormat::Json, &serde_json::json!({"ok": true}), || {
            "unused".to_owned()
        })
        .unwrap();
        assert!(json.contains("\"ok\": true"));
        let tbl = format_output(OutputFormat::Table, &serde_json::json!({}), || {
            "tbl".to_owned()
        })
        .unwrap();
        assert_eq!(tbl, "tbl");

        let wide = format_output_with_wide(
            RenderOptions {
                format: OutputFormat::Wide,
                no_header: false,
                color: false,
            },
            &serde_json::json!({}),
            || "short".to_owned(),
            || "wide".to_owned(),
        )
        .unwrap();
        assert_eq!(wide, "wide");

        let no_hdr = render_table_with_options(
            &["ID", "STATUS"],
            &[vec!["a".to_owned(), "PASS".to_owned()]],
            RenderOptions {
                format: OutputFormat::Table,
                no_header: true,
                color: true,
            },
        );
        assert!(!no_hdr.contains("ID"));
        assert!(no_hdr.contains("\x1b[32mPASS\x1b[0m"));
        assert_eq!(
            render_table_with_options(
                &["ID"],
                &[],
                RenderOptions {
                    format: OutputFormat::Table,
                    no_header: true,
                    color: false,
                },
            ),
            ""
        );

        assert!(should_use_color(
            true,
            None,
            Some(OsStr::new("xterm-256color"))
        ));
        assert!(should_use_color(true, Some(OsStr::new("")), None));
        assert!(!should_use_color(true, Some(OsStr::new("1")), None));
        assert!(!should_use_color(true, None, Some(OsStr::new("dumb"))));
        assert!(!should_use_color(false, None, Some(OsStr::new("xterm"))));

        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(1536), "1.5 KiB");
        assert_eq!(format_bytes_human(32 * 1024 * 1024), "32.0 MiB");
        assert_eq!(format_bytes_human(2 * 1024 * 1024 * 1024), "2.0 GiB");

        assert_eq!(format_duration_human(45), "45s");
        assert_eq!(format_duration_human(120), "2m 0s");
        assert_eq!(format_duration_human(3 * 3600 + 15 * 60), "3h 15m");
        assert_eq!(format_duration_human(2 * 86400 + 4 * 3600), "2d 4h");

        assert_eq!(format_unix_ms_rfc3339(0), "-");
        assert_eq!(format_unix_ms_rfc3339(1_000), "1970-01-01T00:00:01Z");
        assert_eq!(
            format_unix_ms_rfc3339(1_709_164_800_000),
            "2024-02-29T00:00:00Z"
        );
        assert_eq!(
            format_unix_ms_rfc3339(1_798_761_600_000),
            "2027-01-01T00:00:00Z"
        );
    }
}
