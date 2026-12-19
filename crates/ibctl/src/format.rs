// SPDX-License-Identifier: Apache-2.0
//! ANSI-safe aligned table rendering, JSON output, and human-readable protobuf enum labels.

use std::fmt::Write as _;

use clap::ValueEnum;
use quatiara::v0::{CotisState, CotisTier, DiskCacheMode, HealthState, SlotId};
use serde::Serialize;

use crate::error::IbctlError;

/// Output formatting mode for `ibctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable space-aligned table.
    Table,
    /// Structured JSON payload.
    Json,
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

/// Renders an ANSI-sanitized, space-aligned table separated by two spaces (`  `) per column.
#[must_use]
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let clean_headers: Vec<String> = headers.iter().map(|h| sanitize_cell(h)).collect();
    let clean_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| sanitize_cell(cell)).collect())
        .collect();

    let mut widths: Vec<usize> = clean_headers.iter().map(|h| h.chars().count()).collect();
    for row in &clean_rows {
        for (idx, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(idx) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let format_row = |cells: &[String]| -> String {
        let mut line = String::new();
        for (idx, width) in widths.iter().enumerate() {
            if idx > 0 {
                line.push_str("  ");
            }
            let cell = cells.get(idx).map_or("", String::as_str);
            let _ = write!(line, "{cell:<width$}");
        }
        line.trim_end().to_owned()
    };

    let mut lines = Vec::with_capacity(clean_rows.len().saturating_add(1));
    lines.push(format_row(&clean_headers));
    for row in &clean_rows {
        lines.push(format_row(row));
    }
    lines.join("\n")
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

/// Serializes either pretty JSON or an aligned table according to `fmt`.
pub fn format_output<T: Serialize, F: FnOnce() -> String>(
    fmt: OutputFormat,
    payload: &T,
    table_fn: F,
) -> Result<String, IbctlError> {
    match fmt {
        OutputFormat::Table => Ok(table_fn()),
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
    }
}
