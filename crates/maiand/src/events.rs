// SPDX-License-Identifier: Apache-2.0
//! Unified `EventHub` and bounded source pollers backing `InspectService.WatchEvents` (`maiand`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{EdacEccHealth, NodeEvent, NodeEventKind, NvmeHealth, ThermalZoneReading};
use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;
use tokio::sync::broadcast;

use crate::bundle::{sanitize_single_line, truncate_utf8};
use crate::hardware::{NvmeProbe, read_edac_health, read_nvme_health, read_thermal_zones};
use crate::kmsg::MAX_AUDIT_READ_BYTES;
use crate::pstore::collect_pstore_crashes;
use crate::service::MaiandConfig;

/// Maximum historical `NodeEvent` entries retained in memory for `WatchEvents(tail_events)`.
pub const MAX_WATCH_RING_EVENTS: usize = 1024;
/// Maximum byte length retained for a single event summary.
pub const MAX_EVENT_SUMMARY_BYTES: usize = 4 * 1024;
/// Maximum attribute entries retained on a single event.
pub const MAX_EVENT_ATTRS: usize = 32;
/// Maximum byte length of a single event attribute key.
pub const MAX_EVENT_ATTR_KEY_BYTES: usize = 128;
/// Maximum byte length of a single event attribute value.
pub const MAX_EVENT_ATTR_VALUE_BYTES: usize = 1024;
/// Maximum aggregate byte budget retained across all events in `EventHub`'s ring buffer (`4 MiB`).
pub const MAX_WATCH_RING_BYTES: usize = 4 * 1024 * 1024;

const MAX_EVENT_SEVERITY_BYTES: usize = 32;
const MAX_EVENT_COTIS_ID_BYTES: usize = 64;
const MAX_STATUS_JSON_BYTES: u64 = 64 * 1024;
const MAX_AUDIT_REMAINDER_BYTES: usize = 64 * 1024;
const AUDIT_READ_CHUNK_BYTES: usize = 8 * 1024;
const MIN_POLL_DEBOUNCE: Duration = Duration::from_millis(25);
const DEFAULT_ALERT_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_ALERT_COOLDOWN_ENTRIES: usize = 512;

/// Cached hardware health readings captured during an [`EventPoller`] pass (excluding `pstore`).
#[derive(Debug, Clone, Default)]
pub struct HardwareSnapshot {
    /// NVMe health readings.
    pub nvme_devices: Vec<NvmeHealth>,
    /// EDAC ECC controller readings.
    pub edac_controllers: Vec<EdacEccHealth>,
    /// Thermal zone readings.
    pub thermal_zones: Vec<ThermalZoneReading>,
}

#[derive(Default)]
struct RingBuffer {
    events: VecDeque<NodeEvent>,
    total_bytes: usize,
}

fn event_byte_len(ev: &NodeEvent) -> usize {
    let attrs_bytes = ev.attributes.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    });
    64usize
        .saturating_add(ev.severity.len())
        .saturating_add(ev.cotis_id.len())
        .saturating_add(ev.summary.len())
        .saturating_add(attrs_bytes)
}

/// Thread-safe event hub combining a count- and byte-bounded ring buffer and a
/// `tokio::sync::broadcast` channel with monotonic sequence numbers.
pub struct EventHub {
    tx: broadcast::Sender<NodeEvent>,
    ring: Mutex<RingBuffer>,
    next_seq: AtomicU64,
    dropped_events: AtomicU64,
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl EventHub {
    /// Creates an empty `EventHub` starting sequence numbers at `1`.
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(MAX_WATCH_RING_EVENTS);
        Self {
            tx,
            ring: Mutex::new(RingBuffer {
                events: VecDeque::with_capacity(64),
                total_bytes: 0,
            }),
            next_seq: AtomicU64::new(1),
            dropped_events: AtomicU64::new(0),
        }
    }

    /// Atomically adds `count` to the monotonic dropped-event counter (ring evictions and
    /// subscriber lag gaps) and returns the new total.
    pub fn record_dropped(&self, count: u64) -> u64 {
        let mut cur = self.dropped_events.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(count);
            match self.dropped_events.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the cumulative number of dropped events observed by this hub.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Emits a bounded structured [`NodeEvent`] into the ring buffer and live subscribers.
    pub fn emit(
        &self,
        kind: NodeEventKind,
        severity: &str,
        cotis_id: &str,
        summary: impl Into<String>,
        attributes: HashMap<String, String>,
        timestamp_unix_ms: Option<u64>,
    ) -> NodeEvent {
        let bounded_attrs: HashMap<String, String> = attributes
            .into_iter()
            .take(MAX_EVENT_ATTRS)
            .map(|(k, v)| {
                (
                    truncate_utf8(&k, MAX_EVENT_ATTR_KEY_BYTES),
                    truncate_utf8(&v, MAX_EVENT_ATTR_VALUE_BYTES),
                )
            })
            .collect();
        let raw_summary = summary.into();
        let mut ring = match self.ring.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let sequence = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let event = NodeEvent {
            sequence,
            timestamp_unix_ms: timestamp_unix_ms.unwrap_or_else(now_unix_ms),
            kind: kind as i32,
            severity: truncate_utf8(severity, MAX_EVENT_SEVERITY_BYTES),
            cotis_id: truncate_utf8(cotis_id, MAX_EVENT_COTIS_ID_BYTES),
            summary: truncate_utf8(&raw_summary, MAX_EVENT_SUMMARY_BYTES),
            attributes: bounded_attrs,
        };
        let ev_bytes = event_byte_len(&event);
        let mut evicted_count = 0u64;
        while ring.events.len() >= MAX_WATCH_RING_EVENTS
            || (!ring.events.is_empty()
                && ring.total_bytes.saturating_add(ev_bytes) > MAX_WATCH_RING_BYTES)
        {
            if let Some(evicted) = ring.events.pop_front() {
                ring.total_bytes = ring.total_bytes.saturating_sub(event_byte_len(&evicted));
                evicted_count = evicted_count.saturating_add(1);
            }
        }
        if evicted_count > 0 {
            self.record_dropped(evicted_count);
        }
        ring.total_bytes = ring.total_bytes.saturating_add(ev_bytes);
        ring.events.push_back(event.clone());
        let _ = self.tx.send(event.clone());
        event
    }

    /// Atomically snapshots the bounded ring buffer and subscribes to live subsequent events
    /// without missing or duplicating sequence numbers.
    #[must_use]
    pub fn subscribe(&self) -> (Vec<NodeEvent>, broadcast::Receiver<NodeEvent>) {
        let ring = match self.ring.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let snapshot: Vec<NodeEvent> = ring.events.iter().cloned().collect();
        let rx = self.tx.subscribe();
        (snapshot, rx)
    }
}

/// JSON schema written by `arond` to `svid_status_path` (`/run/ibitus/arond-svid-status.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SvidStatusSnapshot {
    /// Active SPIFFE ID (`spiffe://...`).
    pub spiffe_id: String,
    /// Certificate `notAfter` expiration timestamp in Unix milliseconds.
    pub not_after_unix_ms: u64,
    /// Timestamp of the most recent successful SVID rotation, if any.
    #[serde(default)]
    pub last_rotated_unix_ms: Option<u64>,
    /// Most recent rotation error message, if renewal failed.
    #[serde(default)]
    pub renewal_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct NtpdStatusSnapshot {
    updated_unix_secs: u64,
    nts_peers_active: u32,
    stratum: u8,
    offset_micros: i64,
    synchronized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SlotStateSnapshot {
    active_slot: i32,
    #[serde(default)]
    next_boot_slot: Option<i32>,
    boot_confirmed: bool,
    staged_slot: i32,
}

#[derive(Debug, Deserialize)]
struct RawAuditRecord {
    timestamp_unix_ms: u64,
    cotis_id: String,
    hook: String,
    action: String,
    allowed: bool,
    detail: String,
}

#[derive(Default)]
struct PollerInner {
    audit_initialized: bool,
    audit_file_id: Option<(u64, u64)>,
    audit_offset: u64,
    audit_remainder: Vec<u8>,
    audit_discarding_line: bool,
    slots_initialized: bool,
    last_slots: Option<SlotStateSnapshot>,
    last_svid_alert: Option<(String, u64, Option<String>, &'static str)>,
    last_ntpd_alert: Option<&'static str>,
    active_hw_alerts: HashSet<String>,
    alert_cooldowns: HashMap<String, Instant>,
    last_hw_snapshot: Option<HardwareSnapshot>,
    last_polled_at: Option<Instant>,
}

/// Stateful incremental poller ingesting audit logs, `pstore`, A/B slot state, SVID status,
/// `ntpd-rs` clock status, and hardware health alerts into [`EventHub`].
#[derive(Default)]
pub struct EventPoller {
    inner: Mutex<PollerInner>,
    pstore_lock: Mutex<()>,
}

impl EventPoller {
    /// Creates a new `EventPoller`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recent cached sysfs hardware snapshot (excluding `pstore`).
    #[must_use]
    pub fn last_hardware_snapshot(&self) -> Option<HardwareSnapshot> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.last_hw_snapshot.clone())
    }

    /// Polls all configured sources (throttled by `MIN_POLL_DEBOUNCE` unless `force` is `true`).
    /// Runs `pstore` archival outside `inner` lock so heavy disk I/O does not block other state updates.
    pub fn poll(
        &self,
        cfg: &MaiandConfig,
        hub: &EventHub,
        nvme_probe: Option<&dyn NvmeProbe>,
        force: bool,
    ) {
        let should_poll = {
            let mut inner = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if !force
                && let Some(prev) = inner.last_polled_at
                && prev.elapsed() < MIN_POLL_DEBOUNCE
            {
                false
            } else {
                inner.last_polled_at = Some(Instant::now());
                poll_audit_log(&mut inner, &cfg.audit_log_path, hub);
                poll_slots(&mut inner, &cfg.slots_path, hub);
                poll_svid_status(
                    &mut inner,
                    &cfg.svid_status_path,
                    cfg.svid_warning_window_ms,
                    hub,
                );
                poll_ntpd_status(
                    &mut inner,
                    &cfg.ntpd_status_path,
                    cfg.ntpd_max_staleness_secs,
                    hub,
                );
                poll_hardware_alerts(&mut inner, cfg, hub, nvme_probe);
                true
            }
        };
        if !should_poll {
            return;
        }
        if force {
            let _guard = match self.pstore_lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            poll_pstore(cfg, hub);
        } else if let Ok(_guard) = self.pstore_lock.try_lock() {
            poll_pstore(cfg, hub);
        }
    }
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

fn should_emit_with_cooldown(inner: &mut PollerInner, key: &str, now: Instant) -> bool {
    if inner
        .alert_cooldowns
        .get(key)
        .is_some_and(|prev| now.saturating_duration_since(*prev) < DEFAULT_ALERT_COOLDOWN)
    {
        return false;
    }
    if inner.alert_cooldowns.len() >= MAX_ALERT_COOLDOWN_ENTRIES {
        inner
            .alert_cooldowns
            .retain(|_, ts| now.saturating_duration_since(*ts) < DEFAULT_ALERT_COOLDOWN);
        if inner.alert_cooldowns.len() >= MAX_ALERT_COOLDOWN_ENTRIES
            && let Some(oldest_key) = inner
                .alert_cooldowns
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
        {
            inner.alert_cooldowns.remove(&oldest_key);
        }
    }
    inner.alert_cooldowns.insert(key.to_owned(), now);
    true
}

fn drain_audit_bytes(
    file: &mut File,
    offset: &mut u64,
    remainder: &mut Vec<u8>,
    discarding: &mut bool,
    hub: &EventHub,
) {
    let mut chunk = [0u8; AUDIT_READ_CHUNK_BYTES];
    let mut total_read = 0u64;
    while total_read < MAX_AUDIT_READ_BYTES {
        let max_step = MAX_AUDIT_READ_BYTES
            .saturating_sub(total_read)
            .min(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        let want = usize::try_from(max_step).unwrap_or(chunk.len());
        let Ok(n) = file.read(&mut chunk[..want]) else {
            break;
        };
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total_read = total_read.saturating_add(n_u64);
        *offset = offset.saturating_add(n_u64);
        for &b in &chunk[..n] {
            if b == b'\n' {
                if *discarding {
                    *discarding = false;
                } else {
                    let line = String::from_utf8_lossy(remainder);
                    emit_audit_line(&line, hub);
                    remainder.clear();
                }
            } else if !*discarding {
                if remainder.len() >= MAX_AUDIT_REMAINDER_BYTES {
                    remainder.clear();
                    *discarding = true;
                } else {
                    remainder.push(b);
                }
            }
        }
    }
}

fn poll_audit_log(inner: &mut PollerInner, audit_path: &Path, hub: &EventHub) {
    if !inner.audit_initialized {
        let rotated = rotated_path(audit_path);
        if let Some((mut file, _)) = open_regular_nofollow(&rotated) {
            let mut rot_offset = 0u64;
            let mut rot_rem = Vec::new();
            let mut rot_disc = false;
            drain_audit_bytes(&mut file, &mut rot_offset, &mut rot_rem, &mut rot_disc, hub);
            if !rot_disc && !rot_rem.is_empty() {
                emit_audit_line(&String::from_utf8_lossy(&rot_rem), hub);
            }
        }
        if let Some((mut file, file_id)) = open_regular_nofollow(audit_path) {
            let mut offset = 0u64;
            let mut rem = Vec::new();
            let mut disc = false;
            drain_audit_bytes(&mut file, &mut offset, &mut rem, &mut disc, hub);
            inner.audit_file_id = Some(file_id);
            inner.audit_offset = offset;
            inner.audit_remainder = rem;
            inner.audit_discarding_line = disc;
        }
        inner.audit_initialized = true;
        return;
    }

    let Some((mut file, file_id)) = open_regular_nofollow(audit_path) else {
        return;
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if inner.audit_file_id.is_some() && inner.audit_file_id != Some(file_id) {
        let prev_id = inner.audit_file_id;
        let rotated = rotated_path(audit_path);
        if let Some((mut rot_file, rot_id)) = open_regular_nofollow(&rotated)
            && Some(rot_id) == prev_id
        {
            let rot_len = rot_file.metadata().map(|m| m.len()).unwrap_or(0);
            if rot_len >= inner.audit_offset
                && rot_file.seek(SeekFrom::Start(inner.audit_offset)).is_ok()
            {
                let mut rot_off = inner.audit_offset;
                let mut rem = std::mem::take(&mut inner.audit_remainder);
                let mut disc = inner.audit_discarding_line;
                drain_audit_bytes(&mut rot_file, &mut rot_off, &mut rem, &mut disc, hub);
                if !disc && !rem.is_empty() {
                    emit_audit_line(&String::from_utf8_lossy(&rem), hub);
                }
            }
        }
        inner.audit_file_id = Some(file_id);
        inner.audit_offset = 0;
        inner.audit_remainder.clear();
        inner.audit_discarding_line = false;
    } else if file_len < inner.audit_offset {
        inner.audit_offset = 0;
        inner.audit_remainder.clear();
        inner.audit_discarding_line = false;
    } else if inner.audit_file_id.is_none() {
        inner.audit_file_id = Some(file_id);
    }

    if file_len == inner.audit_offset {
        return;
    }
    if file.seek(SeekFrom::Start(inner.audit_offset)).is_err() {
        return;
    }
    let mut offset = inner.audit_offset;
    let mut rem = std::mem::take(&mut inner.audit_remainder);
    let mut disc = inner.audit_discarding_line;
    drain_audit_bytes(&mut file, &mut offset, &mut rem, &mut disc, hub);
    inner.audit_offset = offset;
    inner.audit_remainder = rem;
    inner.audit_discarding_line = disc;
}

fn emit_audit_line(line: &str, hub: &EventHub) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(rec) = serde_json::from_str::<RawAuditRecord>(trimmed) else {
        return;
    };
    let Some((kind, severity)) = classify_audit_record(&rec) else {
        return;
    };
    let mut attrs = HashMap::new();
    attrs.insert("hook".to_owned(), rec.hook);
    attrs.insert("action".to_owned(), rec.action.clone());
    attrs.insert("allowed".to_owned(), rec.allowed.to_string());
    let summary = if rec.detail.is_empty() {
        format!(
            "{} ({})",
            rec.action,
            if rec.allowed { "allowed" } else { "denied" }
        )
    } else {
        sanitize_single_line(&rec.detail)
    };
    let cotis_id = if rec.cotis_id.is_empty() {
        "host"
    } else {
        rec.cotis_id.as_str()
    };
    hub.emit(
        kind,
        severity,
        cotis_id,
        summary,
        attrs,
        Some(rec.timestamp_unix_ms),
    );
}

fn classify_audit_record(rec: &RawAuditRecord) -> Option<(NodeEventKind, &'static str)> {
    let action_lower = rec.action.to_ascii_lowercase();
    let hook_lower = rec.hook.to_ascii_lowercase();

    if !rec.allowed {
        return Some((NodeEventKind::CedarDenial, "warn"));
    }
    if action_lower.contains("policybundle")
        || action_lower.contains("installpolicy")
        || hook_lower.contains("policy_update")
    {
        return Some((NodeEventKind::PolicyUpdated, "info"));
    }
    if action_lower.contains("restart")
        || action_lower.contains("startcotis")
        || action_lower.contains("stopcotis")
        || hook_lower.contains("restart")
        || hook_lower.contains("lifecycle")
    {
        return Some((NodeEventKind::CotisRestart, "info"));
    }
    None
}

fn poll_pstore(cfg: &MaiandConfig, hub: &EventHub) {
    match collect_pstore_crashes(
        &cfg.pstore_dir,
        &cfg.state_dir,
        cfg.clear_pstore_after_archive,
    ) {
        Ok(entries) => {
            for entry in entries {
                let mut attrs = HashMap::new();
                attrs.insert("entry_name".to_owned(), entry.entry_name.clone());
                attrs.insert("sha256_digest".to_owned(), entry.sha256_digest);
                attrs.insert("size_bytes".to_owned(), entry.size_bytes.to_string());
                hub.emit(
                    NodeEventKind::CrashDumpCollected,
                    "warn",
                    "host",
                    format!(
                        "collected pstore crash dump '{}' ({} bytes)",
                        entry.entry_name, entry.size_bytes
                    ),
                    attrs,
                    Some(entry.collected_unix_ms),
                );
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "pstore crash collection error");
        }
    }
}

fn poll_slots(inner: &mut PollerInner, slots_path: &Path, hub: &EventHub) {
    let current = read_bounded_json::<SlotStateSnapshot>(slots_path);
    if !inner.slots_initialized {
        inner.slots_initialized = true;
        if let Some(ref snap) = current
            && (snap.next_boot_slot.is_some() || snap.staged_slot != 0 || !snap.boot_confirmed)
        {
            emit_slot_change(snap, hub);
        }
        inner.last_slots = current;
        return;
    }

    if let Some(snap) = current
        && inner.last_slots.as_ref() != Some(&snap)
    {
        emit_slot_change(&snap, hub);
        inner.last_slots = Some(snap);
    }
}

fn emit_slot_change(snap: &SlotStateSnapshot, hub: &EventHub) {
    let mut attrs = HashMap::new();
    attrs.insert("active_slot".to_owned(), snap.active_slot.to_string());
    attrs.insert("staged_slot".to_owned(), snap.staged_slot.to_string());
    attrs.insert("boot_confirmed".to_owned(), snap.boot_confirmed.to_string());
    if let Some(next) = snap.next_boot_slot {
        attrs.insert("next_boot_slot".to_owned(), next.to_string());
    }
    let summary = format!(
        "A/B slot state updated (active={}, staged={}, next_boot={:?}, boot_confirmed={})",
        snap.active_slot, snap.staged_slot, snap.next_boot_slot, snap.boot_confirmed
    );
    hub.emit(
        NodeEventKind::SlotChange,
        "info",
        "pisasud",
        summary,
        attrs,
        None,
    );
}

fn poll_svid_status(
    inner: &mut PollerInner,
    svid_path: &Path,
    warning_window_ms: u64,
    hub: &EventHub,
) {
    let Some(snap) = read_bounded_json::<SvidStatusSnapshot>(svid_path) else {
        inner.last_svid_alert = None;
        return;
    };
    let now_ms = now_unix_ms();
    let remaining_ms = snap.not_after_unix_ms.saturating_sub(now_ms);
    let low_ttl = snap.not_after_unix_ms <= now_ms.saturating_add(warning_window_ms);
    if !low_ttl && snap.renewal_error.is_none() {
        inner.last_svid_alert = None;
        return;
    }

    let sanitized_error = snap.renewal_error.as_deref().map(sanitize_single_line);
    let (severity, summary) = match sanitized_error {
        Some(ref err) => (
            "err",
            format!("X.509-SVID renewal error for '{}': {err}", snap.spiffe_id),
        ),
        None if snap.not_after_unix_ms <= now_ms => (
            "crit",
            format!("X.509-SVID '{}' is expired", snap.spiffe_id),
        ),
        None => (
            "warn",
            format!(
                "X.509-SVID '{}' expiring in {}s",
                snap.spiffe_id,
                remaining_ms / 1000
            ),
        ),
    };

    let key = (
        snap.spiffe_id.clone(),
        snap.not_after_unix_ms,
        snap.renewal_error.clone(),
        severity,
    );
    if inner.last_svid_alert.as_ref() == Some(&key) {
        return;
    }
    inner.last_svid_alert = Some(key);

    let mut attrs = HashMap::new();
    attrs.insert("spiffe_id".to_owned(), snap.spiffe_id.clone());
    attrs.insert(
        "not_after_unix_ms".to_owned(),
        snap.not_after_unix_ms.to_string(),
    );
    attrs.insert("remaining_ms".to_owned(), remaining_ms.to_string());
    if let Some(ref err) = sanitized_error {
        attrs.insert("renewal_error".to_owned(), err.clone());
    }

    hub.emit(
        NodeEventKind::SvidExpiryWarning,
        severity,
        "arond",
        summary,
        attrs,
        None,
    );
}

fn poll_ntpd_status(
    inner: &mut PollerInner,
    ntpd_path: &Path,
    max_staleness_secs: u64,
    hub: &EventHub,
) {
    let Some(snap) = read_bounded_json::<NtpdStatusSnapshot>(ntpd_path) else {
        inner.last_ntpd_alert = None;
        return;
    };
    let now_secs = now_unix_ms() / 1000;
    let stale = snap.updated_unix_secs == 0
        || now_secs.saturating_sub(snap.updated_unix_secs) > max_staleness_secs;
    let unsynced = !snap.synchronized
        || snap.nts_peers_active == 0
        || snap.stratum == 0
        || snap.stratum >= 16
        || snap.offset_micros.saturating_abs() > 500_000;

    if !stale && !unsynced {
        inner.last_ntpd_alert = None;
        return;
    }

    let (dedup_key, reason) = if stale {
        (
            "ntpd:stale",
            format!(
                "ntpd-rs clock status stale (age={}s > {}s)",
                now_secs.saturating_sub(snap.updated_unix_secs),
                max_staleness_secs
            ),
        )
    } else {
        (
            "ntpd:unsynced",
            format!(
                "ntpd-rs clock unsynchronized (sync={}, nts_peers={}, stratum={}, offset_us={})",
                snap.synchronized, snap.nts_peers_active, snap.stratum, snap.offset_micros
            ),
        )
    };
    if inner.last_ntpd_alert == Some(dedup_key) {
        return;
    }
    let now = Instant::now();
    if !should_emit_with_cooldown(inner, dedup_key, now) {
        inner.last_ntpd_alert = Some(dedup_key);
        return;
    }
    inner.last_ntpd_alert = Some(dedup_key);

    let mut attrs = HashMap::new();
    attrs.insert("source".to_owned(), "ntpd-rs".to_owned());
    attrs.insert("synchronized".to_owned(), snap.synchronized.to_string());
    attrs.insert(
        "nts_peers_active".to_owned(),
        snap.nts_peers_active.to_string(),
    );
    attrs.insert("stratum".to_owned(), snap.stratum.to_string());
    attrs.insert("offset_micros".to_owned(), snap.offset_micros.to_string());
    hub.emit(
        NodeEventKind::HardwareAlert,
        "warn",
        "ntpd-rs",
        reason,
        attrs,
        None,
    );
}

fn poll_hardware_alerts(
    inner: &mut PollerInner,
    cfg: &MaiandConfig,
    hub: &EventHub,
    nvme_probe: Option<&dyn NvmeProbe>,
) {
    let nvme_devices = read_nvme_health(&cfg.sys_root, nvme_probe);
    let edac_controllers = read_edac_health(&cfg.sys_root);
    let thermal_zones = read_thermal_zones(&cfg.sys_root);

    let now = Instant::now();
    let mut next_active = HashSet::new();
    poll_nvme_alerts(inner, &nvme_devices, hub, now, &mut next_active);
    poll_edac_alerts(inner, &edac_controllers, hub, now, &mut next_active);
    poll_thermal_alerts(inner, &thermal_zones, hub, now, &mut next_active);

    inner.active_hw_alerts = next_active;
    inner.last_hw_snapshot = Some(HardwareSnapshot {
        nvme_devices,
        edac_controllers,
        thermal_zones,
    });
}

fn poll_nvme_alerts(
    inner: &mut PollerInner,
    devices: &[NvmeHealth],
    hub: &EventHub,
    now: Instant,
    next_active: &mut HashSet<String>,
) {
    for dev in devices {
        if !(dev.critical_warning || dev.media_errors > 0 || dev.available_spare_percent <= 10) {
            continue;
        }
        let severity = if dev.critical_warning || dev.media_errors > 0 {
            "crit"
        } else {
            "warn"
        };
        let key = format!("nvme:{}:{severity}", dev.device_path);
        if !inner.active_hw_alerts.contains(&key) && should_emit_with_cooldown(inner, &key, now) {
            let mut attrs = HashMap::new();
            attrs.insert("subsystem".to_owned(), "nvme".to_owned());
            attrs.insert("device_path".to_owned(), dev.device_path.clone());
            attrs.insert("media_errors".to_owned(), dev.media_errors.to_string());
            attrs.insert(
                "available_spare_percent".to_owned(),
                dev.available_spare_percent.to_string(),
            );
            attrs.insert(
                "critical_warning".to_owned(),
                dev.critical_warning.to_string(),
            );
            hub.emit(
                NodeEventKind::HardwareAlert,
                severity,
                "host",
                format!(
                    "NVMe health alert on {} (critical={}, media_errors={}, spare={}%)",
                    dev.device_path,
                    dev.critical_warning,
                    dev.media_errors,
                    dev.available_spare_percent
                ),
                attrs,
                None,
            );
        }
        next_active.insert(key);
    }
}

fn poll_edac_alerts(
    inner: &mut PollerInner,
    controllers: &[EdacEccHealth],
    hub: &EventHub,
    now: Instant,
    next_active: &mut HashSet<String>,
) {
    for mc in controllers {
        if mc.uncorrected_errors == 0 {
            continue;
        }
        let key = format!("edac:{}", mc.controller_name);
        if !inner.active_hw_alerts.contains(&key) && should_emit_with_cooldown(inner, &key, now) {
            let mut attrs = HashMap::new();
            attrs.insert("subsystem".to_owned(), "edac".to_owned());
            attrs.insert("controller".to_owned(), mc.controller_name.clone());
            attrs.insert(
                "uncorrected_errors".to_owned(),
                mc.uncorrected_errors.to_string(),
            );
            attrs.insert(
                "corrected_errors".to_owned(),
                mc.corrected_errors.to_string(),
            );
            hub.emit(
                NodeEventKind::HardwareAlert,
                "crit",
                "host",
                format!(
                    "EDAC uncorrected ECC errors on {} (ue={}, ce={})",
                    mc.controller_name, mc.uncorrected_errors, mc.corrected_errors
                ),
                attrs,
                None,
            );
        }
        next_active.insert(key);
    }
}

fn poll_thermal_alerts(
    inner: &mut PollerInner,
    zones: &[ThermalZoneReading],
    hub: &EventHub,
    now: Instant,
    next_active: &mut HashSet<String>,
) {
    for zone in zones {
        if !(zone.critical_trip_millicelsius > 0
            && zone.temperature_millicelsius >= zone.critical_trip_millicelsius)
        {
            continue;
        }
        let key = format!("thermal:{}", zone.zone_name);
        if !inner.active_hw_alerts.contains(&key) && should_emit_with_cooldown(inner, &key, now) {
            let mut attrs = HashMap::new();
            attrs.insert("subsystem".to_owned(), "thermal".to_owned());
            attrs.insert("zone".to_owned(), zone.zone_name.clone());
            attrs.insert(
                "temperature_millicelsius".to_owned(),
                zone.temperature_millicelsius.to_string(),
            );
            attrs.insert(
                "critical_trip_millicelsius".to_owned(),
                zone.critical_trip_millicelsius.to_string(),
            );
            hub.emit(
                NodeEventKind::HardwareAlert,
                "crit",
                "host",
                format!(
                    "Thermal critical trip exceeded on {} ({} mC >= {} mC)",
                    zone.zone_name, zone.temperature_millicelsius, zone.critical_trip_millicelsius
                ),
                attrs,
                None,
            );
        }
        next_active.insert(key);
    }
}

fn open_regular_nofollow(path: &Path) -> Option<(File, (u64, u64))> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((file, (meta.dev(), meta.ino())))
}

fn read_bounded_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let (file, _) = open_regular_nofollow(path)?;
    let mut buf = Vec::new();
    file.take(MAX_STATUS_JSON_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    serde_json::from_slice(&buf).ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn poller_ingests_audit_pstore_slots_svid_ntpd_and_hardware_alerts() {
        let dir = tempdir().unwrap();
        let audit_log = dir.path().join("audit.jsonl");
        let pstore_dir = dir.path().join("pstore");
        let state_dir = dir.path().join("state");
        let slots_path = dir.path().join("slots.json");
        let svid_path = dir.path().join("svid.json");
        let ntpd_path = dir.path().join("ntpd.json");
        let sys_root = dir.path().join("sys");

        fs::create_dir_all(&pstore_dir).unwrap();
        fs::create_dir_all(sys_root.join("devices/system/edac/mc/mc0")).unwrap();
        fs::create_dir_all(sys_root.join("class/thermal/thermal_zone0")).unwrap();

        fs::write(
            &audit_log,
            concat!(
                "{\"timestamp_unix_ms\":10,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"denied\"}\n",
                "{\"timestamp_unix_ms\":11,\"cotis_id\":\"ibitus-node-01\",\"hook\":\"oquenad.policy\",\"action\":\"InstallPolicyBundle\",\"allowed\":true,\"detail\":\"rev=2\"}\n",
                "{\"timestamp_unix_ms\":12,\"cotis_id\":\"app-01\",\"hook\":\"ocad.lifecycle\",\"action\":\"CotisRestart\",\"allowed\":true,\"detail\":\"restarted\"}\n",
            ),
        )
        .unwrap();
        fs::write(pstore_dir.join("dmesg-ramoops-0"), "kernel oops\n").unwrap();
        fs::write(
            &slots_path,
            r#"{"active_slot":1,"next_boot_slot":null,"boot_confirmed":true,"staged_slot":0}"#,
        )
        .unwrap();
        fs::write(
            &svid_path,
            format!(
                r#"{{"spiffe_id":"spiffe://ibitus.internal/system/oquenad","not_after_unix_ms":{},"last_rotated_unix_ms":100,"renewal_error":null}}"#,
                now_unix_ms().saturating_add(60_000)
            ),
        )
        .unwrap();
        fs::write(
            &ntpd_path,
            r#"{"updated_unix_secs":100,"nts_peers_active":0,"stratum":16,"offset_micros":0,"synchronized":false}"#,
        )
        .unwrap();
        fs::write(sys_root.join("devices/system/edac/mc/mc0/ce_count"), "2\n").unwrap();
        fs::write(sys_root.join("devices/system/edac/mc/mc0/ue_count"), "1\n").unwrap();
        fs::write(sys_root.join("class/thermal/thermal_zone0/type"), "cpu\n").unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/temp"),
            "105000\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/trip_point_0_type"),
            "critical\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/trip_point_0_temp"),
            "100000\n",
        )
        .unwrap();

        let cfg = MaiandConfig {
            sys_root,
            pstore_dir,
            state_dir,
            audit_log_path: audit_log.clone(),
            slots_path: slots_path.clone(),
            svid_status_path: svid_path,
            ntpd_status_path: ntpd_path,
            ..MaiandConfig::default()
        };

        let hub = EventHub::new();
        let poller = EventPoller::new();
        poller.poll(&cfg, &hub, None, true);

        let (snapshot, mut rx) = hub.subscribe();
        let kinds: Vec<i32> = snapshot.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&(NodeEventKind::CedarDenial as i32)));
        assert!(kinds.contains(&(NodeEventKind::PolicyUpdated as i32)));
        assert!(kinds.contains(&(NodeEventKind::CotisRestart as i32)));
        assert!(kinds.contains(&(NodeEventKind::CrashDumpCollected as i32)));
        assert!(kinds.contains(&(NodeEventKind::SvidExpiryWarning as i32)));
        assert!(kinds.contains(&(NodeEventKind::HardwareAlert as i32)));

        // Subsequent slot change + appended audit line emit live events.
        fs::write(
            &slots_path,
            r#"{"active_slot":1,"next_boot_slot":2,"boot_confirmed":false,"staged_slot":2}"#,
        )
        .unwrap();
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&audit_log)
            .unwrap();
        writeln!(
            f,
            "{{\"timestamp_unix_ms\":20,\"cotis_id\":\"app-02\",\"hook\":\"oquenad.cedar\",\"action\":\"CotisManage\",\"allowed\":false,\"detail\":\"live-denial\"}}"
        )
        .unwrap();
        drop(f);

        poller.poll(&cfg, &hub, None, true);
        let mut live_kinds = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            live_kinds.push(ev.kind);
        }
        assert!(live_kinds.contains(&(NodeEventKind::SlotChange as i32)));
        assert!(live_kinds.contains(&(NodeEventKind::CedarDenial as i32)));

        // Rotated audit.jsonl.1, truncation reset, ring eviction (>1024), and recovery paths.
        let rotated = dir.path().join("audit.jsonl.1");
        fs::write(
            &rotated,
            "{\"timestamp_unix_ms\":1,\"cotis_id\":\"old\",\"hook\":\"cedar\",\"action\":\"NodeRead\",\"allowed\":false,\"detail\":\"rot\"}\n",
        )
        .unwrap();
        fs::write(&audit_log, "{\"timestamp_unix_ms\":30,\"cotis_id\":\"\",\"hook\":\"cedar\",\"action\":\"StartCotis\",\"allowed\":true,\"detail\":\"\"}\n").unwrap();
        let poller2 = EventPoller::new();
        let hub2 = EventHub::new();
        poller2.poll(&cfg, &hub2, None, true);
        // Truncate audit_log and rewrite smaller payload -> triggers offset reset.
        fs::write(&audit_log, "{\"timestamp_unix_ms\":31,\"cotis_id\":\"c1\",\"hook\":\"cedar\",\"action\":\"StopCotis\",\"allowed\":true,\"detail\":\"ok\"}\n").unwrap();
        poller2.poll(&cfg, &hub2, None, true);
        let (snap2, _) = hub2.subscribe();
        assert!(
            snap2
                .iter()
                .any(|e| e.kind == NodeEventKind::CotisRestart as i32)
        );

        // Ring eviction bounds at MAX_WATCH_RING_EVENTS.
        for i in 0..(MAX_WATCH_RING_EVENTS + 10) {
            hub2.emit(
                NodeEventKind::PolicyUpdated,
                "info",
                "host",
                format!("ev-{i}"),
                HashMap::new(),
                None,
            );
        }
        let (bounded, _) = hub2.subscribe();
        assert_eq!(bounded.len(), MAX_WATCH_RING_EVENTS);
    }

    #[test]
    fn redacts_audit_and_svid_errors_and_enforces_byte_and_field_bounds() {
        let dir = tempdir().unwrap();
        let audit_log = dir.path().join("audit.jsonl");
        let svid_path = dir.path().join("svid.json");

        fs::write(
            &audit_log,
            "{\"timestamp_unix_ms\":10,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"Authorization: Bearer super-audit-secret password=auditpw\"}\n",
        )
        .unwrap();
        fs::write(
            &svid_path,
            format!(
                r#"{{"spiffe_id":"spiffe://ibitus.internal/system/oquenad","not_after_unix_ms":{},"last_rotated_unix_ms":100,"renewal_error":"connect https://admin:svidpass@ca.internal/acme failed"}}"#,
                now_unix_ms().saturating_add(60_000)
            ),
        )
        .unwrap();

        let cfg = MaiandConfig {
            sys_root: dir.path().join("sys"),
            pstore_dir: dir.path().join("pstore"),
            state_dir: dir.path().join("state"),
            audit_log_path: audit_log,
            slots_path: dir.path().join("slots.json"),
            svid_status_path: svid_path,
            ntpd_status_path: dir.path().join("ntpd.json"),
            ..MaiandConfig::default()
        };

        let hub = EventHub::new();
        EventPoller::new().poll(&cfg, &hub, None, true);
        let (events, _) = hub.subscribe();
        let audit_ev = events
            .iter()
            .find(|e| e.kind == NodeEventKind::CedarDenial as i32)
            .unwrap();
        assert!(!audit_ev.summary.contains("super-audit-secret"));
        assert!(!audit_ev.summary.contains("auditpw"));
        assert!(audit_ev.summary.contains("[REDACTED]"));

        let svid_ev = events
            .iter()
            .find(|e| e.kind == NodeEventKind::SvidExpiryWarning as i32)
            .unwrap();
        assert!(!svid_ev.summary.contains("admin:svidpass"));
        assert!(
            svid_ev
                .summary
                .contains("https://[REDACTED]@ca.internal/acme")
        );
        let err_attr = svid_ev.attributes.get("renewal_error").unwrap();
        assert!(!err_attr.contains("admin:svidpass"));

        // Per-event field truncation and ring aggregate byte cap.
        let hub_bytes = EventHub::new();
        let mut many_attrs = HashMap::new();
        for i in 0..64 {
            many_attrs.insert(format!("k{i:02}-{}", "a".repeat(200)), "v".repeat(2000));
        }
        let huge_ev = hub_bytes.emit(
            NodeEventKind::PolicyUpdated,
            &"s".repeat(100),
            &"c".repeat(200),
            "x".repeat(20_000),
            many_attrs,
            Some(1),
        );
        assert!(huge_ev.severity.len() <= MAX_EVENT_SEVERITY_BYTES);
        assert!(huge_ev.cotis_id.len() <= MAX_EVENT_COTIS_ID_BYTES);
        assert!(huge_ev.summary.len() <= MAX_EVENT_SUMMARY_BYTES);
        assert!(huge_ev.attributes.len() <= MAX_EVENT_ATTRS);
        assert!(
            huge_ev
                .attributes
                .iter()
                .all(|(k, v)| k.len() <= MAX_EVENT_ATTR_KEY_BYTES
                    && v.len() <= MAX_EVENT_ATTR_VALUE_BYTES)
        );

        let big_summary = "m".repeat(MAX_EVENT_SUMMARY_BYTES);
        let mut attrs_32 = HashMap::new();
        for i in 0..MAX_EVENT_ATTRS {
            attrs_32.insert(format!("k{i}"), "z".repeat(MAX_EVENT_ATTR_VALUE_BYTES));
        }
        for _ in 0..160 {
            hub_bytes.emit(
                NodeEventKind::HardwareAlert,
                "warn",
                "host",
                big_summary.clone(),
                attrs_32.clone(),
                None,
            );
        }
        let (ring_after, _) = hub_bytes.subscribe();
        let total: usize = ring_after.iter().map(event_byte_len).sum();
        assert!(
            total <= MAX_WATCH_RING_BYTES,
            "ring bytes {total} exceeded cap"
        );
        assert!(ring_after.len() < 160);
        assert!(hub_bytes.dropped_events() > 0);
    }

    #[test]
    fn dedup_cooldown_svid_escalation_allowed_cedar_and_rotation_drain() {
        // Allowed Cedar audit record MUST NOT emit CedarDenial.
        let allowed_cedar = RawAuditRecord {
            timestamp_unix_ms: 1,
            cotis_id: "c1".to_owned(),
            hook: "oquenad.cedar".to_owned(),
            action: "NodeRead".to_owned(),
            allowed: true,
            detail: "ok".to_owned(),
        };
        assert_eq!(classify_audit_record(&allowed_cedar), None);

        // SVID transitions warn -> crit on the same not_after_unix_ms once expired.
        let dir = tempdir().unwrap();
        let audit_log = dir.path().join("audit.jsonl");
        let svid_path = dir.path().join("svid.json");
        let sys_root = dir.path().join("sys");
        fs::create_dir_all(sys_root.join("class/thermal/thermal_zone0")).unwrap();
        fs::write(sys_root.join("class/thermal/thermal_zone0/type"), "cpu\n").unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/temp"),
            "101000\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/trip_point_0_type"),
            "critical\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/trip_point_0_temp"),
            "100000\n",
        )
        .unwrap();

        let exp = now_unix_ms().saturating_add(10_000);
        fs::write(
            &svid_path,
            format!(
                r#"{{"spiffe_id":"spiffe://ibitus.internal/system/oquenad","not_after_unix_ms":{exp},"last_rotated_unix_ms":1,"renewal_error":null}}"#
            ),
        )
        .unwrap();

        let cfg = MaiandConfig {
            sys_root: sys_root.clone(),
            pstore_dir: dir.path().join("pstore"),
            state_dir: dir.path().join("state"),
            audit_log_path: audit_log.clone(),
            slots_path: dir.path().join("slots.json"),
            svid_status_path: svid_path.clone(),
            ntpd_status_path: dir.path().join("ntpd.json"),
            ..MaiandConfig::default()
        };
        let hub = EventHub::new();
        let poller = EventPoller::new();

        // First poll: thermal emits once; SVID warns.
        fs::write(&audit_log, "{\"timestamp_unix_ms\":1,\"cotis_id\":\"a\",\"hook\":\"h\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"d1\"}\n").unwrap();
        poller.poll(&cfg, &hub, None, true);
        let (s1, _) = hub.subscribe();
        let thermal_count_1 = s1
            .iter()
            .filter(|e| e.kind == NodeEventKind::HardwareAlert as i32)
            .count();
        assert_eq!(thermal_count_1, 1);

        // Temperature jitter must NOT re-emit a second thermal alert.
        fs::write(
            sys_root.join("class/thermal/thermal_zone0/temp"),
            "102500\n",
        )
        .unwrap();
        poller.poll(&cfg, &hub, None, true);
        let (s2, _) = hub.subscribe();
        let thermal_count_2 = s2
            .iter()
            .filter(|e| e.kind == NodeEventKind::HardwareAlert as i32)
            .count();
        assert_eq!(thermal_count_2, 1);

        // Rotation: append line to current audit_log, rename to audit.jsonl.1, create new audit_log.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&audit_log)
            .unwrap();
        writeln!(
            f,
            "{{\"timestamp_unix_ms\":2,\"cotis_id\":\"a\",\"hook\":\"h\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"drained-from-dot1\"}}"
        )
        .unwrap();
        drop(f);
        fs::rename(&audit_log, rotated_path(&audit_log)).unwrap();
        fs::write(
            &audit_log,
            "{\"timestamp_unix_ms\":3,\"cotis_id\":\"a\",\"hook\":\"h\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"after-rotate\"}\n",
        )
        .unwrap();
        // Also escalate SVID key severity by setting an expired timestamp on same key fields check.
        let mut inner = poller.inner.lock().unwrap();
        inner.last_svid_alert = Some((
            "spiffe://ibitus.internal/system/oquenad".to_owned(),
            exp,
            None,
            "crit",
        ));
        drop(inner);
        poller.poll(&cfg, &hub, None, true);
        let (s3, _) = hub.subscribe();
        assert!(s3.iter().any(|e| e.summary.contains("drained-from-dot1")));
        assert!(s3.iter().any(|e| e.summary.contains("after-rotate")));
        assert!(
            s3.iter()
                .filter(|e| e.kind == NodeEventKind::SvidExpiryWarning as i32)
                .count()
                >= 2,
            "changing SVID severity must emit a new warning"
        );
    }
}
