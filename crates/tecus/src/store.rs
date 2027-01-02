// SPDX-License-Identifier: Apache-2.0
//! Schema-versioned, CRC32C-framed WAL event definitions and storage backends
//! (`InMemorySagaStore`, `JsonlSagaStore`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FlockOperation, Mode, OFlags, fchmod, flock, open};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::SagaError;

/// Current WAL event schema version for safe cross-A/B-upgrade replay.
pub const SCHEMA_VERSION: u32 = 1;
/// Default WAL event count threshold triggering automatic compaction on append.
pub const DEFAULT_AUTO_COMPACT_EVENTS: usize = 4096;
/// Default number of newest terminal sagas preserved during WAL compaction.
pub const DEFAULT_MAX_TERMINAL_SAGAS: usize = 256;
/// Maximum WAL file size permitted when scanning (`64 MiB`).
pub const MAX_WAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum single JSONL WAL record length permitted when scanning (`1 MiB`).
pub const MAX_WAL_LINE_BYTES: usize = 1024 * 1024;
/// Maximum number of WAL events loaded into memory from a single scan.
pub const MAX_WAL_EVENTS: usize = 200_000;

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0usize;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit = bit.saturating_add(1);
        }
        table[i] = crc;
        i = i.saturating_add(1);
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes the Castagnoli CRC32C checksum (RFC 3720) in pure safe Rust.
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        let idx = usize::from((crc as u8) ^ byte);
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Unique sortable identifier for a transactional saga instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SagaId(String);

impl SagaId {
    /// Generates a new monotonic ULID-backed `SagaId`.
    #[must_use]
    pub fn new() -> Self {
        Self(Ulid::generate().to_string())
    }

    /// Creates a `SagaId` from a caller-provided string identifier.
    #[must_use]
    pub fn from_string(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the string representation of this saga ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for SagaId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SagaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state reconstructed from a saga's WAL events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SagaState {
    /// Forward execution is currently in progress.
    Running,
    /// All forward steps succeeded cleanly.
    Completed,
    /// A step failed and reverse compensation is running.
    Compensating,
    /// All completed steps were successfully compensated.
    Compensated,
    /// Compensation itself failed; manual or automated reconciliation needed.
    Failed,
}

impl fmt::Display for SagaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Compensating => "compensating",
            Self::Compensated => "compensated",
            Self::Failed => "failed",
        };
        f.write_str(label)
    }
}

/// Typed WAL event payload recorded before and after saga transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SagaEventKind {
    /// Saga execution started.
    Started {
        /// Logical name of the saga workflow.
        saga_name: String,
    },
    /// A forward step is about to begin execution (`step` intent persisted before side effects).
    StepStarted {
        /// Name of the step about to execute.
        step: String,
        /// Optional serialized compensation context captured prior to side effects.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<serde_json::Value>,
    },
    /// A forward step succeeded.
    StepSucceeded {
        /// Name of the step that completed.
        step: String,
        /// Optional serialized compensation context captured after execution.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<serde_json::Value>,
    },
    /// A forward step failed and compensation began.
    StepFailed {
        /// Name of the failing step.
        step: String,
        /// Failure diagnostic.
        error: String,
    },
    /// A reverse compensation step is about to execute (intent persisted before undo side effects).
    CompensateStarted {
        /// Name of the step being compensated.
        step: String,
    },
    /// A reverse compensation step succeeded.
    CompensateSucceeded {
        /// Name of the compensated step.
        step: String,
    },
    /// A reverse compensation step failed.
    CompensateFailed {
        /// Name of the step whose compensation failed.
        step: String,
        /// Failure diagnostic.
        error: String,
    },
    /// Saga reached a terminal state.
    Finished {
        /// Final terminal state.
        final_state: SagaState,
    },
}

/// Versioned WAL entry written to persistent storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaEvent {
    /// Schema version allowing forward/backward replay checks across A/B upgrades.
    pub schema_version: u32,
    /// Identifier of the saga instance.
    pub saga_id: SagaId,
    /// Monotonic sequence number within the saga.
    pub seq: u64,
    /// Event body.
    pub event: SagaEventKind,
}

impl SagaEvent {
    /// Creates a new `SCHEMA_VERSION`-tagged WAL event.
    #[must_use]
    pub fn new(saga_id: SagaId, seq: u64, event: SagaEventKind) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            saga_id,
            seq,
            event,
        }
    }
}

#[derive(Deserialize)]
struct SchemaVersionHeader {
    schema_version: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalFrame {
    schema_version: u32,
    crc32c: u32,
    payload: String,
}

/// Reconstructed state of a saga from WAL replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SagaRecord {
    /// Saga identifier.
    pub saga_id: SagaId,
    /// Logical workflow name.
    pub saga_name: String,
    /// Current state.
    pub state: SagaState,
    /// Ordered list of forward steps that succeeded.
    pub completed_steps: Vec<String>,
    /// Forward steps started in the WAL without a matching succeeded/failed event.
    pub in_flight_steps: Vec<String>,
    /// Compensation steps started in the WAL without a matching succeeded/failed event.
    pub in_flight_compensations: Vec<String>,
    /// Ordered list of steps whose compensation succeeded.
    pub compensated_steps: Vec<String>,
    /// Last persisted compensation context JSON per step name.
    pub step_contexts: HashMap<String, serde_json::Value>,
    /// Last recorded error, if any.
    pub last_error: Option<String>,
    /// Highest event sequence observed.
    pub last_seq: u64,
}

/// Persistent or in-memory WAL backend for `SagaRunner`.
pub trait SagaStore: Send + Sync {
    /// Appends a single WAL event and ensures durability before returning.
    fn append(&self, event: SagaEvent) -> Result<(), SagaError>;

    /// Loads all valid WAL events in append order.
    fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError>;

    /// Returns the reconstructed record for `saga_id` using cached state when supported.
    fn get_record(&self, saga_id: &SagaId) -> Result<Option<SagaRecord>, SagaError> {
        let events = self.load_events()?;
        let mut records = reconstruct_records(&events);
        Ok(records.remove(saga_id))
    }

    /// Compacts terminal sagas retaining at most `max_terminal_sagas` newest terminal records.
    /// Returns the number of events dropped.
    fn compact(&self, _max_terminal_sagas: usize) -> Result<usize, SagaError> {
        Ok(0)
    }
}

fn apply_event(records: &mut HashMap<SagaId, SagaRecord>, entry: &SagaEvent) {
    let rec = records
        .entry(entry.saga_id.clone())
        .or_insert_with(|| SagaRecord {
            saga_id: entry.saga_id.clone(),
            saga_name: String::new(),
            state: SagaState::Running,
            completed_steps: Vec::new(),
            in_flight_steps: Vec::new(),
            in_flight_compensations: Vec::new(),
            compensated_steps: Vec::new(),
            step_contexts: HashMap::new(),
            last_error: None,
            last_seq: entry.seq,
        });
    rec.last_seq = entry.seq;

    match &entry.event {
        SagaEventKind::Started { saga_name } => {
            rec.saga_name.clone_from(saga_name);
            rec.state = SagaState::Running;
            rec.in_flight_steps.clear();
            rec.in_flight_compensations.clear();
        }
        SagaEventKind::StepStarted { step, context } => {
            rec.in_flight_steps.push(step.clone());
            if let Some(ctx) = context {
                rec.step_contexts.insert(step.clone(), ctx.clone());
            }
        }
        SagaEventKind::StepSucceeded { step, context } => {
            if let Some(pos) = rec.in_flight_steps.iter().rposition(|s| s == step) {
                rec.in_flight_steps.remove(pos);
            }
            rec.completed_steps.push(step.clone());
            if let Some(ctx) = context {
                rec.step_contexts.insert(step.clone(), ctx.clone());
            }
        }
        SagaEventKind::StepFailed { step, error } => {
            if let Some(pos) = rec.in_flight_steps.iter().rposition(|s| s == step) {
                rec.in_flight_steps.remove(pos);
            }
            rec.state = SagaState::Compensating;
            rec.last_error = Some(format!("{step}: {error}"));
        }
        SagaEventKind::CompensateStarted { step } => {
            rec.state = SagaState::Compensating;
            rec.in_flight_compensations.push(step.clone());
        }
        SagaEventKind::CompensateSucceeded { step } => {
            if let Some(pos) = rec.in_flight_compensations.iter().rposition(|s| s == step) {
                rec.in_flight_compensations.remove(pos);
            }
            rec.compensated_steps.push(step.clone());
        }
        SagaEventKind::CompensateFailed { step, error } => {
            if let Some(pos) = rec.in_flight_compensations.iter().rposition(|s| s == step) {
                rec.in_flight_compensations.remove(pos);
            }
            // Keep the saga in Compensating until an explicit Finished event so crash
            // recovery still compensates earlier steps and compaction cannot evict it.
            rec.state = SagaState::Compensating;
            rec.last_error = Some(format!("compensate {step}: {error}"));
        }
        SagaEventKind::Finished { final_state } => {
            rec.in_flight_steps.clear();
            rec.in_flight_compensations.clear();
            rec.state = *final_state;
        }
    }
}

/// Reconstructs per-saga status records from a sequence of WAL events.
#[must_use]
pub fn reconstruct_records(events: &[SagaEvent]) -> HashMap<SagaId, SagaRecord> {
    let mut records: HashMap<SagaId, SagaRecord> = HashMap::new();
    for entry in events {
        apply_event(&mut records, entry);
    }
    records
}

fn compact_events(events: &[SagaEvent], max_terminal_sagas: usize) -> Vec<SagaEvent> {
    let records = reconstruct_records(events);
    let mut terminal_order: Vec<SagaId> = Vec::new();
    let mut seen: HashSet<&SagaId> = HashSet::new();
    for ev in events {
        if seen.insert(&ev.saga_id)
            && let Some(rec) = records.get(&ev.saga_id)
            && matches!(
                rec.state,
                SagaState::Completed | SagaState::Compensated | SagaState::Failed
            )
        {
            terminal_order.push(ev.saga_id.clone());
        }
    }

    let drop_count = terminal_order.len().saturating_sub(max_terminal_sagas);
    let kept_terminal: HashSet<SagaId> = terminal_order.into_iter().skip(drop_count).collect();

    events
        .iter()
        .filter(|ev| {
            let Some(rec) = records.get(&ev.saga_id) else {
                return false;
            };
            match rec.state {
                SagaState::Running | SagaState::Compensating => true,
                SagaState::Completed | SagaState::Compensated | SagaState::Failed => {
                    kept_terminal.contains(&ev.saga_id)
                        && !matches!(
                            ev.event,
                            SagaEventKind::StepStarted { .. }
                                | SagaEventKind::CompensateStarted { .. }
                        )
                }
            }
        })
        .cloned()
        .collect()
}

/// Thread-safe in-memory WAL store for fast unit and integration testing.
#[derive(Debug, Default)]
pub struct InMemorySagaStore {
    events: Mutex<Vec<SagaEvent>>,
}

impl InMemorySagaStore {
    /// Creates an empty in-memory WAL store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SagaStore for InMemorySagaStore {
    fn append(&self, event: SagaEvent) -> Result<(), SagaError> {
        let mut guard = self.events.lock().map_err(|_| {
            SagaError::Io(std::io::Error::other("in-memory saga store lock poisoned"))
        })?;
        guard.push(event);
        Ok(())
    }

    fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError> {
        let guard = self.events.lock().map_err(|_| {
            SagaError::Io(std::io::Error::other("in-memory saga store lock poisoned"))
        })?;
        Ok(guard.clone())
    }

    fn compact(&self, max_terminal_sagas: usize) -> Result<usize, SagaError> {
        let mut guard = self.events.lock().map_err(|_| {
            SagaError::Io(std::io::Error::other("in-memory saga store lock poisoned"))
        })?;
        let before = guard.len();
        *guard = compact_events(&guard, max_terminal_sagas);
        Ok(before.saturating_sub(guard.len()))
    }
}

type FileSig = (u64, u64, u64, i64, i64);

#[derive(Debug, Default)]
struct WalCache {
    events: Vec<SagaEvent>,
    records: HashMap<SagaId, SagaRecord>,
    file_sig: Option<FileSig>,
    next_compact_at: usize,
    last_compaction_error: Option<String>,
}

fn file_sig(meta: &fs::Metadata) -> FileSig {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
    )
}

pub(crate) fn create_missing_dirs_0700(dir: &Path) -> Result<(), SagaError> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut to_create = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        to_create.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    for ancestor in to_create.into_iter().rev() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&ancestor) {
            Ok(()) => {
                // Ensure exact 0o700 regardless of process umask on dirs we created ourselves.
                fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(SagaError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), SagaError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    File::from(fd).sync_all()?;
    Ok(())
}

pub(crate) fn open_secure_file(path: &Path, flags: OFlags) -> Result<File, SagaError> {
    let mode = Mode::from_raw_mode(0o600);
    let fd = open(path, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, mode)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    let _ = fchmod(&fd, mode);
    Ok(File::from(fd))
}

fn lock_path_for(wal_path: &Path) -> PathBuf {
    let mut raw = wal_path.as_os_str().to_os_string();
    raw.push(".lock");
    PathBuf::from(raw)
}

fn encode_frame(event: &SagaEvent) -> Result<String, SagaError> {
    let payload = serde_json::to_string(event).map_err(|e| SagaError::WalCorruption {
        line: 0,
        message: e.to_string(),
    })?;
    let frame = WalFrame {
        schema_version: event.schema_version,
        crc32c: crc32c(payload.as_bytes()),
        payload,
    };
    let mut line = serde_json::to_string(&frame).map_err(|e| SagaError::WalCorruption {
        line: 0,
        message: e.to_string(),
    })?;
    line.push('\n');
    Ok(line)
}

/// Durable append-only CRC32C-framed JSON Lines WAL with `flock`, `O_NOFOLLOW`, `0o600` file
/// permissions, parent-directory `sync_all()`, in-memory caching, and atomic compaction.
#[derive(Debug)]
pub struct JsonlSagaStore {
    path: PathBuf,
    lock_path: PathBuf,
    cache: Mutex<WalCache>,
    auto_compact_events: usize,
    max_terminal_sagas: usize,
    compaction_failures: AtomicU64,
    #[cfg(test)]
    fail_compaction: AtomicBool,
    #[cfg(test)]
    fail_sync: AtomicBool,
}

fn sweep_orphan_compact_temps(wal_path: &Path) {
    let Some(parent) = wal_path.parent() else {
        return;
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let Some(base_name) = wal_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{base_name}.compact.");
    let Ok(entries) = fs::read_dir(parent_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) || !name_str.ends_with(".tmp") {
            continue;
        }
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_file()
        {
            let _ = fs::remove_file(&p);
        }
    }
}

fn recover_oversized_wal_streaming(
    path: &Path,
    max_terminal_sagas: usize,
) -> Result<(Vec<SagaEvent>, Option<u64>), SagaError> {
    let file = open_secure_file(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(SagaError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            "WAL path must be a regular file",
        )));
    }
    let mut reader = BufReader::new(file);
    let mut raw_line = Vec::new();
    let mut events = Vec::new();
    let mut line_num = 0usize;
    let mut offset = 0u64;
    loop {
        let line_start = offset;
        let next_line_num = line_num.saturating_add(1);
        let read_any = match read_bounded_line(&mut reader, &mut raw_line, MAX_WAL_LINE_BYTES) {
            Ok(any) => any,
            Err(err) if err.kind() == ErrorKind::InvalidData => {
                return Err(SagaError::WalCorruption {
                    line: next_line_num,
                    message: err.to_string(),
                });
            }
            Err(err) => return Err(SagaError::Io(err)),
        };
        if !read_any {
            break;
        }
        line_num = next_line_num;
        offset = offset.saturating_add(u64::try_from(raw_line.len()).unwrap_or(u64::MAX));
        let has_newline = raw_line.ends_with(b"\n");
        let Ok(text) = std::str::from_utf8(&raw_line) else {
            if !has_newline {
                break;
            }
            return Err(SagaError::WalCorruption {
                line: line_num,
                message: "invalid UTF-8 sequence in WAL record".to_owned(),
            });
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let header: SchemaVersionHeader = match serde_json::from_str(trimmed) {
            Ok(h) => h,
            Err(err) => {
                if !has_newline {
                    break;
                }
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: err.to_string(),
                });
            }
        };
        if header.schema_version != SCHEMA_VERSION {
            return Err(SagaError::WalCorruption {
                line: line_num,
                message: format!(
                    "unsupported WAL schema_version {} (expected {SCHEMA_VERSION})",
                    header.schema_version
                ),
            });
        }
        let parsed = if let Ok(frame) = serde_json::from_str::<WalFrame>(trimmed) {
            if crc32c(frame.payload.as_bytes()) != frame.crc32c {
                if !has_newline {
                    break;
                }
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: "CRC32C checksum mismatch".to_owned(),
                });
            }
            match serde_json::from_str::<SagaEvent>(&frame.payload) {
                Ok(ev) => ev,
                Err(err) => {
                    if !has_newline {
                        break;
                    }
                    return Err(SagaError::WalCorruption {
                        line: line_num,
                        message: err.to_string(),
                    });
                }
            }
        } else {
            match serde_json::from_str::<SagaEvent>(trimmed) {
                Ok(ev) => ev,
                Err(err) => {
                    if !has_newline {
                        break;
                    }
                    return Err(SagaError::WalCorruption {
                        line: line_num,
                        message: err.to_string(),
                    });
                }
            }
        };
        let _ = line_start;
        events.push(parsed);
        if events.len() >= MAX_WAL_EVENTS.saturating_div(2) {
            events = compact_events(&events, max_terminal_sagas);
        }
    }
    let compacted = compact_events(&events, max_terminal_sagas);
    let tmp_path = {
        let mut raw = path.as_os_str().to_os_string();
        raw.push(format!(
            ".compact.{}.{}.tmp",
            std::process::id(),
            Ulid::generate()
        ));
        PathBuf::from(raw)
    };
    let write_res = (|| -> Result<(), SagaError> {
        let mut tmp_file =
            open_secure_file(&tmp_path, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        for ev in &compacted {
            let line = encode_frame(ev)?;
            tmp_file.write_all(line.as_bytes())?;
        }
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    sync_parent_dir(path)?;
    Ok((compacted, None))
}

impl JsonlSagaStore {
    /// Opens or creates a JSONL WAL file at `path`, healing any uncommitted torn UTF-8/JSON tail
    /// and sweeping orphaned `.compact.*.tmp` files left by crashed compactions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SagaError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            // Only enforce 0o700 on newly created directories so shared sticky dirs (e.g.
            // /var/lib/ibitus/tecus at 0o1770) never fail with EPERM.
            create_missing_dirs_0700(parent)?;
        }

        let lock_path = lock_path_for(&path);
        let lock_file = open_secure_file(&lock_path, OFlags::CREATE | OFlags::RDWR)?;
        flock(&lock_file, FlockOperation::LockExclusive)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        sweep_orphan_compact_temps(&path);

        let wal_file = open_secure_file(&path, OFlags::CREATE | OFlags::RDWR)?;
        sync_parent_dir(&path)?;

        let (events, torn_offset) = match scan_wal_file(&path) {
            Ok(res) => res,
            Err(SagaError::WalCorruption { message, .. })
                if message.contains("byte limit")
                    || message.contains("limit") && message.contains("event count") =>
            {
                recover_oversized_wal_streaming(&path, DEFAULT_MAX_TERMINAL_SAGAS)?
            }
            Err(err) => return Err(err),
        };
        if let Some(truncate_offset) = torn_offset {
            wal_file.set_len(truncate_offset)?;
            wal_file.sync_all()?;
        }
        drop(wal_file);

        let sig = fs::metadata(&path).ok().map(|m| file_sig(&m));
        let records = reconstruct_records(&events);
        Ok(Self {
            path,
            lock_path,
            cache: Mutex::new(WalCache {
                events,
                records,
                file_sig: sig,
                next_compact_at: 0,
                last_compaction_error: None,
            }),
            auto_compact_events: DEFAULT_AUTO_COMPACT_EVENTS,
            max_terminal_sagas: DEFAULT_MAX_TERMINAL_SAGAS,
            compaction_failures: AtomicU64::new(0),
            #[cfg(test)]
            fail_compaction: AtomicBool::new(false),
            #[cfg(test)]
            fail_sync: AtomicBool::new(false),
        })
    }

    /// Returns the cumulative count of suppressed post-commit auto-compaction failures.
    #[must_use]
    pub fn compaction_failure_count(&self) -> u64 {
        self.compaction_failures.load(Ordering::Relaxed)
    }

    /// Returns the most recent suppressed post-commit auto-compaction error, if any.
    #[must_use]
    pub fn last_compaction_error(&self) -> Option<String> {
        self.cache
            .lock()
            .ok()
            .and_then(|c| c.last_compaction_error.clone())
    }

    #[cfg(test)]
    pub(crate) fn set_fail_compaction(&self, fail: bool) {
        self.fail_compaction.store(fail, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_fail_sync(&self, fail: bool) {
        self.fail_sync.store(fail, Ordering::Relaxed);
    }

    /// Configures automatic compaction thresholds (`0` disables auto-compaction).
    #[must_use]
    pub const fn with_compaction_policy(
        mut self,
        auto_compact_events: usize,
        max_terminal_sagas: usize,
    ) -> Self {
        self.auto_compact_events = auto_compact_events;
        self.max_terminal_sagas = max_terminal_sagas;
        self
    }

    /// Returns the filesystem path of the WAL file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn acquire_file_lock(&self) -> Result<File, SagaError> {
        let lock_file = open_secure_file(&self.lock_path, OFlags::CREATE | OFlags::RDWR)?;
        flock(&lock_file, FlockOperation::LockExclusive)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        Ok(lock_file)
    }

    fn refresh_cache_locked(&self, cache: &mut WalCache) -> Result<(), SagaError> {
        let mut cur_sig = fs::metadata(&self.path).ok().map(|m| file_sig(&m));
        if cur_sig.is_some() && cur_sig == cache.file_sig {
            return Ok(());
        }
        let (events, torn_offset) = scan_wal_file(&self.path)?;
        if let Some(truncate_offset) = torn_offset {
            let wal_file = open_secure_file(&self.path, OFlags::RDWR)?;
            wal_file.set_len(truncate_offset)?;
            wal_file.sync_all()?;
            drop(wal_file);
            cur_sig = fs::metadata(&self.path).ok().map(|m| file_sig(&m));
        }
        cache.records = reconstruct_records(&events);
        cache.events = events;
        cache.file_sig = cur_sig;
        Ok(())
    }

    fn compact_locked(
        &self,
        cache: &mut WalCache,
        max_terminal_sagas: usize,
    ) -> Result<usize, SagaError> {
        let before = cache.events.len();
        let compacted = compact_events(&cache.events, max_terminal_sagas);
        if compacted.len() >= before {
            cache.next_compact_at = cache.events.len().saturating_add(self.auto_compact_events);
            return Ok(0);
        }
        #[cfg(test)]
        if self.fail_compaction.load(Ordering::Relaxed) {
            return Err(SagaError::Io(std::io::Error::other(
                "injected compaction failure",
            )));
        }

        let tmp_path = {
            let mut raw = self.path.as_os_str().to_os_string();
            raw.push(format!(
                ".compact.{}.{}.tmp",
                std::process::id(),
                Ulid::generate()
            ));
            PathBuf::from(raw)
        };
        let write_res = (|| -> Result<(), SagaError> {
            let mut tmp_file =
                open_secure_file(&tmp_path, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
            for ev in &compacted {
                let line = encode_frame(ev)?;
                tmp_file.write_all(line.as_bytes())?;
            }
            tmp_file.sync_all()?;
            drop(tmp_file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        sync_parent_dir(&self.path)?;

        let sig = fs::metadata(&self.path).ok().map(|m| file_sig(&m));
        let dropped = before.saturating_sub(compacted.len());
        cache.records = reconstruct_records(&compacted);
        cache.events = compacted;
        cache.file_sig = sig;
        cache.next_compact_at = cache.events.len().saturating_add(self.auto_compact_events);
        cache.last_compaction_error = None;
        Ok(dropped)
    }
}

impl SagaStore for JsonlSagaStore {
    fn append(&self, event: SagaEvent) -> Result<(), SagaError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        let _flock = self.acquire_file_lock()?;
        self.refresh_cache_locked(&mut cache)?;

        let line = encode_frame(&event)?;
        let mut file =
            open_secure_file(&self.path, OFlags::CREATE | OFlags::APPEND | OFlags::WRONLY)?;
        let prev_len = file.metadata()?.len();
        let write_sync_res = (|| -> Result<(), std::io::Error> {
            file.write_all(line.as_bytes())?;
            #[cfg(test)]
            if self.fail_sync.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("injected sync_data failure"));
            }
            file.sync_data()?;
            Ok(())
        })();
        if let Err(err) = write_sync_res {
            let _ = file.set_len(prev_len);
            let _ = file.sync_data();
            return Err(SagaError::Io(err));
        }
        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let sig = file.metadata().ok().map(|m| file_sig(&m));
        drop(file);

        apply_event(&mut cache.records, &event);
        cache.events.push(event);
        cache.file_sig = sig;

        let threshold = self.auto_compact_events.max(cache.next_compact_at);
        let size_pressure = file_len >= MAX_WAL_FILE_BYTES / 2;
        if self.auto_compact_events > 0
            && (cache.events.len() > threshold || size_pressure)
            && let Err(err) = self.compact_locked(&mut cache, self.max_terminal_sagas)
        {
            let count = self
                .compaction_failures
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            cache.last_compaction_error = Some(err.to_string());
            cache.next_compact_at = cache.events.len().saturating_add(self.auto_compact_events);
            let _ = writeln!(
                std::io::stderr(),
                "tecus WARN: post-commit WAL auto-compaction failed for '{}' (failures={count}): {err}",
                self.path.display()
            );
        }
        Ok(())
    }

    fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        let _flock = self.acquire_file_lock()?;
        self.refresh_cache_locked(&mut cache)?;
        Ok(cache.events.clone())
    }

    fn get_record(&self, saga_id: &SagaId) -> Result<Option<SagaRecord>, SagaError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        let _flock = self.acquire_file_lock()?;
        self.refresh_cache_locked(&mut cache)?;
        Ok(cache.records.get(saga_id).cloned())
    }

    fn compact(&self, max_terminal_sagas: usize) -> Result<usize, SagaError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        let _flock = self.acquire_file_lock()?;
        self.refresh_cache_locked(&mut cache)?;
        self.compact_locked(&mut cache, max_terminal_sagas)
    }
}

fn scan_wal_file(path: &Path) -> Result<(Vec<SagaEvent>, Option<u64>), SagaError> {
    let file = open_secure_file(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(SagaError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            "WAL path must be a regular file",
        )));
    }
    if meta.len() > MAX_WAL_FILE_BYTES {
        return Err(SagaError::WalCorruption {
            line: 0,
            message: format!(
                "WAL file size {} exceeds {MAX_WAL_FILE_BYTES} byte limit",
                meta.len()
            ),
        });
    }
    scan_wal_reader(
        BufReader::new(file),
        MAX_WAL_FILE_BYTES,
        MAX_WAL_LINE_BYTES,
        MAX_WAL_EVENTS,
    )
}

fn read_bounded_line<R: Read>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    max_line_bytes: usize,
) -> std::io::Result<bool> {
    buf.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!buf.is_empty());
        }
        let (done, used) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (true, pos.saturating_add(1)),
            None => (false, available.len()),
        };
        if buf.len().saturating_add(used) > max_line_bytes {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("WAL record exceeds {max_line_bytes} byte limit"),
            ));
        }
        buf.extend_from_slice(&available[..used]);
        reader.consume(used);
        if done {
            return Ok(true);
        }
    }
}

fn scan_wal_reader<R: Read>(
    mut reader: BufReader<R>,
    max_file_bytes: u64,
    max_line_bytes: usize,
    max_events: usize,
) -> Result<(Vec<SagaEvent>, Option<u64>), SagaError> {
    let mut events = Vec::new();
    let mut raw_line = Vec::new();
    let mut offset = 0u64;
    let mut line_num = 0usize;

    loop {
        let line_start = offset;
        let next_line_num = line_num.saturating_add(1);
        let read_any = match read_bounded_line(&mut reader, &mut raw_line, max_line_bytes) {
            Ok(any) => any,
            Err(err) if err.kind() == ErrorKind::InvalidData => {
                return Err(SagaError::WalCorruption {
                    line: next_line_num,
                    message: err.to_string(),
                });
            }
            Err(err) => return Err(SagaError::Io(err)),
        };
        if !read_any {
            break;
        }
        line_num = next_line_num;
        let line_len = u64::try_from(raw_line.len()).unwrap_or(u64::MAX);
        offset = offset.saturating_add(line_len);
        if offset > max_file_bytes {
            return Err(SagaError::WalCorruption {
                line: line_num,
                message: format!("WAL stream size {offset} exceeds {max_file_bytes} byte limit"),
            });
        }

        let has_newline = raw_line.ends_with(b"\n");

        let Ok(text) = std::str::from_utf8(&raw_line) else {
            if !has_newline {
                return Ok((events, Some(line_start)));
            }
            return Err(SagaError::WalCorruption {
                line: line_num,
                message: "invalid UTF-8 sequence in WAL record".to_owned(),
            });
        };

        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Parse schema_version envelope FIRST so future/unknown versions fail cleanly
        // without attempting to deserialize unknown SagaEventKind variants.
        let header: SchemaVersionHeader = match serde_json::from_str(trimmed) {
            Ok(h) => h,
            Err(err) => {
                if !has_newline {
                    return Ok((events, Some(line_start)));
                }
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: err.to_string(),
                });
            }
        };
        if header.schema_version != SCHEMA_VERSION {
            return Err(SagaError::WalCorruption {
                line: line_num,
                message: format!(
                    "unsupported WAL schema_version {} (expected {SCHEMA_VERSION})",
                    header.schema_version
                ),
            });
        }

        if let Ok(frame) = serde_json::from_str::<WalFrame>(trimmed) {
            if crc32c(frame.payload.as_bytes()) != frame.crc32c {
                if !has_newline {
                    return Ok((events, Some(line_start)));
                }
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: "CRC32C checksum mismatch".to_owned(),
                });
            }
            let parsed: SagaEvent = match serde_json::from_str(&frame.payload) {
                Ok(ev) => ev,
                Err(err) => {
                    if !has_newline {
                        return Ok((events, Some(line_start)));
                    }
                    return Err(SagaError::WalCorruption {
                        line: line_num,
                        message: err.to_string(),
                    });
                }
            };
            if parsed.schema_version != frame.schema_version {
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: "WAL frame schema_version mismatch".to_owned(),
                });
            }
            if events.len() >= max_events {
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: format!("WAL event count exceeds {max_events} limit"),
                });
            }
            events.push(parsed);
            continue;
        }

        // Backwards-compatible reader for legacy unframed v1 JSONL lines.
        match serde_json::from_str::<SagaEvent>(trimmed) {
            Ok(parsed) => {
                if events.len() >= max_events {
                    return Err(SagaError::WalCorruption {
                        line: line_num,
                        message: format!("WAL event count exceeds {max_events} limit"),
                    });
                }
                events.push(parsed);
            }
            Err(err) => {
                if !has_newline {
                    return Ok((events, Some(line_start)));
                }
                return Err(SagaError::WalCorruption {
                    line: line_num,
                    message: err.to_string(),
                });
            }
        }
    }

    Ok((events, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_rfc3720_test_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn step_failed_clears_matching_in_flight_step() {
        let id = SagaId::from_string("S-FAIL");
        let events = vec![
            SagaEvent::new(
                id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "u".to_owned(),
                },
            ),
            SagaEvent::new(
                id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "s1".to_owned(),
                    context: Some(serde_json::json!({"k": "v"})),
                },
            ),
            SagaEvent::new(
                id.clone(),
                3,
                SagaEventKind::StepStarted {
                    step: "s2".to_owned(),
                    context: None,
                },
            ),
            SagaEvent::new(
                id.clone(),
                4,
                SagaEventKind::StepFailed {
                    step: "s2".to_owned(),
                    error: "boom".to_owned(),
                },
            ),
        ];
        let records = reconstruct_records(&events);
        let rec = records.get(&id).unwrap();
        assert_eq!(rec.in_flight_steps, vec!["s1".to_owned()]);
        assert_eq!(
            rec.step_contexts.get("s1"),
            Some(&serde_json::json!({"k": "v"}))
        );
    }

    #[test]
    fn scan_wal_reader_bounds_line_file_events_and_preserves_torn_tail() {
        let id = SagaId::from_string("S-STREAM");
        let ev1 = SagaEvent::new(
            id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "ota".to_owned(),
            },
        );
        let ev2 = SagaEvent::new(
            id,
            2,
            SagaEventKind::Finished {
                final_state: SagaState::Completed,
            },
        );
        let line1 = encode_frame(&ev1).unwrap();
        let line2 = format!("{}\n", serde_json::to_string(&ev2).unwrap());
        let valid_stream = format!("{line1}{line2}");
        let (parsed, torn) =
            scan_wal_reader(BufReader::new(valid_stream.as_bytes()), 1024, 512, 10).unwrap();
        assert_eq!(parsed, vec![ev1.clone(), ev2]);
        assert!(torn.is_none());

        // Torn trailing frame returns exact byte offset for truncation.
        let with_torn = format!("{line1}{{\"schema_version\":1,\"crc32c\":1,\"payload\":\"cut");
        let (parsed_torn, torn_off) =
            scan_wal_reader(BufReader::new(with_torn.as_bytes()), 1024, 512, 10).unwrap();
        assert_eq!(parsed_torn, vec![ev1]);
        assert_eq!(torn_off, Some(line1.len() as u64));

        // Exceeding max_line_bytes, max_file_bytes, or max_events fails closed with WalCorruption.
        assert!(matches!(
            scan_wal_reader(BufReader::new(valid_stream.as_bytes()), 1024, 16, 10),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));
        assert!(matches!(
            scan_wal_reader(
                BufReader::new(valid_stream.as_bytes()),
                (line1.len() as u64) - 1,
                512,
                10
            ),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));
        assert!(matches!(
            scan_wal_reader(BufReader::new(valid_stream.as_bytes()), 1024, 512, 1),
            Err(SagaError::WalCorruption { line: 2, .. })
        ));
    }

    #[test]
    fn append_suppresses_post_commit_compaction_failure_with_metric_and_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let wal = dir.path().join("compact-fail.jsonl");
        let store = JsonlSagaStore::open(&wal)
            .unwrap()
            .with_compaction_policy(4, 1);
        store.set_fail_compaction(true);

        // Append 3 complete terminal sagas (6 events > threshold 4) to trigger auto-compaction.
        for n in 0..3u64 {
            let sid = SagaId::from_string(format!("DONE-{n}"));
            store
                .append(SagaEvent::new(
                    sid.clone(),
                    1,
                    SagaEventKind::Started {
                        saga_name: "job".to_owned(),
                    },
                ))
                .unwrap();
            store
                .append(SagaEvent::new(
                    sid,
                    2,
                    SagaEventKind::Finished {
                        final_state: SagaState::Completed,
                    },
                ))
                .unwrap();
        }
        assert_eq!(store.compaction_failure_count(), 1);
        assert!(
            store
                .last_compaction_error()
                .unwrap()
                .contains("injected compaction failure")
        );

        // Next append before backoff threshold succeeds without retrying compaction immediately.
        let extra = SagaId::from_string("EXTRA");
        store
            .append(SagaEvent::new(
                extra,
                1,
                SagaEventKind::Finished {
                    final_state: SagaState::Completed,
                },
            ))
            .unwrap();
        assert_eq!(store.compaction_failure_count(), 1);

        // Durable WAL on disk retains all 7 committed events.
        let reopened = JsonlSagaStore::open(&wal).unwrap();
        assert_eq!(reopened.load_events().unwrap().len(), 7);

        // Explicit compact() still returns Err when failing, and clears error once healthy.
        assert!(store.compact(1).is_err());
        store.set_fail_compaction(false);
        assert!(store.compact(1).unwrap() > 0);
        assert!(store.last_compaction_error().is_none());
    }

    struct MinimalCompactStore;
    impl SagaStore for MinimalCompactStore {
        fn append(&self, _event: SagaEvent) -> Result<(), SagaError> {
            Ok(())
        }
        fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError> {
            Ok(Vec::new())
        }
    }

    struct FailingReader(ErrorKind);
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(self.0, "injected read error"))
        }
    }

    #[test]
    fn closes_wal_compaction_bounds_in_flight_comp_and_fs_guard_mutants() {
        assert_eq!(MAX_WAL_FILE_BYTES, 64 * 1024 * 1024);
        assert_eq!(MAX_WAL_LINE_BYTES, 1024 * 1024);
        assert_eq!(MAX_WAL_EVENTS, 200_000);
        assert_eq!(MinimalCompactStore.compact(1).unwrap(), 0);

        // In-flight compensations remove only the matching step name.
        let id = SagaId::from_string("S-COMP");
        let comp_events = vec![
            SagaEvent::new(
                id.clone(),
                1,
                SagaEventKind::CompensateStarted {
                    step: "c1".to_owned(),
                },
            ),
            SagaEvent::new(
                id.clone(),
                2,
                SagaEventKind::CompensateStarted {
                    step: "c2".to_owned(),
                },
            ),
            SagaEvent::new(
                id.clone(),
                3,
                SagaEventKind::CompensateSucceeded {
                    step: "c2".to_owned(),
                },
            ),
            SagaEvent::new(
                id.clone(),
                4,
                SagaEventKind::CompensateStarted {
                    step: "c3".to_owned(),
                },
            ),
            SagaEvent::new(
                id.clone(),
                5,
                SagaEventKind::CompensateFailed {
                    step: "c3".to_owned(),
                    error: "err".to_owned(),
                },
            ),
        ];
        let rec = reconstruct_records(&comp_events).remove(&id).unwrap();
        assert_eq!(rec.in_flight_compensations, vec!["c1".to_owned()]);
        assert_eq!(rec.compensated_steps, vec!["c2".to_owned()]);

        // InMemorySagaStore::compact drops older terminal sagas and strips StepStarted/CompensateStarted.
        let mem = InMemorySagaStore::new();
        for n in 0..3u64 {
            let sid = SagaId::from_string(format!("T-{n}"));
            mem.append(SagaEvent::new(
                sid.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "j".to_owned(),
                },
            ))
            .unwrap();
            mem.append(SagaEvent::new(
                sid.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "s".to_owned(),
                    context: None,
                },
            ))
            .unwrap();
            mem.append(SagaEvent::new(
                sid,
                3,
                SagaEventKind::Finished {
                    final_state: SagaState::Completed,
                },
            ))
            .unwrap();
        }
        let dropped = mem.compact(1).unwrap();
        assert_eq!(dropped, 7);
        let kept = mem.load_events().unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|e| {
            !matches!(
                e.event,
                SagaEventKind::StepStarted { .. } | SagaEventKind::CompensateStarted { .. }
            )
        }));

        // create_missing_dirs_0700 & sync_parent_dir edge cases.
        let dir = tempfile::tempdir().unwrap();
        assert!(create_missing_dirs_0700(Path::new("")).is_ok());
        assert!(create_missing_dirs_0700(dir.path()).is_ok());
        let reg_file = dir.path().join("not-a-dir");
        std::fs::write(&reg_file, b"x").unwrap();
        assert!(create_missing_dirs_0700(&reg_file.join("child")).is_err());
        assert!(sync_parent_dir(&dir.path().join("missing-dir/wal.jsonl")).is_err());
        assert!(sync_parent_dir(&reg_file.join("wal.jsonl")).is_err());
        let sym_dir = dir.path().join("sym-dir");
        std::os::unix::fs::symlink(dir.path(), &sym_dir).unwrap();
        assert!(sync_parent_dir(&sym_dir.join("wal.jsonl")).is_err());
        assert!(sync_parent_dir(Path::new("relative-in-cwd.jsonl")).is_ok());

        // Exact auto-compact boundary (events == threshold) does NOT trigger compaction.
        let bwal = dir.path().join("boundary.jsonl");
        let bstore = JsonlSagaStore::open(&bwal)
            .unwrap()
            .with_compaction_policy(4, 1);
        assert_eq!(bstore.compaction_failure_count(), 0);
        bstore.set_fail_compaction(true);
        for n in 0..2u64 {
            let sid = SagaId::from_string(format!("B-{n}"));
            bstore
                .append(SagaEvent::new(
                    sid.clone(),
                    1,
                    SagaEventKind::Started {
                        saga_name: "b".to_owned(),
                    },
                ))
                .unwrap();
            bstore
                .append(SagaEvent::new(
                    sid,
                    2,
                    SagaEventKind::Finished {
                        final_state: SagaState::Completed,
                    },
                ))
                .unwrap();
        }
        assert_eq!(bstore.compaction_failure_count(), 0);

        // Exact max_line_bytes and max_file_bytes boundaries succeed.
        let ev = SagaEvent::new(
            SagaId::from_string("S-EXACT"),
            1,
            SagaEventKind::Started {
                saga_name: "e".to_owned(),
            },
        );
        let line = encode_frame(&ev).unwrap();
        let (parsed, torn) = scan_wal_reader(
            BufReader::new(line.as_bytes()),
            line.len() as u64,
            line.len(),
            1,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(torn.is_none());

        // Non-InvalidData IO errors propagate as SagaError::Io.
        assert!(matches!(
            scan_wal_reader(
                BufReader::new(FailingReader(ErrorKind::BrokenPipe)),
                1024,
                512,
                10
            ),
            Err(SagaError::Io(_))
        ));

        // Oversized WAL file (> MAX_WAL_FILE_BYTES) is rejected by scan_wal_file before reading.
        let huge_wal = dir.path().join("huge.jsonl");
        let huge_f = fs::File::create(&huge_wal).unwrap();
        huge_f.set_len(MAX_WAL_FILE_BYTES + 1).unwrap();
        drop(huge_f);
        assert!(matches!(
            scan_wal_file(&huge_wal),
            Err(SagaError::WalCorruption { line: 0, .. })
        ));
        let exact_f = fs::File::create(&huge_wal).unwrap();
        exact_f.set_len(MAX_WAL_FILE_BYTES).unwrap();
        drop(exact_f);
        assert!(matches!(
            scan_wal_file(&huge_wal),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));
        let _ = fs::remove_file(&huge_wal);

        // Corrupt frame payload WITH newline returns WalCorruption; WITHOUT newline heals torn tail.
        let bad_payload_frame = format!(
            "{{\"schema_version\":1,\"crc32c\":{},\"payload\":\"not-json\"}}\n",
            crc32c(b"not-json")
        );
        assert!(matches!(
            scan_wal_reader(BufReader::new(bad_payload_frame.as_bytes()), 1024, 512, 10),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));
        let bad_payload_torn = bad_payload_frame.trim_end_matches('\n');
        let (p2, t2) =
            scan_wal_reader(BufReader::new(bad_payload_torn.as_bytes()), 1024, 512, 10).unwrap();
        assert!(p2.is_empty());
        assert_eq!(t2, Some(0));
    }

    #[test]
    fn open_sweeps_orphan_compact_temps_and_sync_failure_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let wal = dir.path().join("ops.jsonl");
        let orphan = dir.path().join("ops.jsonl.compact.99999.01ABC.tmp");
        let unrelated = dir.path().join("keep.txt");
        fs::write(&orphan, b"partial").unwrap();
        fs::write(&unrelated, b"keep").unwrap();

        let store = JsonlSagaStore::open(&wal).unwrap();
        assert!(!orphan.exists(), "orphan compact temp must be swept");
        assert!(unrelated.exists(), "unrelated file must remain");

        let ok_ev = SagaEvent::new(
            SagaId::from_string("S-OK"),
            1,
            SagaEventKind::Started {
                saga_name: "ok".to_owned(),
            },
        );
        store.append(ok_ev).unwrap();

        store.set_fail_sync(true);
        let bad_ev = SagaEvent::new(
            SagaId::from_string("S-BAD"),
            1,
            SagaEventKind::Started {
                saga_name: "bad".to_owned(),
            },
        );
        assert!(store.append(bad_ev).is_err());
        store.set_fail_sync(false);

        let events = store.load_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].saga_id.as_str(), "S-OK");

        drop(store);
        let reopened = JsonlSagaStore::open(&wal).unwrap();
        assert_eq!(reopened.load_events().unwrap().len(), 1);
    }

    #[test]
    fn open_recovers_oversized_valid_wal_via_streaming_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let wal = dir.path().join("big.jsonl");
        let ev = SagaEvent::new(
            SagaId::from_string("S-BIG"),
            1,
            SagaEventKind::Started {
                saga_name: "big".to_owned(),
            },
        );
        let frame = encode_frame(&ev).unwrap();
        let mut f = fs::File::create(&wal).unwrap();
        f.write_all(frame.as_bytes()).unwrap();
        // Pad with whitespace/newlines to exceed MAX_WAL_FILE_BYTES while keeping valid JSONL.
        let chunk = vec![b'\n'; 64 * 1024];
        let mut written = frame.len() as u64;
        while written <= MAX_WAL_FILE_BYTES {
            f.write_all(&chunk).unwrap();
            written += chunk.len() as u64;
        }
        drop(f);

        let store = JsonlSagaStore::open(&wal).unwrap();
        let events = store.load_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].saga_id.as_str(), "S-BIG");
        assert!(fs::metadata(&wal).unwrap().len() < 4096);
    }
}
