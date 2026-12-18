// SPDX-License-Identifier: Apache-2.0
//! Schema-versioned WAL event definitions and storage backends (`InMemorySagaStore`, `JsonlSagaStore`).

use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::SagaError;

/// Current WAL event schema version for safe cross-A/B-upgrade replay.
pub const SCHEMA_VERSION: u32 = 1;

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
    },
    /// A forward step succeeded.
    StepSucceeded {
        /// Name of the step that completed.
        step: String,
    },
    /// A forward step failed and compensation began.
    StepFailed {
        /// Name of the failing step.
        step: String,
        /// Failure diagnostic.
        error: String,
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
    /// Ordered list of steps whose compensation succeeded.
    pub compensated_steps: Vec<String>,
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
}

/// Reconstructs per-saga status records from a sequence of WAL events.
#[must_use]
pub fn reconstruct_records(events: &[SagaEvent]) -> HashMap<SagaId, SagaRecord> {
    let mut records: HashMap<SagaId, SagaRecord> = HashMap::new();

    for entry in events {
        let rec = records
            .entry(entry.saga_id.clone())
            .or_insert_with(|| SagaRecord {
                saga_id: entry.saga_id.clone(),
                saga_name: String::new(),
                state: SagaState::Running,
                completed_steps: Vec::new(),
                in_flight_steps: Vec::new(),
                compensated_steps: Vec::new(),
                last_error: None,
                last_seq: entry.seq,
            });
        rec.last_seq = entry.seq;

        match &entry.event {
            SagaEventKind::Started { saga_name } => {
                rec.saga_name.clone_from(saga_name);
                rec.state = SagaState::Running;
                rec.in_flight_steps.clear();
            }
            SagaEventKind::StepStarted { step } => {
                rec.in_flight_steps.push(step.clone());
            }
            SagaEventKind::StepSucceeded { step } => {
                if let Some(pos) = rec.in_flight_steps.iter().rposition(|s| s == step) {
                    rec.in_flight_steps.remove(pos);
                }
                rec.completed_steps.push(step.clone());
            }
            SagaEventKind::StepFailed { step, error } => {
                if let Some(pos) = rec.in_flight_steps.iter().rposition(|s| s == step) {
                    rec.in_flight_steps.remove(pos);
                }
                rec.state = SagaState::Compensating;
                rec.last_error = Some(format!("{step}: {error}"));
            }
            SagaEventKind::CompensateSucceeded { step } => {
                rec.compensated_steps.push(step.clone());
            }
            SagaEventKind::CompensateFailed { step, error } => {
                rec.state = SagaState::Failed;
                rec.last_error = Some(format!("compensate {step}: {error}"));
            }
            SagaEventKind::Finished { final_state } => {
                rec.in_flight_steps.clear();
                rec.state = *final_state;
            }
        }
    }

    records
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
}

/// Durable append-only JSON Lines WAL backed by `File::sync_data()`.
#[derive(Debug)]
pub struct JsonlSagaStore {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlSagaStore {
    /// Opens or creates a JSONL WAL file at `path`, healing any uncommitted torn trailing line.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SagaError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let _ = OpenOptions::new().create(true).append(true).open(&path)?;

        let (_, torn_offset) = scan_wal(&path)?;
        if let Some(truncate_offset) = torn_offset {
            let file = OpenOptions::new().write(true).open(&path)?;
            file.set_len(truncate_offset)?;
            file.sync_data()?;
        }

        Ok(Self {
            path,
            write_lock: Mutex::new(()),
        })
    }

    /// Returns the filesystem path of the WAL file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl SagaStore for JsonlSagaStore {
    fn append(&self, event: SagaEvent) -> Result<(), SagaError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        let mut line = serde_json::to_string(&event).map_err(|e| SagaError::WalCorruption {
            line: 0,
            message: e.to_string(),
        })?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        Ok(())
    }

    fn load_events(&self) -> Result<Vec<SagaEvent>, SagaError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| SagaError::Io(std::io::Error::other("WAL write lock poisoned")))?;
        scan_wal(&self.path).map(|(events, _)| events)
    }
}

fn scan_wal(path: &Path) -> Result<(Vec<SagaEvent>, Option<u64>), SagaError> {
    let content = std::fs::read_to_string(path)?;
    let mut events = Vec::new();
    let mut offset = 0u64;
    let mut lines = content.split_inclusive('\n').enumerate().peekable();

    while let Some((idx, raw_line)) = lines.next() {
        let line_start = offset;
        offset += raw_line.len() as u64;
        let line_num = idx + 1;

        let has_newline = raw_line.ends_with('\n');
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match serde_json::from_str::<SagaEvent>(trimmed) {
            Ok(parsed) => {
                if parsed.schema_version != SCHEMA_VERSION {
                    return Err(SagaError::WalCorruption {
                        line: line_num,
                        message: format!(
                            "unsupported WAL schema_version {} (expected {SCHEMA_VERSION})",
                            parsed.schema_version
                        ),
                    });
                }
                events.push(parsed);
            }
            Err(err) => {
                // If the final line lacks a newline (torn write during abrupt power loss),
                // mark its start offset for truncation and recover the intact prefix safely.
                if !has_newline && lines.peek().is_none() {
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
                },
            ),
            SagaEvent::new(
                id.clone(),
                3,
                SagaEventKind::StepStarted {
                    step: "s2".to_owned(),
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
    }
}
