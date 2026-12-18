// SPDX-License-Identifier: Apache-2.0
//! Forward execution and reverse compensation runner for `tecus` sagas.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::error::SagaError;
use crate::store::{
    SagaEvent, SagaEventKind, SagaId, SagaRecord, SagaState, SagaStore, reconstruct_records,
};

/// Single reversible step inside a transactional saga.
pub trait SagaStep<C>: Send + Sync {
    /// Unique stable step name recorded in the WAL and used for recovery matching.
    fn name(&self) -> &'static str;

    /// Executes the forward action on `ctx`.
    fn execute(&self, ctx: &mut C) -> Result<(), String>;

    /// Executes the compensating (`undo`) action on `ctx` if a subsequent step fails.
    fn compensate(&self, ctx: &mut C) -> Result<(), String>;
}

/// Summary of a completed or compensated `SagaRunner::execute` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SagaOutcome {
    /// Identifier of the executed saga.
    pub saga_id: SagaId,
    /// Terminal state (`Completed` or `Compensated`).
    pub final_state: SagaState,
    /// Steps that executed forward successfully before completion or rollback.
    pub executed_steps: Vec<String>,
    /// Error message from the step that triggered rollback, if any.
    pub failure_cause: Option<String>,
}

/// Executes and recovers multi-step sagas against a durable `SagaStore`.
#[derive(Clone)]
pub struct SagaRunner {
    store: Arc<dyn SagaStore>,
}

impl SagaRunner {
    /// Creates a new `SagaRunner` backed by `store`.
    #[must_use]
    pub fn new(store: Arc<dyn SagaStore>) -> Self {
        Self { store }
    }

    /// Reads the current reconstructed record for `saga_id`, if present in the WAL.
    pub fn get_record(&self, saga_id: &SagaId) -> Result<Option<SagaRecord>, SagaError> {
        let events = self.store.load_events()?;
        let mut records = reconstruct_records(&events);
        Ok(records.remove(saga_id))
    }

    /// Executes `steps` in order; on failure, compensates previously completed steps in reverse order.
    pub fn execute<C>(
        &self,
        saga_name: &str,
        steps: &[&dyn SagaStep<C>],
        ctx: &mut C,
    ) -> Result<SagaOutcome, SagaError> {
        if steps.is_empty() {
            return Err(SagaError::EmptySteps(saga_name.to_owned()));
        }

        let saga_id = SagaId::new();
        let mut seq = 1u64;
        self.store.append(SagaEvent::new(
            saga_id.clone(),
            seq,
            SagaEventKind::Started {
                saga_name: saga_name.to_owned(),
            },
        ))?;

        let mut succeeded: Vec<&dyn SagaStep<C>> = Vec::with_capacity(steps.len());

        for &step in steps {
            seq += 1;
            self.store.append(SagaEvent::new(
                saga_id.clone(),
                seq,
                SagaEventKind::StepStarted {
                    step: step.name().to_owned(),
                },
            ))?;
            match step.execute(ctx) {
                Ok(()) => {
                    seq += 1;
                    self.store.append(SagaEvent::new(
                        saga_id.clone(),
                        seq,
                        SagaEventKind::StepSucceeded {
                            step: step.name().to_owned(),
                        },
                    ))?;
                    succeeded.push(step);
                }
                Err(cause) => {
                    seq += 1;
                    self.store.append(SagaEvent::new(
                        saga_id.clone(),
                        seq,
                        SagaEventKind::StepFailed {
                            step: step.name().to_owned(),
                            error: cause.clone(),
                        },
                    ))?;

                    for undo_step in succeeded.iter().rev() {
                        if let Err(comp_err) = undo_step.compensate(ctx) {
                            seq += 1;
                            self.store.append(SagaEvent::new(
                                saga_id.clone(),
                                seq,
                                SagaEventKind::CompensateFailed {
                                    step: undo_step.name().to_owned(),
                                    error: comp_err.clone(),
                                },
                            ))?;
                            seq += 1;
                            self.store.append(SagaEvent::new(
                                saga_id.clone(),
                                seq,
                                SagaEventKind::Finished {
                                    final_state: SagaState::Failed,
                                },
                            ))?;
                            return Err(SagaError::CompensationFailed {
                                saga_id: saga_id.to_string(),
                                step: step.name().to_owned(),
                                cause,
                                comp_err,
                            });
                        }

                        seq += 1;
                        self.store.append(SagaEvent::new(
                            saga_id.clone(),
                            seq,
                            SagaEventKind::CompensateSucceeded {
                                step: undo_step.name().to_owned(),
                            },
                        ))?;
                    }

                    seq += 1;
                    self.store.append(SagaEvent::new(
                        saga_id.clone(),
                        seq,
                        SagaEventKind::Finished {
                            final_state: SagaState::Compensated,
                        },
                    ))?;

                    return Ok(SagaOutcome {
                        saga_id,
                        final_state: SagaState::Compensated,
                        executed_steps: succeeded.iter().map(|s| s.name().to_owned()).collect(),
                        failure_cause: Some(format!("{}: {cause}", step.name())),
                    });
                }
            }
        }

        seq += 1;
        self.store.append(SagaEvent::new(
            saga_id.clone(),
            seq,
            SagaEventKind::Finished {
                final_state: SagaState::Completed,
            },
        ))?;

        Ok(SagaOutcome {
            saga_id,
            final_state: SagaState::Completed,
            executed_steps: succeeded.iter().map(|s| s.name().to_owned()).collect(),
            failure_cause: None,
        })
    }

    /// Replays the WAL deterministically (first-seen WAL order) to recover sagas left in
    /// `Running` or `Compensating` after a crash, compensating completed and in-flight steps.
    pub fn recover_incomplete<C>(
        &self,
        registry: &HashMap<&str, &dyn SagaStep<C>>,
        ctx: &mut C,
    ) -> Result<Vec<SagaId>, SagaError> {
        let events = self.store.load_events()?;
        let mut records = reconstruct_records(&events);
        let mut ordered_ids = Vec::with_capacity(records.len());
        let mut seen = HashSet::with_capacity(records.len());
        for ev in &events {
            if seen.insert(ev.saga_id.clone()) {
                ordered_ids.push(ev.saga_id.clone());
            }
        }
        let mut recovered = Vec::new();

        for id in ordered_ids {
            let Some(record) = records.remove(&id) else {
                continue;
            };
            if !matches!(record.state, SagaState::Running | SagaState::Compensating) {
                continue;
            }

            let mut already_compensated: HashMap<&str, usize> = HashMap::new();
            for done_step in &record.compensated_steps {
                *already_compensated.entry(done_step.as_str()).or_insert(0) += 1;
            }

            let steps_to_undo: Vec<&String> = record
                .completed_steps
                .iter()
                .chain(record.in_flight_steps.iter())
                .collect();

            let mut seq = record.last_seq;
            for step_name in steps_to_undo.into_iter().rev() {
                if let Some(count) = already_compensated.get_mut(step_name.as_str())
                    && *count > 0
                {
                    *count -= 1;
                    continue;
                }
                let step = registry
                    .get(step_name.as_str())
                    .ok_or_else(|| SagaError::MissingRecoveryStep(step_name.clone()))?;

                if let Err(comp_err) = step.compensate(ctx) {
                    seq += 1;
                    self.store.append(SagaEvent::new(
                        record.saga_id.clone(),
                        seq,
                        SagaEventKind::CompensateFailed {
                            step: step_name.clone(),
                            error: comp_err.clone(),
                        },
                    ))?;
                    seq += 1;
                    self.store.append(SagaEvent::new(
                        record.saga_id.clone(),
                        seq,
                        SagaEventKind::Finished {
                            final_state: SagaState::Failed,
                        },
                    ))?;
                    return Err(SagaError::CompensationFailed {
                        saga_id: record.saga_id.to_string(),
                        step: step_name.clone(),
                        cause: "recovered incomplete saga".to_owned(),
                        comp_err,
                    });
                }

                seq += 1;
                self.store.append(SagaEvent::new(
                    record.saga_id.clone(),
                    seq,
                    SagaEventKind::CompensateSucceeded {
                        step: step_name.clone(),
                    },
                ))?;
            }

            seq += 1;
            self.store.append(SagaEvent::new(
                record.saga_id.clone(),
                seq,
                SagaEventKind::Finished {
                    final_state: SagaState::Compensated,
                },
            ))?;
            recovered.push(record.saga_id);
        }

        Ok(recovered)
    }

    /// Executes a synchronous closure referencing a cloned `SagaRunner` on Tokio's blocking pool
    /// so `fsync` (`sync_data`) WAL operations never stall async reactor worker threads.
    pub async fn execute_blocking<F, R>(&self, f: F) -> Result<R, SagaError>
    where
        F: FnOnce(&SagaRunner) -> Result<R, SagaError> + Send + 'static,
        R: Send + 'static,
    {
        let runner = self.clone();
        tokio::task::spawn_blocking(move || f(&runner))
            .await
            .map_err(|e| {
                SagaError::Io(std::io::Error::other(format!(
                    "blocking saga task join error: {e}"
                )))
            })?
    }

    /// Reads the reconstructed record for `saga_id` on Tokio's blocking pool.
    pub async fn get_record_async(&self, saga_id: SagaId) -> Result<Option<SagaRecord>, SagaError> {
        self.execute_blocking(move |r| r.get_record(&saga_id)).await
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;

    use tempfile::tempdir;

    use super::*;
    use crate::store::{InMemorySagaStore, JsonlSagaStore, SCHEMA_VERSION};

    #[derive(Default)]
    struct TestCtx {
        log: Vec<String>,
        fail_step: Option<&'static str>,
        fail_comp: Option<&'static str>,
    }

    struct NamedStep(&'static str);

    impl SagaStep<TestCtx> for NamedStep {
        fn name(&self) -> &'static str {
            self.0
        }

        fn execute(&self, ctx: &mut TestCtx) -> Result<(), String> {
            if ctx.fail_step == Some(self.0) {
                return Err("boom".to_owned());
            }
            ctx.log.push(format!("exec:{}", self.0));
            Ok(())
        }

        fn compensate(&self, ctx: &mut TestCtx) -> Result<(), String> {
            if ctx.fail_comp == Some(self.0) {
                return Err("undo-boom".to_owned());
            }
            ctx.log.push(format!("undo:{}", self.0));
            Ok(())
        }
    }

    fn assert_monotonic_seqs(store: &dyn SagaStore) {
        let events = store.load_events().unwrap();
        let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
        let expected: Vec<u64> = (1..=events.len() as u64).collect();
        assert_eq!(seqs, expected);
    }

    #[test]
    fn saga_executes_happy_path_and_persists_wal() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("tecus/wal.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());
        let runner = SagaRunner::new(store.clone());

        let s1 = NamedStep("stage_slot");
        let s2 = NamedStep("verify_verity");
        let s3 = NamedStep("flip_bootloader");
        let mut ctx = TestCtx::default();

        let outcome = runner
            .execute("ab_update", &[&s1, &s2, &s3], &mut ctx)
            .expect("saga succeeds");

        assert_eq!(outcome.final_state, SagaState::Completed);
        assert_eq!(
            ctx.log,
            vec![
                "exec:stage_slot",
                "exec:verify_verity",
                "exec:flip_bootloader"
            ]
        );

        let reopened = JsonlSagaStore::open(&wal_path).unwrap();
        assert_monotonic_seqs(&reopened);
        let runner2 = SagaRunner::new(Arc::new(reopened));
        let rec = runner2.get_record(&outcome.saga_id).unwrap().unwrap();
        assert_eq!(rec.state, SagaState::Completed);
        assert_eq!(rec.saga_name, "ab_update");
        assert_eq!(rec.completed_steps.len(), 3);
    }

    #[test]
    fn mid_saga_failure_compensates_in_reverse_order() {
        let store = Arc::new(InMemorySagaStore::new());
        let runner = SagaRunner::new(store.clone());

        let s1 = NamedStep("step_1");
        let s2 = NamedStep("step_2");
        let s3 = NamedStep("step_3");
        let mut ctx = TestCtx {
            fail_step: Some("step_3"),
            ..Default::default()
        };

        let outcome = runner
            .execute("rollback_test", &[&s1, &s2, &s3], &mut ctx)
            .expect("rollback cleanly finishes");

        assert_eq!(outcome.final_state, SagaState::Compensated);
        assert_eq!(
            ctx.log,
            vec!["exec:step_1", "exec:step_2", "undo:step_2", "undo:step_1"]
        );
        assert_monotonic_seqs(&*store);
        assert_eq!(
            runner.get_record(&outcome.saga_id).unwrap().unwrap().state,
            SagaState::Compensated
        );
    }

    #[test]
    fn compensation_failure_marks_saga_failed_and_returns_error() {
        let store = Arc::new(InMemorySagaStore::new());
        let runner = SagaRunner::new(store.clone());
        let s1 = NamedStep("step_1");
        let s2 = NamedStep("step_2");
        let mut ctx = TestCtx {
            fail_step: Some("step_2"),
            fail_comp: Some("step_1"),
            ..Default::default()
        };

        let err = runner
            .execute("comp_fail", &[&s1, &s2], &mut ctx)
            .unwrap_err();
        assert!(matches!(err, SagaError::CompensationFailed { .. }));
        assert_monotonic_seqs(&*store);
    }

    #[test]
    fn empty_steps_rejected() {
        let store = Arc::new(InMemorySagaStore::new());
        let runner = SagaRunner::new(store);
        let mut ctx = TestCtx::default();
        let err = runner.execute("empty", &[], &mut ctx).unwrap_err();
        assert!(matches!(err, SagaError::EmptySteps(_)));

        let id = SagaId::from_string("SAGA-42");
        assert_eq!(id.as_str(), "SAGA-42");
        assert_eq!(id.to_string(), "SAGA-42");
        assert_eq!(SagaState::Running.to_string(), "running");
        assert_eq!(SagaState::Completed.to_string(), "completed");
        assert_eq!(SagaState::Compensating.to_string(), "compensating");
        assert_eq!(SagaState::Compensated.to_string(), "compensated");
        assert_eq!(SagaState::Failed.to_string(), "failed");
    }

    #[test]
    fn recovers_incomplete_saga_after_simulated_crash_and_ignores_torn_tail() {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("crash.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());

        let crashed_id = SagaId::from_string("SAGA-CRASH-1");
        store
            .append(SagaEvent::new(
                crashed_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "ab_update".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                crashed_id.clone(),
                2,
                SagaEventKind::StepSucceeded {
                    step: "stage_slot".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                crashed_id.clone(),
                3,
                SagaEventKind::StepSucceeded {
                    step: "mount_target".to_owned(),
                },
            ))
            .unwrap();

        // Simulate abrupt power loss leaving an uncommitted torn tail without newline.
        {
            let mut raw = OpenOptions::new().append(true).open(&wal_path).unwrap();
            raw.write_all(b"{\"schema_version\":1,\"partial_torn_write")
                .unwrap();
        }

        let reopened = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());
        let runner = SagaRunner::new(reopened.clone());

        let s1 = NamedStep("stage_slot");
        let s2 = NamedStep("mount_target");
        let mut registry: HashMap<&str, &dyn SagaStep<TestCtx>> = HashMap::new();
        registry.insert(s1.name(), &s1);
        registry.insert(s2.name(), &s2);

        let mut ctx = TestCtx::default();
        let recovered = runner.recover_incomplete(&registry, &mut ctx).unwrap();
        assert_eq!(recovered, vec![crashed_id.clone()]);
        assert_eq!(ctx.log, vec!["undo:mount_target", "undo:stage_slot"]);
        assert_monotonic_seqs(&*reopened);
        assert_eq!(
            runner.get_record(&crashed_id).unwrap().unwrap().state,
            SagaState::Compensated
        );

        // Also verify compensation failure during recovery preserves monotonic WAL sequences.
        let fail_wal = dir.path().join("recover-fail.jsonl");
        let fail_store = Arc::new(JsonlSagaStore::open(&fail_wal).unwrap());
        let fail_id = SagaId::from_string("SAGA-CRASH-FAIL");
        fail_store
            .append(SagaEvent::new(
                fail_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "ab_update".to_owned(),
                },
            ))
            .unwrap();
        fail_store
            .append(SagaEvent::new(
                fail_id.clone(),
                2,
                SagaEventKind::StepSucceeded {
                    step: "stage_slot".to_owned(),
                },
            ))
            .unwrap();
        let fail_runner = SagaRunner::new(fail_store.clone());
        let mut fail_ctx = TestCtx {
            fail_comp: Some("stage_slot"),
            ..Default::default()
        };
        assert!(matches!(
            fail_runner.recover_incomplete(&registry, &mut fail_ctx),
            Err(SagaError::CompensationFailed { .. })
        ));
        assert_monotonic_seqs(&*fail_store);
        assert_eq!(
            fail_runner.get_record(&fail_id).unwrap().unwrap().state,
            SagaState::Failed
        );
    }

    #[test]
    fn rejects_mid_file_corruption_and_unknown_schema_version() {
        let dir = tempdir().unwrap();
        let corrupt_path = dir.path().join("corrupt.jsonl");
        std::fs::write(&corrupt_path, "not-json\n{\"schema_version\":1}\n").unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&corrupt_path),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));

        // Corrupt final line WITH trailing newline must NOT be treated as an uncommitted torn tail.
        let committed_bad = dir.path().join("committed-bad.jsonl");
        std::fs::write(&committed_bad, "{\"schema_version\":1,\"corrupt\":true}\n").unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&committed_bad),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));

        let future_path = dir.path().join("future.jsonl");
        let mut ev = SagaEvent::new(
            SagaId::new(),
            1,
            SagaEventKind::Started {
                saga_name: "future".to_owned(),
            },
        );
        ev.schema_version = SCHEMA_VERSION + 99;
        let line = format!("{}\n", serde_json::to_string(&ev).unwrap());
        std::fs::write(&future_path, line).unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&future_path),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));
    }

    #[test]
    fn compensates_in_flight_step_started_duplicates_and_deterministic_order() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("inflight-dup.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());

        // Saga 1 crashed after StepStarted (before StepSucceeded), plus duplicate step names.
        let s1 = SagaId::from_string("SAGA-1-INFLIGHT");
        for (seq, event) in [
            (
                1,
                SagaEventKind::Started {
                    saga_name: "upgrade".to_owned(),
                },
            ),
            (
                2,
                SagaEventKind::StepStarted {
                    step: "apply".to_owned(),
                },
            ),
            (
                3,
                SagaEventKind::StepSucceeded {
                    step: "apply".to_owned(),
                },
            ),
            (
                4,
                SagaEventKind::StepStarted {
                    step: "apply".to_owned(),
                },
            ),
        ] {
            store
                .append(SagaEvent::new(s1.clone(), seq, event))
                .unwrap();
        }
        // Saga 2 crashed with verify completed.
        let s2 = SagaId::from_string("SAGA-2-SECOND");
        store
            .append(SagaEvent::new(
                s2.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "upgrade".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                s2.clone(),
                2,
                SagaEventKind::StepSucceeded {
                    step: "verify".to_owned(),
                },
            ))
            .unwrap();

        let step_apply = NamedStep("apply");
        let step_verify = NamedStep("verify");
        let mut reg: HashMap<&str, &dyn SagaStep<TestCtx>> = HashMap::new();
        reg.insert("apply", &step_apply);
        reg.insert("verify", &step_verify);

        let runner = SagaRunner::new(store);
        let mut ctx = TestCtx::default();
        let recovered = runner.recover_incomplete(&reg, &mut ctx).unwrap();
        // Deterministic WAL appearance order: SAGA-1 first, SAGA-2 second, and both "apply" instances compensated.
        assert_eq!(recovered, vec![s1, s2]);
        assert_eq!(ctx.log, vec!["undo:apply", "undo:apply", "undo:verify"]);
    }

    #[test]
    fn concurrent_append_and_load_events_never_fail_under_b5_contention() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("concurrent.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());

        let writer_store = Arc::clone(&store);
        let writer = std::thread::spawn(move || {
            for idx in 1..=40u64 {
                writer_store
                    .append(SagaEvent::new(
                        SagaId::from_string("CONCURRENT-SAGA"),
                        idx,
                        SagaEventKind::StepSucceeded {
                            step: format!("s{idx}"),
                        },
                    ))
                    .unwrap();
            }
        });
        let reader_store = Arc::clone(&store);
        let reader = std::thread::spawn(move || {
            let mut last_len = 0usize;
            for _ in 0..40 {
                let events = reader_store.load_events().unwrap();
                assert!(events.len() >= last_len);
                last_len = events.len();
            }
        });
        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(store.load_events().unwrap().len(), 40);
    }

    #[tokio::test]
    async fn blocking_saga_helpers_execute_off_reactor_thread() {
        let dir = tempdir().unwrap();
        let store = Arc::new(JsonlSagaStore::open(dir.path().join("async.jsonl")).unwrap());
        let runner = SagaRunner::new(store);
        let outcome = runner
            .execute_blocking(|r| {
                let step = NamedStep("async_step");
                let mut ctx = TestCtx::default();
                r.execute("async_saga", &[&step], &mut ctx)
            })
            .await
            .unwrap();
        let loaded = runner
            .get_record_async(outcome.saga_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.state, SagaState::Completed);
    }
}
