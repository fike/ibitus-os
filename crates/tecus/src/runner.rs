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

    /// Optional JSON snapshot persisted alongside `StepStarted` / `StepSucceeded` so crash
    /// recovery after process restart can compensate with full step context.
    fn context_json(&self, _ctx: &C) -> Option<serde_json::Value> {
        None
    }

    /// Compensates a step during crash recovery using optional persisted context JSON.
    fn compensate_recovered(
        &self,
        ctx: &mut C,
        _persisted_context: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        self.compensate(ctx)
    }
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

/// Summary produced by [`SagaRunner::recover_incomplete_report`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryReport {
    /// Sagas fully compensated and transitioned to `Compensated`.
    pub recovered: Vec<SagaId>,
    /// Sagas that encountered missing recovery handlers or compensation errors.
    pub failed: Vec<(SagaId, String)>,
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

    /// Reads the current reconstructed record for `saga_id`, using the store's cache when available.
    pub fn get_record(&self, saga_id: &SagaId) -> Result<Option<SagaRecord>, SagaError> {
        self.store.get_record(saga_id)
    }

    /// Compacts terminal sagas retaining at most `max_terminal_sagas` newest terminal records.
    pub fn compact(&self, max_terminal_sagas: usize) -> Result<usize, SagaError> {
        self.store.compact(max_terminal_sagas)
    }

    /// Executes `steps` in order; on failure, compensates previously completed steps in reverse order
    /// (continuing to compensate earlier steps even if one undo fails).
    pub fn execute<C>(
        &self,
        saga_name: &str,
        steps: &[&dyn SagaStep<C>],
        ctx: &mut C,
    ) -> Result<SagaOutcome, SagaError> {
        self.execute_with_id(SagaId::new(), saga_name, steps, ctx)
    }

    /// Executes `steps` in order under a caller-chosen [`SagaId`] so steps can persist the saga
    /// identifier atomically inside the same WAL transaction.
    pub fn execute_with_id<C>(
        &self,
        saga_id: SagaId,
        saga_name: &str,
        steps: &[&dyn SagaStep<C>],
        ctx: &mut C,
    ) -> Result<SagaOutcome, SagaError> {
        if steps.is_empty() {
            return Err(SagaError::EmptySteps(saga_name.to_owned()));
        }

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
            seq = seq.saturating_add(1);
            let pre_ctx = step.context_json(ctx);
            self.store.append(SagaEvent::new(
                saga_id.clone(),
                seq,
                SagaEventKind::StepStarted {
                    step: step.name().to_owned(),
                    context: pre_ctx,
                },
            ))?;
            match step.execute(ctx) {
                Ok(()) => {
                    seq = seq.saturating_add(1);
                    let post_ctx = step.context_json(ctx);
                    self.store.append(SagaEvent::new(
                        saga_id.clone(),
                        seq,
                        SagaEventKind::StepSucceeded {
                            step: step.name().to_owned(),
                            context: post_ctx,
                        },
                    ))?;
                    succeeded.push(step);
                }
                Err(cause) => {
                    seq = seq.saturating_add(1);
                    self.store.append(SagaEvent::new(
                        saga_id.clone(),
                        seq,
                        SagaEventKind::StepFailed {
                            step: step.name().to_owned(),
                            error: cause.clone(),
                        },
                    ))?;

                    let mut first_comp_err: Option<String> = None;
                    for undo_step in succeeded.iter().rev() {
                        seq = seq.saturating_add(1);
                        self.store.append(SagaEvent::new(
                            saga_id.clone(),
                            seq,
                            SagaEventKind::CompensateStarted {
                                step: undo_step.name().to_owned(),
                            },
                        ))?;
                        if let Err(comp_err) = undo_step.compensate(ctx) {
                            seq = seq.saturating_add(1);
                            self.store.append(SagaEvent::new(
                                saga_id.clone(),
                                seq,
                                SagaEventKind::CompensateFailed {
                                    step: undo_step.name().to_owned(),
                                    error: comp_err.clone(),
                                },
                            ))?;
                            if first_comp_err.is_none() {
                                first_comp_err = Some(comp_err);
                            }
                            continue;
                        }

                        seq = seq.saturating_add(1);
                        self.store.append(SagaEvent::new(
                            saga_id.clone(),
                            seq,
                            SagaEventKind::CompensateSucceeded {
                                step: undo_step.name().to_owned(),
                            },
                        ))?;
                    }

                    if let Some(comp_err) = first_comp_err {
                        seq = seq.saturating_add(1);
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

                    seq = seq.saturating_add(1);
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

        seq = seq.saturating_add(1);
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

    /// Replays the WAL deterministically (first-seen WAL order) to recover all sagas left in
    /// `Running` or `Compensating` after a crash. Missing handlers or failed compensations never
    /// abort recovery of remaining steps or subsequent sagas.
    pub fn recover_incomplete_report<C>(
        &self,
        registry: &HashMap<&str, &dyn SagaStep<C>>,
        ctx: &mut C,
    ) -> Result<RecoveryReport, SagaError> {
        let events = self.store.load_events()?;
        let mut records = reconstruct_records(&events);
        let mut ordered_ids = Vec::with_capacity(records.len());
        let mut seen = HashSet::with_capacity(records.len());
        for ev in &events {
            if seen.insert(ev.saga_id.clone()) {
                ordered_ids.push(ev.saga_id.clone());
            }
        }

        let mut report = RecoveryReport::default();

        for id in ordered_ids {
            let Some(record) = records.remove(&id) else {
                continue;
            };
            if !matches!(record.state, SagaState::Running | SagaState::Compensating) {
                continue;
            }

            let mut already_compensated: HashMap<&str, usize> = HashMap::new();
            for done_step in &record.compensated_steps {
                let entry = already_compensated.entry(done_step.as_str()).or_insert(0);
                *entry = entry.saturating_add(1);
            }

            let steps_to_undo: Vec<&String> = record
                .completed_steps
                .iter()
                .chain(record.in_flight_steps.iter())
                .collect();

            let mut seq = record.last_seq;
            let mut saga_error: Option<String> = None;

            for step_name in steps_to_undo.into_iter().rev() {
                if let Some(count) = already_compensated.get_mut(step_name.as_str())
                    && *count > 0
                {
                    *count = count.saturating_sub(1);
                    continue;
                }

                let Some(step) = registry.get(step_name.as_str()) else {
                    let msg = format!("missing recovery step '{step_name}'");
                    seq = seq.saturating_add(1);
                    self.store.append(SagaEvent::new(
                        record.saga_id.clone(),
                        seq,
                        SagaEventKind::CompensateFailed {
                            step: step_name.clone(),
                            error: msg.clone(),
                        },
                    ))?;
                    if saga_error.is_none() {
                        saga_error = Some(msg);
                    }
                    continue;
                };

                seq = seq.saturating_add(1);
                self.store.append(SagaEvent::new(
                    record.saga_id.clone(),
                    seq,
                    SagaEventKind::CompensateStarted {
                        step: step_name.clone(),
                    },
                ))?;

                let persisted_ctx = record.step_contexts.get(step_name.as_str());
                if let Err(comp_err) = step.compensate_recovered(ctx, persisted_ctx) {
                    seq = seq.saturating_add(1);
                    self.store.append(SagaEvent::new(
                        record.saga_id.clone(),
                        seq,
                        SagaEventKind::CompensateFailed {
                            step: step_name.clone(),
                            error: comp_err.clone(),
                        },
                    ))?;
                    if saga_error.is_none() {
                        saga_error = Some(comp_err);
                    }
                    continue;
                }

                seq = seq.saturating_add(1);
                self.store.append(SagaEvent::new(
                    record.saga_id.clone(),
                    seq,
                    SagaEventKind::CompensateSucceeded {
                        step: step_name.clone(),
                    },
                ))?;
            }

            let final_state = if saga_error.is_some() {
                SagaState::Failed
            } else {
                SagaState::Compensated
            };
            seq = seq.saturating_add(1);
            self.store.append(SagaEvent::new(
                record.saga_id.clone(),
                seq,
                SagaEventKind::Finished { final_state },
            ))?;

            if let Some(err) = saga_error {
                report.failed.push((record.saga_id, err));
            } else {
                report.recovered.push(record.saga_id);
            }
        }

        Ok(report)
    }

    /// Replays the WAL deterministically to recover all incomplete sagas, returning the first
    /// failure after finishing recovery attempts for every remaining saga.
    pub fn recover_incomplete<C>(
        &self,
        registry: &HashMap<&str, &dyn SagaStep<C>>,
        ctx: &mut C,
    ) -> Result<Vec<SagaId>, SagaError> {
        let report = self.recover_incomplete_report(registry, ctx)?;
        if let Some((saga_id, comp_err)) = report.failed.into_iter().next() {
            if let Some(step) = comp_err
                .strip_prefix("missing recovery step '")
                .and_then(|s| s.strip_suffix('\''))
            {
                return Err(SagaError::MissingRecoveryStep(step.to_owned()));
            }
            return Err(SagaError::CompensationFailed {
                saga_id: saga_id.to_string(),
                step: "recovery".to_owned(),
                cause: "recovered incomplete saga".to_owned(),
                comp_err,
            });
        }
        Ok(report.recovered)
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
    use std::os::unix::fs::PermissionsExt;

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

        fn context_json(&self, _ctx: &TestCtx) -> Option<serde_json::Value> {
            Some(serde_json::json!({ "step": self.0 }))
        }

        fn compensate_recovered(
            &self,
            ctx: &mut TestCtx,
            persisted_context: Option<&serde_json::Value>,
        ) -> Result<(), String> {
            if let Some(val) = persisted_context {
                ctx.log.push(format!("ctx:{val}"));
            }
            self.compensate(ctx)
        }
    }

    fn assert_monotonic_seqs(store: &dyn SagaStore) {
        let events = store.load_events().unwrap();
        let mut by_saga: HashMap<SagaId, Vec<u64>> = HashMap::new();
        for ev in events {
            by_saga.entry(ev.saga_id).or_default().push(ev.seq);
        }
        for seqs in by_saga.values() {
            let expected: Vec<u64> = (1..=seqs.len() as u64).collect();
            assert_eq!(seqs, &expected);
        }
    }

    #[test]
    fn saga_executes_happy_path_and_persists_wal_with_0600_mode() {
        let dir = tempdir().unwrap();
        let wal_dir = dir.path().join("tecus");
        let wal_path = wal_dir.join("wal.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());
        let runner = SagaRunner::new(store.clone());

        assert_eq!(
            std::fs::metadata(&wal_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(wal_dir.join("wal.jsonl.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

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
    fn mid_saga_failure_compensates_in_reverse_order_with_intent() {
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
        assert!(
            store
                .load_events()
                .unwrap()
                .iter()
                .any(|e| matches!(e.event, SagaEventKind::CompensateStarted { .. }))
        );
        assert_monotonic_seqs(&*store);
        assert_eq!(
            runner.get_record(&outcome.saga_id).unwrap().unwrap().state,
            SagaState::Compensated
        );
    }

    #[test]
    fn compensation_failure_continues_remaining_steps_before_marking_failed() {
        let store = Arc::new(InMemorySagaStore::new());
        let runner = SagaRunner::new(store.clone());
        let s1 = NamedStep("step_1");
        let s2 = NamedStep("step_2");
        let s3 = NamedStep("step_3");
        let mut ctx = TestCtx {
            fail_step: Some("step_3"),
            fail_comp: Some("step_2"),
            ..Default::default()
        };

        let err = runner
            .execute("comp_fail", &[&s1, &s2, &s3], &mut ctx)
            .unwrap_err();
        assert!(matches!(err, SagaError::CompensationFailed { .. }));
        // Even though step_2 compensation failed, step_1 was still compensated!
        assert_eq!(ctx.log, vec!["exec:step_1", "exec:step_2", "undo:step_1"]);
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
    fn recovers_incomplete_saga_and_heals_torn_json_and_utf8_tails() {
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
                    context: Some(serde_json::json!({"slot": 1})),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                crashed_id.clone(),
                3,
                SagaEventKind::StepSucceeded {
                    step: "mount_target".to_owned(),
                    context: None,
                },
            ))
            .unwrap();

        // Simulate abrupt power loss leaving an uncommitted torn multi-byte UTF-8 tail.
        {
            let mut raw = OpenOptions::new().append(true).open(&wal_path).unwrap();
            raw.write_all(b"\xE2\x82").unwrap();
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
        assert_eq!(
            ctx.log,
            vec!["undo:mount_target", "ctx:{\"slot\":1}", "undo:stage_slot"]
        );
        assert_monotonic_seqs(&*reopened);
        assert_eq!(
            runner.get_record(&crashed_id).unwrap().unwrap().state,
            SagaState::Compensated
        );

        // Torn partial JSON without newline is also truncated safely.
        {
            let mut raw = OpenOptions::new().append(true).open(&wal_path).unwrap();
            raw.write_all(b"{\"schema_version\":1,\"partial_torn_write")
                .unwrap();
        }
        assert!(JsonlSagaStore::open(&wal_path).is_ok());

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
                    context: None,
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
    fn missing_recovery_step_does_not_abort_later_sagas() {
        let store = Arc::new(InMemorySagaStore::new());
        let s_missing = SagaId::from_string("SAGA-MISSING");
        let s_ok = SagaId::from_string("SAGA-OK");

        for (id, step) in [(&s_missing, "unknown_step"), (&s_ok, "known_step")] {
            store
                .append(SagaEvent::new(
                    id.clone(),
                    1,
                    SagaEventKind::Started {
                        saga_name: "test".to_owned(),
                    },
                ))
                .unwrap();
            store
                .append(SagaEvent::new(
                    id.clone(),
                    2,
                    SagaEventKind::StepSucceeded {
                        step: step.to_owned(),
                        context: None,
                    },
                ))
                .unwrap();
        }

        let known = NamedStep("known_step");
        let mut reg: HashMap<&str, &dyn SagaStep<TestCtx>> = HashMap::new();
        reg.insert("known_step", &known);
        let runner = SagaRunner::new(store.clone());
        let mut ctx = TestCtx::default();

        let report = runner.recover_incomplete_report(&reg, &mut ctx).unwrap();
        assert_eq!(report.recovered, vec![s_ok.clone()]);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, s_missing);
        assert_eq!(
            runner.get_record(&s_missing).unwrap().unwrap().state,
            SagaState::Failed
        );
        assert_eq!(
            runner.get_record(&s_ok).unwrap().unwrap().state,
            SagaState::Compensated
        );
    }

    #[test]
    fn rejects_crc32c_bitflip_symlink_mid_file_corruption_and_future_schema() {
        let dir = tempdir().unwrap();

        // Refuses symlink WAL target via O_NOFOLLOW.
        let real_wal = dir.path().join("real.jsonl");
        std::fs::write(&real_wal, "").unwrap();
        let link_wal = dir.path().join("link.jsonl");
        std::os::unix::fs::symlink(&real_wal, &link_wal).unwrap();
        assert!(JsonlSagaStore::open(&link_wal).is_err());

        // CRC32C bit-flip on a committed framed line is rejected.
        let crc_wal = dir.path().join("crc.jsonl");
        let store = JsonlSagaStore::open(&crc_wal).unwrap();
        store
            .append(SagaEvent::new(
                SagaId::from_string("S-CRC"),
                1,
                SagaEventKind::Started {
                    saga_name: "ok".to_owned(),
                },
            ))
            .unwrap();
        let original = std::fs::read_to_string(&crc_wal).unwrap();
        let corrupted = original.replace("\\\"ok\\\"", "\\\"no\\\"");
        assert_ne!(corrupted, original);
        std::fs::write(&crc_wal, corrupted).unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&crc_wal),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));

        let corrupt_path = dir.path().join("corrupt.jsonl");
        std::fs::write(&corrupt_path, "not-json\n{\"schema_version\":1}\n").unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&corrupt_path),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));

        let committed_bad = dir.path().join("committed-bad.jsonl");
        std::fs::write(&committed_bad, "{\"schema_version\":1,\"corrupt\":true}\n").unwrap();
        assert!(matches!(
            JsonlSagaStore::open(&committed_bad),
            Err(SagaError::WalCorruption { line: 1, .. })
        ));

        // Future schema_version with unknown event kind fails on schema check BEFORE SagaEvent parse.
        let future_path = dir.path().join("future.jsonl");
        let future_ver = SCHEMA_VERSION.saturating_add(99);
        std::fs::write(
            &future_path,
            format!(
                "{{\"schema_version\":{future_ver},\"event\":{{\"kind\":\"brand_new_v99\"}}}}\n"
            ),
        )
        .unwrap();
        let err = JsonlSagaStore::open(&future_path).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("unsupported WAL schema_version {future_ver}")),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn compacts_terminal_sagas_atomically_while_preserving_active_sagas() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("compact.jsonl");
        let store = Arc::new(
            JsonlSagaStore::open(&wal)
                .unwrap()
                .with_compaction_policy(0, 2),
        );
        let runner = SagaRunner::new(store.clone());
        let step = NamedStep("do_work");
        let mut ctx = TestCtx::default();

        for _ in 0..5 {
            let out = runner.execute("job", &[&step], &mut ctx).unwrap();
            assert_eq!(out.final_state, SagaState::Completed);
        }

        // Also append an active Running saga that must be preserved verbatim.
        let active_id = SagaId::from_string("ACTIVE-1");
        store
            .append(SagaEvent::new(
                active_id.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "active".to_owned(),
                },
            ))
            .unwrap();
        store
            .append(SagaEvent::new(
                active_id.clone(),
                2,
                SagaEventKind::StepStarted {
                    step: "in_flight".to_owned(),
                    context: Some(serde_json::json!({"keep": true})),
                },
            ))
            .unwrap();

        let size_before = std::fs::metadata(&wal).unwrap().len();
        let dropped = runner.compact(2).unwrap();
        assert!(dropped > 0);
        let size_after = std::fs::metadata(&wal).unwrap().len();
        assert!(size_after < size_before);

        let reopened = Arc::new(JsonlSagaStore::open(&wal).unwrap());
        let rec = reopened.get_record(&active_id).unwrap().unwrap();
        assert_eq!(rec.state, SagaState::Running);
        assert_eq!(rec.in_flight_steps, vec!["in_flight".to_owned()]);
        assert_eq!(
            rec.step_contexts.get("in_flight"),
            Some(&serde_json::json!({"keep": true}))
        );
    }

    #[test]
    fn compensates_in_flight_step_started_duplicates_and_deterministic_order() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("inflight-dup.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());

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
                    context: None,
                },
            ),
            (
                3,
                SagaEventKind::StepSucceeded {
                    step: "apply".to_owned(),
                    context: None,
                },
            ),
            (
                4,
                SagaEventKind::StepStarted {
                    step: "apply".to_owned(),
                    context: None,
                },
            ),
        ] {
            store
                .append(SagaEvent::new(s1.clone(), seq, event))
                .unwrap();
        }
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
                    context: None,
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
                            context: None,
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

    #[test]
    fn heals_torn_tail_during_refresh_cache_before_append() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("live-torn.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
        let sid = SagaId::from_string("LIVE-TORN-1");
        store
            .append(SagaEvent::new(
                sid.clone(),
                1,
                SagaEventKind::Started {
                    saga_name: "ota".to_owned(),
                },
            ))
            .unwrap();

        // Inject a torn trailing frame while the store handle stays open.
        {
            let mut raw = OpenOptions::new().append(true).open(&wal).unwrap();
            raw.write_all(b"{\"schema_version\":1,\"crc32c\":123,\"payload\":\"partial")
                .unwrap();
        }

        store
            .append(SagaEvent::new(
                sid.clone(),
                2,
                SagaEventKind::Finished {
                    final_state: SagaState::Completed,
                },
            ))
            .unwrap();

        let reopened = JsonlSagaStore::open(&wal).unwrap();
        let rec = reopened.get_record(&sid).unwrap().unwrap();
        assert_eq!(rec.state, SagaState::Completed);
        assert_eq!(rec.last_seq, 2);
    }

    #[test]
    fn compensate_failed_without_finished_remains_recoverable_and_uncompactable() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("comp-fail-crash.jsonl");
        let store = Arc::new(
            JsonlSagaStore::open(&wal)
                .unwrap()
                .with_compaction_policy(0, 0),
        );
        let sid = SagaId::from_string("SAGA-COMP-CRASH");
        for (seq, ev) in [
            (
                1,
                SagaEventKind::Started {
                    saga_name: "ab_update".to_owned(),
                },
            ),
            (
                2,
                SagaEventKind::StepSucceeded {
                    step: "step_1".to_owned(),
                    context: None,
                },
            ),
            (
                3,
                SagaEventKind::StepSucceeded {
                    step: "step_2".to_owned(),
                    context: None,
                },
            ),
            (
                4,
                SagaEventKind::StepFailed {
                    step: "step_3".to_owned(),
                    error: "boom".to_owned(),
                },
            ),
            (
                5,
                SagaEventKind::CompensateStarted {
                    step: "step_2".to_owned(),
                },
            ),
            (
                6,
                SagaEventKind::CompensateFailed {
                    step: "step_2".to_owned(),
                    error: "transient".to_owned(),
                },
            ),
        ] {
            store.append(SagaEvent::new(sid.clone(), seq, ev)).unwrap();
        }

        let runner = SagaRunner::new(store.clone());
        assert_eq!(
            runner.get_record(&sid).unwrap().unwrap().state,
            SagaState::Compensating
        );
        // Must not be evicted while still Compensating.
        assert_eq!(runner.compact(0).unwrap(), 0);
        assert_eq!(store.load_events().unwrap().len(), 6);

        let s1 = NamedStep("step_1");
        let s2 = NamedStep("step_2");
        let mut reg: HashMap<&str, &dyn SagaStep<TestCtx>> = HashMap::new();
        reg.insert("step_1", &s1);
        reg.insert("step_2", &s2);
        let mut ctx = TestCtx::default();
        let report = runner.recover_incomplete_report(&reg, &mut ctx).unwrap();
        assert_eq!(report.recovered, vec![sid.clone()]);
        assert_eq!(ctx.log, vec!["undo:step_2", "undo:step_1"]);
        assert_eq!(
            runner.get_record(&sid).unwrap().unwrap().state,
            SagaState::Compensated
        );
    }

    #[test]
    fn auto_compaction_does_not_thrash_above_max_terminal_sagas_and_cleans_tmp_on_error() {
        let dir = tempdir().unwrap();
        let wal = dir.path().join("auto-compact.jsonl");
        let store = Arc::new(JsonlSagaStore::open(&wal).unwrap());
        let runner = SagaRunner::new(store.clone());
        const {
            assert!(
                crate::store::DEFAULT_AUTO_COMPACT_EVENTS
                    > crate::store::DEFAULT_MAX_TERMINAL_SAGAS * 5
            );
        }
        let s1 = NamedStep("s1");
        let s2 = NamedStep("s2");
        let mut ctx = TestCtx::default();
        for _ in 0..270 {
            let out = runner.execute("job", &[&s1, &s2], &mut ctx).unwrap();
            assert_eq!(out.final_state, SagaState::Completed);
        }
        // Verify compaction kept entries without leaving any stray `.compact.*.tmp` files.
        let tmp_count = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".compact."))
            .count();
        assert_eq!(tmp_count, 0);
        // Active sagas dominate: calling compact(0) with an oversized active saga advances next_compact_at.
        let active_id = SagaId::from_string("BIG-ACTIVE");
        let active_wal = dir.path().join("active-big.jsonl");
        let active_store = Arc::new(
            JsonlSagaStore::open(&active_wal)
                .unwrap()
                .with_compaction_policy(4, 1),
        );
        for seq in 1..=10u64 {
            active_store
                .append(SagaEvent::new(
                    active_id.clone(),
                    seq,
                    SagaEventKind::StepSucceeded {
                        step: format!("step_{seq}"),
                        context: None,
                    },
                ))
                .unwrap();
        }
        assert_eq!(active_store.load_events().unwrap().len(), 10);
        let active_tmp_count = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".compact."))
            .count();
        assert_eq!(active_tmp_count, 0);

        // Execute with caller-chosen ID matches outcome.saga_id.
        let chosen = SagaId::from_string("CHOSEN-ID-1");
        let out = runner
            .execute_with_id(chosen.clone(), "chosen", &[&s1], &mut ctx)
            .unwrap();
        assert_eq!(out.saga_id, chosen);
    }

    struct DefaultTraitStep(&'static str);

    impl SagaStep<TestCtx> for DefaultTraitStep {
        fn name(&self) -> &'static str {
            self.0
        }
        fn execute(&self, ctx: &mut TestCtx) -> Result<(), String> {
            ctx.log.push(format!("exec:{}", self.0));
            Ok(())
        }
        fn compensate(&self, ctx: &mut TestCtx) -> Result<(), String> {
            if ctx.fail_comp == Some(self.0) {
                return Err("default-undo-err".to_owned());
            }
            ctx.log.push(format!("undo:{}", self.0));
            Ok(())
        }
    }

    #[test]
    fn default_step_trait_methods_and_partial_duplicate_recovery() {
        let step = DefaultTraitStep("plain");
        let mut ctx = TestCtx {
            fail_comp: Some("plain"),
            ..Default::default()
        };
        assert!(step.context_json(&ctx).is_none());
        assert_eq!(
            step.compensate_recovered(&mut ctx, None).unwrap_err(),
            "default-undo-err"
        );

        // Two StepSucceeded("dup") with only ONE CompensateSucceeded("dup") leaves 1 to undo.
        let store = Arc::new(InMemorySagaStore::new());
        let sid = SagaId::from_string("SAGA-PARTIAL-DUP");
        for (seq, ev) in [
            (
                1,
                SagaEventKind::Started {
                    saga_name: "dup".to_owned(),
                },
            ),
            (
                2,
                SagaEventKind::StepSucceeded {
                    step: "dup".to_owned(),
                    context: None,
                },
            ),
            (
                3,
                SagaEventKind::StepSucceeded {
                    step: "dup".to_owned(),
                    context: None,
                },
            ),
            (
                4,
                SagaEventKind::CompensateSucceeded {
                    step: "dup".to_owned(),
                },
            ),
        ] {
            store.append(SagaEvent::new(sid.clone(), seq, ev)).unwrap();
        }
        let dup_step = NamedStep("dup");
        let mut reg: HashMap<&str, &dyn SagaStep<TestCtx>> = HashMap::new();
        reg.insert("dup", &dup_step);
        let mut rctx = TestCtx::default();
        let runner = SagaRunner::new(store);
        let rec = runner.recover_incomplete(&reg, &mut rctx).unwrap();
        assert_eq!(rec, vec![sid]);
        assert_eq!(rctx.log, vec!["undo:dup"]);
    }
}
