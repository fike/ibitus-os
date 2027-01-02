// SPDX-License-Identifier: Apache-2.0
//! Crash-recovery replay for incomplete `tecus` slot, snapshot, and `sysext` sagas.

use super::*;

/// Journaled ESP UKI backup metadata used to compensate/recover `rollback_esp_uki`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackEspRecoveryRecord {
    /// Original ESP filenames backed up and removed during rollback.
    pub removed_backups: Vec<crate::ota::EspUkiBackupFile>,
    /// Prior backup filenames restored into `esp_linux_dir` during rollback.
    pub restored_names: Vec<String>,
}

impl PisasuState {
    /// Replays and compensates any incomplete `tecus` slot-mutation sagas persisted before a crash.
    pub fn recover_incomplete_sagas(&self) -> Result<RecoveryReport, SagaError> {
        crate::ota::sweep_orphan_ota_temps(&self.state_dir.join("pisasu/ota-staging"));
        struct SlotRecoveryStep {
            name: &'static str,
            state_dir: PathBuf,
            slots_path: PathBuf,
            slots: Arc<Mutex<SlotState>>,
        }
        impl SagaStep<()> for SlotRecoveryStep {
            fn name(&self) -> &'static str {
                self.name
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(val) = persisted_context else {
                    return Ok(());
                };
                let prev: SlotState = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted slot snapshot: {e}"))?;
                validate_slot_state(&prev).map_err(|e| e.to_string())?;
                let mut guard = self.slots.lock().map_err(|e| e.to_string())?;
                atomic_write_json(&self.slots_path, &prev).map_err(|e| e.to_string())?;
                *guard = prev.clone();
                drop(guard);
                if self.name == "write_staged_slot_metadata" && prev.staged_slot == 0 {
                    let opposite = if prev.active_slot == SlotId::B as i32 {
                        SlotId::A as i32
                    } else {
                        SlotId::B as i32
                    };
                    if let Ok(staged_uki) = crate::ota::staged_uki_path(
                        &self.state_dir.join("pisasu/ota-staging"),
                        opposite,
                    ) {
                        let _ = remove_regular_file_and_fsync_parent(&staged_uki);
                    }
                }
                Ok(())
            }
        }

        struct PowerRequestRecoveryStep {
            expected_path: Option<PathBuf>,
        }
        impl SagaStep<()> for PowerRequestRecoveryStep {
            fn name(&self) -> &'static str {
                "write_power_request"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(expected) = &self.expected_path else {
                    return Ok(());
                };
                if persisted_context
                    .and_then(|v| v.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|p| Path::new(p) == expected.as_path())
                    && expected.exists()
                {
                    let _ = fs::remove_file(expected);
                }
                Ok(())
            }
        }

        let path = self.slots_path();
        let s_stage = SlotRecoveryStep {
            name: "write_staged_slot_metadata",
            state_dir: self.state_dir.clone(),
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_commit = SlotRecoveryStep {
            name: "switch_active_slot_next_boot",
            state_dir: self.state_dir.clone(),
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_rollback = SlotRecoveryStep {
            name: "rollback_active_slot",
            state_dir: self.state_dir.clone(),
            slots_path: path.clone(),
            slots: Arc::clone(&self.slots),
        };
        let s_confirm = SlotRecoveryStep {
            name: "mark_slot_boot_confirmed",
            state_dir: self.state_dir.clone(),
            slots_path: path,
            slots: Arc::clone(&self.slots),
        };
        let s_power = PowerRequestRecoveryStep {
            expected_path: self.power_request_path.clone(),
        };

        struct SnapshotRecoveryStep {
            snapshots_dir: PathBuf,
        }
        impl SagaStep<()> for SnapshotRecoveryStep {
            fn name(&self) -> &'static str {
                "stage_pre_upgrade_state_snapshot"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                if let Some(snap_id) = persisted_context
                    .and_then(|v| v.get("snapshot_id"))
                    .and_then(serde_json::Value::as_str)
                    && validate_snapshot_id(snap_id).is_ok()
                {
                    let p = self.snapshots_dir.join(format!("{snap_id}.json"));
                    if p.exists() {
                        let _ = fs::remove_file(&p);
                    }
                }
                Ok(())
            }
        }
        let s_snapshot = SnapshotRecoveryStep {
            snapshots_dir: self.snapshots_dir(),
        };

        struct SysextRecoveryStep<'a> {
            name: &'static str,
            state: &'a PisasuState,
        }
        impl SagaStep<()> for SysextRecoveryStep<'_> {
            fn name(&self) -> &'static str {
                self.name
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                if let Some(sysext_name) = persisted_context
                    .and_then(|v| v.get("name"))
                    .and_then(serde_json::Value::as_str)
                {
                    self.state
                        .cleanup_sysext_for_recovery(sysext_name)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
        let s_sysext_mount = SysextRecoveryStep {
            name: "mount_verified_sysext",
            state: self,
        };
        let s_sysext_unmount = SysextRecoveryStep {
            name: "unmount_sysext",
            state: self,
        };

        struct InstallEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for InstallEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "install_esp_uki"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(val) = persisted_context else {
                    return Ok(());
                };
                let rec: crate::ota::EspInstallRecord = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted EspInstallRecord: {e}"))?;
                crate::ota::restore_esp_uki_from_record(&self.esp_linux_dir, &rec)
                    .map_err(|e| e.to_string())
            }
        }
        let s_install_uki = InstallEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        struct RollbackEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for RollbackEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "rollback_esp_uki"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(val) = persisted_context else {
                    return Ok(());
                };
                let rec: RollbackEspRecoveryRecord = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid persisted RollbackEspRecoveryRecord: {e}"))?;
                for name in &rec.restored_names {
                    if name.contains('/') || name.contains("..") {
                        return Err(format!("invalid restored UKI name '{name}'"));
                    }
                    let p = self.esp_linux_dir.join(name);
                    if p.is_file() {
                        let _ = fs::remove_file(&p);
                    }
                }
                crate::ota::restore_esp_uki_backups(&self.esp_linux_dir, &rec.removed_backups)
                    .map_err(|e| e.to_string())
            }
        }
        let s_rollback_uki = RollbackEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        struct ConfirmEspUkiRecoveryStep {
            esp_linux_dir: PathBuf,
        }
        impl SagaStep<()> for ConfirmEspUkiRecoveryStep {
            fn name(&self) -> &'static str {
                "confirm_esp_uki_healthy"
            }
            fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
                Ok(())
            }
            fn compensate_recovered(
                &self,
                _ctx: &mut (),
                persisted_context: Option<&serde_json::Value>,
            ) -> Result<(), String> {
                let Some(val) = persisted_context else {
                    return Ok(());
                };
                let transition: crate::ota::ConfirmedUkiTransition =
                    serde_json::from_value(val.clone())
                        .map_err(|e| format!("invalid persisted ConfirmedUkiTransition: {e}"))?;
                crate::ota::revert_confirmed_slot_uki(&self.esp_linux_dir, &transition)
                    .map_err(|e| e.to_string())
            }
        }
        let s_confirm_uki = ConfirmEspUkiRecoveryStep {
            esp_linux_dir: self.ota_config.slot_targets.esp_linux_dir.clone(),
        };

        let mut registry: HashMap<&str, &dyn SagaStep<()>> = HashMap::new();
        registry.insert(s_stage.name(), &s_stage);
        registry.insert(s_commit.name(), &s_commit);
        registry.insert(s_rollback.name(), &s_rollback);
        registry.insert(s_confirm.name(), &s_confirm);
        registry.insert(s_power.name(), &s_power);
        registry.insert(s_snapshot.name(), &s_snapshot);
        registry.insert(s_sysext_mount.name(), &s_sysext_mount);
        registry.insert(s_sysext_unmount.name(), &s_sysext_unmount);
        registry.insert(s_install_uki.name(), &s_install_uki);
        registry.insert(s_rollback_uki.name(), &s_rollback_uki);
        registry.insert(s_confirm_uki.name(), &s_confirm_uki);

        let mut ctx = ();
        self.saga_runner
            .recover_incomplete_report(&registry, &mut ctx)
    }

    /// Best-effort teardown used by `tecus` crash recovery for `mount_verified_sysext` and
    /// `unmount_sysext`: unmounts any active loop/dm-verity/mountpoint, removes leftover sealed
    /// staging artifacts for `name`, and marks `sysexts.json` unmounted.
    pub fn cleanup_sysext_for_recovery(&self, name: &str) -> Result<(), StateError> {
        validate_identifier(name)?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let canonical_mount = crate::sysext::sysext_mount_path(&self.state_dir, name);
        let _ = self.sysext_mounter.unmount(name, &canonical_mount);

        let staged_dir = self.state_dir.join("pisasu/sysexts-verified");
        if let Ok(entries) = fs::read_dir(&staged_dir) {
            let prefix = format!("{name}.");
            for entry in entries.flatten() {
                let fname = entry.file_name();
                if fname.to_string_lossy().starts_with(&prefix) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        if reg_path.exists() {
            let mut list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if let Some(entry) = list.iter_mut().find(|e| e.name == name) {
                if !entry.staged_verity_path.is_empty() {
                    let _ = fs::remove_file(&entry.staged_verity_path);
                    entry.staged_verity_path.clear();
                }
                if !entry.staged_image_path.is_empty() {
                    let fallback_verity = format!("{}.verity", entry.staged_image_path);
                    let _ = fs::remove_file(&fallback_verity);
                    let _ = fs::remove_file(&entry.staged_image_path);
                    entry.staged_image_path.clear();
                }
                entry.mounted = false;
                atomic_write_json(&reg_path, &list)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn recovers_all_registered_saga_steps_and_handles_invalid_contexts() {
        use tecus::SagaStore as _;

        let dir = tempdir().unwrap();
        let wal = dir.path().join("tecus/pisasud.jsonl");
        let store = Arc::new(tecus::JsonlSagaStore::open(&wal).unwrap());
        let mut ota_cfg = crate::ota::OtaConfig::default();
        ota_cfg.slot_targets.esp_linux_dir = dir.path().join("esp");
        let state = PisasuState::open(
            dir.path(),
            SagaRunner::new(store.clone()),
            "0.2.0",
            &"a".repeat(64),
        )
        .unwrap()
        .with_ota_config(ota_cfg);

        // Write sysext registry entry with staged image + verity files and clean it up.
        let staged_dir = dir.path().join("pisasu/sysexts-verified");
        fs::create_dir_all(&staged_dir).unwrap();
        let staged_img = staged_dir.join("ext1.123.erofs");
        let staged_ver = staged_dir.join("ext1.123.erofs.verity");
        let extra_leftover = staged_dir.join("ext1.999.erofs");
        fs::write(&staged_img, b"img").unwrap();
        fs::write(&staged_ver, b"ver").unwrap();
        fs::write(&extra_leftover, b"left").unwrap();
        let reg_path = dir.path().join("pisasu/sysexts.json");
        let list = vec![crate::sysext::SysextEntry {
            name: "ext1".to_owned(),
            version: "1".to_owned(),
            verity_root_hash: "a".repeat(64),
            image_path: "/tmp/ext1.erofs".to_owned(),
            staged_image_path: staged_img.display().to_string(),
            staged_verity_path: staged_ver.display().to_string(),
            mount_path: crate::sysext::sysext_mount_path(dir.path(), "ext1")
                .display()
                .to_string(),
            verified: true,
            mounted: true,
        }];
        atomic_write_json(&reg_path, &list).unwrap();
        state.cleanup_sysext_for_recovery("ext1").unwrap();
        assert!(!staged_img.exists());
        assert!(!staged_ver.exists());
        assert!(!extra_leftover.exists());
        let after: Vec<crate::sysext::SysextEntry> = read_bounded_json(&reg_path).unwrap();
        assert!(!after[0].mounted);
        assert!(after[0].staged_image_path.is_empty());
        assert!(after[0].staged_verity_path.is_empty());

        // Exercise recovery replay for rollback_esp_uki (valid + traversal rejection),
        // confirm_esp_uki_healthy (valid + malformed), install_esp_uki (valid + None),
        // write_power_request, and slot recovery steps.
        let esp_dir = state.ota_config.slot_targets.esp_linux_dir.clone();
        fs::create_dir_all(&esp_dir).unwrap();
        fs::write(esp_dir.join("ibitus-a.efi"), b"uki-a").unwrap();

        let append_step = |id: &str, name: &str, ctx: Option<serde_json::Value>| {
            let sid = tecus::SagaId::from_string(id);
            store
                .append(tecus::SagaEvent::new(
                    sid.clone(),
                    1,
                    tecus::SagaEventKind::Started {
                        saga_name: "rec".to_owned(),
                    },
                ))
                .unwrap();
            store
                .append(tecus::SagaEvent::new(
                    sid,
                    2,
                    tecus::SagaEventKind::StepSucceeded {
                        step: name.to_owned(),
                        context: ctx,
                    },
                ))
                .unwrap();
        };
        append_step("R-INSTALL-NONE", "install_esp_uki", None);
        append_step(
            "R-INSTALL-BAD",
            "install_esp_uki",
            Some(serde_json::json!({"bad": 1})),
        );
        append_step(
            "R-ROLLBACK-TRAV",
            "rollback_esp_uki",
            Some(serde_json::json!({
                "removed_backups": [],
                "restored_names": ["../escape.efi"]
            })),
        );
        append_step("R-ROLLBACK-NONE", "rollback_esp_uki", None);
        append_step("R-CONFIRM-NONE", "confirm_esp_uki_healthy", None);
        append_step(
            "R-CONFIRM-BAD",
            "confirm_esp_uki_healthy",
            Some(serde_json::json!({"bad": 1})),
        );
        append_step("R-SLOT-NONE", "rollback_active_slot", None);
        append_step(
            "R-SLOT-BAD",
            "mark_slot_boot_confirmed",
            Some(serde_json::json!("bad")),
        );
        append_step("R-PWR-NONE", "write_power_request", None);
        append_step(
            "R-SYSEXT-UNMNT",
            "unmount_sysext",
            Some(serde_json::json!({"name": "ext1"})),
        );

        let report = state.recover_incomplete_sagas().unwrap();
        assert!(
            report.recovered.len() >= 4,
            "recovered={:?}",
            report.recovered
        );
        assert!(report.failed.len() >= 3, "failed={:?}", report.failed);
    }
}
