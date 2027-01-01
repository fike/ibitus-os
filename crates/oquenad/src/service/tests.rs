// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `oquenad` telemetry probes, `NodeService`, and `PisasuService`.

use std::os::unix::fs::symlink;

use tempfile::tempdir;

use super::pisasu_service::MarkBootConfirmedStep;
use super::*;

#[test]
fn parses_proc_mounts_for_ro_erofs_dm_verity_root() {
    let valid = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
/dev/dm-0 / erofs ro,relatime,user_xattr,acl 0 0\n\
tmpfs /run tmpfs rw,nosuid,nodev,mode=0755 0 0\n";
    assert!(parse_proc_mounts_dm_verity(valid));

    // Each failure case flips exactly one required condition.
    assert!(!parse_proc_mounts_dm_verity(
        "/dev/vda2 / erofs ro,relatime 0 0\n"
    ));
    assert!(!parse_proc_mounts_dm_verity(
        "/dev/dm-0 /mnt erofs ro,relatime 0 0\n"
    ));
    assert!(!parse_proc_mounts_dm_verity(
        "/dev/dm-0 / ext4 ro,relatime 0 0\n"
    ));
    assert!(!parse_proc_mounts_dm_verity(
        "/dev/dm-0 / erofs rw,relatime 0 0\n"
    ));
    assert!(!parse_proc_mounts_dm_verity("incomplete-line\n"));
}

#[test]
fn parses_proc_status_vm_rss_bytes() {
    let valid = "Name:\tipisd\nVmPeak:\t   4096 kB\nVmRSS:\t   1536 kB\nThreads:\t1\n";
    assert_eq!(parse_proc_status_vm_rss_bytes(valid), Some(1536 * 1024));
    assert_eq!(
        parse_proc_status_vm_rss_bytes("Name:\tipisd\nThreads:\t1\n"),
        None
    );
    assert_eq!(
        parse_proc_status_vm_rss_bytes("VmRSS:\tnotanumber kB\n"),
        None
    );
    assert_eq!(parse_proc_status_vm_rss_bytes("VmRSS:\t1024 MB\n"), None);
    assert_eq!(
        parse_proc_status_vm_rss_bytes("VmRSS:\t18446744073709551615 kB\n"),
        None
    );
}

#[test]
fn probes_synthetic_sysroot_and_live_host_safely() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
    fs::write(root.join("proc/sys/kernel/osrelease"), "6.12.121-ibitus\n").unwrap();
    fs::write(
        root.join("proc/mounts"),
        "/dev/dm-0 / erofs ro,relatime 0 0\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("proc/1")).unwrap();
    fs::write(
        root.join("proc/1/status"),
        "Name:\tipisd\nVmRSS:\t2048 kB\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("dev")).unwrap();
    fs::write(root.join("dev/tpmrm0"), "").unwrap();
    fs::create_dir_all(root.join("sys/firmware/efi/efivars")).unwrap();
    fs::write(
        root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        [0x06, 0x00, 0x00, 0x00, 0x01],
    )
    .unwrap();

    fs::create_dir_all(root.join("sys/block/dm-0/dm")).unwrap();
    fs::write(root.join("sys/block/dm-0/ro"), "1\n").unwrap();
    fs::write(root.join("sys/block/dm-0/dm/uuid"), "CRYPT-VERITY-boot\n").unwrap();
    let probed = RuntimeTelemetry::probe_from_sysroot(root);
    assert_eq!(probed.kernel_release, "6.12.121-ibitus");
    assert!(probed.tpm_ready);
    assert!(probed.secure_boot_enabled);
    assert!(probed.dm_verity_enforced);
    assert_eq!(probed.ipisd_rss_bytes, 2048 * 1024);

    // Symlink or directory at dev/tpmrm0 must be rejected.
    fs::remove_file(root.join("dev/tpmrm0")).unwrap();
    fs::create_dir_all(root.join("dev/tpmrm0")).unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).tpm_ready);
    fs::remove_dir(root.join("dev/tpmrm0")).unwrap();
    symlink(root.join("proc/1/status"), root.join("dev/tpmrm0")).unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).tpm_ready);

    // Fallback to cgroup memory.current when /proc/1/status lacks VmRSS, and SecureBoot=0.
    fs::write(root.join("proc/1/status"), "Name:\tipisd\n").unwrap();
    fs::create_dir_all(root.join("sys/fs/cgroup/init.scope")).unwrap();
    fs::write(
        root.join("sys/fs/cgroup/init.scope/memory.current"),
        "3145728\n",
    )
    .unwrap();
    fs::write(
        root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        [0x06, 0x00, 0x00, 0x00, 0x00],
    )
    .unwrap();
    let fallback = RuntimeTelemetry::probe_from_sysroot(root);
    assert_eq!(fallback.ipisd_rss_bytes, 3_145_728);
    assert!(!fallback.secure_boot_enabled);

    // Default NodeState::new must fail closed to TelemetryMode::Live.
    let store = Arc::new(tecus::InMemorySagaStore::new());
    let state = NodeState::new("live-node", "ibitus.internal", SagaRunner::new(store))
        .expect("builds default live NodeState");
    assert_eq!(state.telemetry_mode, TelemetryMode::Live);
}

#[test]
fn parses_mountinfo_and_sysfs_dm_verity_for_initramfs_free_root_boot() {
    let valid = "26 1 254:0 / / ro,relatime shared:1 - erofs /dev/root ro\n";
    assert_eq!(
        parse_mountinfo_root_erofs_dev(valid),
        Some("254:0".to_owned())
    );

    // Single-condition negative checks.
    assert_eq!(
        parse_mountinfo_root_erofs_dev("26 1 254:0 / /boot ro,relatime - erofs /dev/vda1 ro\n"),
        None
    );
    assert_eq!(
        parse_mountinfo_root_erofs_dev("26 1 254:0 / / rw,relatime - erofs /dev/root rw\n"),
        None
    );
    assert_eq!(
        parse_mountinfo_root_erofs_dev("26 1 254:0 / / ro,relatime - ext4 /dev/root ro\n"),
        None
    );
    assert_eq!(
        parse_mountinfo_root_erofs_dev("26 1 254:0 / / ro,relatime erofs /dev/root ro\n"),
        None
    );
    assert_eq!(
        parse_mountinfo_root_erofs_dev("26 1 - erofs /dev/root ro\n"),
        None
    );

    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("proc/self")).unwrap();
    fs::write(
        root.join("proc/mounts"),
        "/dev/root / erofs ro,relatime 0 0\n",
    )
    .unwrap();
    fs::write(root.join("proc/self/mountinfo"), valid).unwrap();

    // Non-dm block device must not satisfy dm-verity check.
    fs::create_dir_all(root.join("sys/block/loop0/dm")).unwrap();
    fs::write(root.join("sys/block/loop0/dev"), "254:0\n").unwrap();
    fs::write(root.join("sys/block/loop0/ro"), "1\n").unwrap();
    fs::write(root.join("sys/block/loop0/dm/name"), "verity-root\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

    // Matching dm-0 with ro=1 and exact verity-root (empty dm/uuid from dm-mod.create) succeeds.
    let dm0 = root.join("sys/block/dm-0");
    fs::create_dir_all(dm0.join("dm")).unwrap();
    fs::write(dm0.join("dev"), "254:0\n").unwrap();
    fs::write(dm0.join("ro"), "1\n").unwrap();
    fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
    assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

    // Arbitrary dm/name containing "verity" must be rejected.
    fs::write(dm0.join("dm/name"), "fake-verity-disk\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

    // Recognized dm/uuid prefixes satisfy verification even with a custom dm/name.
    fs::write(dm0.join("dm/uuid"), "CRYPT-VERITY-1234\n").unwrap();
    assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    fs::write(dm0.join("dm/uuid"), "VERITY-5678\n").unwrap();
    assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

    // Restore exact verity-root and test remaining negative properties.
    fs::write(dm0.join("dm/uuid"), "").unwrap();
    fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
    fs::write(dm0.join("ro"), "0\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    fs::write(dm0.join("ro"), "1\n").unwrap();

    fs::write(dm0.join("dev"), "254:1\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    fs::write(dm0.join("dev"), "254:0\n").unwrap();

    fs::write(dm0.join("dm/name"), "crypt-root\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
}

#[test]
fn exercises_saga_steps_and_system_cotes_pids() {
    let intent = LifecycleIntentStep {
        name: "record_reboot_intent",
    };
    assert_eq!(intent.name(), "record_reboot_intent");
    intent.execute(&mut ()).unwrap();
    intent.compensate(&mut ()).unwrap();

    let store = Arc::new(tecus::InMemorySagaStore::new());
    let state = Arc::new(
        NodeState::new_synthetic("node-1", "ibitus.internal", SagaRunner::new(store)).unwrap(),
    );
    let mark_step = MarkBootConfirmedStep {
        state: Arc::clone(&state),
        previous: false,
    };
    assert_eq!(mark_step.name(), "mark_slot_boot_confirmed");
    mark_step.execute(&mut ()).unwrap();
    assert!(state.boot_confirmed.load(Ordering::SeqCst));
    mark_step.compensate(&mut ()).unwrap();
    assert!(!state.boot_confirmed.load(Ordering::SeqCst));
    let oq = state
        .system_cotes
        .iter()
        .find(|c| c.name == "oquenad")
        .unwrap();
    let ar = state
        .system_cotes
        .iter()
        .find(|c| c.name == "arond")
        .unwrap();
    assert_eq!(oq.pid, std::process::id());
    assert_eq!(ar.pid, 0);

    let dir = tempdir().unwrap();
    let cg = dir.path().join("sys/fs/cgroup/system/arond");
    fs::create_dir_all(&cg).unwrap();
    fs::write(cg.join("cgroup.procs"), "0\n4321\n").unwrap();
    fs::write(cg.join("memory.current"), "65536\n").unwrap();
    let cotes = probe_system_cotes_from_sysroot(dir.path());
    let probed_arond = cotes.iter().find(|c| c.name == "arond").unwrap();
    assert!(probed_arond.running);
    assert_eq!(probed_arond.pid, 4321);
    assert_eq!(probed_arond.memory_current_bytes, 65536);

    let ntp_cg = dir.path().join("sys/fs/cgroup/system/ntp-daemon");
    fs::create_dir_all(&ntp_cg).unwrap();
    fs::write(ntp_cg.join("cgroup.procs"), "5678\n").unwrap();
    fs::write(ntp_cg.join("memory.current"), "32768\n").unwrap();
    let cotes_with_ntp = probe_system_cotes_from_sysroot(dir.path());
    let probed_ntp = cotes_with_ntp
        .iter()
        .find(|c| c.name == "ntp-daemon")
        .unwrap();
    assert!(probed_ntp.running);
    assert_eq!(probed_ntp.pid, 5678);
    assert_eq!(probed_ntp.memory_current_bytes, 32768);

    let probed_oq = cotes.iter().find(|c| c.name == "oquenad").unwrap();
    assert!(probed_oq.running);
    assert_eq!(probed_oq.pid, std::process::id());

    let probed_pisasud = cotes.iter().find(|c| c.name == "pisasud").unwrap();
    assert!(!probed_pisasud.running);
    assert_eq!(probed_pisasud.pid, 0);
    assert_eq!(probed_pisasud.health.as_ref().unwrap().message, "stopped");
}

#[tokio::test]
async fn schedules_host_power_request_into_nested_parent_dir() {
    let dir = tempdir().unwrap();
    let power_path = dir.path().join("nested/power/power.request");
    let backends = BackendEndpoints {
        allow_host_reboot: true,
        power_request_path: power_path.clone(),
        ..BackendEndpoints::default()
    };
    schedule_host_power_request(&backends, "reboot");
    for _ in 0..40 {
        if power_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(fs::read_to_string(&power_path).unwrap(), "reboot\n");
}

#[tokio::test]
async fn delegated_reset_node_writes_reset_request_without_touching_local_state() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sentinel = state_dir.join("keep-until-pid1.txt");
    fs::write(&sentinel, b"still-here").unwrap();
    let reset_req_path = dir.path().join("power/reset.request");

    let store = Arc::new(tecus::JsonlSagaStore::open(dir.path().join("wal.jsonl")).unwrap());
    let state = Arc::new(
        NodeState::with_backends(
            "node-del",
            "ibitus.internal",
            SagaRunner::new(store),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                allow_host_reboot: true,
                power_request_path: dir.path().join("power/power.request"),
                reset_request_path: Some(reset_req_path.clone()),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_reset_config(ResetConfig {
            state_dir,
            luks_device: None,
            tpm_sealed_blob_path: dir.path().join("missing.sealed"),
            maintenance_marker_path: dir.path().join("maint.mode"),
            tpm_device: None,
        }),
    );
    let svc = OquenadNodeService::new(state);
    let mut req = Request::new(ResetNodeRequest {
        confirmation_token: "RESET:node-del".to_owned(),
        wipe_state_partition: true,
        clear_tpm_seal: true,
        reboot_to_maintenance: true,
        reason: "delegated-test".to_owned(),
    });
    req.extensions_mut()
        .insert(crate::tls::PeerIdentity::from_spiffe_id(
            quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/operator/ops")
                .unwrap(),
        ));
    let resp = svc.reset_node(req).await.unwrap().into_inner();
    assert!(resp.accepted);
    for _ in 0..40 {
        if reset_req_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let body: serde_json::Value =
        serde_json::from_slice(&fs::read(&reset_req_path).unwrap()).unwrap();
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["saga_id"], resp.saga_id);
    assert_eq!(body["wipe_state_partition"], true);
    assert_eq!(body["clear_tpm_seal"], true);
    assert_eq!(body["reboot_to_maintenance"], true);
    assert!(
        sentinel.exists(),
        "oquenad must not wipe locally when delegated"
    );
}

#[test]
fn recovers_incomplete_boot_confirm_saga_on_startup() {
    use tecus::{SagaEvent, SagaEventKind, SagaId, SagaStore};

    let store = Arc::new(tecus::InMemorySagaStore::new());
    let state = NodeState::new(
        "node-rec",
        "ibitus.internal",
        SagaRunner::new(store.clone()),
    )
    .unwrap();
    state.boot_confirmed.store(true, Ordering::SeqCst);

    let saga_id = SagaId::from_string("OQUENAD-CRASH-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "confirm_boot_health".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "mark_slot_boot_confirmed".to_owned(),
                context: Some(serde_json::json!({ "previous": false })),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert!(!state.boot_confirmed.load(Ordering::SeqCst));
}

#[test]
fn probes_watchdog_freshness_and_day0_seed_status_safely() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("run/ibitus")).unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let wd_path = root.join("run/ibitus/watchdog-status.json");
    fs::write(
        &wd_path,
        serde_json::json!({
            "healthy": true,
            "last_pet_unix_ms": now_ms,
            "disarmed": false
        })
        .to_string(),
    )
    .unwrap();
    let probed = RuntimeTelemetry::probe_from_sysroot(root);
    assert!(probed.watchdog_healthy);
    assert_eq!(probed.watchdog_last_pet_unix_ms, now_ms);

    // Stale watchdog timestamp fails closed.
    fs::write(
        &wd_path,
        serde_json::json!({
            "healthy": true,
            "last_pet_unix_ms": now_ms.saturating_sub(MAX_WATCHDOG_STALENESS_MS + 1),
            "disarmed": false
        })
        .to_string(),
    )
    .unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).watchdog_healthy);

    // Day-0 seed status absent -> unspecified/false.
    let absent = read_day0_seed_status_from_sysroot(root);
    assert!(!absent.seed_present);
    assert!(!absent.signature_verified);

    let day0_path = root.join("run/ibitus/day0-seed-status.json");
    fs::write(
        &day0_path,
        serde_json::json!({
            "seed_present": true,
            "signature_verified": true,
            "source": "efi_companion",
            "signer_key_id": "root-2026",
            "trust_domain": "ibitus.internal",
            "verified_unix_ms": now_ms,
            "detail": "verified"
        })
        .to_string(),
    )
    .unwrap();
    let verified = read_day0_seed_status_from_sysroot(root);
    assert!(verified.seed_present);
    assert!(verified.signature_verified);
    assert_eq!(verified.source, Day0SeedSource::EfiCompanion as i32);
    assert_eq!(verified.signer_key_id, "root-2026");

    // Symlinked day-0 status file must be rejected (O_NOFOLLOW).
    fs::remove_file(&day0_path).unwrap();
    let target = root.join("real-day0.json");
    fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, &day0_path).unwrap();
    let sym = read_day0_seed_status_from_sysroot(root);
    assert!(!sym.seed_present);
}

#[tokio::test]
async fn reset_node_fails_closed_without_luks_device_and_writes_marker_before_wipe() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("pisasu")).unwrap();
    fs::write(state_dir.join("pisasu/luks-tpm2.token"), b"{}").unwrap();
    let marker = dir.path().join("run/maintenance.mode");
    let sealed = dir.path().join("state-luks.sealed");
    fs::write(&sealed, b"sealed").unwrap();

    let store = Arc::new(tecus::InMemorySagaStore::new());
    let mut node_state = NodeState::with_backends(
        "node-rst",
        "ibitus.internal",
        SagaRunner::new(store.clone()),
        TelemetryMode::Synthetic,
        BackendEndpoints {
            allow_host_reboot: true,
            power_request_path: dir.path().join("power.req"),
            ..BackendEndpoints::empty()
        },
    )
    .unwrap()
    .with_reset_config(ResetConfig {
        state_dir: state_dir.clone(),
        luks_device: None,
        tpm_sealed_blob_path: sealed.clone(),
        maintenance_marker_path: marker.clone(),
        tpm_device: None,
    });
    node_state.telemetry_sysroot = dir.path().to_path_buf();
    let svc = OquenadNodeService::new(Arc::new(node_state));

    let make_req = || {
        let mut req = Request::new(ResetNodeRequest {
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: true,
            confirmation_token: "RESET:node-rst".to_owned(),
            reason: "audit-test".to_owned(),
        });
        req.extensions_mut()
            .insert(crate::tls::PeerIdentity::from_spiffe_id(
                quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                    .unwrap(),
            ));
        req
    };

    // Fail closed when encrypted token exists and luks_device is None.
    let err = svc.reset_node(make_req()).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(sealed.exists());

    // Configured missing luks_device writes marker first, then fails closed cleanly.
    let missing_luks = dir.path().join("missing.luks");
    let node_state2 = NodeState::with_backends(
        "node-rst",
        "ibitus.internal",
        SagaRunner::new(store.clone()),
        TelemetryMode::Synthetic,
        BackendEndpoints {
            allow_host_reboot: true,
            power_request_path: dir.path().join("power2.req"),
            ..BackendEndpoints::empty()
        },
    )
    .unwrap()
    .with_reset_config(ResetConfig {
        state_dir,
        luks_device: Some(missing_luks),
        tpm_sealed_blob_path: sealed,
        maintenance_marker_path: marker.clone(),
        tpm_device: None,
    });
    let svc2 = OquenadNodeService::new(Arc::new(node_state2));
    let resp_err = svc2.reset_node(make_req()).await.unwrap_err();
    assert_eq!(resp_err.code(), tonic::Code::FailedPrecondition);
    // Destructive step already started (clear_tpm_seal ran), so marker stays present for recovery!
    assert!(marker.exists());
    // Verify write_maintenance_mode ran BEFORE clear_tpm_seal and crypto_erase_state.
    use tecus::SagaStore as _;
    let events = store.load_events().unwrap();
    let started_steps: Vec<&str> = events
        .iter()
        .filter_map(|e| match &e.event {
            tecus::SagaEventKind::StepStarted { step, .. } => Some(step.as_str()),
            _ => None,
        })
        .collect();
    let pos_maint = started_steps
        .iter()
        .position(|&s| s == "write_maintenance_mode");
    let pos_tpm = started_steps.iter().position(|&s| s == "clear_tpm_seal");
    let pos_wipe = started_steps
        .iter()
        .position(|&s| s == "crypto_erase_state");
    assert!(pos_maint.is_some() && pos_tpm.is_some() && pos_wipe.is_some());
    assert!(pos_maint < pos_tpm && pos_tpm < pos_wipe);
}

#[tokio::test]
async fn enforces_l1_verity_uuid_l4_saga_scoping_and_m8_pisasu_validation() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("proc")).unwrap();
    fs::write(
        root.join("proc/mounts"),
        "/dev/dm-0 / erofs ro,relatime 0 0\n",
    )
    .unwrap();
    let dm0 = root.join("sys/block/dm-0");
    fs::create_dir_all(dm0.join("dm")).unwrap();
    fs::write(dm0.join("ro"), "1\n").unwrap();
    // L1: non-verity dm/uuid (e.g. LUKS2) must report dm_verity_enforced = false.
    fs::write(dm0.join("dm/uuid"), "CRYPT-LUKS2-9999\n").unwrap();
    fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    // Empty dm/uuid with arbitrary name must fail; verity-root passes.
    fs::write(dm0.join("dm/uuid"), "").unwrap();
    fs::write(dm0.join("dm/name"), "other-dm\n").unwrap();
    assert!(!RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    fs::write(dm0.join("dm/name"), "verity-root\n").unwrap();
    assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);
    // VERITY- prefix passes even with different name.
    fs::write(dm0.join("dm/name"), "custom-ro\n").unwrap();
    fs::write(dm0.join("dm/uuid"), "VERITY-abcd\n").unwrap();
    assert!(RuntimeTelemetry::probe_from_sysroot(root).dm_verity_enforced);

    // L4: get_saga_status hides non-Pisasu sagas and redacts last_error for updater role.
    struct FailStep;
    impl SagaStep<()> for FailStep {
        fn name(&self) -> &'static str {
            "fail_step"
        }
        fn execute(&self, _ctx: &mut ()) -> Result<(), String> {
            Err("secret-internal-path:/var/lib/ibitus/key".to_owned())
        }
        fn compensate(&self, _ctx: &mut ()) -> Result<(), String> {
            Ok(())
        }
    }
    let store = Arc::new(tecus::InMemorySagaStore::new());
    let runner = SagaRunner::new(store);
    let non_pisasu = runner
        .execute("apply_node_config", &[&FailStep], &mut ())
        .unwrap();
    let pisasu_fail = runner
        .execute("stage_update", &[&FailStep], &mut ())
        .unwrap();
    let state = Arc::new(
        NodeState::with_backends(
            "node-l4",
            "ibitus.internal",
            runner,
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisasud: Some(dir.path().join("pisasud.sock")),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap(),
    );
    let svc = OquenadPisasuService::new(state);
    let mk_req = |role_path: &str, saga_id: String| {
        let mut r = Request::new(GetSagaStatusRequest { saga_id });
        r.extensions_mut()
            .insert(crate::PeerIdentity::from_spiffe_id(
                quatiara::spiffe::SpiffeId::parse(&format!("spiffe://ibitus.internal{role_path}"))
                    .unwrap(),
            ));
        r
    };

    assert_eq!(
        svc.get_saga_status(mk_req("/role/updater/ci", non_pisasu.saga_id.to_string(),))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
    let op_view = svc
        .get_saga_status(mk_req(
            "/role/operator/alice",
            non_pisasu.saga_id.to_string(),
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(op_view.last_error.contains("secret-internal-path"));
    let upd_pisasu = svc
        .get_saga_status(mk_req("/role/updater/ci", pisasu_fail.saga_id.to_string()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(upd_pisasu.last_error, "saga failed");

    // M8: stage_update and mount_sysext reject malformed inputs before touching pisasud.
    let mk_stage = |tuf_target: &str, hash: &str| {
        let mut r = Request::new(StageUpdateRequest {
            tuf_target: tuf_target.to_owned(),
            expected_verity_root_hash: hash.to_owned(),
            dry_run: true,
        });
        r.extensions_mut()
            .insert(crate::PeerIdentity::from_spiffe_id(
                quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/updater/ci")
                    .unwrap(),
            ));
        r
    };
    assert_eq!(
        svc.stage_update(mk_stage("bad target", ""))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        svc.stage_update(mk_stage("https://ok/m.json", "not-hex"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mk_mount = |name: &str, path: &str, hash: &str| {
        let mut r = Request::new(MountSysextRequest {
            name: name.to_owned(),
            image_path: path.to_owned(),
            expected_verity_root_hash: hash.to_owned(),
            signature: Vec::new(),
        });
        r.extensions_mut()
            .insert(crate::PeerIdentity::from_spiffe_id(
                quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/role/operator/alice")
                    .unwrap(),
            ));
        r
    };
    let good_hash = "a".repeat(64);
    assert_eq!(
        svc.mount_sysext(mk_mount("../bad", "/var/lib/ibitus/ext.erofs", &good_hash))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        svc.mount_sysext(mk_mount("good-ext", "relative/ext.erofs", &good_hash))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        svc.mount_sysext(mk_mount("good-ext", "/var/lib/ibitus/ext.erofs", "bad"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
}

#[test]
fn probe_system_cotes_reads_ocad_from_workloads_leaf_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let wl_ocad = dir.path().join("sys/fs/cgroup/workloads/ocad");
    std::fs::create_dir_all(&wl_ocad).unwrap();
    std::fs::write(wl_ocad.join("cgroup.procs"), "4242\n").unwrap();
    std::fs::write(wl_ocad.join("memory.current"), "123456\n").unwrap();

    let cotes = probe_system_cotes_from_sysroot(dir.path());
    let ocad = cotes.iter().find(|c| c.name == "ocad").unwrap();
    assert!(ocad.running);
    assert_eq!(ocad.pid, 4242);
    assert_eq!(ocad.memory_current_bytes, 123_456);
}

#[test]
fn write_power_request_atomic_creates_0600_file_and_refuses_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let req_path = dir.path().join("power/power.request");
    write_power_request_atomic(&req_path, "reboot").unwrap();
    assert_eq!(fs::read_to_string(&req_path).unwrap(), "reboot\n");
    assert_eq!(
        fs::metadata(&req_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let sym_path = dir.path().join("power/sym.request");
    let victim = dir.path().join("victim");
    fs::write(&victim, "keep").unwrap();
    symlink(&victim, &sym_path).unwrap();
    assert!(write_power_request_atomic(&sym_path, "poweroff").is_err());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
}

#[tokio::test]
async fn telemetry_caches_boot_immutable_efivars_while_probing_dynamic_fields_live() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let osrelease = root.join("proc/sys/kernel/osrelease");
    let efivar =
        root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let wd_path = root.join("run/ibitus/watchdog-status.json");
    fs::create_dir_all(osrelease.parent().unwrap()).unwrap();
    fs::create_dir_all(efivar.parent().unwrap()).unwrap();
    fs::create_dir_all(wd_path.parent().unwrap()).unwrap();

    fs::write(&osrelease, "6.12.121\n").unwrap();
    fs::write(&efivar, [0u8, 0, 0, 0, 1]).unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    fs::write(
        &wd_path,
        serde_json::json!({
            "healthy": true,
            "last_pet_unix_ms": now_ms,
            "disarmed": false
        })
        .to_string(),
    )
    .unwrap();

    let state = NodeState::new_live(
        "node-cache-test",
        "ibitus.internal",
        SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
    )
    .unwrap()
    .with_sysroot(root);

    let (boot1, tpm1) = state.node_info_telemetry_async().await;
    assert!(boot1.secure_boot_enabled);
    assert_eq!(boot1.kernel_release, "6.12.121");
    assert!(!tpm1);

    let first = state.telemetry_async().await;
    assert!(first.secure_boot_enabled);
    assert!(first.watchdog_healthy);

    // Remove the efivar, add /dev/tpmrm0, and mark watchdog unhealthy.
    fs::remove_file(&efivar).unwrap();
    fs::create_dir_all(root.join("dev")).unwrap();
    fs::write(root.join("dev/tpmrm0"), b"").unwrap();
    fs::write(
        &wd_path,
        serde_json::json!({
            "healthy": false,
            "last_pet_unix_ms": now_ms,
            "disarmed": false
        })
        .to_string(),
    )
    .unwrap();

    // Immediately observes dynamic changes while boot-immutable efivar remains cached.
    let (boot2, tpm2) = state.node_info_telemetry_async().await;
    assert!(boot2.secure_boot_enabled);
    assert!(tpm2);

    let refreshed = state.telemetry_async().await;
    assert!(refreshed.secure_boot_enabled);
    assert!(refreshed.tpm_ready);
    assert!(!refreshed.watchdog_healthy);
}
