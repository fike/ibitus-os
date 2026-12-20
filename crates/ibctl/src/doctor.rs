// SPDX-License-Identifier: Apache-2.0
//! Seven-check PQ-mTLS node readiness diagnostic (`ibctl doctor`).

use std::collections::BTreeMap;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use quatiara::v0::{
    GetAttestationStatusResponse, GetClockReadinessResponse, GetHealthResponse,
    GetNodeInfoResponse, GetSlotStatusResponse, GetStatePartitionStatusResponse, HealthState,
    ListSystemCotesResponse,
};
use serde::Serialize;

use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    OutputFormat, format_health_state, format_output, format_slot_id, render_table,
};

/// Expected six compartmentalized System Cotes supervised by `ipisd`.
pub const EXPECTED_SYSTEM_COTES: [&str; 6] =
    ["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"];

/// Result of a single diagnostic check executed by `ibctl doctor`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DoctorCheckResult {
    /// Check index (`1..=7`).
    pub id: u8,
    /// Stable check identifier.
    pub name: &'static str,
    /// Whether the check passed all readiness invariants.
    pub passed: bool,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Aggregated report across all seven `ibctl doctor` checks.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DoctorReport {
    /// True iff all seven checks passed.
    pub healthy: bool,
    /// Count of passing checks.
    pub passed_checks: usize,
    /// Total check count (always 7).
    pub total_checks: usize,
    /// Ordered per-check results.
    pub checks: Vec<DoctorCheckResult>,
}

impl DoctorReport {
    /// Builds a `DoctorReport` from the ordered check results.
    #[must_use]
    pub fn from_checks(checks: Vec<DoctorCheckResult>) -> Self {
        let total_checks = checks.len();
        let passed_checks = checks.iter().filter(|c| c.passed).count();
        let healthy = total_checks == 7 && passed_checks == total_checks;
        Self {
            healthy,
            passed_checks,
            total_checks,
            checks,
        }
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Evaluates check 1 (`NodeService.GetNodeInfo` over PQ-mTLS).
#[must_use]
pub fn evaluate_node_info_check(res: Result<&GetNodeInfoResponse, &str>) -> DoctorCheckResult {
    match res {
        Ok(info) => {
            let passed = !info.node_id.trim().is_empty() && !info.trust_domain.trim().is_empty();
            let detail = format!(
                "node_id={} trust_domain={} slot={} os_version={} secure_boot={} tpm_ready={}",
                info.node_id,
                info.trust_domain,
                format_slot_id(info.active_slot),
                info.os_version,
                info.secure_boot_enabled,
                info.tpm_ready,
            );
            DoctorCheckResult {
                id: 1,
                name: "mtls_node_info",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 1,
            name: "mtls_node_info",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 2 (`NodeService.GetHealth`).
#[must_use]
pub fn evaluate_node_health_check(res: Result<&GetHealthResponse, &str>) -> DoctorCheckResult {
    match res {
        Ok(health) => {
            let overall_state = health
                .overall
                .as_ref()
                .map_or(HealthState::Unspecified as i32, |h| h.state);
            let overall_label = format_health_state(overall_state);
            let passed = health.dm_verity_enforced
                && health.watchdog_healthy
                && overall_state == HealthState::Healthy as i32;
            let detail = format!(
                "overall={} dm_verity_enforced={} watchdog_healthy={} clock_synchronized={}",
                overall_label,
                health.dm_verity_enforced,
                health.watchdog_healthy,
                health.clock_synchronized,
            );
            DoctorCheckResult {
                id: 2,
                name: "node_health",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 2,
            name: "node_health",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 3 (`AronService.GetClockReadiness`).
#[must_use]
pub fn evaluate_clock_readiness_check(
    res: Result<&GetClockReadinessResponse, &str>,
) -> DoctorCheckResult {
    match res {
        Ok(clock) => {
            let passed = clock.synchronized && clock.nts_verified;
            let detail = format!(
                "synchronized={} nts_verified={} rtc_synced={} offset_micros={} source={}",
                clock.synchronized,
                clock.nts_verified,
                clock.rtc_synced,
                clock.estimated_offset_micros,
                clock.source_daemon,
            );
            DoctorCheckResult {
                id: 3,
                name: "clock_readiness",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 3,
            name: "clock_readiness",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 4 (`AronService.GetAttestationStatus`).
#[must_use]
pub fn evaluate_attestation_check(
    res: Result<&GetAttestationStatusResponse, &str>,
    now_unix_ms: u64,
) -> DoctorCheckResult {
    match res {
        Ok(status) => {
            let svid_valid = status.svid_expires_unix_ms > now_unix_ms;
            let passed = status.tpm_resource_manager_ok && svid_valid;
            let detail = format!(
                "tpm_resource_manager_ok={} svid_expires_unix_ms={} now_unix_ms={} svid_unexpired={}",
                status.tpm_resource_manager_ok,
                status.svid_expires_unix_ms,
                now_unix_ms,
                svid_valid,
            );
            DoctorCheckResult {
                id: 4,
                name: "aron_attestation",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 4,
            name: "aron_attestation",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 5 (`StorageService.GetStatePartitionStatus`).
#[must_use]
pub fn evaluate_state_partition_check(
    res: Result<&GetStatePartitionStatusResponse, &str>,
) -> DoctorCheckResult {
    match res {
        Ok(storage) => {
            let passed = storage.encrypted && storage.tpm_pcr_sealed;
            let detail = format!(
                "encrypted={} tpm_pcr_sealed={} filesystem={} free_bytes={}",
                storage.encrypted, storage.tpm_pcr_sealed, storage.filesystem, storage.free_bytes,
            );
            DoctorCheckResult {
                id: 5,
                name: "state_partition",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 5,
            name: "state_partition",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 6 (`PisasuService.GetSlotStatus`).
#[must_use]
pub fn evaluate_slot_status_check(res: Result<&GetSlotStatusResponse, &str>) -> DoctorCheckResult {
    match res {
        Ok(slot) => {
            let passed = slot.boot_confirmed;
            let detail = format!(
                "active_slot={} boot_confirmed={}",
                format_slot_id(slot.active_slot),
                slot.boot_confirmed,
            );
            DoctorCheckResult {
                id: 6,
                name: "pisasu_slot",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 6,
            name: "pisasu_slot",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Evaluates check 7 (`NodeService.ListSystemCotes`, requiring 6/6 running & `HEALTHY`).
#[must_use]
pub fn evaluate_system_cotes_check(
    res: Result<&ListSystemCotesResponse, &str>,
) -> DoctorCheckResult {
    match res {
        Ok(resp) => {
            let by_name: BTreeMap<&str, _> = resp
                .system_cotes
                .iter()
                .map(|c| (c.name.as_str(), c))
                .collect();
            let mut healthy_count = 0usize;
            let mut unhealthy = Vec::new();
            for expected in EXPECTED_SYSTEM_COTES {
                match by_name.get(expected) {
                    Some(c)
                        if c.running
                            && c.health
                                .as_ref()
                                .is_some_and(|h| h.state == HealthState::Healthy as i32) =>
                    {
                        healthy_count += 1;
                    }
                    Some(c) => {
                        let st = c
                            .health
                            .as_ref()
                            .map_or("UNSPECIFIED", |h| format_health_state(h.state));
                        unhealthy.push(format!("{expected}(running={},health={st})", c.running));
                    }
                    None => unhealthy.push(format!("{expected}(missing)")),
                }
            }
            let passed = healthy_count == EXPECTED_SYSTEM_COTES.len();
            let detail = if unhealthy.is_empty() {
                format!(
                    "{healthy_count}/{} system cotes running and HEALTHY",
                    EXPECTED_SYSTEM_COTES.len()
                )
            } else {
                format!(
                    "{healthy_count}/{} healthy; issues: {}",
                    EXPECTED_SYSTEM_COTES.len(),
                    unhealthy.join(", ")
                )
            };
            DoctorCheckResult {
                id: 7,
                name: "system_cotes",
                passed,
                detail,
            }
        }
        Err(err) => DoctorCheckResult {
            id: 7,
            name: "system_cotes",
            passed: false,
            detail: format!("RPC failed: {err}"),
        },
    }
}

/// Executes all 7 PQ-mTLS readiness checks against `client` without short-circuiting.
pub async fn run_doctor(client: &IbitusClient) -> DoctorReport {
    let (info_res, health_res, clock_res, aron_res, storage_res, pisasu_res, cotes_res) = tokio::join!(
        client.node_info(),
        client.node_health(),
        client.clock_readiness(),
        client.aron_status(),
        client.storage_status(),
        client.pisasu_status(),
        client.system_cotes(),
    );

    let now_ms = current_unix_ms();
    let c1 = evaluate_node_info_check(
        info_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );
    let c2 = evaluate_node_health_check(
        health_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );
    let c3 = evaluate_clock_readiness_check(
        clock_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );
    let c4 = evaluate_attestation_check(
        aron_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
        now_ms,
    );
    let c5 = evaluate_state_partition_check(
        storage_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );
    let c6 = evaluate_slot_status_check(
        pisasu_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );
    let c7 = evaluate_system_cotes_check(
        cotes_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
    );

    DoctorReport::from_checks(vec![c1, c2, c3, c4, c5, c6, c7])
}

/// Formats a [`DoctorReport`] in `table` or `json` output format.
pub fn render_doctor_report(
    out: OutputFormat,
    report: &DoctorReport,
) -> Result<String, IbctlError> {
    format_output(out, report, || {
        let rows: Vec<Vec<String>> = report
            .checks
            .iter()
            .map(|c| {
                vec![
                    c.id.to_string(),
                    c.name.to_owned(),
                    if c.passed {
                        "PASS".to_owned()
                    } else {
                        "FAIL".to_owned()
                    },
                    c.detail.clone(),
                ]
            })
            .collect();
        render_table(&["CHECK", "NAME", "STATUS", "DETAIL"], &rows)
    })
}

/// Runs `ibctl doctor`, always writing the structured report to `writer` before returning a
/// non-zero error when any critical check fails.
pub async fn exec_doctor_to_writer(
    client: &IbitusClient,
    out: OutputFormat,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    let report = run_doctor(client).await;
    let rendered = render_doctor_report(out, &report)?;
    writeln!(writer, "{rendered}")?;
    writer.flush()?;
    if !report.healthy {
        return Err(IbctlError::Io(std::io::Error::other(format!(
            "doctor readiness check failed: {}/{} checks passed",
            report.passed_checks, report.total_checks
        ))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{HealthStatus, SlotId, SystemCotisStatus};

    use super::*;

    fn healthy_inputs() -> (
        GetNodeInfoResponse,
        GetHealthResponse,
        GetClockReadinessResponse,
        GetAttestationStatusResponse,
        GetStatePartitionStatusResponse,
        GetSlotStatusResponse,
        ListSystemCotesResponse,
    ) {
        let info = GetNodeInfoResponse {
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            architecture: "x86_64".to_owned(),
            kernel_release: "6.12.0".to_owned(),
            os_version: "0.2.0".to_owned(),
            active_slot: SlotId::A as i32,
            uptime_seconds: 120,
            secure_boot_enabled: true,
            tpm_ready: true,
        };
        let health = GetHealthResponse {
            overall: Some(HealthStatus {
                state: HealthState::Healthy as i32,
                message: "ok".to_owned(),
            }),
            clock_synchronized: true,
            dm_verity_enforced: true,
            ipisd_rss_bytes: 4096,
            watchdog_healthy: true,
            watchdog_last_pet_unix_ms: 1000,
        };
        let clock = GetClockReadinessResponse {
            synchronized: true,
            rtc_synced: true,
            estimated_offset_micros: 12,
            source_daemon: "ntpd-rs".to_owned(),
            nts_verified: true,
        };
        let aron = GetAttestationStatusResponse {
            node_spiffe_id: None,
            tpm_resource_manager_ok: true,
            spire_servers: Vec::new(),
            svid_expires_unix_ms: 9_000_000,
        };
        let storage = GetStatePartitionStatusResponse {
            encrypted: true,
            tpm_pcr_sealed: true,
            total_bytes: 100_000,
            free_bytes: 50_000,
            filesystem: "luks2-ext4".to_owned(),
            tpm_pcr_indices: vec![7, 11, 12],
            recovery_key_escrowed: true,
            luks_uuid: "uuid-1".to_owned(),
        };
        let slot = GetSlotStatusResponse {
            active_slot: SlotId::A as i32,
            boot_confirmed: true,
            slots: Vec::new(),
        };
        let cotes = ListSystemCotesResponse {
            system_cotes: EXPECTED_SYSTEM_COTES
                .iter()
                .map(|name| SystemCotisStatus {
                    name: (*name).to_owned(),
                    running: true,
                    pid: 100,
                    restart_count: 0,
                    memory_current_bytes: 1024,
                    health: Some(HealthStatus {
                        state: HealthState::Healthy as i32,
                        message: "running".to_owned(),
                    }),
                })
                .collect(),
        };
        (info, health, clock, aron, storage, slot, cotes)
    }

    #[test]
    fn evaluates_all_seven_checks_pass_and_individual_failures() {
        let (info, health, clock, aron, storage, slot, cotes) = healthy_inputs();
        let now = 5_000_000;
        let all_ok = DoctorReport::from_checks(vec![
            evaluate_node_info_check(Ok(&info)),
            evaluate_node_health_check(Ok(&health)),
            evaluate_clock_readiness_check(Ok(&clock)),
            evaluate_attestation_check(Ok(&aron), now),
            evaluate_state_partition_check(Ok(&storage)),
            evaluate_slot_status_check(Ok(&slot)),
            evaluate_system_cotes_check(Ok(&cotes)),
        ]);
        assert!(all_ok.healthy);
        assert_eq!(all_ok.passed_checks, 7);
        assert_eq!(all_ok.total_checks, 7);

        let tbl = render_doctor_report(OutputFormat::Table, &all_ok).unwrap();
        assert!(tbl.contains("mtls_node_info"));
        assert!(tbl.contains("PASS"));
        assert!(!tbl.contains("FAIL"));

        let json_str = render_doctor_report(OutputFormat::Json, &all_ok).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["healthy"], true);
        assert_eq!(parsed["checks"].as_array().unwrap().len(), 7);

        // Failure cases for each critical check.
        assert!(!evaluate_node_info_check(Err("tls fail")).passed);

        let mut bad_health = health.clone();
        bad_health.watchdog_healthy = false;
        assert!(!evaluate_node_health_check(Ok(&bad_health)).passed);

        let mut bad_verity = health;
        bad_verity.dm_verity_enforced = false;
        assert!(!evaluate_node_health_check(Ok(&bad_verity)).passed);

        let mut bad_clock = clock;
        bad_clock.nts_verified = false;
        assert!(!evaluate_clock_readiness_check(Ok(&bad_clock)).passed);

        assert!(!evaluate_attestation_check(Ok(&aron), 9_000_000).passed);

        let mut bad_storage = storage;
        bad_storage.tpm_pcr_sealed = false;
        assert!(!evaluate_state_partition_check(Ok(&bad_storage)).passed);

        let mut bad_slot = slot;
        bad_slot.boot_confirmed = false;
        assert!(!evaluate_slot_status_check(Ok(&bad_slot)).passed);

        let mut bad_cotes = cotes;
        bad_cotes.system_cotes[0].running = false;
        let c7 = evaluate_system_cotes_check(Ok(&bad_cotes));
        assert!(!c7.passed);
        assert!(c7.detail.contains("5/6"));
    }
}
