// SPDX-License-Identifier: Apache-2.0
//! Seven-check PQ-mTLS node readiness diagnostic with local preflight (`ibctl doctor`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use quatiara::v0::{
    GetAttestationStatusResponse, GetClockReadinessResponse, GetHealthResponse,
    GetNodeInfoResponse, GetSlotStatusResponse, GetStatePartitionStatusResponse, HealthState,
    ListSystemCotesResponse,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::net::{TcpStream, UnixStream};
use zeroize::Zeroizing;

use crate::client::{EndpointTarget, IbitusClient};
use crate::contexts::{ResolvedConnection, read_contexts_file};
use crate::error::IbctlError;
use crate::format::{
    OutputFormat, RenderOptions, format_health_state, format_output_with_wide, format_slot_id,
    render_table_with_options,
};
use crate::fsutil;

/// Expected six compartmentalized System Cotes supervised by `ipisd`.
pub const EXPECTED_SYSTEM_COTES: [&str; 6] =
    ["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"];

const MAX_CERT_PEM_BYTES: usize = 256 * 1024;
const MAX_KEY_PEM_BYTES: usize = 64 * 1024;

/// Evaluation profile controlling whether lab-only checks are waived in `ibctl doctor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorProfile {
    /// Strict production posture enforcing all 7 readiness gates.
    #[default]
    Prod,
    /// Dogfood lab VM posture waiving NTS clock verification, SVID expiry when unset, and unencrypted state.
    Dogfood,
}

/// Arguments for ibctl doctor.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Readiness evaluation profile (prod enforces all 7 checks; dogfood waives lab-only gates).
    #[arg(long, value_enum, default_value_t = DoctorProfile::Prod)]
    pub profile: DoctorProfile,
}

/// Result of a single diagnostic check executed by `ibctl doctor`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DoctorCheckResult {
    /// Check index (`1..=7` for remote probes, `0` for local preflight).
    pub id: u8,
    /// Stable check identifier.
    pub name: &'static str,
    /// Whether the check passed (or was waived under `--profile dogfood`).
    pub passed: bool,
    /// Human-readable status token (`PASS`, `FAIL`, or `WAIVED`).
    pub status: &'static str,
    /// Human-readable diagnostic summary.
    pub detail: String,
    /// Actionable remediation hint when status is `FAIL` or `WAIVED`.
    pub hint: String,
}

impl DoctorCheckResult {
    fn pass(id: u8, name: &'static str, detail: String) -> Self {
        Self {
            id,
            name,
            passed: true,
            status: "PASS",
            detail,
            hint: String::new(),
        }
    }

    fn waived(id: u8, name: &'static str, detail: String, hint: &str) -> Self {
        Self {
            id,
            name,
            passed: true,
            status: "WAIVED",
            detail,
            hint: hint.to_owned(),
        }
    }

    fn fail(id: u8, name: &'static str, detail: String, hint: &str) -> Self {
        Self {
            id,
            name,
            passed: false,
            status: "FAIL",
            detail,
            hint: hint.to_owned(),
        }
    }
}

/// Aggregated report across local preflight checks and all seven `ibctl doctor` RPC checks.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DoctorReport {
    /// Active evaluation profile.
    pub profile: DoctorProfile,
    /// True iff all preflight checks passed and all seven remote checks passed or were waived.
    pub healthy: bool,
    /// Count of passing/waived remote checks (or passing preflight checks when RPCs were skipped).
    pub passed_checks: usize,
    /// Total remote check count (7 when remote probes ran; preflight count when aborted early).
    pub total_checks: usize,
    /// Ordered local preflight check results (`P1..=P3`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preflight: Vec<DoctorCheckResult>,
    /// Ordered per-check remote results.
    pub checks: Vec<DoctorCheckResult>,
}

impl DoctorReport {
    /// Builds a strict `prod` `DoctorReport` from the ordered remote check results.
    #[must_use]
    pub fn from_checks(checks: Vec<DoctorCheckResult>) -> Self {
        Self::from_profile_and_checks(DoctorProfile::Prod, Vec::new(), checks)
    }

    /// Builds a `DoctorReport` with explicit profile and optional local preflight results.
    #[must_use]
    pub fn from_profile_and_checks(
        profile: DoctorProfile,
        preflight: Vec<DoctorCheckResult>,
        checks: Vec<DoctorCheckResult>,
    ) -> Self {
        let preflight_ok = preflight.iter().all(|c| c.passed);
        if checks.is_empty() && !preflight.is_empty() {
            let total_checks = preflight.len();
            let passed_checks = preflight.iter().filter(|c| c.passed).count();
            return Self {
                profile,
                healthy: false,
                passed_checks,
                total_checks,
                preflight,
                checks,
            };
        }
        let total_checks = checks.len();
        let passed_checks = checks.iter().filter(|c| c.passed).count();
        let healthy = preflight_ok && total_checks == 7 && passed_checks == total_checks;
        Self {
            profile,
            healthy,
            passed_checks,
            total_checks,
            preflight,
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

fn der_read_tlv(buf: &[u8], off: usize) -> Result<(u8, usize, usize), String> {
    let tag = *buf.get(off).ok_or_else(|| "truncated DER tag".to_owned())?;
    let len_byte = *buf
        .get(off.saturating_add(1))
        .ok_or_else(|| "truncated DER length".to_owned())?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let n_octets = usize::from(len_byte & 0x7f);
        if n_octets == 0 || n_octets > 4 {
            return Err("unsupported DER length encoding".to_owned());
        }
        let mut val = 0usize;
        for i in 0..n_octets {
            let b = *buf
                .get(off.saturating_add(2).saturating_add(i))
                .ok_or_else(|| "truncated DER long length".to_owned())?;
            val = (val << 8) | usize::from(b);
        }
        (val, 2usize.saturating_add(n_octets))
    };
    let val_start = off
        .checked_add(hdr_len)
        .ok_or_else(|| "DER offset overflow".to_owned())?;
    let val_end = val_start
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    if val_end > buf.len() {
        return Err("DER element extends past end of certificate".to_owned());
    }
    Ok((tag, val_start, val_end))
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<i64, String> {
    let mut val = 0i64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err("non-digit in X.509 time".to_owned());
        }
        val = val
            .saturating_mul(10)
            .saturating_add(i64::from(b.saturating_sub(b'0')));
    }
    Ok(val)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_asn1_time_unix_secs(tag: u8, bytes: &[u8]) -> Result<i64, String> {
    let (year, rest) = match tag {
        0x17 => {
            if bytes.len() != 13 || bytes.last() != Some(&b'Z') {
                return Err("malformed UTCTime".to_owned());
            }
            let yy = parse_ascii_digits(&bytes[0..2])?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (year, &bytes[2..12])
        }
        0x18 => {
            if bytes.len() != 15 || bytes.last() != Some(&b'Z') {
                return Err("malformed GeneralizedTime".to_owned());
            }
            let year = parse_ascii_digits(&bytes[0..4])?;
            (year, &bytes[4..14])
        }
        _ => return Err(format!("unexpected X.509 time tag 0x{tag:02x}")),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err("X.509 timestamp field out of range".to_owned());
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Pure-Rust ASN.1 DER parser returning `(not_before_unix_secs, not_after_unix_secs)` for an X.509 certificate.
pub(crate) fn parse_x509_validity_unix_secs(der: &[u8]) -> Result<(i64, i64), String> {
    let (cert_tag, cert_s, cert_e) = der_read_tlv(der, 0)?;
    if cert_tag != 0x30 {
        return Err("X.509 certificate is not a SEQUENCE".to_owned());
    }
    let (tbs_tag, tbs_s, tbs_e) = der_read_tlv(&der[..cert_e], cert_s)?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not a SEQUENCE".to_owned());
    }
    let tbs = &der[..tbs_e];
    let mut off = tbs_s;
    // Optional explicit [0] version tag.
    let (tag0, _, end0) = der_read_tlv(tbs, off)?;
    if tag0 == 0xa0 {
        off = end0;
    }
    // Skip serialNumber, signature algorithm, issuer.
    for _ in 0..3 {
        let (_, _, next_end) = der_read_tlv(tbs, off)?;
        off = next_end;
    }
    let (val_tag, val_s, val_e) = der_read_tlv(tbs, off)?;
    if val_tag != 0x30 {
        return Err("X.509 validity is not a SEQUENCE".to_owned());
    }
    let validity = &tbs[..val_e];
    let (nb_tag, nb_s, nb_e) = der_read_tlv(validity, val_s)?;
    let (na_tag, na_s, na_e) = der_read_tlv(validity, nb_e)?;
    let nb = parse_asn1_time_unix_secs(nb_tag, &validity[nb_s..nb_e])?;
    let na = parse_asn1_time_unix_secs(na_tag, &validity[na_s..na_e])?;
    Ok((nb, na))
}

fn validate_cert_file_validity(path: &Path, label: &str, now_secs: i64) -> Result<usize, String> {
    let pem = fsutil::read_regular_file_bounded(path, MAX_CERT_PEM_BYTES, label)
        .map_err(|e| e.to_string())?;
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|e| format!("{label} PEM parse failed: {e}"))?;
        let (nb, na) =
            parse_x509_validity_unix_secs(cert.as_ref()).map_err(|e| format!("{label}: {e}"))?;
        if now_secs < nb {
            return Err(format!("{label} certificate #{count} is not yet valid"));
        }
        if now_secs > na {
            return Err(format!("{label} certificate #{count} is expired"));
        }
        count += 1;
    }
    if count == 0 {
        return Err(format!("{label} contains no X.509 certificates"));
    }
    Ok(count)
}

/// Runs local preflight checks (`contexts.toml`, PEM presence/validity, endpoint reachability)
/// before dialing the first gRPC RPC.
pub async fn run_local_preflight(
    contexts_path: Option<&Path>,
    conn_res: Result<&ResolvedConnection, &IbctlError>,
    connect_timeout: Duration,
    now_unix_secs: i64,
) -> Vec<DoctorCheckResult> {
    let p1 = match contexts_path {
        Some(p) => match read_contexts_file(p) {
            Ok(Some(file)) => DoctorCheckResult::pass(
                0,
                "local_contexts",
                format!(
                    "valid 0600 contexts file ({} context(s))",
                    file.contexts.len()
                ),
            ),
            Ok(None) => DoctorCheckResult::pass(
                0,
                "local_contexts",
                "no contexts.toml (using CLI/env flags)".to_owned(),
            ),
            Err(err) => DoctorCheckResult::fail(
                0,
                "local_contexts",
                err.to_string(),
                "chmod 0600 contexts.toml or fix invalid TOML syntax",
            ),
        },
        None => DoctorCheckResult::pass(
            0,
            "local_contexts",
            "no contexts file resolved (using CLI/env flags)".to_owned(),
        ),
    };

    let p2 = match conn_res {
        Err(err) => DoctorCheckResult::fail(
            0,
            "local_credentials",
            err.to_string(),
            "configure --ca-cert, --client-cert, and --client-key or update context",
        ),
        Ok(conn) => {
            let ca_res = validate_cert_file_validity(&conn.ca_cert, "ca_cert", now_unix_secs);
            let cli_res =
                validate_cert_file_validity(&conn.client_cert, "client_cert", now_unix_secs);
            let key_res = fsutil::read_regular_file_bounded(
                &conn.client_key,
                MAX_KEY_PEM_BYTES,
                "client_key",
            )
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                let bytes = Zeroizing::new(bytes);
                PrivateKeyDer::from_pem_slice(&bytes)
                    .map(|_| ())
                    .map_err(|e| format!("client_key PEM parse failed: {e}"))
            });
            match (ca_res, cli_res, key_res) {
                (Ok(ca_n), Ok(cli_n), Ok(())) => DoctorCheckResult::pass(
                    0,
                    "local_credentials",
                    format!("ca_certs={ca_n} client_certs={cli_n} client_key=ok"),
                ),
                (ca, cli, key) => {
                    let mut errs = Vec::new();
                    if let Err(e) = ca {
                        errs.push(e);
                    }
                    if let Err(e) = cli {
                        errs.push(e);
                    }
                    if let Err(e) = key {
                        errs.push(e);
                    }
                    DoctorCheckResult::fail(
                        0,
                        "local_credentials",
                        errs.join("; "),
                        "verify PEM paths exist, are readable, and certificates are unexpired",
                    )
                }
            }
        }
    };

    let p3 = match conn_res {
        Err(_) => DoctorCheckResult::fail(
            0,
            "endpoint_reachable",
            "skipped because connection settings are incomplete".to_owned(),
            "configure --endpoint and credentials first",
        ),
        Ok(conn) => match EndpointTarget::parse(&conn.endpoint) {
            Err(err) => DoctorCheckResult::fail(
                0,
                "endpoint_reachable",
                err.to_string(),
                "use unix:///abs/path or https://host:port",
            ),
            Ok(EndpointTarget::Unix(ref sock)) => {
                match tokio::time::timeout(connect_timeout, UnixStream::connect(sock)).await {
                    Ok(Ok(_)) => DoctorCheckResult::pass(
                        0,
                        "endpoint_reachable",
                        format!("connected UDS {}", sock.display()),
                    ),
                    Ok(Err(err)) => DoctorCheckResult::fail(
                        0,
                        "endpoint_reachable",
                        format!("UDS {} unreachable: {err}", sock.display()),
                        "confirm oquenad is running and socket permissions allow access",
                    ),
                    Err(_) => DoctorCheckResult::fail(
                        0,
                        "endpoint_reachable",
                        format!("UDS {} connect timed out", sock.display()),
                        "confirm oquenad is responsive or raise --timeout-secs",
                    ),
                }
            }
            Ok(EndpointTarget::Https { ref host, port }) => {
                let target = (host.as_str(), port);
                match tokio::time::timeout(connect_timeout, TcpStream::connect(target)).await {
                    Ok(Ok(_)) => DoctorCheckResult::pass(
                        0,
                        "endpoint_reachable",
                        format!("TCP connected {host}:{port}"),
                    ),
                    Ok(Err(err)) => DoctorCheckResult::fail(
                        0,
                        "endpoint_reachable",
                        format!("TCP {host}:{port} unreachable: {err}"),
                        "check oquenad --listen address, routing, and firewall rules",
                    ),
                    Err(_) => DoctorCheckResult::fail(
                        0,
                        "endpoint_reachable",
                        format!("TCP {host}:{port} connect timed out"),
                        "check network reachability or raise --timeout-secs",
                    ),
                }
            }
        },
    };

    vec![p1, p2, p3]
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
            if passed {
                DoctorCheckResult::pass(1, "mtls_node_info", detail)
            } else {
                DoctorCheckResult::fail(
                    1,
                    "mtls_node_info",
                    detail,
                    "verify Day-0 seed populated node_id and trust_domain",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            1,
            "mtls_node_info",
            format!("RPC failed: {err}"),
            "verify mTLS client cert, trust domain, and oquenad reachability",
        ),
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
            if passed {
                DoctorCheckResult::pass(2, "node_health", detail)
            } else {
                DoctorCheckResult::fail(
                    2,
                    "node_health",
                    detail,
                    "check dm-verity root mount, /dev/watchdog petting, and `ibctl inspect kmsg`",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            2,
            "node_health",
            format!("RPC failed: {err}"),
            "confirm oquenad NodeService is healthy and Cedar permits HealthRead",
        ),
    }
}

/// Evaluates check 3 (`AronService.GetClockReadiness`) with optional dogfood waiver.
#[must_use]
pub fn evaluate_clock_readiness_check(
    res: Result<&GetClockReadinessResponse, &str>,
) -> DoctorCheckResult {
    evaluate_clock_readiness_check_for_profile(res, DoctorProfile::Prod)
}

fn evaluate_clock_readiness_check_for_profile(
    res: Result<&GetClockReadinessResponse, &str>,
    profile: DoctorProfile,
) -> DoctorCheckResult {
    match res {
        Ok(clock) => {
            let detail = format!(
                "synchronized={} nts_verified={} rtc_synced={} offset_micros={} source={}",
                clock.synchronized,
                clock.nts_verified,
                clock.rtc_synced,
                clock.estimated_offset_micros,
                clock.source_daemon,
            );
            if clock.synchronized && clock.nts_verified {
                DoctorCheckResult::pass(3, "clock_readiness", detail)
            } else if profile == DoctorProfile::Dogfood && clock.synchronized && !clock.nts_verified
            {
                DoctorCheckResult::waived(
                    3,
                    "clock_readiness",
                    format!("{detail} (waived under --profile dogfood)"),
                    "enable ntpd-rs NTS servers before promoting to prod",
                )
            } else {
                DoctorCheckResult::fail(
                    3,
                    "clock_readiness",
                    detail,
                    "confirm ntpd-rs is synced via NTS or use --profile dogfood on lab VMs",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            3,
            "clock_readiness",
            format!("RPC failed: {err}"),
            "verify arond is running and --arond-uds is wired in oquenad",
        ),
    }
}

/// Evaluates check 4 (`AronService.GetAttestationStatus`).
#[must_use]
pub fn evaluate_attestation_check(
    res: Result<&GetAttestationStatusResponse, &str>,
    now_unix_ms: u64,
) -> DoctorCheckResult {
    evaluate_attestation_check_for_profile(res, now_unix_ms, DoctorProfile::Prod)
}

fn evaluate_attestation_check_for_profile(
    res: Result<&GetAttestationStatusResponse, &str>,
    now_unix_ms: u64,
    profile: DoctorProfile,
) -> DoctorCheckResult {
    match res {
        Ok(status) => {
            let svid_valid = status.svid_expires_unix_ms > now_unix_ms;
            let detail = format!(
                "tpm_resource_manager_ok={} svid_expires_unix_ms={} now_unix_ms={} svid_unexpired={}",
                status.tpm_resource_manager_ok,
                status.svid_expires_unix_ms,
                now_unix_ms,
                svid_valid,
            );
            if status.tpm_resource_manager_ok && svid_valid {
                DoctorCheckResult::pass(4, "aron_attestation", detail)
            } else if profile == DoctorProfile::Dogfood
                && status.tpm_resource_manager_ok
                && status.svid_expires_unix_ms == 0
            {
                DoctorCheckResult::waived(
                    4,
                    "aron_attestation",
                    format!("{detail} (waived under --profile dogfood)"),
                    "configure arond --svid-cert for prod nodes",
                )
            } else {
                DoctorCheckResult::fail(
                    4,
                    "aron_attestation",
                    detail,
                    "check /dev/tpmrm0 availability and arond X.509-SVID rotation status",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            4,
            "aron_attestation",
            format!("RPC failed: {err}"),
            "verify arond is running and Cedar permits AttestationRead",
        ),
    }
}

/// Evaluates check 5 (`StorageService.GetStatePartitionStatus`).
#[must_use]
pub fn evaluate_state_partition_check(
    res: Result<&GetStatePartitionStatusResponse, &str>,
) -> DoctorCheckResult {
    evaluate_state_partition_check_for_profile(res, DoctorProfile::Prod)
}

fn evaluate_state_partition_check_for_profile(
    res: Result<&GetStatePartitionStatusResponse, &str>,
    profile: DoctorProfile,
) -> DoctorCheckResult {
    match res {
        Ok(storage) => {
            let detail = format!(
                "encrypted={} tpm_pcr_sealed={} filesystem={} free_bytes={}",
                storage.encrypted, storage.tpm_pcr_sealed, storage.filesystem, storage.free_bytes,
            );
            if storage.encrypted && storage.tpm_pcr_sealed {
                DoctorCheckResult::pass(5, "state_partition", detail)
            } else if profile == DoctorProfile::Dogfood && !storage.encrypted {
                DoctorCheckResult::waived(
                    5,
                    "state_partition",
                    format!("{detail} (waived under --profile dogfood)"),
                    "provision TPM2-sealed LUKS2 state partition for prod nodes",
                )
            } else {
                DoctorCheckResult::fail(
                    5,
                    "state_partition",
                    detail,
                    "provision LUKS2 state partition sealed to TPM2 PCRs 7, 11, 12",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            5,
            "state_partition",
            format!("RPC failed: {err}"),
            "verify pisasud is running and --pisasud-uds is wired in oquenad",
        ),
    }
}

/// Evaluates check 6 (`PisasuService.GetSlotStatus`).
#[must_use]
pub fn evaluate_slot_status_check(res: Result<&GetSlotStatusResponse, &str>) -> DoctorCheckResult {
    match res {
        Ok(slot) => {
            let detail = format!(
                "active_slot={} boot_confirmed={}",
                format_slot_id(slot.active_slot),
                slot.boot_confirmed,
            );
            if slot.boot_confirmed {
                DoctorCheckResult::pass(6, "pisasu_slot", detail)
            } else {
                DoctorCheckResult::fail(
                    6,
                    "pisasu_slot",
                    detail,
                    "run `ibctl pisasu confirm-boot` once health checks are green",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            6,
            "pisasu_slot",
            format!("RPC failed: {err}"),
            "verify pisasud is running and Cedar permits UpdateRead",
        ),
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
            if passed {
                DoctorCheckResult::pass(7, "system_cotes", detail)
            } else {
                DoctorCheckResult::fail(
                    7,
                    "system_cotes",
                    detail,
                    "inspect failing System Cotes via `ibctl node system-cotes` and `ibctl inspect kmsg`",
                )
            }
        }
        Err(err) => DoctorCheckResult::fail(
            7,
            "system_cotes",
            format!("RPC failed: {err}"),
            "verify ipisd supervised cgroups and oquenad NodeService access",
        ),
    }
}

/// Executes all 7 PQ-mTLS readiness checks against `client` under `DoctorProfile::Prod`.
pub async fn run_doctor(client: &IbitusClient) -> DoctorReport {
    run_doctor_with_profile(client, DoctorProfile::Prod).await
}

/// Executes all 7 PQ-mTLS readiness checks against `client` under the specified `profile`.
pub async fn run_doctor_with_profile(
    client: &IbitusClient,
    profile: DoctorProfile,
) -> DoctorReport {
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
    let c3 = evaluate_clock_readiness_check_for_profile(
        clock_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
        profile,
    );
    let c4 = evaluate_attestation_check_for_profile(
        aron_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
        now_ms,
        profile,
    );
    let c5 = evaluate_state_partition_check_for_profile(
        storage_res
            .as_ref()
            .map_err(|e| e.to_string())
            .as_ref()
            .map(|v| *v)
            .map_err(String::as_str),
        profile,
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

    DoctorReport::from_profile_and_checks(profile, Vec::new(), vec![c1, c2, c3, c4, c5, c6, c7])
}

/// Formats a [`DoctorReport`] in `table`, `wide`, or `json` output format.
pub fn render_doctor_report(
    out: OutputFormat,
    report: &DoctorReport,
) -> Result<String, IbctlError> {
    render_doctor_report_with_options(RenderOptions::from(out), report)
}

/// Formats a [`DoctorReport`] honoring [`RenderOptions`] (`table`, `wide`, `json`, `no_header`, `color`).
pub fn render_doctor_report_with_options(
    opts: RenderOptions,
    report: &DoctorReport,
) -> Result<String, IbctlError> {
    let build_rows = |include_preflight: bool| -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        if include_preflight {
            for (idx, c) in report.preflight.iter().enumerate() {
                rows.push(vec![
                    format!("P{}", idx + 1),
                    c.name.to_owned(),
                    c.status.to_owned(),
                    c.detail.clone(),
                    if c.hint.is_empty() {
                        "-".to_owned()
                    } else {
                        c.hint.clone()
                    },
                ]);
            }
        }
        for c in &report.checks {
            rows.push(vec![
                c.id.to_string(),
                c.name.to_owned(),
                c.status.to_owned(),
                c.detail.clone(),
                if c.hint.is_empty() {
                    "-".to_owned()
                } else {
                    c.hint.clone()
                },
            ]);
        }
        rows
    };

    let headers = &["CHECK", "NAME", "STATUS", "DETAIL", "HINT"];
    format_output_with_wide(
        opts,
        report,
        || render_table_with_options(headers, &build_rows(report.checks.is_empty()), opts),
        || render_table_with_options(headers, &build_rows(true), opts),
    )
}

/// Runs `ibctl doctor`, always writing the structured report to `writer` before returning an error.
pub async fn exec_doctor_to_writer(
    client: &IbitusClient,
    out: OutputFormat,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    let report = run_doctor(client).await;
    write_doctor_report(RenderOptions::from(out), &report, writer)
}

/// Writes a completed [`DoctorReport`] and returns `DoctorUnhealthy` when not healthy.
pub fn write_doctor_report(
    opts: RenderOptions,
    report: &DoctorReport,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    let rendered = render_doctor_report_with_options(opts, report)?;
    writeln!(writer, "{rendered}")?;
    writer.flush()?;
    if !report.healthy {
        return Err(IbctlError::DoctorUnhealthy {
            passed: report.passed_checks,
            total: report.total_checks,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{HealthStatus, SlotId, SystemCotisStatus};
    use rcgen::{CertificateParams, DnType, KeyPair};
    use tempfile::tempdir;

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
    fn evaluates_all_seven_checks_pass_failures_and_dogfood_waivers() {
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
        assert!(tbl.contains("HINT"));
        assert!(tbl.contains("mtls_node_info"));
        assert!(tbl.contains("PASS"));
        assert!(!tbl.contains("FAIL"));

        let json_str = render_doctor_report(OutputFormat::Json, &all_ok).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["healthy"], true);
        assert_eq!(parsed["checks"].as_array().unwrap().len(), 7);

        // Failure cases for each critical check (plus populated hints).
        let c1_fail = evaluate_node_info_check(Err("tls fail"));
        assert!(!c1_fail.passed);
        assert!(!c1_fail.hint.is_empty());

        let mut bad_health = health.clone();
        bad_health.watchdog_healthy = false;
        assert!(!evaluate_node_health_check(Ok(&bad_health)).passed);

        let mut bad_verity = health;
        bad_verity.dm_verity_enforced = false;
        assert!(!evaluate_node_health_check(Ok(&bad_verity)).passed);

        let mut lab_clock = clock;
        lab_clock.nts_verified = false;
        assert!(!evaluate_clock_readiness_check(Ok(&lab_clock)).passed);
        let waived_clock =
            evaluate_clock_readiness_check_for_profile(Ok(&lab_clock), DoctorProfile::Dogfood);
        assert!(waived_clock.passed);
        assert_eq!(waived_clock.status, "WAIVED");

        let mut lab_aron = aron.clone();
        lab_aron.svid_expires_unix_ms = 0;
        assert!(!evaluate_attestation_check(Ok(&lab_aron), now).passed);
        let waived_aron =
            evaluate_attestation_check_for_profile(Ok(&lab_aron), now, DoctorProfile::Dogfood);
        assert!(waived_aron.passed);
        assert_eq!(waived_aron.status, "WAIVED");
        assert!(!evaluate_attestation_check(Ok(&aron), 9_000_000).passed);

        let mut lab_storage = storage.clone();
        lab_storage.encrypted = false;
        lab_storage.tpm_pcr_sealed = false;
        assert!(!evaluate_state_partition_check(Ok(&lab_storage)).passed);
        let waived_storage =
            evaluate_state_partition_check_for_profile(Ok(&lab_storage), DoctorProfile::Dogfood);
        assert!(waived_storage.passed);
        assert_eq!(waived_storage.status, "WAIVED");

        let mut unsealed_enc = storage;
        unsealed_enc.tpm_pcr_sealed = false;
        assert!(!evaluate_state_partition_check(Ok(&unsealed_enc)).passed);

        let mut bad_slot = slot;
        bad_slot.boot_confirmed = false;
        assert!(!evaluate_slot_status_check(Ok(&bad_slot)).passed);

        let mut bad_cotes = cotes;
        bad_cotes.system_cotes[0].running = false;
        let c7 = evaluate_system_cotes_check(Ok(&bad_cotes));
        assert!(!c7.passed);
        assert!(c7.detail.contains("5/6"));
        assert!(!c7.hint.is_empty());
    }

    #[tokio::test]
    async fn local_preflight_checks_cert_validity_and_missing_files() {
        let dir = tempdir().unwrap();
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "doctor");
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2028, 1, 1);
        let cert = params.self_signed(&kp).unwrap();
        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("cli.pem");
        let key_path = dir.path().join("cli.key");
        std::fs::write(&ca_path, cert.pem()).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, kp.serialize_pem()).unwrap();

        // 2027-01-01 UTC is inside [2026-01-01, 2028-01-01].
        let now_secs = 1_798_761_600i64;
        let conn = ResolvedConnection {
            endpoint: "unix:///nonexistent-ibctl-doctor.sock".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            ca_cert: ca_path,
            client_cert: cert_path.clone(),
            client_key: key_path,
            server_name: None,
        };
        let pf = run_local_preflight(
            Some(&dir.path().join("absent.toml")),
            Ok(&conn),
            Duration::from_millis(200),
            now_secs,
        )
        .await;
        assert_eq!(pf.len(), 3);
        assert!(pf[0].passed);
        assert!(pf[1].passed);
        assert!(!pf[2].passed);

        // Past expiry timestamp flags cert as expired; pre-validity flags not yet valid.
        let pf_expired = run_local_preflight(
            None,
            Ok(&conn),
            Duration::from_millis(200),
            now_secs + 2 * 365 * 86_400,
        )
        .await;
        assert!(!pf_expired[1].passed);
        assert!(pf_expired[1].detail.contains("expired"));

        let pf_early = run_local_preflight(
            None,
            Ok(&conn),
            Duration::from_millis(200),
            now_secs - 2 * 365 * 86_400,
        )
        .await;
        assert!(!pf_early[1].passed);
        assert!(pf_early[1].detail.contains("not yet valid"));

        // GeneralizedTime (default 4096-01-01) also parses cleanly.
        let gen_cert = CertificateParams::default().self_signed(&kp).unwrap();
        let (gen_nb, gen_na) = parse_x509_validity_unix_secs(gen_cert.der()).unwrap();
        assert!(gen_nb < now_secs && gen_na > now_secs);

        // Early preflight failure report renders P1..P3 rows cleanly.
        let report = DoctorReport::from_profile_and_checks(DoctorProfile::Prod, pf, Vec::new());
        assert!(!report.healthy);
        let rendered = render_doctor_report(OutputFormat::Table, &report).unwrap();
        assert!(rendered.contains("P1"));
        assert!(rendered.contains("P3"));
        assert!(rendered.contains("HINT"));
    }
}
