// SPDX-License-Identifier: Apache-2.0
//! Node, Pisasu A/B update, and Aron identity/clock command handlers (`ibctl`).

use std::collections::BTreeMap;

use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use super::{AronSubcommand, NodeSubcommand, PisasuSubcommand};
use crate::attest::{
    classify_tcg_event_log, encode_hex, parse_expected_pcr_arg, parse_hex_bytes, parse_pcr_mask,
    verify_quote_response,
};
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    OutputFormat, format_health_state, format_output, format_slot_id, render_table,
};

#[derive(Serialize)]
struct NodeInfoView {
    node_id: String,
    trust_domain: String,
    architecture: String,
    kernel_release: String,
    os_version: String,
    active_slot: &'static str,
    uptime_seconds: u64,
    secure_boot_enabled: bool,
    tpm_ready: bool,
}

#[derive(Serialize)]
struct NodeHealthView {
    state: &'static str,
    message: String,
    clock_synchronized: bool,
    dm_verity_enforced: bool,
    ipisd_rss_bytes: u64,
    watchdog_healthy: bool,
    watchdog_last_pet_unix_ms: u64,
}

#[derive(Serialize)]
struct SystemCotisView {
    name: String,
    running: bool,
    pid: u32,
    restart_count: u64,
    memory_current_bytes: u64,
    health: &'static str,
}

#[derive(Serialize)]
struct SlotMetaView {
    slot: &'static str,
    active: bool,
    bootable: bool,
    os_version: String,
    verity_root_hash: String,
    boot_attempts_remaining: u32,
}

#[derive(Serialize)]
struct SlotStatusView {
    active_slot: &'static str,
    boot_confirmed: bool,
    slots: Vec<SlotMetaView>,
}

#[derive(Serialize)]
struct AronStatusView {
    node_spiffe_path: String,
    tpm_resource_manager_ok: bool,
    spire_servers: usize,
    svid_expires_unix_ms: u64,
}

pub(super) async fn exec_node(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: NodeSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        NodeSubcommand::Info => {
            let r = client.node_info().await?;
            let view = NodeInfoView {
                node_id: r.node_id,
                trust_domain: r.trust_domain,
                architecture: r.architecture,
                kernel_release: r.kernel_release,
                os_version: r.os_version,
                active_slot: format_slot_id(r.active_slot),
                uptime_seconds: r.uptime_seconds,
                secure_boot_enabled: r.secure_boot_enabled,
                tpm_ready: r.tpm_ready,
            };
            format_output(out, &view, || {
                render_table(
                    &[
                        "NODE_ID",
                        "TRUST_DOMAIN",
                        "ARCH",
                        "SLOT",
                        "OS_VERSION",
                        "SECURE_BOOT",
                        "TPM",
                    ],
                    &[vec![
                        view.node_id.clone(),
                        view.trust_domain.clone(),
                        view.architecture.clone(),
                        view.active_slot.to_owned(),
                        view.os_version.clone(),
                        view.secure_boot_enabled.to_string(),
                        view.tpm_ready.to_string(),
                    ]],
                )
            })
        }
        NodeSubcommand::Health => {
            let r = client.node_health().await?;
            let overall = r.overall.unwrap_or_default();
            let view = NodeHealthView {
                state: format_health_state(overall.state),
                message: overall.message,
                clock_synchronized: r.clock_synchronized,
                dm_verity_enforced: r.dm_verity_enforced,
                ipisd_rss_bytes: r.ipisd_rss_bytes,
                watchdog_healthy: r.watchdog_healthy,
                watchdog_last_pet_unix_ms: r.watchdog_last_pet_unix_ms,
            };
            format_output(out, &view, || {
                render_table(
                    &[
                        "STATE",
                        "CLOCK_SYNC",
                        "DM_VERITY",
                        "WATCHDOG",
                        "IPISD_RSS_BYTES",
                        "MESSAGE",
                    ],
                    &[vec![
                        view.state.to_owned(),
                        view.clock_synchronized.to_string(),
                        view.dm_verity_enforced.to_string(),
                        view.watchdog_healthy.to_string(),
                        view.ipisd_rss_bytes.to_string(),
                        view.message.clone(),
                    ]],
                )
            })
        }
        NodeSubcommand::Day0Status => {
            let r = client.day0_seed_status().await?;
            let source = match quatiara::v0::Day0SeedSource::try_from(r.source) {
                Ok(quatiara::v0::Day0SeedSource::SmbiosOem) => "smbios_oem",
                Ok(quatiara::v0::Day0SeedSource::EfiCompanion) => "efi_companion",
                Ok(quatiara::v0::Day0SeedSource::NocloudVerified) => "nocloud_verified",
                _ => "unspecified",
            };
            let view = serde_json::json!({
                "seed_present": r.seed_present,
                "signature_verified": r.signature_verified,
                "source": source,
                "signer_key_id": r.signer_key_id,
                "trust_domain": r.trust_domain,
                "verified_unix_ms": r.verified_unix_ms,
                "detail": r.detail,
            });
            format_output(out, &view, || {
                render_table(
                    &[
                        "PRESENT",
                        "VERIFIED",
                        "SOURCE",
                        "KEY_ID",
                        "TRUST_DOMAIN",
                        "DETAIL",
                    ],
                    &[vec![
                        r.seed_present.to_string(),
                        r.signature_verified.to_string(),
                        source.to_owned(),
                        r.signer_key_id,
                        r.trust_domain,
                        r.detail,
                    ]],
                )
            })
        }
        NodeSubcommand::SystemCotes => {
            let r = client.system_cotes().await?;
            let views: Vec<SystemCotisView> = r
                .system_cotes
                .into_iter()
                .map(|c| SystemCotisView {
                    name: c.name,
                    running: c.running,
                    pid: c.pid,
                    restart_count: c.restart_count,
                    memory_current_bytes: c.memory_current_bytes,
                    health: c
                        .health
                        .map_or("UNSPECIFIED", |h| format_health_state(h.state)),
                })
                .collect();
            format_output(out, &views, || {
                let rows: Vec<Vec<String>> = views
                    .iter()
                    .map(|c| {
                        vec![
                            c.name.clone(),
                            c.running.to_string(),
                            c.pid.to_string(),
                            c.restart_count.to_string(),
                            c.memory_current_bytes.to_string(),
                            c.health.to_owned(),
                        ]
                    })
                    .collect();
                render_table(
                    &[
                        "NAME",
                        "RUNNING",
                        "PID",
                        "RESTARTS",
                        "MEMORY_BYTES",
                        "HEALTH",
                    ],
                    &rows,
                )
            })
        }
        NodeSubcommand::Reboot { reason, force } => {
            let r = client.reboot(reason, force).await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
            });
            format_output(out, &view, || {
                render_table(
                    &["ACCEPTED", "SAGA_ID"],
                    &[vec![r.accepted.to_string(), r.saga_id]],
                )
            })
        }
        NodeSubcommand::Shutdown { reason, force } => {
            let r = client.shutdown(reason, force).await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
            });
            format_output(out, &view, || {
                render_table(
                    &["ACCEPTED", "SAGA_ID"],
                    &[vec![r.accepted.to_string(), r.saga_id]],
                )
            })
        }
        NodeSubcommand::Reset(args) => {
            if args.confirm_token.trim().is_empty() {
                return Err(IbctlError::InvalidArgument(
                    "--confirm-token must not be empty (expected RESET:<node_id>)".to_owned(),
                ));
            }
            let r = client
                .reset_node(quatiara::v0::ResetNodeRequest {
                    wipe_state_partition: args.wipe_state,
                    clear_tpm_seal: args.clear_tpm_seal,
                    reboot_to_maintenance: args.reboot_to_maintenance,
                    confirmation_token: args.confirm_token,
                    reason: args.reason,
                })
                .await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
                "wipe_state": args.wipe_state,
                "clear_tpm_seal": args.clear_tpm_seal,
                "reboot_to_maintenance": args.reboot_to_maintenance,
            });
            format_output(out, &view, || {
                render_table(
                    &["ACCEPTED", "SAGA_ID", "MAINTENANCE"],
                    &[vec![
                        r.accepted.to_string(),
                        r.saga_id,
                        args.reboot_to_maintenance.to_string(),
                    ]],
                )
            })
        }
    }
}

pub(super) async fn exec_pisasu(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: PisasuSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        PisasuSubcommand::Status => {
            let r = client.pisasu_status().await?;
            let view = SlotStatusView {
                active_slot: format_slot_id(r.active_slot),
                boot_confirmed: r.boot_confirmed,
                slots: r
                    .slots
                    .into_iter()
                    .map(|s| SlotMetaView {
                        slot: format_slot_id(s.slot),
                        active: s.active,
                        bootable: s.bootable,
                        os_version: s.os_version,
                        verity_root_hash: s.verity_root_hash,
                        boot_attempts_remaining: s.boot_attempts_remaining,
                    })
                    .collect(),
            };
            format_output(out, &view, || {
                let rows: Vec<Vec<String>> = view
                    .slots
                    .iter()
                    .map(|s| {
                        vec![
                            s.slot.to_owned(),
                            s.active.to_string(),
                            s.bootable.to_string(),
                            if s.active {
                                view.boot_confirmed.to_string()
                            } else {
                                "-".to_owned()
                            },
                            s.os_version.clone(),
                            s.boot_attempts_remaining.to_string(),
                            s.verity_root_hash.clone(),
                        ]
                    })
                    .collect();
                render_table(
                    &[
                        "SLOT",
                        "ACTIVE",
                        "BOOTABLE",
                        "CONFIRMED",
                        "OS_VERSION",
                        "ATTEMPTS",
                        "VERITY_HASH",
                    ],
                    &rows,
                )
            })
        }
        PisasuSubcommand::ConfirmBoot { notes } => {
            let r = client.confirm_boot_health(notes).await?;
            let slot = format_slot_id(r.confirmed_slot);
            let view = serde_json::json!({
                "confirmed_slot": slot,
                "saga_id": r.saga_id,
                "confirmed": r.confirmed,
            });
            format_output(out, &view, || {
                render_table(
                    &["CONFIRMED_SLOT", "CONFIRMED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.confirmed.to_string(), r.saga_id]],
                )
            })
        }
        PisasuSubcommand::Stage {
            uri,
            verity_hash,
            dry_run,
        } => {
            let r = client.stage_update(uri, verity_hash, dry_run).await?;
            let slot = format_slot_id(r.target_slot);
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "target_slot": slot,
                "staged": r.staged,
            });
            format_output(out, &view, || {
                render_table(
                    &["TARGET_SLOT", "STAGED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.staged.to_string(), r.saga_id]],
                )
            })
        }
        PisasuSubcommand::Commit { saga_id, reboot } => {
            let r = client.commit_update(saga_id, reboot).await?;
            let slot = format_slot_id(r.next_boot_slot);
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "next_boot_slot": slot,
                "committed": r.committed,
            });
            format_output(out, &view, || {
                render_table(
                    &["NEXT_BOOT_SLOT", "COMMITTED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.committed.to_string(), r.saga_id]],
                )
            })
        }
        PisasuSubcommand::Rollback { reason } => {
            let r = client.rollback_update(reason).await?;
            let slot = format_slot_id(r.restored_slot);
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "restored_slot": slot,
                "rolled_back": r.rolled_back,
            });
            format_output(out, &view, || {
                render_table(
                    &["RESTORED_SLOT", "ROLLED_BACK", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.rolled_back.to_string(), r.saga_id]],
                )
            })
        }
        PisasuSubcommand::Saga { id } => {
            let r = client.saga_status(id).await?;
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "state": r.state,
                "completed_steps": r.completed_steps,
                "last_error": r.last_error,
            });
            format_output(out, &view, || {
                render_table(
                    &["SAGA_ID", "STATE", "STEPS", "LAST_ERROR"],
                    &[vec![
                        r.saga_id,
                        r.state,
                        r.completed_steps.len().to_string(),
                        r.last_error,
                    ]],
                )
            })
        }
        PisasuSubcommand::Sysext(sysext_args) => match sysext_args.command {
            super::SysextSubcommand::List => {
                let r = client.list_sysexts().await?;
                let items: Vec<serde_json::Value> = r
                    .sysexts
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "name": e.name,
                            "version": e.version,
                            "verity_root_hash": e.verity_root_hash,
                            "mount_path": e.mount_path,
                            "verified": e.verified,
                            "mounted": e.mounted,
                        })
                    })
                    .collect();
                format_output(out, &items, || {
                    let rows: Vec<Vec<String>> = r
                        .sysexts
                        .iter()
                        .map(|e| {
                            vec![
                                e.name.clone(),
                                e.version.clone(),
                                e.verified.to_string(),
                                e.mounted.to_string(),
                                e.mount_path.clone(),
                            ]
                        })
                        .collect();
                    render_table(
                        &["NAME", "VERSION", "VERIFIED", "MOUNTED", "MOUNT_PATH"],
                        &rows,
                    )
                })
            }
            super::SysextSubcommand::Mount {
                name,
                image,
                verity_hash,
                signature,
            } => {
                let sig_bytes = std::fs::read(&signature).map_err(|e| {
                    IbctlError::InvalidArgument(format!(
                        "read sysext signature '{}': {e}",
                        signature.display()
                    ))
                })?;
                let r = client
                    .mount_sysext(quatiara::v0::MountSysextRequest {
                        name,
                        image_path: image,
                        expected_verity_root_hash: verity_hash,
                        signature: sig_bytes,
                    })
                    .await?;
                let ext = r.sysext.unwrap_or_default();
                let view = serde_json::json!({
                    "name": ext.name,
                    "verified": ext.verified,
                    "mounted": ext.mounted,
                    "mount_path": ext.mount_path,
                    "saga_id": r.saga_id,
                });
                format_output(out, &view, || {
                    render_table(
                        &["NAME", "VERIFIED", "MOUNTED", "SAGA_ID"],
                        &[vec![
                            ext.name,
                            ext.verified.to_string(),
                            ext.mounted.to_string(),
                            r.saga_id,
                        ]],
                    )
                })
            }
            super::SysextSubcommand::Unmount { name } => {
                let r = client.unmount_sysext(name.clone()).await?;
                let view = serde_json::json!({
                    "name": name,
                    "unmounted": r.unmounted,
                    "saga_id": r.saga_id,
                });
                format_output(out, &view, || {
                    render_table(
                        &["NAME", "UNMOUNTED", "SAGA_ID"],
                        &[vec![name, r.unmounted.to_string(), r.saga_id]],
                    )
                })
            }
        },
    }
}

pub(super) async fn exec_aron(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: AronSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        AronSubcommand::Status => {
            let r = client.aron_status().await?;
            let view = AronStatusView {
                node_spiffe_path: r.node_spiffe_id.map_or_else(String::new, |s| s.path),
                tpm_resource_manager_ok: r.tpm_resource_manager_ok,
                spire_servers: r.spire_servers.len(),
                svid_expires_unix_ms: r.svid_expires_unix_ms,
            };
            format_output(out, &view, || {
                render_table(
                    &[
                        "NODE_SPIFFE",
                        "TPM_RM_OK",
                        "SPIRE_SERVERS",
                        "SVID_EXPIRES_MS",
                    ],
                    &[vec![
                        view.node_spiffe_path.clone(),
                        view.tpm_resource_manager_ok.to_string(),
                        view.spire_servers.to_string(),
                        view.svid_expires_unix_ms.to_string(),
                    ]],
                )
            })
        }
        AronSubcommand::Bundle {
            bundle_trust_domain,
        } => {
            let r = client.trust_bundle(bundle_trust_domain).await?;
            let total_bytes: usize = r.x509_authorities_der.iter().map(Vec::len).sum();
            let b64_authorities: Vec<String> = r
                .x509_authorities_der
                .iter()
                .map(|der| STANDARD.encode(der))
                .collect();
            let view = serde_json::json!({
                "trust_domain": r.trust_domain,
                "authorities": b64_authorities.len(),
                "authority_bytes": total_bytes,
                "sequence_number": r.sequence_number,
                "x509_authorities_b64": b64_authorities,
            });
            format_output(out, &view, || {
                render_table(
                    &["TRUST_DOMAIN", "AUTHORITIES", "SEQUENCE", "AUTHORITY_BYTES"],
                    &[vec![
                        r.trust_domain,
                        b64_authorities.len().to_string(),
                        r.sequence_number.to_string(),
                        total_bytes.to_string(),
                    ]],
                )
            })
        }
        AronSubcommand::Clock => {
            let r = client.clock_readiness().await?;
            let view = serde_json::json!({
                "synchronized": r.synchronized,
                "rtc_synced": r.rtc_synced,
                "estimated_offset_micros": r.estimated_offset_micros,
                "source_daemon": r.source_daemon,
                "nts_verified": r.nts_verified,
            });
            format_output(out, &view, || {
                render_table(
                    &[
                        "SYNCHRONIZED",
                        "RTC_SYNCED",
                        "NTS_VERIFIED",
                        "OFFSET_MICROS",
                        "SOURCE",
                    ],
                    &[vec![
                        r.synchronized.to_string(),
                        r.rtc_synced.to_string(),
                        r.nts_verified.to_string(),
                        r.estimated_offset_micros.to_string(),
                        r.source_daemon,
                    ]],
                )
            })
        }
        AronSubcommand::MintJwt {
            audiences,
            subject_cotis_id,
        } => {
            let r = client.mint_jwt(audiences, subject_cotis_id).await?;
            let spiffe_path = r.spiffe_id.map_or_else(String::new, |s| s.path);
            let view = serde_json::json!({
                "token": r.token,
                "spiffe_path": spiffe_path,
                "expires_unix_ms": r.expires_unix_ms,
            });
            format_output(out, &view, || {
                render_table(
                    &["SPIFFE_PATH", "EXPIRES_MS", "TOKEN"],
                    &[vec![spiffe_path, r.expires_unix_ms.to_string(), r.token]],
                )
            })
        }
        AronSubcommand::Quote {
            nonce,
            pcr_mask,
            no_verify,
            expected_pcr,
        } => {
            let nonce_bytes = match nonce {
                Some(hex) => {
                    parse_hex_bytes(&hex).map_err(|e| IbctlError::InvalidArgument(e.to_string()))?
                }
                None => aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
                    .map(|r| r.expose().to_vec())
                    .map_err(|e| {
                        IbctlError::InvalidArgument(format!("failed generating nonce: {e}"))
                    })?,
            };
            let mask = parse_pcr_mask(pcr_mask.as_deref())
                .map_err(|e| IbctlError::InvalidArgument(e.to_string()))?;
            let mut pinned = BTreeMap::new();
            for spec in &expected_pcr {
                let (idx, digest) = parse_expected_pcr_arg(spec)
                    .map_err(|e| IbctlError::InvalidArgument(e.to_string()))?;
                pinned.insert(idx, digest);
            }
            let r = client
                .attestation_quote(nonce_bytes.clone(), mask, "sha256".to_owned())
                .await?;
            let (verified, event_log_format, pcr_digest_hex) = if no_verify {
                (
                    false,
                    classify_tcg_event_log(&r.tcg_event_log),
                    String::new(),
                )
            } else {
                let summary = verify_quote_response(
                    &r,
                    &nonce_bytes,
                    mask,
                    (!pinned.is_empty()).then_some(&pinned),
                )
                .map_err(|e| {
                    IbctlError::InvalidArgument(format!("quote verification failed: {e}"))
                })?;
                (true, summary.event_log_format, summary.pcr_digest_hex)
            };
            let pcr_hex_map: BTreeMap<String, String> = r
                .pcr_values
                .iter()
                .map(|(k, v)| (k.to_string(), encode_hex(v)))
                .collect();
            let view = serde_json::json!({
                "verified": verified,
                "ak_key_id": r.ak_key_id,
                "signature_algorithm": r.signature_algorithm,
                "pcr_mask": format!("0x{:06x}", r.pcr_mask),
                "pcr_digest": pcr_digest_hex,
                "pcr_values": pcr_hex_map,
                "tcg_event_log_bytes": r.tcg_event_log.len(),
                "tcg_event_log_format": event_log_format,
                "quoted_unix_ms": r.quoted_unix_ms,
            });
            format_output(out, &view, || {
                render_table(
                    &[
                        "VERIFIED",
                        "AK_KEY_ID",
                        "PCR_MASK",
                        "PCR_COUNT",
                        "LOG_BYTES",
                        "QUOTED_MS",
                    ],
                    &[vec![
                        verified.to_string(),
                        r.ak_key_id,
                        format!("0x{:06x}", r.pcr_mask),
                        r.pcr_values.len().to_string(),
                        r.tcg_event_log.len().to_string(),
                        r.quoted_unix_ms.to_string(),
                    ]],
                )
            })
        }
    }
}
