// SPDX-License-Identifier: Apache-2.0
//! Node, Pisasu A/B update, and Aron identity/clock command handlers (`ibctl`).

use std::collections::BTreeMap;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::spiffe::SpiffeId as ValidatedSpiffeId;
use quatiara::v0::{
    BreakGlassApproval, ConfigDriftItem, NodeConfig, NodeConfigInterface, NodeConfigVolume,
    NodeConfigWireGuardPeer, SignedPolicyBundle, SpiffeId, SysctlEntry,
};
use serde::{Deserialize, Serialize};

use super::{AronSubcommand, NodeSubcommand, PisasuSubcommand};
use crate::attest::{
    classify_tcg_event_log, encode_hex, parse_expected_ak_arg, parse_expected_pcr_arg,
    parse_hex_bytes, parse_pcr_mask, verify_quote_response_with_ak,
};
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    RenderOptions, format_bytes_human, format_duration_human, format_health_state, format_output,
    format_output_with_wide, format_slot_id, format_unix_ms_rfc3339, render_table_with_options,
};
use crate::fsutil;

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum BytesOrBase64 {
    Base64(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SpiffeIdInput {
    Uri(String),
    Parts { trust_domain: String, path: String },
}

#[derive(Debug, Deserialize)]
struct SysctlEntryInput {
    key: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SysctlsInput {
    List(Vec<SysctlEntryInput>),
    Map(BTreeMap<String, String>),
}

impl Default for SysctlsInput {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

#[derive(Debug, Deserialize)]
struct NodeConfigInterfaceInput {
    name: String,
    #[serde(default)]
    mtu: u32,
    #[serde(default)]
    cidr_addrs: Vec<String>,
    #[serde(default)]
    vlan_id: u32,
    #[serde(default)]
    dhcp_v4: bool,
    #[serde(default)]
    slaac_v6: bool,
    #[serde(default)]
    dns_servers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct NodeConfigWireGuardPeerInput {
    interface_name: String,
    peer_public_key_b64: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    allowed_ips: Vec<String>,
    #[serde(default)]
    persistent_keepalive_secs: u32,
}

#[derive(Debug, Deserialize)]
struct NodeConfigVolumeInput {
    volume_id: String,
    size_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct BreakGlassApprovalInput {
    approver: Option<SpiffeIdInput>,
    key_id: String,
    ticket_id: String,
    approved_unix_ms: u64,
    #[serde(default)]
    signature: Option<BytesOrBase64>,
    #[serde(default)]
    signature_b64: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SignedPolicyBundleInput {
    revision: u64,
    policy_cedar: String,
    signer_key_id: String,
    #[serde(default)]
    signature_algorithm: String,
    #[serde(default)]
    signature: Option<BytesOrBase64>,
    #[serde(default)]
    signature_b64: Option<String>,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    #[serde(default)]
    break_glass_approvals: Vec<BreakGlassApprovalInput>,
}

#[derive(Debug, Deserialize)]
struct NodeConfigInput {
    schema_version: u64,
    node_id: String,
    trust_domain: String,
    #[serde(default)]
    sysctls: SysctlsInput,
    #[serde(default)]
    interfaces: Vec<NodeConfigInterfaceInput>,
    #[serde(default)]
    wireguard_peers: Vec<NodeConfigWireGuardPeerInput>,
    #[serde(default)]
    volumes: Vec<NodeConfigVolumeInput>,
    #[serde(default)]
    policy_bundle: Option<SignedPolicyBundleInput>,
}

fn decode_signature_bytes(
    sig: Option<BytesOrBase64>,
    sig_b64: Option<String>,
    label: &str,
) -> Result<Vec<u8>, IbctlError> {
    if let Some(b64) = sig_b64 {
        if sig.is_some() {
            return Err(IbctlError::InvalidArgument(format!(
                "{label}: specify either 'signature' or 'signature_b64', not both"
            )));
        }
        return STANDARD.decode(b64.trim()).map_err(|e| {
            IbctlError::InvalidArgument(format!("{label}: invalid base64 signature_b64: {e}"))
        });
    }
    match sig {
        Some(BytesOrBase64::Base64(s)) => STANDARD.decode(s.trim()).map_err(|e| {
            IbctlError::InvalidArgument(format!("{label}: invalid base64 signature: {e}"))
        }),
        Some(BytesOrBase64::Bytes(b)) => Ok(b),
        None => Ok(Vec::new()),
    }
}

fn convert_spiffe_input(input: SpiffeIdInput) -> Result<SpiffeId, IbctlError> {
    match input {
        SpiffeIdInput::Uri(raw) => {
            let parsed = ValidatedSpiffeId::parse(&raw).map_err(|e| {
                IbctlError::InvalidArgument(format!("invalid approver SPIFFE ID '{raw}': {e}"))
            })?;
            Ok(SpiffeId {
                trust_domain: parsed.trust_domain().to_owned(),
                path: parsed.path().to_owned(),
            })
        }
        SpiffeIdInput::Parts { trust_domain, path } => {
            let parsed = ValidatedSpiffeId::from_parts(trust_domain, path).map_err(|e| {
                IbctlError::InvalidArgument(format!("invalid approver SPIFFE ID parts: {e}"))
            })?;
            Ok(SpiffeId {
                trust_domain: parsed.trust_domain().to_owned(),
                path: parsed.path().to_owned(),
            })
        }
    }
}

fn convert_policy_bundle_input(
    input: SignedPolicyBundleInput,
) -> Result<SignedPolicyBundle, IbctlError> {
    let signature = decode_signature_bytes(input.signature, input.signature_b64, "policy_bundle")?;
    let mut break_glass_approvals = Vec::with_capacity(input.break_glass_approvals.len());
    for (idx, appr) in input.break_glass_approvals.into_iter().enumerate() {
        let approver = appr.approver.map(convert_spiffe_input).transpose()?;
        let appr_sig = decode_signature_bytes(
            appr.signature,
            appr.signature_b64,
            &format!("break_glass_approvals[{idx}]"),
        )?;
        break_glass_approvals.push(BreakGlassApproval {
            approver,
            key_id: appr.key_id,
            ticket_id: appr.ticket_id,
            approved_unix_ms: appr.approved_unix_ms,
            signature: appr_sig,
        });
    }
    Ok(SignedPolicyBundle {
        revision: input.revision,
        policy_cedar: input.policy_cedar,
        signer_key_id: input.signer_key_id,
        signature_algorithm: input.signature_algorithm,
        signature,
        issued_unix_ms: input.issued_unix_ms,
        expires_unix_ms: input.expires_unix_ms,
        break_glass_approvals,
    })
}

fn read_manifest_text(path: &Path) -> Result<String, IbctlError> {
    let buf = fsutil::read_regular_file_bounded(path, MAX_MANIFEST_BYTES, "manifest")?;
    String::from_utf8(buf).map_err(|e| {
        IbctlError::InvalidArgument(format!(
            "manifest '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

fn parse_manifest_by_path<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, IbctlError> {
    let text = read_manifest_text(path)?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let is_json = match ext.as_deref() {
        Some("json") => true,
        Some("toml") => false,
        _ => text.trim_start().starts_with('{'),
    };
    if is_json {
        serde_json::from_str::<T>(&text).map_err(|e| {
            IbctlError::InvalidArgument(format!(
                "failed parsing JSON manifest '{}': {e}",
                path.display()
            ))
        })
    } else {
        toml::from_str::<T>(&text).map_err(|e| {
            IbctlError::InvalidArgument(format!(
                "failed parsing TOML manifest '{}': {e}",
                path.display()
            ))
        })
    }
}

/// Loads and validates a TOML or JSON `NodeConfig` manifest from `path`.
pub(super) fn load_node_config_manifest(path: &Path) -> Result<NodeConfig, IbctlError> {
    let input: NodeConfigInput = parse_manifest_by_path(path)?;
    let sysctls = match input.sysctls {
        SysctlsInput::List(entries) => entries
            .into_iter()
            .map(|e| SysctlEntry {
                key: e.key,
                value: e.value,
            })
            .collect(),
        SysctlsInput::Map(map) => map
            .into_iter()
            .map(|(key, value)| SysctlEntry { key, value })
            .collect(),
    };
    let interfaces = input
        .interfaces
        .into_iter()
        .map(|i| NodeConfigInterface {
            name: i.name,
            mtu: i.mtu,
            cidr_addrs: i.cidr_addrs,
            vlan_id: i.vlan_id,
            dhcp_v4: i.dhcp_v4,
            slaac_v6: i.slaac_v6,
            dns_servers: i.dns_servers,
        })
        .collect();
    let wireguard_peers = input
        .wireguard_peers
        .into_iter()
        .map(|p| NodeConfigWireGuardPeer {
            interface_name: p.interface_name,
            peer_public_key_b64: p.peer_public_key_b64,
            endpoint: p.endpoint,
            allowed_ips: p.allowed_ips,
            persistent_keepalive_secs: p.persistent_keepalive_secs,
        })
        .collect();
    let volumes = input
        .volumes
        .into_iter()
        .map(|v| NodeConfigVolume {
            volume_id: v.volume_id,
            size_bytes: v.size_bytes,
        })
        .collect();
    let policy_bundle = input
        .policy_bundle
        .map(convert_policy_bundle_input)
        .transpose()?;
    Ok(NodeConfig {
        schema_version: input.schema_version,
        node_id: input.node_id,
        trust_domain: input.trust_domain,
        sysctls,
        interfaces,
        wireguard_peers,
        volumes,
        policy_bundle,
    })
}

/// Loads and validates a TOML or JSON `SignedPolicyBundle` manifest from `path`.
pub(super) fn load_policy_bundle_manifest(path: &Path) -> Result<SignedPolicyBundle, IbctlError> {
    let input: SignedPolicyBundleInput = parse_manifest_by_path(path)?;
    convert_policy_bundle_input(input)
}

#[derive(Serialize, PartialEq, Eq)]
struct DriftItemView {
    field_path: String,
    current_value: String,
    desired_value: String,
    action: String,
}

fn to_drift_views(drifts: Vec<ConfigDriftItem>) -> Vec<DriftItemView> {
    drifts
        .into_iter()
        .map(|d| DriftItemView {
            field_path: d.field_path,
            current_value: d.current_value,
            desired_value: d.desired_value,
            action: d.action,
        })
        .collect()
}

fn render_drift_table(drifts: &[DriftItemView], opts: RenderOptions) -> String {
    let rows: Vec<Vec<String>> = drifts
        .iter()
        .map(|d| {
            vec![
                d.field_path.clone(),
                d.action.clone(),
                d.current_value.clone(),
                d.desired_value.clone(),
            ]
        })
        .collect();
    render_table_with_options(&["FIELD_PATH", "ACTION", "CURRENT", "DESIRED"], &rows, opts)
}

pub(super) async fn exec_diff(
    client: &IbitusClient,
    opts: RenderOptions,
    file: &Path,
) -> Result<String, IbctlError> {
    let desired = load_node_config_manifest(file)?;
    let r = client.diff_node_config(desired).await?;
    let drifts = to_drift_views(r.drifts);
    let view = serde_json::json!({
        "in_sync": r.in_sync,
        "drifts": drifts,
    });
    format_output(opts.format, &view, || {
        if drifts.is_empty() {
            render_table_with_options(
                &["IN_SYNC", "DRIFTS"],
                &[vec![r.in_sync.to_string(), "0".to_owned()]],
                opts,
            )
        } else {
            render_drift_table(&drifts, opts)
        }
    })
}

pub(super) async fn exec_apply(
    client: &IbitusClient,
    opts: RenderOptions,
    file: &Path,
    show_diff: bool,
    dry_run: bool,
) -> Result<String, IbctlError> {
    let desired = load_node_config_manifest(file)?;
    let pre_diff = if show_diff {
        let diff_resp = client.diff_node_config(desired.clone()).await?;
        let pre_views = to_drift_views(diff_resp.drifts);
        Some((diff_resp.in_sync, pre_views))
    } else {
        None
    };
    let r = client.apply_node_config(desired, dry_run).await?;
    let drifts = to_drift_views(r.drifts);
    let view = if let Some((in_sync, ref pre_views)) = pre_diff {
        if pre_views == &drifts {
            serde_json::json!({
                "in_sync": in_sync,
                "applied": r.applied,
                "dry_run": dry_run,
                "saga_id": r.saga_id,
                "drifts": drifts,
            })
        } else {
            serde_json::json!({
                "in_sync": in_sync,
                "pre_diff_drifts": pre_views,
                "applied": r.applied,
                "dry_run": dry_run,
                "saga_id": r.saga_id,
                "drifts": drifts,
            })
        }
    } else {
        serde_json::json!({
            "applied": r.applied,
            "dry_run": dry_run,
            "saga_id": r.saga_id,
            "drifts": drifts,
        })
    };
    format_output(opts.format, &view, || {
        let summary = render_table_with_options(
            &["APPLIED", "DRY_RUN", "SAGA_ID", "DRIFT_COUNT"],
            &[vec![
                r.applied.to_string(),
                dry_run.to_string(),
                if r.saga_id.is_empty() {
                    "-".to_owned()
                } else {
                    r.saga_id.clone()
                },
                drifts.len().to_string(),
            ]],
            opts,
        );
        if let Some((in_sync, ref pre_views)) = pre_diff {
            let pre_body = if pre_views.is_empty() {
                render_table_with_options(
                    &["IN_SYNC", "DRIFTS"],
                    &[vec![in_sync.to_string(), "0".to_owned()]],
                    opts,
                )
            } else {
                render_drift_table(pre_views, opts)
            };
            let post_section = if !drifts.is_empty() && &drifts != pre_views {
                format!("\n{}", render_drift_table(&drifts, opts))
            } else {
                String::new()
            };
            format!("PRE-APPLY DIFF (in_sync={in_sync})\n{pre_body}\n\n{summary}{post_section}")
        } else if drifts.is_empty() {
            summary
        } else {
            format!("{summary}\n{}", render_drift_table(&drifts, opts))
        }
    })
}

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
    trust_domain: String,
    node_spiffe_path: String,
    tpm_resource_manager_ok: bool,
    spire_servers: usize,
    svid_expires_unix_ms: u64,
}

fn render_table_with_wide_cols_health(view: &NodeHealthView, opts: RenderOptions) -> String {
    render_table_with_options(
        &[
            "STATE",
            "CLOCK_SYNC",
            "DM_VERITY",
            "WATCHDOG",
            "LAST_PET",
            "IPISD_RSS",
            "IPISD_RSS_BYTES",
            "MESSAGE",
        ],
        &[vec![
            view.state.to_owned(),
            view.clock_synchronized.to_string(),
            view.dm_verity_enforced.to_string(),
            view.watchdog_healthy.to_string(),
            format_unix_ms_rfc3339(view.watchdog_last_pet_unix_ms),
            format_bytes_human(view.ipisd_rss_bytes),
            view.ipisd_rss_bytes.to_string(),
            view.message.clone(),
        ]],
        opts,
    )
}

pub(super) async fn exec_node(
    client: &IbitusClient,
    opts: RenderOptions,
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
            format_output_with_wide(
                opts,
                &view,
                || {
                    render_table_with_options(
                        &[
                            "NODE_ID",
                            "TRUST_DOMAIN",
                            "ARCH",
                            "KERNEL",
                            "UPTIME",
                            "SLOT",
                            "OS_VERSION",
                            "SECURE_BOOT",
                            "TPM",
                        ],
                        &[vec![
                            view.node_id.clone(),
                            view.trust_domain.clone(),
                            view.architecture.clone(),
                            view.kernel_release.clone(),
                            format_duration_human(view.uptime_seconds),
                            view.active_slot.to_owned(),
                            view.os_version.clone(),
                            view.secure_boot_enabled.to_string(),
                            view.tpm_ready.to_string(),
                        ]],
                        opts,
                    )
                },
                || {
                    render_table_with_options(
                        &[
                            "NODE_ID",
                            "TRUST_DOMAIN",
                            "ARCH",
                            "KERNEL",
                            "UPTIME",
                            "UPTIME_SECS",
                            "SLOT",
                            "OS_VERSION",
                            "SECURE_BOOT",
                            "TPM",
                        ],
                        &[vec![
                            view.node_id.clone(),
                            view.trust_domain.clone(),
                            view.architecture.clone(),
                            view.kernel_release.clone(),
                            format_duration_human(view.uptime_seconds),
                            view.uptime_seconds.to_string(),
                            view.active_slot.to_owned(),
                            view.os_version.clone(),
                            view.secure_boot_enabled.to_string(),
                            view.tpm_ready.to_string(),
                        ]],
                        opts,
                    )
                },
            )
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
            format_output_with_wide(
                opts,
                &view,
                || {
                    render_table_with_options(
                        &[
                            "STATE",
                            "CLOCK_SYNC",
                            "DM_VERITY",
                            "WATCHDOG",
                            "IPISD_RSS",
                            "MESSAGE",
                        ],
                        &[vec![
                            view.state.to_owned(),
                            view.clock_synchronized.to_string(),
                            view.dm_verity_enforced.to_string(),
                            view.watchdog_healthy.to_string(),
                            format_bytes_human(view.ipisd_rss_bytes),
                            view.message.clone(),
                        ]],
                        opts,
                    )
                },
                || render_table_with_wide_cols_health(&view, opts),
            )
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
            format_output(opts.format, &view, || {
                render_table_with_options(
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
                    opts,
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
            format_output_with_wide(
                opts,
                &views,
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|c| {
                            vec![
                                c.name.clone(),
                                c.running.to_string(),
                                c.pid.to_string(),
                                c.restart_count.to_string(),
                                format_bytes_human(c.memory_current_bytes),
                                c.health.to_owned(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["NAME", "RUNNING", "PID", "RESTARTS", "MEMORY", "HEALTH"],
                        &rows,
                        opts,
                    )
                },
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|c| {
                            vec![
                                c.name.clone(),
                                c.running.to_string(),
                                c.pid.to_string(),
                                c.restart_count.to_string(),
                                format_bytes_human(c.memory_current_bytes),
                                c.memory_current_bytes.to_string(),
                                c.health.to_owned(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &[
                            "NAME",
                            "RUNNING",
                            "PID",
                            "RESTARTS",
                            "MEMORY",
                            "MEMORY_BYTES",
                            "HEALTH",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        NodeSubcommand::Inventory => {
            let r = client.hardware_inventory().await?;
            let smbios = r.smbios.unwrap_or_default();
            let cpu = r.cpu.unwrap_or_default();
            let view = serde_json::json!({
                "smbios": {
                    "manufacturer": smbios.manufacturer,
                    "product_name": smbios.product_name,
                    "serial_number": smbios.serial_number,
                    "bios_version": smbios.bios_version,
                    "board_name": smbios.board_name,
                },
                "cpu": {
                    "model_name": cpu.model_name,
                    "logical_cpus": cpu.logical_cpus,
                    "physical_cores": cpu.physical_cores,
                    "sockets": cpu.sockets,
                    "numa_nodes": cpu.numa_nodes,
                },
                "memory_total_bytes": r.memory_total_bytes,
                "pci_devices": r.pci_devices.len(),
                "nics": r.nics.iter().map(|n| serde_json::json!({
                    "name": n.name,
                    "pci_address": n.pci_address,
                    "mac_address": n.mac_address,
                    "speed_mbps": n.speed_mbps,
                    "link_up": n.link_up,
                    "sriov_total_vfs": n.sriov_total_vfs,
                    "sriov_num_vfs": n.sriov_num_vfs,
                    "numa_node": n.numa_node,
                })).collect::<Vec<_>>(),
                "nvme_devices": r.nvme_devices.iter().map(|d| serde_json::json!({
                    "controller_name": d.controller_name,
                    "pci_address": d.pci_address,
                    "model": d.model,
                    "firmware_version": d.firmware_version,
                    "serial": d.serial,
                    "capacity_bytes": d.capacity_bytes,
                    "namespace_count": d.namespace_count,
                    "numa_node": d.numa_node,
                })).collect::<Vec<_>>(),
            });
            format_output_with_wide(
                opts,
                &view,
                || {
                    render_table_with_options(
                        &[
                            "PRODUCT",
                            "CPU_MODEL",
                            "LOGICAL_CPUS",
                            "MEMORY",
                            "PCI",
                            "NICS",
                            "NVME",
                        ],
                        &[vec![
                            smbios.product_name.clone(),
                            cpu.model_name.clone(),
                            cpu.logical_cpus.to_string(),
                            format_bytes_human(r.memory_total_bytes),
                            r.pci_devices.len().to_string(),
                            r.nics.len().to_string(),
                            r.nvme_devices.len().to_string(),
                        ]],
                        opts,
                    )
                },
                || {
                    render_table_with_options(
                        &[
                            "MANUFACTURER",
                            "PRODUCT",
                            "BIOS",
                            "CPU_MODEL",
                            "CORES",
                            "SOCKETS",
                            "NUMA",
                            "MEMORY_BYTES",
                            "PCI",
                            "NICS",
                            "NVME",
                        ],
                        &[vec![
                            smbios.manufacturer.clone(),
                            smbios.product_name.clone(),
                            smbios.bios_version.clone(),
                            cpu.model_name.clone(),
                            cpu.physical_cores.to_string(),
                            cpu.sockets.to_string(),
                            cpu.numa_nodes.to_string(),
                            r.memory_total_bytes.to_string(),
                            r.pci_devices.len().to_string(),
                            r.nics.len().to_string(),
                            r.nvme_devices.len().to_string(),
                        ]],
                        opts,
                    )
                },
            )
        }
        NodeSubcommand::Topology => {
            let r = client.topology().await?;
            let items: Vec<serde_json::Value> = r
                .numa_nodes
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "node_id": n.node_id,
                        "cpu_ids": n.cpu_ids,
                        "memory_bytes": n.memory_bytes,
                        "distances": n.distances.iter().map(|d| serde_json::json!({
                            "target_node": d.target_node,
                            "distance": d.distance,
                        })).collect::<Vec<_>>(),
                        "pci_addresses": n.pci_addresses,
                    })
                })
                .collect();
            format_output_with_wide(
                opts,
                &items,
                || {
                    let rows: Vec<Vec<String>> = r
                        .numa_nodes
                        .iter()
                        .map(|n| {
                            vec![
                                n.node_id.to_string(),
                                n.cpu_ids.len().to_string(),
                                format_bytes_human(n.memory_bytes),
                                n.pci_addresses.len().to_string(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["NUMA_NODE", "CPUS", "MEMORY", "PCI_DEVS"],
                        &rows,
                        opts,
                    )
                },
                || {
                    let rows: Vec<Vec<String>> = r
                        .numa_nodes
                        .iter()
                        .map(|n| {
                            let cpu_list = n
                                .cpu_ids
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(",");
                            let dists = n
                                .distances
                                .iter()
                                .map(|d| format!("{}:{}", d.target_node, d.distance))
                                .collect::<Vec<_>>()
                                .join(",");
                            vec![
                                n.node_id.to_string(),
                                cpu_list,
                                n.memory_bytes.to_string(),
                                dists,
                                n.pci_addresses.join(","),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &[
                            "NUMA_NODE",
                            "CPU_IDS",
                            "MEMORY_BYTES",
                            "DISTANCES",
                            "PCI_ADDRESSES",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        NodeSubcommand::Reboot {
            reason,
            force,
            yes: _,
            dry_run: _,
        } => {
            let r = client.reboot(reason, force).await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["ACCEPTED", "SAGA_ID"],
                    &[vec![r.accepted.to_string(), r.saga_id]],
                    opts,
                )
            })
        }
        NodeSubcommand::Shutdown {
            reason,
            force,
            yes: _,
            dry_run: _,
        } => {
            let r = client.shutdown(reason, force).await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["ACCEPTED", "SAGA_ID"],
                    &[vec![r.accepted.to_string(), r.saga_id]],
                    opts,
                )
            })
        }
        NodeSubcommand::Reset(args) => {
            if args.confirm_token.trim().is_empty() {
                return Err(IbctlError::InvalidArgument(
                    "--confirm-token must not be empty (expected RESET:<node_id>)".to_owned(),
                ));
            }
            let wipe_state = args.effective_wipe_state();
            let clear_tpm_seal = args.effective_clear_tpm_seal();
            let r = client
                .reset_node(quatiara::v0::ResetNodeRequest {
                    wipe_state_partition: wipe_state,
                    clear_tpm_seal,
                    reboot_to_maintenance: args.reboot_to_maintenance,
                    confirmation_token: args.confirm_token,
                    reason: args.reason,
                })
                .await?;
            let view = serde_json::json!({
                "accepted": r.accepted,
                "saga_id": r.saga_id,
                "wipe_state": wipe_state,
                "clear_tpm_seal": clear_tpm_seal,
                "reboot_to_maintenance": args.reboot_to_maintenance,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["ACCEPTED", "SAGA_ID", "MAINTENANCE"],
                    &[vec![
                        r.accepted.to_string(),
                        r.saga_id,
                        args.reboot_to_maintenance.to_string(),
                    ]],
                    opts,
                )
            })
        }
        NodeSubcommand::InstallPolicy { file, dry_run } => {
            let bundle = load_policy_bundle_manifest(&file)?;
            let r = client.install_policy_bundle(bundle, dry_run).await?;
            let view = serde_json::json!({
                "installed": r.installed,
                "dry_run": dry_run,
                "active_revision": r.active_revision,
                "saga_id": r.saga_id,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["INSTALLED", "DRY_RUN", "ACTIVE_REVISION", "SAGA_ID"],
                    &[vec![
                        r.installed.to_string(),
                        dry_run.to_string(),
                        r.active_revision.to_string(),
                        if r.saga_id.is_empty() {
                            "-".to_owned()
                        } else {
                            r.saga_id
                        },
                    ]],
                    opts,
                )
            })
        }
    }
}

pub(super) async fn exec_pisasu(
    client: &IbitusClient,
    opts: RenderOptions,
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
            format_output_with_wide(
                opts,
                &view,
                || {
                    let rows: Vec<Vec<String>> = view
                        .slots
                        .iter()
                        .map(|s| {
                            let short_hash = if s.verity_root_hash.len() > 16 {
                                format!("{}...", &s.verity_root_hash[..16])
                            } else {
                                s.verity_root_hash.clone()
                            };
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
                                short_hash,
                            ]
                        })
                        .collect();
                    render_table_with_options(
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
                        opts,
                    )
                },
                || {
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
                                view.active_slot.to_owned(),
                                s.os_version.clone(),
                                s.boot_attempts_remaining.to_string(),
                                s.verity_root_hash.clone(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &[
                            "SLOT",
                            "ACTIVE",
                            "BOOTABLE",
                            "CONFIRMED",
                            "ACTIVE_SLOT",
                            "OS_VERSION",
                            "ATTEMPTS",
                            "VERITY_HASH",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        PisasuSubcommand::ConfirmBoot { notes } => {
            let r = client.confirm_boot_health(notes).await?;
            let slot = format_slot_id(r.confirmed_slot);
            let view = serde_json::json!({
                "confirmed_slot": slot,
                "saga_id": r.saga_id,
                "confirmed": r.confirmed,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["CONFIRMED_SLOT", "CONFIRMED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.confirmed.to_string(), r.saga_id]],
                    opts,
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
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["TARGET_SLOT", "STAGED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.staged.to_string(), r.saga_id]],
                    opts,
                )
            })
        }
        PisasuSubcommand::Commit {
            saga_id,
            reboot,
            yes: _,
            dry_run: _,
        } => {
            let r = client.commit_update(saga_id, reboot).await?;
            let slot = format_slot_id(r.next_boot_slot);
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "next_boot_slot": slot,
                "committed": r.committed,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["NEXT_BOOT_SLOT", "COMMITTED", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.committed.to_string(), r.saga_id]],
                    opts,
                )
            })
        }
        PisasuSubcommand::Rollback {
            reason,
            yes: _,
            dry_run: _,
        } => {
            let r = client.rollback_update(reason).await?;
            let slot = format_slot_id(r.restored_slot);
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "restored_slot": slot,
                "rolled_back": r.rolled_back,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["RESTORED_SLOT", "ROLLED_BACK", "SAGA_ID"],
                    &[vec![slot.to_owned(), r.rolled_back.to_string(), r.saga_id]],
                    opts,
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
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["SAGA_ID", "STATE", "STEPS", "LAST_ERROR"],
                    &[vec![
                        r.saga_id,
                        r.state,
                        r.completed_steps.len().to_string(),
                        r.last_error,
                    ]],
                    opts,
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
                format_output_with_wide(
                    opts,
                    &items,
                    || {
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
                        render_table_with_options(
                            &["NAME", "VERSION", "VERIFIED", "MOUNTED", "MOUNT_PATH"],
                            &rows,
                            opts,
                        )
                    },
                    || {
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
                                    e.verity_root_hash.clone(),
                                ]
                            })
                            .collect();
                        render_table_with_options(
                            &[
                                "NAME",
                                "VERSION",
                                "VERIFIED",
                                "MOUNTED",
                                "MOUNT_PATH",
                                "VERITY_HASH",
                            ],
                            &rows,
                            opts,
                        )
                    },
                )
            }
            super::SysextSubcommand::Mount {
                name,
                image,
                verity_hash,
                signature,
            } => {
                let sig_bytes = read_bounded_signature_file(&signature)?;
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
                format_output(opts.format, &view, || {
                    render_table_with_options(
                        &["NAME", "VERIFIED", "MOUNTED", "SAGA_ID"],
                        &[vec![
                            ext.name,
                            ext.verified.to_string(),
                            ext.mounted.to_string(),
                            r.saga_id,
                        ]],
                        opts,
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
                format_output(opts.format, &view, || {
                    render_table_with_options(
                        &["NAME", "UNMOUNTED", "SAGA_ID"],
                        &[vec![name, r.unmounted.to_string(), r.saga_id]],
                        opts,
                    )
                })
            }
        },
    }
}

const MAX_SYSEXT_SIGNATURE_BYTES: usize = 4 * 1024;

fn read_bounded_signature_file(path: &Path) -> Result<Vec<u8>, IbctlError> {
    let buf =
        fsutil::read_regular_file_bounded(path, MAX_SYSEXT_SIGNATURE_BYTES, "sysext signature")?;
    if buf.is_empty() {
        return Err(IbctlError::InvalidArgument(format!(
            "sysext signature '{}' must be 1..={MAX_SYSEXT_SIGNATURE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

pub(super) async fn exec_aron(
    client: &IbitusClient,
    opts: RenderOptions,
    cmd: AronSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        AronSubcommand::Status => {
            let r = client.aron_status().await?;
            let (trust_domain, node_spiffe_path) = match r.node_spiffe_id {
                Some(s) => (s.trust_domain, s.path),
                None => (String::new(), String::new()),
            };
            let view = AronStatusView {
                trust_domain,
                node_spiffe_path,
                tpm_resource_manager_ok: r.tpm_resource_manager_ok,
                spire_servers: r.spire_servers.len(),
                svid_expires_unix_ms: r.svid_expires_unix_ms,
            };
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &[
                        "TRUST_DOMAIN",
                        "NODE_SPIFFE",
                        "TPM_RM_OK",
                        "SPIRE_SERVERS",
                        "SVID_EXPIRES",
                    ],
                    &[vec![
                        if view.trust_domain.is_empty() {
                            "-".to_owned()
                        } else {
                            view.trust_domain.clone()
                        },
                        view.node_spiffe_path.clone(),
                        view.tpm_resource_manager_ok.to_string(),
                        view.spire_servers.to_string(),
                        format_unix_ms_rfc3339(view.svid_expires_unix_ms),
                    ]],
                    opts,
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
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["TRUST_DOMAIN", "AUTHORITIES", "SEQUENCE", "AUTHORITY_SIZE"],
                    &[vec![
                        r.trust_domain,
                        b64_authorities.len().to_string(),
                        r.sequence_number.to_string(),
                        format_bytes_human(u64::try_from(total_bytes).unwrap_or(u64::MAX)),
                    ]],
                    opts,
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
            format_output(opts.format, &view, || {
                render_table_with_options(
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
                    opts,
                )
            })
        }
        AronSubcommand::MintJwt {
            audiences,
            subject_cotis_id,
            raw,
        } => {
            let r = client.mint_jwt(audiences, subject_cotis_id).await?;
            if raw {
                return Ok(r.token);
            }
            let spiffe_path = r.spiffe_id.map_or_else(String::new, |s| s.path);
            let view = serde_json::json!({
                "token": r.token,
                "spiffe_path": spiffe_path,
                "expires_unix_ms": r.expires_unix_ms,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["SPIFFE_PATH", "EXPIRES", "TOKEN"],
                    &[vec![
                        spiffe_path,
                        format_unix_ms_rfc3339(r.expires_unix_ms),
                        r.token,
                    ]],
                    opts,
                )
            })
        }
        AronSubcommand::Quote {
            nonce,
            pcr_mask,
            no_verify,
            expected_pcr,
            expected_ak,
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
            let pinned_ak = expected_ak
                .as_deref()
                .map(parse_expected_ak_arg)
                .transpose()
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
                let summary = verify_quote_response_with_ak(
                    &r,
                    &nonce_bytes,
                    mask,
                    (!pinned.is_empty()).then_some(&pinned),
                    pinned_ak.as_deref(),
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
            let digest_cell = if pcr_digest_hex.is_empty() {
                "-".to_owned()
            } else {
                pcr_digest_hex
            };
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &[
                        "VERIFIED",
                        "AK_KEY_ID",
                        "PCR_MASK",
                        "PCR_DIGEST",
                        "PCR_COUNT",
                        "LOG_SIZE",
                        "QUOTED",
                    ],
                    &[vec![
                        verified.to_string(),
                        r.ak_key_id,
                        format!("0x{:06x}", r.pcr_mask),
                        digest_cell,
                        r.pcr_values.len().to_string(),
                        format_bytes_human(
                            u64::try_from(r.tcg_event_log.len()).unwrap_or(u64::MAX),
                        ),
                        format_unix_ms_rfc3339(r.quoted_unix_ms),
                    ]],
                    opts,
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_toml_and_json_node_config_and_policy_bundle_manifests() {
        let dir = tempdir().unwrap();

        let toml_path = dir.path().join("node.toml");
        let sig_b64 = STANDARD.encode(b"sig-bytes");
        let appr_sig_b64 = STANDARD.encode(b"appr-sig");
        fs::write(
            &toml_path,
            format!(
                r#"
schema_version = 1
node_id = "node-01"
trust_domain = "ibitus.internal"

[[sysctls]]
key = "net.core.somaxconn"
value = "4096"

[[interfaces]]
name = "eth0"
mtu = 1500
cidr_addrs = ["10.0.2.15/24"]
dhcp_v4 = true

[[volumes]]
volume_id = "vol-data"
size_bytes = 1048576

[policy_bundle]
revision = 2
policy_cedar = "permit(principal, action, resource);"
signer_key_id = "pol-k1"
signature_algorithm = "ed25519"
signature = "{sig_b64}"
issued_unix_ms = 100
expires_unix_ms = 200

[[policy_bundle.break_glass_approvals]]
approver = "spiffe://ibitus.internal/role/operator/alice"
key_id = "op-alice"
ticket_id = "INC-10"
approved_unix_ms = 150
signature_b64 = "{appr_sig_b64}"
"#
            ),
        )
        .unwrap();

        let cfg_toml = load_node_config_manifest(&toml_path).unwrap();
        assert_eq!(cfg_toml.node_id, "node-01");
        assert_eq!(cfg_toml.sysctls.len(), 1);
        assert_eq!(cfg_toml.sysctls[0].key, "net.core.somaxconn");
        assert_eq!(cfg_toml.interfaces.len(), 1);
        assert_eq!(cfg_toml.volumes[0].volume_id, "vol-data");
        let pb = cfg_toml.policy_bundle.unwrap();
        assert_eq!(pb.signature, b"sig-bytes");
        assert_eq!(
            pb.break_glass_approvals[0].approver.as_ref().unwrap().path,
            "/role/operator/alice"
        );
        assert_eq!(pb.break_glass_approvals[0].signature, b"appr-sig");

        // JSON manifest + map-style sysctls also parse cleanly.
        let json_path = dir.path().join("node.json");
        fs::write(
            &json_path,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "node_id": "node-02",
                "trust_domain": "ibitus.internal",
                "sysctls": { "vm.swappiness": "10" }
            }))
            .unwrap(),
        )
        .unwrap();
        let cfg_json = load_node_config_manifest(&json_path).unwrap();
        assert_eq!(cfg_json.sysctls[0].key, "vm.swappiness");
        assert_eq!(cfg_json.sysctls[0].value, "10");

        // Standalone policy bundle TOML + symlink refusal.
        let bundle_path = dir.path().join("bundle.toml");
        fs::write(
            &bundle_path,
            format!(
                r#"
revision = 5
policy_cedar = "permit(principal, action, resource);"
signer_key_id = "pol-k1"
signature = "{sig_b64}"
issued_unix_ms = 10
expires_unix_ms = 90
"#
            ),
        )
        .unwrap();
        let bundle = load_policy_bundle_manifest(&bundle_path).unwrap();
        assert_eq!(bundle.revision, 5);
        assert_eq!(bundle.signature, b"sig-bytes");

        let sym_path = dir.path().join("sym.toml");
        symlink(&bundle_path, &sym_path).unwrap();
        assert!(load_policy_bundle_manifest(&sym_path).is_err());

        // Bounded sysext signature reader rejects symlink, empty, and > 4 KiB files.
        let sig_ok = dir.path().join("ok.sig");
        fs::write(&sig_ok, [0x42u8; 64]).unwrap();
        assert_eq!(read_bounded_signature_file(&sig_ok).unwrap().len(), 64);

        let sig_sym = dir.path().join("sym.sig");
        symlink(&sig_ok, &sig_sym).unwrap();
        assert!(read_bounded_signature_file(&sig_sym).is_err());

        let sig_empty = dir.path().join("empty.sig");
        fs::write(&sig_empty, []).unwrap();
        assert!(read_bounded_signature_file(&sig_empty).is_err());

        let sig_big = dir.path().join("big.sig");
        fs::write(&sig_big, vec![0xAAu8; MAX_SYSEXT_SIGNATURE_BYTES + 1]).unwrap();
        assert!(read_bounded_signature_file(&sig_big).is_err());
    }
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod node_extra_tests;
