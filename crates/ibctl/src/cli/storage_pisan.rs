// SPDX-License-Identifier: Apache-2.0
//! Storage and Pisan networking command handlers (`ibctl`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::{
    BondConfig, BondMode, BondXmitHashPolicy, BridgeConfig, ConfigureInterfaceRequest,
    ConfigureWireGuardPeerRequest, LinkKind, StaticRoute, VrfConfig,
};
use serde::Serialize;

use super::{
    PisanConfigureArgs, PisanInterfaceSubcommand, PisanSubcommand, PisanWireguardSubcommand,
    PullImageArgs, StorageImageSubcommand, StorageSubcommand, StorageVolumeSubcommand,
    WireguardPeerArgs,
};
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    RenderOptions, format_bytes_human, format_output, format_output_with_wide,
    format_unix_ms_rfc3339, render_table_with_options,
};
use crate::fsutil;

const MAX_WRAPPING_PUBKEY_BYTES: usize = 16_384;
const MAX_COSIGN_PUBKEY_BYTES: usize = 16_384;

#[derive(Serialize)]
struct StorageStatusView {
    encrypted: bool,
    tpm_pcr_sealed: bool,
    total_bytes: u64,
    free_bytes: u64,
    filesystem: String,
    tpm_pcr_indices: Vec<u32>,
    recovery_key_escrowed: bool,
    luks_uuid: String,
}

#[derive(Serialize)]
struct VolumeView {
    volume_id: String,
    size_bytes: u64,
    mount_path: String,
    encrypted: bool,
}

#[derive(Serialize)]
struct ImageView {
    image_ref: String,
    digest_sha256: String,
    size_bytes: u64,
    pulled_unix_ms: u64,
    signature_verified: bool,
    verified_signer: String,
}

#[derive(Serialize)]
struct InterfaceView {
    name: String,
    ifindex: u32,
    up: bool,
    mtu: u32,
    cidr_addrs: Vec<String>,
}

pub(super) async fn exec_storage(
    client: &IbitusClient,
    opts: RenderOptions,
    cmd: StorageSubcommand,
) -> Result<String, IbctlError> {
    let cmd = match cmd {
        StorageSubcommand::Volume(v) => match v.command {
            StorageVolumeSubcommand::List => StorageSubcommand::Volumes,
            StorageVolumeSubcommand::Create { name, size_bytes } => {
                StorageSubcommand::CreateVolume { name, size_bytes }
            }
            StorageVolumeSubcommand::Delete { name, yes, dry_run } => {
                StorageSubcommand::DeleteVolume { name, yes, dry_run }
            }
        },
        StorageSubcommand::Image(i) => match i.command {
            StorageImageSubcommand::List => StorageSubcommand::Images,
            StorageImageSubcommand::Pull(p) => StorageSubcommand::PullImage(p),
            StorageImageSubcommand::Prune { all, yes, dry_run } => {
                StorageSubcommand::PruneImages { all, yes, dry_run }
            }
            StorageImageSubcommand::Remove {
                image_ref,
                yes,
                dry_run,
            } => StorageSubcommand::RemoveImage {
                image_ref,
                yes,
                dry_run,
            },
        },
        other => other,
    };
    match cmd {
        StorageSubcommand::Status => {
            let r = client.storage_status().await?;
            let view = StorageStatusView {
                encrypted: r.encrypted,
                tpm_pcr_sealed: r.tpm_pcr_sealed,
                total_bytes: r.total_bytes,
                free_bytes: r.free_bytes,
                filesystem: r.filesystem,
                tpm_pcr_indices: r.tpm_pcr_indices,
                recovery_key_escrowed: r.recovery_key_escrowed,
                luks_uuid: r.luks_uuid,
            };
            format_output_with_wide(
                opts,
                &view,
                || {
                    render_table_with_options(
                        &[
                            "FILESYSTEM",
                            "ENCRYPTED",
                            "TPM_SEALED",
                            "ESCROWED",
                            "LUKS_UUID",
                            "TOTAL",
                            "FREE",
                        ],
                        &[vec![
                            view.filesystem.clone(),
                            view.encrypted.to_string(),
                            view.tpm_pcr_sealed.to_string(),
                            view.recovery_key_escrowed.to_string(),
                            if view.luks_uuid.is_empty() {
                                "-".to_owned()
                            } else {
                                view.luks_uuid.clone()
                            },
                            format_bytes_human(view.total_bytes),
                            format_bytes_human(view.free_bytes),
                        ]],
                        opts,
                    )
                },
                || {
                    let pcrs = if view.tpm_pcr_indices.is_empty() {
                        "-".to_owned()
                    } else {
                        view.tpm_pcr_indices
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    render_table_with_options(
                        &[
                            "FILESYSTEM",
                            "ENCRYPTED",
                            "TPM_SEALED",
                            "TPM_PCRS",
                            "ESCROWED",
                            "LUKS_UUID",
                            "TOTAL",
                            "TOTAL_BYTES",
                            "FREE",
                            "FREE_BYTES",
                        ],
                        &[vec![
                            view.filesystem.clone(),
                            view.encrypted.to_string(),
                            view.tpm_pcr_sealed.to_string(),
                            pcrs,
                            view.recovery_key_escrowed.to_string(),
                            if view.luks_uuid.is_empty() {
                                "-".to_owned()
                            } else {
                                view.luks_uuid.clone()
                            },
                            format_bytes_human(view.total_bytes),
                            view.total_bytes.to_string(),
                            format_bytes_human(view.free_bytes),
                            view.free_bytes.to_string(),
                        ]],
                        opts,
                    )
                },
            )
        }
        StorageSubcommand::Usage => {
            let r = client.storage_disk_usage().await?;
            let layers: Vec<serde_json::Value> = r
                .layers
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "digest_sha256": l.digest_sha256,
                        "size_bytes": l.size_bytes,
                        "ref_count": l.ref_count,
                    })
                })
                .collect();
            let view = serde_json::json!({
                "total_bytes": r.total_bytes,
                "used_bytes": r.used_bytes,
                "free_bytes": r.free_bytes,
                "image_store_bytes": r.image_store_bytes,
                "unique_layer_bytes": r.unique_layer_bytes,
                "layers": layers,
            });
            format_output_with_wide(
                opts,
                &view,
                || {
                    render_table_with_options(
                        &[
                            "TOTAL",
                            "USED",
                            "FREE",
                            "IMAGE_STORE",
                            "UNIQUE_LAYERS",
                            "LAYER_COUNT",
                        ],
                        &[vec![
                            format_bytes_human(r.total_bytes),
                            format_bytes_human(r.used_bytes),
                            format_bytes_human(r.free_bytes),
                            format_bytes_human(r.image_store_bytes),
                            format_bytes_human(r.unique_layer_bytes),
                            r.layers.len().to_string(),
                        ]],
                        opts,
                    )
                },
                || {
                    let mut rows = vec![vec![
                        "SUMMARY".to_owned(),
                        format_bytes_human(r.total_bytes),
                        r.used_bytes.to_string(),
                        r.free_bytes.to_string(),
                        r.image_store_bytes.to_string(),
                        r.unique_layer_bytes.to_string(),
                    ]];
                    for l in &r.layers {
                        rows.push(vec![
                            l.digest_sha256.clone(),
                            format_bytes_human(l.size_bytes),
                            l.size_bytes.to_string(),
                            "-".to_owned(),
                            "-".to_owned(),
                            format!("refs={}", l.ref_count),
                        ]);
                    }
                    render_table_with_options(
                        &[
                            "ENTRY",
                            "SIZE",
                            "USED_OR_SIZE_BYTES",
                            "FREE_BYTES",
                            "IMAGE_STORE_BYTES",
                            "DETAIL",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        StorageSubcommand::Volumes => {
            let r = client.list_volumes().await?;
            let views: Vec<VolumeView> = r
                .volumes
                .into_iter()
                .map(|v| VolumeView {
                    volume_id: v.volume_id,
                    size_bytes: v.size_bytes,
                    mount_path: v.mount_path,
                    encrypted: v.encrypted,
                })
                .collect();
            format_output_with_wide(
                opts,
                &views,
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|v| {
                            vec![
                                v.volume_id.clone(),
                                format_bytes_human(v.size_bytes),
                                v.encrypted.to_string(),
                                v.mount_path.clone(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["VOLUME_ID", "SIZE", "ENCRYPTED", "MOUNT_PATH"],
                        &rows,
                        opts,
                    )
                },
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|v| {
                            vec![
                                v.volume_id.clone(),
                                format_bytes_human(v.size_bytes),
                                v.size_bytes.to_string(),
                                v.encrypted.to_string(),
                                v.mount_path.clone(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["VOLUME_ID", "SIZE", "SIZE_BYTES", "ENCRYPTED", "MOUNT_PATH"],
                        &rows,
                        opts,
                    )
                },
            )
        }
        StorageSubcommand::CreateVolume { name, size_bytes } => {
            let v = client
                .create_volume(name, size_bytes)
                .await?
                .volume
                .unwrap_or_default();
            let view = VolumeView {
                volume_id: v.volume_id,
                size_bytes: v.size_bytes,
                mount_path: v.mount_path,
                encrypted: v.encrypted,
            };
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["VOLUME_ID", "SIZE", "MOUNT_PATH"],
                    &[vec![
                        view.volume_id.clone(),
                        format_bytes_human(view.size_bytes),
                        view.mount_path.clone(),
                    ]],
                    opts,
                )
            })
        }
        StorageSubcommand::DeleteVolume {
            name,
            yes: _,
            dry_run: _,
        } => {
            let r = client.delete_volume(name.clone()).await?;
            let view = serde_json::json!({ "volume_id": name, "deleted": r.deleted });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["VOLUME_ID", "DELETED"],
                    &[vec![name, r.deleted.to_string()]],
                    opts,
                )
            })
        }
        StorageSubcommand::Images => {
            let r = client.list_images().await?;
            let views: Vec<serde_json::Value> = r
                .images
                .iter()
                .map(|i| {
                    serde_json::json!({
                        "image_ref": i.image_ref,
                        "digest_sha256": i.digest_sha256,
                        "size_bytes": i.size_bytes,
                        "pulled_unix_ms": i.pulled_unix_ms,
                        "signature_verified": i.signature_verified,
                        "verified_signer": i.verified_signer,
                        "layer_digests": i.layer_digests,
                        "unique_size_bytes": i.unique_size_bytes,
                    })
                })
                .collect();
            format_output_with_wide(
                opts,
                &views,
                || {
                    let rows: Vec<Vec<String>> = r
                        .images
                        .iter()
                        .map(|i| {
                            vec![
                                i.image_ref.clone(),
                                i.digest_sha256.clone(),
                                format_bytes_human(i.size_bytes),
                                i.signature_verified.to_string(),
                                if i.verified_signer.is_empty() {
                                    "-".to_owned()
                                } else {
                                    i.verified_signer.clone()
                                },
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["IMAGE_REF", "DIGEST", "SIZE", "VERIFIED", "SIGNER"],
                        &rows,
                        opts,
                    )
                },
                || {
                    let rows: Vec<Vec<String>> = r
                        .images
                        .iter()
                        .map(|i| {
                            vec![
                                i.image_ref.clone(),
                                i.digest_sha256.clone(),
                                format_bytes_human(i.size_bytes),
                                format_bytes_human(i.unique_size_bytes),
                                i.layer_digests.len().to_string(),
                                format_unix_ms_rfc3339(i.pulled_unix_ms),
                                i.signature_verified.to_string(),
                                if i.verified_signer.is_empty() {
                                    "-".to_owned()
                                } else {
                                    i.verified_signer.clone()
                                },
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &[
                            "IMAGE_REF",
                            "DIGEST",
                            "SIZE",
                            "UNIQUE_SIZE",
                            "LAYERS",
                            "PULLED_AT",
                            "VERIFIED",
                            "SIGNER",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        StorageSubcommand::RemoveImage {
            image_ref,
            yes: _,
            dry_run: _,
        } => {
            let r = client.remove_image(image_ref.clone()).await?;
            let view = serde_json::json!({
                "image_ref": image_ref,
                "removed": r.removed,
                "removed_digest_sha256": r.removed_digest_sha256,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["IMAGE_REF", "REMOVED", "DIGEST"],
                    &[vec![
                        image_ref,
                        r.removed.to_string(),
                        r.removed_digest_sha256,
                    ]],
                    opts,
                )
            })
        }
        StorageSubcommand::PullImage(pull) => {
            let PullImageArgs {
                image_ref,
                digest,
                cosign_required,
                cosign_pubkey,
                cosign_identity,
                cosign_issuer,
                cosign_rekor,
            } = *pull;
            let trusted_public_key_pem = match cosign_pubkey {
                Some(path) => fsutil::read_regular_file_bounded(
                    &path,
                    MAX_COSIGN_PUBKEY_BYTES,
                    "cosign pubkey",
                )?,
                None => Vec::new(),
            };
            let need_policy = cosign_required
                || !trusted_public_key_pem.is_empty()
                || !cosign_identity.is_empty()
                || !cosign_issuer.is_empty()
                || cosign_rekor;
            let cosign_policy = need_policy.then_some(quatiara::v0::CosignVerificationPolicy {
                required: true,
                certificate_identity_regexp: cosign_identity,
                certificate_oidc_issuer: cosign_issuer,
                trusted_public_key_pem,
                require_rekor_tlog: cosign_rekor,
            });
            let img = client
                .pull_image_with_cosign(image_ref, digest, cosign_policy)
                .await?
                .image
                .unwrap_or_default();
            let view = ImageView {
                image_ref: img.image_ref,
                digest_sha256: img.digest_sha256,
                size_bytes: img.size_bytes,
                pulled_unix_ms: img.pulled_unix_ms,
                signature_verified: img.signature_verified,
                verified_signer: img.verified_signer,
            };
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["IMAGE_REF", "DIGEST", "VERIFIED", "SIGNER"],
                    &[vec![
                        view.image_ref.clone(),
                        view.digest_sha256.clone(),
                        view.signature_verified.to_string(),
                        view.verified_signer.clone(),
                    ]],
                    opts,
                )
            })
        }
        StorageSubcommand::PruneImages {
            all,
            yes: _,
            dry_run: _,
        } => {
            let r = client.prune_images(!all).await?;
            let view = serde_json::json!({
                "removed_count": r.removed_count,
                "reclaimed_bytes": r.reclaimed_bytes,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["REMOVED", "RECLAIMED"],
                    &[vec![
                        r.removed_count.to_string(),
                        format_bytes_human(r.reclaimed_bytes),
                    ]],
                    opts,
                )
            })
        }
        StorageSubcommand::EscrowKey {
            wrapping_pubkey,
            out: out_path,
        } => {
            if matches!(
                opts.format,
                crate::format::OutputFormat::Table | crate::format::OutputFormat::Wide
            ) && out_path.is_none()
            {
                return Err(IbctlError::InvalidArgument(
                    "storage escrow-key in table mode requires --out <PATH> to save the wrapped recovery key (or pass --output json to print wrapped_recovery_key_b64)".to_owned(),
                ));
            }
            if let Some(ref dest) = out_path {
                super::inspect::validate_bundle_output_path(dest)?;
            }
            let pem_bytes = fsutil::read_regular_file_bounded(
                &wrapping_pubkey,
                MAX_WRAPPING_PUBKEY_BYTES,
                "wrapping pubkey",
            )?;
            if pem_bytes.is_empty() {
                return Err(IbctlError::InvalidArgument(format!(
                    "wrapping pubkey '{}' must be a regular file of 1..={MAX_WRAPPING_PUBKEY_BYTES} bytes",
                    wrapping_pubkey.display()
                )));
            }
            let r = client.escrow_recovery_key(pem_bytes).await?;
            let wrapped_len = r.wrapped_recovery_key.len();
            let written_path = if let Some(ref dest) = out_path {
                super::inspect::write_secure_bundle_file(dest, &r.wrapped_recovery_key)?;
                Some(dest.display().to_string())
            } else {
                None
            };
            let view = if let Some(ref path_str) = written_path {
                serde_json::json!({
                    "key_fingerprint_sha256": r.key_fingerprint_sha256,
                    "luks_keyslot": r.luks_keyslot,
                    "created_unix_ms": r.created_unix_ms,
                    "wrapped_bytes_len": wrapped_len,
                    "out_path": path_str,
                })
            } else {
                serde_json::json!({
                    "key_fingerprint_sha256": r.key_fingerprint_sha256,
                    "luks_keyslot": r.luks_keyslot,
                    "created_unix_ms": r.created_unix_ms,
                    "wrapped_bytes_len": wrapped_len,
                    "wrapped_recovery_key_b64": STANDARD.encode(&r.wrapped_recovery_key),
                })
            };
            let out_path_cell = written_path.unwrap_or_else(|| "-".to_owned());
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &[
                        "FINGERPRINT_SHA256",
                        "KEYSLOT",
                        "WRAPPED_BYTES",
                        "CREATED_MS",
                        "OUT_PATH",
                    ],
                    &[vec![
                        r.key_fingerprint_sha256,
                        r.luks_keyslot.to_string(),
                        wrapped_len.to_string(),
                        r.created_unix_ms.to_string(),
                        out_path_cell,
                    ]],
                    opts,
                )
            })
        }
        StorageSubcommand::Volume(_) | StorageSubcommand::Image(_) => Err(
            IbctlError::InvalidArgument("internal nested storage dispatch error".to_owned()),
        ),
    }
}

pub(super) async fn exec_pisan(
    client: &IbitusClient,
    opts: RenderOptions,
    cmd: PisanSubcommand,
) -> Result<String, IbctlError> {
    let cmd = match cmd {
        PisanSubcommand::Interface(i) => match i.command {
            PisanInterfaceSubcommand::List => PisanSubcommand::Interfaces,
            PisanInterfaceSubcommand::Configure(cfg) => PisanSubcommand::Configure(cfg),
        },
        PisanSubcommand::Wireguard(w) => match w.command {
            PisanWireguardSubcommand::AddPeer(peer) => PisanSubcommand::WireguardPeer(peer),
            PisanWireguardSubcommand::RemovePeer {
                iface,
                pubkey,
                yes,
                dry_run,
            } => PisanSubcommand::WireguardRemove {
                iface,
                pubkey,
                yes,
                dry_run,
            },
        },
        other => other,
    };
    match cmd {
        PisanSubcommand::Interfaces => {
            let r = client.list_interfaces().await?;
            let views: Vec<InterfaceView> = r
                .interfaces
                .into_iter()
                .map(|i| InterfaceView {
                    name: i.name,
                    ifindex: i.ifindex,
                    up: i.up,
                    mtu: i.mtu,
                    cidr_addrs: i.cidr_addrs,
                })
                .collect();
            format_output_with_wide(
                opts,
                &views,
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|i| {
                            vec![
                                i.ifindex.to_string(),
                                i.name.clone(),
                                i.up.to_string(),
                                i.mtu.to_string(),
                                i.cidr_addrs.join(","),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["IFINDEX", "NAME", "UP", "MTU", "CIDRS"],
                        &rows,
                        opts,
                    )
                },
                || {
                    let rows: Vec<Vec<String>> = views
                        .iter()
                        .map(|i| {
                            vec![
                                i.ifindex.to_string(),
                                i.name.clone(),
                                i.up.to_string(),
                                i.mtu.to_string(),
                                i.cidr_addrs.len().to_string(),
                                if i.cidr_addrs.is_empty() {
                                    "-".to_owned()
                                } else {
                                    i.cidr_addrs.join(", ")
                                },
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &["IFINDEX", "NAME", "UP", "MTU", "CIDR_COUNT", "CIDRS"],
                        &rows,
                        opts,
                    )
                },
            )
        }
        PisanSubcommand::Configure(cfg) => {
            let PisanConfigureArgs {
                name,
                mtu,
                cidrs,
                vlan_id,
                dhcp_v4,
                slaac_v6,
                dns_servers,
                routes,
                link_kind,
                bond_mode,
                bond_miimon_ms,
                bond_xmit_hash,
                bond_lacp_fast,
                bond_min_links,
                bridge_stp,
                bridge_vlan_filtering,
                vrf_table,
                slave_interfaces,
                master_interface,
            } = *cfg;
            let dns_servers = validate_dns_servers(&dns_servers)?;
            let static_routes = routes
                .iter()
                .map(|r| parse_static_route(r))
                .collect::<Result<Vec<_>, _>>()?;
            let bond = if bond_mode.is_some()
                || bond_miimon_ms > 0
                || bond_xmit_hash.is_some()
                || bond_lacp_fast
                || bond_min_links > 0
            {
                Some(BondConfig {
                    mode: bond_mode.map_or(BondMode::Unspecified, BondMode::from) as i32,
                    miimon_ms: bond_miimon_ms,
                    xmit_hash_policy: bond_xmit_hash
                        .map_or(BondXmitHashPolicy::Unspecified, BondXmitHashPolicy::from)
                        as i32,
                    lacp_rate_fast: bond_lacp_fast,
                    min_links: bond_min_links,
                })
            } else {
                None
            };
            let bridge = if bridge_stp || bridge_vlan_filtering {
                Some(BridgeConfig {
                    stp_enabled: bridge_stp,
                    vlan_filtering: bridge_vlan_filtering,
                })
            } else {
                None
            };
            let vrf = vrf_table.map(|table_id| VrfConfig { table_id });
            let iface = client
                .configure_interface_full(ConfigureInterfaceRequest {
                    name,
                    mtu,
                    cidr_addrs: cidrs,
                    vlan_id,
                    dhcp_v4,
                    slaac_v6,
                    dns_servers,
                    static_routes,
                    link_kind: link_kind.map_or(LinkKind::Unspecified, LinkKind::from) as i32,
                    bond,
                    bridge,
                    vrf,
                    slave_interfaces,
                    master_interface: master_interface.unwrap_or_default(),
                })
                .await?
                .interface
                .unwrap_or_default();
            let view = InterfaceView {
                name: iface.name,
                ifindex: iface.ifindex,
                up: iface.up,
                mtu: iface.mtu,
                cidr_addrs: iface.cidr_addrs,
            };
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["NAME", "UP", "MTU", "CIDRS"],
                    &[vec![
                        view.name.clone(),
                        view.up.to_string(),
                        view.mtu.to_string(),
                        view.cidr_addrs.join(","),
                    ]],
                    opts,
                )
            })
        }
        PisanSubcommand::WireguardPeer(peer) => {
            let WireguardPeerArgs {
                iface,
                pubkey,
                peer_endpoint,
                allowed_ips,
                keepalive,
            } = *peer;
            let r = client
                .configure_wireguard_peer(ConfigureWireGuardPeerRequest {
                    interface_name: iface.clone(),
                    peer_public_key_b64: pubkey,
                    endpoint: peer_endpoint,
                    allowed_ips,
                    persistent_keepalive_secs: keepalive,
                })
                .await?;
            let view = serde_json::json!({
                "interface_name": iface,
                "configured": r.configured,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["INTERFACE", "CONFIGURED"],
                    &[vec![iface, r.configured.to_string()]],
                    opts,
                )
            })
        }
        PisanSubcommand::WireguardRemove {
            iface,
            pubkey,
            yes: _,
            dry_run: _,
        } => {
            let r = client.remove_wireguard_peer(iface.clone(), pubkey).await?;
            let view = serde_json::json!({
                "interface_name": iface,
                "removed": r.removed,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["INTERFACE", "REMOVED"],
                    &[vec![iface, r.removed.to_string()]],
                    opts,
                )
            })
        }
        PisanSubcommand::Mesh => {
            let r = client.mesh_status().await?;
            let view = serde_json::json!({
                "wireguard_active": r.wireguard_active,
                "asoium_l4_mtls_active": r.asoium_l4_mtls_active,
                "raicus_sockmap_loaded": r.raicus_sockmap_loaded,
                "active_peers": r.active_peers,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["WIREGUARD", "ASOIUM", "RAICUS_SOCKMAP", "PEERS"],
                    &[vec![
                        r.wireguard_active.to_string(),
                        r.asoium_l4_mtls_active.to_string(),
                        r.raicus_sockmap_loaded.to_string(),
                        r.active_peers.to_string(),
                    ]],
                    opts,
                )
            })
        }
        PisanSubcommand::Stats => {
            let r = client.datapath_stats().await?;
            let view = serde_json::json!({
                "sockmap_bypassed_packets": r.sockmap_bypassed_packets,
                "asoium_mtls_connections": r.asoium_mtls_connections,
                "lsm_denied_connects": r.lsm_denied_connects,
                "dropped_packets": r.dropped_packets,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["SOCKMAP_PKTS", "ASOIUM_CONNS", "LSM_DENIED", "DROPPED"],
                    &[vec![
                        r.sockmap_bypassed_packets.to_string(),
                        r.asoium_mtls_connections.to_string(),
                        r.lsm_denied_connects.to_string(),
                        r.dropped_packets.to_string(),
                    ]],
                    opts,
                )
            })
        }
        PisanSubcommand::Interface(_) | PisanSubcommand::Wireguard(_) => Err(
            IbctlError::InvalidArgument("internal nested pisan dispatch error".to_owned()),
        ),
    }
}

fn validate_dns_servers(raw: &[String]) -> Result<Vec<String>, IbctlError> {
    let mut validated = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.is_empty()
            || entry != entry.trim()
            || entry.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(IbctlError::InvalidArgument(format!(
                "invalid DNS server IP '{entry}'"
            )));
        }
        let ip: IpAddr = entry
            .parse()
            .map_err(|_| IbctlError::InvalidArgument(format!("invalid DNS server IP '{entry}'")))?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(IbctlError::InvalidArgument(format!(
                "DNS server IP '{entry}' must not be unspecified or multicast"
            )));
        }
        validated.push(ip.to_string());
    }
    Ok(validated)
}

fn parse_cidr_str(cidr: &str) -> Result<(IpAddr, u8), IbctlError> {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid route destination CIDR '{cidr}'"
        )));
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid route destination CIDR '{cidr}'"
        )));
    }
    let ip: IpAddr = addr_str.parse().map_err(|_| {
        IbctlError::InvalidArgument(format!("invalid route destination CIDR '{cidr}'"))
    })?;
    let prefix: u8 = prefix_str.parse().map_err(|_| {
        IbctlError::InvalidArgument(format!("invalid route destination CIDR '{cidr}'"))
    })?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid route destination CIDR '{cidr}' (prefix {prefix} > {max_prefix})"
        )));
    }
    Ok((ip, prefix))
}

fn parse_route_metric(raw: &str) -> Result<u32, IbctlError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid route metric '{raw}' (expected unsigned integer)"
        )));
    }
    raw.parse::<u32>()
        .map_err(|_| IbctlError::InvalidArgument(format!("route metric '{raw}' exceeds u32::MAX")))
}

/// Parses `--route <DST_CIDR@GW[:METRIC]>` (using `[IPv6]:METRIC` for IPv6 routes with metric).
pub(crate) fn parse_static_route(raw: &str) -> Result<StaticRoute, IbctlError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (expected DST_CIDR@GW[:METRIC])"
        )));
    }
    let Some((dst_str, gw_part)) = raw.split_once('@') else {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (expected DST_CIDR@GW[:METRIC])"
        )));
    };
    if dst_str.is_empty() || gw_part.is_empty() || gw_part.contains('@') {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (expected DST_CIDR@GW[:METRIC])"
        )));
    }
    let (dst_ip, dst_prefix) = parse_cidr_str(dst_str)?;

    let (gw_ip, metric) = if let Some(after_bracket) = gw_part.strip_prefix('[') {
        let Some((ip_str, rest)) = after_bracket.split_once(']') else {
            return Err(IbctlError::InvalidArgument(format!(
                "invalid --route '{raw}' (unclosed IPv6 gateway bracket)"
            )));
        };
        let v6: Ipv6Addr = ip_str.parse().map_err(|_| {
            IbctlError::InvalidArgument(format!(
                "invalid --route '{raw}' (invalid IPv6 gateway '{ip_str}')"
            ))
        })?;
        let metric = if rest.is_empty() {
            0
        } else if let Some(m_str) = rest.strip_prefix(':') {
            parse_route_metric(m_str)?
        } else {
            return Err(IbctlError::InvalidArgument(format!(
                "invalid --route '{raw}' (expected [IPv6] or [IPv6]:METRIC)"
            )));
        };
        (IpAddr::V6(v6), metric)
    } else if let Ok(ip) = gw_part.parse::<IpAddr>() {
        (ip, 0)
    } else if let Some((ip_str, m_str)) = gw_part.rsplit_once(':') {
        let v4: Ipv4Addr = ip_str.parse().map_err(|_| {
            IbctlError::InvalidArgument(format!(
                "invalid --route '{raw}' (use DST_CIDR@IPv4[:METRIC] or DST_CIDR@[IPv6]:METRIC)"
            ))
        })?;
        let metric = parse_route_metric(m_str)?;
        (IpAddr::V4(v4), metric)
    } else {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (expected DST_CIDR@GW[:METRIC])"
        )));
    };

    if gw_ip.is_unspecified() || gw_ip.is_multicast() {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (gateway must not be unspecified or multicast)"
        )));
    }
    let family_match = matches!(
        (dst_ip, gw_ip),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    );
    if !family_match {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --route '{raw}' (destination CIDR and gateway must share IP address family)"
        )));
    }

    Ok(StaticRoute {
        destination_cidr: format!("{dst_ip}/{dst_prefix}"),
        gateway: gw_ip.to_string(),
        metric,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::symlink;
    use std::sync::{Arc, Mutex};

    use clap::Parser;
    use oquenad::{
        BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_uds,
    };
    use pisand::dhcp::MockDhcpTransport;
    use pisand::netlink::RecordingNetlinkDriver;
    use pisand::service::PisanState;
    use pisand::slaac::MockSlaacTransport;
    use pisand::wg_netlink::MockWireGuardDriver;
    use pisasud::state::PisasuState;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use tecus::{JsonlSagaStore, SagaRunner};
    use tempfile::tempdir;
    use tokio::net::UnixListener;

    use super::*;
    use crate::cli::{IbctlCli, TopCommand};
    use crate::client::{
        EndpointTarget, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
    };

    #[test]
    fn parses_static_routes_and_validates_dns_servers() {
        assert_eq!(
            parse_static_route("10.10.0.0/16@192.168.1.1").unwrap(),
            StaticRoute {
                destination_cidr: "10.10.0.0/16".to_owned(),
                gateway: "192.168.1.1".to_owned(),
                metric: 0,
            }
        );
        assert_eq!(
            parse_static_route("0.0.0.0/0@10.0.2.1:100").unwrap(),
            StaticRoute {
                destination_cidr: "0.0.0.0/0".to_owned(),
                gateway: "10.0.2.1".to_owned(),
                metric: 100,
            }
        );
        assert_eq!(
            parse_static_route("2001:db8::/32@fe80::1").unwrap(),
            StaticRoute {
                destination_cidr: "2001:db8::/32".to_owned(),
                gateway: "fe80::1".to_owned(),
                metric: 0,
            }
        );
        assert_eq!(
            parse_static_route("2001:db8::/32@[fe80::1]").unwrap(),
            StaticRoute {
                destination_cidr: "2001:db8::/32".to_owned(),
                gateway: "fe80::1".to_owned(),
                metric: 0,
            }
        );
        assert_eq!(
            parse_static_route("2001:db8::/32@[fe80::1]:250").unwrap(),
            StaticRoute {
                destination_cidr: "2001:db8::/32".to_owned(),
                gateway: "fe80::1".to_owned(),
                metric: 250,
            }
        );

        for bad in [
            "",
            "10.0.0.0/8",
            "10.0.0.0/8@",
            "@10.0.0.1",
            "10.0.0.0/8@10.0.0.1@10.0.0.2",
            "10.0.0.0@10.0.0.1",
            "10.0.0.0/+8@10.0.0.1",
            "bad-ip/8@10.0.0.1",
            "10.0.0.0/999@10.0.0.1",
            "10.0.0.0/33@10.0.0.1",
            "2001:db8::/129@fe80::1",
            "10.0.0.0/8@10.0.0.1:",
            "10.0.0.0/8@10.0.0.1:abc",
            "10.0.0.0/8@10.0.0.1:-1",
            "10.0.0.0/8@10.0.0.1:4294967296",
            "10.0.0.0/8@not-an-ip",
            "10.0.0.0/8@0.0.0.0:10",
            "10.0.0.0/8@224.0.0.1:10",
            "2001:db8::/32@::",
            "2001:db8::/32@ff02::1",
            "2001:db8::/32@[ff02::1]:1",
            "10.0.0.0/8@fe80::1",
            "2001:db8::/32@192.168.1.1:10",
            "2001:db8::/32@[fe80::1",
            "2001:db8::/32@[bad-v6]:1",
            "2001:db8::/32@[fe80::1]extra",
            " 10.0.0.0/8@10.0.0.1",
            "10.0.0.0/8@10.0.0.1\n",
        ] {
            assert!(parse_static_route(bad).is_err(), "expected error for {bad}");
        }

        assert_eq!(
            validate_dns_servers(&["1.1.1.1".to_owned(), "2606:4700:4700::1111".to_owned()])
                .unwrap(),
            vec!["1.1.1.1", "2606:4700:4700::1111"]
        );
        for bad_dns in [
            "",
            "not-an-ip",
            " 1.1.1.1",
            "1.1.1.1\n",
            "0.0.0.0",
            "::",
            "224.0.0.251",
            "ff02::fb",
        ] {
            assert!(
                validate_dns_servers(&[bad_dns.to_owned()]).is_err(),
                "expected DNS error for {bad_dns}"
            );
        }
    }

    #[test]
    fn parses_pisan_configure_extensions_and_wireguard_remove() {
        let cli = IbctlCli::try_parse_from([
            "ibctl",
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--mtu",
            "1500",
            "--cidr",
            "10.0.2.15/24",
            "--vlan-id",
            "100",
            "--dhcp-v4",
            "--slaac-v6",
            "--dns",
            "1.1.1.1",
            "--dns",
            "9.9.9.9",
            "--route",
            "10.20.0.0/16@10.0.2.1:50",
        ])
        .unwrap();
        match cli.command {
            TopCommand::Pisan(p) => match p.command {
                PisanSubcommand::Configure(cfg) => {
                    assert_eq!(cfg.name, "eth0");
                    assert_eq!(cfg.mtu, 1500);
                    assert_eq!(cfg.cidrs, vec!["10.0.2.15/24"]);
                    assert_eq!(cfg.vlan_id, 100);
                    assert!(cfg.dhcp_v4);
                    assert!(cfg.slaac_v6);
                    assert_eq!(cfg.dns_servers, vec!["1.1.1.1", "9.9.9.9"]);
                    assert_eq!(cfg.routes, vec!["10.20.0.0/16@10.0.2.1:50"]);
                }
                other => panic!("unexpected subcommand: {other:?}"),
            },
            other => panic!("unexpected top command: {other:?}"),
        }

        let rm_cli = IbctlCli::try_parse_from([
            "ibctl",
            "pisan",
            "wireguard-remove",
            "--iface",
            "wg0",
            "--pubkey",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        ])
        .unwrap();
        match rm_cli.command {
            TopCommand::Pisan(p) => match p.command {
                PisanSubcommand::WireguardRemove {
                    iface,
                    pubkey,
                    yes,
                    dry_run,
                } => {
                    assert_eq!(iface, "wg0");
                    assert_eq!(pubkey, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
                    assert!(!yes);
                    assert!(!dry_run);
                }
                other => panic!("unexpected subcommand: {other:?}"),
            },
            other => panic!("unexpected top command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn exercises_storage_and_pisan_table_json_and_error_paths() {
        let dir = tempdir().unwrap();

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "storage-pisan-unit-ca");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        srv_params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().unwrap()));
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        srv_params.subject_alt_names.push(SanType::URI(
            "spiffe://ibitus.internal/system/oquenad"
                .try_into()
                .unwrap(),
        ));
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        cli_params.subject_alt_names.push(SanType::URI(
            "spiffe://ibitus.internal/role/operator/alice"
                .try_into()
                .unwrap(),
        ));
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        fs::write(&ca_path, ca_cert.pem()).unwrap();
        fs::write(&cert_path, cli_cert.pem()).unwrap();
        fs::write(&key_path, cli_key.serialize_pem()).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        struct UnitMockRecoveryEnroller;
        impl pisasud::escrow::RecoveryKeyEnroller for UnitMockRecoveryEnroller {
            fn enroll_recovery_key(
                &self,
                _recovery_key: &[u8],
                keyslot: u32,
            ) -> Result<u32, pisasud::state::StateError> {
                Ok(keyslot)
            }
        }
        let pisasu_uds = dir.path().join("pisasud.sock");
        let mut pisasu_state = PisasuState::open(
            &state_dir,
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
            )),
            "0.2.0",
            &"2".repeat(64),
        )
        .unwrap()
        .with_recovery_key_enroller(Arc::new(UnitMockRecoveryEnroller));
        pisasu_state.ota_config.slot_targets.esp_linux_dir = dir.path().join("esp/EFI/Linux");
        let h_pisasu = pisasud::server::serve_uds_with_shutdown(
            UnixListener::bind(&pisasu_uds).unwrap(),
            Arc::new(pisasu_state),
            std::future::pending(),
        );

        let pisan_uds = dir.path().join("pisand.sock");
        let sys_net = dir.path().join("sys_net");
        fs::create_dir_all(sys_net.join("eth0")).unwrap();
        fs::write(sys_net.join("eth0/ifindex"), "2\n").unwrap();
        fs::write(sys_net.join("eth0/mtu"), "1500\n").unwrap();
        fs::write(sys_net.join("eth0/operstate"), "up\n").unwrap();
        fs::create_dir_all(sys_net.join("wg0")).unwrap();
        fs::write(sys_net.join("wg0/ifindex"), "3\n").unwrap();
        fs::write(sys_net.join("wg0/mtu"), "1420\n").unwrap();
        fs::write(sys_net.join("wg0/flags"), "0x91\n").unwrap();
        fs::write(sys_net.join("wg0/uevent"), "DEVTYPE=wireguard\n").unwrap();

        let nl = Arc::new(RecordingNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            ..Default::default()
        });
        let mut ps = PisanState::new(&state_dir, nl).unwrap();
        ps.sys_net_root = sys_net;
        ps.wg_driver = Arc::new(MockWireGuardDriver::default());
        ps.dhcp_transport = Arc::new(MockDhcpTransport::default());
        ps.slaac_transport = Arc::new(MockSlaacTransport::default());
        ps.set_resolv_conf_path(dir.path().join("resolv.conf"));
        let ps_arc = Arc::new(ps);
        let h_pisan = pisand::server::serve_uds_with_shutdown(
            UnixListener::bind(&pisan_uds).unwrap(),
            ps_arc.clone(),
            std::future::pending(),
        );

        let (tls_cfg, _) = build_mtls_server_config(
            ca_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let gw_state = Arc::new(
            NodeState::with_backends(
                "unit-node",
                "ibitus.internal",
                SagaRunner::new(Arc::new(
                    JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
                )),
                TelemetryMode::Synthetic,
                BackendEndpoints {
                    pisasud: Some(pisasu_uds),
                    pisand: Some(pisan_uds),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let gw_uds = dir.path().join("oquenad.sock");
        let h_gw = serve_uds(UnixListener::bind(&gw_uds).unwrap(), tls_cfg, gw_state);

        let materials =
            MtlsClientMaterials::from_pem_files(&ca_path, &cert_path, &key_path).unwrap();
        let cli_tls = build_mtls_client_config(&materials, "ibitus.internal").unwrap();
        let client = IbitusClient::connect(
            &EndpointTarget::Unix(gw_uds),
            cli_tls,
            None,
            TransportTimeouts::default(),
        )
        .await
        .unwrap();

        use crate::format::OutputFormat;
        let tbl_opts = RenderOptions::from(OutputFormat::Table);
        let json_opts = RenderOptions::from(OutputFormat::Json);

        // Storage table and edge paths.
        let status_tbl = exec_storage(&client, tbl_opts, StorageSubcommand::Status)
            .await
            .unwrap();
        assert!(status_tbl.contains("FILESYSTEM"));

        let created_tbl = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::CreateVolume {
                name: "unit-vol".to_owned(),
                size_bytes: 4096,
            },
        )
        .await
        .unwrap();
        assert!(created_tbl.contains("unit-vol"));

        let vols_tbl = exec_storage(&client, tbl_opts, StorageSubcommand::Volumes)
            .await
            .unwrap();
        assert!(vols_tbl.contains("unit-vol"));

        let digest = format!("sha256:{}", "b".repeat(64));
        let pulled_tbl = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::PullImage(Box::new(PullImageArgs {
                image_ref: "oci://unit:1".to_owned(),
                digest,
                cosign_required: false,
                cosign_pubkey: None,
                cosign_identity: String::new(),
                cosign_issuer: String::new(),
                cosign_rekor: false,
            })),
        )
        .await
        .unwrap();
        assert!(pulled_tbl.contains("oci://unit:1"));

        assert!(
            exec_storage(
                &client,
                json_opts,
                StorageSubcommand::PullImage(Box::new(PullImageArgs {
                    image_ref: "oci://unit:2".to_owned(),
                    digest: format!("sha256:{}", "c".repeat(64)),
                    cosign_required: true,
                    cosign_pubkey: Some(dir.path().join("missing-cosign.pem")),
                    cosign_identity: String::new(),
                    cosign_issuer: String::new(),
                    cosign_rekor: false,
                })),
            )
            .await
            .is_err()
        );

        let imgs_tbl = exec_storage(&client, tbl_opts, StorageSubcommand::Images)
            .await
            .unwrap();
        assert!(imgs_tbl.contains("oci://unit:1"));
        assert!(imgs_tbl.contains("VERIFIED"));

        let pruned_tbl = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::PruneImages {
                all: true,
                yes: true,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert!(pruned_tbl.contains("REMOVED"));

        let del_tbl = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::DeleteVolume {
                name: "unit-vol".to_owned(),
                yes: true,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert!(del_tbl.contains("DELETED"));

        let wrap_pub = dir.path().join("wrap.pub.pem");
        std::fs::write(
            &wrap_pub,
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .unwrap()
                .public_key_pem(),
        )
        .unwrap();
        let escrow_json = exec_storage(
            &client,
            json_opts,
            StorageSubcommand::EscrowKey {
                wrapping_pubkey: wrap_pub.clone(),
                out: None,
            },
        )
        .await
        .unwrap();
        assert!(escrow_json.contains("wrapped_recovery_key_b64"));

        let escrow_out = dir.path().join("nested/escrow.bin");
        let escrow_tbl = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::EscrowKey {
                wrapping_pubkey: wrap_pub.clone(),
                out: Some(escrow_out.clone()),
            },
        )
        .await
        .unwrap();
        assert!(escrow_tbl.contains("FINGERPRINT_SHA256"));
        assert!(escrow_tbl.contains("OUT_PATH"));
        assert!(escrow_tbl.contains(&escrow_out.display().to_string()));
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&escrow_out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Table mode without --out must fail closed BEFORE reading pubkey or calling RPC.
        let missing_out_err = exec_storage(
            &client,
            tbl_opts,
            StorageSubcommand::EscrowKey {
                wrapping_pubkey: dir.path().join("nonexistent-not-read.pem"),
                out: None,
            },
        )
        .await
        .unwrap_err();
        assert!(missing_out_err.to_string().contains("--out"));
        assert!(missing_out_err.to_string().contains("json"));

        // Symlinked --out target must fail closed BEFORE reading pubkey or calling RPC.
        let sym_out = dir.path().join("sym-escrow.bin");
        symlink(dir.path().join("target-escrow.bin"), &sym_out).unwrap();
        assert!(
            exec_storage(
                &client,
                tbl_opts,
                StorageSubcommand::EscrowKey {
                    wrapping_pubkey: dir.path().join("nonexistent-not-read.pem"),
                    out: Some(sym_out),
                },
            )
            .await
            .is_err()
        );

        let empty_wrap = dir.path().join("empty.pem");
        std::fs::write(&empty_wrap, b"").unwrap();
        assert!(
            exec_storage(
                &client,
                json_opts,
                StorageSubcommand::EscrowKey {
                    wrapping_pubkey: empty_wrap,
                    out: None,
                },
            )
            .await
            .is_err()
        );
        let sym_wrap = dir.path().join("sym.pem");
        symlink(&wrap_pub, &sym_wrap).unwrap();
        assert!(
            exec_storage(
                &client,
                json_opts,
                StorageSubcommand::EscrowKey {
                    wrapping_pubkey: sym_wrap,
                    out: None,
                },
            )
            .await
            .is_err()
        );
        assert!(
            exec_storage(
                &client,
                json_opts,
                StorageSubcommand::EscrowKey {
                    wrapping_pubkey: dir.path().join("nonexistent.pem"),
                    out: None,
                },
            )
            .await
            .is_err()
        );

        // Pisan table & validation error paths.
        let ifaces_tbl = exec_pisan(&client, tbl_opts, PisanSubcommand::Interfaces)
            .await
            .unwrap();
        assert!(ifaces_tbl.contains("IFINDEX"));

        let cfg_tbl = exec_pisan(
            &client,
            tbl_opts,
            PisanSubcommand::Configure(Box::new(PisanConfigureArgs {
                name: "eth0".to_owned(),
                mtu: 1420,
                cidrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec!["1.1.1.1".to_owned()],
                routes: vec!["10.20.0.0/16@10.0.2.1:50".to_owned()],
                link_kind: None,
                bond_mode: None,
                bond_miimon_ms: 0,
                bond_xmit_hash: None,
                bond_lacp_fast: false,
                bond_min_links: 0,
                bridge_stp: false,
                bridge_vlan_filtering: false,
                vrf_table: None,
                slave_interfaces: Vec::new(),
                master_interface: None,
            })),
        )
        .await
        .unwrap();
        assert!(cfg_tbl.contains("1420"));

        let wg_key = STANDARD.encode([5u8; 32]);
        let wg_tbl = exec_pisan(
            &client,
            tbl_opts,
            PisanSubcommand::WireguardPeer(Box::new(WireguardPeerArgs {
                iface: "wg0".to_owned(),
                pubkey: wg_key.clone(),
                peer_endpoint: "198.51.100.1:51820".to_owned(),
                allowed_ips: vec!["10.99.0.0/24".to_owned()],
                keepalive: 25,
            })),
        )
        .await
        .unwrap();
        assert!(wg_tbl.contains("CONFIGURED"));

        let mesh_tbl = exec_pisan(&client, tbl_opts, PisanSubcommand::Mesh)
            .await
            .unwrap();
        assert!(mesh_tbl.contains("WIREGUARD"));

        let wg_rm_tbl = exec_pisan(
            &client,
            tbl_opts,
            PisanSubcommand::WireguardRemove {
                iface: "wg0".to_owned(),
                pubkey: wg_key,
                yes: true,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert!(wg_rm_tbl.contains("REMOVED"));

        let stats_tbl = exec_pisan(&client, tbl_opts, PisanSubcommand::Stats)
            .await
            .unwrap();
        assert!(stats_tbl.contains("SOCKMAP_PKTS"));

        h_gw.shutdown().await.unwrap();
        h_pisan.shutdown().await.unwrap();
        ps_arc.shutdown_background_tasks().await;
        h_pisasu.shutdown().await.unwrap();
    }
}
