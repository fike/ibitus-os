// SPDX-License-Identifier: Apache-2.0
//! Command-line parser and output formatting (`table` / `json`) for `ibctl` across all 7 services.

use std::ffi::OsString;
use std::fmt::Write;
use std::fs;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use quatiara::v0::{
    ConfigureWireGuardPeerRequest, CotisSpec, CotisTier, DiskCacheMode, ResourceLimits,
};
use serde::Serialize;

use crate::client::{EndpointTarget, IbitusClient, build_mtls_client_config};

/// Output formatting mode for `ibctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable aligned table.
    Table,
    /// Structured JSON payload.
    Json,
}

/// Execution tier flag values accepted by `ibctl cotis allocate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CotisTierArg {
    /// Tier 1 OCI native container.
    Oci,
    /// Tier 2A ephemeral MicroVM (Firecracker).
    MicrovmEphemeral,
    /// Tier 2B stateful MicroVM (Cloud Hypervisor).
    MicrovmStateful,
    /// Tier 3 capability WASI 0.3 component.
    Wasi,
}

impl From<CotisTierArg> for CotisTier {
    fn from(arg: CotisTierArg) -> Self {
        match arg {
            CotisTierArg::Oci => Self::Oci,
            CotisTierArg::MicrovmEphemeral => Self::MicrovmEphemeral,
            CotisTierArg::MicrovmStateful => Self::MicrovmStateful,
            CotisTierArg::Wasi => Self::WasiCapability,
        }
    }
}

/// Top-level `ibctl` CLI options and subcommands.
#[derive(Debug, Parser)]
#[command(name = "ibctl", about = "Remote mTLS operator CLI for IbitusOS")]
pub struct IbctlCli {
    /// Target `oquenad` endpoint (`unix:///...` or `https://host:port`).
    #[arg(
        long,
        env = "IBITUS_ENDPOINT",
        default_value = "unix:///run/ibitus/oquenad.sock"
    )]
    pub endpoint: String,

    /// PEM-encoded trust bundle CA certificate(s).
    #[arg(long, env = "IBITUS_CA_CERT")]
    pub ca_cert: PathBuf,

    /// PEM-encoded operator client certificate chain.
    #[arg(long, env = "IBITUS_CLIENT_CERT")]
    pub client_cert: PathBuf,

    /// PEM-encoded operator client private key.
    #[arg(long, env = "IBITUS_CLIENT_KEY")]
    pub client_key: PathBuf,

    /// TLS Server Name Indication (SNI) to verify against the server certificate.
    #[arg(long, default_value = "localhost")]
    pub server_name: String,

    /// Output format (`table` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub output: OutputFormat,

    /// Target resource group.
    #[command(subcommand)]
    pub command: TopCommand,
}

/// Top-level resource command groups covering all 7 `quatiara.v0` services.
#[derive(Debug, Subcommand)]
pub enum TopCommand {
    /// Sovereign node info, health, System Cotes, and power control (`NodeService`).
    Node(NodeArgs),
    /// A/B immutable update slots and sagas (`PisasuService`).
    Pisasu(PisasuArgs),
    /// Persistent state partition, volumes, and OCI images (`StorageService`).
    Storage(StorageArgs),
    /// Networking interfaces, WireGuard peers, and datapath stats (`PisanService`).
    Pisan(PisanArgs),
    /// TPM 2.0 attestation, clock readiness, trust bundle, and JWT-SVIDs (`AronService`).
    Aron(AronArgs),
    /// Multi-tier workload Cotis lifecycle and ephemeral debug Cotes (`CotisService`).
    Cotis(CotisArgs),
    /// Zero-SSH process, cgroup, kernel log, LSM audit, and support bundle inspection (`InspectService`).
    Inspect(InspectArgs),
}

/// Arguments for `ibctl node`.
#[derive(Debug, Args)]
pub struct NodeArgs {
    /// Node subcommand.
    #[command(subcommand)]
    pub command: NodeSubcommand,
}

/// `ibctl node` operations.
#[derive(Debug, Subcommand)]
pub enum NodeSubcommand {
    /// Show sovereign node metadata.
    Info,
    /// Show node health, clock sync, and dm-verity enforcement.
    Health,
    /// List compartmentalized System Cotes supervised by `ipisd`.
    SystemCotes,
    /// Trigger a controlled host reboot via Cedar `NodeAdmin`.
    Reboot {
        /// Audit reason recorded in `tecus` WAL.
        #[arg(long, default_value = "operator-reboot")]
        reason: String,
        /// Force reboot even if workloads are active.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Trigger a controlled host poweroff via Cedar `NodeAdmin`.
    Shutdown {
        /// Audit reason recorded in `tecus` WAL.
        #[arg(long, default_value = "operator-shutdown")]
        reason: String,
        /// Force poweroff even if workloads are active.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

/// Arguments for `ibctl pisasu`.
#[derive(Debug, Args)]
pub struct PisasuArgs {
    /// Pisasu subcommand.
    #[command(subcommand)]
    pub command: PisasuSubcommand,
}

/// `ibctl pisasu` operations.
#[derive(Debug, Subcommand)]
pub enum PisasuSubcommand {
    /// Show active A/B slot and boot confirmation status.
    Status,
    /// Mark current A/B slot boot healthy via transactional `tecus` saga.
    ConfirmBoot {
        /// Optional audit notes stored with the confirmation request.
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// Stage an update into the inactive A/B slot.
    Stage {
        /// TUF metadata target version/URI.
        #[arg(long)]
        uri: String,
        /// Expected 64-hex SHA-256 `dm-verity` root hash.
        #[arg(long)]
        verity_hash: String,
        /// Validate staging preconditions without mutating slots.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Commit a staged A/B update for next boot.
    Commit {
        /// Saga ID returned by `stage`.
        #[arg(long, default_value = "")]
        saga_id: String,
        /// Reboot immediately after committing.
        #[arg(long, default_value_t = false)]
        reboot: bool,
    },
    /// Roll back to the opposite bootable slot.
    Rollback {
        /// Reason for rollback.
        #[arg(long, default_value = "manual-rollback")]
        reason: String,
    },
    /// Query status of a `tecus` saga by ID.
    Saga {
        /// Saga ULID identifier.
        #[arg(long)]
        id: String,
    },
}

/// Arguments for `ibctl storage`.
#[derive(Debug, Args)]
pub struct StorageArgs {
    /// Storage subcommand.
    #[command(subcommand)]
    pub command: StorageSubcommand,
}

/// `ibctl storage` operations.
#[derive(Debug, Subcommand)]
pub enum StorageSubcommand {
    /// Show `/var/lib/ibitus` filesystem capacity and encryption posture.
    Status,
    /// List persisted persistent volumes.
    Volumes,
    /// Create a persistent volume directory under `/var/lib/ibitus/volumes`.
    CreateVolume {
        /// Volume identifier (`[a-z0-9_-]`).
        #[arg(long)]
        name: String,
        /// Quota size in bytes.
        #[arg(long)]
        size_bytes: u64,
    },
    /// Delete a persisted volume directory.
    DeleteVolume {
        /// Volume identifier.
        #[arg(long)]
        name: String,
    },
    /// List locally pulled OCI/WASI image records.
    Images,
    /// Register/pull an image reference and SHA-256 digest.
    PullImage {
        /// Image reference.
        #[arg(long)]
        image_ref: String,
        /// Optional `sha256:<64 hex>` digest.
        #[arg(long, default_value = "")]
        digest: String,
    },
    /// Prune unused image records.
    PruneImages {
        /// Prune all images instead of keeping first pinned entry.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
}

/// Arguments for `ibctl pisan`.
#[derive(Debug, Args)]
pub struct PisanArgs {
    /// Pisan subcommand.
    #[command(subcommand)]
    pub command: PisanSubcommand,
}

/// `ibctl pisan` operations.
#[derive(Debug, Subcommand)]
pub enum PisanSubcommand {
    /// List network interfaces discovered via sysfs + `NETLINK_ROUTE`.
    Interfaces,
    /// Configure interface MTU and IPv4/IPv6 CIDRs via `NETLINK_ROUTE`.
    Configure {
        /// Interface name (e.g. `eth0`).
        #[arg(long)]
        name: String,
        /// Interface MTU (576..=9000, or 0 to keep current).
        #[arg(long, default_value_t = 0)]
        mtu: u32,
        /// CIDR addresses (`ip/prefix`).
        #[arg(long = "cidr")]
        cidrs: Vec<String>,
        /// Optional VLAN ID.
        #[arg(long, default_value_t = 0)]
        vlan_id: u32,
    },
    /// Configure a WireGuard mesh peer.
    WireguardPeer {
        /// WireGuard interface (e.g. `wg0`).
        #[arg(long)]
        iface: String,
        /// Base64 Curve25519 peer public key.
        #[arg(long)]
        pubkey: String,
        /// Remote UDP `host:port` endpoint.
        #[arg(long)]
        endpoint: String,
        /// Allowed peer CIDRs.
        #[arg(long = "allowed-ip")]
        allowed_ips: Vec<String>,
        /// Persistent keepalive in seconds.
        #[arg(long, default_value_t = 25)]
        keepalive: u32,
    },
    /// Show WireGuard/asoium/raicus mesh readiness.
    Mesh,
    /// Show kernel datapath packet & drop statistics.
    Stats,
}

/// Arguments for `ibctl aron`.
#[derive(Debug, Args)]
pub struct AronArgs {
    /// Aron subcommand.
    #[command(subcommand)]
    pub command: AronSubcommand,
}

/// `ibctl aron` operations.
#[derive(Debug, Subcommand)]
pub enum AronSubcommand {
    /// Show TPM 2.0 resource manager and Bottom Turtle attestation status.
    Status,
    /// Fetch X.509 authority DER bundle metadata.
    Bundle {
        /// Optional trust domain filter.
        #[arg(long, default_value = "")]
        trust_domain: String,
    },
    /// Query fail-closed clock readiness gate.
    Clock,
    /// Mint an audience-scoped ES256 JWT-SVID via Factotum (`arond`).
    MintJwt {
        /// Target audience claim(s).
        #[arg(long = "audience", required = true)]
        audiences: Vec<String>,
        /// Subject Cotis identifier.
        #[arg(long, default_value = "default")]
        subject_cotis_id: String,
    },
}

/// Arguments for `ibctl cotis`.
#[derive(Debug, Args)]
pub struct CotisArgs {
    /// Cotis subcommand.
    #[command(subcommand)]
    pub command: CotisSubcommand,
}

/// `ibctl cotis` operations.
#[derive(Debug, Subcommand)]
pub enum CotisSubcommand {
    /// Allocate a new isolated Workload Cotis.
    Allocate {
        /// Unique Cotis ID.
        #[arg(long)]
        id: String,
        /// Execution tier (`oci`, `microvm-ephemeral`, `microvm-stateful`, `wasi`).
        #[arg(long, value_enum)]
        tier: CotisTierArg,
        /// Artifact/image reference.
        #[arg(long)]
        image: String,
        /// Entrypoint executable and arguments (`--cmd /usr/libexec/ibitus/ibitus-cotis-probe`).
        #[arg(long = "cmd", required = true)]
        command: Vec<String>,
        /// Mark workload as trusted first-party (required for Tier 1 OCI).
        #[arg(long, default_value_t = false)]
        trusted: bool,
        /// Request Linux `io_uring` (rejected outside Tier 2 MicroVMs).
        #[arg(long, default_value_t = false)]
        io_uring: bool,
        /// Memory cap in MiB.
        #[arg(long, default_value_t = 32)]
        memory_mb: u64,
        /// PID cap.
        #[arg(long, default_value_t = 32)]
        pids_max: u32,
    },
    /// Start an allocated Cotis.
    Start {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// Stop a running or frozen Cotis.
    Stop {
        /// Cotis ID.
        #[arg(long)]
        id: String,
        /// Graceful shutdown timeout seconds.
        #[arg(long, default_value_t = 2)]
        grace: u32,
    },
    /// Freeze a running Cotis via cgroup v2 freezer.
    Freeze {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// Thaw a frozen Cotis.
    Thaw {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// Free a stopped/allocated Cotis and remove artifacts.
    Free {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// Inspect status of a single Cotis.
    Get {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// List all allocated/running Cotes.
    List,
    /// Hotplug memory and PID resource limits live.
    Hotplug {
        /// Cotis ID.
        #[arg(long)]
        id: String,
        /// Updated memory cap in MiB.
        #[arg(long)]
        memory_mb: u64,
        /// Updated PID cap.
        #[arg(long)]
        pids_max: u32,
    },
    /// Attach an ephemeral bounded-TTL Debug Cotis to a target workload Cotis.
    Debug {
        /// Target workload Cotis ID.
        #[arg(long)]
        target: String,
        /// Debug image reference.
        #[arg(long)]
        image: String,
        /// Ephemeral TTL in seconds (`1..=900`).
        #[arg(long)]
        ttl: u32,
    },
}

/// Arguments for `ibctl inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Inspect subcommand.
    #[command(subcommand)]
    pub command: InspectSubcommand,
}

/// `ibctl inspect` zero-SSH observability operations.
#[derive(Debug, Subcommand)]
pub enum InspectSubcommand {
    /// List processes with PID, Cotis, RSS, and open FDs.
    Processes {
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
    },
    /// Read live cgroup v2 CPU/memory/PID/OOM telemetry for a Cotis.
    Cgroup {
        /// Target Cotis ID.
        #[arg(long)]
        cotis_id: String,
    },
    /// Read Linux kernel ring buffer messages (`/dev/kmsg`).
    Kmsg {
        /// Number of trailing entries to return.
        #[arg(long, default_value_t = 25)]
        tail: u32,
        /// Stream updates briefly.
        #[arg(long, default_value_t = false)]
        follow: bool,
    },
    /// Read recorded LSM / Cedar denial audit events.
    Lsm {
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Only show denied attempts.
        #[arg(long, default_value_t = true)]
        denied_only: bool,
    },
    /// Download a sanitized POSIX ustar forensic support bundle `.tar`.
    Bundle {
        /// Local filesystem path to write the `.tar` archive.
        #[arg(long)]
        out: PathBuf,
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Skip secret sanitization (default sanitizes PEM/JWT/Bearer tokens).
        #[arg(long, default_value_t = false)]
        no_sanitize: bool,
    },
}

#[derive(Serialize)]
struct NodeInfoView {
    node_id: String,
    trust_domain: String,
    architecture: String,
    kernel_release: String,
    os_version: String,
    active_slot: i32,
    secure_boot_enabled: bool,
    tpm_ready: bool,
}

#[derive(Serialize)]
struct NodeHealthView {
    state: i32,
    message: String,
    clock_synchronized: bool,
    dm_verity_enforced: bool,
    ipisd_rss_bytes: u64,
}

#[derive(Serialize)]
struct SystemCotisView {
    name: String,
    running: bool,
    pid: u32,
    restart_count: u64,
    memory_current_bytes: u64,
}

#[derive(Serialize)]
struct PowerView {
    accepted: bool,
    saga_id: String,
}

#[derive(Serialize)]
struct SlotStatusView {
    active_slot: i32,
    boot_confirmed: bool,
    slots: usize,
}

#[derive(Serialize)]
struct ConfirmBootView {
    confirmed_slot: i32,
    saga_id: String,
    confirmed: bool,
}

#[derive(Serialize)]
struct StorageStatusView {
    encrypted: bool,
    tpm_pcr_sealed: bool,
    total_bytes: u64,
    free_bytes: u64,
    filesystem: String,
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
}

#[derive(Serialize)]
struct InterfaceView {
    name: String,
    ifindex: u32,
    up: bool,
    mtu: u32,
    cidr_addrs: Vec<String>,
}

#[derive(Serialize)]
struct AronStatusView {
    node_spiffe_path: String,
    tpm_resource_manager_ok: bool,
    spire_servers: usize,
    svid_expires_unix_ms: u64,
}

#[derive(Serialize)]
struct BundleMetaView {
    bundle_id: String,
    bytes: usize,
    output_path: String,
}

/// Parses OS arguments, executes the requested command, and prints output to stdout.
pub async fn run_from_args<I, T>(args: I) -> Result<(), String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = IbctlCli::try_parse_from(args).map_err(|e| e.to_string())?;
    let rendered = execute_cli(cli).await?;
    println!("{rendered}");
    Ok(())
}

/// Connects to `oquenad` using `cli` options and returns formatted output.
pub async fn execute_cli(cli: IbctlCli) -> Result<String, String> {
    let ca_pem = fs::read(&cli.ca_cert).map_err(|e| format!("read ca_cert: {e}"))?;
    let cert_pem = fs::read(&cli.client_cert).map_err(|e| format!("read client_cert: {e}"))?;
    let key_pem = fs::read(&cli.client_key).map_err(|e| format!("read client_key: {e}"))?;

    let target = EndpointTarget::parse(&cli.endpoint).map_err(|e| e.to_string())?;
    let tls = build_mtls_client_config(&ca_pem, &cert_pem, &key_pem).map_err(|e| e.to_string())?;
    let client = IbitusClient::connect(target, tls, &cli.server_name)
        .await
        .map_err(|e| e.to_string())?;

    match cli.command {
        TopCommand::Node(node) => exec_node(&client, cli.output, node.command).await,
        TopCommand::Pisasu(p) => exec_pisasu(&client, cli.output, p.command).await,
        TopCommand::Storage(s) => exec_storage(&client, cli.output, s.command).await,
        TopCommand::Pisan(p) => exec_pisan(&client, cli.output, p.command).await,
        TopCommand::Aron(a) => exec_aron(&client, cli.output, a.command).await,
        TopCommand::Cotis(c) => exec_cotis(&client, cli.output, c.command).await,
        TopCommand::Inspect(i) => exec_inspect(&client, cli.output, i.command).await,
    }
}

async fn exec_node(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: NodeSubcommand,
) -> Result<String, String> {
    match cmd {
        NodeSubcommand::Info => {
            let r = client.node_info().await.map_err(|e| e.to_string())?;
            let view = NodeInfoView {
                node_id: r.node_id,
                trust_domain: r.trust_domain,
                architecture: r.architecture,
                kernel_release: r.kernel_release,
                os_version: r.os_version,
                active_slot: r.active_slot,
                secure_boot_enabled: r.secure_boot_enabled,
                tpm_ready: r.tpm_ready,
            };
            format_output(out, &view, || {
                format!(
                    "NODE_ID\tTRUST_DOMAIN\tARCH\tSLOT\tSECURE_BOOT\tTPM\n{}\t{}\t{}\t{}\t{}\t{}",
                    view.node_id,
                    view.trust_domain,
                    view.architecture,
                    view.active_slot,
                    view.secure_boot_enabled,
                    view.tpm_ready
                )
            })
        }
        NodeSubcommand::Health => {
            let r = client.node_health().await.map_err(|e| e.to_string())?;
            let overall = r.overall.unwrap_or_default();
            let view = NodeHealthView {
                state: overall.state,
                message: overall.message,
                clock_synchronized: r.clock_synchronized,
                dm_verity_enforced: r.dm_verity_enforced,
                ipisd_rss_bytes: r.ipisd_rss_bytes,
            };
            format_output(out, &view, || {
                format!(
                    "STATE\tCLOCK_SYNC\tDM_VERITY\tIPISD_RSS_BYTES\tMESSAGE\n{}\t{}\t{}\t{}\t{}",
                    view.state,
                    view.clock_synchronized,
                    view.dm_verity_enforced,
                    view.ipisd_rss_bytes,
                    view.message
                )
            })
        }
        NodeSubcommand::SystemCotes => {
            let r = client.system_cotes().await.map_err(|e| e.to_string())?;
            let views: Vec<SystemCotisView> = r
                .system_cotes
                .into_iter()
                .map(|c| SystemCotisView {
                    name: c.name,
                    running: c.running,
                    pid: c.pid,
                    restart_count: c.restart_count,
                    memory_current_bytes: c.memory_current_bytes,
                })
                .collect();
            format_output(out, &views, || {
                let mut tbl = String::from("NAME\tRUNNING\tPID\tRESTARTS\tMEMORY_BYTES");
                for c in &views {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}\t{}\t{}",
                        c.name, c.running, c.pid, c.restart_count, c.memory_current_bytes
                    );
                }
                tbl
            })
        }
        NodeSubcommand::Reboot { reason, force } => {
            let r = client
                .reboot(reason, force)
                .await
                .map_err(|e| e.to_string())?;
            let view = PowerView {
                accepted: r.accepted,
                saga_id: r.saga_id,
            };
            format_output(out, &view, || {
                format!("ACCEPTED\tSAGA_ID\n{}\t{}", view.accepted, view.saga_id)
            })
        }
        NodeSubcommand::Shutdown { reason, force } => {
            let r = client
                .shutdown(reason, force)
                .await
                .map_err(|e| e.to_string())?;
            let view = PowerView {
                accepted: r.accepted,
                saga_id: r.saga_id,
            };
            format_output(out, &view, || {
                format!("ACCEPTED\tSAGA_ID\n{}\t{}", view.accepted, view.saga_id)
            })
        }
    }
}

async fn exec_pisasu(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: PisasuSubcommand,
) -> Result<String, String> {
    match cmd {
        PisasuSubcommand::Status => {
            let r = client.pisasu_status().await.map_err(|e| e.to_string())?;
            let view = SlotStatusView {
                active_slot: r.active_slot,
                boot_confirmed: r.boot_confirmed,
                slots: r.slots.len(),
            };
            format_output(out, &view, || {
                format!(
                    "ACTIVE_SLOT\tBOOT_CONFIRMED\tSLOTS\n{}\t{}\t{}",
                    view.active_slot, view.boot_confirmed, view.slots
                )
            })
        }
        PisasuSubcommand::ConfirmBoot { notes } => {
            let r = client
                .confirm_boot_health(notes)
                .await
                .map_err(|e| e.to_string())?;
            let view = ConfirmBootView {
                confirmed_slot: r.confirmed_slot,
                saga_id: r.saga_id,
                confirmed: r.confirmed,
            };
            format_output(out, &view, || {
                format!(
                    "CONFIRMED_SLOT\tCONFIRMED\tSAGA_ID\n{}\t{}\t{}",
                    view.confirmed_slot, view.confirmed, view.saga_id
                )
            })
        }
        PisasuSubcommand::Stage {
            uri,
            verity_hash,
            dry_run,
        } => {
            let r = client
                .stage_update(uri, verity_hash, dry_run)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "target_slot": r.target_slot,
                "staged": r.staged,
            });
            format_output(out, &view, || {
                format!(
                    "TARGET_SLOT\tSTAGED\tSAGA_ID\n{}\t{}\t{}",
                    r.target_slot, r.staged, r.saga_id
                )
            })
        }
        PisasuSubcommand::Commit { saga_id, reboot } => {
            let r = client
                .commit_update(saga_id, reboot)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "next_boot_slot": r.next_boot_slot,
                "committed": r.committed,
            });
            format_output(out, &view, || {
                format!(
                    "NEXT_BOOT_SLOT\tCOMMITTED\tSAGA_ID\n{}\t{}\t{}",
                    r.next_boot_slot, r.committed, r.saga_id
                )
            })
        }
        PisasuSubcommand::Rollback { reason } => {
            let r = client
                .rollback_update(reason)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "restored_slot": r.restored_slot,
                "rolled_back": r.rolled_back,
            });
            format_output(out, &view, || {
                format!(
                    "RESTORED_SLOT\tROLLED_BACK\tSAGA_ID\n{}\t{}\t{}",
                    r.restored_slot, r.rolled_back, r.saga_id
                )
            })
        }
        PisasuSubcommand::Saga { id } => {
            let r = client.saga_status(id).await.map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "saga_id": r.saga_id,
                "state": r.state,
                "completed_steps": r.completed_steps,
                "last_error": r.last_error,
            });
            format_output(out, &view, || {
                format!(
                    "SAGA_ID\tSTATE\tSTEPS\n{}\t{}\t{}",
                    r.saga_id,
                    r.state,
                    r.completed_steps.len()
                )
            })
        }
    }
}

async fn exec_storage(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: StorageSubcommand,
) -> Result<String, String> {
    match cmd {
        StorageSubcommand::Status => {
            let r = client.storage_status().await.map_err(|e| e.to_string())?;
            let view = StorageStatusView {
                encrypted: r.encrypted,
                tpm_pcr_sealed: r.tpm_pcr_sealed,
                total_bytes: r.total_bytes,
                free_bytes: r.free_bytes,
                filesystem: r.filesystem,
            };
            format_output(out, &view, || {
                format!(
                    "FILESYSTEM\tENCRYPTED\tTPM_SEALED\tTOTAL_BYTES\tFREE_BYTES\n{}\t{}\t{}\t{}\t{}",
                    view.filesystem,
                    view.encrypted,
                    view.tpm_pcr_sealed,
                    view.total_bytes,
                    view.free_bytes
                )
            })
        }
        StorageSubcommand::Volumes => {
            let r = client.list_volumes().await.map_err(|e| e.to_string())?;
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
            format_output(out, &views, || {
                let mut tbl = String::from("VOLUME_ID\tSIZE_BYTES\tENCRYPTED\tMOUNT_PATH");
                for v in &views {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}\t{}",
                        v.volume_id, v.size_bytes, v.encrypted, v.mount_path
                    );
                }
                tbl
            })
        }
        StorageSubcommand::CreateVolume { name, size_bytes } => {
            let v = client
                .create_volume(name, size_bytes)
                .await
                .map_err(|e| e.to_string())?
                .volume
                .unwrap_or_default();
            let view = VolumeView {
                volume_id: v.volume_id,
                size_bytes: v.size_bytes,
                mount_path: v.mount_path,
                encrypted: v.encrypted,
            };
            format_output(out, &view, || {
                format!(
                    "VOLUME_ID\tSIZE_BYTES\tMOUNT_PATH\n{}\t{}\t{}",
                    view.volume_id, view.size_bytes, view.mount_path
                )
            })
        }
        StorageSubcommand::DeleteVolume { name } => {
            let r = client
                .delete_volume(name.clone())
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({ "volume_id": name, "deleted": r.deleted });
            format_output(out, &view, || format!("DELETED\n{}", r.deleted))
        }
        StorageSubcommand::Images => {
            let r = client.list_images().await.map_err(|e| e.to_string())?;
            let views: Vec<ImageView> = r
                .images
                .into_iter()
                .map(|i| ImageView {
                    image_ref: i.image_ref,
                    digest_sha256: i.digest_sha256,
                    size_bytes: i.size_bytes,
                    pulled_unix_ms: i.pulled_unix_ms,
                })
                .collect();
            format_output(out, &views, || {
                let mut tbl = String::from("IMAGE_REF\tDIGEST\tSIZE_BYTES");
                for i in &views {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}",
                        i.image_ref, i.digest_sha256, i.size_bytes
                    );
                }
                tbl
            })
        }
        StorageSubcommand::PullImage { image_ref, digest } => {
            let img = client
                .pull_image(image_ref, digest)
                .await
                .map_err(|e| e.to_string())?
                .image
                .unwrap_or_default();
            let view = ImageView {
                image_ref: img.image_ref,
                digest_sha256: img.digest_sha256,
                size_bytes: img.size_bytes,
                pulled_unix_ms: img.pulled_unix_ms,
            };
            format_output(out, &view, || {
                format!(
                    "IMAGE_REF\tDIGEST\n{}\t{}",
                    view.image_ref, view.digest_sha256
                )
            })
        }
        StorageSubcommand::PruneImages { all } => {
            let r = client.prune_images(!all).await.map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "removed_count": r.removed_count,
                "reclaimed_bytes": r.reclaimed_bytes,
            });
            format_output(out, &view, || {
                format!(
                    "REMOVED\tRECLAIMED_BYTES\n{}\t{}",
                    r.removed_count, r.reclaimed_bytes
                )
            })
        }
    }
}

async fn exec_pisan(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: PisanSubcommand,
) -> Result<String, String> {
    match cmd {
        PisanSubcommand::Interfaces => {
            let r = client.list_interfaces().await.map_err(|e| e.to_string())?;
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
            format_output(out, &views, || {
                let mut tbl = String::from("IFINDEX\tNAME\tUP\tMTU\tCIDRS");
                for i in &views {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}\t{}\t{}",
                        i.ifindex,
                        i.name,
                        i.up,
                        i.mtu,
                        i.cidr_addrs.join(",")
                    );
                }
                tbl
            })
        }
        PisanSubcommand::Configure {
            name,
            mtu,
            cidrs,
            vlan_id,
        } => {
            let iface = client
                .configure_interface(name, mtu, cidrs, vlan_id)
                .await
                .map_err(|e| e.to_string())?
                .interface
                .unwrap_or_default();
            let view = InterfaceView {
                name: iface.name,
                ifindex: iface.ifindex,
                up: iface.up,
                mtu: iface.mtu,
                cidr_addrs: iface.cidr_addrs,
            };
            format_output(out, &view, || {
                format!(
                    "NAME\tUP\tMTU\tCIDRS\n{}\t{}\t{}\t{}",
                    view.name,
                    view.up,
                    view.mtu,
                    view.cidr_addrs.join(",")
                )
            })
        }
        PisanSubcommand::WireguardPeer {
            iface,
            pubkey,
            endpoint,
            allowed_ips,
            keepalive,
        } => {
            let r = client
                .configure_wireguard_peer(ConfigureWireGuardPeerRequest {
                    interface_name: iface,
                    peer_public_key_b64: pubkey,
                    endpoint,
                    allowed_ips,
                    persistent_keepalive_secs: keepalive,
                })
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({ "configured": r.configured });
            format_output(out, &view, || format!("CONFIGURED\n{}", r.configured))
        }
        PisanSubcommand::Mesh => {
            let r = client.mesh_status().await.map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "wireguard_active": r.wireguard_active,
                "asoium_l4_mtls_active": r.asoium_l4_mtls_active,
                "raicus_sockmap_loaded": r.raicus_sockmap_loaded,
                "active_peers": r.active_peers,
            });
            format_output(out, &view, || {
                format!(
                    "WIREGUARD\tASOIUM\tRAICUS_SOCKMAP\tPEERS\n{}\t{}\t{}\t{}",
                    r.wireguard_active,
                    r.asoium_l4_mtls_active,
                    r.raicus_sockmap_loaded,
                    r.active_peers
                )
            })
        }
        PisanSubcommand::Stats => {
            let r = client.datapath_stats().await.map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "sockmap_bypassed_packets": r.sockmap_bypassed_packets,
                "asoium_mtls_connections": r.asoium_mtls_connections,
                "lsm_denied_connects": r.lsm_denied_connects,
                "dropped_packets": r.dropped_packets,
            });
            format_output(out, &view, || {
                format!(
                    "SOCKMAP_PKTS\tASOIUM_CONNS\tLSM_DENIED\tDROPPED\n{}\t{}\t{}\t{}",
                    r.sockmap_bypassed_packets,
                    r.asoium_mtls_connections,
                    r.lsm_denied_connects,
                    r.dropped_packets
                )
            })
        }
    }
}

async fn exec_aron(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: AronSubcommand,
) -> Result<String, String> {
    match cmd {
        AronSubcommand::Status => {
            let r = client.aron_status().await.map_err(|e| e.to_string())?;
            let view = AronStatusView {
                node_spiffe_path: r.node_spiffe_id.map_or_else(String::new, |s| s.path),
                tpm_resource_manager_ok: r.tpm_resource_manager_ok,
                spire_servers: r.spire_servers.len(),
                svid_expires_unix_ms: r.svid_expires_unix_ms,
            };
            format_output(out, &view, || {
                format!(
                    "NODE_SPIFFE\tTPM_RM_OK\tSPIRE_SERVERS\n{}\t{}\t{}",
                    view.node_spiffe_path, view.tpm_resource_manager_ok, view.spire_servers
                )
            })
        }
        AronSubcommand::Bundle { trust_domain } => {
            let r = client
                .trust_bundle(trust_domain)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "trust_domain": r.trust_domain,
                "authorities": r.x509_authorities_der.len(),
                "sequence_number": r.sequence_number,
            });
            format_output(out, &view, || {
                format!(
                    "TRUST_DOMAIN\tAUTHORITIES\tSEQUENCE\n{}\t{}\t{}",
                    r.trust_domain,
                    r.x509_authorities_der.len(),
                    r.sequence_number
                )
            })
        }
        AronSubcommand::Clock => {
            let r = client.clock_readiness().await.map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "synchronized": r.synchronized,
                "rtc_synced": r.rtc_synced,
                "estimated_offset_micros": r.estimated_offset_micros,
                "source_daemon": r.source_daemon,
            });
            format_output(out, &view, || {
                format!(
                    "SYNCHRONIZED\tRTC_SYNCED\tOFFSET_MICROS\tSOURCE\n{}\t{}\t{}\t{}",
                    r.synchronized, r.rtc_synced, r.estimated_offset_micros, r.source_daemon
                )
            })
        }
        AronSubcommand::MintJwt {
            audiences,
            subject_cotis_id,
        } => {
            let r = client
                .mint_jwt(audiences, subject_cotis_id)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "token": r.token,
                "spiffe_path": r.spiffe_id.map_or_else(String::new, |s| s.path),
                "expires_unix_ms": r.expires_unix_ms,
            });
            format_output(out, &view, || format!("TOKEN\n{}", r.token))
        }
    }
}

async fn exec_cotis(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: CotisSubcommand,
) -> Result<String, String> {
    match cmd {
        CotisSubcommand::Allocate {
            id,
            tier,
            image,
            command,
            trusted,
            io_uring,
            memory_mb,
            pids_max,
        } => {
            let tier_proto: CotisTier = tier.into();
            let disk_cache_mode = match tier_proto {
                CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful => {
                    DiskCacheMode::Writeback as i32
                }
                _ => DiskCacheMode::Unspecified as i32,
            };
            let r = client
                .allocate_cotis(CotisSpec {
                    cotis_id: id,
                    tier: tier_proto as i32,
                    image_ref: image,
                    command,
                    limits: Some(ResourceLimits {
                        memory_max_bytes: memory_mb.saturating_mul(1024 * 1024),
                        cpu_quota_micros: 100_000,
                        cpu_period_micros: 100_000,
                        pids_max,
                        io_weight: 100,
                    }),
                    trusted_workload: trusted,
                    requires_io_uring: io_uring,
                    disk_cache_mode,
                    ..Default::default()
                })
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Start { id } => {
            let r = client
                .start_cotis(id)
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Stop { id, grace } => {
            let r = client
                .stop_cotis(id, grace)
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Freeze { id } => {
            let r = client
                .freeze_cotis(id)
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Thaw { id } => {
            let r = client
                .thaw_cotis(id)
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Free { id } => {
            let r = client
                .free_cotis(id.clone())
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({ "cotis_id": id, "removed": r.removed });
            format_output(out, &view, || format!("REMOVED\n{}", r.removed))
        }
        CotisSubcommand::Get { id } => {
            let r = client
                .get_cotis(id)
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::List => {
            let r = client.list_cotes().await.map_err(|e| e.to_string())?;
            let items: Vec<serde_json::Value> = r
                .cotes
                .iter()
                .map(|c| {
                    let id = c.spec.as_ref().map_or("", |s| s.cotis_id.as_str());
                    serde_json::json!({
                        "cotis_id": id,
                        "state": c.state,
                        "pid": c.pid,
                        "pids_max": c.spec.as_ref().and_then(|s| s.limits.as_ref()).map_or(0, |l| l.pids_max),
                    })
                })
                .collect();
            format_output(out, &items, || {
                let mut tbl = String::from("COTIS_ID\tSTATE\tPID");
                for c in &r.cotes {
                    let id = c.spec.as_ref().map_or("", |s| s.cotis_id.as_str());
                    let _ = write!(tbl, "\n{}\t{}\t{}", id, c.state, c.pid);
                }
                tbl
            })
        }
        CotisSubcommand::Hotplug {
            id,
            memory_mb,
            pids_max,
        } => {
            let r = client
                .hotplug_resources(
                    id,
                    ResourceLimits {
                        memory_max_bytes: memory_mb.saturating_mul(1024 * 1024),
                        cpu_quota_micros: 100_000,
                        cpu_period_micros: 100_000,
                        pids_max,
                        io_weight: 100,
                    },
                )
                .await
                .map_err(|e| e.to_string())?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Debug { target, image, ttl } => {
            let r = client
                .attach_debug_cotis(target, image, ttl)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "debug_cotis_id": r.debug_cotis_id,
                "expires_unix_ms": r.expires_unix_ms,
            });
            format_output(out, &view, || {
                format!(
                    "DEBUG_COTIS_ID\tEXPIRES_UNIX_MS\n{}\t{}",
                    r.debug_cotis_id, r.expires_unix_ms
                )
            })
        }
    }
}

async fn exec_inspect(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: InspectSubcommand,
) -> Result<String, String> {
    match cmd {
        InspectSubcommand::Processes { cotis_id } => {
            let r = client
                .list_processes(cotis_id)
                .await
                .map_err(|e| e.to_string())?;
            let items: Vec<serde_json::Value> = r
                .processes
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "pid": p.pid,
                        "ppid": p.ppid,
                        "cotis_id": p.cotis_id,
                        "comm": p.comm,
                        "rss_bytes": p.rss_bytes,
                        "open_fds": p.open_fds,
                    })
                })
                .collect();
            format_output(out, &items, || {
                let mut tbl = String::from("PID\tPPID\tCOTIS\tCOMM\tRSS_BYTES\tFDS");
                for p in &r.processes {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}\t{}\t{}\t{}",
                        p.pid, p.ppid, p.cotis_id, p.comm, p.rss_bytes, p.open_fds
                    );
                }
                tbl
            })
        }
        InspectSubcommand::Cgroup { cotis_id } => {
            let r = client
                .cgroup_stats(cotis_id)
                .await
                .map_err(|e| e.to_string())?;
            let view = serde_json::json!({
                "cotis_id": r.cotis_id,
                "memory_current_bytes": r.memory_current_bytes,
                "memory_max_bytes": r.memory_max_bytes,
                "cpu_usage_micros": r.cpu_usage_micros,
                "pids_current": r.pids_current,
                "oom_kills": r.oom_kills,
            });
            format_output(out, &view, || {
                format!(
                    "COTIS_ID\tMEM_CURRENT\tMEM_MAX\tCPU_USEC\tPIDS\tOOM_KILLS\n{}\t{}\t{}\t{}\t{}\t{}",
                    r.cotis_id,
                    r.memory_current_bytes,
                    r.memory_max_bytes,
                    r.cpu_usage_micros,
                    r.pids_current,
                    r.oom_kills
                )
            })
        }
        InspectSubcommand::Kmsg { tail, follow } => {
            let entries = client
                .kmsg_logs(tail, follow)
                .await
                .map_err(|e| e.to_string())?;
            let items: Vec<serde_json::Value> = entries
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "timestamp_unix_ms": l.timestamp_unix_ms,
                        "severity": l.severity,
                        "message": l.message,
                    })
                })
                .collect();
            format_output(out, &items, || {
                let mut tbl = String::from("SEVERITY\tMESSAGE");
                for l in &entries {
                    let _ = write!(tbl, "\n{}\t{}", l.severity, l.message);
                }
                tbl
            })
        }
        InspectSubcommand::Lsm {
            cotis_id,
            denied_only,
        } => {
            let events = client
                .lsm_events(cotis_id, denied_only)
                .await
                .map_err(|e| e.to_string())?;
            let items: Vec<serde_json::Value> = events
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "timestamp_unix_ms": e.timestamp_unix_ms,
                        "cotis_id": e.cotis_id,
                        "hook": e.hook,
                        "action": e.action,
                        "allowed": e.allowed,
                        "detail": e.detail,
                    })
                })
                .collect();
            format_output(out, &items, || {
                let mut tbl = String::from("COTIS\tHOOK\tACTION\tALLOWED\tDETAIL");
                for e in &events {
                    let _ = write!(
                        tbl,
                        "\n{}\t{}\t{}\t{}\t{}",
                        e.cotis_id, e.hook, e.action, e.allowed, e.detail
                    );
                }
                tbl
            })
        }
        InspectSubcommand::Bundle {
            out: path,
            cotis_id,
            no_sanitize,
        } => {
            let (bundle_id, data) = client
                .generate_support_bundle(cotis_id, !no_sanitize)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&path, &data).map_err(|e| e.to_string())?;
            let view = BundleMetaView {
                bundle_id,
                bytes: data.len(),
                output_path: path.display().to_string(),
            };
            format_output(out, &view, || {
                format!(
                    "BUNDLE_ID\tBYTES\tOUTPUT\n{}\t{}\t{}",
                    view.bundle_id, view.bytes, view.output_path
                )
            })
        }
    }
}

fn format_cotis_record(
    out: OutputFormat,
    rec: &quatiara::v0::CotisRecord,
) -> Result<String, String> {
    let cotis_id = rec.spec.as_ref().map_or("", |s| s.cotis_id.as_str());
    let memory_max_bytes = rec
        .spec
        .as_ref()
        .and_then(|s| s.limits.as_ref())
        .map_or(0, |l| l.memory_max_bytes);
    let pids_max = rec
        .spec
        .as_ref()
        .and_then(|s| s.limits.as_ref())
        .map_or(0, |l| l.pids_max);
    let view = serde_json::json!({
        "cotis_id": cotis_id,
        "state": rec.state,
        "pid": rec.pid,
        "memory_max_bytes": memory_max_bytes,
        "pids_max": pids_max,
    });
    format_output(out, &view, || {
        format!(
            "COTIS_ID\tSTATE\tPID\n{}\t{}\t{}",
            cotis_id, rec.state, rec.pid
        )
    })
}

fn format_output<T: Serialize, F: FnOnce() -> String>(
    fmt: OutputFormat,
    payload: &T,
    table_fn: F,
) -> Result<String, String> {
    match fmt {
        OutputFormat::Table => Ok(table_fn()),
        OutputFormat::Json => serde_json::to_string_pretty(payload).map_err(|e| e.to_string()),
    }
}
