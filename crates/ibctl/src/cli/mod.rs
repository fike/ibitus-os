// SPDX-License-Identifier: Apache-2.0
//! Modular command-line parser and dispatch across all 7 `quatiara.v0` services (`ibctl`).

mod cotis;
#[cfg(test)]
mod docs_tests;
mod inspect;
mod node;
mod storage_pisan;

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use quatiara::v0::{CotisTier, DiskCacheMode, NodeEventKind, TelemetryFormat};
use tokio::task::JoinSet;

use crate::client::{
    EndpointTarget, IbitusClient, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
};
use crate::completions::ShellKind;
use crate::contexts::{
    ConnectionOverrides, ContextArgs, EnvConnectionVars, MAX_FANOUT_CONCURRENCY, NodeContext,
    ResolvedConnection, exec_context, parse_nodes_list, read_contexts_file,
    resolve_connection_with_env, resolve_contexts_path, validate_context_name,
};
use crate::doctor;
use crate::error::IbctlError;
pub use crate::format::OutputFormat;
use crate::format::sanitize_cell;
pub use cotis::{run_debug_session_interactive, run_debug_session_interactive_with_stderr};

/// Default per-RPC timeout in seconds for unary and snapshot operations.
pub const DEFAULT_UNARY_TIMEOUT_SECS: u64 = 30;
/// Default timeout in seconds for long-lived streaming RPCs (`kmsg --follow`, `capture`).
pub const DEFAULT_LONG_STREAM_TIMEOUT_SECS: u64 = 3600;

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

/// Disk cache durability policy flag values accepted by `ibctl cotis allocate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DiskCacheModeArg {
    /// Leave unset / non-MicroVM default.
    Unspecified,
    /// Durable writeback caching (mandatory for Tier 2 MicroVMs under ADR-0006).
    Writeback,
    /// Write-through durability mode.
    Writethrough,
    /// O_DIRECT synchronous I/O mode.
    DirectSync,
}

impl From<DiskCacheModeArg> for DiskCacheMode {
    fn from(arg: DiskCacheModeArg) -> Self {
        match arg {
            DiskCacheModeArg::Unspecified => Self::Unspecified,
            DiskCacheModeArg::Writeback => Self::Writeback,
            DiskCacheModeArg::Writethrough => Self::Writethrough,
            DiskCacheModeArg::DirectSync => Self::DirectSync,
        }
    }
}

/// Structured node event kind filter accepted by `ibctl inspect watch --kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NodeEventKindArg {
    /// Cotis restart or lifecycle transition.
    CotisRestart,
    /// Cedar policy authorization denial.
    CedarDenial,
    /// A/B slot transition or boot confirmation.
    SlotChange,
    /// X.509-SVID expiry warning or rotation error.
    SvidExpiryWarning,
    /// NVMe/EDAC/thermal/clock hardware health alert.
    HardwareAlert,
    /// Archived pstore/ramoops kernel crash dump.
    CrashDumpCollected,
    /// Signed Cedar policy bundle update.
    PolicyUpdated,
}

impl From<NodeEventKindArg> for NodeEventKind {
    fn from(arg: NodeEventKindArg) -> Self {
        match arg {
            NodeEventKindArg::CotisRestart => Self::CotisRestart,
            NodeEventKindArg::CedarDenial => Self::CedarDenial,
            NodeEventKindArg::SlotChange => Self::SlotChange,
            NodeEventKindArg::SvidExpiryWarning => Self::SvidExpiryWarning,
            NodeEventKindArg::HardwareAlert => Self::HardwareAlert,
            NodeEventKindArg::CrashDumpCollected => Self::CrashDumpCollected,
            NodeEventKindArg::PolicyUpdated => Self::PolicyUpdated,
        }
    }
}

/// Metrics export serialization format accepted by `ibctl inspect metrics --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TelemetryFormatArg {
    /// OpenMetrics 1.0 text exposition format.
    Openmetrics,
    /// OTLP/gRPC protobuf `ExportMetricsServiceRequest` payload.
    OtlpGrpc,
}

impl From<TelemetryFormatArg> for TelemetryFormat {
    fn from(arg: TelemetryFormatArg) -> Self {
        match arg {
            TelemetryFormatArg::Openmetrics => Self::Openmetrics,
            TelemetryFormatArg::OtlpGrpc => Self::OtlpGrpc,
        }
    }
}

/// Top-level `ibctl` CLI options and subcommands.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "ibctl",
    version,
    about = "Remote mTLS operator CLI for IbitusOS"
)]
pub struct IbctlCli {
    /// Target `oquenad` endpoint (`unix:///abs/path` or `https://host:port`).
    /// Falls back to `IBITUS_ENDPOINT` only when no context or `--nodes` profile is pinned.
    #[arg(long, global = true, conflicts_with = "nodes")]
    pub endpoint: Option<String>,

    /// Named context from `contexts.toml` to target.
    #[arg(long, global = true, conflicts_with = "nodes")]
    pub context: Option<String>,

    /// Comma-separated list of context names for concurrent bounded fan-out.
    #[arg(long, global = true)]
    pub nodes: Option<String>,

    /// Override path to `contexts.toml` (defaults to `$XDG_CONFIG_HOME/ibitus/contexts.toml`).
    #[arg(long, global = true)]
    pub contexts_file: Option<PathBuf>,

    /// PEM-encoded trust bundle CA certificate(s).
    /// Falls back to `IBITUS_CA_CERT` only when no context or `--nodes` profile is pinned.
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    /// PEM-encoded operator client certificate chain.
    /// Falls back to `IBITUS_CLIENT_CERT` only when no context or `--nodes` profile is pinned.
    #[arg(long, global = true)]
    pub client_cert: Option<PathBuf>,

    /// PEM-encoded operator client private key.
    /// Falls back to `IBITUS_CLIENT_KEY` only when no context or `--nodes` profile is pinned.
    #[arg(long, global = true)]
    pub client_key: Option<PathBuf>,

    /// Optional TLS SNI override (defaults to host from `--endpoint`, or `localhost` for UDS).
    #[arg(long, global = true)]
    pub server_name: Option<String>,

    /// Expected SPIFFE trust domain for verifying server `spiffe://<trust_domain>/system/oquenad`.
    /// Falls back to `IBITUS_TRUST_DOMAIN` only when no context or `--nodes` profile is pinned.
    #[arg(long, global = true)]
    pub trust_domain: Option<String>,

    /// Output format (`table` or `json`).
    #[arg(long, short = 'o', global = true, value_enum, default_value_t = OutputFormat::Table)]
    pub output: OutputFormat,

    /// Per-RPC deadline in seconds (defaults to 30s, or 3600s for streaming/debug sessions).
    #[arg(long, global = true)]
    pub timeout_secs: Option<u64>,

    /// Target resource group.
    #[command(subcommand)]
    pub command: TopCommand,
}

/// Top-level resource command groups covering all 7 `quatiara.v0` services.
#[derive(Debug, Clone, Subcommand)]
pub enum TopCommand {
    /// Sovereign node info, health, System Cotes, policy install, and power control (`NodeService`).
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
    /// Remote cryptographic wipe and factory reset (`NodeService.ResetNode` alias for `node reset`).
    Reset(NodeResetArgs),
    /// Declaratively reconcile a TOML or JSON `NodeConfig` manifest (`NodeService.ApplyNodeConfig`).
    Apply {
        /// Path to TOML or JSON `NodeConfig` manifest file.
        #[arg(long)]
        file: PathBuf,
        /// Show computed configuration diff alongside apply result.
        #[arg(long, default_value_t = false)]
        diff: bool,
        /// Validate and compute drifts without mutating node state.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Compare a TOML or JSON `NodeConfig` manifest against live node state (`NodeService.DiffNodeConfig`).
    Diff {
        /// Path to TOML or JSON `NodeConfig` manifest file.
        #[arg(long)]
        file: PathBuf,
    },
    /// Run 7 PQ-mTLS node readiness checks against target node(s).
    Doctor,
    /// Manage saved node connection profiles in `~/.config/ibitus/contexts.toml`.
    Context(ContextArgs),
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`).
    Completions {
        /// Target shell dialect.
        #[arg(value_enum)]
        shell: ShellKind,
    },
}

/// Arguments shared by `ibctl node reset` and top-level `ibctl reset`.
#[derive(Debug, Clone, Args)]
pub struct NodeResetArgs {
    /// Cryptographically wipe LUKS2 headers and `/var/lib/ibitus` state directories.
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub wipe_state: bool,
    /// Overwrite and remove TPM-sealed blobs, Factotum keys, and gateway keys.
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub clear_tpm_seal: bool,
    /// Write Maintenance Mode marker and reboot instead of powering off.
    #[arg(long, default_value_t = false)]
    pub reboot_to_maintenance: bool,
    /// Required exact confirmation token (`RESET:<node_id>`).
    #[arg(long)]
    pub confirm_token: String,
    /// Audit reason recorded in `tecus` WAL prior to erasure.
    #[arg(long, default_value = "operator-factory-reset")]
    pub reason: String,
}

/// Arguments for `ibctl node`.
#[derive(Debug, Clone, Args)]
pub struct NodeArgs {
    /// Node subcommand.
    #[command(subcommand)]
    pub command: NodeSubcommand,
}

/// `ibctl node` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum NodeSubcommand {
    /// Show sovereign node metadata.
    Info,
    /// Show node health, clock sync, and dm-verity enforcement.
    Health,
    /// Show Day-0 bootstrap seed discovery and Ed25519 verification status.
    Day0Status,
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
        /// Confirm destructive reboot without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Trigger a controlled host poweroff via Cedar `NodeAdmin`.
    Shutdown {
        /// Audit reason recorded in `tecus` WAL.
        #[arg(long, default_value = "operator-shutdown")]
        reason: String,
        /// Force poweroff even if workloads are active.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Confirm destructive shutdown without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Remote cryptographic wipe and factory reset guarded by Cedar `NodeReset`.
    Reset(NodeResetArgs),
    /// Verify and hot-swap a signed Cedar policy bundle (`NodeService.InstallPolicyBundle`).
    InstallPolicy {
        /// Path to TOML or JSON `SignedPolicyBundle` manifest file.
        #[arg(long)]
        file: PathBuf,
        /// Validate signatures, quorum, and Cedar compilation without activating.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// Arguments for `ibctl pisasu`.
#[derive(Debug, Clone, Args)]
pub struct PisasuArgs {
    /// Pisasu subcommand.
    #[command(subcommand)]
    pub command: PisasuSubcommand,
}

/// `ibctl pisasu` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum PisasuSubcommand {
    /// Show active A/B slot, boot confirmation status, and per-slot metadata.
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
    /// Roll back to the opposite bootable slot or abort unconfirmed staging.
    Rollback {
        /// Reason for rollback.
        #[arg(long, default_value = "manual-rollback")]
        reason: String,
        /// Confirm destructive rollback without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Query status of a `tecus` saga by ID.
    Saga {
        /// Saga ULID identifier.
        #[arg(long)]
        id: String,
    },
    /// Manage signed immutable EROFS `sysext` system extensions.
    Sysext(SysextArgs),
}

/// Arguments for `ibctl pisasu sysext`.
#[derive(Debug, Clone, Args)]
pub struct SysextArgs {
    /// Sysext subcommand.
    #[command(subcommand)]
    pub command: SysextSubcommand,
}

/// `ibctl pisasu sysext` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum SysextSubcommand {
    /// List registered `sysext` extensions.
    List,
    /// Verify signature and mount a read-only EROFS `sysext` image.
    Mount {
        /// Extension identifier.
        #[arg(long)]
        name: String,
        /// Path to EROFS `sysext` image file on the node.
        #[arg(long)]
        image: String,
        /// Expected 64-hex `dm-verity` root hash.
        #[arg(long)]
        verity_hash: String,
        /// Path to Ed25519 signature file (raw 64-byte or JSON `{key_id,signature_b64}`).
        #[arg(long)]
        signature: PathBuf,
    },
    /// Unmount a previously mounted `sysext` extension.
    Unmount {
        /// Extension identifier.
        #[arg(long)]
        name: String,
    },
}

/// Arguments for `ibctl storage`.
#[derive(Debug, Clone, Args)]
pub struct StorageArgs {
    /// Storage subcommand.
    #[command(subcommand)]
    pub command: StorageSubcommand,
}

/// `ibctl storage` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum StorageSubcommand {
    /// Show `/var/lib/ibitus` filesystem capacity and encryption posture.
    Status,
    /// List persisted volumes.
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
        /// Confirm destructive volume deletion without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// List locally pulled OCI/WASI image records.
    Images,
    /// Register/pull an image reference and SHA-256 digest.
    PullImage {
        /// Image reference.
        #[arg(long)]
        image_ref: String,
        /// Optional `sha256:<64 hex>` digest (required for remote OCI/WASI references).
        #[arg(long, default_value = "")]
        digest: String,
        /// Require Cosign/Sigstore signature verification before admitting the image.
        #[arg(long, default_value_t = false)]
        cosign_required: bool,
        /// Path to trusted Cosign public key PEM (EC P-256 or Ed25519 SPKI).
        #[arg(long)]
        cosign_pubkey: Option<PathBuf>,
        /// Required Fulcio certificate identity pattern for keyless Cosign verification.
        #[arg(long, default_value = "")]
        cosign_identity: String,
        /// Required Fulcio OIDC issuer for keyless Cosign verification.
        #[arg(long, default_value = "")]
        cosign_issuer: String,
        /// Require a Rekor transparency log entry bundle.
        #[arg(long, default_value_t = false)]
        cosign_rekor: bool,
    },
    /// Prune unused image records.
    PruneImages {
        /// Prune all images instead of keeping first pinned entry.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Confirm pruning all images without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Wrap and export a LUKS2 recovery key escrow envelope using an EC P-256 public key PEM.
    EscrowKey {
        /// Path to PEM-encoded EC P-256 SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`).
        #[arg(long)]
        wrapping_pubkey: PathBuf,
        /// Optional output path for raw `IBESC1\0` wrapped bytes (written with mode `0600`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Arguments for `ibctl pisan`.
#[derive(Debug, Clone, Args)]
pub struct PisanArgs {
    /// Pisan subcommand.
    #[command(subcommand)]
    pub command: PisanSubcommand,
}

/// `ibctl pisan` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum PisanSubcommand {
    /// List network interfaces discovered via sysfs + `NETLINK_ROUTE`.
    Interfaces,
    /// Configure interface MTU, CIDRs, VLAN, DHCPv4/SLAAC, DNS, and static routes via `NETLINK_ROUTE`.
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
        /// Enable DHCPv4 lease acquisition on this interface.
        #[arg(long, default_value_t = false)]
        dhcp_v4: bool,
        /// Enable IPv6 SLAAC router solicitation and autoconfiguration on this interface.
        #[arg(long, default_value_t = false)]
        slaac_v6: bool,
        /// DNS resolver IP address (repeatable).
        #[arg(long = "dns")]
        dns_servers: Vec<String>,
        /// Static route formatted as `DST_CIDR@GW[:METRIC]` (repeatable).
        #[arg(long = "route")]
        routes: Vec<String>,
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
        #[arg(long = "peer-endpoint", alias = "wg-endpoint")]
        peer_endpoint: String,
        /// Allowed peer CIDRs.
        #[arg(long = "allowed-ip")]
        allowed_ips: Vec<String>,
        /// Persistent keepalive in seconds.
        #[arg(long, default_value_t = 25)]
        keepalive: u32,
    },
    /// Remove a WireGuard mesh peer from an interface.
    WireguardRemove {
        /// WireGuard interface (e.g. `wg0`).
        #[arg(long)]
        iface: String,
        /// Base64 Curve25519 peer public key.
        #[arg(long)]
        pubkey: String,
    },
    /// Show WireGuard/asoium/raicus mesh readiness.
    Mesh,
    /// Show kernel datapath packet & drop statistics.
    Stats,
}

/// Arguments for `ibctl aron`.
#[derive(Debug, Clone, Args)]
pub struct AronArgs {
    /// Aron subcommand.
    #[command(subcommand)]
    pub command: AronSubcommand,
}

/// `ibctl aron` operations.
#[derive(Debug, Clone, Subcommand)]
pub enum AronSubcommand {
    /// Show TPM 2.0 resource manager and Bottom Turtle attestation status.
    Status,
    /// Fetch X.509 authority DER bundle metadata.
    Bundle {
        /// Optional trust domain filter.
        #[arg(long = "bundle-trust-domain", default_value = "")]
        bundle_trust_domain: String,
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
    /// Request a signed TPM 2.0 remote attestation quote and verify it offline by default.
    Quote {
        /// Optional hex-encoded nonce (8..=64 bytes). Generated via OS CSPRNG when omitted.
        #[arg(long)]
        nonce: Option<String>,
        /// Optional PCR selection bitmask (decimal or `0x` hex; defaults to PCRs 7, 11, 12).
        #[arg(long)]
        pcr_mask: Option<String>,
        /// Skip offline cryptographic verification (emits raw quote marked `verified: false`).
        #[arg(long, default_value_t = false)]
        no_verify: bool,
        /// Optional expected PCR digest pin(s) formatted as `IDX=64-HEX` (repeatable).
        #[arg(long = "expected-pcr")]
        expected_pcr: Vec<String>,
    },
}

/// Arguments for `ibctl cotis`.
#[derive(Debug, Clone, Args)]
pub struct CotisArgs {
    /// Cotis subcommand.
    #[command(subcommand)]
    pub command: CotisSubcommand,
}

/// `ibctl cotis` operations.
#[derive(Debug, Clone, Subcommand)]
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
        #[arg(long = "cmd", required = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// Optional trailing arguments appended after `--cmd` (`ibctl cotis allocate ... -- --flag val`).
        #[arg(last = true)]
        command_args: Vec<String>,
        /// Environment variables (`KEY=VALUE`).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Private bind mounts (`SRC:DST[:ro|:rw[:dax]]`).
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// MicroVM disk cache durability mode (`unspecified`, `writeback`, `writethrough`, `direct-sync`).
        #[arg(long, value_enum)]
        disk_cache_mode: Option<DiskCacheModeArg>,
        /// Optional workload SPIFFE identity (`spiffe://<trust_domain>/<path>`).
        #[arg(long)]
        workload_spiffe_id: Option<String>,
        /// Mark workload as trusted first-party (required for Tier 1 OCI).
        #[arg(long, default_value_t = false)]
        trusted: bool,
        /// Request Linux `io_uring` (rejected outside Tier 2 MicroVMs).
        #[arg(long, default_value_t = false)]
        io_uring: bool,
        /// Memory cap in MiB.
        #[arg(long, default_value_t = 32)]
        memory_mb: u64,
        /// CPU quota microseconds per period.
        #[arg(long, default_value_t = 100_000)]
        cpu_quota_micros: u64,
        /// CPU period microseconds.
        #[arg(long, default_value_t = 100_000)]
        cpu_period_micros: u64,
        /// PID cap.
        #[arg(long, default_value_t = 32)]
        pids_max: u32,
        /// Cgroup v2 I/O weight (`10..=1000`).
        #[arg(long, default_value_t = 100)]
        io_weight: u64,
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
        /// Confirm destructive Cotis removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
    },
    /// Inspect status of a single Cotis.
    Get {
        /// Cotis ID.
        #[arg(long)]
        id: String,
    },
    /// List all allocated/running Cotes.
    List,
    /// Snapshot a MicroVM Cotis state to disk.
    Snapshot {
        /// Cotis ID.
        #[arg(long)]
        id: String,
        /// Snapshot identifier.
        #[arg(long)]
        snapshot_id: String,
    },
    /// Restore a MicroVM Cotis from snapshot (`allow_dirty_disk_restore` defaults false per ADR-0006).
    Restore {
        /// Cotis ID.
        #[arg(long)]
        id: String,
        /// Snapshot identifier.
        #[arg(long)]
        snapshot_id: String,
        /// Override ADR-0006 dirty-disk safety guard (audited & blocked unless explicitly enabled).
        #[arg(long, default_value_t = false)]
        allow_dirty_disk_restore: bool,
    },
    /// Hotplug resource limits on an existing Cotis (preserves omitted fields).
    Hotplug {
        /// Cotis ID.
        #[arg(long)]
        id: String,
        /// Updated memory cap in MiB.
        #[arg(long)]
        memory_mb: Option<u64>,
        /// Updated PID cap.
        #[arg(long)]
        pids_max: Option<u32>,
        /// Updated CPU quota microseconds per period.
        #[arg(long)]
        cpu_quota_micros: Option<u64>,
        /// Updated CPU period microseconds.
        #[arg(long)]
        cpu_period_micros: Option<u64>,
        /// Updated cgroup v2 I/O weight.
        #[arg(long)]
        io_weight: Option<u64>,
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
        /// Approved eBPF diagnostic profile names.
        #[arg(long = "ebpf-profile")]
        ebpf_profiles: Vec<String>,
        /// Immediately open an interactive `OpenDebugSession` stream after attaching.
        #[arg(long, default_value_t = false)]
        interactive: bool,
        /// Initial terminal columns when `--interactive` is enabled (defaults to 80).
        #[arg(long)]
        cols: Option<u32>,
        /// Initial terminal rows when `--interactive` is enabled (defaults to 24).
        #[arg(long)]
        rows: Option<u32>,
    },
    /// Open an interactive non-shell `OpenDebugSession` stream on an attached Debug Cotis.
    DebugSession {
        /// Attached Debug Cotis identifier (`dbg-<target>-<ulid>`).
        #[arg(long)]
        id: String,
        /// Session TTL in seconds (`1..=900`).
        #[arg(long)]
        ttl: u32,
        /// Initial terminal columns (defaults to 80).
        #[arg(long)]
        cols: Option<u32>,
        /// Initial terminal rows (defaults to 24).
        #[arg(long)]
        rows: Option<u32>,
    },
}

/// Arguments for `ibctl inspect`.
#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Inspect subcommand.
    #[command(subcommand)]
    pub command: InspectSubcommand,
}

/// `ibctl inspect` zero-SSH observability operations.
#[derive(Debug, Clone, Subcommand)]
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
        /// Follow live kernel log updates incrementally until Ctrl+C / EOF.
        #[arg(long, default_value_t = false)]
        follow: bool,
    },
    /// Read recorded LSM / Cedar denial audit events.
    Lsm {
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Only show denied attempts (use `--denied-only false` or `--all` to include allowed events).
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true",
            conflicts_with = "all"
        )]
        denied_only: bool,
        /// Show both allowed and denied LSM events.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Stream captured eBPF packet frames for a target workload Cotis.
    Capture {
        /// Target workload Cotis ID.
        #[arg(long)]
        target: String,
        /// Maximum number of packets to capture.
        #[arg(long, default_value_t = 100)]
        max_packets: u32,
        /// Snapshot capture length per packet in bytes.
        #[arg(long, default_value_t = 256)]
        snaplen: u32,
        /// Optional path to write captured frames as a 0600 libpcap (.pcap) file.
        #[arg(long)]
        pcap_out: Option<PathBuf>,
    },
    /// Download a sanitized POSIX ustar forensic support bundle `.tar`.
    Bundle {
        /// Local filesystem path to write the `.tar` archive (`0600` mode).
        #[arg(long)]
        out: PathBuf,
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Skip secret sanitization (default sanitizes PEM/JWT/Bearer tokens).
        #[arg(long, default_value_t = false)]
        no_sanitize: bool,
    },
    /// Show NVMe SMART, EDAC ECC, thermal zone, and archived `pstore` crash telemetry.
    Hardware,
    /// Stream structured node lifecycle, Cedar, slot, SVID, hardware, and crash events.
    Watch {
        /// Filter by event kind (repeatable).
        #[arg(long = "kind", value_enum)]
        kinds: Vec<NodeEventKindArg>,
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Follow live events incrementally until Ctrl+C / EOF.
        #[arg(long, default_value_t = false)]
        follow: bool,
        /// Number of trailing historical events to emit before following or exiting.
        #[arg(long, default_value_t = 25)]
        tail: u32,
    },
    /// Export an on-demand OpenMetrics 1.0 or OTLP/gRPC metrics snapshot.
    Metrics {
        /// Metrics serialization format (`openmetrics` or `otlp-grpc`).
        #[arg(long, value_enum, default_value_t = TelemetryFormatArg::Openmetrics)]
        format: TelemetryFormatArg,
        /// Write raw payload bytes directly to stdout (ideal for scrapers or binary OTLP).
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Show configured OpenMetrics / OTLP telemetry export endpoints.
    TelemetryConfig,
}

struct TrackingWriter<W> {
    inner: W,
    broken_pipe: bool,
}

impl<W> TrackingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            broken_pipe: false,
        }
    }
}

impl<W: Write> Write for TrackingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let res = self.inner.write(buf);
        if matches!(&res, Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe) {
            self.broken_pipe = true;
        }
        res
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let res = self.inner.flush();
        if matches!(&res, Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe) {
            self.broken_pipe = true;
        }
        res
    }
}

fn ignore_stdout_broken_pipe(
    res: Result<(), IbctlError>,
    stdout_broken_pipe: bool,
) -> Result<(), IbctlError> {
    if stdout_broken_pipe
        && matches!(&res, Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::BrokenPipe)
    {
        Ok(())
    } else {
        res
    }
}

/// Parses OS arguments (printing `--help` / `--version` cleanly to stdout with `Ok(())`),
/// executes the requested RPC, and streams formatted output to stdout.
pub async fn run_from_args<I, T>(args: I) -> Result<(), IbctlError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match IbctlCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let mut stdout = TrackingWriter::new(std::io::stdout());
            let res = write!(stdout, "{err}")
                .and_then(|()| stdout.flush())
                .map_err(IbctlError::from);
            return ignore_stdout_broken_pipe(res, stdout.broken_pipe);
        }
        Err(err) => return Err(IbctlError::Clap(err)),
    };
    let mut stdout = TrackingWriter::new(std::io::stdout());
    let res = execute_cli_to_writer(cli, &mut stdout).await;
    ignore_stdout_broken_pipe(res, stdout.broken_pipe)
}

fn transport_timeouts_for_rpc_secs(rpc_secs: u64) -> TransportTimeouts {
    let defaults = TransportTimeouts::default();
    let rpc = Duration::from_secs(rpc_secs.max(1));
    TransportTimeouts {
        connect: defaults.connect.min(rpc),
        tls_handshake: defaults.tls_handshake.min(rpc),
        rpc,
    }
}

async fn connect_for_resolved(
    conn: &ResolvedConnection,
    rpc_secs: u64,
) -> Result<IbitusClient, IbctlError> {
    let target = EndpointTarget::parse(&conn.endpoint).map_err(crate::client::ClientError::from)?;
    // Drop and zeroize client private key PEM immediately after building TLS config.
    let tls = {
        let materials =
            MtlsClientMaterials::from_pem_files(&conn.ca_cert, &conn.client_cert, &conn.client_key)
                .map_err(crate::client::ClientError::from)?;
        build_mtls_client_config(&materials, &conn.trust_domain)?
    };
    let timeouts = transport_timeouts_for_rpc_secs(rpc_secs);
    Ok(IbitusClient::connect(&target, tls, conn.server_name.as_deref(), timeouts).await?)
}

fn load_single_context(cli: &IbctlCli) -> Result<Option<NodeContext>, IbctlError> {
    if let Some(ref ctx_name) = cli.context {
        validate_context_name(ctx_name)?;
        let path = resolve_contexts_path(cli.contexts_file.as_deref())?;
        let file = read_contexts_file(&path)?.ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "contexts file '{}' does not exist",
                path.display()
            ))
        })?;
        let ctx = file.contexts.get(ctx_name).cloned().ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "unknown context '{ctx_name}' in '{}'",
                path.display()
            ))
        })?;
        return Ok(Some(ctx));
    }

    let path = match cli.contexts_file.as_deref() {
        Some(p) => resolve_contexts_path(Some(p))?,
        None => match resolve_contexts_path(None) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        },
    };
    let Some(file) = read_contexts_file(&path)? else {
        return Ok(None);
    };
    let Some(active_name) = file.active_context.as_deref() else {
        return Ok(None);
    };
    let ctx = file.contexts.get(active_name).cloned().ok_or_else(|| {
        IbctlError::InvalidArgument(format!(
            "active_context '{active_name}' not found in '{}'",
            path.display()
        ))
    })?;
    Ok(Some(ctx))
}

fn command_supports_fanout(cmd: &TopCommand) -> bool {
    !matches!(
        cmd,
        TopCommand::Context(_)
            | TopCommand::Completions { .. }
            | TopCommand::Reset(_)
            | TopCommand::Node(NodeArgs {
                command: NodeSubcommand::Reset(_),
            })
            | TopCommand::Apply { .. }
            | TopCommand::Diff { .. }
            | TopCommand::Inspect(InspectArgs {
                command: InspectSubcommand::Kmsg { follow: true, .. }
                    | InspectSubcommand::Watch { follow: true, .. }
                    | InspectSubcommand::Capture { .. }
                    | InspectSubcommand::Bundle { .. }
                    | InspectSubcommand::Metrics { raw: true, .. },
            })
            | TopCommand::Storage(StorageArgs {
                command: StorageSubcommand::EscrowKey { out: Some(_), .. },
            })
            | TopCommand::Cotis(CotisArgs {
                command: CotisSubcommand::DebugSession { .. }
                    | CotisSubcommand::Debug {
                        interactive: true,
                        ..
                    },
            })
    )
}

fn confirm_destructive_action_with_io<R: std::io::BufRead, W: Write>(
    action: &str,
    target: &str,
    yes: bool,
    is_tty: bool,
    mut reader: R,
    mut prompt_writer: W,
) -> Result<(), IbctlError> {
    if yes {
        return Ok(());
    }
    if !is_tty {
        return Err(IbctlError::InvalidArgument(format!(
            "destructive operation '{action}' ({target}) requires --yes in non-interactive mode"
        )));
    }
    write!(prompt_writer, "Confirm {action} ({target})? [y/N]: ")?;
    prompt_writer.flush()?;
    let mut answer = String::new();
    reader.read_line(&mut answer)?;
    let trimmed = answer.trim().to_ascii_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        Err(IbctlError::Aborted(format!(
            "aborted destructive operation '{action}' ({target})"
        )))
    }
}

fn validate_cli_preconditions_with_io<R: std::io::BufRead, W: Write>(
    cli: &IbctlCli,
    is_tty: bool,
    reader: R,
    prompt_writer: W,
) -> Result<(), IbctlError> {
    if cli.timeout_secs == Some(0) {
        return Err(IbctlError::InvalidArgument(
            "--timeout-secs must be >= 1".to_owned(),
        ));
    }
    match &cli.command {
        TopCommand::Node(NodeArgs {
            command: NodeSubcommand::Reboot { reason, yes, .. },
        }) => confirm_destructive_action_with_io(
            "node reboot",
            reason,
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        TopCommand::Node(NodeArgs {
            command: NodeSubcommand::Shutdown { reason, yes, .. },
        }) => confirm_destructive_action_with_io(
            "node shutdown",
            reason,
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        TopCommand::Storage(StorageArgs {
            command: StorageSubcommand::DeleteVolume { name, yes },
        }) => confirm_destructive_action_with_io(
            "storage delete-volume",
            name,
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        TopCommand::Storage(StorageArgs {
            command: StorageSubcommand::PruneImages { all: true, yes },
        }) => confirm_destructive_action_with_io(
            "storage prune-images --all",
            "all images",
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        TopCommand::Cotis(CotisArgs {
            command: CotisSubcommand::Free { id, yes },
        }) => confirm_destructive_action_with_io(
            "cotis free",
            id,
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        TopCommand::Pisasu(PisasuArgs {
            command: PisasuSubcommand::Rollback { reason, yes },
        }) => confirm_destructive_action_with_io(
            "pisasu rollback",
            reason,
            *yes,
            is_tty,
            reader,
            prompt_writer,
        ),
        _ => Ok(()),
    }
}

fn validate_cli_preconditions(cli: &IbctlCli) -> Result<(), IbctlError> {
    let is_tty = rustix::termios::isatty(std::io::stdin());
    validate_cli_preconditions_with_io(cli, is_tty, std::io::stdin().lock(), std::io::stderr())
}

struct NodeFanoutOutcome {
    ok: bool,
    result_json: Option<serde_json::Value>,
    table_text: Option<String>,
    error: Option<String>,
}

async fn execute_single_node_buffered(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: TopCommand,
    rpc_secs: u64,
) -> Result<String, IbctlError> {
    match cmd {
        TopCommand::Node(n) => node::exec_node(client, out, n.command).await,
        TopCommand::Pisasu(p) => node::exec_pisasu(client, out, p.command).await,
        TopCommand::Aron(a) => node::exec_aron(client, out, a.command).await,
        TopCommand::Storage(s) => storage_pisan::exec_storage(client, out, s.command).await,
        TopCommand::Pisan(p) => storage_pisan::exec_pisan(client, out, p.command).await,
        TopCommand::Cotis(c) => cotis::exec_cotis(client, out, c.command).await,
        TopCommand::Inspect(i) => {
            let mut buf = Vec::new();
            inspect::exec_inspect_to_writer(client, out, i.command, &mut buf, rpc_secs).await?;
            let rendered = String::from_utf8(buf).map_err(|e| {
                IbctlError::InvalidArgument(format!("non-UTF8 inspect output: {e}"))
            })?;
            Ok(rendered.trim_end_matches('\n').to_owned())
        }
        TopCommand::Reset(r) => node::exec_node(client, out, NodeSubcommand::Reset(r)).await,
        TopCommand::Apply {
            file,
            diff,
            dry_run,
        } => node::exec_apply(client, out, &file, diff, dry_run).await,
        TopCommand::Diff { file } => node::exec_diff(client, out, &file).await,
        TopCommand::Doctor | TopCommand::Context(_) | TopCommand::Completions { .. } => {
            Err(IbctlError::InvalidArgument(
                "command cannot be dispatched as a buffered node RPC".to_owned(),
            ))
        }
    }
}

async fn execute_fanout_to_writer(
    cli: IbctlCli,
    nodes_raw: &str,
    rpc_secs: u64,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    if cli.endpoint.is_some() {
        return Err(IbctlError::InvalidArgument(
            "--endpoint cannot be used with --nodes".to_owned(),
        ));
    }
    if !command_supports_fanout(&cli.command) {
        return Err(IbctlError::InvalidArgument(
            "this subcommand is interactive, streaming, local, or file-output and does not support --nodes fan-out".to_owned(),
        ));
    }
    let node_names = parse_nodes_list(nodes_raw)?;
    let path = resolve_contexts_path(cli.contexts_file.as_deref())?;
    let file = read_contexts_file(&path)?.ok_or_else(|| {
        IbctlError::InvalidArgument(format!(
            "contexts file '{}' does not exist (required for --nodes)",
            path.display()
        ))
    })?;

    let mut targets = Vec::with_capacity(node_names.len());
    for name in &node_names {
        let ctx = file.contexts.get(name).ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "unknown context '{name}' in '{}' (--nodes)",
                path.display()
            ))
        })?;
        let conn = resolve_connection_with_env(
            ConnectionOverrides {
                endpoint: None,
                trust_domain: cli.trust_domain.as_deref(),
                ca_cert: cli.ca_cert.as_deref(),
                client_cert: cli.client_cert.as_deref(),
                client_key: cli.client_key.as_deref(),
                server_name: cli.server_name.as_deref(),
            },
            Some(ctx),
            None,
        )?;
        targets.push((name.clone(), conn));
    }

    let total = targets.len();
    let mut outcomes: Vec<Option<(String, NodeFanoutOutcome)>> = (0..total).map(|_| None).collect();
    let mut next_idx = 0usize;
    let mut join_set: JoinSet<(usize, String, NodeFanoutOutcome)> = JoinSet::new();

    let spawn_one = |join_set: &mut JoinSet<(usize, String, NodeFanoutOutcome)>,
                     idx: usize,
                     node_name: String,
                     conn: ResolvedConnection,
                     cmd: TopCommand,
                     out: OutputFormat| {
        join_set.spawn(async move {
            let outcome = match connect_for_resolved(&conn, rpc_secs).await {
                Err(err) => NodeFanoutOutcome {
                    ok: false,
                    result_json: None,
                    table_text: None,
                    error: Some(sanitize_cell(&err.to_string())),
                },
                Ok(client) => match cmd {
                    TopCommand::Doctor => {
                        let report = doctor::run_doctor(&client).await;
                        let ok = report.healthy;
                        let error = (!ok).then(|| {
                            format!(
                                "doctor readiness check failed: {}/{} checks passed",
                                report.passed_checks, report.total_checks
                            )
                        });
                        let result_json = serde_json::to_value(&report).ok();
                        let table_text =
                            doctor::render_doctor_report(OutputFormat::Table, &report).ok();
                        NodeFanoutOutcome {
                            ok,
                            result_json,
                            table_text,
                            error,
                        }
                    }
                    other => {
                        match execute_single_node_buffered(&client, out, other, rpc_secs).await {
                            Ok(rendered) => match out {
                                OutputFormat::Json => {
                                    let val = serde_json::from_str::<serde_json::Value>(&rendered)
                                        .unwrap_or(serde_json::Value::String(rendered));
                                    NodeFanoutOutcome {
                                        ok: true,
                                        result_json: Some(val),
                                        table_text: None,
                                        error: None,
                                    }
                                }
                                OutputFormat::Table => NodeFanoutOutcome {
                                    ok: true,
                                    result_json: None,
                                    table_text: Some(rendered),
                                    error: None,
                                },
                            },
                            Err(err) => NodeFanoutOutcome {
                                ok: false,
                                result_json: None,
                                table_text: None,
                                error: Some(sanitize_cell(&err.to_string())),
                            },
                        }
                    }
                },
            };
            (idx, node_name, outcome)
        });
    };

    while next_idx < total && join_set.len() < MAX_FANOUT_CONCURRENCY {
        let (node_name, conn) = targets[next_idx].clone();
        spawn_one(
            &mut join_set,
            next_idx,
            node_name,
            conn,
            cli.command.clone(),
            cli.output,
        );
        next_idx += 1;
    }

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok((idx, node_name, outcome)) => {
                if let Some(slot) = outcomes.get_mut(idx) {
                    *slot = Some((node_name, outcome));
                }
            }
            Err(join_err) => {
                return Err(IbctlError::TaskJoin(join_err.to_string()));
            }
        }
        if next_idx < total {
            let (node_name, conn) = targets[next_idx].clone();
            spawn_one(
                &mut join_set,
                next_idx,
                node_name,
                conn,
                cli.command.clone(),
                cli.output,
            );
            next_idx += 1;
        }
    }

    let ordered: Vec<(String, NodeFanoutOutcome)> = outcomes.into_iter().flatten().collect();
    let failed_count = ordered.iter().filter(|(_, o)| !o.ok).count();

    match cli.output {
        OutputFormat::Json => {
            let json_items: Vec<serde_json::Value> = ordered
                .iter()
                .map(|(name, outcome)| {
                    if outcome.ok {
                        serde_json::json!({
                            "node": name,
                            "ok": true,
                            "result": outcome.result_json,
                        })
                    } else if let Some(ref res) = outcome.result_json {
                        serde_json::json!({
                            "node": name,
                            "ok": false,
                            "result": res,
                            "error": outcome.error.clone().unwrap_or_default(),
                        })
                    } else {
                        serde_json::json!({
                            "node": name,
                            "ok": false,
                            "error": outcome.error.clone().unwrap_or_default(),
                        })
                    }
                })
                .collect();
            let rendered = serde_json::to_string_pretty(&json_items)?;
            writeln!(writer, "{rendered}")?;
        }
        OutputFormat::Table => {
            let mut sections = Vec::with_capacity(ordered.len());
            for (name, outcome) in &ordered {
                let status = if outcome.ok { "ok" } else { "error" };
                let header = format!("NODE  {}  STATUS  {}", sanitize_cell(name), status);
                let body = match (&outcome.table_text, &outcome.error) {
                    (Some(tbl), Some(err)) => format!("{tbl}\nerror: {err}"),
                    (Some(tbl), None) => tbl.clone(),
                    (None, Some(err)) => format!("error: {err}"),
                    (None, None) => String::new(),
                };
                if body.is_empty() {
                    sections.push(header);
                } else {
                    sections.push(format!("{header}\n{body}"));
                }
            }
            writeln!(writer, "{}", sections.join("\n\n"))?;
        }
    }
    writer.flush()?;

    if failed_count > 0 {
        return Err(IbctlError::FanoutFailed {
            failed: failed_count,
            total,
        });
    }
    Ok(())
}

fn resolve_single_connection(cli: &IbctlCli) -> Result<ResolvedConnection, IbctlError> {
    let active_ctx = load_single_context(cli)?;
    let env_vars = EnvConnectionVars::from_process_env();
    resolve_connection_with_env(
        ConnectionOverrides {
            endpoint: cli.endpoint.as_deref(),
            trust_domain: cli.trust_domain.as_deref(),
            ca_cert: cli.ca_cert.as_deref(),
            client_cert: cli.client_cert.as_deref(),
            client_key: cli.client_key.as_deref(),
            server_name: cli.server_name.as_deref(),
        },
        active_ctx.as_ref(),
        Some(&env_vars),
    )
}

/// Connects to `oquenad` using `cli` options and streams output into `writer`.
pub async fn execute_cli_to_writer(
    cli: IbctlCli,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    match &cli.command {
        TopCommand::Context(ctx_args) => {
            if cli.nodes.is_some() {
                return Err(IbctlError::InvalidArgument(
                    "--nodes is not supported with `ibctl context`".to_owned(),
                ));
            }
            let rendered = exec_context(
                cli.contexts_file.as_deref(),
                cli.output,
                ctx_args.command.clone(),
            )?;
            writeln!(writer, "{rendered}")?;
            writer.flush()?;
            return Ok(());
        }
        TopCommand::Completions { shell } => {
            if cli.nodes.is_some() {
                return Err(IbctlError::InvalidArgument(
                    "--nodes is not supported with `ibctl completions`".to_owned(),
                ));
            }
            let script = crate::completions::generate_completions(&IbctlCli::command(), *shell);
            write!(writer, "{script}")?;
            writer.flush()?;
            return Ok(());
        }
        _ => {}
    }

    validate_cli_preconditions(&cli)?;

    let is_long_stream = matches!(
        cli.command,
        TopCommand::Inspect(InspectArgs {
            command: InspectSubcommand::Kmsg { follow: true, .. }
                | InspectSubcommand::Watch { follow: true, .. }
                | InspectSubcommand::Capture { .. },
        }) | TopCommand::Cotis(CotisArgs {
            command: CotisSubcommand::DebugSession { .. }
                | CotisSubcommand::Debug {
                    interactive: true,
                    ..
                },
        })
    );
    let rpc_secs = match cli.timeout_secs {
        Some(secs) => secs.max(1),
        None if is_long_stream => DEFAULT_LONG_STREAM_TIMEOUT_SECS,
        None => DEFAULT_UNARY_TIMEOUT_SECS,
    };

    if let Some(nodes_raw) = cli.nodes.clone() {
        return Box::pin(execute_fanout_to_writer(cli, &nodes_raw, rpc_secs, writer)).await;
    }

    let conn = resolve_single_connection(&cli)?;
    let client = Box::pin(connect_for_resolved(&conn, rpc_secs)).await?;

    match cli.command {
        TopCommand::Node(n) => {
            let rendered = Box::pin(node::exec_node(&client, cli.output, n.command)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisasu(p) => {
            let rendered = Box::pin(node::exec_pisasu(&client, cli.output, p.command)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Aron(a) => {
            let rendered = Box::pin(node::exec_aron(&client, cli.output, a.command)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Storage(s) => {
            let rendered =
                Box::pin(storage_pisan::exec_storage(&client, cli.output, s.command)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisan(p) => {
            let rendered =
                Box::pin(storage_pisan::exec_pisan(&client, cli.output, p.command)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Cotis(c) => {
            Box::pin(cotis::exec_cotis_to_writer(
                &client, cli.output, c.command, writer, rpc_secs,
            ))
            .await?;
        }
        TopCommand::Inspect(i) => {
            Box::pin(inspect::exec_inspect_to_writer(
                &client, cli.output, i.command, writer, rpc_secs,
            ))
            .await?;
        }
        TopCommand::Reset(r) => {
            let rendered = Box::pin(node::exec_node(
                &client,
                cli.output,
                NodeSubcommand::Reset(r),
            ))
            .await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Apply {
            file,
            diff,
            dry_run,
        } => {
            let rendered =
                Box::pin(node::exec_apply(&client, cli.output, &file, diff, dry_run)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Diff { file } => {
            let rendered = Box::pin(node::exec_diff(&client, cli.output, &file)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Doctor => {
            Box::pin(doctor::exec_doctor_to_writer(&client, cli.output, writer)).await?;
        }
        TopCommand::Context(_) | TopCommand::Completions { .. } => {}
    }
    writer.flush()?;
    Ok(())
}

/// Connects to `oquenad` using `cli` options and returns buffered formatted output as a `String`.
pub async fn execute_cli(cli: IbctlCli) -> Result<String, IbctlError> {
    let mut buf = Vec::new();
    execute_cli_to_writer(cli, &mut buf).await?;
    let rendered = String::from_utf8(buf)
        .map_err(|e| IbctlError::InvalidArgument(format!("non-UTF8 output buffer: {e}")))?;
    Ok(rendered.trim_end_matches('\n').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_endpoint_with_nodes_and_excludes_watch_follow_from_fanout() {
        assert!(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                "https://127.0.0.1:7443",
                "--nodes",
                "n1,n2",
                "node",
                "info",
            ])
            .is_err()
        );

        let watch_follow = IbctlCli::try_parse_from(["ibctl", "inspect", "watch", "--follow"])
            .unwrap()
            .command;
        assert!(!command_supports_fanout(&watch_follow));

        let watch_once = IbctlCli::try_parse_from(["ibctl", "inspect", "watch"])
            .unwrap()
            .command;
        assert!(command_supports_fanout(&watch_once));
    }

    struct FailingWriter {
        fail_write: Option<std::io::ErrorKind>,
        fail_flush: Option<std::io::ErrorKind>,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self.fail_write {
                Some(kind) => Err(std::io::Error::new(kind, "write failure")),
                None => Ok(buf.len()),
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            match self.fail_flush {
                Some(kind) => Err(std::io::Error::new(kind, "flush failure")),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn tracking_writer_records_only_broken_pipe_and_propagates_errors() {
        let mut w_write_epipe = TrackingWriter::new(FailingWriter {
            fail_write: Some(std::io::ErrorKind::BrokenPipe),
            fail_flush: None,
        });
        let err = w_write_epipe.write(b"hi").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(w_write_epipe.broken_pipe);

        let mut w_flush_epipe = TrackingWriter::new(FailingWriter {
            fail_write: None,
            fail_flush: Some(std::io::ErrorKind::BrokenPipe),
        });
        assert_eq!(w_flush_epipe.write(b"hi").unwrap(), 2);
        assert!(!w_flush_epipe.broken_pipe);
        let err = w_flush_epipe.flush().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(w_flush_epipe.broken_pipe);

        let mut w_other = TrackingWriter::new(FailingWriter {
            fail_write: Some(std::io::ErrorKind::PermissionDenied),
            fail_flush: Some(std::io::ErrorKind::ConnectionReset),
        });
        assert_eq!(
            w_other.write(b"hi").unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            w_other.flush().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert!(!w_other.broken_pipe);
    }

    #[test]
    fn ignore_stdout_broken_pipe_suppresses_only_stdout_epipe() {
        let stdout_epipe = Err(IbctlError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        )));
        assert!(ignore_stdout_broken_pipe(stdout_epipe, true).is_ok());

        let non_stdout_epipe = Err(IbctlError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "backend pipe closed",
        )));
        assert!(matches!(
            ignore_stdout_broken_pipe(non_stdout_epipe, false),
            Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::BrokenPipe
        ));

        let other_io = Err(IbctlError::Io(std::io::Error::other("doctor failed")));
        assert!(matches!(
            ignore_stdout_broken_pipe(other_io, true),
            Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::Other
        ));
    }

    #[test]
    fn transport_timeouts_cap_connect_and_tls_handshake_to_rpc_deadline() {
        let defaults = TransportTimeouts::default();

        let zero = transport_timeouts_for_rpc_secs(0);
        assert_eq!(zero.connect, Duration::from_secs(1));
        assert_eq!(zero.tls_handshake, Duration::from_secs(1));
        assert_eq!(zero.rpc, Duration::from_secs(1));

        let one = transport_timeouts_for_rpc_secs(1);
        assert_eq!(one.connect, Duration::from_secs(1));
        assert_eq!(one.tls_handshake, Duration::from_secs(1));
        assert_eq!(one.rpc, Duration::from_secs(1));

        let two = transport_timeouts_for_rpc_secs(2);
        assert_eq!(two.connect, Duration::from_secs(2));
        assert_eq!(two.tls_handshake, Duration::from_secs(2));
        assert_eq!(two.rpc, Duration::from_secs(2));

        let thirty = transport_timeouts_for_rpc_secs(30);
        assert_eq!(thirty.connect, defaults.connect);
        assert_eq!(thirty.tls_handshake, defaults.tls_handshake);
        assert_eq!(thirty.rpc, Duration::from_secs(30));
    }

    #[test]
    fn enforces_destructive_guards_fanout_exclusions_bare_bools_timeout_and_typed_errors() {
        // Destructive ops reject missing --yes in non-TTY mode; non-all prune-images passes.
        for args in [
            vec!["ibctl", "node", "reboot"],
            vec!["ibctl", "node", "shutdown"],
            vec!["ibctl", "storage", "delete-volume", "--name", "v1"],
            vec!["ibctl", "storage", "prune-images", "--all"],
            vec!["ibctl", "cotis", "free", "--id", "c1"],
            vec!["ibctl", "pisasu", "rollback"],
        ] {
            let cli = IbctlCli::try_parse_from(args.clone()).unwrap();
            let err = validate_cli_preconditions_with_io(&cli, false, std::io::empty(), Vec::new())
                .unwrap_err();
            assert!(
                matches!(err, IbctlError::InvalidArgument(_)),
                "expected InvalidArgument for {args:?}, got {err:?}"
            );
            let mut prompt = Vec::new();
            let aborted = validate_cli_preconditions_with_io(
                &cli,
                true,
                std::io::Cursor::new(b"n\n"),
                &mut prompt,
            )
            .unwrap_err();
            assert!(matches!(aborted, IbctlError::Aborted(_)));
            assert!(String::from_utf8_lossy(&prompt).contains("[y/N]"));
            assert!(
                validate_cli_preconditions_with_io(
                    &cli,
                    true,
                    std::io::Cursor::new(b"yes\n"),
                    Vec::new(),
                )
                .is_ok()
            );
            let mut with_yes = args;
            with_yes.push("--yes");
            let cli_yes = IbctlCli::try_parse_from(with_yes).unwrap();
            assert!(
                validate_cli_preconditions_with_io(&cli_yes, false, std::io::empty(), Vec::new())
                    .is_ok()
            );
        }
        let prune_safe = IbctlCli::try_parse_from(["ibctl", "storage", "prune-images"]).unwrap();
        assert!(
            validate_cli_preconditions_with_io(&prune_safe, false, std::io::empty(), Vec::new())
                .is_ok()
        );

        // --timeout-secs 0 is rejected instead of clamping to 1s.
        let zero_to =
            IbctlCli::try_parse_from(["ibctl", "--timeout-secs", "0", "node", "info"]).unwrap();
        assert!(matches!(
            validate_cli_preconditions_with_io(&zero_to, false, std::io::empty(), Vec::new()),
            Err(IbctlError::InvalidArgument(_))
        ));

        // --nodes excludes reset, node reset, apply, diff, and inspect metrics --raw.
        for args in [
            vec!["ibctl", "reset", "--confirm-token", "RESET:n1"],
            vec!["ibctl", "node", "reset", "--confirm-token", "RESET:n1"],
            vec!["ibctl", "apply", "--file", "/tmp/c.toml"],
            vec!["ibctl", "diff", "--file", "/tmp/c.toml"],
            vec!["ibctl", "inspect", "metrics", "--raw"],
        ] {
            let cli = IbctlCli::try_parse_from(args.clone()).unwrap();
            assert!(
                !command_supports_fanout(&cli.command),
                "expected fanout exclusion for {args:?}"
            );
        }

        // Bare boolean flags --wipe-state and --clear-tpm-seal parse as true, explicit false as false.
        let bare = IbctlCli::try_parse_from([
            "ibctl",
            "node",
            "reset",
            "--confirm-token",
            "RESET:n1",
            "--wipe-state",
            "--clear-tpm-seal",
        ])
        .unwrap();
        if let TopCommand::Node(NodeArgs {
            command: NodeSubcommand::Reset(r),
        }) = bare.command
        {
            assert!(r.wipe_state);
            assert!(r.clear_tpm_seal);
        } else {
            panic!("expected NodeResetArgs");
        }
        let explicit_false = IbctlCli::try_parse_from([
            "ibctl",
            "reset",
            "--confirm-token",
            "RESET:n1",
            "--wipe-state",
            "false",
            "--clear-tpm-seal",
            "false",
        ])
        .unwrap();
        if let TopCommand::Reset(r) = explicit_false.command {
            assert!(!r.wipe_state);
            assert!(!r.clear_tpm_seal);
        } else {
            panic!("expected Reset");
        }

        // Typed IbctlError display strings do NOT mislabel non-I/O failures as "I/O error:".
        let doc_err = IbctlError::DoctorUnhealthy {
            passed: 5,
            total: 7,
        };
        assert!(!doc_err.to_string().contains("I/O error:"));
        let fan_err = IbctlError::FanoutFailed {
            failed: 1,
            total: 3,
        };
        assert!(!fan_err.to_string().contains("I/O error:"));
        let dbg_err = IbctlError::DebugSessionExited(42);
        assert!(!dbg_err.to_string().contains("I/O error:"));
        let to_err = IbctlError::DebugSessionTimedOut(5);
        assert!(!to_err.to_string().contains("I/O error:"));
    }
}
