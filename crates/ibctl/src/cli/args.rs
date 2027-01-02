// SPDX-License-Identifier: Apache-2.0
//! Clap command tree, boxed enum variants (SE-8), English aliases, and help examples (ibctl).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use quatiara::v0::{CotisTier, DiskCacheMode, NodeEventKind, TelemetryFormat};

use crate::completions::ShellKind;
use crate::contexts::ContextArgs;
use crate::doctor::DoctorArgs;
use crate::format::OutputFormat;

/// Execution tier flag values accepted by ibctl cotis allocate.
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

/// Disk cache durability policy flag values accepted by ibctl cotis allocate.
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

/// Structured node event kind filter accepted by ibctl inspect watch --kind.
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

/// Metrics export serialization format accepted by ibctl inspect metrics --format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TelemetryFormatArg {
    /// OpenMetrics 1.0 text exposition format.
    Openmetrics,
    /// OTLP/gRPC protobuf ExportMetricsServiceRequest payload.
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

/// Top-level ibctl CLI options and subcommands.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "ibctl",
    version,
    about = "Remote mTLS operator CLI for IbitusOS",
    after_help = "Examples:\n  ibctl context list\n  ibctl doctor --profile prod\n  ibctl node info -o wide\n  ibctl update status\n  ibctl --nodes node-a,node-b node health --output json"
)]
pub struct IbctlCli {
    /// Target oquenad endpoint (unix:///abs/path or https://host:port).
    /// Falls back to IBITUS_ENDPOINT only when no context or --nodes profile is pinned.
    #[arg(
        long,
        global = true,
        conflicts_with = "nodes",
        help_heading = "Global Options"
    )]
    pub endpoint: Option<String>,

    /// Named context from contexts.toml to target.
    #[arg(
        long,
        global = true,
        conflicts_with = "nodes",
        help_heading = "Global Options"
    )]
    pub context: Option<String>,

    /// Comma-separated list of context names for concurrent bounded fan-out.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub nodes: Option<String>,

    /// Override path to contexts.toml (defaults to $XDG_CONFIG_HOME/ibitus/contexts.toml).
    #[arg(long, global = true, help_heading = "Global Options")]
    pub contexts_file: Option<PathBuf>,

    /// PEM-encoded trust bundle CA certificate(s).
    /// Falls back to IBITUS_CA_CERT only when no context or --nodes profile is pinned.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub ca_cert: Option<PathBuf>,

    /// PEM-encoded operator client certificate chain.
    /// Falls back to IBITUS_CLIENT_CERT only when no context or --nodes profile is pinned.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub client_cert: Option<PathBuf>,

    /// PEM-encoded operator client private key.
    /// Falls back to IBITUS_CLIENT_KEY only when no context or --nodes profile is pinned.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub client_key: Option<PathBuf>,

    /// Optional TLS SNI override (defaults to host from --endpoint, or localhost for UDS).
    #[arg(long, global = true, help_heading = "Global Options")]
    pub server_name: Option<String>,

    /// Expected SPIFFE trust domain for verifying server spiffe://<trust_domain>/system/oquenad.
    /// Falls back to IBITUS_TRUST_DOMAIN only when no context or --nodes profile is pinned.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub trust_domain: Option<String>,

    /// Output format (table, wide, or json).
    #[arg(
        long,
        short = 'o',
        global = true,
        value_enum,
        default_value_t = OutputFormat::Table,
        help_heading = "Global Options"
    )]
    pub output: OutputFormat,

    /// Omit header line in table and wide output modes.
    #[arg(
        long,
        global = true,
        default_value_t = false,
        help_heading = "Global Options"
    )]
    pub no_header: bool,

    /// Per-RPC deadline in seconds (>= 1; defaults to 30s, or 3600s for streaming/debug sessions).
    #[arg(
        long,
        global = true,
        value_parser = clap::value_parser!(u64).range(1..),
        help_heading = "Global Options"
    )]
    pub timeout_secs: Option<u64>,

    /// Required exact node count confirmation for mutating --nodes fleet commands.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub confirm_fleet: Option<usize>,

    /// Target resource group.
    #[command(subcommand)]
    pub command: TopCommand,
}

/// Top-level resource command groups covering all 7 quatiara.v0 services.
#[derive(Debug, Clone, Subcommand)]
pub enum TopCommand {
    /// Sovereign node info, health, System Cotes, policy install, and power control (NodeService).
    Node(Box<NodeArgs>),
    /// A/B immutable update slots and sagas (PisasuService; alias: update).
    #[command(visible_alias = "update")]
    Pisasu(Box<PisasuArgs>),
    /// Persistent state partition, volumes, and OCI images (StorageService).
    Storage(Box<StorageArgs>),
    /// Networking interfaces, WireGuard peers, and datapath stats (PisanService; alias: network).
    #[command(visible_alias = "network")]
    Pisan(Box<PisanArgs>),
    /// TPM 2.0 attestation, clock readiness, trust bundle, and JWT-SVIDs (AronService; alias: identity).
    #[command(visible_alias = "identity")]
    Aron(Box<AronArgs>),
    /// Multi-tier workload Cotis lifecycle and ephemeral debug Cotes (CotisService).
    Cotis(Box<CotisArgs>),
    /// Zero-SSH process, cgroup, kernel log, LSM audit, and support bundle inspection (InspectService).
    Inspect(Box<InspectArgs>),
    /// Remote cryptographic wipe and factory reset (NodeService.ResetNode alias for node reset).
    Reset(Box<NodeResetArgs>),
    /// Declaratively reconcile a TOML or JSON NodeConfig manifest (NodeService.ApplyNodeConfig).
    #[command(
        after_help = "Examples:\n  ibctl apply --file ./node-config.toml --diff --dry-run\n  ibctl apply --file ./node-config.toml"
    )]
    Apply(Box<ApplyArgs>),
    /// Compare a TOML or JSON NodeConfig manifest against live node state (NodeService.DiffNodeConfig).
    Diff {
        /// Path to TOML or JSON NodeConfig manifest file.
        #[arg(long)]
        file: PathBuf,
    },
    /// Run local preflight plus 7 PQ-mTLS node readiness checks against target node(s).
    #[command(
        after_help = "Examples:\n  ibctl doctor\n  ibctl doctor --profile dogfood\n  ibctl doctor --profile prod -o wide"
    )]
    Doctor(DoctorArgs),
    /// Manage saved node connection profiles in ~/.config/ibitus/contexts.toml.
    Context(Box<ContextArgs>),
    /// Generate shell completion scripts (bash, zsh, fish).
    Completions {
        /// Target shell dialect.
        #[arg(value_enum)]
        shell: ShellKind,
    },
}

/// Arguments for top-level `ibctl apply` (boxed to keep `TopCommand` <= 64 bytes).
#[derive(Debug, Clone, Args)]
pub struct ApplyArgs {
    /// Path to TOML or JSON NodeConfig manifest file.
    #[arg(long)]
    pub file: PathBuf,
    /// Show computed configuration diff alongside apply result.
    #[arg(long, default_value_t = false)]
    pub diff: bool,
    /// Validate and compute drifts without mutating node state.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Pin ephemeral Day-0 Maintenance Mode TLS certificate SHA-256 hex fingerprint.
    #[arg(long)]
    pub maintenance_fingerprint: Option<String>,
    /// Pin TPM 2.0 Endorsement Key SHA-256 fingerprint embedded in Maintenance Mode URI SAN.
    #[arg(long, requires = "maintenance_fingerprint")]
    pub tpm_ek_fingerprint: Option<String>,
}

/// Arguments shared by ibctl node reset and top-level ibctl reset.
#[derive(Debug, Clone, Args)]
pub struct NodeResetArgs {
    /// Cryptographically wipe LUKS2 headers and /var/lib/ibitus state directories.
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub wipe_state: bool,
    /// Skip wiping LUKS2 headers and /var/lib/ibitus state directories.
    #[arg(long, default_value_t = false, conflicts_with = "wipe_state")]
    pub no_wipe_state: bool,
    /// Overwrite and remove TPM-sealed blobs, Factotum keys, and gateway keys.
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub clear_tpm_seal: bool,
    /// Skip overwriting TPM-sealed blobs and keys.
    #[arg(long, default_value_t = false, conflicts_with = "clear_tpm_seal")]
    pub no_clear_tpm_seal: bool,
    /// Write Maintenance Mode marker and reboot instead of powering off.
    #[arg(long, default_value_t = false)]
    pub reboot_to_maintenance: bool,
    /// Required exact confirmation token (RESET:<node_id>).
    #[arg(long)]
    pub confirm_token: String,
    /// Audit reason recorded in tecus WAL prior to erasure.
    #[arg(long, default_value = "operator-factory-reset")]
    pub reason: String,
}

impl NodeResetArgs {
    /// Returns effective wipe_state flag after applying --no-wipe-state.
    #[must_use]
    pub const fn effective_wipe_state(&self) -> bool {
        if self.no_wipe_state {
            false
        } else {
            self.wipe_state
        }
    }

    /// Returns effective clear_tpm_seal flag after applying --no-clear-tpm-seal.
    #[must_use]
    pub const fn effective_clear_tpm_seal(&self) -> bool {
        if self.no_clear_tpm_seal {
            false
        } else {
            self.clear_tpm_seal
        }
    }
}

/// Arguments for ibctl node.
#[derive(Debug, Clone, Args)]
pub struct NodeArgs {
    /// Node subcommand.
    #[command(subcommand)]
    pub command: NodeSubcommand,
}

/// ibctl node operations.
#[derive(Debug, Clone, Subcommand)]
pub enum NodeSubcommand {
    /// Show sovereign node metadata.
    Info,
    /// Show node health, clock sync, and dm-verity enforcement.
    Health,
    /// Show Day-0 bootstrap seed discovery and Ed25519 verification status.
    Day0Status,
    /// List compartmentalized System Cotes supervised by ipisd.
    SystemCotes,
    /// Show hardware inventory (SMBIOS, CPU, memory, PCI, NICs, NVMe).
    Inventory,
    /// Show NUMA node topology, distances, and PCI locality.
    Topology,
    /// Trigger a controlled host reboot via Cedar NodeAdmin.
    Reboot {
        /// Audit reason recorded in tecus WAL.
        #[arg(long, default_value = "operator-reboot")]
        reason: String,
        /// Force reboot even if workloads are active.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Confirm destructive reboot without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Trigger a controlled host poweroff via Cedar NodeAdmin.
    Shutdown {
        /// Audit reason recorded in tecus WAL.
        #[arg(long, default_value = "operator-shutdown")]
        reason: String,
        /// Force poweroff even if workloads are active.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Confirm destructive shutdown without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Remote cryptographic wipe and factory reset guarded by Cedar NodeReset.
    Reset(Box<NodeResetArgs>),
    /// Verify and hot-swap a signed Cedar policy bundle (NodeService.InstallPolicyBundle).
    InstallPolicy {
        /// Path to TOML or JSON SignedPolicyBundle manifest file.
        #[arg(long)]
        file: PathBuf,
        /// Validate signatures, quorum, and Cedar compilation without activating.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// Arguments for ibctl pisasu.
#[derive(Debug, Clone, Args)]
pub struct PisasuArgs {
    /// Pisasu subcommand.
    #[command(subcommand)]
    pub command: PisasuSubcommand,
}

/// ibctl pisasu operations.
#[derive(Debug, Clone, Subcommand)]
pub enum PisasuSubcommand {
    /// Show active A/B slot, boot confirmation status, and per-slot metadata.
    Status,
    /// Mark current A/B slot boot healthy via transactional tecus saga.
    ConfirmBoot {
        /// Optional audit notes stored with the confirmation request.
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// Stage an update into the inactive A/B slot.
    #[command(
        after_help = "Examples:\n  ibctl pisasu stage --uri https://updates.example/ibitus-0.3.0.img --verity-hash <64-HEX> --dry-run"
    )]
    Stage {
        /// TUF metadata target version/URI.
        #[arg(long)]
        uri: String,
        /// Expected 64-hex SHA-256 dm-verity root hash.
        #[arg(long)]
        verity_hash: String,
        /// Validate staging preconditions without mutating slots.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Commit a staged A/B update for next boot.
    Commit {
        /// Saga ID returned by stage.
        #[arg(long, default_value = "")]
        saga_id: String,
        /// Reboot immediately after committing.
        #[arg(long, default_value_t = false)]
        reboot: bool,
        /// Confirm destructive --reboot without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Roll back to the opposite bootable slot or abort unconfirmed staging.
    Rollback {
        /// Reason for rollback.
        #[arg(long, default_value = "manual-rollback")]
        reason: String,
        /// Confirm destructive rollback without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Query status of a tecus saga by ID.
    Saga {
        /// Saga ULID identifier.
        #[arg(long)]
        id: String,
    },
    /// Manage signed immutable EROFS sysext system extensions.
    Sysext(SysextArgs),
}

/// Arguments for ibctl pisasu sysext.
#[derive(Debug, Clone, Args)]
pub struct SysextArgs {
    /// Sysext subcommand.
    #[command(subcommand)]
    pub command: SysextSubcommand,
}

/// ibctl pisasu sysext operations.
#[derive(Debug, Clone, Subcommand)]
pub enum SysextSubcommand {
    /// List registered sysext extensions.
    List,
    /// Verify signature and mount a read-only EROFS sysext image.
    #[command(
        after_help = "Examples:\n  ibctl pisasu sysext mount --name diag --image /var/lib/ibitus/diag.erofs --verity-hash <64-HEX> --signature ./diag.sig"
    )]
    Mount {
        /// Extension identifier.
        #[arg(long)]
        name: String,
        /// Path to EROFS sysext image file on the node.
        #[arg(long)]
        image: String,
        /// Expected 64-hex dm-verity root hash.
        #[arg(long)]
        verity_hash: String,
        /// Path to Ed25519 signature file (raw 64-byte or JSON {key_id,signature_b64}).
        #[arg(long)]
        signature: PathBuf,
    },
    /// Unmount a previously mounted sysext extension.
    Unmount {
        /// Extension identifier.
        #[arg(long)]
        name: String,
    },
}

/// Arguments for ibctl storage.
#[derive(Debug, Clone, Args)]
pub struct StorageArgs {
    /// Storage subcommand.
    #[command(subcommand)]
    pub command: StorageSubcommand,
}

/// Arguments for ibctl storage pull-image / image pull.
#[derive(Debug, Clone, Args)]
#[command(
    after_help = "Examples:\n  ibctl storage pull-image --image-ref ghcr.io/org/app:1.0 --digest sha256:<64-HEX> --cosign-required --cosign-pubkey ./cosign.pub"
)]
pub struct PullImageArgs {
    /// Image reference.
    #[arg(long)]
    pub image_ref: String,
    /// Optional sha256:<64 hex> digest (required for remote OCI/WASI references).
    #[arg(long, default_value = "")]
    pub digest: String,
    /// Require Cosign/Sigstore signature verification before admitting the image.
    #[arg(long, default_value_t = false)]
    pub cosign_required: bool,
    /// Path to trusted Cosign public key PEM (EC P-256 or Ed25519 SPKI).
    #[arg(long)]
    pub cosign_pubkey: Option<PathBuf>,
    /// Required Fulcio certificate identity pattern for keyless Cosign verification.
    #[arg(long, default_value = "")]
    pub cosign_identity: String,
    /// Required Fulcio OIDC issuer for keyless Cosign verification.
    #[arg(long, default_value = "")]
    pub cosign_issuer: String,
    /// Require a Rekor transparency log entry bundle.
    #[arg(long, default_value_t = false)]
    pub cosign_rekor: bool,
}

/// Nested volume resource subcommands under ibctl storage volume.
#[derive(Debug, Clone, Args)]
pub struct StorageVolumeArgs {
    /// Volume subcommand.
    #[command(subcommand)]
    pub command: StorageVolumeSubcommand,
}

/// Operations under ibctl storage volume.
#[derive(Debug, Clone, Subcommand)]
pub enum StorageVolumeSubcommand {
    /// List persisted volumes.
    List,
    /// Create a persistent volume directory under /var/lib/ibitus/volumes.
    Create {
        /// Volume identifier ([a-z0-9_-]).
        #[arg(long)]
        name: String,
        /// Quota size in bytes.
        #[arg(long)]
        size_bytes: u64,
    },
    /// Delete a persisted volume directory.
    Delete {
        /// Volume identifier.
        #[arg(long)]
        name: String,
        /// Confirm destructive volume deletion without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// Nested image resource subcommands under ibctl storage image.
#[derive(Debug, Clone, Args)]
pub struct StorageImageArgs {
    /// Image subcommand.
    #[command(subcommand)]
    pub command: StorageImageSubcommand,
}

/// Operations under ibctl storage image.
#[derive(Debug, Clone, Subcommand)]
pub enum StorageImageSubcommand {
    /// List locally pulled OCI/WASI image records.
    List,
    /// Register/pull an image reference and SHA-256 digest.
    Pull(Box<PullImageArgs>),
    /// Prune unused image records.
    Prune {
        /// Prune all images instead of keeping first pinned entry.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Confirm pruning all images without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Remove a single pulled image reference.
    Remove {
        /// Image reference to remove.
        #[arg(long)]
        image_ref: String,
        /// Confirm destructive image removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// ibctl storage operations.
#[derive(Debug, Clone, Subcommand)]
pub enum StorageSubcommand {
    /// Show /var/lib/ibitus filesystem capacity and encryption posture.
    Status,
    /// Show content-addressed image store and layer disk usage.
    Usage,
    /// Manage persisted volumes (list, create, delete).
    Volume(StorageVolumeArgs),
    /// Manage local OCI/WASI images (list, pull, prune).
    Image(StorageImageArgs),
    /// List persisted volumes.
    Volumes,
    /// Create a persistent volume directory under /var/lib/ibitus/volumes.
    CreateVolume {
        /// Volume identifier ([a-z0-9_-]).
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
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// List locally pulled OCI/WASI image records.
    Images,
    /// Register/pull an image reference and SHA-256 digest.
    PullImage(Box<PullImageArgs>),
    /// Remove a single pulled image reference.
    RemoveImage {
        /// Image reference to remove.
        #[arg(long)]
        image_ref: String,
        /// Confirm destructive image removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Prune unused image records.
    PruneImages {
        /// Prune all images instead of keeping first pinned entry.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Confirm pruning all images without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Wrap and export a LUKS2 recovery key escrow envelope using an EC P-256 public key PEM.
    #[command(
        after_help = "Examples:\n  ibctl storage escrow-key --wrapping-pubkey ./escrow.pub.pem --out ./recovery.escrow"
    )]
    EscrowKey {
        /// Path to PEM-encoded EC P-256 SubjectPublicKeyInfo (BEGIN PUBLIC KEY).
        #[arg(long)]
        wrapping_pubkey: PathBuf,
        /// Optional output path for raw IBESC1\0 wrapped bytes (written with mode 0600).
        #[arg(long, alias = "out-file")]
        out: Option<PathBuf>,
    },
}

/// Arguments for ibctl pisan.
#[derive(Debug, Clone, Args)]
pub struct PisanArgs {
    /// Pisan subcommand.
    #[command(subcommand)]
    pub command: PisanSubcommand,
}

/// Link kind values accepted by ibctl pisan configure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LinkKindArg {
    /// Physical NIC.
    Physical,
    /// 802.1Q VLAN interface.
    Vlan,
    /// Kernel link aggregation bond interface.
    Bond,
    /// Linux bridge interface.
    Bridge,
    /// Virtual routing and forwarding (VRF) interface.
    Vrf,
}

impl From<LinkKindArg> for quatiara::v0::LinkKind {
    fn from(arg: LinkKindArg) -> Self {
        match arg {
            LinkKindArg::Physical => Self::Physical,
            LinkKindArg::Vlan => Self::Vlan,
            LinkKindArg::Bond => Self::Bond,
            LinkKindArg::Bridge => Self::Bridge,
            LinkKindArg::Vrf => Self::Vrf,
        }
    }
}

/// Bond mode values accepted by ibctl pisan configure --bond-mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BondModeArg {
    /// Active-backup failover bonding.
    ActiveBackup,
    /// XOR hash transmit balancing.
    BalanceXor,
    /// IEEE 802.3ad dynamic link aggregation (LACP).
    Ieee8023ad,
}

impl From<BondModeArg> for quatiara::v0::BondMode {
    fn from(arg: BondModeArg) -> Self {
        match arg {
            BondModeArg::ActiveBackup => Self::ActiveBackup,
            BondModeArg::BalanceXor => Self::BalanceXor,
            BondModeArg::Ieee8023ad => Self::Ieee8023ad,
        }
    }
}

/// Bond transmit hash policy values accepted by ibctl pisan configure --bond-xmit-hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BondXmitHashArg {
    /// Layer 2 MAC hash.
    Layer2,
    /// Layer 2+3 MAC and IP hash.
    Layer23,
    /// Layer 3+4 IP and port hash.
    Layer34,
}

impl From<BondXmitHashArg> for quatiara::v0::BondXmitHashPolicy {
    fn from(arg: BondXmitHashArg) -> Self {
        match arg {
            BondXmitHashArg::Layer2 => Self::Layer2,
            BondXmitHashArg::Layer23 => Self::Layer23,
            BondXmitHashArg::Layer34 => Self::Layer34,
        }
    }
}

/// Arguments for ibctl pisan configure / interface configure.
#[derive(Debug, Clone, Args)]
#[command(
    after_help = "Examples:\n  ibctl pisan configure --name eth0 --mtu 1500 --cidr 10.0.2.15/24 --dns 1.1.1.1 --route 0.0.0.0/0@10.0.2.1\n  ibctl pisan configure --name bond0 --link-kind bond --bond-mode ieee8023ad --slave eth0 --slave eth1"
)]
pub struct PisanConfigureArgs {
    /// Interface name (for example eth0).
    #[arg(long)]
    pub name: String,
    /// Interface MTU (576..=9216, or 0 to keep current).
    #[arg(long, default_value_t = 0)]
    pub mtu: u32,
    /// CIDR addresses (ip/prefix).
    #[arg(long = "cidr")]
    pub cidrs: Vec<String>,
    /// Optional VLAN ID.
    #[arg(long, default_value_t = 0)]
    pub vlan_id: u32,
    /// Enable DHCPv4 lease acquisition on this interface.
    #[arg(long, default_value_t = false)]
    pub dhcp_v4: bool,
    /// Enable IPv6 SLAAC router solicitation and autoconfiguration on this interface.
    #[arg(long, default_value_t = false)]
    pub slaac_v6: bool,
    /// DNS resolver IP address (repeatable).
    #[arg(long = "dns")]
    pub dns_servers: Vec<String>,
    /// Static route formatted as DST_CIDR@GW\[:METRIC\] (repeatable).
    #[arg(
        long = "route",
        help = "Static route formatted as DST_CIDR@GW[:METRIC] (repeatable)."
    )]
    pub routes: Vec<String>,
    /// Interface link kind (physical, vlan, bond, bridge, vrf).
    #[arg(long, value_enum)]
    pub link_kind: Option<LinkKindArg>,
    /// Bonding mode for link-kind=bond.
    #[arg(long, value_enum)]
    pub bond_mode: Option<BondModeArg>,
    /// MII link monitoring interval in milliseconds for bonding.
    #[arg(long, default_value_t = 0)]
    pub bond_miimon_ms: u32,
    /// Transmit hash policy for bonding.
    #[arg(long, value_enum)]
    pub bond_xmit_hash: Option<BondXmitHashArg>,
    /// Enable fast LACP rate (1s) for 802.3ad bonding.
    #[arg(long, default_value_t = false)]
    pub bond_lacp_fast: bool,
    /// Minimum active slave links for bonding.
    #[arg(long, default_value_t = 0)]
    pub bond_min_links: u32,
    /// Enable Spanning Tree Protocol (STP) for link-kind=bridge.
    #[arg(long, default_value_t = false)]
    pub bridge_stp: bool,
    /// Enable VLAN filtering for link-kind=bridge.
    #[arg(long, default_value_t = false)]
    pub bridge_vlan_filtering: bool,
    /// Routing table ID for link-kind=vrf.
    #[arg(long)]
    pub vrf_table: Option<u32>,
    /// Enslaved member interface name (repeatable).
    #[arg(long = "slave")]
    pub slave_interfaces: Vec<String>,
    /// Optional master bridge or VRF interface name.
    #[arg(long)]
    pub master_interface: Option<String>,
}

/// Arguments for ibctl pisan wireguard-peer / wireguard add-peer.
#[derive(Debug, Clone, Args)]
#[command(
    after_help = "Examples:\n  ibctl pisan wireguard-peer --iface wg0 --pubkey <B64> --peer-endpoint 198.51.100.1:51820 --allowed-ip 10.99.0.0/24"
)]
pub struct WireguardPeerArgs {
    /// WireGuard interface (for example wg0).
    #[arg(long)]
    pub iface: String,
    /// Base64 Curve25519 peer public key.
    #[arg(long)]
    pub pubkey: String,
    /// Remote UDP host:port endpoint.
    #[arg(long = "peer-endpoint", alias = "wg-endpoint")]
    pub peer_endpoint: String,
    /// Allowed peer CIDRs.
    #[arg(long = "allowed-ip")]
    pub allowed_ips: Vec<String>,
    /// Persistent keepalive in seconds.
    #[arg(long, default_value_t = 25)]
    pub keepalive: u32,
}

/// Nested interface subcommands under ibctl pisan interface.
#[derive(Debug, Clone, Args)]
pub struct PisanInterfaceArgs {
    /// Interface subcommand.
    #[command(subcommand)]
    pub command: PisanInterfaceSubcommand,
}

/// Operations under ibctl pisan interface.
#[derive(Debug, Clone, Subcommand)]
pub enum PisanInterfaceSubcommand {
    /// List network interfaces discovered via sysfs and NETLINK_ROUTE.
    List,
    /// Configure interface MTU, CIDRs, VLAN, DHCPv4/SLAAC, DNS, and static routes.
    Configure(Box<PisanConfigureArgs>),
}

/// Nested WireGuard subcommands under ibctl pisan wireguard (alias: wg).
#[derive(Debug, Clone, Args)]
pub struct PisanWireguardArgs {
    /// WireGuard subcommand.
    #[command(subcommand)]
    pub command: PisanWireguardSubcommand,
}

/// Operations under ibctl pisan wireguard.
#[derive(Debug, Clone, Subcommand)]
pub enum PisanWireguardSubcommand {
    /// Configure a WireGuard mesh peer.
    AddPeer(Box<WireguardPeerArgs>),
    /// Remove a WireGuard mesh peer from an interface.
    RemovePeer {
        /// WireGuard interface (for example wg0).
        #[arg(long)]
        iface: String,
        /// Base64 Curve25519 peer public key.
        #[arg(long)]
        pubkey: String,
        /// Confirm destructive peer removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// ibctl pisan operations.
#[derive(Debug, Clone, Subcommand)]
pub enum PisanSubcommand {
    /// Manage network interfaces (list, configure).
    Interface(PisanInterfaceArgs),
    /// Manage WireGuard mesh peers (add-peer, remove-peer; alias: wg).
    #[command(visible_alias = "wg")]
    Wireguard(PisanWireguardArgs),
    /// List network interfaces discovered via sysfs + NETLINK_ROUTE.
    Interfaces,
    /// Configure interface MTU, CIDRs, VLAN, DHCPv4/SLAAC, DNS, and static routes via NETLINK_ROUTE.
    Configure(Box<PisanConfigureArgs>),
    /// Configure a WireGuard mesh peer.
    WireguardPeer(Box<WireguardPeerArgs>),
    /// Remove a WireGuard mesh peer from an interface.
    WireguardRemove {
        /// WireGuard interface (for example wg0).
        #[arg(long)]
        iface: String,
        /// Base64 Curve25519 peer public key.
        #[arg(long)]
        pubkey: String,
        /// Confirm destructive peer removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Show WireGuard/asoium/raicus mesh readiness.
    Mesh,
    /// Show kernel datapath packet and drop statistics.
    Stats,
}

/// Arguments for ibctl aron.
#[derive(Debug, Clone, Args)]
pub struct AronArgs {
    /// Aron subcommand.
    #[command(subcommand)]
    pub command: AronSubcommand,
}

/// ibctl aron operations.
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
    /// Mint an audience-scoped ES256 JWT-SVID via Factotum (arond).
    MintJwt {
        /// Target audience claim(s).
        #[arg(long = "audience", required = true)]
        audiences: Vec<String>,
        /// Subject Cotis identifier.
        #[arg(long, alias = "cotis-id", default_value = "default")]
        subject_cotis_id: String,
        /// Print only the raw compact JWT string to stdout.
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Request a signed TPM 2.0 remote attestation quote and verify it offline by default.
    #[command(
        after_help = "Examples:\n  ibctl aron quote --expected-ak <64-HEX> --expected-pcr 7=<64-HEX>\n  ibctl aron quote --pcr-mask 0x1880 -o json"
    )]
    Quote {
        /// Optional hex-encoded nonce (8..=64 bytes). Generated via OS CSPRNG when omitted.
        #[arg(long)]
        nonce: Option<String>,
        /// Optional PCR selection bitmask (decimal or 0x hex; defaults to PCRs 7, 11, 12).
        #[arg(long)]
        pcr_mask: Option<String>,
        /// Skip offline cryptographic verification (emits raw quote marked verified: false).
        #[arg(long, default_value_t = false)]
        no_verify: bool,
        /// Optional expected PCR digest pin(s) formatted as IDX=64-HEX (repeatable).
        #[arg(long = "expected-pcr")]
        expected_pcr: Vec<String>,
        /// Optional pinned AK SHA-256 fingerprint (64 hex chars).
        #[arg(long = "expected-ak")]
        expected_ak: Option<String>,
    },
}

/// Arguments for ibctl cotis.
#[derive(Debug, Clone, Args)]
pub struct CotisArgs {
    /// Cotis subcommand.
    #[command(subcommand)]
    pub command: CotisSubcommand,
}

/// Arguments for ibctl cotis allocate.
#[derive(Debug, Clone, Args)]
#[command(
    after_help = "Examples:\n  ibctl cotis allocate --id app-01 --tier oci --trusted --image local/probe --cmd /usr/libexec/ibitus/ibitus-cotis-probe -- --flag val"
)]
pub struct CotisAllocateArgs {
    /// Unique Cotis ID.
    #[arg(long, alias = "cotis-id")]
    pub id: String,
    /// Execution tier (oci, microvm-ephemeral, microvm-stateful, wasi).
    #[arg(long, value_enum)]
    pub tier: CotisTierArg,
    /// Artifact/image reference.
    #[arg(long)]
    pub image: String,
    /// Entrypoint executable and arguments (--cmd /usr/libexec/ibitus/ibitus-cotis-probe).
    #[arg(long = "cmd", required = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
    /// Optional trailing arguments appended after --cmd (use -- before extra flags).
    #[arg(last = true)]
    pub command_args: Vec<String>,
    /// Environment variables (KEY=VALUE).
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// Private bind mounts (`SRC:DST[:ro|:rw[:dax]]`).
    #[arg(long = "mount", help = "Private bind mounts (SRC:DST[:ro|:rw[:dax]]).")]
    pub mounts: Vec<String>,
    /// MicroVM disk cache durability mode (unspecified, writeback, writethrough, direct-sync).
    #[arg(long, value_enum)]
    pub disk_cache_mode: Option<DiskCacheModeArg>,
    /// Optional workload SPIFFE identity (`spiffe://<trust_domain>/<path>`).
    #[arg(
        long,
        help = "Optional workload SPIFFE identity (spiffe://<trust_domain>/<path>)."
    )]
    pub workload_spiffe_id: Option<String>,
    /// Optional parent Cotis ID for hierarchical Nested Cotes via cgroup v2 delegation.
    #[arg(long)]
    pub parent_cotis_id: Option<String>,
    /// Mark workload as trusted first-party (required for Tier 1 OCI).
    #[arg(long, default_value_t = false)]
    pub trusted: bool,
    /// Request Linux io_uring (rejected outside Tier 2 MicroVMs).
    #[arg(long, default_value_t = false)]
    pub io_uring: bool,
    /// Memory cap in MiB.
    #[arg(long, default_value_t = 32)]
    pub memory_mb: u64,
    /// CPU quota microseconds per period.
    #[arg(long, default_value_t = 100_000)]
    pub cpu_quota_micros: u64,
    /// CPU period microseconds.
    #[arg(long, default_value_t = 100_000)]
    pub cpu_period_micros: u64,
    /// PID cap.
    #[arg(long, default_value_t = 32)]
    pub pids_max: u32,
    /// Cgroup v2 I/O weight (1..=10000).
    #[arg(long, default_value_t = 100)]
    pub io_weight: u64,
}

/// Arguments for ibctl cotis exec.
#[derive(Debug, Clone, Args)]
#[command(
    after_help = "Examples:\n  ibctl cotis exec --id app-01 --cmd /usr/libexec/ibitus/ibitus-cotis-probe -- --check"
)]
pub struct CotisExecArgs {
    /// Target Cotis ID.
    #[arg(long, alias = "cotis-id")]
    pub id: String,
    /// Executable and arguments inside the target Cotis.
    #[arg(long = "cmd", required = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
    /// Optional trailing arguments appended after --cmd.
    #[arg(last = true)]
    pub command_args: Vec<String>,
    /// Allocate a pseudo-terminal.
    #[arg(long, default_value_t = false)]
    pub tty: bool,
    /// Forward stdin to the remote process.
    #[arg(long, default_value_t = false)]
    pub stdin: bool,
    /// Remote execution timeout in seconds (0 uses daemon default).
    #[arg(long, default_value_t = 60)]
    pub exec_timeout_secs: u32,
    /// Initial terminal columns when --tty is enabled (defaults to 80).
    #[arg(long)]
    pub cols: Option<u32>,
    /// Initial terminal rows when --tty is enabled (defaults to 24).
    #[arg(long)]
    pub rows: Option<u32>,
}

/// Arguments for ibctl cotis attach.
#[derive(Debug, Clone, Args)]
pub struct CotisAttachArgs {
    /// Target Cotis ID.
    #[arg(long, alias = "cotis-id")]
    pub id: String,
    /// Allocate a pseudo-terminal.
    #[arg(long, default_value_t = false)]
    pub tty: bool,
    /// Forward stdin to the attached Cotis.
    #[arg(long, default_value_t = false)]
    pub stdin: bool,
    /// Initial terminal columns when --tty is enabled (defaults to 80).
    #[arg(long)]
    pub cols: Option<u32>,
    /// Initial terminal rows when --tty is enabled (defaults to 24).
    #[arg(long)]
    pub rows: Option<u32>,
}

/// Arguments for ibctl cotis port-forward.
#[derive(Debug, Clone, Args)]
pub struct CotisPortForwardArgs {
    /// Target Cotis ID.
    #[arg(long, alias = "cotis-id")]
    pub id: String,
    /// Destination TCP port inside the target Cotis (1..=65535).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: u16,
    /// Optional local loopback TCP address to listen on (bridges stdio when omitted).
    #[arg(long)]
    pub listen: Option<String>,
}

/// ibctl cotis operations.
#[derive(Debug, Clone, Subcommand)]
pub enum CotisSubcommand {
    /// Allocate a new isolated Workload Cotis.
    Allocate(Box<CotisAllocateArgs>),
    /// Start an allocated Cotis.
    Start {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
    },
    /// Stop a running or frozen Cotis.
    Stop {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
        /// Graceful shutdown timeout seconds.
        #[arg(long, default_value_t = 2)]
        grace: u32,
    },
    /// Freeze a running Cotis via cgroup v2 freezer.
    Freeze {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
    },
    /// Thaw a frozen Cotis.
    Thaw {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
    },
    /// Free a stopped/allocated Cotis and remove artifacts.
    Free {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
        /// Confirm destructive Cotis removal without an interactive prompt.
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Preview the operation without sending the RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Inspect status of a single Cotis.
    Get {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
    },
    /// List all allocated/running Cotes.
    List,
    /// Show CPU, memory, PID, blkio, and network stats for one or all Cotes.
    Stats {
        /// Optional Cotis ID (lists stats for all Cotes when omitted).
        #[arg(long, alias = "cotis-id")]
        id: Option<String>,
    },
    /// Stream stdout/stderr logs for a Cotis.
    Logs {
        /// Target Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
        /// Follow log output incrementally until Ctrl+C or EOF.
        #[arg(long, default_value_t = false)]
        follow: bool,
        /// Number of trailing log lines to return (0 for all buffered).
        #[arg(long, default_value_t = 100)]
        tail: u32,
        /// Only return log entries at or after this Unix timestamp in milliseconds.
        #[arg(long, default_value_t = 0)]
        since_unix_ms: u64,
    },
    /// Execute a command inside a running Cotis via ExecCotis.
    Exec(Box<CotisExecArgs>),
    /// Attach to stdin/stdout/stderr of a running Cotis via AttachCotis.
    Attach(Box<CotisAttachArgs>),
    /// Forward a local stdio stream or loopback TCP listener to a Cotis port.
    PortForward(Box<CotisPortForwardArgs>),
    /// Snapshot a MicroVM Cotis state to disk.
    Snapshot {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
        /// Snapshot identifier.
        #[arg(long)]
        snapshot_id: String,
    },
    /// Restore a MicroVM Cotis from snapshot (allow_dirty_disk_restore defaults false per ADR-0006).
    Restore {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
        id: String,
        /// Snapshot identifier.
        #[arg(long)]
        snapshot_id: String,
        /// Override ADR-0006 dirty-disk safety guard (audited and blocked unless explicitly enabled).
        #[arg(long, default_value_t = false)]
        allow_dirty_disk_restore: bool,
    },
    /// Hotplug resource limits on an existing Cotis (preserves omitted fields).
    Hotplug {
        /// Cotis ID.
        #[arg(long, alias = "cotis-id")]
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
    #[command(
        after_help = "Examples:\n  ibctl cotis debug --target app-01 --image local/debug --ttl 300 --interactive"
    )]
    Debug {
        /// Target workload Cotis ID.
        #[arg(long, alias = "cotis-id")]
        target: String,
        /// Debug image reference.
        #[arg(long)]
        image: String,
        /// Ephemeral TTL in seconds (1..=900).
        #[arg(long)]
        ttl: u32,
        /// Approved eBPF diagnostic profile names.
        #[arg(long = "ebpf-profile")]
        ebpf_profiles: Vec<String>,
        /// Immediately open an interactive OpenDebugSession stream after attaching.
        #[arg(long, default_value_t = false)]
        interactive: bool,
        /// Initial terminal columns when --interactive is enabled (defaults to 80).
        #[arg(long)]
        cols: Option<u32>,
        /// Initial terminal rows when --interactive is enabled (defaults to 24).
        #[arg(long)]
        rows: Option<u32>,
    },
    /// Open an interactive non-shell OpenDebugSession stream on an attached Debug Cotis.
    DebugSession {
        /// Attached Debug Cotis identifier (`dbg-<target>-<ulid>`).
        #[arg(
            long,
            alias = "cotis-id",
            help = "Attached Debug Cotis identifier (dbg-<target>-<ulid>)."
        )]
        id: String,
        /// Session TTL in seconds (1..=900).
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

/// Arguments for ibctl inspect.
#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Inspect subcommand.
    #[command(subcommand)]
    pub command: InspectSubcommand,
}

/// ibctl inspect zero-SSH observability operations.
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
    /// Read Linux kernel ring buffer messages (/dev/kmsg).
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
        /// Only show denied attempts (use --denied-only false or --all to include allowed events).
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
        #[arg(long, alias = "cotis-id")]
        target: String,
        /// Maximum number of packets to capture.
        #[arg(long, default_value_t = 100)]
        max_packets: u32,
        /// Snapshot capture length per packet in bytes.
        #[arg(long, default_value_t = 256)]
        snaplen: u32,
        /// Optional path to write captured frames as a 0600 libpcap (.pcap) file.
        #[arg(long, alias = "out-file")]
        pcap_out: Option<PathBuf>,
    },
    /// Download a sanitized POSIX ustar forensic support bundle .tar.
    #[command(
        after_help = "Examples:\n  ibctl inspect bundle --out ./support-bundle.tar\n  ibctl inspect bundle --cotis-id app-01 --out-file ./app-bundle.tar"
    )]
    Bundle {
        /// Local filesystem path to write the .tar archive (0600 mode).
        #[arg(long, alias = "out-file")]
        out: PathBuf,
        /// Optional Cotis filter.
        #[arg(long, default_value = "")]
        cotis_id: String,
        /// Skip secret sanitization (default sanitizes PEM/JWT/Bearer tokens).
        #[arg(long, default_value_t = false)]
        no_sanitize: bool,
    },
    /// Show NVMe SMART, EDAC ECC, thermal zone, and archived pstore crash telemetry.
    Hardware,
    /// Stream structured node lifecycle, Cedar, slot, SVID, hardware, and crash events.
    #[command(
        after_help = "Examples:\n  ibctl inspect watch --kind cedar-denial --kind hardware-alert --follow"
    )]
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
        /// Metrics serialization format (openmetrics or otlp-grpc).
        #[arg(
            long,
            alias = "metrics-format",
            value_enum,
            default_value_t = TelemetryFormatArg::Openmetrics
        )]
        format: TelemetryFormatArg,
        /// Write raw payload bytes directly to stdout (refuses binary otlp-grpc on interactive TTY).
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Show configured OpenMetrics / OTLP telemetry export endpoints.
    TelemetryConfig,
}
