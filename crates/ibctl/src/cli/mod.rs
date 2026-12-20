// SPDX-License-Identifier: Apache-2.0
//! Modular command-line parser and dispatch across all 7 `quatiara.v0` services (`ibctl`).

mod cotis;
mod inspect;
mod node;
mod storage_pisan;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use quatiara::v0::{CotisTier, DiskCacheMode, NodeEventKind, TelemetryFormat};

use crate::client::{
    EndpointTarget, IbitusClient, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
};
use crate::error::IbctlError;
pub use crate::format::OutputFormat;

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
#[derive(Debug, Parser)]
#[command(
    name = "ibctl",
    version,
    about = "Remote mTLS operator CLI for IbitusOS"
)]
pub struct IbctlCli {
    /// Target `oquenad` endpoint (`unix:///abs/path` or `https://host:port`).
    #[arg(
        long,
        global = true,
        env = "IBITUS_ENDPOINT",
        default_value = "unix:///run/ibitus/oquenad.sock"
    )]
    pub endpoint: String,

    /// PEM-encoded trust bundle CA certificate(s).
    #[arg(long, global = true, env = "IBITUS_CA_CERT")]
    pub ca_cert: Option<PathBuf>,

    /// PEM-encoded operator client certificate chain.
    #[arg(long, global = true, env = "IBITUS_CLIENT_CERT")]
    pub client_cert: Option<PathBuf>,

    /// PEM-encoded operator client private key.
    #[arg(long, global = true, env = "IBITUS_CLIENT_KEY")]
    pub client_key: Option<PathBuf>,

    /// Optional TLS SNI override (defaults to host from `--endpoint`, or `localhost` for UDS).
    #[arg(long, global = true)]
    pub server_name: Option<String>,

    /// Expected SPIFFE trust domain for verifying server `spiffe://<trust_domain>/system/oquenad`.
    #[arg(
        long,
        global = true,
        env = "IBITUS_TRUST_DOMAIN",
        default_value = "ibitus.internal"
    )]
    pub trust_domain: String,

    /// Output format (`table` or `json`).
    #[arg(long, short = 'o', global = true, value_enum, default_value_t = OutputFormat::Table)]
    pub output: OutputFormat,

    /// Per-RPC deadline in seconds (defaults to 30s, or 3600s for `kmsg --follow` / `capture`).
    #[arg(long, global = true)]
    pub timeout_secs: Option<u64>,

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
    /// Remote cryptographic wipe and factory reset (`NodeService.ResetNode` alias for `node reset`).
    Reset(NodeResetArgs),
}

/// Arguments shared by `ibctl node reset` and top-level `ibctl reset`.
#[derive(Debug, Args)]
pub struct NodeResetArgs {
    /// Cryptographically wipe LUKS2 headers and `/var/lib/ibitus` state directories.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub wipe_state: bool,
    /// Overwrite and remove TPM-sealed blobs, Factotum keys, and gateway keys.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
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
    /// Remote cryptographic wipe and factory reset guarded by Cedar `NodeReset`.
    Reset(NodeResetArgs),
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
#[derive(Debug, Args)]
pub struct SysextArgs {
    /// Sysext subcommand.
    #[command(subcommand)]
    pub command: SysextSubcommand,
}

/// `ibctl pisasu sysext` operations.
#[derive(Debug, Subcommand)]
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
            print!("{err}");
            return Ok(());
        }
        Err(err) => return Err(IbctlError::Clap(err)),
    };
    let mut stdout = std::io::stdout();
    execute_cli_to_writer(cli, &mut stdout).await
}

fn require_path<'a>(
    opt: &'a Option<PathBuf>,
    flag: &str,
    env: &str,
) -> Result<&'a Path, IbctlError> {
    opt.as_deref()
        .ok_or_else(|| IbctlError::InvalidArgument(format!("missing required {flag} (or {env})")))
}

/// Connects to `oquenad` using `cli` options and streams output into `writer`.
pub async fn execute_cli_to_writer(
    cli: IbctlCli,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    let ca_cert = require_path(&cli.ca_cert, "--ca-cert", "IBITUS_CA_CERT")?;
    let client_cert = require_path(&cli.client_cert, "--client-cert", "IBITUS_CLIENT_CERT")?;
    let client_key = require_path(&cli.client_key, "--client-key", "IBITUS_CLIENT_KEY")?;
    let target = EndpointTarget::parse(&cli.endpoint).map_err(crate::client::ClientError::from)?;
    // Drop and zeroize client private key PEM immediately after building TLS config.
    let tls = {
        let materials = MtlsClientMaterials::from_pem_files(ca_cert, client_cert, client_key)
            .map_err(crate::client::ClientError::from)?;
        build_mtls_client_config(&materials, &cli.trust_domain)?
    };
    let is_long_stream = matches!(
        cli.command,
        TopCommand::Inspect(InspectArgs {
            command: InspectSubcommand::Kmsg { follow: true, .. }
                | InspectSubcommand::Watch { follow: true, .. }
                | InspectSubcommand::Capture { .. },
        })
    );
    let rpc_secs = match cli.timeout_secs {
        Some(secs) => secs.max(1),
        None if is_long_stream => DEFAULT_LONG_STREAM_TIMEOUT_SECS,
        None => DEFAULT_UNARY_TIMEOUT_SECS,
    };
    let timeouts = TransportTimeouts {
        rpc: Duration::from_secs(rpc_secs),
        ..Default::default()
    };
    let client = IbitusClient::connect(&target, tls, cli.server_name.as_deref(), timeouts).await?;

    match cli.command {
        TopCommand::Node(n) => {
            let rendered = node::exec_node(&client, cli.output, n.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisasu(p) => {
            let rendered = node::exec_pisasu(&client, cli.output, p.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Aron(a) => {
            let rendered = node::exec_aron(&client, cli.output, a.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Storage(s) => {
            let rendered = storage_pisan::exec_storage(&client, cli.output, s.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisan(p) => {
            let rendered = storage_pisan::exec_pisan(&client, cli.output, p.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Cotis(c) => {
            let rendered = cotis::exec_cotis(&client, cli.output, c.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Inspect(i) => {
            inspect::exec_inspect_to_writer(&client, cli.output, i.command, writer, rpc_secs)
                .await?;
        }
        TopCommand::Reset(r) => {
            let rendered = node::exec_node(&client, cli.output, NodeSubcommand::Reset(r)).await?;
            writeln!(writer, "{rendered}")?;
        }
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
