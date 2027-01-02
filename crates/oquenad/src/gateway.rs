// SPDX-License-Identifier: Apache-2.0
//! Cedar-gated UDS gateway proxies for `StorageService`, `PisanService`, `AronService`,
//! `CotisService`, and `InspectService`.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use quatiara::policy::{Action, RequestContext, TargetResource};
use quatiara::spiffe::{RESERVED_COTIS_NAMES, SYSTEM_COTIS_NAMES, SpiffeId};
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::aron_service_server::AronService;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::cotis_service_server::CotisService;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::inspect_service_server::InspectService;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::pisan_service_server::PisanService;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::storage_service_server::StorageService;
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, AttachDebugCotisRequest, AttachDebugCotisResponse,
    BundleChunk, ConfigureInterfaceRequest, ConfigureInterfaceResponse,
    ConfigureWireGuardPeerRequest, ConfigureWireGuardPeerResponse, CreateVolumeRequest,
    CreateVolumeResponse, DebugSessionInput, DebugSessionOutput, DeleteVolumeRequest,
    DeleteVolumeResponse, EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse,
    ExportMetricsSnapshotRequest, ExportMetricsSnapshotResponse, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GenerateSupportBundleRequest,
    GetAttestationQuoteRequest, GetAttestationQuoteResponse, GetAttestationStatusRequest,
    GetAttestationStatusResponse, GetCgroupStatsRequest, GetCgroupStatsResponse,
    GetClockReadinessRequest, GetClockReadinessResponse, GetCotisRequest, GetCotisResponse,
    GetDatapathStatsRequest, GetDatapathStatsResponse, GetHardwareHealthRequest,
    GetHardwareHealthResponse, GetMeshStatusRequest, GetMeshStatusResponse,
    GetStatePartitionStatusRequest, GetStatePartitionStatusResponse, GetStorageDiskUsageRequest,
    GetStorageDiskUsageResponse, GetTelemetryExportConfigRequest, GetTelemetryExportConfigResponse,
    GetTrustBundleRequest, GetTrustBundleResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ListCotesRequest, ListCotesResponse, ListImagesRequest,
    ListImagesResponse, ListInterfacesRequest, ListInterfacesResponse, ListProcessesRequest,
    ListProcessesResponse, ListVolumesRequest, ListVolumesResponse, LogEntry, LsmEvent,
    MintJwtSvidRequest, MintJwtSvidResponse, NodeEvent, PacketFrame, PruneImagesRequest,
    PruneImagesResponse, PullImageRequest, PullImageResponse, RemoveImageRequest,
    RemoveImageResponse, RemoveWireGuardPeerRequest, RemoveWireGuardPeerResponse,
    RestoreCotisRequest, RestoreCotisResponse, SnapshotCotisRequest, SnapshotCotisResponse,
    StartCotisRequest, StartCotisResponse, StartPacketCaptureRequest, StopCotisRequest,
    StopCotisResponse, StreamKernelLogsRequest, StreamLsmEventsRequest, ThawCotisRequest,
    ThawCotisResponse, WatchEventsRequest, debug_session_input,
};
use tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};

use crate::auth::{authorize_request_with_context, record_cedar_denial};
use crate::server::MAX_GRPC_MESSAGE_BYTES;
use crate::service::NodeState;
use crate::tls::PeerIdentity;

/// Canonicalizes a target Cotis identifier into a Cedar [`TargetResource`], normalizing whitespace,
/// slashes, case, System Cotis names (from [`SYSTEM_COTIS_NAMES`]), and reserved/host-root names
/// (from [`RESERVED_COTIS_NAMES`], including `init.scope`, `system`, `workloads`, and `ntpd-rs`).
#[must_use]
pub fn canonicalize_cotis_target(raw: &str, trust_domain: &str) -> TargetResource {
    let ws_trimmed = raw.trim();
    let trimmed = ws_trimmed.trim_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if ws_trimmed.is_empty()
        || trimmed.is_empty()
        || trimmed.contains('/')
        || ws_trimmed.contains("..")
    {
        return TargetResource::Cotis {
            id: raw.to_owned(),
            trust_domain: trust_domain.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
    }
    if SYSTEM_COTIS_NAMES.contains(&lower.as_str()) {
        return TargetResource::system_cotis(lower, trust_domain);
    }
    if RESERVED_COTIS_NAMES.contains(&lower.as_str()) {
        return TargetResource::Cotis {
            id: raw.to_owned(),
            trust_domain: trust_domain.to_owned(),
            is_system_cotis: false,
            is_host_root: true,
        };
    }
    TargetResource::workload_cotis(trimmed, trust_domain)
}

fn require_peer(ext: &tonic::Extensions) -> Result<&PeerIdentity, Status> {
    ext.get::<PeerIdentity>()
        .ok_or_else(|| Status::unauthenticated("missing verified SPIFFE mTLS peer identity"))
}

fn authz_node(state: &NodeState, ext: &tonic::Extensions, action: Action) -> Result<(), Status> {
    let evaluator = state.active_evaluator();
    authorize_request_with_context(
        &evaluator,
        ext,
        action,
        &TargetResource::node(&state.node_id, &state.trust_domain),
        RequestContext::none(),
        state.backends.audit_log.as_deref(),
    )
    .map(|_| ())
}

fn authz_cotis(
    state: &NodeState,
    ext: &tonic::Extensions,
    action: Action,
    cotis_id: &str,
    ctx: RequestContext,
) -> Result<(), Status> {
    authz_cotis_peer(state, ext, action, cotis_id, ctx).map(|_| ())
}

fn authz_cotis_peer(
    state: &NodeState,
    ext: &tonic::Extensions,
    action: Action,
    cotis_id: &str,
    ctx: RequestContext,
) -> Result<PeerIdentity, Status> {
    let evaluator = state.active_evaluator();
    let target = canonicalize_cotis_target(cotis_id, &state.trust_domain);
    authorize_request_with_context(
        &evaluator,
        ext,
        action,
        &target,
        ctx,
        state.backends.audit_log.as_deref(),
    )
}

fn encode_attested_caller_metadata(
    peer: &PeerIdentity,
) -> Result<tonic::metadata::MetadataValue<tonic::metadata::Ascii>, Status> {
    tonic::metadata::MetadataValue::try_from(peer.spiffe_id.to_string()).map_err(|err| {
        tracing::error!(error = %err, "failed encoding x-ibitus-attested-caller metadata");
        Status::internal("failed encoding attested caller identity")
    })
}

fn is_crockford_base32(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'H'
            | b'J'..=b'K'
            | b'M'..=b'N'
            | b'P'..=b'T'
            | b'V'..=b'Z'
            | b'a'..=b'h'
            | b'j'..=b'k'
            | b'm'..=b'n'
            | b'p'..=b't'
            | b'v'..=b'z'
    )
}

fn is_valid_ulid(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 26
        && bytes.first().is_some_and(|b| (b'0'..=b'7').contains(b))
        && bytes.iter().all(|&b| is_crockford_base32(b))
}

/// Extracts `target_cotis_id` from a `dbg-<target>-<ulid>` identifier, safely supporting
/// hyphenated target names (e.g. `dbg-cotis-db-01-<26-char-ULID>`).
pub fn parse_debug_cotis_target(debug_cotis_id: &str) -> Result<&str, Status> {
    if debug_cotis_id.is_empty() || debug_cotis_id.trim() != debug_cotis_id {
        return Err(Status::invalid_argument(
            "debug_cotis_id must be a non-empty trimmed identifier",
        ));
    }
    let rest = debug_cotis_id
        .strip_prefix("dbg-")
        .ok_or_else(|| Status::invalid_argument("debug_cotis_id must start with 'dbg-'"))?;
    let (target_cotis_id, ulid_part) = rest.rsplit_once('-').ok_or_else(|| {
        Status::invalid_argument("debug_cotis_id must follow 'dbg-<target>-<ulid>'")
    })?;
    if !is_valid_ulid(ulid_part) {
        return Err(Status::invalid_argument(
            "debug_cotis_id contains invalid 26-character ULID suffix",
        ));
    }
    if target_cotis_id.is_empty() {
        return Err(Status::invalid_argument(
            "debug_cotis_id has empty target_cotis_id",
        ));
    }
    Ok(target_cotis_id)
}

fn proxy_stream<T: Send + 'static>(
    upstream: Streaming<T>,
) -> Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>> {
    Box::pin(upstream)
}

/// Gateway proxy implementing `ibitus.v0.StorageService` -> `pisasud`.
#[derive(Clone)]
pub struct OquenadStorageService {
    state: Arc<NodeState>,
}

impl OquenadStorageService {
    /// Creates an `OquenadStorageService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn client(&self) -> Result<StorageServiceClient<tonic::transport::Channel>, Status> {
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisasud, "pisasud")?;
        Ok(StorageServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
    }
}

#[tonic::async_trait]
impl StorageService for OquenadStorageService {
    async fn get_state_partition_status(
        &self,
        request: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageRead)?;
        self.client()
            .await?
            .get_state_partition_status(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        let req = request.into_inner();
        if req.image_ref.is_empty()
            || req.image_ref.len() > 1_024
            || req
                .image_ref
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Status::invalid_argument(
                "image_ref must be 1..=1024 bytes without whitespace or control chars",
            ));
        }
        if !req.expected_digest_sha256.is_empty() {
            let hex = req
                .expected_digest_sha256
                .strip_prefix("sha256:")
                .unwrap_or(&req.expected_digest_sha256);
            quatiara::validation::validate_sha256_hex(hex)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        self.client()
            .await?
            .pull_image(crate::backend::with_rpc_timeout(
                req,
                crate::backend::LONG_RPC_TIMEOUT,
            ))
            .await
    }

    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageRead)?;
        self.client()
            .await?
            .list_images(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn prune_images(
        &self,
        request: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        let req = request.into_inner();
        quatiara::validation::validate_prune_thresholds(
            req.high_threshold_percent,
            req.low_threshold_percent,
        )
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.client()
            .await?
            .prune_images(crate::backend::with_rpc_timeout(
                req,
                crate::backend::LONG_RPC_TIMEOUT,
            ))
            .await
    }

    async fn get_storage_disk_usage(
        &self,
        request: Request<GetStorageDiskUsageRequest>,
    ) -> Result<Response<GetStorageDiskUsageResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageRead)?;
        self.client()
            .await?
            .get_storage_disk_usage(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        let req = request.into_inner();
        if req.image_ref.trim().is_empty() {
            return Err(Status::invalid_argument("image_ref is required"));
        }
        self.client()
            .await?
            .remove_image(crate::backend::with_rpc_timeout(
                req,
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn create_volume(
        &self,
        request: Request<CreateVolumeRequest>,
    ) -> Result<Response<CreateVolumeResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .create_volume(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .delete_volume(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn list_volumes(
        &self,
        request: Request<ListVolumesRequest>,
    ) -> Result<Response<ListVolumesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageRead)?;
        self.client()
            .await?
            .list_volumes(crate::backend::with_rpc_timeout(
                request.into_inner(),
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }

    async fn escrow_recovery_key(
        &self,
        request: Request<EscrowRecoveryKeyRequest>,
    ) -> Result<Response<EscrowRecoveryKeyResponse>, Status> {
        authz_node(
            &self.state,
            request.extensions(),
            Action::StorageRecoveryEscrow,
        )?;
        let req = request.into_inner();
        if req.wrapping_public_key_pem.is_empty() || req.wrapping_public_key_pem.len() > 16_384 {
            return Err(Status::invalid_argument(
                "wrapping_public_key_pem must be 1..=16384 bytes",
            ));
        }
        self.client()
            .await?
            .escrow_recovery_key(crate::backend::with_rpc_timeout(
                req,
                crate::backend::FAST_RPC_TIMEOUT,
            ))
            .await
    }
}

/// Gateway proxy implementing `ibitus.v0.PisanService` -> `pisand`.
#[derive(Clone)]
pub struct OquenadPisanService {
    state: Arc<NodeState>,
}

impl OquenadPisanService {
    /// Creates an `OquenadPisanService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn client(&self) -> Result<PisanServiceClient<tonic::transport::Channel>, Status> {
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.pisand, "pisand")?;
        Ok(PisanServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
    }
}

#[tonic::async_trait]
impl PisanService for OquenadPisanService {
    async fn list_interfaces(
        &self,
        request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanRead)?;
        self.client()
            .await?
            .list_interfaces(request.into_inner())
            .await
    }

    async fn configure_interface(
        &self,
        request: Request<ConfigureInterfaceRequest>,
    ) -> Result<Response<ConfigureInterfaceResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
        let req = request.into_inner();
        crate::node_config::validate_iface_name(&req.name).map_err(Status::invalid_argument)?;
        quatiara::validation::validate_mtu(req.mtu)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        quatiara::validation::validate_vlan_id(req.vlan_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if req.cidr_addrs.len() > 32 {
            return Err(Status::invalid_argument(
                "cidr_addrs count exceeds maximum 32",
            ));
        }
        for cidr in &req.cidr_addrs {
            crate::node_config::validate_cidr(cidr).map_err(Status::invalid_argument)?;
        }
        if req.dns_servers.len() > 16 {
            return Err(Status::invalid_argument(
                "dns_servers count exceeds maximum 16",
            ));
        }
        for dns in &req.dns_servers {
            dns.parse::<std::net::IpAddr>()
                .map_err(|_| Status::invalid_argument(format!("invalid DNS server IP '{dns}'")))?;
        }
        if req.slave_interfaces.len() > 32 {
            return Err(Status::invalid_argument(
                "slave_interfaces count exceeds maximum 32",
            ));
        }
        for slave in &req.slave_interfaces {
            crate::node_config::validate_iface_name(slave).map_err(Status::invalid_argument)?;
        }
        if !req.master_interface.trim().is_empty() {
            crate::node_config::validate_iface_name(&req.master_interface)
                .map_err(Status::invalid_argument)?;
        }
        if let Some(ref bond) = req.bond
            && bond.miimon_ms > 60_000
        {
            return Err(Status::invalid_argument(
                "bond.miimon_ms exceeds maximum 60000",
            ));
        }
        if let Some(ref vrf) = req.vrf
            && matches!(vrf.table_id, 0 | 253..=255)
        {
            return Err(Status::invalid_argument(
                "vrf.table_id cannot be reserved (0, 253..=255)",
            ));
        }
        self.client().await?.configure_interface(req).await
    }

    async fn configure_wire_guard_peer(
        &self,
        request: Request<ConfigureWireGuardPeerRequest>,
    ) -> Result<Response<ConfigureWireGuardPeerResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
        self.client()
            .await?
            .configure_wire_guard_peer(request.into_inner())
            .await
    }

    async fn get_mesh_status(
        &self,
        request: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanRead)?;
        self.client()
            .await?
            .get_mesh_status(request.into_inner())
            .await
    }

    async fn get_datapath_stats(
        &self,
        request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanRead)?;
        self.client()
            .await?
            .get_datapath_stats(request.into_inner())
            .await
    }

    async fn remove_wire_guard_peer(
        &self,
        request: Request<RemoveWireGuardPeerRequest>,
    ) -> Result<Response<RemoveWireGuardPeerResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
        self.client()
            .await?
            .remove_wire_guard_peer(request.into_inner())
            .await
    }
}

/// Gateway proxy implementing `ibitus.v0.AronService` -> `arond`.
#[derive(Clone)]
pub struct OquenadAronService {
    state: Arc<NodeState>,
}

impl OquenadAronService {
    /// Creates an `OquenadAronService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn client(&self) -> Result<AronServiceClient<tonic::transport::Channel>, Status> {
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.arond, "arond")?;
        Ok(AronServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
    }
}

#[tonic::async_trait]
impl AronService for OquenadAronService {
    async fn get_trust_bundle(
        &self,
        request: Request<GetTrustBundleRequest>,
    ) -> Result<Response<GetTrustBundleResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::AronRead)?;
        self.client()
            .await?
            .get_trust_bundle(request.into_inner())
            .await
    }

    async fn get_attestation_status(
        &self,
        request: Request<GetAttestationStatusRequest>,
    ) -> Result<Response<GetAttestationStatusResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::AronRead)?;
        self.client()
            .await?
            .get_attestation_status(request.into_inner())
            .await
    }

    async fn mint_jwt_svid(
        &self,
        request: Request<MintJwtSvidRequest>,
    ) -> Result<Response<MintJwtSvidResponse>, Status> {
        let _ = require_peer(request.extensions())?;
        let subject_raw = &request.get_ref().subject_cotis_id;
        let subject = subject_raw.trim();
        if subject.is_empty() || subject != subject_raw {
            return Err(Status::invalid_argument(
                "subject_cotis_id must be a non-empty valid Cotis identifier",
            ));
        }

        let evaluator = self.state.active_evaluator();
        let target = canonicalize_cotis_target(subject, &self.state.trust_domain);
        let peer = authorize_request_with_context(
            &evaluator,
            request.extensions(),
            Action::AronMintJwt,
            &target,
            RequestContext::none(),
            self.state.backends.audit_log.as_deref(),
        )?;

        if let Some(caller_wl) = peer.spiffe_id.path().strip_prefix("/workload/")
            && caller_wl != subject
        {
            let detail =
                format!("workload caller '{caller_wl}' cannot mint JWT-SVID for '{subject}'");
            record_cedar_denial(
                self.state.backends.audit_log.as_deref(),
                &target,
                Action::AronMintJwt,
                &detail,
            );
            return Err(Status::permission_denied(detail));
        }
        if peer.spiffe_id.path().starts_with("/system/") {
            let detail = "System Cotis principals cannot mint workload JWT-SVIDs over oquenad";
            record_cedar_denial(
                self.state.backends.audit_log.as_deref(),
                &target,
                Action::AronMintJwt,
                detail,
            );
            return Err(Status::permission_denied(detail));
        }

        let val = tonic::metadata::MetadataValue::try_from(peer.spiffe_id.to_string()).map_err(
            |err| {
                tracing::error!(error = %err, "failed encoding x-ibitus-attested-caller metadata");
                Status::internal("failed encoding attested caller identity")
            },
        )?;
        let mut fwd = Request::new(request.into_inner());
        fwd.metadata_mut().insert("x-ibitus-attested-caller", val);
        self.client().await?.mint_jwt_svid(fwd).await
    }

    async fn get_clock_readiness(
        &self,
        request: Request<GetClockReadinessRequest>,
    ) -> Result<Response<GetClockReadinessResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::AronRead)?;
        self.client()
            .await?
            .get_clock_readiness(request.into_inner())
            .await
    }

    async fn get_attestation_quote(
        &self,
        request: Request<GetAttestationQuoteRequest>,
    ) -> Result<Response<GetAttestationQuoteResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::AronAttest)?;
        let req = request.into_inner();
        quatiara::validation::validate_attestation_nonce(&req.nonce)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if req.pcr_mask != 0 {
            let _ = quatiara::validation::validate_pcr_mask(req.pcr_mask)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if !req.pcr_hash_alg.is_empty() && !req.pcr_hash_alg.eq_ignore_ascii_case("sha256") {
            return Err(Status::invalid_argument(format!(
                "unsupported pcr_hash_alg '{}' (only 'sha256' is supported)",
                req.pcr_hash_alg
            )));
        }
        self.client().await?.get_attestation_quote(req).await
    }
}

/// Gateway proxy implementing `ibitus.v0.CotisService` -> `ocad`.
#[derive(Clone)]
pub struct OquenadCotisService {
    state: Arc<NodeState>,
}

impl OquenadCotisService {
    /// Creates an `OquenadCotisService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn client(&self) -> Result<CotisServiceClient<tonic::transport::Channel>, Status> {
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.ocad, "ocad")?;
        Ok(CotisServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
    }
}

type DebugSessionProxyStream =
    Pin<Box<dyn Stream<Item = Result<DebugSessionOutput, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl CotisService for OquenadCotisService {
    type OpenDebugSessionStream = DebugSessionProxyStream;
    type ExecCotisStream = crate::gateway_streaming::ExecCotisProxyStream;
    type AttachCotisStream = crate::gateway_streaming::AttachCotisProxyStream;
    type StreamCotisLogsStream = crate::gateway_streaming::CotisLogsProxyStream;
    type PortForwardCotisStream = crate::gateway_streaming::PortForwardCotisProxyStream;
    async fn allocate_cotis(
        &self,
        request: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let _ = require_peer(request.extensions())?;
        let spec = request
            .get_ref()
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("AllocateCotisRequest.spec is required"))?;

        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &spec.cotis_id,
            RequestContext::none(),
        )?;

        if !spec.parent_cotis_id.is_empty() {
            authz_cotis(
                &self.state,
                request.extensions(),
                Action::CotisManage,
                &spec.parent_cotis_id,
                RequestContext::none(),
            )?;
            let parent = spec.parent_cotis_id.as_str();
            let valid_parent = parent.len() <= 64
                && parent.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                });
            if !valid_parent || parent == spec.cotis_id.trim() {
                return Err(Status::invalid_argument(format!(
                    "invalid parent_cotis_id '{parent}'"
                )));
            }
        }

        if spec.image_ref.is_empty()
            || spec.image_ref.len() > 1_024
            || spec
                .image_ref
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Status::invalid_argument(
                "image_ref must be 1..=1024 bytes without whitespace or control chars",
            ));
        }
        if !spec.command.is_empty() {
            quatiara::validation::validate_workload_command(&spec.command)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if !spec.env.is_empty() {
            quatiara::validation::validate_workload_env(
                spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if let Some(ref limits) = spec.limits {
            quatiara::validation::validate_resource_limits(limits)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        if !spec.mounts.is_empty() {
            let is_microvm = matches!(
                spec.tier,
                x if x == quatiara::v0::CotisTier::MicrovmEphemeral as i32
                    || x == quatiara::v0::CotisTier::MicrovmStateful as i32
            );
            quatiara::validation::validate_private_mounts(&spec.mounts, is_microvm)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }

        if let Some(proto_spiffe) = spec.workload_spiffe_id.as_ref() {
            let spiffe = SpiffeId::try_from(proto_spiffe).map_err(|e| {
                Status::invalid_argument(format!("invalid workload_spiffe_id: {e}"))
            })?;
            let expected_path = format!("/workload/{}", spec.cotis_id.trim());
            if spiffe.trust_domain() != self.state.trust_domain || spiffe.path() != expected_path {
                let target = canonicalize_cotis_target(&spec.cotis_id, &self.state.trust_domain);
                let detail =
                    "workload_spiffe_id must match spiffe://<trust_domain>/workload/<cotis_id>";
                record_cedar_denial(
                    self.state.backends.audit_log.as_deref(),
                    &target,
                    Action::CotisManage,
                    detail,
                );
                return Err(Status::permission_denied(detail));
            }
        }

        self.client()
            .await?
            .allocate_cotis(request.into_inner())
            .await
    }

    async fn start_cotis(
        &self,
        request: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client().await?.start_cotis(request.into_inner()).await
    }

    async fn stop_cotis(
        &self,
        request: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        let req = request.into_inner();
        quatiara::validation::validate_grace_seconds(req.grace_seconds)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.client().await?.stop_cotis(req).await
    }

    async fn freeze_cotis(
        &self,
        request: Request<FreezeCotisRequest>,
    ) -> Result<Response<FreezeCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client()
            .await?
            .freeze_cotis(request.into_inner())
            .await
    }

    async fn thaw_cotis(
        &self,
        request: Request<ThawCotisRequest>,
    ) -> Result<Response<ThawCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client().await?.thaw_cotis(request.into_inner()).await
    }

    async fn free_cotis(
        &self,
        request: Request<FreeCotisRequest>,
    ) -> Result<Response<FreeCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client().await?.free_cotis(request.into_inner()).await
    }

    async fn get_cotis(
        &self,
        request: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisRead,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client().await?.get_cotis(request.into_inner()).await
    }

    async fn list_cotes(
        &self,
        request: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::CotisRead)?;
        self.client().await?.list_cotes(request.into_inner()).await
    }

    async fn snapshot_cotis(
        &self,
        request: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client()
            .await?
            .snapshot_cotis(request.into_inner())
            .await
    }

    async fn restore_cotis(
        &self,
        request: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client()
            .await?
            .restore_cotis(request.into_inner())
            .await
    }

    async fn hotplug_resources(
        &self,
        request: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        let req = request.into_inner();
        let limits = req.updated_limits.as_ref().ok_or_else(|| {
            Status::invalid_argument("HotplugResourcesRequest.updated_limits is required")
        })?;
        if limits.memory_max_bytes == 0
            && limits.cpu_quota_micros == 0
            && limits.cpu_period_micros == 0
            && limits.pids_max == 0
            && limits.io_weight == 0
        {
            return Err(Status::invalid_argument(
                "updated_limits must specify at least one positive field",
            ));
        }
        // Validate non-zero patch fields via quatiara::validation::validate_resource_limits
        // while allowing partial updates (0 = keep existing limit unchanged, matching ocad).
        let probe = quatiara::v0::ResourceLimits {
            memory_max_bytes: limits
                .memory_max_bytes
                .max(quatiara::validation::MIN_MEMORY_MAX_BYTES),
            pids_max: limits.pids_max.max(1),
            cpu_quota_micros: if limits.cpu_quota_micros == 0 && limits.cpu_period_micros > 0 {
                1_000
            } else {
                limits.cpu_quota_micros
            },
            cpu_period_micros: if limits.cpu_period_micros == 0 && limits.cpu_quota_micros > 0 {
                100_000
            } else {
                limits.cpu_period_micros
            },
            io_weight: limits.io_weight,
        };
        quatiara::validation::validate_resource_limits(&probe)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.client().await?.hotplug_resources(req).await
    }

    async fn attach_debug_cotis(
        &self,
        request: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        let peer = {
            let req = request.get_ref();
            authz_cotis_peer(
                &self.state,
                request.extensions(),
                Action::CotisDebug,
                &req.target_cotis_id,
                RequestContext::with_ttl(i64::from(req.ttl_seconds)),
            )?
        };
        let caller_val = encode_attested_caller_metadata(&peer)?;
        let mut fwd = Request::new(request.into_inner());
        fwd.metadata_mut()
            .insert("x-ibitus-attested-caller", caller_val);
        self.client().await?.attach_debug_cotis(fwd).await
    }

    async fn open_debug_session(
        &self,
        request: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        let _ = require_peer(request.extensions())?;
        let (_meta, ext, mut in_stream) = request.into_parts();

        let first_frame = tokio::time::timeout(Duration::from_secs(10), in_stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("timed out waiting for DebugSessionOpen frame"))?
            .map_err(|e| Status::invalid_argument(format!("failed reading DebugSessionOpen: {e}")))?
            .ok_or_else(|| Status::invalid_argument("missing initial DebugSessionOpen frame"))?;

        let open = match first_frame.frame {
            Some(debug_session_input::Frame::Open(open)) => open,
            _ => {
                return Err(Status::invalid_argument(
                    "first DebugSessionInput frame must be Open",
                ));
            }
        };

        let target_cotis_id = parse_debug_cotis_target(&open.debug_cotis_id)?;
        quatiara::validation::validate_debug_ttl_seconds(open.ttl_seconds)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let peer = authz_cotis_peer(
            &self.state,
            &ext,
            Action::CotisDebug,
            target_cotis_id,
            RequestContext::with_ttl(i64::from(open.ttl_seconds)),
        )?;
        let caller_val = encode_attested_caller_metadata(&peer)?;

        let ttl_duration = Duration::from_secs(u64::from(open.ttl_seconds.min(900)));
        let deadline = tokio::time::Instant::now() + ttl_duration;

        let mut client = self.client().await?;
        let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel::<DebugSessionInput>(64);
        fwd_tx
            .send(DebugSessionInput {
                frame: Some(debug_session_input::Frame::Open(open)),
            })
            .await
            .map_err(|_| Status::internal("failed queuing DebugSessionOpen frame"))?;

        let fwd_task = tokio::spawn(async move {
            let sleep = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    () = &mut sleep => {
                        let _ = fwd_tx.send(DebugSessionInput {
                            frame: Some(debug_session_input::Frame::Close(true)),
                        }).await;
                        break;
                    }
                    () = fwd_tx.closed() => {
                        break;
                    }
                    msg = in_stream.message() => {
                        match msg {
                            Ok(Some(frame)) => {
                                if matches!(
                                    frame.frame,
                                    Some(debug_session_input::Frame::Open(_))
                                ) {
                                    let _ = fwd_tx
                                        .send(DebugSessionInput {
                                            frame: Some(debug_session_input::Frame::Close(true)),
                                        })
                                        .await;
                                    break;
                                }
                                let is_close = matches!(
                                    frame.frame,
                                    Some(debug_session_input::Frame::Close(true))
                                );
                                if fwd_tx.send(frame).await.is_err() || is_close {
                                    break;
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
        });

        let mut upstream_req = Request::new(tokio_stream::wrappers::ReceiverStream::new(fwd_rx));
        upstream_req
            .metadata_mut()
            .insert("x-ibitus-attested-caller", caller_val);
        let upstream_resp = match client.open_debug_session(upstream_req).await {
            Ok(resp) => resp,
            Err(status) => {
                fwd_task.abort();
                return Err(status);
            }
        };

        let mut upstream = upstream_resp.into_inner();
        let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<DebugSessionOutput, Status>>(64);
        tokio::spawn(async move {
            let sleep = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    () = &mut sleep => {
                        let _ = out_tx
                            .send(Err(Status::deadline_exceeded("debug session TTL expired")))
                            .await;
                        break;
                    }
                    () = out_tx.closed() => {
                        break;
                    }
                    msg = upstream.message() => {
                        match msg {
                            Ok(Some(item)) => {
                                if out_tx.send(Ok(item)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(status) => {
                                let _ = out_tx.send(Err(status)).await;
                                break;
                            }
                        }
                    }
                }
            }
            fwd_task.abort();
        });

        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out_rx),
        )))
    }

    async fn exec_cotis(
        &self,
        request: Request<Streaming<quatiara::v0::ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        let stream = crate::gateway_streaming::proxy_exec_cotis(&self.state, request).await?;
        Ok(Response::new(stream))
    }

    async fn attach_cotis(
        &self,
        request: Request<Streaming<quatiara::v0::AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        let stream = crate::gateway_streaming::proxy_attach_cotis(&self.state, request).await?;
        Ok(Response::new(stream))
    }

    async fn stream_cotis_logs(
        &self,
        request: Request<quatiara::v0::StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        let stream =
            crate::gateway_streaming::proxy_stream_cotis_logs(&self.state, request).await?;
        Ok(Response::new(stream))
    }

    async fn port_forward_cotis(
        &self,
        request: Request<Streaming<quatiara::v0::PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        let stream =
            crate::gateway_streaming::proxy_port_forward_cotis(&self.state, request).await?;
        Ok(Response::new(stream))
    }

    async fn get_cotis_stats(
        &self,
        request: Request<quatiara::v0::GetCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::GetCotisStatsResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisRead,
            &request.get_ref().cotis_id,
            RequestContext::none(),
        )?;
        self.client()
            .await?
            .get_cotis_stats(request.into_inner())
            .await
    }

    async fn list_cotis_stats(
        &self,
        request: Request<quatiara::v0::ListCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::ListCotisStatsResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::CotisRead)?;
        self.client()
            .await?
            .list_cotis_stats(request.into_inner())
            .await
    }
}

type LogProxyStream = Pin<Box<dyn Stream<Item = Result<LogEntry, Status>> + Send + 'static>>;
type LsmProxyStream = Pin<Box<dyn Stream<Item = Result<LsmEvent, Status>> + Send + 'static>>;
type PktProxyStream = Pin<Box<dyn Stream<Item = Result<PacketFrame, Status>> + Send + 'static>>;
type BundleProxyStream = Pin<Box<dyn Stream<Item = Result<BundleChunk, Status>> + Send + 'static>>;
type NodeEventProxyStream = Pin<Box<dyn Stream<Item = Result<NodeEvent, Status>> + Send + 'static>>;

/// Gateway proxy implementing `ibitus.v0.InspectService` -> `maiand`.
#[derive(Clone)]
pub struct OquenadInspectService {
    state: Arc<NodeState>,
}

impl OquenadInspectService {
    /// Creates an `OquenadInspectService` sharing `state`.
    #[must_use]
    pub fn new(state: Arc<NodeState>) -> Self {
        Self { state }
    }

    async fn client(&self) -> Result<InspectServiceClient<tonic::transport::Channel>, Status> {
        let ch = self
            .state
            .backend_pool
            .channel(&self.state.backends.maiand, "maiand")?;
        Ok(InspectServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
    }
}

fn authz_workload_cotis_if_scoped(
    state: &NodeState,
    ext: &tonic::Extensions,
    cotis_id: &str,
) -> Result<(), Status> {
    if cotis_id.trim().is_empty() {
        return Ok(());
    }
    let target = canonicalize_cotis_target(cotis_id, &state.trust_domain);
    if matches!(
        target,
        TargetResource::Cotis {
            is_system_cotis: true,
            ..
        }
    ) {
        return Ok(());
    }
    authz_cotis(
        state,
        ext,
        Action::CotisRead,
        cotis_id,
        RequestContext::none(),
    )
}

#[tonic::async_trait]
impl InspectService for OquenadInspectService {
    type StreamKernelLogsStream = LogProxyStream;
    type StreamLsmEventsStream = LsmProxyStream;
    type StartPacketCaptureStream = PktProxyStream;
    type GenerateSupportBundleStream = BundleProxyStream;
    type WatchEventsStream = NodeEventProxyStream;

    async fn list_processes(
        &self,
        request: Request<ListProcessesRequest>,
    ) -> Result<Response<ListProcessesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        authz_workload_cotis_if_scoped(
            &self.state,
            request.extensions(),
            &request.get_ref().cotis_id,
        )?;
        self.client()
            .await?
            .list_processes(request.into_inner())
            .await
    }

    async fn get_cgroup_stats(
        &self,
        request: Request<GetCgroupStatsRequest>,
    ) -> Result<Response<GetCgroupStatsResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        authz_workload_cotis_if_scoped(
            &self.state,
            request.extensions(),
            &request.get_ref().cotis_id,
        )?;
        self.client()
            .await?
            .get_cgroup_stats(request.into_inner())
            .await
    }

    async fn stream_kernel_logs(
        &self,
        request: Request<StreamKernelLogsRequest>,
    ) -> Result<Response<Self::StreamKernelLogsStream>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        let req = request.into_inner();
        quatiara::validation::validate_tail_lines(req.tail_lines)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let resp = self.client().await?.stream_kernel_logs(req).await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn stream_lsm_events(
        &self,
        request: Request<StreamLsmEventsRequest>,
    ) -> Result<Response<Self::StreamLsmEventsStream>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        authz_workload_cotis_if_scoped(
            &self.state,
            request.extensions(),
            &request.get_ref().cotis_id,
        )?;
        let resp = self
            .client()
            .await?
            .stream_lsm_events(request.into_inner())
            .await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn start_packet_capture(
        &self,
        request: Request<StartPacketCaptureRequest>,
    ) -> Result<Response<Self::StartPacketCaptureStream>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::InspectCapture,
            &request.get_ref().target_cotis_id,
            RequestContext::none(),
        )?;
        let resp = self
            .client()
            .await?
            .start_packet_capture(request.into_inner())
            .await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn generate_support_bundle(
        &self,
        request: Request<GenerateSupportBundleRequest>,
    ) -> Result<Response<Self::GenerateSupportBundleStream>, Status> {
        let req_ref = request.get_ref();
        let unsanitized = !req_ref.sanitize_secrets;
        let host_wide = req_ref.cotis_id.trim().is_empty();
        if req_ref.sanitize_secrets {
            authz_node(&self.state, request.extensions(), Action::InspectRead)?;
            if host_wide {
                authz_node(&self.state, request.extensions(), Action::HardwareRead)?;
            } else {
                authz_workload_cotis_if_scoped(
                    &self.state,
                    request.extensions(),
                    &req_ref.cotis_id,
                )?;
            }
        } else if host_wide {
            authz_node(
                &self.state,
                request.extensions(),
                Action::InspectExportUnsanitized,
            )?;
            authz_node(&self.state, request.extensions(), Action::HardwareRead)?;
        } else {
            authz_cotis(
                &self.state,
                request.extensions(),
                Action::InspectExportUnsanitized,
                &req_ref.cotis_id,
                RequestContext::none(),
            )?;
        }

        let mut fwd = Request::new(request.into_inner());
        if unsanitized {
            fwd.metadata_mut().insert(
                "x-ibitus-allow-unsanitized",
                tonic::metadata::MetadataValue::from_static("true"),
            );
        }
        let resp = self.client().await?.generate_support_bundle(fwd).await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn watch_events(
        &self,
        request: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        let req_ref = request.get_ref();
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        let includes_hw = req_ref.kinds.is_empty()
            || req_ref
                .kinds
                .contains(&(quatiara::v0::NodeEventKind::HardwareAlert as i32))
            || req_ref
                .kinds
                .contains(&(quatiara::v0::NodeEventKind::CrashDumpCollected as i32));
        if includes_hw {
            authz_node(&self.state, request.extensions(), Action::HardwareRead)?;
        }
        authz_workload_cotis_if_scoped(&self.state, request.extensions(), &req_ref.cotis_id)?;
        let resp = self
            .client()
            .await?
            .watch_events(request.into_inner())
            .await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn get_hardware_health(
        &self,
        request: Request<GetHardwareHealthRequest>,
    ) -> Result<Response<GetHardwareHealthResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::HardwareRead)?;
        self.client()
            .await?
            .get_hardware_health(request.into_inner())
            .await
    }

    async fn get_telemetry_export_config(
        &self,
        request: Request<GetTelemetryExportConfigRequest>,
    ) -> Result<Response<GetTelemetryExportConfigResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        self.client()
            .await?
            .get_telemetry_export_config(request.into_inner())
            .await
    }

    async fn export_metrics_snapshot(
        &self,
        request: Request<ExportMetricsSnapshotRequest>,
    ) -> Result<Response<ExportMetricsSnapshotResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
        authz_node(&self.state, request.extensions(), Action::HardwareRead)?;
        self.client()
            .await?
            .export_metrics_snapshot(request.into_inner())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hyphenated_debug_cotis_ids_and_rejects_malformed_ulids() {
        let ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        assert_eq!(
            parse_debug_cotis_target(&format!("dbg-app01-{ulid}")).unwrap(),
            "app01"
        );
        assert_eq!(
            parse_debug_cotis_target(&format!("dbg-cotis-db-01-{ulid}")).unwrap(),
            "cotis-db-01"
        );
        assert_eq!(
            parse_debug_cotis_target(&format!("dbg-oquenad-{ulid}")).unwrap(),
            "oquenad"
        );

        for bad in [
            "",
            "app01-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "dbg-app01",
            "dbg--01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "dbg-app01-short",
            "dbg-app01-81ARZ3NDEKTSV4RRFFQ69G5FAV", // overflow first char '8'
            "dbg-app01-01ARZ3NDEKTSV4RRFFQ69G5FAI", // invalid Crockford char 'I'
            "dbg-app01-01ARZ3NDEKTSV4RRFFQ69G5FAL", // invalid Crockford char 'L'
            "dbg-app01-01ARZ3NDEKTSV4RRFFQ69G5FAO", // invalid Crockford char 'O'
            "dbg-app01-01ARZ3NDEKTSV4RRFFQ69G5FAU", // invalid Crockford char 'U'
            " dbg-app01-01ARZ3NDEKTSV4RRFFQ69G5FAV",
        ] {
            assert!(
                parse_debug_cotis_target(bad).is_err(),
                "must reject malformed debug_cotis_id '{bad}'"
            );
        }
    }

    #[tokio::test]
    async fn enforces_h5_inspect_cotis_authz_and_m8_gateway_validations() {
        let dir = tempfile::tempdir().unwrap();
        let audit_log = dir.path().join("audit.jsonl");
        let state = Arc::new(
            NodeState::with_backends(
                "node-gw",
                "ibitus.internal",
                tecus::SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
                crate::service::TelemetryMode::Synthetic,
                crate::backend::BackendEndpoints {
                    audit_log: Some(audit_log.clone()),
                    ..crate::backend::BackendEndpoints::empty()
                },
            )
            .unwrap(),
        );
        fn mk_req<T>(msg: T, path: &str) -> Request<T> {
            let mut r = Request::new(msg);
            r.extensions_mut().insert(PeerIdentity::from_spiffe_id(
                SpiffeId::parse(&format!("spiffe://ibitus.internal{path}")).unwrap(),
            ));
            r
        }

        // H5: host-root targets denied with audit entries on ListProcesses, GetCgroupStats, StreamLsmEvents.
        let inspect = OquenadInspectService::new(Arc::clone(&state));
        for target in ["/", "init.scope", "../root"] {
            assert_eq!(
                inspect
                    .list_processes(mk_req(
                        ListProcessesRequest {
                            cotis_id: target.to_owned(),
                        },
                        "/role/operator/alice",
                    ))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                inspect
                    .get_cgroup_stats(mk_req(
                        GetCgroupStatsRequest {
                            cotis_id: target.to_owned(),
                        },
                        "/role/operator/alice",
                    ))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                inspect
                    .stream_lsm_events(mk_req(
                        StreamLsmEventsRequest {
                            cotis_id: target.to_owned(),
                            denied_only: false,
                        },
                        "/role/operator/alice",
                    ))
                    .await
                    .err()
                    .unwrap()
                    .code(),
                tonic::Code::PermissionDenied
            );
        }
        let audit_text = std::fs::read_to_string(&audit_log).unwrap();
        assert!(audit_text.matches("\"allowed\":false").count() >= 9);

        // M8: stream_kernel_logs tail_lines > 4096.
        assert_eq!(
            inspect
                .stream_kernel_logs(mk_req(
                    StreamKernelLogsRequest {
                        follow: false,
                        tail_lines: 5_000,
                    },
                    "/role/operator/alice",
                ))
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::InvalidArgument
        );

        // M8: pull_image whitespace & invalid digest.
        let storage = OquenadStorageService::new(Arc::clone(&state));
        assert_eq!(
            storage
                .pull_image(mk_req(
                    PullImageRequest {
                        image_ref: "bad ref".to_owned(),
                        expected_digest_sha256: String::new(),
                        cosign_policy: None,
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            storage
                .pull_image(mk_req(
                    PullImageRequest {
                        image_ref: "registry.internal/app:1".to_owned(),
                        expected_digest_sha256: "sha256:nothex".to_owned(),
                        cosign_policy: None,
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // M8: configure_interface bad MTU/VLAN/CIDR/DNS/caps.
        let pisan = OquenadPisanService::new(Arc::clone(&state));
        assert_eq!(
            pisan
                .configure_interface(mk_req(
                    ConfigureInterfaceRequest {
                        name: "eth0".to_owned(),
                        mtu: 100,
                        cidr_addrs: vec![],
                        vlan_id: 0,
                        dhcp_v4: false,
                        slaac_v6: false,
                        dns_servers: vec![],
                        static_routes: vec![],
                        ..Default::default()
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            pisan
                .configure_interface(mk_req(
                    ConfigureInterfaceRequest {
                        name: "eth0".to_owned(),
                        mtu: 1500,
                        cidr_addrs: vec!["10.0.0.1/24".to_owned(); 33],
                        vlan_id: 0,
                        dhcp_v4: false,
                        slaac_v6: false,
                        dns_servers: vec![],
                        static_routes: vec![],
                        ..Default::default()
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // M8: stop_cotis grace_seconds > 300, hotplug_resources None, allocate_cotis bad image_ref.
        let cotis = OquenadCotisService::new(Arc::clone(&state));
        assert_eq!(
            cotis
                .stop_cotis(mk_req(
                    StopCotisRequest {
                        cotis_id: "app-01".to_owned(),
                        grace_seconds: 301,
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: None,
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: Some(quatiara::v0::ResourceLimits::default()),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: Some(quatiara::v0::ResourceLimits {
                            io_weight: 20_000,
                            ..Default::default()
                        }),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: Some(quatiara::v0::ResourceLimits {
                            cpu_quota_micros: 500,
                            ..Default::default()
                        }),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        // Valid single-field partial patch passes validation and hits unconfigured backend.
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: Some(quatiara::v0::ResourceLimits {
                            memory_max_bytes: 64 * 1024 * 1024,
                            ..Default::default()
                        }),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        // Partial hotplug with memory_max_bytes == 0 and valid CPU update passes validation.
        assert_eq!(
            cotis
                .hotplug_resources(mk_req(
                    HotplugResourcesRequest {
                        cotis_id: "app-01".to_owned(),
                        updated_limits: Some(quatiara::v0::ResourceLimits {
                            memory_max_bytes: 0,
                            cpu_quota_micros: 50_000,
                            cpu_period_micros: 100_000,
                            ..Default::default()
                        }),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            cotis
                .allocate_cotis(mk_req(
                    AllocateCotisRequest {
                        spec: Some(quatiara::v0::CotisSpec {
                            cotis_id: "app-01".to_owned(),
                            tier: quatiara::v0::CotisTier::Oci as i32,
                            image_ref: "bad image".to_owned(),
                            trusted_workload: true,
                            ..Default::default()
                        }),
                    },
                    "/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // Nested Cotis parent authorization & validation on gateway.
        for bad_parent in ["oquenad", "ocad", "/", "init.scope", "workloads", "../root"] {
            assert_eq!(
                cotis
                    .allocate_cotis(mk_req(
                        AllocateCotisRequest {
                            spec: Some(quatiara::v0::CotisSpec {
                                cotis_id: "child-01".to_owned(),
                                parent_cotis_id: bad_parent.to_owned(),
                                tier: quatiara::v0::CotisTier::Oci as i32,
                                image_ref: "oci://local/app".to_owned(),
                                trusted_workload: true,
                                ..Default::default()
                            }),
                        },
                        "/role/operator/alice",
                    ))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied,
                "parent '{bad_parent}' must be denied"
            );
        }
        for bad_parent in ["child-01", "UPPER_BAD", "bad!parent"] {
            assert_eq!(
                cotis
                    .allocate_cotis(mk_req(
                        AllocateCotisRequest {
                            spec: Some(quatiara::v0::CotisSpec {
                                cotis_id: "child-01".to_owned(),
                                parent_cotis_id: bad_parent.to_owned(),
                                tier: quatiara::v0::CotisTier::Oci as i32,
                                image_ref: "oci://local/app".to_owned(),
                                trusted_workload: true,
                                ..Default::default()
                            }),
                        },
                        "/role/operator/alice",
                    ))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument,
                "parent '{bad_parent}' must be rejected"
            );
        }
    }
}
