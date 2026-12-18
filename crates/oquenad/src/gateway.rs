// SPDX-License-Identifier: Apache-2.0
//! Cedar-gated UDS gateway proxies for `StorageService`, `PisanService`, `AronService`,
//! `CotisService`, and `InspectService`.

use std::pin::Pin;
use std::sync::Arc;

use quatiara::policy::{Action, RequestContext, TargetResource};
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
    CreateVolumeResponse, DeleteVolumeRequest, DeleteVolumeResponse, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GenerateSupportBundleRequest,
    GetAttestationStatusRequest, GetAttestationStatusResponse, GetCgroupStatsRequest,
    GetCgroupStatsResponse, GetClockReadinessRequest, GetClockReadinessResponse, GetCotisRequest,
    GetCotisResponse, GetDatapathStatsRequest, GetDatapathStatsResponse, GetMeshStatusRequest,
    GetMeshStatusResponse, GetStatePartitionStatusRequest, GetStatePartitionStatusResponse,
    GetTrustBundleRequest, GetTrustBundleResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ListCotesRequest, ListCotesResponse, ListImagesRequest,
    ListImagesResponse, ListInterfacesRequest, ListInterfacesResponse, ListProcessesRequest,
    ListProcessesResponse, ListVolumesRequest, ListVolumesResponse, LogEntry, LsmEvent,
    MintJwtSvidRequest, MintJwtSvidResponse, PacketFrame, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest, PullImageResponse, RestoreCotisRequest, RestoreCotisResponse,
    SnapshotCotisRequest, SnapshotCotisResponse, StartCotisRequest, StartCotisResponse,
    StartPacketCaptureRequest, StopCotisRequest, StopCotisResponse, StreamKernelLogsRequest,
    StreamLsmEventsRequest, ThawCotisRequest, ThawCotisResponse,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::auth::authorize_request_with_context;
use crate::service::NodeState;

const SYSTEM_COTIS_NAMES: &[&str] = &[
    "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud",
];
const RESERVED_MINT_SUBJECTS: &[&str] = &[
    "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud", "system", "node", "host",
    "root", "admin", "operator", "viewer",
];

/// Canonicalizes a target Cotis identifier into a Cedar [`TargetResource`], normalizing whitespace,
/// slashes, case, System Cotis names (including `ipisd`), and host-root aliases (`HOST`, `host/`, `//host`).
#[must_use]
pub fn canonicalize_cotis_target(raw: &str, trust_domain: &str) -> TargetResource {
    let ws_trimmed = raw.trim();
    let trimmed = ws_trimmed.trim_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if ws_trimmed.is_empty()
        || trimmed.is_empty()
        || trimmed.contains('/')
        || ws_trimmed.contains("..")
        || lower == "host"
        || lower == "root"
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
    TargetResource::workload_cotis(trimmed, trust_domain)
}

fn authz_node(state: &NodeState, ext: &tonic::Extensions, action: Action) -> Result<(), Status> {
    authorize_request_with_context(
        &state.evaluator,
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
    ttl_seconds: i64,
) -> Result<(), Status> {
    let target = canonicalize_cotis_target(cotis_id, &state.trust_domain);
    authorize_request_with_context(
        &state.evaluator,
        ext,
        action,
        &target,
        RequestContext::with_ttl(ttl_seconds),
        state.backends.audit_log.as_deref(),
    )
    .map(|_| ())
}

fn proxy_stream<T: Send + 'static>(
    mut upstream: Streaming<T>,
) -> Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Some(item) = upstream.next().await {
            if tx.send(item).await.is_err() {
                break;
            }
        }
    });
    Box::pin(ReceiverStream::new(rx))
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
        Ok(StorageServiceClient::new(ch))
    }
}

#[tonic::async_trait]
impl StorageService for OquenadStorageService {
    async fn get_state_partition_status(
        &self,
        request: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .get_state_partition_status(request.into_inner())
            .await
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client().await?.pull_image(request.into_inner()).await
    }

    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client().await?.list_images(request.into_inner()).await
    }

    async fn prune_images(
        &self,
        request: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .prune_images(request.into_inner())
            .await
    }

    async fn create_volume(
        &self,
        request: Request<CreateVolumeRequest>,
    ) -> Result<Response<CreateVolumeResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .create_volume(request.into_inner())
            .await
    }

    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .delete_volume(request.into_inner())
            .await
    }

    async fn list_volumes(
        &self,
        request: Request<ListVolumesRequest>,
    ) -> Result<Response<ListVolumesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::StorageManage)?;
        self.client()
            .await?
            .list_volumes(request.into_inner())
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
        Ok(PisanServiceClient::new(ch))
    }
}

#[tonic::async_trait]
impl PisanService for OquenadPisanService {
    async fn list_interfaces(
        &self,
        request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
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
        self.client()
            .await?
            .configure_interface(request.into_inner())
            .await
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
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
        self.client()
            .await?
            .get_mesh_status(request.into_inner())
            .await
    }

    async fn get_datapath_stats(
        &self,
        request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::PisanManage)?;
        self.client()
            .await?
            .get_datapath_stats(request.into_inner())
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
        Ok(AronServiceClient::new(ch))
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
        let peer = authorize_request_with_context(
            &self.state.evaluator,
            request.extensions(),
            Action::AronMintJwt,
            &TargetResource::node(&self.state.node_id, &self.state.trust_domain),
            RequestContext::none(),
            self.state.backends.audit_log.as_deref(),
        )?;
        let req = request.into_inner();
        let subject = req.subject_cotis_id.trim();
        if subject.is_empty() || subject != req.subject_cotis_id {
            return Err(Status::invalid_argument(
                "subject_cotis_id must be a non-empty valid Cotis identifier",
            ));
        }
        let normalized = subject.to_ascii_lowercase();
        if RESERVED_MINT_SUBJECTS.contains(&normalized.as_str()) {
            return Err(Status::permission_denied(format!(
                "reserved System Cotis subject '{subject}' cannot be minted via MintJwtSvid"
            )));
        }
        if let Some(caller_wl) = peer.spiffe_id.path().strip_prefix("/workload/")
            && caller_wl != subject
        {
            return Err(Status::permission_denied(format!(
                "workload caller '{caller_wl}' cannot mint JWT-SVID for '{subject}'"
            )));
        }
        if peer.spiffe_id.path().starts_with("/system/") {
            return Err(Status::permission_denied(
                "System Cotis principals cannot mint workload JWT-SVIDs over oquenad",
            ));
        }

        let mut fwd = Request::new(req);
        if let Ok(val) = tonic::metadata::MetadataValue::try_from(peer.spiffe_id.to_string()) {
            fwd.metadata_mut().insert("x-ibitus-attested-caller", val);
        }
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
        Ok(CotisServiceClient::new(ch))
    }
}

#[tonic::async_trait]
impl CotisService for OquenadCotisService {
    async fn allocate_cotis(
        &self,
        request: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let target_id = request
            .get_ref()
            .spec
            .as_ref()
            .map_or("", |s| s.cotis_id.as_str());
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            target_id,
            300,
        )?;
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
            300,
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
            300,
        )?;
        self.client().await?.stop_cotis(request.into_inner()).await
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
            300,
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
            300,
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
            300,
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
            Action::CotisManage,
            &request.get_ref().cotis_id,
            300,
        )?;
        self.client().await?.get_cotis(request.into_inner()).await
    }

    async fn list_cotes(
        &self,
        request: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisManage,
            "*",
            300,
        )?;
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
            300,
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
            300,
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
            300,
        )?;
        self.client()
            .await?
            .hotplug_resources(request.into_inner())
            .await
    }

    async fn attach_debug_cotis(
        &self,
        request: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        let req = request.get_ref();
        authz_cotis(
            &self.state,
            request.extensions(),
            Action::CotisDebug,
            &req.target_cotis_id,
            i64::from(req.ttl_seconds),
        )?;
        self.client()
            .await?
            .attach_debug_cotis(request.into_inner())
            .await
    }
}

type LogProxyStream = Pin<Box<dyn Stream<Item = Result<LogEntry, Status>> + Send + 'static>>;
type LsmProxyStream = Pin<Box<dyn Stream<Item = Result<LsmEvent, Status>> + Send + 'static>>;
type PktProxyStream = Pin<Box<dyn Stream<Item = Result<PacketFrame, Status>> + Send + 'static>>;
type BundleProxyStream = Pin<Box<dyn Stream<Item = Result<BundleChunk, Status>> + Send + 'static>>;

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
        Ok(InspectServiceClient::new(ch))
    }
}

#[tonic::async_trait]
impl InspectService for OquenadInspectService {
    type StreamKernelLogsStream = LogProxyStream;
    type StreamLsmEventsStream = LsmProxyStream;
    type StartPacketCaptureStream = PktProxyStream;
    type GenerateSupportBundleStream = BundleProxyStream;

    async fn list_processes(
        &self,
        request: Request<ListProcessesRequest>,
    ) -> Result<Response<ListProcessesResponse>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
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
        let resp = self
            .client()
            .await?
            .stream_kernel_logs(request.into_inner())
            .await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }

    async fn stream_lsm_events(
        &self,
        request: Request<StreamLsmEventsRequest>,
    ) -> Result<Response<Self::StreamLsmEventsStream>, Status> {
        authz_node(&self.state, request.extensions(), Action::InspectRead)?;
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
        authz_node(&self.state, request.extensions(), Action::InspectCapture)?;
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
        let action = if request.get_ref().sanitize_secrets {
            Action::InspectRead
        } else {
            Action::InspectExportUnsanitized
        };
        authz_node(&self.state, request.extensions(), action)?;
        let mut fwd = Request::new(request.into_inner());
        if action == Action::InspectExportUnsanitized {
            fwd.metadata_mut().insert(
                "x-ibitus-allow-unsanitized",
                tonic::metadata::MetadataValue::from_static("true"),
            );
        }
        let resp = self.client().await?.generate_support_bundle(fwd).await?;
        Ok(Response::new(proxy_stream(resp.into_inner())))
    }
}
