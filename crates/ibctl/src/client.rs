// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mutual-TLS gRPC client connector over `unix://` and `https://` endpoints.

use std::path::PathBuf;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CommitUpdateRequest, CommitUpdateResponse, ConfigureInterfaceRequest,
    ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest, ConfigureWireGuardPeerResponse,
    ConfirmBootHealthRequest, ConfirmBootHealthResponse, CotisSpec, CreateVolumeRequest,
    CreateVolumeResponse, DeleteVolumeRequest, DeleteVolumeResponse, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GenerateSupportBundleRequest,
    GetAttestationStatusRequest, GetAttestationStatusResponse, GetCgroupStatsRequest,
    GetCgroupStatsResponse, GetClockReadinessRequest, GetClockReadinessResponse, GetCotisRequest,
    GetCotisResponse, GetDatapathStatsRequest, GetDatapathStatsResponse, GetHealthRequest,
    GetHealthResponse, GetMeshStatusRequest, GetMeshStatusResponse, GetNodeInfoRequest,
    GetNodeInfoResponse, GetSagaStatusRequest, GetSagaStatusResponse, GetSlotStatusRequest,
    GetSlotStatusResponse, GetStatePartitionStatusRequest, GetStatePartitionStatusResponse,
    GetTrustBundleRequest, GetTrustBundleResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ListCotesRequest, ListCotesResponse, ListImagesRequest,
    ListImagesResponse, ListInterfacesRequest, ListInterfacesResponse, ListProcessesRequest,
    ListProcessesResponse, ListSystemCotesRequest, ListSystemCotesResponse, ListVolumesRequest,
    ListVolumesResponse, LogEntry, LsmEvent, MintJwtSvidRequest, MintJwtSvidResponse,
    PruneImagesRequest, PruneImagesResponse, PullImageRequest, PullImageResponse, RebootRequest,
    RebootResponse, ResourceLimits, RollbackUpdateRequest, RollbackUpdateResponse, ShutdownRequest,
    ShutdownResponse, StageUpdateRequest, StageUpdateResponse, StartCotisRequest,
    StartCotisResponse, StopCotisRequest, StopCotisResponse, StreamKernelLogsRequest,
    StreamLsmEventsRequest, ThawCotisRequest, ThawCotisResponse,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use thiserror::Error;
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

/// Supported `ibctl` endpoint transport targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointTarget {
    /// Local Unix Domain Socket (`unix:///run/ibitus/oquenad.sock`).
    Unix(PathBuf),
    /// Remote TLS TCP endpoint (`https://host:port`).
    Https(String),
}

impl EndpointTarget {
    /// Parses `unix:///...` or `https://host:port` into an `EndpointTarget`.
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        if let Some(path) = raw.strip_prefix("unix://") {
            if path.is_empty() {
                return Err(ClientError::InvalidEndpoint(raw.to_owned()));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if let Some(host_port) = raw.strip_prefix("https://") {
            let trimmed = host_port.trim_end_matches('/');
            if trimmed.is_empty() || !trimmed.contains(':') {
                return Err(ClientError::InvalidEndpoint(raw.to_owned()));
            }
            return Ok(Self::Https(trimmed.to_owned()));
        }
        Err(ClientError::InvalidEndpoint(raw.to_owned()))
    }
}

/// Errors produced by `ibctl` TLS setup, endpoint connection, or gRPC calls.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Endpoint string is not a valid `unix://` or `https://` URI.
    #[error("invalid endpoint '{0}' (expected unix:///path or https://host:port)")]
    InvalidEndpoint(String),
    /// Failed to parse PEM certificates or private key.
    #[error("PEM parsing error: {0}")]
    Pem(String),
    /// Failed to build TLS 1.3 client configuration.
    #[error("TLS client configuration error: {0}")]
    Tls(String),
    /// Failed to establish mTLS gRPC transport connection.
    #[error("transport connection error: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// Remote RPC returned a gRPC error status.
    #[error("gRPC error: {0}")]
    Rpc(#[from] tonic::Status),
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` presenting a SPIFFE client certificate.
pub fn build_mtls_client_config(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<Arc<ClientConfig>, ClientError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut root_store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let der = cert.map_err(|e| ClientError::Pem(e.to_string()))?;
        root_store
            .add(der)
            .map_err(|e| ClientError::Tls(e.to_string()))?;
    }

    let certs = CertificateDer::pem_slice_iter(client_cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ClientError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(ClientError::Pem("missing client certificate".to_owned()));
    }

    let key = PrivateKeyDer::from_pem_slice(client_key_pem)
        .map_err(|e| ClientError::Pem(e.to_string()))?;

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| ClientError::Tls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)
        .map_err(|e| ClientError::Tls(e.to_string()))?;

    Ok(Arc::new(cfg))
}

/// High-level mTLS gRPC client for `oquenad` covering all 7 `quatiara.v0` services.
#[derive(Clone)]
pub struct IbitusClient {
    channel: Channel,
}

impl IbitusClient {
    /// Connects to `target` over TLS 1.3 mTLS verifying `server_name` against `client_tls`.
    pub async fn connect(
        target: EndpointTarget,
        client_tls: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, ClientError> {
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|e| ClientError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(client_tls);

        let channel = match target {
            EndpointTarget::Unix(path) => {
                Endpoint::from_shared("https://localhost")?
                    .connect_with_connector(service_fn(move |_| {
                        let path = path.clone();
                        let connector = connector.clone();
                        let sni = sni.clone();
                        async move {
                            let raw = UnixStream::connect(&path).await?;
                            let tls = connector.connect(sni, raw).await?;
                            Ok::<_, std::io::Error>(TokioIo::new(tls))
                        }
                    }))
                    .await?
            }
            EndpointTarget::Https(host_port) => {
                let uri = format!("https://{host_port}");
                Endpoint::from_shared(uri)?
                    .connect_with_connector(service_fn(move |_| {
                        let addr = host_port.clone();
                        let connector = connector.clone();
                        let sni = sni.clone();
                        async move {
                            let raw = TcpStream::connect(&addr).await?;
                            let tls = connector.connect(sni, raw).await?;
                            Ok::<_, std::io::Error>(TokioIo::new(tls))
                        }
                    }))
                    .await?
            }
        };

        Ok(Self { channel })
    }

    // ---- NodeService ----

    /// Queries `NodeService.GetNodeInfo`.
    pub async fn node_info(&self) -> Result<GetNodeInfoResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .get_node_info(GetNodeInfoRequest {})
            .await?
            .into_inner())
    }

    /// Queries `NodeService.GetHealth`.
    pub async fn node_health(&self) -> Result<GetHealthResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .get_health(GetHealthRequest {})
            .await?
            .into_inner())
    }

    /// Queries `NodeService.ListSystemCotes`.
    pub async fn system_cotes(&self) -> Result<ListSystemCotesResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .list_system_cotes(ListSystemCotesRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `NodeService.Reboot`.
    pub async fn reboot(&self, reason: String, force: bool) -> Result<RebootResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .reboot(RebootRequest { reason, force })
            .await?
            .into_inner())
    }

    /// Invokes `NodeService.Shutdown`.
    pub async fn shutdown(
        &self,
        reason: String,
        force: bool,
    ) -> Result<ShutdownResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .shutdown(ShutdownRequest { reason, force })
            .await?
            .into_inner())
    }

    // ---- PisasuService ----

    /// Queries `PisasuService.GetSlotStatus`.
    pub async fn pisasu_status(&self) -> Result<GetSlotStatusResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .get_slot_status(GetSlotStatusRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.ConfirmBootHealth`.
    pub async fn confirm_boot_health(
        &self,
        notes: String,
    ) -> Result<ConfirmBootHealthResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .confirm_boot_health(ConfirmBootHealthRequest { notes })
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.StageUpdate`.
    pub async fn stage_update(
        &self,
        tuf_target: String,
        expected_verity_root_hash: String,
        dry_run: bool,
    ) -> Result<StageUpdateResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .stage_update(StageUpdateRequest {
                tuf_target,
                expected_verity_root_hash,
                dry_run,
            })
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.CommitUpdate`.
    pub async fn commit_update(
        &self,
        saga_id: String,
        reboot_immediately: bool,
    ) -> Result<CommitUpdateResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .commit_update(CommitUpdateRequest {
                saga_id,
                reboot_immediately,
            })
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.RollbackUpdate`.
    pub async fn rollback_update(
        &self,
        reason: String,
    ) -> Result<RollbackUpdateResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .rollback_update(RollbackUpdateRequest { reason })
            .await?
            .into_inner())
    }

    /// Queries `PisasuService.GetSagaStatus`.
    pub async fn saga_status(&self, saga_id: String) -> Result<GetSagaStatusResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .get_saga_status(GetSagaStatusRequest { saga_id })
            .await?
            .into_inner())
    }

    // ---- StorageService ----

    /// Queries `StorageService.GetStatePartitionStatus`.
    pub async fn storage_status(&self) -> Result<GetStatePartitionStatusResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .get_state_partition_status(GetStatePartitionStatusRequest {})
            .await?
            .into_inner())
    }

    /// Queries `StorageService.ListVolumes`.
    pub async fn list_volumes(&self) -> Result<ListVolumesResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .list_volumes(ListVolumesRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.CreateVolume`.
    pub async fn create_volume(
        &self,
        volume_id: String,
        size_bytes: u64,
    ) -> Result<CreateVolumeResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .create_volume(CreateVolumeRequest {
                volume_id,
                size_bytes,
            })
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.DeleteVolume`.
    pub async fn delete_volume(
        &self,
        volume_id: String,
    ) -> Result<DeleteVolumeResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .delete_volume(DeleteVolumeRequest { volume_id })
            .await?
            .into_inner())
    }

    /// Queries `StorageService.ListImages`.
    pub async fn list_images(&self) -> Result<ListImagesResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .list_images(ListImagesRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.PullImage`.
    pub async fn pull_image(
        &self,
        image_ref: String,
        expected_digest_sha256: String,
    ) -> Result<PullImageResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .pull_image(PullImageRequest {
                image_ref,
                expected_digest_sha256,
            })
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.PruneImages`.
    pub async fn prune_images(
        &self,
        unused_only: bool,
    ) -> Result<PruneImagesResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .prune_images(PruneImagesRequest { unused_only })
            .await?
            .into_inner())
    }

    // ---- PisanService ----

    /// Queries `PisanService.ListInterfaces`.
    pub async fn list_interfaces(&self) -> Result<ListInterfacesResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .list_interfaces(ListInterfacesRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `PisanService.ConfigureInterface`.
    pub async fn configure_interface(
        &self,
        name: String,
        mtu: u32,
        cidr_addrs: Vec<String>,
        vlan_id: u32,
    ) -> Result<ConfigureInterfaceResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .configure_interface(ConfigureInterfaceRequest {
                name,
                mtu,
                cidr_addrs,
                vlan_id,
            })
            .await?
            .into_inner())
    }

    /// Invokes `PisanService.ConfigureWireGuardPeer`.
    pub async fn configure_wireguard_peer(
        &self,
        req: ConfigureWireGuardPeerRequest,
    ) -> Result<ConfigureWireGuardPeerResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .configure_wire_guard_peer(req)
            .await?
            .into_inner())
    }

    /// Queries `PisanService.GetMeshStatus`.
    pub async fn mesh_status(&self) -> Result<GetMeshStatusResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .get_mesh_status(GetMeshStatusRequest {})
            .await?
            .into_inner())
    }

    /// Queries `PisanService.GetDatapathStats`.
    pub async fn datapath_stats(&self) -> Result<GetDatapathStatsResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .get_datapath_stats(GetDatapathStatsRequest {})
            .await?
            .into_inner())
    }

    // ---- AronService ----

    /// Queries `AronService.GetAttestationStatus`.
    pub async fn aron_status(&self) -> Result<GetAttestationStatusResponse, ClientError> {
        Ok(AronServiceClient::new(self.channel.clone())
            .get_attestation_status(GetAttestationStatusRequest {})
            .await?
            .into_inner())
    }

    /// Queries `AronService.GetTrustBundle`.
    pub async fn trust_bundle(
        &self,
        trust_domain: String,
    ) -> Result<GetTrustBundleResponse, ClientError> {
        Ok(AronServiceClient::new(self.channel.clone())
            .get_trust_bundle(GetTrustBundleRequest { trust_domain })
            .await?
            .into_inner())
    }

    /// Queries `AronService.GetClockReadiness`.
    pub async fn clock_readiness(&self) -> Result<GetClockReadinessResponse, ClientError> {
        Ok(AronServiceClient::new(self.channel.clone())
            .get_clock_readiness(GetClockReadinessRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `AronService.MintJwtSvid`.
    pub async fn mint_jwt(
        &self,
        audience: Vec<String>,
        subject_cotis_id: String,
    ) -> Result<MintJwtSvidResponse, ClientError> {
        Ok(AronServiceClient::new(self.channel.clone())
            .mint_jwt_svid(MintJwtSvidRequest {
                audience,
                subject_cotis_id,
            })
            .await?
            .into_inner())
    }

    // ---- CotisService ----

    /// Invokes `CotisService.AllocateCotis`.
    pub async fn allocate_cotis(
        &self,
        spec: CotisSpec,
    ) -> Result<AllocateCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .allocate_cotis(AllocateCotisRequest { spec: Some(spec) })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.StartCotis`.
    pub async fn start_cotis(&self, cotis_id: String) -> Result<StartCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .start_cotis(StartCotisRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.StopCotis`.
    pub async fn stop_cotis(
        &self,
        cotis_id: String,
        grace_seconds: u32,
    ) -> Result<StopCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .stop_cotis(StopCotisRequest {
                cotis_id,
                grace_seconds,
            })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.FreezeCotis`.
    pub async fn freeze_cotis(&self, cotis_id: String) -> Result<FreezeCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .freeze_cotis(FreezeCotisRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.ThawCotis`.
    pub async fn thaw_cotis(&self, cotis_id: String) -> Result<ThawCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .thaw_cotis(ThawCotisRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.FreeCotis`.
    pub async fn free_cotis(&self, cotis_id: String) -> Result<FreeCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .free_cotis(FreeCotisRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Queries `CotisService.GetCotis`.
    pub async fn get_cotis(&self, cotis_id: String) -> Result<GetCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .get_cotis(GetCotisRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Queries `CotisService.ListCotes`.
    pub async fn list_cotes(&self) -> Result<ListCotesResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .list_cotes(ListCotesRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.HotplugResources`.
    pub async fn hotplug_resources(
        &self,
        cotis_id: String,
        updated_limits: ResourceLimits,
    ) -> Result<HotplugResourcesResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id,
                updated_limits: Some(updated_limits),
            })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.AttachDebugCotis`.
    pub async fn attach_debug_cotis(
        &self,
        target_cotis_id: String,
        debug_image_ref: String,
        ttl_seconds: u32,
    ) -> Result<AttachDebugCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id,
                debug_image_ref,
                ttl_seconds,
                ebpf_profiles: Vec::new(),
            })
            .await?
            .into_inner())
    }

    // ---- InspectService ----

    /// Queries `InspectService.ListProcesses`.
    pub async fn list_processes(
        &self,
        cotis_id: String,
    ) -> Result<ListProcessesResponse, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .list_processes(ListProcessesRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Queries `InspectService.GetCgroupStats`.
    pub async fn cgroup_stats(
        &self,
        cotis_id: String,
    ) -> Result<GetCgroupStatsResponse, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .get_cgroup_stats(GetCgroupStatsRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Collects entries from `InspectService.StreamKernelLogs`.
    pub async fn kmsg_logs(
        &self,
        tail_lines: u32,
        follow: bool,
    ) -> Result<Vec<LogEntry>, ClientError> {
        let mut stream = InspectServiceClient::new(self.channel.clone())
            .stream_kernel_logs(StreamKernelLogsRequest { follow, tail_lines })
            .await?
            .into_inner();
        let mut items = Vec::new();
        while let Some(entry) = stream.message().await? {
            items.push(entry);
        }
        Ok(items)
    }

    /// Collects entries from `InspectService.StreamLsmEvents`.
    pub async fn lsm_events(
        &self,
        cotis_id: String,
        denied_only: bool,
    ) -> Result<Vec<LsmEvent>, ClientError> {
        let mut stream = InspectServiceClient::new(self.channel.clone())
            .stream_lsm_events(StreamLsmEventsRequest {
                cotis_id,
                denied_only,
            })
            .await?
            .into_inner();
        let mut items = Vec::new();
        while let Some(entry) = stream.message().await? {
            items.push(entry);
        }
        Ok(items)
    }

    /// Downloads all archive bytes from `InspectService.GenerateSupportBundle`.
    pub async fn generate_support_bundle(
        &self,
        cotis_id: String,
        sanitize_secrets: bool,
    ) -> Result<(String, Vec<u8>), ClientError> {
        let mut stream = InspectServiceClient::new(self.channel.clone())
            .generate_support_bundle(GenerateSupportBundleRequest {
                cotis_id,
                sanitize_secrets,
            })
            .await?
            .into_inner();
        let mut bundle_id = String::new();
        let mut data = Vec::new();
        while let Some(chunk) = stream.message().await? {
            if bundle_id.is_empty() {
                bundle_id = chunk.bundle_id;
            }
            data.extend_from_slice(&chunk.data);
        }
        Ok((bundle_id, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_and_https_endpoints_and_rejects_invalid() {
        assert_eq!(
            EndpointTarget::parse("unix:///run/ibitus/oquenad.sock").unwrap(),
            EndpointTarget::Unix(PathBuf::from("/run/ibitus/oquenad.sock"))
        );
        assert_eq!(
            EndpointTarget::parse("https://127.0.0.1:7443/").unwrap(),
            EndpointTarget::Https("127.0.0.1:7443".to_owned())
        );
        assert!(EndpointTarget::parse("http://insecure:80").is_err());
        assert!(EndpointTarget::parse("unix://").is_err());
        assert!(EndpointTarget::parse("https://missing-port").is_err());
    }
}
