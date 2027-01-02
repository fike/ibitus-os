// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mutual-TLS gRPC client connector backed by shared `quatiara::transport`.

use std::sync::Arc;

use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, ApplyNodeConfigRequest, ApplyNodeConfigResponse,
    AttachCotisInput, AttachCotisOutput, AttachDebugCotisRequest, AttachDebugCotisResponse,
    BundleChunk, CommitUpdateRequest, CommitUpdateResponse, ConfigureInterfaceRequest,
    ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest, ConfigureWireGuardPeerResponse,
    ConfirmBootHealthRequest, ConfirmBootHealthResponse, CosignVerificationPolicy, CotisLogEntry,
    CotisSpec, CreateVolumeRequest, CreateVolumeResponse, DebugSessionInput, DebugSessionOutput,
    DeleteVolumeRequest, DeleteVolumeResponse, DiffNodeConfigRequest, DiffNodeConfigResponse,
    EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, ExecCotisInput, ExecCotisOutput,
    ExportMetricsSnapshotRequest, ExportMetricsSnapshotResponse, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GenerateSupportBundleRequest,
    GetAttestationStatusRequest, GetAttestationStatusResponse, GetCgroupStatsRequest,
    GetCgroupStatsResponse, GetClockReadinessRequest, GetClockReadinessResponse, GetCotisRequest,
    GetCotisResponse, GetCotisStatsRequest, GetCotisStatsResponse, GetDatapathStatsRequest,
    GetDatapathStatsResponse, GetDay0SeedStatusRequest, GetDay0SeedStatusResponse,
    GetHardwareHealthRequest, GetHardwareHealthResponse, GetHardwareInventoryRequest,
    GetHardwareInventoryResponse, GetHealthRequest, GetHealthResponse, GetMeshStatusRequest,
    GetMeshStatusResponse, GetNodeInfoRequest, GetNodeInfoResponse, GetSagaStatusRequest,
    GetSagaStatusResponse, GetSlotStatusRequest, GetSlotStatusResponse,
    GetStatePartitionStatusRequest, GetStatePartitionStatusResponse, GetStorageDiskUsageRequest,
    GetStorageDiskUsageResponse, GetTelemetryExportConfigRequest, GetTelemetryExportConfigResponse,
    GetTopologyRequest, GetTopologyResponse, GetTrustBundleRequest, GetTrustBundleResponse,
    HotplugResourcesRequest, HotplugResourcesResponse, InstallPolicyBundleRequest,
    InstallPolicyBundleResponse, ListCotesRequest, ListCotesResponse, ListCotisStatsRequest,
    ListCotisStatsResponse, ListImagesRequest, ListImagesResponse, ListInterfacesRequest,
    ListInterfacesResponse, ListProcessesRequest, ListProcessesResponse, ListSystemCotesRequest,
    ListSystemCotesResponse, ListVolumesRequest, ListVolumesResponse, LogEntry, LsmEvent,
    MintJwtSvidRequest, MintJwtSvidResponse, NodeConfig, NodeEvent, NodeEventKind, PacketFrame,
    PortForwardCotisInput, PortForwardCotisOutput, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest, PullImageResponse, RebootRequest, RebootResponse, RemoveImageRequest,
    RemoveImageResponse, RemoveWireGuardPeerRequest, RemoveWireGuardPeerResponse, ResetNodeRequest,
    ResetNodeResponse, ResourceLimits, RestoreCotisRequest, RestoreCotisResponse,
    RollbackUpdateRequest, RollbackUpdateResponse, ShutdownRequest, ShutdownResponse,
    SignedPolicyBundle, SnapshotCotisRequest, SnapshotCotisResponse, StageUpdateRequest,
    StageUpdateResponse, StartCotisRequest, StartCotisResponse, StartPacketCaptureRequest,
    StopCotisRequest, StopCotisResponse, StreamCotisLogsRequest, StreamKernelLogsRequest,
    StreamLsmEventsRequest, TelemetryFormat, ThawCotisRequest, ThawCotisResponse,
    WatchEventsRequest,
};
use rustls::ClientConfig;
use thiserror::Error;
use tonic::transport::Channel;
use zeroize::Zeroizing;

pub use quatiara::transport::{
    GatewayEndpoint as EndpointTarget, MtlsClientMaterials, TransportError, TransportTimeouts,
    expected_oquenad_spiffe,
};

/// Maximum downloaded forensic support bundle archive size permitted by `ibctl` (`64 MiB`).
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum kernel log records buffered into memory by `IbitusClient::kmsg_logs`.
pub const MAX_KMSG_COLLECT_ENTRIES: usize = 4_096;
/// Maximum LSM audit events buffered into memory by `IbitusClient::lsm_events`.
pub const MAX_LSM_COLLECT_EVENTS: usize = 10_000;

/// Errors produced by `ibctl` TLS setup, endpoint connection, gRPC calls, or bundle downloads.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Shared `quatiara::transport` endpoint, PEM, SNI, SPIFFE, or TLS setup error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Remote RPC returned a gRPC error status.
    #[error("gRPC error: {0}")]
    Rpc(#[from] tonic::Status),
    /// Downloaded support bundle stream violated offset/EOF/ID/size integrity invariants.
    #[error("support bundle integrity error: {0}")]
    BundleIntegrity(String),
    /// Buffered collection RPC exceeded safety bounds (use streaming APIs instead).
    #[error("stream collection limit exceeded: {0}")]
    StreamLimitExceeded(String),
}

/// Builds a PQ-TLS 1.3 `rustls::ClientConfig` enforcing `h2` ALPN, key zeroization, and server
/// SPIFFE SAN pinning against `spiffe://<trust_domain>/system/oquenad`.
pub fn build_mtls_client_config(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
) -> Result<Arc<ClientConfig>, ClientError> {
    let expected = expected_oquenad_spiffe(trust_domain)?;
    Ok(quatiara::transport::build_mtls_client_config(
        materials, &expected,
    )?)
}

/// Stateful validator/assembler for streamed `BundleChunk` support bundle frames.
#[derive(Default)]
struct BundleAssembler {
    bundle_id: String,
    data: Zeroizing<Vec<u8>>,
    expected_offset: u64,
    saw_eof: bool,
}

impl BundleAssembler {
    fn push(&mut self, chunk: BundleChunk) -> Result<(), ClientError> {
        if self.saw_eof {
            return Err(ClientError::BundleIntegrity(
                "received unexpected BundleChunk after eof=true".to_owned(),
            ));
        }
        if chunk.bundle_id.trim().is_empty() {
            return Err(ClientError::BundleIntegrity(
                "missing bundle_id in BundleChunk".to_owned(),
            ));
        }
        if self.bundle_id.is_empty() {
            self.bundle_id.clone_from(&chunk.bundle_id);
        } else if chunk.bundle_id != self.bundle_id {
            return Err(ClientError::BundleIntegrity(format!(
                "bundle_id changed mid-stream from '{}' to '{}'",
                self.bundle_id, chunk.bundle_id
            )));
        }
        if chunk.offset != self.expected_offset {
            return Err(ClientError::BundleIntegrity(format!(
                "chunk offset mismatch: expected {}, got {}",
                self.expected_offset, chunk.offset
            )));
        }
        let next_size = self.data.len().checked_add(chunk.data.len());
        if next_size.is_none_or(|total| total > MAX_BUNDLE_BYTES) {
            return Err(ClientError::BundleIntegrity(format!(
                "support bundle exceeds {MAX_BUNDLE_BYTES} byte limit"
            )));
        }
        let chunk_len = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
        self.expected_offset = self
            .expected_offset
            .checked_add(chunk_len)
            .ok_or_else(|| ClientError::BundleIntegrity("bundle offset overflow".to_owned()))?;
        self.data.extend_from_slice(&chunk.data);
        self.saw_eof = chunk.eof;
        Ok(())
    }

    fn finish(self) -> Result<(String, Zeroizing<Vec<u8>>), ClientError> {
        if !self.saw_eof || self.bundle_id.is_empty() {
            return Err(ClientError::BundleIntegrity(
                "support bundle stream terminated prematurely without eof=true".to_owned(),
            ));
        }
        Ok((self.bundle_id, self.data))
    }
}

/// Validates contiguous `offset`, matching `bundle_id`, bounded size, and trailing `eof=true`
/// across a sequence of `BundleChunk` frames, returning a zeroizing byte buffer.
pub fn validate_and_assemble_bundle_chunks<I>(
    chunks: I,
) -> Result<(String, Zeroizing<Vec<u8>>), ClientError>
where
    I: IntoIterator<Item = BundleChunk>,
{
    let mut assembler = BundleAssembler::default();
    for chunk in chunks {
        assembler.push(chunk)?;
    }
    assembler.finish()
}

/// High-level mTLS gRPC client for `oquenad` covering all 7 `quatiara.v0` services.
#[derive(Clone)]
pub struct IbitusClient {
    channel: Channel,
}

struct MpscStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> tonic::codegen::tokio_stream::Stream for MpscStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

impl IbitusClient {
    /// Connects to `target` over PQ-TLS 1.3 mTLS with explicit timeouts and endpoint-derived or
    /// overridden SNI.
    pub async fn connect(
        target: &EndpointTarget,
        client_tls: Arc<ClientConfig>,
        sni_override: Option<&str>,
        timeouts: TransportTimeouts,
    ) -> Result<Self, ClientError> {
        let channel =
            quatiara::transport::connect_mtls_channel(target, client_tls, sni_override, timeouts)
                .await?;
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

    /// Queries `NodeService.GetDay0SeedStatus`.
    pub async fn day0_seed_status(&self) -> Result<GetDay0SeedStatusResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .get_day0_seed_status(GetDay0SeedStatusRequest {})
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

    /// Queries `NodeService.GetHardwareInventory` (`v0.3.0`).
    pub async fn hardware_inventory(&self) -> Result<GetHardwareInventoryResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .get_hardware_inventory(GetHardwareInventoryRequest {})
            .await?
            .into_inner())
    }

    /// Queries `NodeService.GetTopology` (`v0.3.0`).
    pub async fn topology(&self) -> Result<GetTopologyResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .get_topology(GetTopologyRequest {})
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

    /// Invokes `NodeService.ResetNode`.
    pub async fn reset_node(
        &self,
        req: ResetNodeRequest,
    ) -> Result<ResetNodeResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .reset_node(req)
            .await?
            .into_inner())
    }

    /// Invokes `NodeService.DiffNodeConfig`.
    pub async fn diff_node_config(
        &self,
        desired: NodeConfig,
    ) -> Result<DiffNodeConfigResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .diff_node_config(DiffNodeConfigRequest {
                desired: Some(desired),
            })
            .await?
            .into_inner())
    }

    /// Invokes `NodeService.ApplyNodeConfig`.
    pub async fn apply_node_config(
        &self,
        desired: NodeConfig,
        dry_run: bool,
    ) -> Result<ApplyNodeConfigResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .apply_node_config(ApplyNodeConfigRequest {
                desired: Some(desired),
                dry_run,
            })
            .await?
            .into_inner())
    }

    /// Invokes `NodeService.InstallPolicyBundle`.
    pub async fn install_policy_bundle(
        &self,
        bundle: SignedPolicyBundle,
        dry_run: bool,
    ) -> Result<InstallPolicyBundleResponse, ClientError> {
        Ok(NodeServiceClient::new(self.channel.clone())
            .install_policy_bundle(InstallPolicyBundleRequest {
                bundle: Some(bundle),
                dry_run,
            })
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

    /// Queries `StorageService.GetStorageDiskUsage` (`v0.3.0`).
    pub async fn storage_disk_usage(&self) -> Result<GetStorageDiskUsageResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .get_storage_disk_usage(GetStorageDiskUsageRequest {})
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

    /// Invokes `StorageService.PullImage` with optional Cosign verification policy.
    pub async fn pull_image_with_cosign(
        &self,
        image_ref: String,
        expected_digest_sha256: String,
        cosign_policy: Option<CosignVerificationPolicy>,
    ) -> Result<PullImageResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .pull_image(PullImageRequest {
                image_ref,
                expected_digest_sha256,
                cosign_policy,
            })
            .await?
            .into_inner())
    }

    /// Queries `PisasuService.ListSysexts`.
    pub async fn list_sysexts(&self) -> Result<quatiara::v0::ListSysextsResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .list_sysexts(quatiara::v0::ListSysextsRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.MountSysext`.
    pub async fn mount_sysext(
        &self,
        req: quatiara::v0::MountSysextRequest,
    ) -> Result<quatiara::v0::MountSysextResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .mount_sysext(req)
            .await?
            .into_inner())
    }

    /// Invokes `PisasuService.UnmountSysext`.
    pub async fn unmount_sysext(
        &self,
        name: String,
    ) -> Result<quatiara::v0::UnmountSysextResponse, ClientError> {
        Ok(PisasuServiceClient::new(self.channel.clone())
            .unmount_sysext(quatiara::v0::UnmountSysextRequest { name })
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.PullImage`.
    pub async fn pull_image(
        &self,
        image_ref: String,
        expected_digest_sha256: String,
    ) -> Result<PullImageResponse, ClientError> {
        self.pull_image_with_cosign(image_ref, expected_digest_sha256, None)
            .await
    }

    /// Invokes `StorageService.RemoveImage`.
    pub async fn remove_image(
        &self,
        image_ref: String,
    ) -> Result<RemoveImageResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .remove_image(RemoveImageRequest { image_ref })
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.PruneImages`.
    pub async fn prune_images(
        &self,
        unused_only: bool,
    ) -> Result<PruneImagesResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .prune_images(PruneImagesRequest {
                unused_only,
                ..Default::default()
            })
            .await?
            .into_inner())
    }

    /// Invokes `StorageService.EscrowRecoveryKey`.
    pub async fn escrow_recovery_key(
        &self,
        wrapping_public_key_pem: Vec<u8>,
    ) -> Result<EscrowRecoveryKeyResponse, ClientError> {
        Ok(StorageServiceClient::new(self.channel.clone())
            .escrow_recovery_key(EscrowRecoveryKeyRequest {
                wrapping_public_key_pem,
            })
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
        self.configure_interface_full(ConfigureInterfaceRequest {
            name,
            mtu,
            cidr_addrs,
            vlan_id,
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: Vec::new(),
            static_routes: Vec::new(),
            ..Default::default()
        })
        .await
    }

    /// Invokes `PisanService.ConfigureInterface` with full DHCPv4, SLAACv6, DNS, and static route
    /// fields.
    pub async fn configure_interface_full(
        &self,
        req: ConfigureInterfaceRequest,
    ) -> Result<ConfigureInterfaceResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .configure_interface(req)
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

    /// Invokes `PisanService.RemoveWireGuardPeer`.
    pub async fn remove_wireguard_peer(
        &self,
        interface_name: String,
        peer_public_key_b64: String,
    ) -> Result<RemoveWireGuardPeerResponse, ClientError> {
        Ok(PisanServiceClient::new(self.channel.clone())
            .remove_wire_guard_peer(RemoveWireGuardPeerRequest {
                interface_name,
                peer_public_key_b64,
            })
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

    /// Invokes `AronService.GetAttestationQuote`.
    pub async fn attestation_quote(
        &self,
        nonce: Vec<u8>,
        pcr_mask: u32,
        pcr_hash_alg: String,
    ) -> Result<quatiara::v0::GetAttestationQuoteResponse, ClientError> {
        Ok(AronServiceClient::new(self.channel.clone())
            .get_attestation_quote(quatiara::v0::GetAttestationQuoteRequest {
                nonce,
                pcr_mask,
                pcr_hash_alg,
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

    /// Queries `CotisService.GetCotisStats` (`v0.3.0`).
    pub async fn cotis_stats(
        &self,
        cotis_id: String,
    ) -> Result<GetCotisStatsResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .get_cotis_stats(GetCotisStatsRequest { cotis_id })
            .await?
            .into_inner())
    }

    /// Queries `CotisService.ListCotisStats` (`v0.3.0`).
    pub async fn list_cotis_stats(&self) -> Result<ListCotisStatsResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .list_cotis_stats(ListCotisStatsRequest {})
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.SnapshotCotis`.
    pub async fn snapshot_cotis(
        &self,
        cotis_id: String,
        snapshot_id: String,
    ) -> Result<SnapshotCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .snapshot_cotis(SnapshotCotisRequest {
                cotis_id,
                snapshot_id,
            })
            .await?
            .into_inner())
    }

    /// Invokes `CotisService.RestoreCotis`.
    pub async fn restore_cotis(
        &self,
        cotis_id: String,
        snapshot_id: String,
        allow_dirty_disk_restore: bool,
    ) -> Result<RestoreCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .restore_cotis(RestoreCotisRequest {
                cotis_id,
                snapshot_id,
                allow_dirty_disk_restore,
            })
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
        ebpf_profiles: Vec<String>,
    ) -> Result<AttachDebugCotisResponse, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id,
                debug_image_ref,
                ttl_seconds,
                ebpf_profiles,
            })
            .await?
            .into_inner())
    }

    /// Opens the bidirectional `CotisService.OpenDebugSession` interactive debug stream.
    pub async fn open_debug_session(
        &self,
        input: tokio::sync::mpsc::Receiver<DebugSessionInput>,
    ) -> Result<tonic::Streaming<DebugSessionOutput>, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .open_debug_session(MpscStream(input))
            .await?
            .into_inner())
    }

    /// Opens the bidirectional `CotisService.ExecCotis` command execution stream (`v0.3.0`).
    pub async fn exec_cotis(
        &self,
        input: tokio::sync::mpsc::Receiver<ExecCotisInput>,
    ) -> Result<tonic::Streaming<ExecCotisOutput>, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .exec_cotis(MpscStream(input))
            .await?
            .into_inner())
    }

    /// Opens the bidirectional `CotisService.AttachCotis` console attach stream (`v0.3.0`).
    pub async fn attach_cotis(
        &self,
        input: tokio::sync::mpsc::Receiver<AttachCotisInput>,
    ) -> Result<tonic::Streaming<AttachCotisOutput>, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .attach_cotis(MpscStream(input))
            .await?
            .into_inner())
    }

    /// Opens the `CotisService.StreamCotisLogs` server stream (`v0.3.0`).
    pub async fn stream_cotis_logs(
        &self,
        cotis_id: String,
        follow: bool,
        tail_lines: u32,
        since_unix_ms: u64,
    ) -> Result<tonic::Streaming<CotisLogEntry>, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .stream_cotis_logs(StreamCotisLogsRequest {
                cotis_id,
                follow,
                tail_lines,
                since_unix_ms,
            })
            .await?
            .into_inner())
    }

    /// Opens the bidirectional `CotisService.PortForwardCotis` TCP tunnel stream (`v0.3.0`).
    pub async fn port_forward_cotis(
        &self,
        input: tokio::sync::mpsc::Receiver<PortForwardCotisInput>,
    ) -> Result<tonic::Streaming<PortForwardCotisOutput>, ClientError> {
        Ok(CotisServiceClient::new(self.channel.clone())
            .port_forward_cotis(MpscStream(input))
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

    /// Opens the `InspectService.StreamKernelLogs` response stream for incremental reading.
    pub async fn stream_kmsg(
        &self,
        tail_lines: u32,
        follow: bool,
    ) -> Result<tonic::Streaming<LogEntry>, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .stream_kernel_logs(StreamKernelLogsRequest { follow, tail_lines })
            .await?
            .into_inner())
    }

    /// Collects bounded snapshot entries from `InspectService.StreamKernelLogs` (rejecting
    /// `follow = true`, which must use [`Self::stream_kmsg`]).
    pub async fn kmsg_logs(
        &self,
        tail_lines: u32,
        follow: bool,
    ) -> Result<Vec<LogEntry>, ClientError> {
        if follow {
            return Err(ClientError::StreamLimitExceeded(
                "kmsg_logs does not buffer follow=true streams; use stream_kmsg".to_owned(),
            ));
        }
        let mut stream = self.stream_kmsg(tail_lines, false).await?;
        let mut items = Vec::new();
        while let Some(entry) = stream.message().await? {
            if items.len() >= MAX_KMSG_COLLECT_ENTRIES {
                return Err(ClientError::StreamLimitExceeded(format!(
                    "kernel log snapshot exceeded {MAX_KMSG_COLLECT_ENTRIES} entries; use stream_kmsg"
                )));
            }
            items.push(entry);
        }
        Ok(items)
    }

    /// Opens the `InspectService.StreamLsmEvents` response stream for incremental reading.
    pub async fn stream_lsm_events(
        &self,
        cotis_id: String,
        denied_only: bool,
    ) -> Result<tonic::Streaming<LsmEvent>, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .stream_lsm_events(StreamLsmEventsRequest {
                cotis_id,
                denied_only,
            })
            .await?
            .into_inner())
    }

    /// Collects bounded entries from `InspectService.StreamLsmEvents`.
    pub async fn lsm_events(
        &self,
        cotis_id: String,
        denied_only: bool,
    ) -> Result<Vec<LsmEvent>, ClientError> {
        let mut stream = self.stream_lsm_events(cotis_id, denied_only).await?;
        let mut items = Vec::new();
        while let Some(entry) = stream.message().await? {
            if items.len() >= MAX_LSM_COLLECT_EVENTS {
                return Err(ClientError::StreamLimitExceeded(format!(
                    "LSM event stream exceeded {MAX_LSM_COLLECT_EVENTS} events; use stream_lsm_events"
                )));
            }
            items.push(entry);
        }
        Ok(items)
    }

    /// Opens the `InspectService.StartPacketCapture` response stream.
    pub async fn stream_packet_capture(
        &self,
        target_cotis_id: String,
        max_packets: u32,
        snaplen_bytes: u32,
    ) -> Result<tonic::Streaming<PacketFrame>, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .start_packet_capture(StartPacketCaptureRequest {
                target_cotis_id,
                max_packets,
                snaplen_bytes,
            })
            .await?
            .into_inner())
    }

    /// Downloads and integrity-verifies all chunks from `InspectService.GenerateSupportBundle`.
    pub async fn generate_support_bundle(
        &self,
        cotis_id: String,
        sanitize_secrets: bool,
    ) -> Result<(String, Zeroizing<Vec<u8>>), ClientError> {
        let mut stream = InspectServiceClient::new(self.channel.clone())
            .generate_support_bundle(GenerateSupportBundleRequest {
                cotis_id,
                sanitize_secrets,
            })
            .await?
            .into_inner();
        let mut assembler = BundleAssembler::default();
        while let Some(chunk) = stream.message().await? {
            assembler.push(chunk)?;
        }
        assembler.finish()
    }

    /// Opens the `InspectService.WatchEvents` stream filtered by optional `kinds` and `cotis_id`.
    pub async fn watch_events(
        &self,
        kinds: Vec<NodeEventKind>,
        cotis_id: String,
        follow: bool,
        tail_events: u32,
    ) -> Result<tonic::Streaming<NodeEvent>, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .watch_events(WatchEventsRequest {
                kinds: kinds.into_iter().map(|k| k as i32).collect(),
                cotis_id,
                follow,
                tail_events,
            })
            .await?
            .into_inner())
    }

    /// Queries `InspectService.GetHardwareHealth` (NVMe SMART, EDAC ECC, thermals, pstore).
    pub async fn hardware_health(&self) -> Result<GetHardwareHealthResponse, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .get_hardware_health(GetHardwareHealthRequest {})
            .await?
            .into_inner())
    }

    /// Queries `InspectService.GetTelemetryExportConfig`.
    pub async fn telemetry_export_config(
        &self,
    ) -> Result<GetTelemetryExportConfigResponse, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .get_telemetry_export_config(GetTelemetryExportConfigRequest {})
            .await?
            .into_inner())
    }

    /// Queries `InspectService.ExportMetricsSnapshot` for the requested `TelemetryFormat`.
    pub async fn export_metrics_snapshot(
        &self,
        format: TelemetryFormat,
    ) -> Result<ExportMetricsSnapshotResponse, ClientError> {
        Ok(InspectServiceClient::new(self.channel.clone())
            .export_metrics_snapshot(ExportMetricsSnapshotRequest {
                format: format as i32,
            })
            .await?
            .into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn parses_unix_and_https_endpoints_and_rejects_invalid() {
        assert_eq!(
            EndpointTarget::parse("unix:///run/ibitus/oquenad.sock").unwrap(),
            EndpointTarget::Unix(PathBuf::from("/run/ibitus/oquenad.sock"))
        );
        assert_eq!(
            EndpointTarget::parse("https://127.0.0.1:7443/").unwrap(),
            EndpointTarget::Https {
                host: "127.0.0.1".to_owned(),
                port: 7443,
            }
        );
        assert!(EndpointTarget::parse("http://insecure:80").is_err());
        assert!(EndpointTarget::parse("unix://").is_err());
        assert!(EndpointTarget::parse("unix://relative/sock").is_err());
        assert!(EndpointTarget::parse("https://missing-port").is_err());
        assert!(EndpointTarget::parse("https://[::1]").is_err());
        assert!(EndpointTarget::parse("https://:7443").is_err());
    }

    #[test]
    fn validates_support_bundle_chunk_integrity_offsets_ids_and_eof() {
        let valid = vec![
            BundleChunk {
                bundle_id: "bundle-abc".to_owned(),
                offset: 0,
                data: b"hello ".to_vec(),
                eof: false,
            },
            BundleChunk {
                bundle_id: "bundle-abc".to_owned(),
                offset: 6,
                data: b"world".to_vec(),
                eof: true,
            },
        ];
        let (id, bytes) = validate_and_assemble_bundle_chunks(valid).unwrap();
        assert_eq!(id, "bundle-abc");
        assert_eq!(bytes.as_slice(), b"hello world");

        // Missing EOF (truncated stream).
        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![BundleChunk {
                bundle_id: "bundle-abc".to_owned(),
                offset: 0,
                data: b"part".to_vec(),
                eof: false,
            }]),
            Err(ClientError::BundleIntegrity(_))
        ));

        // Offset gap/mismatch.
        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![BundleChunk {
                bundle_id: "bundle-abc".to_owned(),
                offset: 4,
                data: b"bad".to_vec(),
                eof: true,
            }]),
            Err(ClientError::BundleIntegrity(_))
        ));

        // Conflicting bundle_id mid-stream.
        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![
                BundleChunk {
                    bundle_id: "bundle-a".to_owned(),
                    offset: 0,
                    data: b"aa".to_vec(),
                    eof: false,
                },
                BundleChunk {
                    bundle_id: "bundle-b".to_owned(),
                    offset: 2,
                    data: b"bb".to_vec(),
                    eof: true,
                },
            ]),
            Err(ClientError::BundleIntegrity(_))
        ));

        // Extra trailing frame after eof=true.
        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![
                BundleChunk {
                    bundle_id: "bundle-a".to_owned(),
                    offset: 0,
                    data: b"aa".to_vec(),
                    eof: true,
                },
                BundleChunk {
                    bundle_id: "bundle-a".to_owned(),
                    offset: 2,
                    data: b"bb".to_vec(),
                    eof: true,
                },
            ]),
            Err(ClientError::BundleIntegrity(_))
        ));

        // Empty bundle_id.
        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![BundleChunk {
                bundle_id: "   ".to_owned(),
                offset: 0,
                data: b"x".to_vec(),
                eof: true,
            }]),
            Err(ClientError::BundleIntegrity(_))
        ));

        // Exact MAX_BUNDLE_BYTES succeeds (64 MiB); exceeding by 1 byte fails.
        assert_eq!(MAX_BUNDLE_BYTES, 64 * 1024 * 1024);
        let (_, exact) = validate_and_assemble_bundle_chunks(vec![BundleChunk {
            bundle_id: "bundle-exact".to_owned(),
            offset: 0,
            data: vec![0u8; MAX_BUNDLE_BYTES],
            eof: true,
        }])
        .unwrap();
        assert_eq!(exact.len(), MAX_BUNDLE_BYTES);

        assert!(matches!(
            validate_and_assemble_bundle_chunks(vec![
                BundleChunk {
                    bundle_id: "bundle-over".to_owned(),
                    offset: 0,
                    data: vec![0u8; MAX_BUNDLE_BYTES],
                    eof: false,
                },
                BundleChunk {
                    bundle_id: "bundle-over".to_owned(),
                    offset: u64::try_from(MAX_BUNDLE_BYTES).unwrap(),
                    data: vec![1u8],
                    eof: true,
                },
            ]),
            Err(ClientError::BundleIntegrity(_))
        ));
    }
}
