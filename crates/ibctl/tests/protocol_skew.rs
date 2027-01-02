// SPDX-License-Identifier: Apache-2.0
//! Cross-version `v0.2.0 <-> v0.3.0` `ibitus.v0` protocol skew integration tests (`#159`).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use arond::clock::SystemClockProbe;
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use clap::Parser;
use ibctl::{
    EndpointTarget, IbctlCli, IbctlError, IbitusClient, MtlsClientMaterials, TransportTimeouts,
    build_mtls_client_config, execute_cli_to_writer,
};
use maiand::service::MaiandConfig;
use ocad::runtime::OcadRuntime;
use oquenad::{
    BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_tcp, serve_uds,
};
use pisand::dhcp::MockDhcpTransport;
use pisand::netlink::RecordingNetlinkDriver;
use pisand::service::PisanState;
use pisand::slaac::MockSlaacTransport;
use pisand::wg_netlink::MockWireGuardDriver;
use pisasud::state::PisasuState;
use prost::Message as _;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::aron_service_server::{AronService, AronServiceServer};
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::inspect_service_server::{InspectService, InspectServiceServer};
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::node_service_server::{NodeService, NodeServiceServer};
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::pisan_service_server::{PisanService, PisanServiceServer};
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::pisasu_service_server::{PisasuService, PisasuServiceServer};
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::storage_service_server::{StorageService, StorageServiceServer};
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, ApplyNodeConfigRequest, ApplyNodeConfigResponse,
    AttachCotisInput, AttachCotisOutput, AttachDebugCotisRequest, AttachDebugCotisResponse,
    BundleChunk, CommitUpdateRequest, CommitUpdateResponse, ConfigureInterfaceRequest,
    ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest, ConfigureWireGuardPeerResponse,
    ConfirmBootHealthRequest, ConfirmBootHealthResponse, CotisLogEntry, CotisRecord, CotisSpec,
    CotisState, CotisTier, CreateVolumeRequest, CreateVolumeResponse, DebugSessionInput,
    DebugSessionOutput, DeleteVolumeRequest, DeleteVolumeResponse, DiffNodeConfigRequest,
    DiffNodeConfigResponse, EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, ExecCotisInput,
    ExecCotisOutput, ExportMetricsSnapshotRequest, ExportMetricsSnapshotResponse, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GenerateSupportBundleRequest,
    GetAttestationQuoteRequest, GetAttestationQuoteResponse, GetAttestationStatusRequest,
    GetAttestationStatusResponse, GetCgroupStatsRequest, GetCgroupStatsResponse,
    GetClockReadinessRequest, GetClockReadinessResponse, GetCotisRequest, GetCotisResponse,
    GetCotisStatsRequest, GetCotisStatsResponse, GetDatapathStatsRequest, GetDatapathStatsResponse,
    GetDay0SeedStatusRequest, GetDay0SeedStatusResponse, GetHardwareHealthRequest,
    GetHardwareHealthResponse, GetHardwareInventoryRequest, GetHardwareInventoryResponse,
    GetHealthRequest, GetHealthResponse, GetMeshStatusRequest, GetMeshStatusResponse,
    GetNodeInfoRequest, GetNodeInfoResponse, GetSagaStatusRequest, GetSagaStatusResponse,
    GetSlotStatusRequest, GetSlotStatusResponse, GetStatePartitionStatusRequest,
    GetStatePartitionStatusResponse, GetStorageDiskUsageRequest, GetStorageDiskUsageResponse,
    GetTelemetryExportConfigRequest, GetTelemetryExportConfigResponse, GetTopologyRequest,
    GetTopologyResponse, GetTrustBundleRequest, GetTrustBundleResponse, HealthState, HealthStatus,
    HotplugResourcesRequest, HotplugResourcesResponse, ImageRecord, InstallPolicyBundleRequest,
    InstallPolicyBundleResponse, ListCotesRequest, ListCotesResponse, ListCotisStatsRequest,
    ListCotisStatsResponse, ListImagesRequest, ListImagesResponse, ListInterfacesRequest,
    ListInterfacesResponse, ListProcessesRequest, ListProcessesResponse, ListSysextsRequest,
    ListSysextsResponse, ListSystemCotesRequest, ListSystemCotesResponse, ListVolumesRequest,
    ListVolumesResponse, LogEntry, LsmEvent, MintJwtSvidRequest, MintJwtSvidResponse,
    MountSysextRequest, MountSysextResponse, NetworkInterface, NodeEvent, PacketFrame,
    PortForwardCotisInput, PortForwardCotisOutput, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest, PullImageResponse, RebootRequest, RebootResponse, RemoveImageRequest,
    RemoveImageResponse, RemoveWireGuardPeerRequest, RemoveWireGuardPeerResponse, ResetNodeRequest,
    ResetNodeResponse, RestoreCotisRequest, RestoreCotisResponse, RollbackUpdateRequest,
    RollbackUpdateResponse, ShutdownRequest, ShutdownResponse, SlotId, SlotMetadata,
    SnapshotCotisRequest, SnapshotCotisResponse, SpiffeId, StageUpdateRequest, StageUpdateResponse,
    StartCotisRequest, StartCotisResponse, StartPacketCaptureRequest, StopCotisRequest,
    StopCotisResponse, StreamCotisLogsRequest, StreamKernelLogsRequest, StreamLsmEventsRequest,
    SystemCotisStatus, ThawCotisRequest, ThawCotisResponse, UnmountSysextRequest,
    UnmountSysextResponse, WatchEventsRequest,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use tecus::{InMemorySagaStore, JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tonic::codegen::tokio_stream::Stream;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Code, Request, Response, Status, Streaming};

type EmptyStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

struct TlsIo(TlsStream<TcpStream>);

impl Connected for TlsIo {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for TlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct TestPki {
    ca_pem: String,
    srv_pem: String,
    srv_key_pem: String,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn generate_test_pki(dir: &std::path::Path) -> Result<TestPki, Box<dyn std::error::Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "skew-test-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate()?;
    let mut srv_params = CertificateParams::new(Vec::<String>::new())?;
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into()?));
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/oquenad".try_into()?,
    ));
    let srv_cert = srv_params.signed_by(&srv_key, &issuer)?;

    let cli_key = KeyPair::generate()?;
    let mut cli_params = CertificateParams::new(Vec::<String>::new())?;
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/alice".try_into()?,
    ));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;

    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("client.pem");
    let key_path = dir.join("client.key");
    fs::write(&ca_path, ca_cert.pem())?;
    fs::write(&cert_path, cli_cert.pem())?;
    fs::write(&key_path, cli_key.serialize_pem())?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;

    Ok(TestPki {
        ca_pem: ca_cert.pem(),
        srv_pem: srv_cert.pem(),
        srv_key_pem: srv_key.serialize_pem(),
        ca_path,
        cert_path,
        key_path,
    })
}

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn unimpl_v020() -> Status {
    Status::unimplemented("RPC not available in oquenad v0.2.0")
}

#[derive(Clone, Default)]
struct MockOquenadV020 {
    seen_parent_cotis_ids: Arc<Mutex<Vec<String>>>,
}

#[tonic::async_trait]
impl NodeService for MockOquenadV020 {
    async fn get_node_info(
        &self,
        _req: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        Ok(Response::new(GetNodeInfoResponse {
            node_id: "node-v020".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            architecture: "x86_64".to_owned(),
            kernel_release: "6.19.0".to_owned(),
            os_version: "0.2.0".to_owned(),
            active_slot: SlotId::A as i32,
            uptime_seconds: 42,
            secure_boot_enabled: true,
            tpm_ready: true,
        }))
    }
    async fn get_health(
        &self,
        _req: Request<GetHealthRequest>,
    ) -> Result<Response<GetHealthResponse>, Status> {
        Ok(Response::new(GetHealthResponse {
            overall: Some(HealthStatus {
                state: HealthState::Healthy as i32,
                message: "v0.2.0 healthy".to_owned(),
            }),
            dm_verity_enforced: true,
            watchdog_healthy: true,
            clock_synchronized: true,
            ipisd_rss_bytes: 1_048_576,
            watchdog_last_pet_unix_ms: 1_765_700_000_000,
        }))
    }
    async fn get_day0_seed_status(
        &self,
        _req: Request<GetDay0SeedStatusRequest>,
    ) -> Result<Response<GetDay0SeedStatusResponse>, Status> {
        Ok(Response::new(GetDay0SeedStatusResponse::default()))
    }
    async fn list_system_cotes(
        &self,
        _req: Request<ListSystemCotesRequest>,
    ) -> Result<Response<ListSystemCotesResponse>, Status> {
        let names = ["arond", "pisasud", "pisand", "ocad", "maiand", "oquenad"];
        let system_cotes = names
            .iter()
            .enumerate()
            .map(|(i, n)| SystemCotisStatus {
                name: (*n).to_owned(),
                pid: (100 + i) as u32,
                running: true,
                restart_count: 0,
                health: Some(HealthStatus {
                    state: HealthState::Healthy as i32,
                    message: String::new(),
                }),
                memory_current_bytes: 1024,
            })
            .collect();
        Ok(Response::new(ListSystemCotesResponse { system_cotes }))
    }
    async fn reboot(&self, _r: Request<RebootRequest>) -> Result<Response<RebootResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn shutdown(
        &self,
        _r: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn reset_node(
        &self,
        _r: Request<ResetNodeRequest>,
    ) -> Result<Response<ResetNodeResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn diff_node_config(
        &self,
        _r: Request<DiffNodeConfigRequest>,
    ) -> Result<Response<DiffNodeConfigResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn apply_node_config(
        &self,
        _r: Request<ApplyNodeConfigRequest>,
    ) -> Result<Response<ApplyNodeConfigResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn install_policy_bundle(
        &self,
        _r: Request<InstallPolicyBundleRequest>,
    ) -> Result<Response<InstallPolicyBundleResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_hardware_inventory(
        &self,
        _r: Request<GetHardwareInventoryRequest>,
    ) -> Result<Response<GetHardwareInventoryResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_topology(
        &self,
        _r: Request<GetTopologyRequest>,
    ) -> Result<Response<GetTopologyResponse>, Status> {
        Err(unimpl_v020())
    }
}

#[tonic::async_trait]
impl PisasuService for MockOquenadV020 {
    async fn get_slot_status(
        &self,
        _r: Request<GetSlotStatusRequest>,
    ) -> Result<Response<GetSlotStatusResponse>, Status> {
        Ok(Response::new(GetSlotStatusResponse {
            active_slot: SlotId::A as i32,
            boot_confirmed: true,
            slots: vec![SlotMetadata {
                slot: SlotId::A as i32,
                active: true,
                bootable: true,
                os_version: "0.2.0".to_owned(),
                verity_root_hash: "a".repeat(64),
                boot_attempts_remaining: 3,
            }],
        }))
    }
    async fn stage_update(
        &self,
        _r: Request<StageUpdateRequest>,
    ) -> Result<Response<StageUpdateResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn commit_update(
        &self,
        _r: Request<CommitUpdateRequest>,
    ) -> Result<Response<CommitUpdateResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn rollback_update(
        &self,
        _r: Request<RollbackUpdateRequest>,
    ) -> Result<Response<RollbackUpdateResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn confirm_boot_health(
        &self,
        _r: Request<ConfirmBootHealthRequest>,
    ) -> Result<Response<ConfirmBootHealthResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_saga_status(
        &self,
        _r: Request<GetSagaStatusRequest>,
    ) -> Result<Response<GetSagaStatusResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn list_sysexts(
        &self,
        _r: Request<ListSysextsRequest>,
    ) -> Result<Response<ListSysextsResponse>, Status> {
        Ok(Response::new(ListSysextsResponse { sysexts: vec![] }))
    }
    async fn mount_sysext(
        &self,
        _r: Request<MountSysextRequest>,
    ) -> Result<Response<MountSysextResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn unmount_sysext(
        &self,
        _r: Request<UnmountSysextRequest>,
    ) -> Result<Response<UnmountSysextResponse>, Status> {
        Err(unimpl_v020())
    }
}

#[tonic::async_trait]
impl StorageService for MockOquenadV020 {
    async fn get_state_partition_status(
        &self,
        _r: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        Ok(Response::new(GetStatePartitionStatusResponse {
            encrypted: true,
            tpm_pcr_sealed: true,
            total_bytes: 1_000_000,
            free_bytes: 800_000,
            filesystem: "ext4".to_owned(),
            tpm_pcr_indices: vec![7, 11, 12],
            recovery_key_escrowed: true,
            luks_uuid: "11111111-2222-4333-8444-555555555555".to_owned(),
        }))
    }
    async fn pull_image(
        &self,
        _r: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn list_images(
        &self,
        _r: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        Ok(Response::new(ListImagesResponse {
            images: vec![ImageRecord {
                image_ref: "oci://local/v020:1".to_owned(),
                digest_sha256: format!("sha256:{}", "a".repeat(64)),
                size_bytes: 2048,
                pulled_unix_ms: 1_765_000_000_000,
                signature_verified: true,
                verified_signer: "ci@ibitus.internal".to_owned(),
                ..Default::default()
            }],
        }))
    }
    async fn remove_image(
        &self,
        _r: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn prune_images(
        &self,
        _r: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_storage_disk_usage(
        &self,
        _r: Request<GetStorageDiskUsageRequest>,
    ) -> Result<Response<GetStorageDiskUsageResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn create_volume(
        &self,
        _r: Request<CreateVolumeRequest>,
    ) -> Result<Response<CreateVolumeResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn delete_volume(
        &self,
        _r: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn list_volumes(
        &self,
        _r: Request<ListVolumesRequest>,
    ) -> Result<Response<ListVolumesResponse>, Status> {
        Ok(Response::new(ListVolumesResponse { volumes: vec![] }))
    }
    async fn escrow_recovery_key(
        &self,
        _r: Request<EscrowRecoveryKeyRequest>,
    ) -> Result<Response<EscrowRecoveryKeyResponse>, Status> {
        Err(unimpl_v020())
    }
}

#[tonic::async_trait]
impl PisanService for MockOquenadV020 {
    async fn list_interfaces(
        &self,
        _r: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        Ok(Response::new(ListInterfacesResponse {
            interfaces: vec![NetworkInterface {
                name: "eth0".to_owned(),
                ifindex: 2,
                up: true,
                mtu: 1500,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
            }],
        }))
    }
    async fn configure_interface(
        &self,
        _r: Request<ConfigureInterfaceRequest>,
    ) -> Result<Response<ConfigureInterfaceResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn configure_wire_guard_peer(
        &self,
        _r: Request<ConfigureWireGuardPeerRequest>,
    ) -> Result<Response<ConfigureWireGuardPeerResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn remove_wire_guard_peer(
        &self,
        _r: Request<RemoveWireGuardPeerRequest>,
    ) -> Result<Response<RemoveWireGuardPeerResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_mesh_status(
        &self,
        _r: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        Ok(Response::new(GetMeshStatusResponse::default()))
    }
    async fn get_datapath_stats(
        &self,
        _r: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        Ok(Response::new(GetDatapathStatsResponse::default()))
    }
}

#[tonic::async_trait]
impl AronService for MockOquenadV020 {
    async fn get_trust_bundle(
        &self,
        _r: Request<GetTrustBundleRequest>,
    ) -> Result<Response<GetTrustBundleResponse>, Status> {
        Ok(Response::new(GetTrustBundleResponse::default()))
    }
    async fn get_attestation_status(
        &self,
        _r: Request<GetAttestationStatusRequest>,
    ) -> Result<Response<GetAttestationStatusResponse>, Status> {
        Ok(Response::new(GetAttestationStatusResponse {
            node_spiffe_id: Some(SpiffeId {
                trust_domain: "ibitus.internal".to_owned(),
                path: "/node/node-v020".to_owned(),
            }),
            tpm_resource_manager_ok: true,
            spire_servers: vec![],
            svid_expires_unix_ms: 1_900_000_000_000,
        }))
    }
    async fn mint_jwt_svid(
        &self,
        _r: Request<MintJwtSvidRequest>,
    ) -> Result<Response<MintJwtSvidResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_clock_readiness(
        &self,
        _r: Request<GetClockReadinessRequest>,
    ) -> Result<Response<GetClockReadinessResponse>, Status> {
        Ok(Response::new(GetClockReadinessResponse {
            synchronized: true,
            nts_verified: true,
            rtc_synced: true,
            estimated_offset_micros: 0,
            source_daemon: "ntpd-rs".to_owned(),
        }))
    }
    async fn get_attestation_quote(
        &self,
        _r: Request<GetAttestationQuoteRequest>,
    ) -> Result<Response<GetAttestationQuoteResponse>, Status> {
        Err(unimpl_v020())
    }
}

#[tonic::async_trait]
impl CotisService for MockOquenadV020 {
    type OpenDebugSessionStream = EmptyStream<DebugSessionOutput>;
    type ExecCotisStream = EmptyStream<ExecCotisOutput>;
    type AttachCotisStream = EmptyStream<AttachCotisOutput>;
    type StreamCotisLogsStream = EmptyStream<CotisLogEntry>;
    type PortForwardCotisStream = EmptyStream<PortForwardCotisOutput>;

    async fn allocate_cotis(
        &self,
        req: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let spec = req
            .into_inner()
            .spec
            .ok_or_else(|| Status::invalid_argument("missing spec"))?;
        self.seen_parent_cotis_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(spec.parent_cotis_id.clone());
        Ok(Response::new(AllocateCotisResponse {
            cotis: Some(CotisRecord {
                spec: Some(spec),
                state: CotisState::Allocated as i32,
                ..Default::default()
            }),
        }))
    }
    async fn start_cotis(
        &self,
        _r: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn stop_cotis(
        &self,
        _r: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn freeze_cotis(
        &self,
        _r: Request<FreezeCotisRequest>,
    ) -> Result<Response<FreezeCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn thaw_cotis(
        &self,
        _r: Request<ThawCotisRequest>,
    ) -> Result<Response<ThawCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn free_cotis(
        &self,
        _r: Request<FreeCotisRequest>,
    ) -> Result<Response<FreeCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn get_cotis(
        &self,
        _r: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn list_cotes(
        &self,
        _r: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        Ok(Response::new(ListCotesResponse { cotes: vec![] }))
    }
    async fn snapshot_cotis(
        &self,
        _r: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn restore_cotis(
        &self,
        _r: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn hotplug_resources(
        &self,
        _r: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn attach_debug_cotis(
        &self,
        _r: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn open_debug_session(
        &self,
        _r: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        Err(unimpl_v020())
    }
    async fn exec_cotis(
        &self,
        _r: Request<Streaming<ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        Err(unimpl_v020())
    }
    async fn attach_cotis(
        &self,
        _r: Request<Streaming<AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        Err(unimpl_v020())
    }
    async fn stream_cotis_logs(
        &self,
        _r: Request<StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        Err(unimpl_v020())
    }
    async fn port_forward_cotis(
        &self,
        _r: Request<Streaming<PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        Err(unimpl_v020())
    }
    async fn get_cotis_stats(
        &self,
        _r: Request<GetCotisStatsRequest>,
    ) -> Result<Response<GetCotisStatsResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn list_cotis_stats(
        &self,
        _r: Request<ListCotisStatsRequest>,
    ) -> Result<Response<ListCotisStatsResponse>, Status> {
        Err(unimpl_v020())
    }
}

#[tonic::async_trait]
impl InspectService for MockOquenadV020 {
    type StreamKernelLogsStream = EmptyStream<LogEntry>;
    type StreamLsmEventsStream = EmptyStream<LsmEvent>;
    type StartPacketCaptureStream = EmptyStream<PacketFrame>;
    type GenerateSupportBundleStream = EmptyStream<BundleChunk>;
    type WatchEventsStream = EmptyStream<NodeEvent>;

    async fn list_processes(
        &self,
        _r: Request<ListProcessesRequest>,
    ) -> Result<Response<ListProcessesResponse>, Status> {
        Ok(Response::new(ListProcessesResponse::default()))
    }
    async fn get_cgroup_stats(
        &self,
        _r: Request<GetCgroupStatsRequest>,
    ) -> Result<Response<GetCgroupStatsResponse>, Status> {
        Err(unimpl_v020())
    }
    async fn stream_kernel_logs(
        &self,
        _r: Request<StreamKernelLogsRequest>,
    ) -> Result<Response<Self::StreamKernelLogsStream>, Status> {
        Err(unimpl_v020())
    }
    async fn stream_lsm_events(
        &self,
        _r: Request<StreamLsmEventsRequest>,
    ) -> Result<Response<Self::StreamLsmEventsStream>, Status> {
        Err(unimpl_v020())
    }
    async fn start_packet_capture(
        &self,
        _r: Request<StartPacketCaptureRequest>,
    ) -> Result<Response<Self::StartPacketCaptureStream>, Status> {
        Err(unimpl_v020())
    }
    async fn generate_support_bundle(
        &self,
        _r: Request<GenerateSupportBundleRequest>,
    ) -> Result<Response<Self::GenerateSupportBundleStream>, Status> {
        Err(unimpl_v020())
    }
    async fn watch_events(
        &self,
        _r: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        Err(unimpl_v020())
    }
    async fn get_hardware_health(
        &self,
        _r: Request<GetHardwareHealthRequest>,
    ) -> Result<Response<GetHardwareHealthResponse>, Status> {
        Ok(Response::new(GetHardwareHealthResponse::default()))
    }
    async fn get_telemetry_export_config(
        &self,
        _r: Request<GetTelemetryExportConfigRequest>,
    ) -> Result<Response<GetTelemetryExportConfigResponse>, Status> {
        Ok(Response::new(GetTelemetryExportConfigResponse::default()))
    }
    async fn export_metrics_snapshot(
        &self,
        _r: Request<ExportMetricsSnapshotRequest>,
    ) -> Result<Response<ExportMetricsSnapshotResponse>, Status> {
        Ok(Response::new(ExportMetricsSnapshotResponse::default()))
    }
}

fn spawn_mock_v020_mtls(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    mock: MockOquenadV020,
) -> tokio::task::JoinHandle<()> {
    let acceptor = TlsAcceptor::from(tls_cfg);
    let (tx, rx) = mpsc::channel::<Result<TlsIo, io::Error>>(32);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
                    let _ = tx_c.send(Ok(TlsIo(tls))).await;
                }
            });
        }
    });
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(NodeServiceServer::new(mock.clone()))
            .add_service(PisasuServiceServer::new(mock.clone()))
            .add_service(StorageServiceServer::new(mock.clone()))
            .add_service(PisanServiceServer::new(mock.clone()))
            .add_service(AronServiceServer::new(mock.clone()))
            .add_service(CotisServiceServer::new(mock.clone()))
            .add_service(InspectServiceServer::new(mock))
            .serve_with_incoming(ReceiverStream::new(rx))
            .await;
    })
}

#[derive(Clone, PartialEq, prost::Message)]
struct V020ImageRecordWire {
    #[prost(string, tag = "1")]
    image_ref: String,
    #[prost(string, tag = "2")]
    digest_sha256: String,
    #[prost(uint64, tag = "3")]
    size_bytes: u64,
    #[prost(uint64, tag = "4")]
    pulled_unix_ms: u64,
    #[prost(bool, tag = "5")]
    signature_verified: bool,
    #[prost(string, tag = "6")]
    verified_signer: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct V020PruneImagesResponseWire {
    #[prost(uint64, tag = "1")]
    reclaimed_bytes: u64,
    #[prost(uint32, tag = "2")]
    removed_count: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct V020CotisSpecWire {
    #[prost(string, tag = "1")]
    cotis_id: String,
    #[prost(int32, tag = "2")]
    tier: i32,
    #[prost(string, tag = "3")]
    image_ref: String,
}

#[tokio::test]
async fn ibctl_v030_against_oquenad_v020_handles_unimplemented_and_preserves_v020_commands() {
    let dir = tempdir().unwrap();
    let pki = generate_test_pki(dir.path()).unwrap();
    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("https://{addr}");
    let mock = MockOquenadV020::default();
    let seen_parents = mock.seen_parent_cotis_ids.clone();
    let srv_handle = spawn_mock_v020_mtls(listener, tls_cfg, mock);

    let run_cli = |extra: &[&str]| {
        let mut argv = vec![
            "ibctl",
            "--endpoint",
            endpoint.as_str(),
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let parsed = IbctlCli::try_parse_from(argv).unwrap();
        let mut writer = SharedWriter::default();
        let buf = writer.0.clone();
        async move {
            let res = execute_cli_to_writer(parsed, &mut writer).await;
            let text = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
            res.map(|()| text)
        }
    };

    for cmd in [
        &["node", "info"][..],
        &["node", "health"][..],
        &["pisasu", "status"][..],
        &["storage", "status"][..],
        &["storage", "images"][..],
        &["pisan", "interfaces"][..],
        &["cotis", "list"][..],
        &[
            "cotis",
            "allocate",
            "--id",
            "app-01",
            "--tier",
            "oci",
            "--image",
            "oci://local/app:1",
            "--cmd",
            "/app",
        ][..],
        &["aron", "status"][..],
        &["doctor", "--profile", "dogfood"][..],
    ] {
        let out = run_cli(cmd)
            .await
            .unwrap_or_else(|e| panic!("v0.2.0 command {cmd:?} failed against v0.2.0 server: {e}"));
        assert!(!out.is_empty(), "expected output for {cmd:?}");
    }

    // Additive field 13 (`parent_cotis_id`) passes cleanly on wire against v0.2.0 server.
    let nested_out = run_cli(&[
        "cotis",
        "allocate",
        "--id",
        "child-01",
        "--tier",
        "oci",
        "--image",
        "oci://local/app:1",
        "--cmd",
        "/app",
        "--parent-cotis-id",
        "parent-01",
    ])
    .await
    .unwrap();
    assert!(nested_out.contains("child-01"));
    assert!(
        seen_parents
            .lock()
            .unwrap()
            .contains(&"parent-01".to_owned())
    );

    // Verify all 5 new v0.3.0 unary client RPCs produce clean Unimplemented diagnostics.
    let mats =
        MtlsClientMaterials::from_pem_files(&pki.ca_path, &pki.cert_path, &pki.key_path).unwrap();
    let client_tls = build_mtls_client_config(&mats, "ibitus.internal").unwrap();
    let target = EndpointTarget::parse(&endpoint).unwrap();
    let timeouts = TransportTimeouts::default();
    let client = IbitusClient::connect(&target, client_tls.clone(), None, timeouts)
        .await
        .unwrap();

    for (name, res) in [
        (
            "hardware_inventory",
            client.hardware_inventory().await.map(|_| ()),
        ),
        ("topology", client.topology().await.map(|_| ())),
        (
            "storage_disk_usage",
            client.storage_disk_usage().await.map(|_| ()),
        ),
        (
            "cotis_stats",
            client.cotis_stats("app-01".to_owned()).await.map(|_| ()),
        ),
        (
            "list_cotis_stats",
            client.list_cotis_stats().await.map(|_| ()),
        ),
    ] {
        let ce = res.unwrap_err();
        let ib_err = IbctlError::Client(ce);
        assert_eq!(ib_err.error_code_str(), "unimplemented", "{name}");
        assert_eq!(ib_err.exit_code(), 1, "{name}");
        assert_eq!(
            ib_err.remediation_hint(),
            Some("this RPC is not yet implemented by the target daemon version"),
            "{name}"
        );
        let human = ib_err.format_error_output(false);
        assert!(
            human.contains("hint: this RPC is not yet implemented"),
            "{human}"
        );
        let json_err: serde_json::Value =
            serde_json::from_str(&ib_err.format_error_output(true)).unwrap();
        assert_eq!(json_err["code"], "unimplemented");
        assert_eq!(json_err["exit_code"], 1);
    }

    // Verify all 4 new v0.3.0 streaming RPCs return Code::Unimplemented over PQ-mTLS.
    let raw_ch = quatiara::transport::connect_mtls_channel(&target, client_tls, None, timeouts)
        .await
        .unwrap();
    let mut cotis_raw = CotisServiceClient::new(raw_ch);
    let (_tx_e, rx_e) = mpsc::channel::<ExecCotisInput>(1);
    assert_eq!(
        cotis_raw
            .exec_cotis(ReceiverStream::new(rx_e))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let (_tx_a, rx_a) = mpsc::channel::<AttachCotisInput>(1);
    assert_eq!(
        cotis_raw
            .attach_cotis(ReceiverStream::new(rx_a))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        cotis_raw
            .stream_cotis_logs(StreamCotisLogsRequest {
                cotis_id: "app-01".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let (_tx_p, rx_p) = mpsc::channel::<PortForwardCotisInput>(1);
    assert_eq!(
        cotis_raw
            .port_forward_cotis(ReceiverStream::new(rx_p))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );

    // CLI streaming command returning Unimplemented emits clean diagnostic error.
    let cap_err = run_cli(&["inspect", "capture", "--target", "app-01"])
        .await
        .unwrap_err();
    assert_eq!(cap_err.error_code_str(), "unimplemented");
    assert!(
        cap_err
            .format_error_output(false)
            .contains("this RPC is not yet implemented")
    );
    let cap_json: serde_json::Value =
        serde_json::from_str(&cap_err.format_error_output(true)).unwrap();
    assert_eq!(cap_json["code"], "unimplemented");

    srv_handle.abort();
}

#[tokio::test]
async fn v020_clients_against_real_oquenad_v030_and_proto3_wire_compat() {
    let dir = tempdir().unwrap();
    let pki = generate_test_pki(dir.path()).unwrap();
    let state_dir = dir.path().join("state");
    let cg_root = dir.path().join("cgroup");
    let audit_log = dir.path().join("audit.jsonl");
    let kmsg = dir.path().join("kmsg");
    fs::create_dir_all(&cg_root).unwrap();
    fs::write(&kmsg, "").unwrap();
    fs::write(&audit_log, "").unwrap();

    let pisasu_uds = dir.path().join("pisasud.sock");
    let pisasu_state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(
            JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
        )),
        "0.3.0",
        &"1".repeat(64),
    )
    .unwrap();
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        Arc::new(pisasu_state),
        std::future::pending(),
    );

    let aron_uds = dir.path().join("arond.sock");
    let h_aron = arond::server::serve_uds_with_shutdown(
        UnixListener::bind(&aron_uds).unwrap(),
        Arc::new(
            AronState::new(
                "node-v030",
                "ibitus.internal",
                &pki.ca_path,
                &state_dir,
                vec![],
                Arc::new(MockTpmDevice::healthy()),
                Arc::new(SystemClockProbe::default()),
            )
            .unwrap()
            .with_attested_gateway_uids(vec![arond::service::current_euid()]),
        ),
        std::future::pending(),
    );

    let pisan_uds = dir.path().join("pisand.sock");
    let sys_net = dir.path().join("sys_net");
    fs::create_dir_all(sys_net.join("eth0")).unwrap();
    fs::write(sys_net.join("eth0/ifindex"), "2\n").unwrap();
    fs::write(sys_net.join("eth0/mtu"), "1500\n").unwrap();
    fs::write(sys_net.join("eth0/operstate"), "up\n").unwrap();
    let mut ps = PisanState::new(
        &state_dir,
        Arc::new(RecordingNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            ..Default::default()
        }),
    )
    .unwrap();
    ps.sys_net_root = sys_net;
    ps.wg_driver = Arc::new(MockWireGuardDriver::default());
    ps.dhcp_transport = Arc::new(MockDhcpTransport::default());
    ps.slaac_transport = Arc::new(MockSlaacTransport::default());
    ps.set_resolv_conf_path(dir.path().join("resolv.conf"));
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        Arc::new(ps),
        std::future::pending(),
    );

    let mock_tramp = dir.path().join("mock-tramp");
    fs::write(&mock_tramp, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
    fs::set_permissions(&mock_tramp, fs::Permissions::from_mode(0o755)).unwrap();
    let oca_uds = dir.path().join("ocad.sock");
    let h_oca = ocad::server::serve_uds_with_shutdown(
        UnixListener::bind(&oca_uds).unwrap(),
        Arc::new(
            OcadRuntime::new(
                &state_dir,
                &cg_root,
                mock_tramp,
                false,
                Some(audit_log.clone()),
                SagaRunner::new(Arc::new(
                    JsonlSagaStore::open(state_dir.join("tecus/ocad.jsonl")).unwrap(),
                )),
            )
            .unwrap(),
        ),
        std::future::pending(),
    );

    let maian_uds = dir.path().join("maiand.sock");
    let h_maian = maiand::server::serve_uds_with_shutdown(
        UnixListener::bind(&maian_uds).unwrap(),
        Arc::new(MaiandConfig {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: cg_root,
            kmsg_path: kmsg,
            audit_log_path: audit_log.clone(),
            ..MaiandConfig::default()
        }),
        std::future::pending(),
    );

    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-v030",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: Some(pisan_uds),
                arond: Some(aron_uds),
                ocad: Some(oca_uds),
                maiand: Some(maian_uds),
                audit_log: Some(audit_log),
                power_request_path: dir.path().join("power.req"),
                reset_request_path: None,
                allow_host_reboot: false,
            },
        )
        .unwrap(),
    );
    let gw_uds = dir.path().join("oquenad.sock");
    let h_gw = serve_uds(UnixListener::bind(&gw_uds).unwrap(), tls_cfg, gw_state);

    let mats =
        MtlsClientMaterials::from_pem_files(&pki.ca_path, &pki.cert_path, &pki.key_path).unwrap();
    let client_tls = build_mtls_client_config(&mats, "ibitus.internal").unwrap();
    let target = EndpointTarget::parse(&format!("unix://{}", gw_uds.display())).unwrap();
    let ch = quatiara::transport::connect_mtls_channel(
        &target,
        client_tls,
        None,
        TransportTimeouts::default(),
    )
    .await
    .unwrap();

    // All 7 services accept v0.2.0-shaped requests (additive v0.3.0 fields at proto3 defaults).
    assert_eq!(
        NodeServiceClient::new(ch.clone())
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap()
            .into_inner()
            .node_id,
        "node-v030"
    );
    assert_eq!(
        PisasuServiceClient::new(ch.clone())
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .active_slot,
        SlotId::A as i32
    );
    assert!(
        StorageServiceClient::new(ch.clone())
            .prune_images(PruneImagesRequest {
                unused_only: false,
                min_age_seconds: 0,
                target_reclaim_bytes: 0,
                high_threshold_percent: 0,
                low_threshold_percent: 0,
            })
            .await
            .is_ok()
    );
    assert!(
        PisanServiceClient::new(ch.clone())
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1500,
                cidr_addrs: vec!["10.0.2.15/24".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: vec![],
                static_routes: vec![],
                link_kind: 0,
                bond: None,
                bridge: None,
                vrf: None,
                slave_interfaces: vec![],
                master_interface: String::new(),
            })
            .await
            .is_ok()
    );
    assert!(
        AronServiceClient::new(ch.clone())
            .get_attestation_status(GetAttestationStatusRequest {})
            .await
            .is_ok()
    );
    let alloc_resp = CotisServiceClient::new(ch.clone())
        .allocate_cotis(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: "v020-app".to_owned(),
                tier: CotisTier::Oci as i32,
                image_ref: "oci://local/app:1".to_owned(),
                command: vec!["/app".to_owned()],
                trusted_workload: true,
                limits: Some(quatiara::v0::ResourceLimits {
                    memory_max_bytes: 64 * 1024 * 1024,
                    pids_max: 32,
                    ..Default::default()
                }),
                parent_cotis_id: String::new(),
                ..Default::default()
            }),
        })
        .await;
    assert!(alloc_resp.is_ok(), "allocate_cotis failed: {alloc_resp:?}");
    assert!(
        InspectServiceClient::new(ch)
            .list_processes(ListProcessesRequest::default())
            .await
            .is_ok()
    );

    // Proto3 wire compatibility: v0.2.0 decoders ignore unknown v0.3.0 field tags losslessly.
    let img_v030 = ImageRecord {
        image_ref: "oci://local/app:v0.3.0".to_owned(),
        digest_sha256: format!("sha256:{}", "b".repeat(64)),
        size_bytes: 8192,
        pulled_unix_ms: 1_765_700_000_000,
        signature_verified: true,
        verified_signer: "release@ibitus.internal".to_owned(),
        layer_digests: vec![format!("sha256:{}", "c".repeat(64))],
        unique_size_bytes: 4096,
        last_used_unix_ms: 1_765_700_012_345,
    };
    let img_v020 = V020ImageRecordWire::decode(img_v030.encode_to_vec().as_slice()).unwrap();
    assert_eq!(img_v020.image_ref, img_v030.image_ref);
    assert_eq!(img_v020.digest_sha256, img_v030.digest_sha256);
    assert_eq!(img_v020.size_bytes, img_v030.size_bytes);
    assert_eq!(img_v020.pulled_unix_ms, img_v030.pulled_unix_ms);
    assert_eq!(img_v020.signature_verified, img_v030.signature_verified);
    assert_eq!(img_v020.verified_signer, img_v030.verified_signer);

    let prune_v030 = PruneImagesResponse {
        removed_count: 2,
        reclaimed_bytes: 16_384,
        removed_digests: vec![format!("sha256:{}", "d".repeat(64))],
    };
    let prune_v020 =
        V020PruneImagesResponseWire::decode(prune_v030.encode_to_vec().as_slice()).unwrap();
    assert_eq!(prune_v020.removed_count, 2);
    assert_eq!(prune_v020.reclaimed_bytes, 16_384);

    let spec_v030 = CotisSpec {
        cotis_id: "nested-01".to_owned(),
        tier: CotisTier::Oci as i32,
        image_ref: "oci://local/nested:1".to_owned(),
        parent_cotis_id: "parent-01".to_owned(),
        ..Default::default()
    };
    let spec_v020 = V020CotisSpecWire::decode(spec_v030.encode_to_vec().as_slice()).unwrap();
    assert_eq!(spec_v020.cotis_id, "nested-01");
    assert_eq!(spec_v020.tier, CotisTier::Oci as i32);
    assert_eq!(spec_v020.image_ref, "oci://local/nested:1");

    let _ = h_gw.shutdown().await;
    drop((h_pisasu, h_aron, h_pisan, h_oca, h_maian));
}

#[tokio::test]
async fn oquenad_v030_propagates_unimplemented_from_v020_backends() {
    let dir = tempdir().unwrap();
    let pki = generate_test_pki(dir.path()).unwrap();
    let mock = MockOquenadV020::default();

    let pisasu_uds = dir.path().join("pisasu-v020.sock");
    let pisasu_l = UnixListener::bind(&pisasu_uds).unwrap();
    let (p_tx, p_rx) = mpsc::channel::<Result<tokio::net::UnixStream, io::Error>>(16);
    tokio::spawn(async move {
        while let Ok((s, _)) = pisasu_l.accept().await {
            let _ = p_tx.send(Ok(s)).await;
        }
    });
    let m1 = mock.clone();
    let h_pisasu = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(PisasuServiceServer::new(m1.clone()))
            .add_service(StorageServiceServer::new(m1))
            .serve_with_incoming(ReceiverStream::new(p_rx))
            .await;
    });

    let oca_uds = dir.path().join("oca-v020.sock");
    let oca_l = UnixListener::bind(&oca_uds).unwrap();
    let (o_tx, o_rx) = mpsc::channel::<Result<tokio::net::UnixStream, io::Error>>(16);
    tokio::spawn(async move {
        while let Ok((s, _)) = oca_l.accept().await {
            let _ = o_tx.send(Ok(s)).await;
        }
    });
    let h_oca = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(CotisServiceServer::new(mock))
            .serve_with_incoming(ReceiverStream::new(o_rx))
            .await;
    });

    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-gw-v030",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: None,
                arond: None,
                ocad: Some(oca_uds),
                maiand: None,
                audit_log: None,
                power_request_path: dir.path().join("power.req"),
                reset_request_path: None,
                allow_host_reboot: false,
            },
        )
        .unwrap(),
    );
    let tcp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp_l, tls_cfg, gw_state).unwrap();
    let ep = format!("https://{}", h_gw.local_addr().unwrap());

    let mats =
        MtlsClientMaterials::from_pem_files(&pki.ca_path, &pki.cert_path, &pki.key_path).unwrap();
    let client_tls = build_mtls_client_config(&mats, "ibitus.internal").unwrap();
    let target = EndpointTarget::parse(&ep).unwrap();
    let timeouts = TransportTimeouts::default();
    let ch = quatiara::transport::connect_mtls_channel(&target, client_tls, None, timeouts)
        .await
        .unwrap();

    // v0.2.0 backend RPCs succeed through oquenad v0.3.0.
    assert!(
        PisasuServiceClient::new(ch.clone())
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .is_ok()
    );
    assert!(
        StorageServiceClient::new(ch.clone())
            .list_images(ListImagesRequest {})
            .await
            .is_ok()
    );
    assert!(
        CotisServiceClient::new(ch.clone())
            .list_cotes(ListCotesRequest {})
            .await
            .is_ok()
    );

    // All 7 new v0.3.0 backend RPCs forward Code::Unimplemented (never Code::Internal).
    assert_eq!(
        StorageServiceClient::new(ch.clone())
            .get_storage_disk_usage(GetStorageDiskUsageRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let mut cotis = CotisServiceClient::new(ch);
    assert_eq!(
        cotis
            .get_cotis_stats(GetCotisStatsRequest {
                cotis_id: "app-01".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        cotis
            .list_cotis_stats(ListCotisStatsRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let (tx_e, rx_e) = mpsc::channel::<ExecCotisInput>(1);
    let _ = tx_e
        .send(ExecCotisInput {
            frame: Some(quatiara::v0::exec_cotis_input::Frame::Open(
                quatiara::v0::ExecCotisOpen {
                    cotis_id: "app-01".to_owned(),
                    command: vec!["/app".to_owned()],
                    stdout: true,
                    timeout_seconds: 10,
                    ..Default::default()
                },
            )),
        })
        .await;
    drop(tx_e);
    assert_eq!(
        cotis
            .exec_cotis(ReceiverStream::new(rx_e))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let (tx_a, rx_a) = mpsc::channel::<AttachCotisInput>(1);
    let _ = tx_a
        .send(AttachCotisInput {
            frame: Some(quatiara::v0::attach_cotis_input::Frame::Open(
                quatiara::v0::AttachCotisOpen {
                    cotis_id: "app-01".to_owned(),
                    stdout: true,
                    ..Default::default()
                },
            )),
        })
        .await;
    drop(tx_a);
    assert_eq!(
        cotis
            .attach_cotis(ReceiverStream::new(rx_a))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        cotis
            .stream_cotis_logs(StreamCotisLogsRequest {
                cotis_id: "app-01".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let (tx_p, rx_p) = mpsc::channel::<PortForwardCotisInput>(1);
    let _ = tx_p
        .send(PortForwardCotisInput {
            frame: Some(quatiara::v0::port_forward_cotis_input::Frame::Open(
                quatiara::v0::PortForwardCotisOpen {
                    cotis_id: "app-01".to_owned(),
                    target_port: 8080,
                },
            )),
        })
        .await;
    drop(tx_p);
    assert_eq!(
        cotis
            .port_forward_cotis(ReceiverStream::new(rx_p))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );

    let _ = h_gw.shutdown().await;
    h_pisasu.abort();
    h_oca.abort();
}
