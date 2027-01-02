// SPDX-License-Identifier: Apache-2.0
//! Cedar-gated streaming proxy helpers for `OquenadCotisService` (`ExecCotis`, `AttachCotis`,
//! `StreamCotisLogs`, and `PortForwardCotis`).

use std::pin::Pin;
use std::time::Duration;

use quatiara::policy::{Action, RequestContext};
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    AttachCotisInput, AttachCotisOutput, CotisLogEntry, ExecCotisInput, ExecCotisOutput,
    PortForwardCotisInput, PortForwardCotisOutput, StreamCotisLogsRequest, attach_cotis_input,
    exec_cotis_input, port_forward_cotis_input,
};
use quatiara::validation::{validate_port, validate_tail_lines, validate_workload_command};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Status, Streaming};

use crate::auth::authorize_request_with_context;
use crate::gateway::canonicalize_cotis_target;
use crate::server::MAX_GRPC_MESSAGE_BYTES;
use crate::service::NodeState;
use crate::tls::PeerIdentity;

/// Proxy return stream for `ExecCotis`.
pub type ExecCotisProxyStream =
    Pin<Box<dyn Stream<Item = Result<ExecCotisOutput, Status>> + Send + 'static>>;
/// Proxy return stream for `AttachCotis`.
pub type AttachCotisProxyStream =
    Pin<Box<dyn Stream<Item = Result<AttachCotisOutput, Status>> + Send + 'static>>;
/// Proxy return stream for `StreamCotisLogs`.
pub type CotisLogsProxyStream =
    Pin<Box<dyn Stream<Item = Result<CotisLogEntry, Status>> + Send + 'static>>;
/// Proxy return stream for `PortForwardCotis`.
pub type PortForwardCotisProxyStream =
    Pin<Box<dyn Stream<Item = Result<PortForwardCotisOutput, Status>> + Send + 'static>>;

const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

fn require_peer(ext: &tonic::Extensions) -> Result<&PeerIdentity, Status> {
    ext.get::<PeerIdentity>()
        .ok_or_else(|| Status::unauthenticated("missing verified SPIFFE mTLS peer identity"))
}

fn authz_cotis_exec(
    state: &NodeState,
    ext: &tonic::Extensions,
    cotis_id: &str,
) -> Result<PeerIdentity, Status> {
    let evaluator = state.active_evaluator();
    let target = canonicalize_cotis_target(cotis_id, &state.trust_domain);
    authorize_request_with_context(
        &evaluator,
        ext,
        Action::CotisExec,
        &target,
        RequestContext::none(),
        state.backends.audit_log.as_deref(),
    )
}

fn ocad_client(state: &NodeState) -> Result<CotisServiceClient<tonic::transport::Channel>, Status> {
    let ch = state.backend_pool.channel(&state.backends.ocad, "ocad")?;
    Ok(CotisServiceClient::new(ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES))
}

fn attested_header(
    peer: &PeerIdentity,
) -> Result<tonic::metadata::MetadataValue<tonic::metadata::Ascii>, Status> {
    tonic::metadata::MetadataValue::try_from(peer.spiffe_id.to_string())
        .map_err(|_| Status::internal("failed encoding attested caller identity"))
}

struct DropAbortStream<S> {
    inner: S,
    handle: tokio::task::AbortHandle,
}

impl<S: Stream + Unpin> Stream for DropAbortStream<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl<S> Drop for DropAbortStream<S> {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn forward_bidi_stream<T: Send + 'static>(
    first: T,
    mut inbound: Streaming<T>,
) -> (ReceiverStream<T>, tokio::task::AbortHandle) {
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        if tx.send(first).await.is_err() {
            return;
        }
        loop {
            tokio::select! {
                () = tx.closed() => break,
                msg = inbound.message() => {
                    match msg {
                        Ok(Some(item)) => {
                            if tx.send(item).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    });
    (ReceiverStream::new(rx), task.abort_handle())
}

/// Authorizes `Action::CotisExec` on the target workload and proxies `ExecCotis` to `ocad`.
pub async fn proxy_exec_cotis(
    state: &NodeState,
    request: Request<Streaming<ExecCotisInput>>,
) -> Result<ExecCotisProxyStream, Status> {
    let _ = require_peer(request.extensions())?;
    let (_meta, ext, mut in_stream) = request.into_parts();
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for ExecCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read ExecCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing ExecCotisOpen frame"))?;
    let open = match &first.frame {
        Some(exec_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first ExecCotisInput frame must be Open",
            ));
        }
    };
    let peer = authz_cotis_exec(state, &ext, &open.cotis_id)?;
    validate_workload_command(&open.command)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let (fwd_stream, fwd_abort) = forward_bidi_stream(first, in_stream);
    let mut fwd = Request::new(fwd_stream);
    fwd.metadata_mut()
        .insert("x-ibitus-attested-caller", attested_header(&peer)?);
    let upstream = match ocad_client(state)?.exec_cotis(fwd).await {
        Ok(resp) => resp.into_inner(),
        Err(err) => {
            fwd_abort.abort();
            return Err(err);
        }
    };
    Ok(Box::pin(DropAbortStream {
        inner: upstream,
        handle: fwd_abort,
    }))
}

/// Authorizes `Action::CotisExec` on the target workload and proxies `AttachCotis` to `ocad`.
pub async fn proxy_attach_cotis(
    state: &NodeState,
    request: Request<Streaming<AttachCotisInput>>,
) -> Result<AttachCotisProxyStream, Status> {
    let _ = require_peer(request.extensions())?;
    let (_meta, ext, mut in_stream) = request.into_parts();
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for AttachCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read AttachCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing AttachCotisOpen frame"))?;
    let open = match &first.frame {
        Some(attach_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first AttachCotisInput frame must be Open",
            ));
        }
    };
    let peer = authz_cotis_exec(state, &ext, &open.cotis_id)?;
    let (fwd_stream, fwd_abort) = forward_bidi_stream(first, in_stream);
    let mut fwd = Request::new(fwd_stream);
    fwd.metadata_mut()
        .insert("x-ibitus-attested-caller", attested_header(&peer)?);
    let upstream = match ocad_client(state)?.attach_cotis(fwd).await {
        Ok(resp) => resp.into_inner(),
        Err(err) => {
            fwd_abort.abort();
            return Err(err);
        }
    };
    Ok(Box::pin(DropAbortStream {
        inner: upstream,
        handle: fwd_abort,
    }))
}

/// Authorizes `Action::CotisExec` on the target workload and proxies `StreamCotisLogs` to `ocad`.
pub async fn proxy_stream_cotis_logs(
    state: &NodeState,
    request: Request<StreamCotisLogsRequest>,
) -> Result<CotisLogsProxyStream, Status> {
    let _ = authz_cotis_exec(state, request.extensions(), &request.get_ref().cotis_id)?;
    let req = request.into_inner();
    validate_tail_lines(req.tail_lines).map_err(|e| Status::invalid_argument(e.to_string()))?;
    let upstream = ocad_client(state)?
        .stream_cotis_logs(req)
        .await?
        .into_inner();
    Ok(Box::pin(upstream))
}

/// Authorizes `Action::CotisExec` on the target workload and proxies `PortForwardCotis` to `ocad`.
pub async fn proxy_port_forward_cotis(
    state: &NodeState,
    request: Request<Streaming<PortForwardCotisInput>>,
) -> Result<PortForwardCotisProxyStream, Status> {
    let _ = require_peer(request.extensions())?;
    let (_meta, ext, mut in_stream) = request.into_parts();
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, in_stream.message())
        .await
        .map_err(|_| Status::deadline_exceeded("timed out waiting for PortForwardCotisOpen"))?
        .map_err(|e| Status::invalid_argument(format!("read PortForwardCotisOpen: {e}")))?
        .ok_or_else(|| Status::invalid_argument("missing PortForwardCotisOpen frame"))?;
    let open = match &first.frame {
        Some(port_forward_cotis_input::Frame::Open(o)) => o,
        _ => {
            return Err(Status::invalid_argument(
                "first PortForwardCotisInput frame must be Open",
            ));
        }
    };
    let peer = authz_cotis_exec(state, &ext, &open.cotis_id)?;
    let _ = validate_port(open.target_port).map_err(|e| Status::invalid_argument(e.to_string()))?;
    let (fwd_stream, fwd_abort) = forward_bidi_stream(first, in_stream);
    let mut fwd = Request::new(fwd_stream);
    fwd.metadata_mut()
        .insert("x-ibitus-attested-caller", attested_header(&peer)?);
    let upstream = match ocad_client(state)?.port_forward_cotis(fwd).await {
        Ok(resp) => resp.into_inner(),
        Err(err) => {
            fwd_abort.abort();
            return Err(err);
        }
    };
    Ok(Box::pin(DropAbortStream {
        inner: upstream,
        handle: fwd_abort,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendEndpoints;
    use crate::service::{NodeState, TelemetryMode};
    use quatiara::spiffe::SpiffeId;
    use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
    use quatiara::v0::{
        AllocateCotisRequest, AllocateCotisResponse, AttachCotisOpen, AttachDebugCotisRequest,
        AttachDebugCotisResponse, CotisLogStream, DebugSessionInput, DebugSessionOutput,
        ExecCotisOpen, ExecCotisOutput, FreeCotisRequest, FreeCotisResponse, FreezeCotisRequest,
        FreezeCotisResponse, GetCotisRequest, GetCotisResponse, GetCotisStatsRequest,
        GetCotisStatsResponse, HotplugResourcesRequest, HotplugResourcesResponse, ListCotesRequest,
        ListCotesResponse, ListCotisStatsRequest, ListCotisStatsResponse, PortForwardCotisOpen,
        RestoreCotisRequest, RestoreCotisResponse, SnapshotCotisRequest, SnapshotCotisResponse,
        StartCotisRequest, StartCotisResponse, StopCotisRequest, StopCotisResponse,
        ThawCotisRequest, ThawCotisResponse, attach_cotis_output, exec_cotis_output,
        port_forward_cotis_output,
    };
    use std::sync::Arc;
    use tecus::{InMemorySagaStore, SagaRunner};
    use tokio::net::UnixListener;
    use tonic::Response;
    use tonic::transport::Server;

    struct StubOcad;

    #[tonic::async_trait]
    impl CotisService for StubOcad {
        type OpenDebugSessionStream = ReceiverStream<Result<DebugSessionOutput, Status>>;
        type ExecCotisStream = ReceiverStream<Result<ExecCotisOutput, Status>>;
        type AttachCotisStream = ReceiverStream<Result<AttachCotisOutput, Status>>;
        type StreamCotisLogsStream = ReceiverStream<Result<CotisLogEntry, Status>>;
        type PortForwardCotisStream = ReceiverStream<Result<PortForwardCotisOutput, Status>>;

        async fn allocate_cotis(
            &self,
            _: Request<AllocateCotisRequest>,
        ) -> Result<Response<AllocateCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn start_cotis(
            &self,
            _: Request<StartCotisRequest>,
        ) -> Result<Response<StartCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn stop_cotis(
            &self,
            _: Request<StopCotisRequest>,
        ) -> Result<Response<StopCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn freeze_cotis(
            &self,
            _: Request<FreezeCotisRequest>,
        ) -> Result<Response<FreezeCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn thaw_cotis(
            &self,
            _: Request<ThawCotisRequest>,
        ) -> Result<Response<ThawCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn free_cotis(
            &self,
            _: Request<FreeCotisRequest>,
        ) -> Result<Response<FreeCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn get_cotis(
            &self,
            _: Request<GetCotisRequest>,
        ) -> Result<Response<GetCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn list_cotes(
            &self,
            _: Request<ListCotesRequest>,
        ) -> Result<Response<ListCotesResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn snapshot_cotis(
            &self,
            _: Request<SnapshotCotisRequest>,
        ) -> Result<Response<SnapshotCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn restore_cotis(
            &self,
            _: Request<RestoreCotisRequest>,
        ) -> Result<Response<RestoreCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn hotplug_resources(
            &self,
            _: Request<HotplugResourcesRequest>,
        ) -> Result<Response<HotplugResourcesResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn attach_debug_cotis(
            &self,
            _: Request<AttachDebugCotisRequest>,
        ) -> Result<Response<AttachDebugCotisResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn open_debug_session(
            &self,
            _: Request<Streaming<DebugSessionInput>>,
        ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn exec_cotis(
            &self,
            req: Request<Streaming<ExecCotisInput>>,
        ) -> Result<Response<Self::ExecCotisStream>, Status> {
            let caller = req
                .metadata()
                .get("x-ibitus-attested-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let (tx, rx) = mpsc::channel(4);
            let _ = tx
                .send(Ok(ExecCotisOutput {
                    frame: Some(exec_cotis_output::Frame::AuditEventId(caller)),
                }))
                .await;
            Ok(Response::new(ReceiverStream::new(rx)))
        }
        async fn attach_cotis(
            &self,
            req: Request<Streaming<AttachCotisInput>>,
        ) -> Result<Response<Self::AttachCotisStream>, Status> {
            let caller = req
                .metadata()
                .get("x-ibitus-attested-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let (tx, rx) = mpsc::channel(4);
            let _ = tx
                .send(Ok(AttachCotisOutput {
                    frame: Some(attach_cotis_output::Frame::AuditEventId(caller)),
                }))
                .await;
            Ok(Response::new(ReceiverStream::new(rx)))
        }
        async fn stream_cotis_logs(
            &self,
            _: Request<StreamCotisLogsRequest>,
        ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
            let (tx, rx) = mpsc::channel(4);
            let _ = tx
                .send(Ok(CotisLogEntry {
                    timestamp_unix_ms: 1,
                    stream: CotisLogStream::Stdout as i32,
                    message: b"ok\n".to_vec(),
                    partial: false,
                }))
                .await;
            Ok(Response::new(ReceiverStream::new(rx)))
        }
        async fn port_forward_cotis(
            &self,
            req: Request<Streaming<PortForwardCotisInput>>,
        ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
            let caller = req
                .metadata()
                .get("x-ibitus-attested-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let (tx, rx) = mpsc::channel(4);
            let _ = tx
                .send(Ok(PortForwardCotisOutput {
                    frame: Some(port_forward_cotis_output::Frame::AuditEventId(caller)),
                }))
                .await;
            Ok(Response::new(ReceiverStream::new(rx)))
        }
        async fn get_cotis_stats(
            &self,
            _: Request<GetCotisStatsRequest>,
        ) -> Result<Response<GetCotisStatsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
        async fn list_cotis_stats(
            &self,
            _: Request<ListCotisStatsRequest>,
        ) -> Result<Response<ListCotisStatsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    fn peer_for(path: &str) -> PeerIdentity {
        PeerIdentity::from_spiffe_id(
            SpiffeId::parse(&format!("spiffe://ibitus.internal{path}")).unwrap(),
        )
    }

    #[tokio::test]
    async fn gateway_streaming_enforces_cedar_validation_and_proxies_attested_caller() {
        use quatiara::v0::cotis_service_client::CotisServiceClient;
        use quatiara::v0::cotis_service_server::CotisServiceServer as OqServer;
        use tokio_stream::StreamExt as _;

        let dir = tempfile::tempdir().unwrap();
        let ocad_uds = dir.path().join("ocad.sock");
        let ocad_listener = UnixListener::bind(&ocad_uds).unwrap();
        let (stop1, rx1) = tokio::sync::oneshot::channel::<()>();
        let j1 = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(CotisServiceServer::new(StubOcad))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(ocad_listener),
                    async {
                        let _ = rx1.await;
                    },
                )
                .await;
        });

        let state = Arc::new(
            NodeState::with_backends(
                "gw-test",
                "ibitus.internal",
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
                TelemetryMode::Live,
                BackendEndpoints {
                    ocad: Some(ocad_uds),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let gw_svc = crate::gateway::OquenadCotisService::new(Arc::clone(&state));
        let gw_uds = dir.path().join("gw.sock");
        let gw_listener = UnixListener::bind(&gw_uds).unwrap();
        let (stop2, rx2) = tokio::sync::oneshot::channel::<()>();
        let j2 = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(OqServer::new(gw_svc))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(gw_listener),
                    async {
                        let _ = rx2.await;
                    },
                )
                .await;
        });

        // Direct unit check on proxy_stream_cotis_logs (missing peer, auditor, system cotis, bad tail, ok).
        assert_eq!(
            proxy_stream_cotis_logs(&state, Request::new(StreamCotisLogsRequest::default()))
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::Unauthenticated
        );
        let mut r_aud = Request::new(StreamCotisLogsRequest {
            cotis_id: "app-1".to_owned(),
            ..Default::default()
        });
        r_aud.extensions_mut().insert(peer_for("/role/auditor/b"));
        assert_eq!(
            proxy_stream_cotis_logs(&state, r_aud)
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::PermissionDenied
        );
        let mut r_sys = Request::new(StreamCotisLogsRequest {
            cotis_id: "oquenad".to_owned(),
            ..Default::default()
        });
        r_sys.extensions_mut().insert(peer_for("/role/operator/a"));
        assert_eq!(
            proxy_stream_cotis_logs(&state, r_sys)
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::PermissionDenied
        );
        let mut r_tail = Request::new(StreamCotisLogsRequest {
            cotis_id: "app-1".to_owned(),
            tail_lines: 99_999,
            ..Default::default()
        });
        r_tail.extensions_mut().insert(peer_for("/role/operator/a"));
        assert_eq!(
            proxy_stream_cotis_logs(&state, r_tail)
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::InvalidArgument
        );
        let mut r_ok = Request::new(StreamCotisLogsRequest {
            cotis_id: "app-1".to_owned(),
            tail_lines: 5,
            ..Default::default()
        });
        r_ok.extensions_mut().insert(peer_for("/role/operator/a"));
        let mut s = proxy_stream_cotis_logs(&state, r_ok).await.ok().unwrap();
        assert_eq!(s.next().await.unwrap().unwrap().message, b"ok\n");

        // Exercise bidi handlers through real tonic Streaming via local UDS client (Unauthenticated path + proxy_exec/attach/portforward directly).
        let gw_uds_c = gw_uds.clone();
        let ch = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
                let p = gw_uds_c.clone();
                async move {
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                        tokio::net::UnixStream::connect(p).await?,
                    ))
                }
            }))
            .await
            .unwrap();
        let mut cli = CotisServiceClient::new(ch);
        let (tx, rx) = mpsc::channel(2);
        let _ = tx.send(ExecCotisInput::default()).await;
        assert_eq!(
            cli.exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let (tx, rx) = mpsc::channel(2);
        let _ = tx.send(AttachCotisInput::default()).await;
        assert_eq!(
            cli.attach_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let (tx, rx) = mpsc::channel(2);
        let _ = tx.send(PortForwardCotisInput::default()).await;
        assert_eq!(
            cli.port_forward_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        // Authorized peer layer wrapping StubOcad to exercise happy + validation paths of bidi proxies.
        #[derive(Clone)]
        struct InjectOp(Arc<NodeState>);
        #[tonic::async_trait]
        impl CotisService for InjectOp {
            type OpenDebugSessionStream = ReceiverStream<Result<DebugSessionOutput, Status>>;
            type ExecCotisStream = ExecCotisProxyStream;
            type AttachCotisStream = AttachCotisProxyStream;
            type StreamCotisLogsStream = CotisLogsProxyStream;
            type PortForwardCotisStream = PortForwardCotisProxyStream;
            async fn allocate_cotis(
                &self,
                _: Request<AllocateCotisRequest>,
            ) -> Result<Response<AllocateCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn start_cotis(
                &self,
                _: Request<StartCotisRequest>,
            ) -> Result<Response<StartCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn stop_cotis(
                &self,
                _: Request<StopCotisRequest>,
            ) -> Result<Response<StopCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn freeze_cotis(
                &self,
                _: Request<FreezeCotisRequest>,
            ) -> Result<Response<FreezeCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn thaw_cotis(
                &self,
                _: Request<ThawCotisRequest>,
            ) -> Result<Response<ThawCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn free_cotis(
                &self,
                _: Request<FreeCotisRequest>,
            ) -> Result<Response<FreeCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn get_cotis(
                &self,
                _: Request<GetCotisRequest>,
            ) -> Result<Response<GetCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn list_cotes(
                &self,
                _: Request<ListCotesRequest>,
            ) -> Result<Response<ListCotesResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn snapshot_cotis(
                &self,
                _: Request<SnapshotCotisRequest>,
            ) -> Result<Response<SnapshotCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn restore_cotis(
                &self,
                _: Request<RestoreCotisRequest>,
            ) -> Result<Response<RestoreCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn hotplug_resources(
                &self,
                _: Request<HotplugResourcesRequest>,
            ) -> Result<Response<HotplugResourcesResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn attach_debug_cotis(
                &self,
                _: Request<AttachDebugCotisRequest>,
            ) -> Result<Response<AttachDebugCotisResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn open_debug_session(
                &self,
                _: Request<Streaming<DebugSessionInput>>,
            ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn exec_cotis(
                &self,
                mut req: Request<Streaming<ExecCotisInput>>,
            ) -> Result<Response<Self::ExecCotisStream>, Status> {
                req.extensions_mut().insert(peer_for("/role/operator/a"));
                Ok(Response::new(proxy_exec_cotis(&self.0, req).await?))
            }
            async fn attach_cotis(
                &self,
                mut req: Request<Streaming<AttachCotisInput>>,
            ) -> Result<Response<Self::AttachCotisStream>, Status> {
                req.extensions_mut().insert(peer_for("/role/operator/a"));
                Ok(Response::new(proxy_attach_cotis(&self.0, req).await?))
            }
            async fn stream_cotis_logs(
                &self,
                mut req: Request<StreamCotisLogsRequest>,
            ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
                req.extensions_mut().insert(peer_for("/role/operator/a"));
                Ok(Response::new(proxy_stream_cotis_logs(&self.0, req).await?))
            }
            async fn port_forward_cotis(
                &self,
                mut req: Request<Streaming<PortForwardCotisInput>>,
            ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
                req.extensions_mut().insert(peer_for("/role/operator/a"));
                Ok(Response::new(proxy_port_forward_cotis(&self.0, req).await?))
            }
            async fn get_cotis_stats(
                &self,
                _: Request<GetCotisStatsRequest>,
            ) -> Result<Response<GetCotisStatsResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
            async fn list_cotis_stats(
                &self,
                _: Request<ListCotisStatsRequest>,
            ) -> Result<Response<ListCotisStatsResponse>, Status> {
                Err(Status::unimplemented("unused"))
            }
        }

        let op_uds = dir.path().join("op.sock");
        let op_listener = UnixListener::bind(&op_uds).unwrap();
        let (stop3, rx3) = tokio::sync::oneshot::channel::<()>();
        let j3 = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(OqServer::new(InjectOp(state)))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(op_listener),
                    async {
                        let _ = rx3.await;
                    },
                )
                .await;
        });
        let op_uds_c = op_uds.clone();
        let op_ch = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
                let p = op_uds_c.clone();
                async move {
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                        tokio::net::UnixStream::connect(p).await?,
                    ))
                }
            }))
            .await
            .unwrap();
        let mut op_cli = CotisServiceClient::new(op_ch);

        // ExecCotis happy + invalid command + non-Open.
        let (tx, rx) = mpsc::channel(4);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "app-1".to_owned(),
                command: vec!["/usr/libexec/ibitus/worker".to_owned()],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut out = op_cli
            .exec_cotis(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            out.message().await.unwrap().unwrap().frame,
            Some(exec_cotis_output::Frame::AuditEventId(id)) if id == "spiffe://ibitus.internal/role/operator/a"
        ));
        let (tx, rx) = mpsc::channel(2);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                cotis_id: "app-1".to_owned(),
                command: vec!["/bin/sh".to_owned()],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        assert_eq!(
            op_cli
                .exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(2);
        tx.send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            op_cli
                .exec_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // AttachCotis happy + non-Open.
        let (tx, rx) = mpsc::channel(4);
        tx.send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Open(AttachCotisOpen {
                cotis_id: "app-1".to_owned(),
                stdout: true,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
        let mut out = op_cli
            .attach_cotis(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            out.message().await.unwrap().unwrap().frame,
            Some(attach_cotis_output::Frame::AuditEventId(id)) if id == "spiffe://ibitus.internal/role/operator/a"
        ));
        let (tx, rx) = mpsc::channel(2);
        tx.send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            op_cli
                .attach_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // PortForwardCotis happy + bad port + non-Open.
        let (tx, rx) = mpsc::channel(4);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "app-1".to_owned(),
                    target_port: 8080,
                },
            )),
        })
        .await
        .unwrap();
        let mut out = op_cli
            .port_forward_cotis(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            out.message().await.unwrap().unwrap().frame,
            Some(port_forward_cotis_output::Frame::AuditEventId(id)) if id == "spiffe://ibitus.internal/role/operator/a"
        ));
        let (tx, rx) = mpsc::channel(2);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: "app-1".to_owned(),
                    target_port: 0,
                },
            )),
        })
        .await
        .unwrap();
        assert_eq!(
            op_cli
                .port_forward_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let (tx, rx) = mpsc::channel(2);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Close(true)),
        })
        .await
        .unwrap();
        assert_eq!(
            op_cli
                .port_forward_cotis(ReceiverStream::new(rx))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        drop(s);
        drop(out);
        drop(tx);
        drop(op_cli);
        drop(cli);
        let _ = stop3.send(());
        let _ = stop2.send(());
        let _ = stop1.send(());
        let _ = tokio::time::timeout(Duration::from_secs(5), j3).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), j2).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), j1).await;
    }
}
