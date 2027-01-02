// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mTLS accept loop with Slowloris timeout/concurrency bounds, HTTP/2 limits, and `tonic` gRPC wiring.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quatiara::v0::aron_service_server::AronServiceServer;
use quatiara::v0::cotis_service_server::CotisServiceServer;
use quatiara::v0::inspect_service_server::InspectServiceServer;
use quatiara::v0::node_service_server::NodeServiceServer;
use quatiara::v0::pisan_service_server::PisanServiceServer;
use quatiara::v0::pisasu_service_server::PisasuServiceServer;
use quatiara::v0::storage_service_server::StorageServiceServer;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tracing::warn;

use crate::gateway::{
    OquenadAronService, OquenadCotisService, OquenadInspectService, OquenadPisanService,
    OquenadStorageService,
};
use crate::service::{NodeState, OquenadNodeService, OquenadPisasuService};
use crate::tls::{PeerIdentity, extract_spiffe_id_and_expiry};

/// Maximum duration permitted per client TLS 1.3 handshake before connection termination (Slowloris defense).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent in-flight TLS handshakes permitted per listener before load shedding.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 64;
/// Maximum concurrent active mTLS connections permitted per listener before load shedding.
pub const MAX_ACTIVE_CONNECTIONS: usize = 256;
/// Maximum concurrent in-flight gRPC requests allowed per HTTP/2 connection.
pub const MAX_CONCURRENT_REQUESTS_PER_CONN: usize = 64;
/// HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` cap per connection.
pub const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 64;
/// Per-request server handler timeout applied across all gRPC services.
pub const GRPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval between HTTP/2 keepalive PING frames.
pub const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Timeout waiting for an HTTP/2 keepalive PING acknowledgement before dropping the connection.
pub const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum decoded gRPC message size (4 MiB) enforced on server endpoints and backend clients.
pub const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Error returned by [`OquenadHandle::shutdown`] when the gRPC server task fails or panics.
#[derive(Debug, Error)]
pub enum ServerShutdownError {
    /// Underlying `tonic` transport error returned by the server loop.
    #[error("gRPC server transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// Server task panicked or was cancelled before clean completion.
    #[error("gRPC server task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Verified mutual-TLS stream exposing peer SPIFFE identity via `tonic::transport::server::Connected`.
pub struct MtlsStream<IO> {
    inner: TlsStream<IO>,
    peer: PeerIdentity,
    _conn_permit: OwnedSemaphorePermit,
}

impl<IO> AsyncRead for MtlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO> AsyncWrite for MtlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<IO> Connected for MtlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.peer.clone()
    }
}

/// Handle returned when launching `oquenad` in the background (`serve_uds` / `serve_tcp`).
#[derive(Debug)]
pub struct OquenadHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<Result<(), tonic::transport::Error>>,
    local_addr: Option<SocketAddr>,
}

impl OquenadHandle {
    /// Returns the bound TCP socket address when serving over TCP.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Signals graceful shutdown and awaits server exit, propagating transport and task join errors.
    pub async fn shutdown(mut self) -> Result<(), ServerShutdownError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        match self.join_handle.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(ServerShutdownError::Transport(err)),
            Err(err) => {
                warn!("oquenad join error: {err}");
                Err(ServerShutdownError::Join(err))
            }
        }
    }
}

/// Starts `oquenad` over a bound `UnixListener` enforcing mandatory TLS 1.3 mTLS, bounded
/// handshakes/connections, HTTP/2 DoS limits, and Cedar PEP.
pub fn serve_uds(
    listener: UnixListener,
    tls_config: Arc<rustls::ServerConfig>,
    state: Arc<NodeState>,
) -> OquenadHandle {
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let active_conn_sem = Arc::new(Semaphore::new(MAX_ACTIVE_CONNECTIONS));
    let (tx, rx) = mpsc::channel::<Result<MtlsStream<tokio::net::UnixStream>, std::io::Error>>(128);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_stop_tx, mut accept_stop_rx) = oneshot::channel::<()>();

    let ca_epoch = state.ca_epoch();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut accept_stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            match (
                                Arc::clone(&active_conn_sem).try_acquire_owned(),
                                Arc::clone(&handshake_sem).try_acquire_owned(),
                            ) {
                                (Ok(conn_permit), Ok(handshake_permit)) => {
                                    spawn_tls_handshake(
                                        stream,
                                        acceptor.clone(),
                                        tx.clone(),
                                        handshake_permit,
                                        conn_permit,
                                        Arc::clone(&ca_epoch),
                                    );
                                }
                                (Err(_), _) => {
                                    warn!("UDS listener active connection limit reached; shedding connection");
                                }
                                (_, Err(_)) => {
                                    warn!("UDS listener handshake limit reached; shedding connection");
                                }
                            }
                        }
                        Err(err) => {
                            warn!("transient UDS accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    let join_handle = spawn_tonic_server(rx, state, async move {
        let _ = shutdown_rx.await;
        let _ = accept_stop_tx.send(());
    });

    OquenadHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
        local_addr: None,
    }
}

/// Starts `oquenad` over a bound `TcpListener` enforcing mandatory TLS 1.3 mTLS, bounded
/// handshakes/connections, HTTP/2 DoS limits, and Cedar PEP.
pub fn serve_tcp(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    state: Arc<NodeState>,
) -> std::io::Result<OquenadHandle> {
    let local_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let active_conn_sem = Arc::new(Semaphore::new(MAX_ACTIVE_CONNECTIONS));
    let (tx, rx) = mpsc::channel::<Result<MtlsStream<tokio::net::TcpStream>, std::io::Error>>(128);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_stop_tx, mut accept_stop_rx) = oneshot::channel::<()>();

    let ca_epoch = state.ca_epoch();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut accept_stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let _ = stream.set_nodelay(true);
                            match (
                                Arc::clone(&active_conn_sem).try_acquire_owned(),
                                Arc::clone(&handshake_sem).try_acquire_owned(),
                            ) {
                                (Ok(conn_permit), Ok(handshake_permit)) => {
                                    spawn_tls_handshake(
                                        stream,
                                        acceptor.clone(),
                                        tx.clone(),
                                        handshake_permit,
                                        conn_permit,
                                        Arc::clone(&ca_epoch),
                                    );
                                }
                                (Err(_), _) => {
                                    warn!("TCP listener active connection limit reached; shedding connection");
                                }
                                (_, Err(_)) => {
                                    warn!("TCP listener handshake limit reached; shedding connection");
                                }
                            }
                        }
                        Err(err) => {
                            warn!("transient TCP accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    let join_handle = spawn_tonic_server(rx, state, async move {
        let _ = shutdown_rx.await;
        let _ = accept_stop_tx.send(());
    });

    Ok(OquenadHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
        local_addr: Some(local_addr),
    })
}

fn spawn_tls_handshake<IO>(
    stream: IO,
    acceptor: TlsAcceptor,
    tx: mpsc::Sender<Result<MtlsStream<IO>, std::io::Error>>,
    handshake_permit: OwnedSemaphorePermit,
    conn_permit: OwnedSemaphorePermit,
    ca_epoch: Arc<std::sync::atomic::AtomicU64>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let tls_stream =
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    warn!("rejected TLS handshake: {err}");
                    return;
                }
                Err(_) => {
                    warn!("dropped stalled TLS handshake after timeout");
                    return;
                }
            };
        drop(handshake_permit);

        if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            warn!("rejected TLS client without negotiated h2 ALPN");
            return;
        }

        let spiffe_res = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| "client presented no X.509 certificate".to_owned())
            .and_then(|leaf| {
                extract_spiffe_id_and_expiry(leaf.as_ref()).map_err(|e| e.to_string())
            });

        match spiffe_res {
            Ok((spiffe_id, not_after_secs)) => {
                let peer = PeerIdentity::from_mtls_handshake(spiffe_id, not_after_secs, ca_epoch);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    tx.send(Ok(MtlsStream {
                        inner: tls_stream,
                        peer,
                        _conn_permit: conn_permit,
                    })),
                )
                .await;
            }
            Err(err) => {
                warn!("rejected client certificate without valid SPIFFE SAN: {err}");
            }
        }
    });
}

fn spawn_tonic_server<IO, F>(
    rx: mpsc::Receiver<Result<MtlsStream<IO>, std::io::Error>>,
    state: Arc<NodeState>,
    shutdown: F,
) -> JoinHandle<Result<(), tonic::transport::Error>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let node_svc = OquenadNodeService::new(Arc::clone(&state));
    let pisasu_svc = OquenadPisasuService::new(Arc::clone(&state));
    let storage_svc = OquenadStorageService::new(Arc::clone(&state));
    let pisan_svc = OquenadPisanService::new(Arc::clone(&state));
    let aron_svc = OquenadAronService::new(Arc::clone(&state));
    let cotis_svc = OquenadCotisService::new(Arc::clone(&state));
    let inspect_svc = OquenadInspectService::new(state);
    let incoming = ReceiverStream::new(rx);

    tokio::spawn(async move {
        Server::builder()
            .concurrency_limit_per_connection(MAX_CONCURRENT_REQUESTS_PER_CONN)
            .load_shed(true)
            .max_concurrent_streams(Some(HTTP2_MAX_CONCURRENT_STREAMS))
            .http2_keepalive_interval(Some(HTTP2_KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(HTTP2_KEEPALIVE_TIMEOUT))
            .tcp_nodelay(true)
            .add_service(
                NodeServiceServer::new(node_svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                PisasuServiceServer::new(pisasu_svc)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                StorageServiceServer::new(storage_svc)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                PisanServiceServer::new(pisan_svc)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                AronServiceServer::new(aron_svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                CotisServiceServer::new(cotis_svc)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                InspectServiceServer::new(inspect_svc)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
    })
}
