// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mTLS accept loop with Slowloris timeout/concurrency bounds and `tonic` gRPC wiring.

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
use crate::tls::{PeerIdentity, extract_spiffe_id};

/// Maximum duration permitted per client TLS 1.3 handshake before connection termination (Slowloris defense).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent in-flight TLS handshakes permitted per listener before load shedding.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 64;

/// Verified mutual-TLS stream exposing peer SPIFFE identity via `tonic::transport::server::Connected`.
pub struct MtlsStream<IO> {
    inner: TlsStream<IO>,
    peer: PeerIdentity,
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

    /// Signals graceful shutdown and awaits server exit.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        match self.join_handle.await {
            Ok(res) => res,
            Err(err) => {
                warn!("oquenad join error: {err}");
                Ok(())
            }
        }
    }
}

/// Starts `oquenad` over a bound `UnixListener` enforcing mandatory TLS 1.3 mTLS, bounded handshakes, and Cedar PEP.
pub fn serve_uds(
    listener: UnixListener,
    tls_config: Arc<rustls::ServerConfig>,
    state: Arc<NodeState>,
) -> OquenadHandle {
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let (tx, rx) = mpsc::channel::<Result<MtlsStream<tokio::net::UnixStream>, std::io::Error>>(128);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_stop_tx, mut accept_stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut accept_stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            if let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() {
                                spawn_tls_handshake(stream, acceptor.clone(), tx.clone(), permit);
                            } else {
                                warn!("UDS listener handshake limit reached; shedding connection");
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

/// Starts `oquenad` over a bound `TcpListener` enforcing mandatory TLS 1.3 mTLS, bounded handshakes, and Cedar PEP.
pub fn serve_tcp(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    state: Arc<NodeState>,
) -> std::io::Result<OquenadHandle> {
    let local_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let (tx, rx) = mpsc::channel::<Result<MtlsStream<tokio::net::TcpStream>, std::io::Error>>(128);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_stop_tx, mut accept_stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut accept_stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            if let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() {
                                spawn_tls_handshake(stream, acceptor.clone(), tx.clone(), permit);
                            } else {
                                warn!("TCP listener handshake limit reached; shedding connection");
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
    permit: OwnedSemaphorePermit,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let _permit = permit;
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

        let spiffe_res = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| "client presented no X.509 certificate".to_owned())
            .and_then(|leaf| extract_spiffe_id(leaf.as_ref()).map_err(|e| e.to_string()));

        match spiffe_res {
            Ok(spiffe_id) => {
                let peer = PeerIdentity::from_spiffe_id(spiffe_id);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    tx.send(Ok(MtlsStream {
                        inner: tls_stream,
                        peer,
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
    let node_svc = OquenadNodeService::new(state.clone());
    let pisasu_svc = OquenadPisasuService::new(state.clone());
    let storage_svc = OquenadStorageService::new(state.clone());
    let pisan_svc = OquenadPisanService::new(state.clone());
    let aron_svc = OquenadAronService::new(state.clone());
    let cotis_svc = OquenadCotisService::new(state.clone());
    let inspect_svc = OquenadInspectService::new(state);
    let incoming = ReceiverStream::new(rx);

    tokio::spawn(async move {
        Server::builder()
            .add_service(NodeServiceServer::new(node_svc))
            .add_service(PisasuServiceServer::new(pisasu_svc))
            .add_service(StorageServiceServer::new(storage_svc))
            .add_service(PisanServiceServer::new(pisan_svc))
            .add_service(AronServiceServer::new(aron_svc))
            .add_service(CotisServiceServer::new(cotis_svc))
            .add_service(InspectServiceServer::new(inspect_svc))
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
    })
}
