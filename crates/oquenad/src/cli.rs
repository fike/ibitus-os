// SPDX-License-Identifier: Apache-2.0
//! CLI configuration parsing and startup orchestration for `oquenad`.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::{TcpListener, UnixListener};

use crate::backend::BackendEndpoints;
use crate::server::{serve_tcp, serve_uds};
use crate::service::{NodeState, TelemetryMode};
use crate::tls::build_mtls_server_config;

/// Command-line flags for the `oquenad` API gateway System Cotis.
#[derive(Debug, Parser)]
#[command(name = "oquenad", about = "IbitusOS mTLS gRPC API gateway")]
pub struct OquenadArgs {
    /// Unix Domain Socket path for local System/Workload Cotis access.
    #[arg(long)]
    pub uds: Option<PathBuf>,

    /// Optional TCP bind address for remote mTLS administration (e.g. `127.0.0.1:7443`).
    #[arg(long)]
    pub listen: Option<SocketAddr>,

    /// PEM-encoded SPIFFE trust bundle CA certificate(s).
    #[arg(long)]
    pub ca_cert: PathBuf,

    /// PEM-encoded server X.509-SVID certificate chain.
    #[arg(long)]
    pub server_cert: PathBuf,

    /// PEM-encoded server X.509-SVID private key.
    #[arg(long)]
    pub server_key: PathBuf,

    /// Node SPIFFE trust domain.
    #[arg(long, default_value = "ibitus.internal")]
    pub trust_domain: String,

    /// Sovereign node identifier.
    #[arg(long, default_value = "ibitus-node-01")]
    pub node_id: String,

    /// Path to persistent `tecus` JSONL WAL file.
    #[arg(long, default_value = "/var/lib/ibitus/tecus/oquenad.jsonl")]
    pub wal_path: PathBuf,

    /// Optional `pisasud` UDS backend socket.
    #[arg(long)]
    pub pisasud_uds: Option<PathBuf>,

    /// Optional `pisand` UDS backend socket.
    #[arg(long)]
    pub pisand_uds: Option<PathBuf>,

    /// Optional `arond` UDS backend socket.
    #[arg(long)]
    pub arond_uds: Option<PathBuf>,

    /// Optional `ocad` UDS backend socket.
    #[arg(long)]
    pub ocad_uds: Option<PathBuf>,

    /// Optional `maiand` UDS backend socket.
    #[arg(long)]
    pub maiand_uds: Option<PathBuf>,

    /// Optional JSONL audit log path recording Cedar denials for `maiand`.
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Path monitored by `ipisd` (PID 1) for controlled host reboot/poweroff transitions.
    #[arg(long, default_value = "/run/ibitus/power.request")]
    pub power_request_path: PathBuf,

    /// Enable triggering host reboot/shutdown via `power_request_path`.
    #[arg(long, default_value_t = false)]
    pub allow_host_reboot: bool,
}

/// Validates and starts `oquenad` listeners until Ctrl-C shutdown.
pub async fn run_cli(args: OquenadArgs) -> Result<(), String> {
    if args.uds.is_none() && args.listen.is_none() {
        return Err("at least one of --uds or --listen must be provided".to_owned());
    }

    let ca_pem = fs::read(&args.ca_cert).map_err(|e| format!("read ca_cert: {e}"))?;
    let cert_pem = fs::read(&args.server_cert).map_err(|e| format!("read server_cert: {e}"))?;
    let key_pem = fs::read(&args.server_key).map_err(|e| format!("read server_key: {e}"))?;

    let (tls_config, _) =
        build_mtls_server_config(&ca_pem, &cert_pem, &key_pem).map_err(|e| e.to_string())?;
    let store = Arc::new(JsonlSagaStore::open(&args.wal_path).map_err(|e| e.to_string())?);
    let runner = SagaRunner::new(store);
    let backends = BackendEndpoints {
        pisasud: args.pisasud_uds,
        pisand: args.pisand_uds,
        arond: args.arond_uds,
        ocad: args.ocad_uds,
        maiand: args.maiand_uds,
        audit_log: args.audit_log,
        power_request_path: args.power_request_path,
        allow_host_reboot: args.allow_host_reboot,
    };
    let state = Arc::new(
        NodeState::with_backends(
            &args.node_id,
            &args.trust_domain,
            runner,
            TelemetryMode::Live,
            backends,
        )
        .map_err(|e| e.to_string())?,
    );

    let mut handles = Vec::new();
    if let Some(uds_path) = &args.uds {
        if uds_path.exists() {
            let _ = fs::remove_file(uds_path);
        }
        if let Some(parent) = uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let listener = UnixListener::bind(uds_path).map_err(|e| e.to_string())?;
        handles.push(serve_uds(listener, tls_config.clone(), state.clone()));
    }

    if let Some(addr) = args.listen {
        let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
        handles.push(serve_tcp(listener, tls_config, state).map_err(|e| e.to_string())?);
    }

    println!(
        "oquenad: ready (node_id={}, trust_domain={})",
        args.node_id, args.trust_domain
    );

    let _ = tokio::signal::ctrl_c().await;
    for handle in handles {
        handle.shutdown().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_missing_listener_flags() {
        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
        ])
        .unwrap();
        let err = run_cli(args).await.unwrap_err();
        assert!(err.contains("at least one of --uds or --listen"));
    }
}
