// SPDX-License-Identifier: Apache-2.0
//! `poc1-gate.toml` PQ-mTLS RPC, forced `oquenad` restart, and TLS rotation soak harness.

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ibctl::{
    EndpointTarget, IbitusClient, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
};
use oquenad::{NodeState, build_mtls_server_config_reloadable, serve_tcp};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustix::process::{Pid, Signal, kill_process};
use serde::{Deserialize, Serialize};
use tecus::{JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type AnyError = Box<dyn Error + Send + Sync>;

const TRUST_DOMAIN: &str = "ibitus.internal";
const NODE_ID: &str = "ibitus-soak-node";

#[derive(Debug, Deserialize)]
struct GateFile {
    gates: Poc1Gates,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Poc1Gates {
    boot_max_seconds: u64,
    ipisd_max_rss_mib: u64,
    rpc_soak_calls: usize,
    oquenad_forced_restarts: usize,
    tls_rotation_interval_seconds: u64,
    tls_rotation_soak_hours: u64,
    ab_rollback_boot_failures: u64,
    allow_fd_or_heap_growth: bool,
}

#[derive(Debug, Clone, Serialize)]
struct LatencyStats {
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    p99_9_us: u64,
    max_us: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ProcMetrics {
    fd_count: usize,
    vm_rss_kib: u64,
}

#[derive(Debug, Clone, Serialize)]
struct RpcSoakReport {
    total_calls: usize,
    errors: usize,
    elapsed_ms: u64,
    rpc_per_sec: f64,
    latency: LatencyStats,
    proc_before: ProcMetrics,
    proc_after: ProcMetrics,
}

#[derive(Debug, Clone, Serialize)]
struct RestartSoakReport {
    total_restarts: usize,
    failures: usize,
    elapsed_ms: u64,
    proc_warmup: ProcMetrics,
    proc_last: ProcMetrics,
}

#[derive(Debug, Clone, Serialize)]
struct TlsRotationSoakReport {
    mode: String,
    rotations_completed: usize,
    handshake_probes: u64,
    handshake_errors: u64,
    rpc_errors: u64,
    elapsed_ms: u64,
    proc_before: ProcMetrics,
    proc_after: ProcMetrics,
}

#[derive(Debug, Clone, Serialize)]
struct SoakReport {
    profile: String,
    gates: Poc1Gates,
    rpc_soak: RpcSoakReport,
    forced_restarts: RestartSoakReport,
    tls_rotation: TlsRotationSoakReport,
}

struct EphemeralCa {
    ca_pem: String,
    ca_params: CertificateParams,
    ca_key: KeyPair,
    client_cert_pem: String,
    client_key_pem: String,
    ca_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
}

fn parse_poc1_gate_toml(content: &str) -> Result<Poc1Gates, AnyError> {
    let parsed: GateFile = toml::from_str(content)?;
    Ok(parsed.gates)
}

fn write_atomic_file(path: &Path, contents: &[u8], mode: u32) -> Result<(), AnyError> {
    let parent = path.parent().ok_or("missing parent directory")?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid target filename")?;
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    fs::write(&tmp, contents)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn generate_server_leaf(issuer: &Issuer<'_, &KeyPair>) -> Result<(String, String), AnyError> {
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
    let srv_cert = srv_params.signed_by(&srv_key, issuer)?;
    Ok((srv_cert.pem(), srv_key.serialize_pem()))
}

fn setup_pki(dir: &Path) -> Result<EphemeralCa, AnyError> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ibitus-soak-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let (srv_pem, srv_key_pem) = generate_server_leaf(&issuer)?;

    let cli_key = KeyPair::generate()?;
    let mut cli_params = CertificateParams::new(Vec::<String>::new())?;
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/soak".try_into()?,
    ));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;

    let ca_path = dir.join("ca.pem");
    let server_cert_path = dir.join("server.pem");
    let server_key_path = dir.join("server.key");
    write_atomic_file(&ca_path, ca_cert.pem().as_bytes(), 0o644)?;
    write_atomic_file(&server_cert_path, srv_pem.as_bytes(), 0o644)?;
    write_atomic_file(&server_key_path, srv_key_pem.as_bytes(), 0o600)?;

    Ok(EphemeralCa {
        ca_pem: ca_cert.pem(),
        ca_params,
        ca_key,
        client_cert_pem: cli_cert.pem(),
        client_key_pem: cli_key.serialize_pem(),
        ca_path,
        server_cert_path,
        server_key_path,
    })
}

fn rotate_server_cert_on_disk(pki: &EphemeralCa) -> Result<(String, String), AnyError> {
    let issuer = Issuer::from_params(&pki.ca_params, &pki.ca_key);
    let (srv_pem, srv_key_pem) = generate_server_leaf(&issuer)?;
    write_atomic_file(&pki.server_cert_path, srv_pem.as_bytes(), 0o644)?;
    write_atomic_file(&pki.server_key_path, srv_key_pem.as_bytes(), 0o600)?;
    Ok((srv_pem, srv_key_pem))
}

fn sample_proc_metrics(pid: u32) -> Result<ProcMetrics, AnyError> {
    let fd_count = fs::read_dir(format!("/proc/{pid}/fd"))?.count();
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let mut vm_rss_kib = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest
                .split_whitespace()
                .next()
                .ok_or("missing VmRSS value")?;
            vm_rss_kib = num.parse::<u64>()?;
            break;
        }
    }
    Ok(ProcMetrics {
        fd_count,
        vm_rss_kib,
    })
}

fn percentile_sorted(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let max_idx = sorted.len().saturating_sub(1);
    let idx = max_idx.saturating_mul(num) / den;
    sorted.get(idx).copied().unwrap_or(0)
}

fn compute_latency_stats(samples: &mut [u64]) -> LatencyStats {
    samples.sort_unstable();
    LatencyStats {
        p50_us: percentile_sorted(samples, 50, 100),
        p95_us: percentile_sorted(samples, 95, 100),
        p99_us: percentile_sorted(samples, 99, 100),
        p99_9_us: percentile_sorted(samples, 999, 1000),
        max_us: samples.last().copied().unwrap_or(0),
    }
}

fn reserve_loopback_port() -> Result<SocketAddr, AnyError> {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = std_listener.local_addr()?;
    drop(std_listener);
    Ok(addr)
}

fn build_client_tls(pki: &EphemeralCa) -> Result<Arc<rustls::ClientConfig>, AnyError> {
    let materials = MtlsClientMaterials::new(
        pki.ca_pem.as_bytes().to_vec(),
        pki.client_cert_pem.as_bytes().to_vec(),
        pki.client_key_pem.as_bytes().to_vec(),
    );
    Ok(build_mtls_client_config(&materials, TRUST_DOMAIN)?)
}

fn spawn_oquenad_process(
    bin: &Path,
    listen: SocketAddr,
    uds_path: &Path,
    state_dir: &Path,
    wal_path: &Path,
    pki: &EphemeralCa,
) -> Result<Child, AnyError> {
    let child = Command::new(bin)
        .args([
            "--listen",
            &listen.to_string(),
            "--uds",
            uds_path.to_str().ok_or("non-UTF8 uds path")?,
            "--socket-mode",
            "0600",
            "--ca-cert",
            pki.ca_path.to_str().ok_or("non-UTF8 ca path")?,
            "--server-cert",
            pki.server_cert_path.to_str().ok_or("non-UTF8 cert path")?,
            "--server-key",
            pki.server_key_path.to_str().ok_or("non-UTF8 key path")?,
            "--state-dir",
            state_dir.to_str().ok_or("non-UTF8 state dir")?,
            "--wal-path",
            wal_path.to_str().ok_or("non-UTF8 wal path")?,
            "--node-id",
            NODE_ID,
            "--trust-domain",
            TRUST_DOMAIN,
            "--require-pq",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(child)
}

async fn wait_for_oquenad_ready(
    target: &EndpointTarget,
    client_tls: Arc<rustls::ClientConfig>,
    child: &mut Child,
) -> Result<(), AnyError> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!("oquenad exited early with status {status}").into());
        }
        let attempt = IbitusClient::connect(
            target,
            Arc::clone(&client_tls),
            Some("localhost"),
            TransportTimeouts::default(),
        )
        .await;
        if let Ok(client) = attempt
            && let Ok(info) = client.node_info().await
        {
            if info.node_id != NODE_ID {
                return Err(format!("unexpected node_id '{}'", info.node_id).into());
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for oquenad PQ-mTLS readiness".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

async fn run_rpc_soak(
    target: &EndpointTarget,
    client_tls: Arc<rustls::ClientConfig>,
    pid: u32,
    total_calls: usize,
    concurrency: usize,
    warmup_ms: u64,
    allow_growth: bool,
) -> Result<RpcSoakReport, AnyError> {
    let warmup_client = IbitusClient::connect(
        target,
        Arc::clone(&client_tls),
        Some("localhost"),
        TransportTimeouts::default(),
    )
    .await?;
    let warmup_end = Instant::now() + Duration::from_millis(warmup_ms);
    while Instant::now() < warmup_end {
        let info = warmup_client.node_info().await?;
        if info.node_id != NODE_ID {
            return Err("warmup node_id mismatch".into());
        }
    }
    let proc_before = sample_proc_metrics(pid)?;
    drop(warmup_client);

    let next_idx = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(total_calls)));
    let total_u64 = u64::try_from(total_calls)?;

    let start = Instant::now();
    let mut workers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let client = IbitusClient::connect(
            target,
            Arc::clone(&client_tls),
            Some("localhost"),
            TransportTimeouts::default(),
        )
        .await?;
        let next_idx = Arc::clone(&next_idx);
        let errors = Arc::clone(&errors);
        let latencies = Arc::clone(&latencies);
        workers.push(tokio::spawn(async move {
            let mut local = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total_u64 {
                    break;
                }
                let t0 = Instant::now();
                match client.node_info().await {
                    Ok(info) if info.node_id == NODE_ID => {
                        let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                        local.push(us);
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            latencies.lock().await.extend_from_slice(&local);
        }));
    }
    for w in workers {
        w.await?;
    }
    let elapsed = start.elapsed();
    let drain_deadline = Instant::now() + Duration::from_millis(500);
    let mut proc_after = sample_proc_metrics(pid)?;
    while proc_after.fd_count > proc_before.fd_count.saturating_add(2)
        && Instant::now() < drain_deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
        proc_after = sample_proc_metrics(pid)?;
    }
    let mut all_samples = std::mem::take(&mut *latencies.lock().await);
    let latency = compute_latency_stats(&mut all_samples);
    let err_count = usize::try_from(errors.load(Ordering::Relaxed))?;
    let elapsed_secs = elapsed.as_secs_f64().max(1e-6);
    let rpc_per_sec = u32::try_from(total_calls).map(f64::from).unwrap_or(0.0) / elapsed_secs;

    if err_count != 0 {
        return Err(format!("rpc soak encountered {err_count} errors").into());
    }
    if !allow_growth {
        if proc_after.fd_count > proc_before.fd_count.saturating_add(2) {
            return Err(format!(
                "rpc soak FD growth detected: before={}, after={}",
                proc_before.fd_count, proc_after.fd_count
            )
            .into());
        }
        if proc_after.vm_rss_kib > proc_before.vm_rss_kib.saturating_add(16_384) {
            return Err(format!(
                "rpc soak RSS growth detected: before={} KiB, after={} KiB",
                proc_before.vm_rss_kib, proc_after.vm_rss_kib
            )
            .into());
        }
    }

    Ok(RpcSoakReport {
        total_calls,
        errors: err_count,
        elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        rpc_per_sec,
        latency,
        proc_before,
        proc_after,
    })
}

async fn run_forced_restarts_soak(
    bin: &Path,
    dir: &Path,
    pki: &EphemeralCa,
    client_tls: Arc<rustls::ClientConfig>,
    total_restarts: usize,
    allow_growth: bool,
) -> Result<RestartSoakReport, AnyError> {
    let state_dir = dir.join("restart-state");
    let wal_path = state_dir.join("tecus/oquenad.jsonl");
    let uds_path = dir.join("restart-oquenad.sock");
    fs::create_dir_all(state_dir.join("tecus"))?;
    let listen = reserve_loopback_port()?;
    let target = EndpointTarget::parse(&format!("https://{listen}"))?;

    let start = Instant::now();
    let mut proc_warmup = ProcMetrics {
        fd_count: 0,
        vm_rss_kib: 0,
    };
    let mut proc_last = proc_warmup.clone();
    let failures = 0usize;
    let warmup_idx = total_restarts.min(5).saturating_sub(1);

    for i in 0..total_restarts {
        let _ = fs::remove_file(&uds_path);
        let child = spawn_oquenad_process(bin, listen, &uds_path, &state_dir, &wal_path, pki)?;
        let mut guard = ChildGuard(Some(child));
        let Some(child_ref) = guard.0.as_mut() else {
            return Err("missing child handle".into());
        };
        wait_for_oquenad_ready(&target, Arc::clone(&client_tls), child_ref)
            .await
            .map_err(|err| format!("forced restart {i} failed: {err}"))?;
        if i == warmup_idx || i == total_restarts.saturating_sub(1) {
            let metrics = sample_proc_metrics(child_ref.id())?;
            if i == warmup_idx {
                proc_warmup = metrics.clone();
            }
            proc_last = metrics;
        }
        guard.kill_and_wait();
    }

    if !allow_growth && total_restarts > warmup_idx.saturating_add(1) {
        if proc_last.fd_count > proc_warmup.fd_count.saturating_add(2) {
            return Err(format!(
                "restart soak FD growth: warmup={}, last={}",
                proc_warmup.fd_count, proc_last.fd_count
            )
            .into());
        }
        if proc_last.vm_rss_kib > proc_warmup.vm_rss_kib.saturating_add(8_192) {
            return Err(format!(
                "restart soak RSS growth: warmup={} KiB, last={} KiB",
                proc_warmup.vm_rss_kib, proc_last.vm_rss_kib
            )
            .into());
        }
    }

    Ok(RestartSoakReport {
        total_restarts,
        failures,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        proc_warmup,
        proc_last,
    })
}

struct TlsRotationParams<'a> {
    target_rotations: usize,
    interval: Duration,
    use_sighup: bool,
    mode: &'a str,
    allow_growth: bool,
}

async fn run_tls_rotation_soak(
    bin: &Path,
    dir: &Path,
    pki: &EphemeralCa,
    client_tls: Arc<rustls::ClientConfig>,
    params: TlsRotationParams<'_>,
) -> Result<TlsRotationSoakReport, AnyError> {
    let state_dir = dir.join("tls-rot-state");
    let wal_path = state_dir.join("tecus/oquenad.jsonl");
    let uds_path = dir.join("tls-rot-oquenad.sock");
    fs::create_dir_all(state_dir.join("tecus"))?;
    let listen = reserve_loopback_port()?;
    let target = EndpointTarget::parse(&format!("https://{listen}"))?;

    let mut guard = ChildGuard(Some(spawn_oquenad_process(
        bin, listen, &uds_path, &state_dir, &wal_path, pki,
    )?));
    let Some(child_ref) = guard.0.as_mut() else {
        return Err("missing child handle".into());
    };
    wait_for_oquenad_ready(&target, Arc::clone(&client_tls), child_ref).await?;
    let pid = child_ref.id();
    let proc_before = sample_proc_metrics(pid)?;

    let stop = Arc::new(AtomicBool::new(false));
    let probes = Arc::new(AtomicU64::new(0));
    let hs_errors = Arc::new(AtomicU64::new(0));
    let rpc_errors = Arc::new(AtomicU64::new(0));

    let stop_bg = Arc::clone(&stop);
    let probes_bg = Arc::clone(&probes);
    let hs_bg = Arc::clone(&hs_errors);
    let rpc_bg = Arc::clone(&rpc_errors);
    let target_bg = target.clone();
    let tls_bg = Arc::clone(&client_tls);
    let probe_task = tokio::spawn(async move {
        while !stop_bg.load(Ordering::Relaxed) {
            probes_bg.fetch_add(1, Ordering::Relaxed);
            match IbitusClient::connect(
                &target_bg,
                Arc::clone(&tls_bg),
                Some("localhost"),
                TransportTimeouts::default(),
            )
            .await
            {
                Ok(client) => match client.node_info().await {
                    Ok(info) if info.node_id == NODE_ID => {}
                    _ => {
                        rpc_bg.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Err(_) => {
                    hs_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let start = Instant::now();
    let mut completed = 0usize;
    for _ in 0..params.target_rotations {
        rotate_server_cert_on_disk(pki)?;
        if params.use_sighup {
            let pid_t = Pid::from_raw(i32::try_from(pid)?).ok_or("invalid child pid for SIGHUP")?;
            kill_process(pid_t, Signal::HUP)?;
        }
        completed = completed.saturating_add(1);
        if !params.interval.is_zero() {
            tokio::time::sleep(params.interval).await;
        } else if completed.is_multiple_of(64) {
            tokio::task::yield_now().await;
        }
    }
    stop.store(true, Ordering::Relaxed);
    probe_task.await?;
    let proc_after = sample_proc_metrics(pid)?;
    guard.kill_and_wait();

    let handshake_errors = hs_errors.load(Ordering::Relaxed);
    let rpc_err = rpc_errors.load(Ordering::Relaxed);
    if handshake_errors != 0 || rpc_err != 0 {
        return Err(format!(
            "tls rotation soak failed: handshake_errors={handshake_errors}, rpc_errors={rpc_err}"
        )
        .into());
    }
    if !params.allow_growth {
        if proc_after.fd_count > proc_before.fd_count.saturating_add(2) {
            return Err(format!(
                "tls rotation FD growth: before={}, after={}",
                proc_before.fd_count, proc_after.fd_count
            )
            .into());
        }
        if proc_after.vm_rss_kib > proc_before.vm_rss_kib.saturating_add(16_384) {
            return Err(format!(
                "tls rotation RSS growth: before={} KiB, after={} KiB",
                proc_before.vm_rss_kib, proc_after.vm_rss_kib
            )
            .into());
        }
    }

    Ok(TlsRotationSoakReport {
        mode: params.mode.to_owned(),
        rotations_completed: completed,
        handshake_probes: probes.load(Ordering::Relaxed),
        handshake_errors,
        rpc_errors: rpc_err,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        proc_before,
        proc_after,
    })
}

#[tokio::test]
async fn poc1_soak_smoke_and_gate_parser() -> Result<(), AnyError> {
    let sample_toml = r#"
[gates]
boot_max_seconds = 10
ipisd_max_rss_mib = 8
rpc_soak_calls = 100000
oquenad_forced_restarts = 1000
tls_rotation_interval_seconds = 5
tls_rotation_soak_hours = 24
ab_rollback_boot_failures = 3
allow_fd_or_heap_growth = false
"#;
    let gates = parse_poc1_gate_toml(sample_toml)?;
    assert_eq!(gates.rpc_soak_calls, 100_000);
    assert_eq!(gates.oquenad_forced_restarts, 1_000);
    assert_eq!(gates.tls_rotation_soak_hours, 24);
    assert!(!gates.allow_fd_or_heap_growth);

    let dir = tempdir()?;
    let pki = setup_pki(dir.path())?;
    let client_tls = build_client_tls(&pki)?;
    let srv_pem = fs::read(&pki.server_cert_path)?;
    let srv_key = fs::read(&pki.server_key_path)?;
    let wal_path = dir.path().join("smoke.jsonl");

    // 100 PQ-mTLS RPCs + 3 in-process restarts on the same WAL + 5 atomic TLS rotations.
    for restart in 0..3 {
        let store = Arc::new(JsonlSagaStore::open(&wal_path)?);
        let state = Arc::new(NodeState::new(
            NODE_ID,
            TRUST_DOMAIN,
            SagaRunner::new(store),
        )?);
        let (tls_cfg, tls_handles) =
            build_mtls_server_config_reloadable(pki.ca_pem.as_bytes(), &srv_pem, &srv_key, true)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = serve_tcp(listener, tls_cfg, state)?;
        let target = EndpointTarget::parse(&format!("https://{addr}"))?;

        if restart == 0 {
            let report = run_rpc_soak(
                &target,
                Arc::clone(&client_tls),
                std::process::id(),
                100,
                4,
                50,
                true,
            )
            .await?;
            assert_eq!(report.errors, 0);
            assert_eq!(report.total_calls, 100);
        } else if restart == 1 {
            for _ in 0..5 {
                let (new_cert, new_key) = rotate_server_cert_on_disk(&pki)?;
                tls_handles.reload_atomic(
                    pki.ca_pem.as_bytes(),
                    new_cert.as_bytes(),
                    new_key.as_bytes(),
                )?;
                let client = IbitusClient::connect(
                    &target,
                    Arc::clone(&client_tls),
                    Some("localhost"),
                    TransportTimeouts::default(),
                )
                .await?;
                let info = client.node_info().await?;
                assert_eq!(info.node_id, NODE_ID);
            }
        } else {
            let client = IbitusClient::connect(
                &target,
                Arc::clone(&client_tls),
                Some("localhost"),
                TransportTimeouts::default(),
            )
            .await?;
            assert_eq!(client.node_info().await?.node_id, NODE_ID);
        }
        handle.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires IBITUS_OQUENAD_BIN and IBITUS_POC1_GATE_TOML via monangar/scripts/run-poc1-soak.sh"]
async fn poc1_soak_full_gate() -> Result<(), AnyError> {
    let gate_path = std::env::var("IBITUS_POC1_GATE_TOML")?;
    let oquenad_bin = PathBuf::from(std::env::var("IBITUS_OQUENAD_BIN")?);
    let profile = std::env::var("IBITUS_SOAK_PROFILE").unwrap_or_else(|_| "accelerated".to_owned());
    let report_path = std::env::var("IBITUS_SOAK_REPORT_JSON").ok();

    let gates = parse_poc1_gate_toml(&fs::read_to_string(&gate_path)?)?;
    let expected_full_rotations = usize::try_from(
        gates
            .tls_rotation_soak_hours
            .saturating_mul(3600)
            .checked_div(gates.tls_rotation_interval_seconds.max(1))
            .unwrap_or(0),
    )?;
    let (rpc_calls, restarts, rotations, rot_interval, use_sighup, warmup_ms, concurrency) =
        match profile.as_str() {
            "smoke" => (
                500usize,
                5usize,
                10usize,
                Duration::from_millis(50),
                true,
                100u64,
                4usize,
            ),
            "accelerated" => (
                gates.rpc_soak_calls,
                gates.oquenad_forced_restarts,
                expected_full_rotations,
                Duration::ZERO,
                true,
                1_000u64,
                16usize,
            ),
            "timed-watcher" => (
                1_000usize,
                10usize,
                12usize,
                Duration::from_secs(gates.tls_rotation_interval_seconds),
                false,
                200u64,
                8usize,
            ),
            "full-24h" => (
                gates.rpc_soak_calls,
                gates.oquenad_forced_restarts,
                expected_full_rotations,
                Duration::from_secs(gates.tls_rotation_interval_seconds),
                true,
                1_000u64,
                16usize,
            ),
            other => return Err(format!("unknown IBITUS_SOAK_PROFILE '{other}'").into()),
        };

    let dir = tempdir()?;
    let pki = setup_pki(dir.path())?;
    let client_tls = build_client_tls(&pki)?;

    let rpc_state_dir = dir.path().join("rpc-state");
    let rpc_wal = rpc_state_dir.join("tecus/oquenad.jsonl");
    let rpc_uds = dir.path().join("rpc-oquenad.sock");
    fs::create_dir_all(rpc_state_dir.join("tecus"))?;
    let listen = reserve_loopback_port()?;
    let target = EndpointTarget::parse(&format!("https://{listen}"))?;
    let mut rpc_guard = ChildGuard(Some(spawn_oquenad_process(
        &oquenad_bin,
        listen,
        &rpc_uds,
        &rpc_state_dir,
        &rpc_wal,
        &pki,
    )?));
    let Some(rpc_child) = rpc_guard.0.as_mut() else {
        return Err("missing rpc oquenad child".into());
    };
    wait_for_oquenad_ready(&target, Arc::clone(&client_tls), rpc_child).await?;
    let rpc_soak = run_rpc_soak(
        &target,
        Arc::clone(&client_tls),
        rpc_child.id(),
        rpc_calls,
        concurrency,
        warmup_ms,
        gates.allow_fd_or_heap_growth,
    )
    .await?;
    rpc_guard.kill_and_wait();

    let forced_restarts = run_forced_restarts_soak(
        &oquenad_bin,
        dir.path(),
        &pki,
        Arc::clone(&client_tls),
        restarts,
        gates.allow_fd_or_heap_growth,
    )
    .await?;

    let tls_rotation = run_tls_rotation_soak(
        &oquenad_bin,
        dir.path(),
        &pki,
        client_tls,
        TlsRotationParams {
            target_rotations: rotations,
            interval: rot_interval,
            use_sighup,
            mode: &profile,
            allow_growth: gates.allow_fd_or_heap_growth,
        },
    )
    .await?;

    let report = SoakReport {
        profile,
        gates,
        rpc_soak,
        forced_restarts,
        tls_rotation,
    };
    let json = serde_json::to_string_pretty(&report)?;
    if let Some(out) = report_path {
        write_atomic_file(Path::new(&out), json.as_bytes(), 0o644)?;
    }
    println!("{json}");
    Ok(())
}
