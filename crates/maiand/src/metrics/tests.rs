// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `maiand::metrics` OpenMetrics/OTLP encoders and mTLS scrape listener.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::ClientConfig;
use tempfile::tempdir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::server::write_http_response_with_timeout;
use super::*;

struct TestPki {
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: Vec<u8>,
}

impl TestPki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Ibitus Test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        Self {
            ca_key,
            ca_params,
            ca_pem: ca_cert.pem().into_bytes(),
        }
    }

    fn issue_server(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().unwrap()));
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    fn issue_client(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }
}

fn build_http_client_tls(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    require_pq: bool,
) -> Arc<ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        ];
    } else {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    }
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[test]
fn encodes_valid_openmetrics_and_otlp_protobuf_payloads() {
    let snap = MetricsSnapshot {
        node_id: "node-01".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sampled_unix_ms: 1_700_000_000_000,
        uptime_seconds: 12.5,
        cotes: vec![CotisMetrics {
            cotis_id: "app\"01\\x\ny".to_owned(),
            process_count: 2,
            rss_bytes: 4096,
            open_fds: 10,
            memory_current_bytes: Some(8192),
            cpu_usage_micros: Some(2_500_000),
            pids_current: Some(2),
            oom_kills: Some(1),
        }],
        nvme_devices: vec![NvmeHealth {
            device_path: "/dev/nvme0n1".to_owned(),
            percentage_used: 3,
            media_errors: 0,
            temperature_celsius: 40,
            available_spare_percent: 100,
            critical_warning: false,
        }],
        edac_controllers: vec![EdacEccHealth {
            controller_name: "mc0".to_owned(),
            corrected_errors: 2,
            uncorrected_errors: 0,
        }],
        thermal_zones: vec![ThermalZoneReading {
            zone_name: "cpu0".to_owned(),
            temperature_millicelsius: 55_000,
            critical_trip_millicelsius: 100_000,
        }],
        pstore_crash_count: 1,
    };

    let om = encode_openmetrics(&snap);
    assert!(om.ends_with("# EOF\n"));
    assert!(om.contains(
        "ibitus_node_uptime_seconds{node_id=\"node-01\",trust_domain=\"ibitus.internal\"} 12.500"
    ));
    assert!(om.contains("app\\\"01\\\\x\\ny"));
    assert!(om.contains("ibitus_cotis_cpu_usage_seconds_total"));
    assert!(om.contains("ibitus_nvme_temperature_celsius{device=\"/dev/nvme0n1\"} 40"));
    assert!(om.contains("ibitus_edac_corrected_errors_total{controller=\"mc0\"} 2"));
    assert!(om.contains("ibitus_thermal_zone_temperature_celsius{zone=\"cpu0\"} 55.000"));
    assert!(om.contains("ibitus_pstore_crashes_archived{node_id=\"node-01\"} 1"));

    let bytes = encode_otlp_bytes(&snap);
    let decoded = ExportMetricsServiceRequest::decode(bytes.as_slice()).unwrap();
    assert_eq!(decoded.resource_metrics.len(), 1);
    let scope_metrics = &decoded.resource_metrics[0].scope_metrics[0];
    assert!(
        scope_metrics
            .metrics
            .iter()
            .any(|m| m.name == "ibitus.node.uptime")
    );
    assert!(
        scope_metrics
            .metrics
            .iter()
            .any(|m| m.name == "ibitus.nvme.temperature")
    );
}

#[tokio::test]
async fn openmetrics_https_requires_pq_mtls_and_enforces_cedar_inspect_read() {
    let dir = tempdir().unwrap();
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
    let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/alice");
    let (foreign_cert, foreign_key) = pki.issue_client("spiffe://evil.example/role/operator/bob");

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("srv.pem");
    let key_path = dir.path().join("srv.key");
    fs::write(&ca_path, &pki.ca_pem).unwrap();
    fs::write(&cert_path, &srv_cert).unwrap();
    fs::write(&key_path, &srv_key).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        state_dir: dir.path().join("state"),
        telemetry: TelemetryExportConfig {
            openmetrics_listen: Some(addr),
            tls_ca_cert: Some(ca_path),
            tls_cert: Some(cert_path),
            tls_key: Some(key_path),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });

    let handle =
        spawn_openmetrics_https_server(listener, cfg, Instant::now(), None, std::future::pending())
            .unwrap();

    // 1. Classical-only client (non-PQ X25519) must fail handshake.
    let non_pq_tls = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, false);
    let non_pq_conn = TlsConnector::from(non_pq_tls)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await;
    assert!(non_pq_conn.is_err());

    // 2. Cross-trust-domain client gets 403 Forbidden.
    let foreign_tls = build_http_client_tls(&pki.ca_pem, &foreign_cert, &foreign_key, true);
    let mut foreign_stream = TlsConnector::from(foreign_tls)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    foreign_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    foreign_stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 3. Valid PQ-TLS 1.3 auditor gets 200 OK OpenMetrics payload ending in # EOF.
    let aud_tls = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
    let mut aud_stream = TlsConnector::from(aud_tls)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    aud_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut ok_resp = String::new();
    aud_stream.read_to_string(&mut ok_resp).await.unwrap();
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ok_resp.contains(OPENMETRICS_CONTENT_TYPE));
    assert!(ok_resp.ends_with("# EOF\n"));

    // 4. 404 Not Found and 405 Method Not Allowed on authenticated endpoint.
    let aud_tls_404 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
    let mut s404 = TlsConnector::from(aud_tls_404)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    s404.write_all(b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut r404 = String::new();
    s404.read_to_string(&mut r404).await.unwrap();
    assert!(r404.starts_with("HTTP/1.1 404 Not Found"));

    let aud_tls_405 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
    let mut s405 = TlsConnector::from(aud_tls_405)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    s405.write_all(b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut r405 = String::new();
    s405.read_to_string(&mut r405).await.unwrap();
    assert!(r405.starts_with("HTTP/1.1 405 Method Not Allowed"));

    // 5. Oversized (> 8192 B) HTTP header gets 431, incomplete request without \r\n\r\n gets 400.
    let aud_tls_431 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
    let mut s431 = TlsConnector::from(aud_tls_431)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    let huge_req = format!(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(MAX_HTTP_REQUEST_BYTES + 128)
    );
    s431.write_all(huge_req.as_bytes()).await.unwrap();
    let mut r431 = String::new();
    s431.read_to_string(&mut r431).await.unwrap();
    assert!(r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large"));

    let aud_tls_400 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
    let mut s400 = TlsConnector::from(aud_tls_400)
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    s400.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    s400.shutdown().await.unwrap();
    let mut r400 = String::new();
    s400.read_to_string(&mut r400).await.unwrap();
    assert!(r400.starts_with("HTTP/1.1 400 Bad Request"));

    handle.shutdown().await;
}

struct PanickingProbe;
impl NvmeProbe for PanickingProbe {
    fn probe_smart(&self, _controller_name: &str) -> Option<crate::hardware::NvmeSmartTelemetry> {
        panic!("synthetic NVMe probe panic");
    }
}

struct StalledWriter;
impl tokio::io::AsyncWrite for StalledWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn openmetrics_enforces_dynamic_cedar_500_on_panic_write_timeout_and_cardinality_caps() {
    let dir = tempdir().unwrap();
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
    let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/alice");

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("srv.pem");
    let key_path = dir.path().join("srv.key");
    let state_dir = dir.path().join("state");
    let bundle_dir = state_dir.join("oquenad");
    let bundle_path = bundle_dir.join("policy-bundle.json");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::write(&ca_path, &pki.ca_pem).unwrap();
    fs::write(&cert_path, &srv_cert).unwrap();
    fs::write(&key_path, &srv_key).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        state_dir: state_dir.clone(),
        telemetry: TelemetryExportConfig {
            openmetrics_listen: Some(addr),
            tls_ca_cert: Some(ca_path.clone()),
            tls_cert: Some(cert_path.clone()),
            tls_key: Some(key_path.clone()),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });
    let handle =
        spawn_openmetrics_https_server(listener, cfg, Instant::now(), None, std::future::pending())
            .unwrap();

    let scrape = |addr: SocketAddr| {
        let ca = pki.ca_pem.clone();
        let cert = aud_cert.clone();
        let key = aud_key.clone();
        async move {
            let tls = build_http_client_tls(&ca, &cert, &key, true);
            let mut stream = TlsConnector::from(tls)
                .connect(
                    "localhost".try_into().unwrap(),
                    TcpStream::connect(addr).await.unwrap(),
                )
                .await
                .unwrap();
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            resp
        }
    };

    // 1. Dynamic forbid (Ed25519-signed) revoking HardwareRead flips auditor from 200 -> 403.
    use aws_lc_rs::signature::KeyPair as _;
    assert!(scrape(addr).await.starts_with("HTTP/1.1 200 OK"));
    let pol_pkcs8 =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .unwrap();
    let pol_kp = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pol_pkcs8.as_ref()).unwrap();
    let hex_enc = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let b64_enc = |bytes: &[u8]| -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = if chunk.len() > 1 {
                u32::from(chunk[1])
            } else {
                0
            };
            let b2 = if chunk.len() > 2 {
                u32::from(chunk[2])
            } else {
                0
            };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(TBL[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TBL[((n >> 12) & 0x3F) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(TBL[((n >> 6) & 0x3F) as usize]));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(TBL[(n & 0x3F) as usize]));
            } else {
                out.push('=');
            }
        }
        out
    };
    let sign_dynamic = |rev: u64, cedar: &str, issued: u64, expires: u64| -> Vec<u8> {
        let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cedar.as_bytes());
        let td = "ibitus.internal";
        let nid = "ibitus-node-01";
        let mut msg = Vec::new();
        msg.extend_from_slice(b"ibitus-policy-bundle-v2\0");
        msg.extend_from_slice(&(td.len() as u32).to_be_bytes());
        msg.extend_from_slice(td.as_bytes());
        msg.extend_from_slice(&(nid.len() as u32).to_be_bytes());
        msg.extend_from_slice(nid.as_bytes());
        msg.extend_from_slice(&rev.to_be_bytes());
        msg.extend_from_slice(h.as_ref());
        msg.extend_from_slice(&issued.to_be_bytes());
        msg.extend_from_slice(&expires.to_be_bytes());
        msg.push(0);
        let sig = pol_kp.sign(&msg);
        serde_json::to_vec(&serde_json::json!({
            "revision": rev,
            "policy_cedar": cedar,
            "signer_key_id": "k1",
            "signature_algorithm": "ed25519",
            "signature_b64": b64_enc(sig.as_ref()),
            "issued_unix_ms": issued,
            "expires_unix_ms": expires,
            "break_glass_approvals": []
        }))
        .unwrap()
    };
    let anchors_path = bundle_dir.join("policy-trust-anchors.json");
    fs::write(
        &anchors_path,
        serde_json::json!({ "signers": { "k1": hex_enc(pol_kp.public_key().as_ref()) } })
            .to_string(),
    )
    .unwrap();
    let forbid_cedar =
        "forbid (principal, action == Ibitus::Action::\"HardwareRead\", resource is Ibitus::Node);";
    let now_ms = now_unix_ms();
    fs::write(
        &bundle_path,
        sign_dynamic(1, forbid_cedar, now_ms, now_ms.saturating_add(60_000)),
    )
    .unwrap();
    assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));

    // Unsigned or tampered dynamic bundle fails closed (403 Forbidden).
    fs::write(
        &bundle_path,
        serde_json::to_vec(&serde_json::json!({
            "policy_cedar": forbid_cedar,
            "expires_unix_ms": now_ms.saturating_add(60_000)
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));

    // 2. Signed expired dynamic bundle reverts to baseline (200 OK).
    let expired_json = sign_dynamic(2, forbid_cedar, 0, 1);
    fs::write(&bundle_path, &expired_json).unwrap();
    assert!(scrape(addr).await.starts_with("HTTP/1.1 200 OK"));

    // 3. Corrupted and symlinked policy-bundle.json both fail closed (403 Forbidden).
    fs::write(&bundle_path, b"{not-json").unwrap();
    assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));
    fs::remove_file(&bundle_path).unwrap();
    let outside = dir.path().join("outside-policy.json");
    fs::write(&outside, &expired_json).unwrap();
    std::os::unix::fs::symlink(&outside, &bundle_path).unwrap();
    assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));

    handle.shutdown().await;

    // 4. Panicking probe yields 500 Internal Server Error (never 200 OK # EOF).
    let sys_root = dir.path().join("sys-panic");
    fs::create_dir_all(sys_root.join("class/nvme/nvme0")).unwrap();
    let panic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panic_addr = panic_listener.local_addr().unwrap();
    let panic_cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc-empty"),
        cgroup_root: dir.path().join("cg-empty"),
        sys_root,
        state_dir: dir.path().join("state-empty"),
        telemetry: TelemetryExportConfig {
            openmetrics_listen: Some(panic_addr),
            tls_ca_cert: Some(ca_path),
            tls_cert: Some(cert_path),
            tls_key: Some(key_path),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });
    let panic_handle = spawn_openmetrics_https_server(
        panic_listener,
        panic_cfg,
        Instant::now(),
        Some(Arc::new(PanickingProbe)),
        std::future::pending(),
    )
    .unwrap();
    let panic_resp = scrape(panic_addr).await;
    assert!(
        panic_resp.starts_with("HTTP/1.1 500 Internal Server Error"),
        "unexpected response: {panic_resp}"
    );
    panic_handle.shutdown().await;

    // 5. write_http_response_with_timeout rejects stalled writers.
    let mut stalled = StalledWriter;
    let write_err = write_http_response_with_timeout(
        &mut stalled,
        "200 OK",
        OPENMETRICS_CONTENT_TYPE,
        b"# EOF\n",
        Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert_eq!(write_err.kind(), std::io::ErrorKind::TimedOut);

    // 6. Cardinality and label caps keep payloads bounded under MAX_*_PAYLOAD_BYTES.
    let huge_label = "a".repeat(2048);
    let cotes: Vec<CotisMetrics> = (0..(MAX_METRICS_COTES + 40))
        .map(|i| CotisMetrics {
            cotis_id: format!("c{i:04}-{huge_label}"),
            process_count: 1,
            rss_bytes: 1024,
            open_fds: 2,
            memory_current_bytes: Some(2048),
            cpu_usage_micros: Some(10),
            pids_current: Some(1),
            oom_kills: Some(0),
        })
        .collect();
    let snap = MetricsSnapshot {
        node_id: "node-cap".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sampled_unix_ms: 1_700_000_000_000,
        uptime_seconds: 1.0,
        cotes,
        nvme_devices: Vec::new(),
        edac_controllers: Vec::new(),
        thermal_zones: Vec::new(),
        pstore_crash_count: 0,
    };
    let om = encode_openmetrics(&snap);
    assert!(om.len() <= MAX_OPENMETRICS_PAYLOAD_BYTES);
    assert!(om.ends_with("# EOF\n"));
    assert_eq!(
        om.matches("ibitus_cotis_processes{").count(),
        MAX_METRICS_COTES
    );
    let otlp = encode_otlp_bytes(&snap);
    assert!(otlp.len() <= MAX_OTLP_PAYLOAD_BYTES);

    // 7. OpenMetrics 1.0 special float formatting (+Inf, -Inf, NaN).
    assert_eq!(openmetrics::format_om_f64(f64::INFINITY, 3), "+Inf");
    assert_eq!(openmetrics::format_om_f64(f64::NEG_INFINITY, 3), "-Inf");
    assert_eq!(openmetrics::format_om_f64(f64::NAN, 3), "NaN");
    assert_eq!(openmetrics::format_om_f64(42.5, 3), "42.500");

    // 8. OTLP partial_success logger handles rejections safely without panicking.
    otlp::log_otlp_partial_success(&ExportMetricsServiceResponse {
        partial_success: Some(ExportMetricsPartialSuccess {
            rejected_data_points: 2,
            error_message: "bad label\nline2".to_owned(),
        }),
    });
}

#[tokio::test]
async fn openmetrics_hot_reloads_tls_and_otlp_rejects_symlinks_and_cancels_on_shutdown() {
    let dir = tempdir().unwrap();
    let pki = TestPki::new();
    let (srv_cert_1, srv_key_1) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
    let (srv_cert_2, srv_key_2) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
    let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/alice");

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("srv.pem");
    let key_path = dir.path().join("srv.key");
    fs::write(&ca_path, &pki.ca_pem).unwrap();
    fs::write(&cert_path, &srv_cert_1).unwrap();
    fs::write(&key_path, &srv_key_1).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        state_dir: dir.path().join("state"),
        telemetry: TelemetryExportConfig {
            openmetrics_listen: Some(addr),
            tls_ca_cert: Some(ca_path.clone()),
            tls_cert: Some(cert_path.clone()),
            tls_key: Some(key_path.clone()),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });
    let handle =
        spawn_openmetrics_https_server(listener, cfg, Instant::now(), None, std::future::pending())
            .unwrap();

    let fetch_leaf_der = |addr: SocketAddr| {
        let ca = pki.ca_pem.clone();
        let cert = aud_cert.clone();
        let key = aud_key.clone();
        async move {
            let tls = build_http_client_tls(&ca, &cert, &key, true);
            let stream = TlsConnector::from(tls)
                .connect(
                    "localhost".try_into().unwrap(),
                    TcpStream::connect(addr).await.unwrap(),
                )
                .await
                .unwrap();
            stream
                .get_ref()
                .1
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref()
                .to_vec()
        }
    };

    let leaf_1 = fetch_leaf_der(addr).await;
    // Rotate cert + key on disk atomically with updated contents; wait past 1s reload tick.
    let expected_leaf_2 = CertificateDer::pem_slice_iter(&srv_cert_2)
        .next()
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec();
    assert_ne!(leaf_1, expected_leaf_2);
    let cert_tmp = dir.path().join("srv.pem.tmp");
    let key_tmp = dir.path().join("srv.key.tmp");
    fs::write(&cert_tmp, &srv_cert_2).unwrap();
    fs::write(&key_tmp, &srv_key_2).unwrap();
    fs::rename(&cert_tmp, &cert_path).unwrap();
    fs::rename(&key_tmp, &key_path).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let leaf_2 = fetch_leaf_der(addr).await;
    assert_eq!(leaf_2, expected_leaf_2);

    // Corrupt key on disk; server must keep serving last known-good cert.
    fs::write(&key_path, b"not-a-valid-key").unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let leaf_after_bad = fetch_leaf_der(addr).await;
    assert_eq!(leaf_after_bad, expected_leaf_2);
    handle.shutdown().await;

    // OTLP rejects symlinked credentials.
    let real_key = dir.path().join("real-client.key");
    let link_key = dir.path().join("link-client.key");
    fs::write(&real_key, &aud_key).unwrap();
    std::os::unix::fs::symlink(&real_key, &link_key).unwrap();
    let symlink_cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        state_dir: dir.path().join("state"),
        telemetry: TelemetryExportConfig {
            otlp_endpoint: Some("https://127.0.0.1:4317".to_owned()),
            tls_ca_cert: Some(ca_path.clone()),
            tls_cert: Some(cert_path.clone()),
            tls_key: Some(link_key),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });
    assert!(
        push_otlp_once(&symlink_cfg, Instant::now(), None, None)
            .await
            .is_err()
    );

    // OTLP push loop exits promptly on shutdown even when remote listener stalls indefinitely.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = stalled_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    fs::write(&cert_path, &aud_cert).unwrap();
    fs::write(&key_path, &aud_key).unwrap();
    let hang_cfg = Arc::new(MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        state_dir: dir.path().join("state"),
        telemetry: TelemetryExportConfig {
            otlp_endpoint: Some(format!("https://{stalled_addr}")),
            otlp_interval_seconds: 1,
            tls_ca_cert: Some(ca_path),
            tls_cert: Some(cert_path),
            tls_key: Some(key_path),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let loop_handle = spawn_otlp_push_loop(hang_cfg, Instant::now(), None, async move {
        let _ = shut_rx.await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = shut_tx.send(());
    tokio::time::timeout(Duration::from_secs(1), loop_handle)
        .await
        .expect("OTLP push loop did not cancel promptly on shutdown")
        .unwrap();
    accept_task.abort();
}
