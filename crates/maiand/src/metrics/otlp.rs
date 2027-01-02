// SPDX-License-Identifier: Apache-2.0
//! OTLP Protobuf metrics schema, encoders, tonic codec, and background push loop.

use super::*;

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsServiceRequest {
    /// Resource-scoped metric batches.
    #[prost(message, repeated, tag = "1")]
    pub resource_metrics: Vec<ResourceMetrics>,
}

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsServiceResponse {
    /// Optional partial rejection summary.
    #[prost(message, optional, tag = "1")]
    pub partial_success: Option<ExportMetricsPartialSuccess>,
}

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsPartialSuccess`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsPartialSuccess {
    /// Count of rejected metric data points.
    #[prost(int64, tag = "1")]
    pub rejected_data_points: i64,
    /// Diagnostic error message.
    #[prost(string, tag = "2")]
    pub error_message: String,
}

/// `opentelemetry.proto.metrics.v1.ResourceMetrics`.
#[derive(Clone, PartialEq, Message)]
pub struct ResourceMetrics {
    /// Resource attributes identifying the node.
    #[prost(message, optional, tag = "1")]
    pub resource: Option<OtlpResource>,
    /// Instrumentation-scope metric groups.
    #[prost(message, repeated, tag = "2")]
    pub scope_metrics: Vec<ScopeMetrics>,
    /// Optional OpenTelemetry schema URL.
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

/// `opentelemetry.proto.resource.v1.Resource`.
#[derive(Clone, PartialEq, Message)]
pub struct OtlpResource {
    /// Key-value resource attributes.
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
}

/// `opentelemetry.proto.metrics.v1.ScopeMetrics`.
#[derive(Clone, PartialEq, Message)]
pub struct ScopeMetrics {
    /// Emitting instrumentation scope (`maiand`).
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    /// Emitted metric definitions and data points.
    #[prost(message, repeated, tag = "2")]
    pub metrics: Vec<OtlpMetric>,
    /// Optional schema URL.
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

/// `opentelemetry.proto.common.v1.InstrumentationScope`.
#[derive(Clone, PartialEq, Message)]
pub struct InstrumentationScope {
    /// Scope name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Scope version.
    #[prost(string, tag = "2")]
    pub version: String,
}

/// `opentelemetry.proto.metrics.v1.Metric`.
#[derive(Clone, PartialEq, Message)]
pub struct OtlpMetric {
    /// Metric name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Human-readable description.
    #[prost(string, tag = "2")]
    pub description: String,
    /// UCUM unit string.
    #[prost(string, tag = "3")]
    pub unit: String,
    /// Metric payload (`Gauge` or `Sum`).
    #[prost(oneof = "metric_data::Data", tags = "5, 7")]
    pub data: Option<metric_data::Data>,
}

/// Nested `oneof` types for [`OtlpMetric::data`].
pub mod metric_data {
    /// Metric payload kind.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Data {
        /// Instantaneous gauge series.
        #[prost(message, tag = "5")]
        Gauge(super::Gauge),
        /// Monotonic or non-monotonic sum series.
        #[prost(message, tag = "7")]
        Sum(super::Sum),
    }
}

/// `opentelemetry.proto.metrics.v1.Gauge`.
#[derive(Clone, PartialEq, Message)]
pub struct Gauge {
    /// Data points in the gauge series.
    #[prost(message, repeated, tag = "1")]
    pub data_points: Vec<NumberDataPoint>,
}

/// `opentelemetry.proto.metrics.v1.Sum`.
#[derive(Clone, PartialEq, Message)]
pub struct Sum {
    /// Data points in the sum series.
    #[prost(message, repeated, tag = "1")]
    pub data_points: Vec<NumberDataPoint>,
    /// Aggregation temporality (`2` = cumulative).
    #[prost(int32, tag = "2")]
    pub aggregation_temporality: i32,
    /// True when the sum is monotonically non-decreasing.
    #[prost(bool, tag = "3")]
    pub is_monotonic: bool,
}

/// `opentelemetry.proto.metrics.v1.NumberDataPoint`.
#[derive(Clone, PartialEq, Message)]
pub struct NumberDataPoint {
    /// Series attributes.
    #[prost(message, repeated, tag = "7")]
    pub attributes: Vec<KeyValue>,
    /// Optional start timestamp in nanoseconds.
    #[prost(fixed64, tag = "2")]
    pub start_time_unix_nano: u64,
    /// Sample timestamp in nanoseconds.
    #[prost(fixed64, tag = "3")]
    pub time_unix_nano: u64,
    /// Numeric sample value.
    #[prost(oneof = "number_value::Value", tags = "4, 6")]
    pub value: Option<number_value::Value>,
}

/// Nested `oneof` types for [`NumberDataPoint::value`].
pub mod number_value {
    /// Numeric sample value (`double` or `sfixed64`).
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        /// Floating-point sample.
        #[prost(double, tag = "4")]
        AsDouble(f64),
        /// Signed 64-bit integer sample.
        #[prost(sfixed64, tag = "6")]
        AsInt(i64),
    }
}

/// `opentelemetry.proto.common.v1.KeyValue`.
#[derive(Clone, PartialEq, Message)]
pub struct KeyValue {
    /// Attribute key.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Attribute value.
    #[prost(message, optional, tag = "2")]
    pub value: Option<AnyValue>,
}

/// `opentelemetry.proto.common.v1.AnyValue`.
#[derive(Clone, PartialEq, Message)]
pub struct AnyValue {
    /// Typed attribute value.
    #[prost(oneof = "any_value::Value", tags = "1")]
    pub value: Option<any_value::Value>,
}

/// Nested `oneof` types for [`AnyValue::value`].
pub mod any_value {
    /// Attribute value variants.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        /// UTF-8 string value.
        #[prost(string, tag = "1")]
        StringValue(String),
    }
}

pub(super) fn str_kv(key: &str, val: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(truncate_utf8(
                val,
                MAX_METRIC_LABEL_BYTES,
            ))),
        }),
    }
}

pub(super) fn gauge_metric(
    name: &str,
    description: &str,
    unit: &str,
    points: Vec<NumberDataPoint>,
) -> OtlpMetric {
    OtlpMetric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric_data::Data::Gauge(Gauge {
            data_points: points,
        })),
    }
}

pub(super) fn sum_metric(
    name: &str,
    description: &str,
    unit: &str,
    points: Vec<NumberDataPoint>,
) -> OtlpMetric {
    OtlpMetric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric_data::Data::Sum(Sum {
            data_points: points,
            aggregation_temporality: 2, // CUMULATIVE
            is_monotonic: true,
        })),
    }
}

pub(super) fn dp_double(time_ns: u64, attrs: Vec<KeyValue>, val: f64) -> NumberDataPoint {
    NumberDataPoint {
        attributes: attrs,
        start_time_unix_nano: 0,
        time_unix_nano: time_ns,
        value: Some(number_value::Value::AsDouble(val)),
    }
}

pub(super) fn dp_int(time_ns: u64, attrs: Vec<KeyValue>, val: u64) -> NumberDataPoint {
    NumberDataPoint {
        attributes: attrs,
        start_time_unix_nano: 0,
        time_unix_nano: time_ns,
        value: Some(number_value::Value::AsInt(
            i64::try_from(val).unwrap_or(i64::MAX),
        )),
    }
}

/// Encodes `snapshot` into an OTLP [`ExportMetricsServiceRequest`] with bounded cardinality.
#[must_use]
pub fn encode_otlp_request(snapshot: &MetricsSnapshot) -> ExportMetricsServiceRequest {
    let time_ns = snapshot.sampled_unix_ms.saturating_mul(1_000_000);
    let mut metrics = Vec::new();
    let cotes: &[CotisMetrics] = &snapshot.cotes[..snapshot.cotes.len().min(MAX_METRICS_COTES)];
    let nvme_devices: &[NvmeHealth] =
        &snapshot.nvme_devices[..snapshot.nvme_devices.len().min(MAX_METRICS_NVME_DEVICES)];
    let edac_controllers: &[EdacEccHealth] = &snapshot.edac_controllers[..snapshot
        .edac_controllers
        .len()
        .min(MAX_METRICS_EDAC_CONTROLLERS)];
    let thermal_zones: &[ThermalZoneReading] =
        &snapshot.thermal_zones[..snapshot.thermal_zones.len().min(MAX_METRICS_THERMAL_ZONES)];

    metrics.push(gauge_metric(
        "ibitus.node.uptime",
        "Uptime of maiand observability daemon in seconds",
        "s",
        vec![dp_double(time_ns, Vec::new(), snapshot.uptime_seconds)],
    ));
    metrics.push(gauge_metric(
        "ibitus.pstore.crashes_archived",
        "Archived redacted kernel pstore crash entries",
        "1",
        vec![dp_int(time_ns, Vec::new(), snapshot.pstore_crash_count)],
    ));

    if !cotes.is_empty() {
        let mut proc_pts = Vec::with_capacity(cotes.len());
        let mut rss_pts = Vec::with_capacity(cotes.len());
        let mut fd_pts = Vec::with_capacity(cotes.len());
        let mut mem_pts = Vec::new();
        let mut cpu_pts = Vec::new();
        let mut pids_pts = Vec::new();
        let mut oom_pts = Vec::new();

        for c in cotes {
            let attrs = vec![str_kv("cotis.id", &c.cotis_id)];
            proc_pts.push(dp_int(time_ns, attrs.clone(), c.process_count));
            rss_pts.push(dp_int(time_ns, attrs.clone(), c.rss_bytes));
            fd_pts.push(dp_int(time_ns, attrs.clone(), c.open_fds));
            if let Some(m) = c.memory_current_bytes {
                mem_pts.push(dp_int(time_ns, attrs.clone(), m));
            }
            if let Some(us) = c.cpu_usage_micros {
                cpu_pts.push(dp_double(time_ns, attrs.clone(), (us as f64) / 1_000_000.0));
            }
            if let Some(p) = c.pids_current {
                pids_pts.push(dp_int(time_ns, attrs.clone(), u64::from(p)));
            }
            if let Some(oom) = c.oom_kills {
                oom_pts.push(dp_int(time_ns, attrs, oom));
            }
        }

        metrics.push(gauge_metric(
            "ibitus.cotis.processes",
            "Running process count per Cotis",
            "1",
            proc_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.cotis.rss",
            "Summed resident memory (RSS) per Cotis",
            "By",
            rss_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.cotis.open_fds",
            "Summed open file descriptors per Cotis",
            "1",
            fd_pts,
        ));
        if !mem_pts.is_empty() {
            metrics.push(gauge_metric(
                "ibitus.cotis.memory.current",
                "Cgroup v2 memory.current",
                "By",
                mem_pts,
            ));
        }
        if !cpu_pts.is_empty() {
            metrics.push(sum_metric(
                "ibitus.cotis.cpu.usage",
                "Cgroup v2 cumulative CPU time",
                "s",
                cpu_pts,
            ));
        }
        if !pids_pts.is_empty() {
            metrics.push(gauge_metric(
                "ibitus.cotis.pids.current",
                "Cgroup v2 active PIDs",
                "1",
                pids_pts,
            ));
        }
        if !oom_pts.is_empty() {
            metrics.push(sum_metric(
                "ibitus.cotis.oom_kills",
                "Cgroup v2 cumulative OOM kill count",
                "1",
                oom_pts,
            ));
        }
    }

    if !nvme_devices.is_empty() {
        let mut temp_pts = Vec::with_capacity(nvme_devices.len());
        let mut used_pts = Vec::with_capacity(nvme_devices.len());
        let mut spare_pts = Vec::with_capacity(nvme_devices.len());
        let mut err_pts = Vec::with_capacity(nvme_devices.len());
        let mut warn_pts = Vec::with_capacity(nvme_devices.len());

        for d in nvme_devices {
            let attrs = vec![str_kv("device.path", &d.device_path)];
            temp_pts.push(dp_double(
                time_ns,
                attrs.clone(),
                f64::from(d.temperature_celsius),
            ));
            used_pts.push(dp_int(time_ns, attrs.clone(), u64::from(d.percentage_used)));
            spare_pts.push(dp_int(time_ns, attrs.clone(), d.available_spare_percent));
            err_pts.push(dp_int(time_ns, attrs.clone(), d.media_errors));
            warn_pts.push(dp_int(time_ns, attrs, u64::from(d.critical_warning)));
        }

        metrics.push(gauge_metric(
            "ibitus.nvme.temperature",
            "NVMe controller temperature",
            "Cel",
            temp_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.percentage_used",
            "NVMe SMART percentage used",
            "%",
            used_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.available_spare",
            "NVMe SMART available spare percentage",
            "%",
            spare_pts,
        ));
        metrics.push(sum_metric(
            "ibitus.nvme.media_errors",
            "NVMe cumulative media errors",
            "1",
            err_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.critical_warning",
            "NVMe critical warning flag",
            "1",
            warn_pts,
        ));
    }

    if !edac_controllers.is_empty() {
        let mut ce_pts = Vec::with_capacity(edac_controllers.len());
        let mut ue_pts = Vec::with_capacity(edac_controllers.len());
        for mc in edac_controllers {
            let attrs = vec![str_kv("edac.controller", &mc.controller_name)];
            ce_pts.push(dp_int(time_ns, attrs.clone(), mc.corrected_errors));
            ue_pts.push(dp_int(time_ns, attrs, mc.uncorrected_errors));
        }
        metrics.push(sum_metric(
            "ibitus.edac.corrected_errors",
            "EDAC corrected ECC errors",
            "1",
            ce_pts,
        ));
        metrics.push(sum_metric(
            "ibitus.edac.uncorrected_errors",
            "EDAC uncorrected ECC errors",
            "1",
            ue_pts,
        ));
    }

    if !thermal_zones.is_empty() {
        let mut tz_pts = Vec::with_capacity(thermal_zones.len());
        for z in thermal_zones {
            tz_pts.push(dp_double(
                time_ns,
                vec![str_kv("thermal.zone", &z.zone_name)],
                f64::from(z.temperature_millicelsius) / 1000.0,
            ));
        }
        metrics.push(gauge_metric(
            "ibitus.thermal.temperature",
            "Thermal zone temperature",
            "Cel",
            tz_pts,
        ));
    }

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(OtlpResource {
                attributes: vec![
                    str_kv("service.name", "maiand"),
                    str_kv("host.name", &snapshot.node_id),
                    str_kv("ibitus.trust_domain", &snapshot.trust_domain),
                ],
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: "ibitus.maiand".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                }),
                metrics,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// Encodes `snapshot` into OTLP protobuf wire bytes (`application/x-protobuf`) bounded by
/// `MAX_OTLP_PAYLOAD_BYTES`.
#[must_use]
pub fn encode_otlp_bytes(snapshot: &MetricsSnapshot) -> Vec<u8> {
    let mut req = encode_otlp_request(snapshot);
    while req.encoded_len() > MAX_OTLP_PAYLOAD_BYTES {
        let Some(scope) = req
            .resource_metrics
            .first_mut()
            .and_then(|rm| rm.scope_metrics.first_mut())
        else {
            break;
        };
        if scope.metrics.len() <= 2 {
            break;
        }
        scope.metrics.pop();
    }
    req.encode_to_vec()
}

// ---------------------------------------------------------------------------
// Authenticated OpenMetrics HTTPS scrape listener (PQ-TLS 1.3 mTLS + Cedar)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// OTLP/gRPC PQ-TLS 1.3 mTLS push client (`quatiara::transport::connect_mtls_channel`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(super) struct ProstOtlpCodec<T, U>(PhantomData<(T, U)>);

#[derive(Debug, Clone, Default)]
pub(super) struct ProstOtlpEncoder<T>(PhantomData<T>);

#[derive(Debug, Clone, Default)]
pub(super) struct ProstOtlpDecoder<U>(PhantomData<U>);

impl<T, U> Codec for ProstOtlpCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = ProstOtlpEncoder<T>;
    type Decoder = ProstOtlpDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        ProstOtlpEncoder(PhantomData)
    }

    fn decoder(&mut self) -> Self::Decoder {
        ProstOtlpDecoder(PhantomData)
    }
}

impl<T: Message> Encoder for ProstOtlpEncoder<T> {
    type Item = T;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, buf: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(buf)
            .map_err(|e| Status::internal(format!("OTLP encode error: {e}")))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

impl<U: Message + Default> Decoder for ProstOtlpDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        Message::decode(buf)
            .map(Some)
            .map_err(|e| Status::internal(format!("OTLP decode error: {e}")))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

const OTLP_READY_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Pushes one [`ExportMetricsServiceRequest`] to an OTLP/gRPC collector over mandatory PQ-TLS 1.3
/// mTLS via [`quatiara::transport::connect_mtls_channel`].
pub async fn push_otlp_once(
    cfg: &MaiandConfig,
    started_at: Instant,
    nvme_probe: Option<&dyn NvmeProbe>,
    sni_override: Option<&str>,
) -> Result<ExportMetricsServiceResponse, MetricsError> {
    let raw_ep = cfg
        .telemetry
        .otlp_endpoint
        .as_deref()
        .ok_or_else(|| MetricsError::Otlp("OTLP endpoint is not configured".to_owned()))?;
    let endpoint = GatewayEndpoint::parse(raw_ep).map_err(|e| MetricsError::Otlp(e.to_string()))?;
    let (ca_path, cert_path, key_path, expected_spiffe) = extract_otlp_tls_params(cfg)?;
    let client_tls = load_otlp_client_tls(ca_path, cert_path, key_path, expected_spiffe).await?;
    let snap = collect_metrics_snapshot(cfg, started_at, nvme_probe);
    let req_msg = encode_otlp_request(&snap);
    send_otlp_request(&endpoint, client_tls, sni_override, req_msg).await
}

fn extract_otlp_tls_params(
    cfg: &MaiandConfig,
) -> Result<(PathBuf, PathBuf, PathBuf, SpiffeId), MetricsError> {
    let ca_path = cfg
        .telemetry
        .tls_ca_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-ca-cert".to_owned()))?;
    let cert_path = cfg
        .telemetry
        .tls_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-cert".to_owned()))?;
    let key_path = cfg
        .telemetry
        .tls_key
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-key".to_owned()))?;
    let expected_spiffe_str = cfg
        .telemetry
        .otlp_expected_spiffe
        .clone()
        .unwrap_or_else(|| format!("spiffe://{}/system/otel-collector", cfg.trust_domain));
    let expected_spiffe =
        SpiffeId::parse(&expected_spiffe_str).map_err(|e| MetricsError::Tls(e.to_string()))?;
    Ok((ca_path, cert_path, key_path, expected_spiffe))
}

async fn load_otlp_client_tls(
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    expected_spiffe: SpiffeId,
) -> Result<Arc<rustls::ClientConfig>, MetricsError> {
    tokio::task::spawn_blocking(move || -> Result<_, MetricsError> {
        let ca_pem = server::read_bounded_pem(&ca_path, "OTLP CA cert")?;
        let cert_pem = server::read_bounded_pem(&cert_path, "OTLP client cert")?;
        let mut key_pem = server::read_bounded_secret_pem(&key_path, "OTLP client key")?;
        let materials = MtlsClientMaterials::new(ca_pem, cert_pem, std::mem::take(&mut *key_pem));
        build_mtls_client_config(&materials, &expected_spiffe)
            .map_err(|e| MetricsError::Tls(e.to_string()))
    })
    .await
    .map_err(|e| MetricsError::Tls(format!("OTLP TLS task join error: {e}")))?
}

async fn send_otlp_request(
    endpoint: &GatewayEndpoint,
    client_tls: Arc<rustls::ClientConfig>,
    sni_override: Option<&str>,
    req_msg: ExportMetricsServiceRequest,
) -> Result<ExportMetricsServiceResponse, MetricsError> {
    let channel = connect_mtls_channel(
        endpoint,
        client_tls,
        sni_override,
        TransportTimeouts::default(),
    )
    .await
    .map_err(|e| MetricsError::Otlp(e.to_string()))?;

    let mut grpc = tonic::client::Grpc::new(channel);
    tokio::time::timeout(OTLP_READY_TIMEOUT, grpc.ready())
        .await
        .map_err(|_| MetricsError::Otlp("OTLP channel readiness timed out".to_owned()))?
        .map_err(|e| MetricsError::Otlp(format!("OTLP channel not ready: {e}")))?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );
    let resp = tokio::time::timeout(
        OTLP_RPC_TIMEOUT,
        grpc.unary(
            tonic::Request::new(req_msg),
            path,
            ProstOtlpCodec::<ExportMetricsServiceRequest, ExportMetricsServiceResponse>::default(),
        ),
    )
    .await
    .map_err(|_| MetricsError::Otlp("OTLP Export RPC timed out".to_owned()))?
    .map_err(|e| MetricsError::Otlp(e.to_string()))?
    .into_inner();
    log_otlp_partial_success(&resp);
    Ok(resp)
}

pub(super) fn log_otlp_partial_success(resp: &ExportMetricsServiceResponse) {
    if let Some(ps) = resp.partial_success.as_ref()
        && (ps.rejected_data_points > 0 || !ps.error_message.is_empty())
    {
        let sanitized = truncate_utf8(&sanitize_single_line(&ps.error_message), 256);
        tracing::warn!(
            rejected_data_points = ps.rejected_data_points,
            error_message = %sanitized,
            "OTLP collector reported partial rejection"
        );
    }
}

fn otlp_backoff_with_jitter(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let base_secs = (10u64.saturating_mul(1u64 << shift)).min(300);
    let raw = aws_lc_rs::rand::generate::<[u8; 4]>(&aws_lc_rs::rand::SystemRandom::new())
        .map(|r| u32::from_le_bytes(r.expose()))
        .unwrap_or(0);
    let jitter_pct = 80u64.saturating_add(u64::from(raw % 41));
    let ms = base_secs.saturating_mul(1_000).saturating_mul(jitter_pct) / 100;
    Duration::from_millis(ms.min(300_000))
}

async fn send_otlp_on_channel(
    channel: tonic::transport::Channel,
    req_msg: ExportMetricsServiceRequest,
) -> Result<ExportMetricsServiceResponse, MetricsError> {
    let mut grpc = tonic::client::Grpc::new(channel);
    tokio::time::timeout(OTLP_READY_TIMEOUT, grpc.ready())
        .await
        .map_err(|_| MetricsError::Otlp("OTLP channel readiness timed out".to_owned()))?
        .map_err(|e| MetricsError::Otlp(format!("OTLP channel not ready: {e}")))?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );
    let resp = tokio::time::timeout(
        OTLP_RPC_TIMEOUT,
        grpc.unary(
            tonic::Request::new(req_msg),
            path,
            ProstOtlpCodec::<ExportMetricsServiceRequest, ExportMetricsServiceResponse>::default(),
        ),
    )
    .await
    .map_err(|_| MetricsError::Otlp("OTLP Export RPC timed out".to_owned()))?
    .map_err(|e| MetricsError::Otlp(e.to_string()))?
    .into_inner();
    log_otlp_partial_success(&resp);
    Ok(resp)
}

/// Spawns a background periodic OTLP/gRPC PQ-TLS 1.3 mTLS push loop reusing its HTTP/2 channel
/// until TLS credentials change or an error occurs, with jittered exponential backoff on failure.
pub fn spawn_otlp_push_loop<F>(
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let interval_secs = u64::from(cfg.telemetry.otlp_interval_seconds.max(1));
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        let mut cached_channel: Option<(server::TlsBundleFingerprint, tonic::transport::Channel)> =
            None;
        let mut consecutive_failures = 0u32;
        loop {
            let tick_res = tokio::select! {
                _ = &mut shutdown => break,
                res = async {
                    let raw_ep = cfg
                        .telemetry
                        .otlp_endpoint
                        .as_deref()
                        .ok_or_else(|| MetricsError::Otlp("OTLP endpoint is not configured".to_owned()))?;
                    let endpoint =
                        GatewayEndpoint::parse(raw_ep).map_err(|e| MetricsError::Otlp(e.to_string()))?;
                    let (ca_path, cert_path, key_path, expected_spiffe) = extract_otlp_tls_params(&cfg)?;
                    let fp_ca = ca_path.clone();
                    let fp_cert = cert_path.clone();
                    let fp_key = key_path.clone();
                    let cur_fp = tokio::task::spawn_blocking(move || {
                        server::read_tls_bundle_fingerprint(&fp_ca, &fp_cert, &fp_key)
                    })
                    .await
                    .unwrap_or(None);

                    let channel = match cached_channel.as_ref() {
                        Some((saved_fp, ch)) if saved_fp == &cur_fp && cur_fp.is_some() => ch.clone(),
                        _ => {
                            let client_tls =
                                load_otlp_client_tls(ca_path, cert_path, key_path, expected_spiffe).await?;
                            let ch = connect_mtls_channel(
                                &endpoint,
                                client_tls,
                                None,
                                TransportTimeouts::default(),
                            )
                            .await
                            .map_err(|e| MetricsError::Otlp(e.to_string()))?;
                            cached_channel = Some((cur_fp, ch.clone()));
                            ch
                        }
                    };

                    let cfg_snap = Arc::clone(&cfg);
                    let probe_snap = nvme_probe.clone();
                    let req_msg = tokio::task::spawn_blocking(move || {
                        let snap = collect_metrics_snapshot(&cfg_snap, started_at, probe_snap.as_deref());
                        encode_otlp_request(&snap)
                    })
                    .await
                    .map_err(|e| MetricsError::Otlp(format!("OTLP snapshot task join error: {e}")))?;

                    send_otlp_on_channel(channel, req_msg).await
                } => res,
            };

            let wait = match tick_res {
                Ok(_) => {
                    consecutive_failures = 0;
                    Duration::from_secs(interval_secs)
                }
                Err(err) => {
                    cached_channel = None;
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    tracing::warn!(
                        error = %err,
                        consecutive_failures,
                        "OTLP metrics push failed"
                    );
                    otlp_backoff_with_jitter(consecutive_failures)
                }
            };
            tokio::select! {
                _ = &mut shutdown => break,
                () = tokio::time::sleep(wait) => {}
            }
        }
    })
}
