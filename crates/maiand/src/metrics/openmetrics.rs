// SPDX-License-Identifier: Apache-2.0
//! OpenMetrics 1.0 text exposition encoder and label escaping.

use super::*;

pub(super) fn push_bounded_line(out: &mut String, line: &str) -> bool {
    const EOF_LEN: usize = 6; // "# EOF\n"
    let budget = MAX_OPENMETRICS_PAYLOAD_BYTES.saturating_sub(EOF_LEN);
    if out.len().saturating_add(line.len()) > budget {
        return false;
    }
    out.push_str(line);
    true
}

/// Encodes `snapshot` into an OpenMetrics 1.0 text exposition bounded by
/// `MAX_OPENMETRICS_PAYLOAD_BYTES` and terminated by `# EOF\n`.
#[must_use]
pub fn encode_openmetrics(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let node_lbl = escape_om_label(&snapshot.node_id);
    let td_lbl = escape_om_label(&snapshot.trust_domain);
    let cotes: &[CotisMetrics] = &snapshot.cotes[..snapshot.cotes.len().min(MAX_METRICS_COTES)];
    let nvme_devices: &[NvmeHealth] =
        &snapshot.nvme_devices[..snapshot.nvme_devices.len().min(MAX_METRICS_NVME_DEVICES)];
    let edac_controllers: &[EdacEccHealth] = &snapshot.edac_controllers[..snapshot
        .edac_controllers
        .len()
        .min(MAX_METRICS_EDAC_CONTROLLERS)];
    let thermal_zones: &[ThermalZoneReading] =
        &snapshot.thermal_zones[..snapshot.thermal_zones.len().min(MAX_METRICS_THERMAL_ZONES)];

    let line = format!(
        "# HELP ibitus_node_uptime_seconds Uptime of maiand observability daemon in seconds.\n# TYPE ibitus_node_uptime_seconds gauge\nibitus_node_uptime_seconds{{node_id=\"{node_lbl}\",trust_domain=\"{td_lbl}\"}} {}\n",
        format_om_f64(snapshot.uptime_seconds, 3)
    );
    let mut line = line;
    let _ = push_bounded_line(&mut out, &line);

    line.clear();
    let _ = writeln!(
        line,
        "# HELP ibitus_pstore_crashes_archived Archived redacted kernel pstore crash entries.\n# TYPE ibitus_pstore_crashes_archived gauge\nibitus_pstore_crashes_archived{{node_id=\"{node_lbl}\"}} {}",
        snapshot.pstore_crash_count
    );
    let _ = push_bounded_line(&mut out, &line);

    let mut full = true;
    if !cotes.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_cotis_processes Running process count per Cotis.\n# TYPE ibitus_cotis_processes gauge\n",
        );
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_processes{{cotis_id=\"{lbl}\"}} {}",
                c.process_count
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_rss_bytes Summed resident memory (RSS) in bytes per Cotis.\n# TYPE ibitus_cotis_rss_bytes gauge\n",
            );
        }
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_rss_bytes{{cotis_id=\"{lbl}\"}} {}",
                c.rss_bytes
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_open_fds Summed open file descriptors per Cotis.\n# TYPE ibitus_cotis_open_fds gauge\n",
            );
        }
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_open_fds{{cotis_id=\"{lbl}\"}} {}",
                c.open_fds
            );
            full = push_bounded_line(&mut out, &line);
        }

        let cgroup_cotes: Vec<&CotisMetrics> = cotes
            .iter()
            .filter(|c| c.memory_current_bytes.is_some())
            .collect();
        if !cgroup_cotes.is_empty() && full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_memory_current_bytes Cgroup v2 memory.current in bytes.\n# TYPE ibitus_cotis_memory_current_bytes gauge\n",
            );
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(mem) = c.memory_current_bytes {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_memory_current_bytes{{cotis_id=\"{lbl}\"}} {mem}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_cpu_usage_seconds Cgroup v2 cumulative CPU time in seconds.\n# TYPE ibitus_cotis_cpu_usage_seconds counter\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(us) = c.cpu_usage_micros {
                    let lbl = escape_om_label(&c.cotis_id);
                    let secs = (us as f64) / 1_000_000.0;
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_cpu_usage_seconds_total{{cotis_id=\"{lbl}\"}} {}",
                        format_om_f64(secs, 6)
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_pids_current Cgroup v2 active PIDs per Cotis.\n# TYPE ibitus_cotis_pids_current gauge\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(pids) = c.pids_current {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_pids_current{{cotis_id=\"{lbl}\"}} {pids}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_oom_kills Cgroup v2 cumulative OOM kill count.\n# TYPE ibitus_cotis_oom_kills counter\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(oom) = c.oom_kills {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_oom_kills_total{{cotis_id=\"{lbl}\"}} {oom}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }
        }
    }

    if !nvme_devices.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_nvme_temperature_celsius NVMe controller composite temperature in Celsius.\n# TYPE ibitus_nvme_temperature_celsius gauge\n",
        );
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_temperature_celsius{{device=\"{lbl}\"}} {}",
                d.temperature_celsius
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_percentage_used NVMe SMART percentage used.\n# TYPE ibitus_nvme_percentage_used gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_percentage_used{{device=\"{lbl}\"}} {}",
                d.percentage_used
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_available_spare_percent NVMe SMART available spare percentage.\n# TYPE ibitus_nvme_available_spare_percent gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_available_spare_percent{{device=\"{lbl}\"}} {}",
                d.available_spare_percent
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_media_errors NVMe cumulative media/data integrity errors.\n# TYPE ibitus_nvme_media_errors counter\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_media_errors_total{{device=\"{lbl}\"}} {}",
                d.media_errors
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_critical_warning NVMe critical health warning flag (1=active).\n# TYPE ibitus_nvme_critical_warning gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            let val = u8::from(d.critical_warning);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_critical_warning{{device=\"{lbl}\"}} {val}"
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    if !edac_controllers.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_edac_corrected_errors EDAC corrected ECC memory errors.\n# TYPE ibitus_edac_corrected_errors counter\n",
        );
        for mc in edac_controllers {
            if !full {
                break;
            }
            let lbl = escape_om_label(&mc.controller_name);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_edac_corrected_errors_total{{controller=\"{lbl}\"}} {}",
                mc.corrected_errors
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_edac_uncorrected_errors EDAC uncorrected ECC memory errors.\n# TYPE ibitus_edac_uncorrected_errors counter\n",
            );
        }
        for mc in edac_controllers {
            if !full {
                break;
            }
            let lbl = escape_om_label(&mc.controller_name);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_edac_uncorrected_errors_total{{controller=\"{lbl}\"}} {}",
                mc.uncorrected_errors
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    if !thermal_zones.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_thermal_zone_temperature_celsius Thermal zone temperature in Celsius.\n# TYPE ibitus_thermal_zone_temperature_celsius gauge\n",
        );
        for z in thermal_zones {
            if !full {
                break;
            }
            let lbl = escape_om_label(&z.zone_name);
            let deg_c = f64::from(z.temperature_millicelsius) / 1000.0;
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_thermal_zone_temperature_celsius{{zone=\"{lbl}\"}} {}",
                format_om_f64(deg_c, 3)
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    out.push_str("# EOF\n");
    out
}

pub(super) fn format_om_f64(val: f64, precision: usize) -> String {
    if val.is_nan() {
        "NaN".to_owned()
    } else if val.is_infinite() {
        if val.is_sign_positive() {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        }
    } else {
        format!("{val:.precision$}")
    }
}

pub(super) fn escape_om_label(raw: &str) -> String {
    let clipped = truncate_utf8(raw, MAX_METRIC_LABEL_BYTES);
    let mut out = String::with_capacity(clipped.len());
    for ch in clipped.chars() {
        let escaped = match ch {
            '\\' => "\\\\",
            '"' => "\\\"",
            '\n' => "\\n",
            c if c.is_control() => " ",
            c => {
                if out.len().saturating_add(c.len_utf8()) > MAX_METRIC_LABEL_BYTES {
                    break;
                }
                out.push(c);
                continue;
            }
        };
        if out.len().saturating_add(escaped.len()) > MAX_METRIC_LABEL_BYTES {
            break;
        }
        out.push_str(escaped);
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust OTLP/gRPC (`opentelemetry.proto.collector.metrics.v1`) prost AST
// ---------------------------------------------------------------------------
