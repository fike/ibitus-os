// SPDX-License-Identifier: Apache-2.0
//! Bounded pure-Rust hardware health telemetry readers (`NVMe SMART`, `EDAC ECC`, `thermal`) (`maiand`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use ibitus_cotis_rt::dirfs::open_dir_nofollow;
use ibitus_cotis_rt::now_unix_ms;
use quatiara::v0::{EdacEccHealth, GetHardwareHealthResponse, NvmeHealth, ThermalZoneReading};
use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
use serde::Deserialize;

use crate::pstore::list_archived_pstore_crashes;

const MAX_SYSFS_FILE_BYTES: u64 = 64 * 1024;
const MAX_SYSFS_ENTRIES: usize = 256;
const MAX_SYSFS_TOTAL_OPENS: usize = 2048;
const MAX_HW_LABEL_BYTES: usize = 64;

struct SysfsWalkCtx {
    canon_root: PathBuf,
    remaining_opens: usize,
}

impl SysfsWalkCtx {
    fn new(sys_root: &Path) -> Option<Self> {
        Some(Self {
            canon_root: fs::canonicalize(sys_root).ok()?,
            remaining_opens: MAX_SYSFS_TOTAL_OPENS,
        })
    }

    fn take_open(&mut self) -> bool {
        if self.remaining_opens == 0 {
            return false;
        }
        self.remaining_opens = self.remaining_opens.saturating_sub(1);
        true
    }
}

fn is_valid_nvme_ctrl_name(name: &str) -> bool {
    name.strip_prefix("nvme").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 8 && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

fn is_valid_nvme_ns_name(ctrl_name: &str, ns_name: &str) -> bool {
    ns_name
        .strip_prefix(ctrl_name)
        .and_then(|s| s.strip_prefix('n'))
        .is_some_and(|rest| {
            !rest.is_empty() && rest.len() <= 8 && rest.bytes().all(|b| b.is_ascii_digit())
        })
}

fn is_valid_nvme_device_path(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("/dev/nvme") else {
        return false;
    };
    let (ctrl_digits, after_ctrl) = split_leading_digits(rest);
    if ctrl_digits.is_empty() || ctrl_digits.len() > 8 {
        return false;
    }
    if after_ctrl.is_empty() {
        return true;
    }
    let Some(after_n) = after_ctrl.strip_prefix('n') else {
        return false;
    };
    let (ns_digits, after_ns) = split_leading_digits(after_n);
    if ns_digits.is_empty() || ns_digits.len() > 8 {
        return false;
    }
    if after_ns.is_empty() {
        return true;
    }
    let Some(after_p) = after_ns.strip_prefix('p') else {
        return false;
    };
    let (part_digits, tail) = split_leading_digits(after_p);
    !part_digits.is_empty() && part_digits.len() <= 8 && tail.is_empty()
}

fn split_leading_digits(s: &str) -> (&str, &str) {
    let idx = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    s.split_at(idx)
}

fn format_hw_label(dir_name: &str, raw_label: Option<String>) -> String {
    let Some(clean) = raw_label
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_HW_LABEL_BYTES)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty() && s != dir_name)
    else {
        return dir_name.to_owned();
    };
    format!("{dir_name}:{clean}")
}

const fn default_available_spare_percent() -> u64 {
    100
}

/// Optional NVMe SMART log telemetry returned by an [`NvmeProbe`] or synthetic JSON sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NvmeSmartTelemetry {
    /// Optional explicit device path (e.g. `/dev/nvme0n1`).
    #[serde(default)]
    pub device_path: Option<String>,
    /// Percentage of rated NVMe endurance used (`0..=255`).
    #[serde(default)]
    pub percentage_used: u32,
    /// Cumulative unrecovered media and data integrity error count.
    #[serde(default)]
    pub media_errors: u64,
    /// Composite temperature in degrees Celsius when reported by SMART log.
    #[serde(default)]
    pub temperature_celsius: Option<i32>,
    /// Remaining normalized spare capacity percentage (`0..=100`).
    #[serde(default = "default_available_spare_percent")]
    pub available_spare_percent: u64,
    /// Critical warning bitmask/flag reported by controller SMART health log.
    #[serde(default)]
    pub critical_warning: bool,
}

impl Default for NvmeSmartTelemetry {
    fn default() -> Self {
        Self {
            device_path: None,
            percentage_used: 0,
            media_errors: 0,
            temperature_celsius: None,
            available_spare_percent: 100,
            critical_warning: false,
        }
    }
}

/// Pluggable NVMe SMART probe trait allowing unit/integration injection without `unsafe` IOCTL.
pub trait NvmeProbe: Send + Sync {
    /// Queries SMART telemetry for a controller name (e.g. `"nvme0"`).
    fn probe_smart(&self, controller_name: &str) -> Option<NvmeSmartTelemetry>;
}

/// Reads NVMe controller health from `<sys_root>/class/nvme/nvme*`, `<sys_root>/run/ibitus/nvme-smart/*.json`,
/// `hwmon*/temp*_input`, and optional [`NvmeProbe`].
#[must_use]
pub fn read_nvme_health(sys_root: &Path, probe: Option<&dyn NvmeProbe>) -> Vec<NvmeHealth> {
    let Some(mut ctx) = SysfsWalkCtx::new(sys_root) else {
        return Vec::new();
    };
    read_nvme_health_with_ctx(&mut ctx, probe)
}

fn read_nvme_health_with_ctx(
    ctx: &mut SysfsWalkCtx,
    probe: Option<&dyn NvmeProbe>,
) -> Vec<NvmeHealth> {
    let mut json_sidecars = read_nvme_smart_sidecars(ctx);
    let mut controllers: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();

    if let Some(nvme_class_dir) = resolve_confined_dir(&ctx.canon_root, &["class", "nvme"]) {
        for (name, dir) in list_confined_subdirs(&nvme_class_dir, &ctx.canon_root, "nvme") {
            if is_valid_nvme_ctrl_name(&name) {
                controllers.insert(name, Some(dir));
            }
        }
    }
    for name in json_sidecars.keys() {
        controllers.entry(name.clone()).or_insert(None);
    }

    let mut out = Vec::with_capacity(controllers.len());
    for (ctrl_name, ctrl_dir_opt) in controllers {
        let smart = probe
            .and_then(|p| p.probe_smart(&ctrl_name))
            .or_else(|| json_sidecars.remove(&ctrl_name));

        let mut device_path = smart
            .as_ref()
            .and_then(|s| s.device_path.as_deref())
            .map(str::trim)
            .filter(|p| is_valid_nvme_device_path(p))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("/dev/{ctrl_name}"));

        let mut critical_warning = smart.as_ref().is_some_and(|s| s.critical_warning);
        let mut temp_c = smart.as_ref().and_then(|s| s.temperature_celsius);

        if let Some(ctrl_dir) = ctrl_dir_opt.as_deref() {
            if !smart
                .as_ref()
                .and_then(|s| s.device_path.as_deref())
                .map(str::trim)
                .is_some_and(is_valid_nvme_device_path)
                && let Some(ns) = find_first_namespace(ctrl_dir, &ctx.canon_root, &ctrl_name)
            {
                device_path = format!("/dev/{ns}");
            }
            if let Ok(ctrl_fd) = open_dir_nofollow(ctrl_dir)
                && let Some(state) = read_sysfs_string_at(ctx, ctrl_fd.as_fd(), "state")
                && state.trim() != "live"
            {
                critical_warning = true;
            }
            if temp_c.is_none() {
                temp_c = read_nvme_hwmon_temp_c(ctx, ctrl_dir);
            }
        }

        let (percentage_used, media_errors, available_spare_percent) = match smart {
            Some(s) => (
                s.percentage_used.min(255),
                s.media_errors,
                s.available_spare_percent.min(100),
            ),
            None => (0, 0, 100),
        };

        out.push(NvmeHealth {
            device_path,
            percentage_used,
            media_errors,
            temperature_celsius: temp_c.unwrap_or(0),
            available_spare_percent,
            critical_warning,
        });
    }

    out.sort_by(|a, b| a.device_path.cmp(&b.device_path));
    out
}

/// Reads EDAC memory controller ECC error counters from `<sys_root>/devices/system/edac/mc/mc*`.
#[must_use]
pub fn read_edac_health(sys_root: &Path) -> Vec<EdacEccHealth> {
    let Some(mut ctx) = SysfsWalkCtx::new(sys_root) else {
        return Vec::new();
    };
    read_edac_health_with_ctx(&mut ctx)
}

fn read_edac_health_with_ctx(ctx: &mut SysfsWalkCtx) -> Vec<EdacEccHealth> {
    let Some(mc_root) = resolve_confined_dir(&ctx.canon_root, &["devices", "system", "edac", "mc"])
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (dir_name, mc_dir) in list_confined_subdirs(&mc_root, &ctx.canon_root, "mc") {
        let Ok(mc_fd) = open_dir_nofollow(&mc_dir) else {
            continue;
        };
        let label = read_sysfs_string_at(ctx, mc_fd.as_fd(), "mc_name");
        let controller_name = format_hw_label(&dir_name, label);
        let corrected_errors = read_sysfs_u64_at(ctx, mc_fd.as_fd(), "ce_count").unwrap_or(0);
        let uncorrected_errors = read_sysfs_u64_at(ctx, mc_fd.as_fd(), "ue_count").unwrap_or(0);
        out.push(EdacEccHealth {
            controller_name,
            corrected_errors,
            uncorrected_errors,
        });
    }
    out.sort_by(|a, b| a.controller_name.cmp(&b.controller_name));
    out
}

/// Reads thermal zone temperatures and critical trip points from `<sys_root>/class/thermal/thermal_zone*`.
#[must_use]
pub fn read_thermal_zones(sys_root: &Path) -> Vec<ThermalZoneReading> {
    let Some(mut ctx) = SysfsWalkCtx::new(sys_root) else {
        return Vec::new();
    };
    read_thermal_zones_with_ctx(&mut ctx)
}

fn read_thermal_zones_with_ctx(ctx: &mut SysfsWalkCtx) -> Vec<ThermalZoneReading> {
    let Some(thermal_root) = resolve_confined_dir(&ctx.canon_root, &["class", "thermal"]) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (dir_name, zone_dir) in
        list_confined_subdirs(&thermal_root, &ctx.canon_root, "thermal_zone")
    {
        let Ok(zone_fd) = open_dir_nofollow(&zone_dir) else {
            continue;
        };
        let label = read_sysfs_string_at(ctx, zone_fd.as_fd(), "type");
        let zone_name = format_hw_label(&dir_name, label);
        let temperature_millicelsius = read_sysfs_i32_at(ctx, zone_fd.as_fd(), "temp").unwrap_or(0);
        let critical_trip_millicelsius =
            read_critical_trip_millicelsius(ctx, &zone_dir, zone_fd.as_fd());
        out.push(ThermalZoneReading {
            zone_name,
            temperature_millicelsius,
            critical_trip_millicelsius,
        });
    }
    out.sort_by(|a, b| a.zone_name.cmp(&b.zone_name));
    out
}

/// Collects a full [`GetHardwareHealthResponse`] snapshot combining sysfs probes and archived
/// `pstore` crash metadata.
#[must_use]
pub fn collect_hardware_health(
    sys_root: &Path,
    state_dir: &Path,
    probe: Option<&dyn NvmeProbe>,
) -> GetHardwareHealthResponse {
    let (nvme_devices, edac_controllers, thermal_zones) = match SysfsWalkCtx::new(sys_root) {
        Some(mut ctx) => (
            read_nvme_health_with_ctx(&mut ctx, probe),
            read_edac_health_with_ctx(&mut ctx),
            read_thermal_zones_with_ctx(&mut ctx),
        ),
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    let pstore_entries = list_archived_pstore_crashes(state_dir).unwrap_or_else(|err| {
        tracing::warn!(error = %err, "failed listing archived pstore crashes");
        Vec::new()
    });
    GetHardwareHealthResponse {
        nvme_devices,
        edac_controllers,
        thermal_zones,
        pstore_entries,
        sampled_unix_ms: now_unix_ms(),
    }
}

fn read_nvme_smart_sidecars(ctx: &mut SysfsWalkCtx) -> BTreeMap<String, NvmeSmartTelemetry> {
    let mut map = BTreeMap::new();
    let Some(smart_dir) = resolve_confined_dir(&ctx.canon_root, &["run", "ibitus", "nvme-smart"])
    else {
        return map;
    };
    let Ok(smart_fd) = open_dir_nofollow(&smart_dir) else {
        return map;
    };
    let Ok(entries) = fs::read_dir(&smart_dir) else {
        return map;
    };
    let mut names = Vec::new();
    for entry in entries.flatten().take(MAX_SYSFS_ENTRIES) {
        let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if fname.ends_with(".json") {
            names.push(fname);
        }
    }
    names.sort();
    for fname in names {
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_nvme_ctrl_name(stem) {
            continue;
        }
        let Some(raw) = read_sysfs_string_at(ctx, smart_fd.as_fd(), &fname) else {
            continue;
        };
        if let Ok(parsed) = serde_json::from_str::<NvmeSmartTelemetry>(&raw) {
            if parsed.percentage_used > 255 || parsed.available_spare_percent > 100 {
                tracing::warn!(
                    controller = %stem,
                    percentage_used = parsed.percentage_used,
                    available_spare_percent = parsed.available_spare_percent,
                    "ignoring out-of-range NVMe SMART sidecar percentages"
                );
                continue;
            }
            map.insert(stem.to_owned(), parsed);
        }
    }
    map
}

fn find_first_namespace(ctrl_dir: &Path, canon_root: &Path, ctrl_name: &str) -> Option<String> {
    let ns_prefix = format!("{ctrl_name}n");
    let mut candidates: Vec<(u32, String)> =
        list_confined_subdirs(ctrl_dir, canon_root, &ns_prefix)
            .into_iter()
            .filter_map(|(name, _)| {
                if !is_valid_nvme_ns_name(ctrl_name, &name) {
                    return None;
                }
                let num = name.strip_prefix(&ns_prefix)?.parse::<u32>().ok()?;
                Some((num, name))
            })
            .collect();
    candidates.sort_by_key(|(num, _)| *num);
    candidates.into_iter().next().map(|(_, name)| name)
}

fn read_nvme_hwmon_temp_c(ctx: &mut SysfsWalkCtx, ctrl_dir: &Path) -> Option<i32> {
    let hwmons = list_confined_subdirs(ctrl_dir, &ctx.canon_root, "hwmon");
    for (_, hwmon_dir) in hwmons {
        if ctx.remaining_opens == 0 {
            return None;
        }
        let Ok(hwmon_fd) = open_dir_nofollow(&hwmon_dir) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&hwmon_dir) else {
            continue;
        };
        let mut temp_files = Vec::new();
        for entry in entries.flatten().take(MAX_SYSFS_ENTRIES) {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("temp")
                && name.ends_with("_input")
            {
                temp_files.push(name.to_owned());
            }
        }
        temp_files.sort();
        for fname in temp_files {
            if ctx.remaining_opens == 0 {
                return None;
            }
            if let Some(milli) = read_sysfs_i32_at(ctx, hwmon_fd.as_fd(), &fname) {
                return Some(milli / 1000);
            }
        }
    }
    None
}

fn read_critical_trip_millicelsius(
    ctx: &mut SysfsWalkCtx,
    zone_dir: &Path,
    zone_fd: std::os::fd::BorrowedFd<'_>,
) -> i32 {
    let Ok(entries) = fs::read_dir(zone_dir) else {
        return 0;
    };
    let mut trip_indices: Vec<u32> = Vec::new();
    for entry in entries.flatten().take(MAX_SYSFS_ENTRIES) {
        let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(rest) = fname.strip_prefix("trip_point_")
            && let Some(idx) = rest.strip_suffix("_type")
            && !idx.is_empty()
            && idx.bytes().all(|b| b.is_ascii_digit())
            && let Ok(num) = idx.parse::<u32>()
        {
            trip_indices.push(num);
        }
    }
    trip_indices.sort_unstable();
    for idx in trip_indices {
        if ctx.remaining_opens == 0 {
            return 0;
        }
        let type_name = format!("trip_point_{idx}_type");
        if let Some(tp_type) = read_sysfs_string_at(ctx, zone_fd, &type_name)
            && tp_type.trim() == "critical"
        {
            let temp_name = format!("trip_point_{idx}_temp");
            if let Some(temp) = read_sysfs_i32_at(ctx, zone_fd, &temp_name) {
                return temp;
            }
        }
    }
    0
}

fn resolve_confined_dir(canon_root: &Path, segments: &[&str]) -> Option<PathBuf> {
    let mut cur = canon_root.to_path_buf();
    for seg in segments {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
            || seg.contains('\0')
        {
            return None;
        }
        cur.push(seg);
        let canon = fs::canonicalize(&cur).ok()?;
        if !canon.starts_with(canon_root) || !canon.is_dir() {
            return None;
        }
        cur = canon;
    }
    Some(cur)
}

fn list_confined_subdirs(parent: &Path, canon_root: &Path, prefix: &str) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten().take(MAX_SYSFS_ENTRIES) {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(prefix) || name == "." || name == ".." {
            continue;
        }
        let Ok(canon) = fs::canonicalize(entry.path()) else {
            continue;
        };
        if !canon.starts_with(canon_root) || !canon.is_dir() {
            continue;
        }
        out.push((name, canon));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn read_sysfs_string_at(
    ctx: &mut SysfsWalkCtx,
    dirfd: std::os::fd::BorrowedFd<'_>,
    name: &str,
) -> Option<String> {
    if !ctx.take_open() {
        return None;
    }
    let fd = openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    let mut raw = String::new();
    File::from(fd)
        .take(MAX_SYSFS_FILE_BYTES)
        .read_to_string(&mut raw)
        .ok()?;
    Some(raw)
}

fn read_sysfs_u64_at(
    ctx: &mut SysfsWalkCtx,
    dirfd: std::os::fd::BorrowedFd<'_>,
    name: &str,
) -> Option<u64> {
    read_sysfs_string_at(ctx, dirfd, name)?
        .trim()
        .parse::<u64>()
        .ok()
}

fn read_sysfs_i32_at(
    ctx: &mut SysfsWalkCtx,
    dirfd: std::os::fd::BorrowedFd<'_>,
    name: &str,
) -> Option<i32> {
    read_sysfs_string_at(ctx, dirfd, name)?
        .trim()
        .parse::<i32>()
        .ok()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    struct MockProbe;
    impl NvmeProbe for MockProbe {
        fn probe_smart(&self, controller_name: &str) -> Option<NvmeSmartTelemetry> {
            (controller_name == "nvme1").then(|| NvmeSmartTelemetry {
                device_path: Some("/dev/nvme1n1".to_owned()),
                percentage_used: 12,
                media_errors: 3,
                temperature_celsius: Some(47),
                available_spare_percent: 85,
                critical_warning: true,
            })
        }
    }

    #[test]
    fn parses_nvme_edac_thermal_and_rejects_symlinks_escaping_sys_root() {
        let dir = tempdir().unwrap();
        let sys_root = dir.path().join("sys");
        let state_dir = dir.path().join("state");

        // Real-style NVMe controller with namespace + hwmon + state + sidecar JSON.
        let nvme0 = sys_root.join("devices/pci0/nvme0");
        fs::create_dir_all(nvme0.join("nvme0n1")).unwrap();
        fs::create_dir_all(nvme0.join("hwmon0")).unwrap();
        fs::write(nvme0.join("state"), "live\n").unwrap();
        fs::write(nvme0.join("hwmon0/temp1_input"), "39000\n").unwrap();
        fs::create_dir_all(sys_root.join("class/nvme")).unwrap();
        std::os::unix::fs::symlink(&nvme0, sys_root.join("class/nvme/nvme0")).unwrap();

        fs::create_dir_all(sys_root.join("run/ibitus/nvme-smart")).unwrap();
        fs::write(
            sys_root.join("run/ibitus/nvme-smart/nvme0.json"),
            r#"{"percentage_used":5,"media_errors":0,"available_spare_percent":99,"critical_warning":false}"#,
        )
        .unwrap();
        // Dotfile sidecar (.json) must be skipped so `/dev/` is never synthesized.
        fs::write(
            sys_root.join("run/ibitus/nvme-smart/.json"),
            r#"{"percentage_used":99,"media_errors":9,"available_spare_percent":1,"critical_warning":true}"#,
        )
        .unwrap();

        // Probe-backed NVMe controller and degraded NVMe controller via state != live.
        let nvme1 = sys_root.join("class/nvme/nvme1");
        fs::create_dir_all(&nvme1).unwrap();
        let nvme2 = sys_root.join("class/nvme/nvme2");
        fs::create_dir_all(&nvme2).unwrap();
        fs::write(nvme2.join("state"), "resetting\n").unwrap();

        // EDAC MC0.
        let mc0 = sys_root.join("devices/system/edac/mc/mc0");
        fs::create_dir_all(&mc0).unwrap();
        fs::write(mc0.join("mc_name"), "imc0\n").unwrap();
        fs::write(mc0.join("ce_count"), "4\n").unwrap();
        fs::write(mc0.join("ue_count"), "1\n").unwrap();

        // Thermal zone0 (symlink within sys_root like real Linux) + escaping symlink rejected.
        let tz0 = sys_root.join("devices/virtual/thermal/thermal_zone0");
        fs::create_dir_all(&tz0).unwrap();
        fs::write(tz0.join("type"), "x86_pkg_temp\n").unwrap();
        fs::write(tz0.join("temp"), "62500\n").unwrap();
        fs::write(tz0.join("trip_point_0_type"), "passive\n").unwrap();
        fs::write(tz0.join("trip_point_0_temp"), "85000\n").unwrap();
        fs::write(tz0.join("trip_point_1_type"), "critical\n").unwrap();
        fs::write(tz0.join("trip_point_1_temp"), "105000\n").unwrap();
        fs::create_dir_all(sys_root.join("class/thermal")).unwrap();
        std::os::unix::fs::symlink(&tz0, sys_root.join("class/thermal/thermal_zone0")).unwrap();

        let outside = dir.path().join("outside_zone");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("type"), "escaped\n").unwrap();
        fs::write(outside.join("temp"), "99999\n").unwrap();
        std::os::unix::fs::symlink(&outside, sys_root.join("class/thermal/thermal_zone9")).unwrap();

        // Symlinked leaf file under tz0 is refused by O_NOFOLLOW.
        let tz1 = sys_root.join("class/thermal/thermal_zone1");
        fs::create_dir_all(&tz1).unwrap();
        fs::write(tz1.join("type"), "pch\n").unwrap();
        let outside_temp = dir.path().join("outside_temp");
        fs::write(&outside_temp, "123456\n").unwrap();
        std::os::unix::fs::symlink(&outside_temp, tz1.join("temp")).unwrap();

        let health = collect_hardware_health(&sys_root, &state_dir, Some(&MockProbe));
        assert_eq!(health.nvme_devices.len(), 3);
        let d0 = health
            .nvme_devices
            .iter()
            .find(|d| d.device_path == "/dev/nvme0n1")
            .unwrap();
        assert_eq!(d0.temperature_celsius, 39);
        assert_eq!(d0.percentage_used, 5);
        assert_eq!(d0.available_spare_percent, 99);
        assert!(!d0.critical_warning);

        let d1 = health
            .nvme_devices
            .iter()
            .find(|d| d.device_path == "/dev/nvme1n1")
            .unwrap();
        assert_eq!(d1.media_errors, 3);
        assert_eq!(d1.temperature_celsius, 47);
        assert!(d1.critical_warning);

        let d2 = health
            .nvme_devices
            .iter()
            .find(|d| d.device_path == "/dev/nvme2")
            .unwrap();
        assert!(d2.critical_warning);
        assert_eq!(d2.available_spare_percent, 100);

        assert_eq!(health.edac_controllers.len(), 1);
        assert_eq!(health.edac_controllers[0].controller_name, "mc0:imc0");
        assert_eq!(health.edac_controllers[0].corrected_errors, 4);
        assert_eq!(health.edac_controllers[0].uncorrected_errors, 1);

        assert_eq!(health.thermal_zones.len(), 2);
        let z0 = health
            .thermal_zones
            .iter()
            .find(|z| z.zone_name == "thermal_zone0:x86_pkg_temp")
            .unwrap();
        assert_eq!(z0.temperature_millicelsius, 62_500);
        assert_eq!(z0.critical_trip_millicelsius, 105_000);
        let z1 = health
            .thermal_zones
            .iter()
            .find(|z| z.zone_name == "thermal_zone1:pch")
            .unwrap();
        assert_eq!(z1.temperature_millicelsius, 0);

        // Numeric trip_point sorting (2 before 10), invalid sidecar rejection, and percentage caps.
        let tz2 = sys_root.join("class/thermal/thermal_zone2");
        fs::create_dir_all(&tz2).unwrap();
        fs::write(tz2.join("type"), "nvme_zone\n").unwrap();
        fs::write(tz2.join("temp"), "50000\n").unwrap();
        fs::write(tz2.join("trip_point_10_type"), "critical\n").unwrap();
        fs::write(tz2.join("trip_point_10_temp"), "99000\n").unwrap();
        fs::write(tz2.join("trip_point_2_type"), "critical\n").unwrap();
        fs::write(tz2.join("trip_point_2_temp"), "88000\n").unwrap();
        let zones = read_thermal_zones(&sys_root);
        let z2 = zones
            .iter()
            .find(|z| z.zone_name == "thermal_zone2:nvme_zone")
            .unwrap();
        assert_eq!(z2.critical_trip_millicelsius, 88_000);

        fs::write(
            sys_root.join("run/ibitus/nvme-smart/bad_stem.json"),
            r#"{"percentage_used":10}"#,
        )
        .unwrap();
        fs::write(
            sys_root.join("run/ibitus/nvme-smart/nvme9.json"),
            r#"{"percentage_used":300,"available_spare_percent":100}"#,
        )
        .unwrap();
        let nvmes = read_nvme_health(&sys_root, None);
        assert!(!nvmes.iter().any(|n| n.device_path.contains("bad_stem")));
        assert!(!nvmes.iter().any(|n| n.device_path.contains("nvme9")));
    }
}
