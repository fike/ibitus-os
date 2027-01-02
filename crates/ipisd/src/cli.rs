// SPDX-License-Identifier: Apache-2.0
//! Command-line flag parser, `--cotis-exec` privilege dropper, and PID 1 entry runner for `ipisd`.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nix::sys::signal::SigSet;
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::Errno;
use rustix::process::{Gid, Uid, geteuid, getpid, setsid};
use rustix::thread::{
    CapabilitiesSecureBits, CapabilitySet, CapabilitySets, capabilities,
    capability_is_in_bounding_set, clear_ambient_capability_set,
    configure_capability_in_ambient_set, remove_capability_from_bounding_set, set_capabilities,
    set_capabilities_secure_bits, set_keep_capabilities, set_no_new_privs, set_thread_groups,
    set_thread_res_gid, set_thread_res_uid,
};

use crate::bootstrap::{
    EfivarMountOutcome, EspMountOutcome, LuksMountOptions, MountRecoverySpec, PowerAction,
    StateMountOutcome, apply_sysctls_to_root, check_power_request_owned, disable_ctrl_alt_del,
    ensure_runtime_dirs, execute_host_power_action_with_recovery, execute_mounts, is_pid_one,
    mount_efivarfs_readonly, mount_esp_partition, mount_state_partition_with_luks,
    prepare_cotis_runtime_ownership,
};
use crate::confinement::{
    LandlockOutcome, apply_cotis_landlock, apply_cotis_seccomp_for_cotis,
    derive_cotis_landlock_profile,
};
use crate::day0::{
    DEFAULT_DAY0_BOOTSTRAP_PATH, DEFAULT_DAY0_CONSUMED_MARKER_PATH, DEFAULT_DAY0_STATUS_PATH,
    DEFAULT_DAY0_TRUST_ANCHORS_PATH, DEFAULT_EFI_DAY0_SEED_PATH, DEFAULT_SMBIOS_OEM_DIR,
    discover_and_verify_day0_seed_with_replay_guard, now_unix_ms,
};
use crate::event_loop::{Pid1EventLoop, SignalAction, compute_next_timer};
use crate::gpt::resolve_gpt_partition_by_name;
use crate::luks::{
    DEFAULT_AROND_PCR_POLICY_PATH, DEFAULT_LUKS_SEALED_BLOB_PATH, DEFAULT_PCR_POLICY_PATH,
    DEFAULT_STATE_MAPPER_NAME, DEFAULT_TPM_DEVICE, FileTpmTransport, TpmWireTransport,
    send_tpm2_startup_clear, stage_arond_pcr_policy_bundle,
};
use crate::manifest::validate_exec_path;
use crate::reset::{
    DEFAULT_RESET_REQUEST_PATH, HostResetConfig, check_reset_request_owned,
    execute_privileged_reset_with_pet,
};
use crate::runtime_mounts::provision_cni_kubelet_runtime_mounts;
use crate::watchdog::{
    DEFAULT_WATCHDOG_DEVICE, DEFAULT_WATCHDOG_PET_INTERVAL_MS, DEFAULT_WATCHDOG_STATUS_PATH,
    LinuxWatchdog, WatchdogFeeder, write_unavailable_watchdog_status,
};
use crate::{
    BootPlan, CgroupV2Manager, ProcessDriver, RustixProcessDriver, Supervisor, SupervisorConfig,
    SystemManifest,
};

const DEFAULT_MANIFEST_PRIMARY: &str = "/usr/lib/ibitus/system-cotes.toml";
const DEFAULT_MANIFEST_FALLBACK: &str = "/etc/ibitus/system-cotes.toml";
const DEFAULT_ESP_DEVICE: &str = "/dev/vda1";
const DEFAULT_STATE_DEVICE: &str = "/dev/vda6";
/// Default public TPM 2.0 Endorsement Key JSON exported by `ipisd` (`0644`).
pub const DEFAULT_TPM_EK_PATH: &str = "/run/ibitus/tpm-ek.json";
/// Default Day-0 Maintenance Mode marker path inside `oquenad`'s Landlock-writable dir.
pub const DEFAULT_OQUENAD_MAINTENANCE_MARKER_PATH: &str = "/run/ibitus/oquenad/maintenance.mode";
const CAP_LAST_CAP_PATH: &str = "/proc/sys/kernel/cap_last_cap";
const MAX_CAP_BIT: u32 = 63;

#[derive(Debug, PartialEq, Eq)]
struct CliConfig {
    manifest_path: PathBuf,
    esp_device: PathBuf,
    esp_device_explicit: bool,
    state_device: PathBuf,
    state_device_explicit: bool,
    day0_seed: PathBuf,
    day0_anchors: PathBuf,
    watchdog_device: PathBuf,
    require_watchdog: bool,
    require_luks2: bool,
    luks_sealed_blob: PathBuf,
    pcr_policy: PathBuf,
    pisasud_uid: Option<u32>,
    maintenance_if_unprovisioned: bool,
    maintenance_marker: PathBuf,
    dry_run: bool,
    allow_ephemeral_state: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct CotisExecConfig {
    cgroup_procs: Option<PathBuf>,
    uid: Option<u32>,
    gid: Option<u32>,
    supplementary_gids: Vec<u32>,
    desired_caps: CapabilitySet,
    landlock_ro: Vec<PathBuf>,
    landlock_rw: Vec<PathBuf>,
    command: Vec<String>,
}

fn resolve_default_manifest_path(primary: &Path, fallback: &Path) -> PathBuf {
    if primary.exists() {
        primary.to_path_buf()
    } else {
        fallback.to_path_buf()
    }
}

const IPISD_HELP_TEXT: &str = "\
ipisd — Minimalist synchronous PID 1 supervisor for IbitusOS

Usage:
  ipisd [OPTIONS]
  ipisd --cotis-exec [--cgroup-procs <PATH>] [--uid <N>] [--gid <N>] [--sup-gid <N>]... [--cap <NAME>]... -- <EXEC> [ARGS...]

Options:
      --manifest <PATH>           TOML SystemManifest path (default: /usr/lib/ibitus/system-cotes.toml)
      --esp-device <DEV>          EFI System Partition device (default: /dev/vda1)
      --state-device <DEV>        State block device (default: /dev/vda6)
      --allow-ephemeral-state     Allow tmpfs fallback when --state-device is absent
      --day0-seed <PATH>          Signed Day-0 seed path
      --day0-anchors <PATH>       Day-0 Ed25519 trust anchor keyring path
      --watchdog-device <PATH>    Hardware watchdog device (default: /dev/watchdog)
      --require-watchdog          Fail closed if hardware watchdog cannot be opened
      --require-luks2             Require TPM2-sealed LUKS2 state unlock
      --luks-sealed-blob <PATH>   TPM2-sealed LUKS2 key blob path
      --pcr-policy <PATH>         Signed PCR policy bundle JSON path (default: /boot/efi/EFI/ibitus/pcr-policy.json)
      --pisasud-uid <UID>         Authorized pisasud UID for power requests
      --maintenance-if-unprovisioned
                                  Enter Day-0 Maintenance Mode when unprovisioned without Day-0 seed
      --maintenance-marker <PATH> Maintenance Mode marker path (default: /run/ibitus/oquenad/maintenance.mode)
      --dry-run, --validate-manifest
                                  Validate manifest without requiring PID 1
  -h, --help                      Print this help message and exit
  -V, --version                   Print version information and exit
";

const IPISD_VERSION_TEXT: &str = concat!("ipisd ", env!("CARGO_PKG_VERSION"), "\n");

enum CliAction {
    Run(Box<CliConfig>),
    Help,
    Version,
}

fn write_stdout_ignore_broken_pipe(text: &str) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(format!("stdout write error: {err}")),
    }
}

fn parse_cli_action(args: &[String], primary: &Path, fallback: &Path) -> Result<CliAction, String> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut esp_device = PathBuf::from(DEFAULT_ESP_DEVICE);
    let mut esp_device_explicit = false;
    let mut state_device = PathBuf::from(DEFAULT_STATE_DEVICE);
    let mut state_device_explicit = false;
    let mut day0_seed = PathBuf::from(DEFAULT_EFI_DAY0_SEED_PATH);
    let mut day0_anchors = PathBuf::from(DEFAULT_DAY0_TRUST_ANCHORS_PATH);
    let mut watchdog_device = PathBuf::from(DEFAULT_WATCHDOG_DEVICE);
    let mut require_watchdog = false;
    let mut require_luks2 = false;
    let mut luks_sealed_blob = PathBuf::from(DEFAULT_LUKS_SEALED_BLOB_PATH);
    let mut pcr_policy = PathBuf::from(DEFAULT_PCR_POLICY_PATH);
    let mut pisasud_uid: Option<u32> = None;
    let mut maintenance_if_unprovisioned = false;
    let mut maintenance_marker = PathBuf::from(DEFAULT_OQUENAD_MAINTENANCE_MARKER_PATH);
    let mut dry_run = false;
    let mut allow_ephemeral_state = false;

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--version" | "-V" => return Ok(CliAction::Version),
            "--dry-run" | "--validate-manifest" => dry_run = true,
            "--allow-ephemeral-state" => allow_ephemeral_state = true,
            "--require-watchdog" => require_watchdog = true,
            "--require-luks2" => require_luks2 = true,
            "--maintenance-if-unprovisioned" => maintenance_if_unprovisioned = true,
            "--maintenance-marker" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--maintenance-marker requires a file path".to_owned())?;
                maintenance_marker = PathBuf::from(raw);
            }
            "--luks-sealed-blob" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--luks-sealed-blob requires a file path".to_owned())?;
                luks_sealed_blob = PathBuf::from(raw);
            }
            "--pcr-policy" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--pcr-policy requires a file path".to_owned())?;
                pcr_policy = PathBuf::from(raw);
            }
            "--manifest" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--manifest requires a file path".to_owned())?;
                manifest_path = Some(PathBuf::from(raw));
            }
            "--esp-device" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--esp-device requires a block device path".to_owned())?;
                esp_device = PathBuf::from(raw);
                esp_device_explicit = true;
            }
            "--state-device" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--state-device requires a block device path".to_owned())?;
                state_device = PathBuf::from(raw);
                state_device_explicit = true;
            }
            "--day0-seed" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--day0-seed requires a file path".to_owned())?;
                day0_seed = PathBuf::from(raw);
            }
            "--day0-anchors" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--day0-anchors requires a file path".to_owned())?;
                day0_anchors = PathBuf::from(raw);
            }
            "--watchdog-device" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--watchdog-device requires a device path".to_owned())?;
                watchdog_device = PathBuf::from(raw);
            }
            "--pisasud-uid" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--pisasud-uid requires a numeric UID".to_owned())?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --pisasud-uid '{raw}'"))?;
                pisasud_uid = Some(parsed);
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    Ok(CliAction::Run(Box::new(CliConfig {
        manifest_path: manifest_path
            .unwrap_or_else(|| resolve_default_manifest_path(primary, fallback)),
        esp_device,
        esp_device_explicit,
        state_device,
        state_device_explicit,
        day0_seed,
        day0_anchors,
        watchdog_device,
        require_watchdog,
        require_luks2,
        luks_sealed_blob,
        pcr_policy,
        pisasud_uid,
        maintenance_if_unprovisioned,
        maintenance_marker,
        dry_run,
        allow_ephemeral_state,
    })))
}

#[cfg(test)]
fn parse_cli_args(args: &[String], primary: &Path, fallback: &Path) -> Result<CliConfig, String> {
    match parse_cli_action(args, primary, fallback)? {
        CliAction::Run(cfg) => Ok(*cfg),
        CliAction::Help => Err("unexpected --help".to_owned()),
        CliAction::Version => Err("unexpected --version".to_owned()),
    }
}

/// Executes `ipisd` from command-line arguments (`--manifest`, `--state-device`,
/// `--allow-ephemeral-state`, `--dry-run`, `--cotis-exec`, `-h`/`--help`, `-V`/`--version`).
pub fn run_from_args(args: &[String]) -> Result<(), String> {
    if args.get(1).map(String::as_str) == Some("--cotis-exec") {
        return run_cotis_exec_args(args.get(2..).unwrap_or(&[]));
    }

    let cfg = match parse_cli_action(
        args,
        Path::new(DEFAULT_MANIFEST_PRIMARY),
        Path::new(DEFAULT_MANIFEST_FALLBACK),
    )? {
        CliAction::Help => return write_stdout_ignore_broken_pipe(IPISD_HELP_TEXT),
        CliAction::Version => return write_stdout_ignore_broken_pipe(IPISD_VERSION_TEXT),
        CliAction::Run(cfg) => *cfg,
    };

    let raw = fs::read_to_string(&cfg.manifest_path).map_err(|e| {
        format!(
            "failed reading manifest '{}': {e}",
            cfg.manifest_path.display()
        )
    })?;
    let manifest = SystemManifest::from_toml_str(&raw).map_err(|e| e.to_string())?;

    if cfg.dry_run {
        return write_stdout_ignore_broken_pipe(&format!(
            "ipisd manifest valid: {} System Cotes configured\n",
            manifest.cotes.len()
        ));
    }

    if !is_pid_one() {
        return Err("ipisd must run as PID 1 unless --dry-run is specified".to_owned());
    }

    match disable_ctrl_alt_del() {
        Ok(()) => println!("ipisd: ctrl-alt-del disabled"),
        Err(err) => eprintln!("ipisd warning: {err}"),
    }

    let boot_plan = BootPlan::default();
    execute_mounts(&boot_plan).map_err(|e| e.to_string())?;
    println!("ipisd: mounts ready");
    match mount_efivarfs_readonly(Path::new("/sys/firmware/efi/efivars")) {
        Ok(EfivarMountOutcome::MountedReadOnly) => println!("ipisd: efivarfs mounted (ro)"),
        Ok(EfivarMountOutcome::Skipped) => {}
        Err(err) => eprintln!("ipisd warning: efivarfs mount failed: {err}"),
    }

    // Create /run/ibitus early so watchdog status can be persisted before ESP/LUKS2 unlock.
    let _ = fs::create_dir_all("/run/ibitus");

    let pisasud_spec = manifest.cotes.iter().find(|s| s.name == "pisasud");
    let esp_uid = pisasud_spec.and_then(|s| s.uid).or(cfg.pisasud_uid);
    let esp_gid = pisasud_spec
        .and_then(|s| s.gid.or(s.uid))
        .or(cfg.pisasud_uid);
    let esp_path = Path::new("/boot/efi");
    let esp_options = match (esp_uid, esp_gid) {
        (Some(u), Some(g)) => format!("uid={u},gid={g},fmask=0027,dmask=0027,utf8,quiet"),
        _ => "fmask=0077,dmask=0077,utf8,quiet".to_owned(),
    };
    let esp_device = auto_resolve_partition_device(&cfg.esp_device, cfg.esp_device_explicit, "ESP");
    let state_device =
        auto_resolve_partition_device(&cfg.state_device, cfg.state_device_explicit, "state");
    let esp_outcome =
        mount_esp_partition(&esp_device, esp_path, esp_uid, esp_gid).map_err(|e| e.to_string())?;
    if esp_outcome == EspMountOutcome::Mounted {
        println!("ipisd: esp mounted (/boot/efi)");
    }

    let state_path = Path::new("/var/lib/ibitus");
    let luks_opts = LuksMountOptions::with_defaults(cfg.require_luks2, &cfg.luks_sealed_blob)
        .with_pcr_policy_path(&cfg.pcr_policy);
    let state_outcome = mount_state_partition_with_luks(
        &state_device,
        state_path,
        cfg.allow_ephemeral_state,
        &luks_opts,
    )
    .map_err(|e| e.to_string())?;
    match state_outcome {
        StateMountOutcome::Ext4 => println!("ipisd: state partition mounted (ext4)"),
        StateMountOutcome::Luks2Ext4 => println!("ipisd: state partition mounted (luks2+ext4)"),
        StateMountOutcome::TmpfsFallback => println!("ipisd: state partition mounted (tmpfs)"),
        StateMountOutcome::Skipped => {}
    }

    ensure_runtime_dirs(Path::new("/run"), state_path).map_err(|e| e.to_string())?;
    if let Err(err) =
        provision_cni_kubelet_runtime_mounts(Path::new("/run"), state_path, Path::new("/"))
    {
        eprintln!("ipisd warning: cni/kubelet runtime mounts failed: {err}");
    } else {
        println!("ipisd: cni/kubelet runtime mounts ready");
    }
    let consumed_marker = (state_outcome != StateMountOutcome::Skipped)
        .then_some(Path::new(DEFAULT_DAY0_CONSUMED_MARKER_PATH));
    let day0_status = discover_and_verify_day0_seed_with_replay_guard(
        &cfg.day0_seed,
        Path::new(DEFAULT_SMBIOS_OEM_DIR),
        &cfg.day0_anchors,
        Path::new(DEFAULT_DAY0_STATUS_PATH),
        Path::new(DEFAULT_DAY0_BOOTSTRAP_PATH),
        now_unix_ms(),
        consumed_marker,
    );
    if day0_status.signature_verified {
        println!(
            "ipisd: day-0 seed verified (key_id={}, trust_domain={})",
            day0_status.signer_key_id, day0_status.trust_domain
        );
    } else if day0_status.seed_present {
        eprintln!(
            "ipisd warning: day-0 seed rejected ({})",
            day0_status.detail
        );
    }

    apply_sysctls_to_root(Path::new("/proc/sys"), &boot_plan.sysctls).map_err(|e| e.to_string())?;
    println!("ipisd: sysctls enforced");

    let tpm_ek = match export_tpm_ek_if_available(
        Path::new(DEFAULT_TPM_DEVICE),
        Path::new(DEFAULT_TPM_EK_PATH),
    ) {
        Ok(ek) => ek,
        Err(err) => {
            eprintln!("ipisd warning: failed exporting TPM EK fingerprint: {err}");
            None
        }
    };

    let cgroup = CgroupV2Manager::new("/sys/fs/cgroup");
    cgroup
        .init_root_leaf("init.scope", 1)
        .map_err(|e| e.to_string())?;
    cgroup.init_workloads_root().map_err(|e| e.to_string())?;
    prepare_cotis_runtime_ownership(
        Path::new("/run"),
        state_path,
        Path::new("/sys/fs/cgroup"),
        Path::new("/dev"),
        &manifest.cotes,
    )
    .map_err(|e| e.to_string())?;
    if should_enter_maintenance_mode(
        cfg.maintenance_if_unprovisioned,
        &manifest.cotes,
        day0_status.signature_verified,
        state_path,
    ) {
        let oquenad_spec = manifest.cotes.iter().find(|s| s.name == "oquenad");
        match write_maintenance_mode_marker(
            &cfg.maintenance_marker,
            tpm_ek.as_ref().map(|e| e.fingerprint_sha256.as_str()),
            oquenad_spec.and_then(|s| s.uid),
            oquenad_spec.and_then(|s| s.gid.or(s.uid)),
        ) {
            Ok(()) => println!("ipisd: unprovisioned node; entering Day-0 Maintenance Mode"),
            Err(err) => eprintln!("ipisd warning: failed writing maintenance marker: {err}"),
        }
    }
    let arond_spec = manifest.cotes.iter().find(|s| s.name == "arond");
    match stage_arond_pcr_policy_bundle(
        &cfg.pcr_policy,
        Path::new(DEFAULT_AROND_PCR_POLICY_PATH),
        arond_spec.and_then(|s| s.uid),
        arond_spec.and_then(|s| s.gid.or(s.uid)),
    ) {
        Ok(true) => println!("ipisd: pcr-policy staged for arond"),
        Ok(false) => {}
        Err(err) => eprintln!("ipisd warning: failed staging pcr-policy for arond: {err}"),
    }
    println!("ipisd: cgroup v2 init.scope ready");

    let oquenad_power_uids = resolve_single_cotis_power_uids(&manifest.cotes, "oquenad", None);
    let pisasud_power_uids =
        resolve_single_cotis_power_uids(&manifest.cotes, "pisasud", cfg.pisasud_uid);
    let legacy_power_uids = resolve_power_allowed_uids(&manifest.cotes, cfg.pisasud_uid);
    let mut recovery_mounts = Vec::new();
    match state_outcome {
        StateMountOutcome::Luks2Ext4 => recovery_mounts.push(MountRecoverySpec {
            target: state_path.to_path_buf(),
            source: PathBuf::from("/dev/mapper").join(DEFAULT_STATE_MAPPER_NAME),
            fstype: "ext4",
            options: None,
        }),
        StateMountOutcome::Ext4 => recovery_mounts.push(MountRecoverySpec {
            target: state_path.to_path_buf(),
            source: state_device.clone(),
            fstype: "ext4",
            options: None,
        }),
        StateMountOutcome::TmpfsFallback => recovery_mounts.push(MountRecoverySpec {
            target: state_path.to_path_buf(),
            source: PathBuf::from("tmpfs"),
            fstype: "tmpfs",
            options: Some("mode=0750,size=128m".to_owned()),
        }),
        StateMountOutcome::Skipped => {}
    }
    if esp_outcome == EspMountOutcome::Mounted {
        recovery_mounts.push(MountRecoverySpec {
            target: esp_path.to_path_buf(),
            source: esp_device.clone(),
            fstype: "vfat",
            options: Some(esp_options),
        });
    }
    let host_reset_cfg = HostResetConfig::with_defaults(state_device, cfg.luks_sealed_blob.clone());

    let watch_dirs = collect_event_watch_dirs(&manifest.cotes);
    let mut event_loop = Pid1EventLoop::new(&watch_dirs)?;

    // Open and initially pet the hardware watchdog only after slow mount/LUKS2/TPM2/EK steps
    // finish so PBKDF2/retries cannot trigger a premature hardware reset before System Cotes start.
    let mut watchdog = match LinuxWatchdog::open(&cfg.watchdog_device) {
        Ok(wd) => {
            let mut feeder = WatchdogFeeder::new(
                wd,
                PathBuf::from(DEFAULT_WATCHDOG_STATUS_PATH),
                std::time::Duration::from_millis(DEFAULT_WATCHDOG_PET_INTERVAL_MS),
            );
            if let Err(err) = feeder.pet_if_due(std::time::Instant::now(), now_unix_ms()) {
                if cfg.require_watchdog {
                    return Err(format!(
                        "required watchdog '{}' initial pet failed: {err}",
                        cfg.watchdog_device.display()
                    ));
                }
                eprintln!("ipisd warning: initial watchdog pet failed: {err}");
            }
            println!("ipisd: watchdog active ({})", cfg.watchdog_device.display());
            Some(feeder)
        }
        Err(err) if cfg.require_watchdog => {
            return Err(format!(
                "required watchdog '{}' unavailable: {err}",
                cfg.watchdog_device.display()
            ));
        }
        Err(err) => {
            write_unavailable_watchdog_status(
                Path::new(DEFAULT_WATCHDOG_STATUS_PATH),
                &cfg.watchdog_device,
                &err.to_string(),
            );
            eprintln!(
                "ipisd warning: watchdog '{}' unavailable: {err}",
                cfg.watchdog_device.display()
            );
            None
        }
    };

    let cote_count = manifest.cotes.len();
    let mut supervisor = Supervisor::new(
        RustixProcessDriver::new_with_cgroup_root("/sys/fs/cgroup"),
        cgroup,
        manifest.cotes,
        SupervisorConfig::default(),
    );
    supervisor.start_all().map_err(|e| e.to_string())?;
    println!("ipisd: started {cote_count} System Cotes");

    let power_request_dir_path = Path::new("/run/ibitus/power/power.request");
    let power_request_pisasud_path = Path::new("/run/ibitus/power-pisasud/power.request");
    let power_request_path = Path::new("/run/ibitus/power.request");
    let reset_request_path = Path::new(DEFAULT_RESET_REQUEST_PATH);
    let mut pending_signal_action: Option<PowerAction> = None;
    loop {
        if let Some(reset_req) = check_reset_request_owned(reset_request_path, &oquenad_power_uids)
        {
            println!("ipisd: executing privileged reset");
            std::thread::sleep(std::time::Duration::from_millis(150));
            if let Err(err) = supervisor.shutdown_all() {
                eprintln!("ipisd warning: shutdown_all error before reset: {err}");
            }
            if let Some(ref mut feeder) = watchdog {
                let _ = feeder.pet_if_due(std::time::Instant::now(), now_unix_ms());
            }
            let action =
                match execute_privileged_reset_with_pet(&reset_req, &host_reset_cfg, &mut || {
                    if let Some(ref mut feeder) = watchdog {
                        let _ = feeder.pet_if_due(std::time::Instant::now(), now_unix_ms());
                    }
                }) {
                    Ok(act) => act,
                    Err(err) => {
                        eprintln!("ipisd error: privileged reset failed ({err})");
                        if reset_req.reboot_to_maintenance {
                            PowerAction::Reboot
                        } else {
                            PowerAction::PowerOff
                        }
                    }
                };
            let reset_recovery: &[MountRecoverySpec] = if reset_req.wipe_state_partition {
                &[]
            } else {
                &recovery_mounts
            };
            finish_host_power_action(action, &mut watchdog, &mut supervisor, reset_recovery);
        } else if let Some(action) = pending_signal_action
            .take()
            .or_else(|| check_power_request_owned(power_request_dir_path, &oquenad_power_uids))
            .or_else(|| check_power_request_owned(power_request_pisasud_path, &pisasud_power_uids))
            .or_else(|| check_power_request_owned(power_request_path, &legacy_power_uids))
        {
            let label = match action {
                PowerAction::Reboot => "reboot",
                PowerAction::PowerOff => "poweroff",
            };
            println!("ipisd: executing graceful {label}");
            // Allow synchronous gRPC responses (e.g. pisasud CommitUpdate) to flush before shutdown.
            std::thread::sleep(std::time::Duration::from_millis(150));
            if let Err(err) = supervisor.shutdown_all() {
                eprintln!("ipisd warning: shutdown_all error: {err}");
            }
            finish_host_power_action(action, &mut watchdog, &mut supervisor, &recovery_mounts);
        }
        if let Some(ref mut feeder) = watchdog
            && let Err(err) = feeder.pet_if_due(std::time::Instant::now(), now_unix_ms())
        {
            eprintln!("ipisd warning: watchdog pet failed: {err}");
        }
        if let Err(err) = supervisor.tick() {
            eprintln!("ipisd supervisor tick warning: {err}");
        }
        let next_timer = compute_next_timer(
            supervisor.next_deadline_ms(),
            watchdog
                .as_ref()
                .and_then(|feeder| feeder.next_pet_in(std::time::Instant::now())),
        );
        let active_pidfds = supervisor.driver().active_pidfds();
        match event_loop.wait(&active_pidfds, next_timer) {
            Ok(outcome) => {
                pending_signal_action = match outcome.signal_action {
                    Some(SignalAction::Reboot) => Some(PowerAction::Reboot),
                    Some(SignalAction::PowerOff) => Some(PowerAction::PowerOff),
                    Some(SignalAction::ReapChildren) | None => None,
                };
            }
            Err(err) => {
                eprintln!("ipisd warning: event loop wait failed: {err}");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

fn auto_resolve_partition_device(configured: &Path, explicit: bool, partname: &str) -> PathBuf {
    if explicit || configured.exists() {
        return configured.to_path_buf();
    }
    let attempts = if is_pid_one() { 40u8 } else { 1u8 };
    for _ in 0..attempts {
        if configured.exists() {
            return configured.to_path_buf();
        }
        if let Some(found) = resolve_gpt_partition_by_name(
            Path::new("/sys/class/block"),
            Path::new("/dev"),
            partname,
        ) {
            return found;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    configured.to_path_buf()
}

struct IpidsWireAdapter<'a>(&'a mut dyn TpmWireTransport);

impl ibitus_tpm2_wire::TpmWireTransport for IpidsWireAdapter<'_> {
    fn transact(
        &mut self,
        cmd: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, ibitus_tpm2_wire::TpmWireError> {
        self.0
            .transact(cmd)
            .map_err(|e| ibitus_tpm2_wire::TpmWireError::Io(e.to_string()))
    }
}

/// Reads the public TPM 2.0 ECC P-256 Endorsement Key from `tpm_dev` before `/dev/tpmrm0`
/// is chowned to `arond`, writes public-only JSON (`0644`) to `out_path`, and logs the
/// fingerprint on the serial console.
pub fn export_tpm_ek_if_available(
    tpm_dev: &Path,
    out_path: &Path,
) -> Result<Option<ibitus_tpm2_wire::TpmEkIdentity>, String> {
    if !tpm_dev.exists() {
        return Ok(None);
    }
    let mut transport = FileTpmTransport::open(tpm_dev).map_err(|e| e.to_string())?;
    send_tpm2_startup_clear(&mut transport).map_err(|e| e.to_string())?;
    let ek = {
        let mut adapter = IpidsWireAdapter(&mut transport);
        ibitus_tpm2_wire::read_tpm2_ek_fingerprint(&mut adapter).map_err(|e| e.to_string())?
    };
    let payload = serde_json::to_vec(&ek).map_err(|e| format!("serialize TPM EK JSON: {e}"))?;
    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = out_path.with_extension("json.tmp");
    fs::write(&tmp, &payload).map_err(|e| format!("write '{}': {e}", tmp.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod '{}': {e}", tmp.display()))?;
    }
    fs::rename(&tmp, out_path).map_err(|e| format!("rename '{}': {e}", out_path.display()))?;
    println!("ipisd: tpm-ek fingerprint=sha256:{}", ek.fingerprint_sha256);
    Ok(Some(ek))
}

fn oquenad_allows_maintenance(cotes: &[crate::SystemCotisSpec]) -> bool {
    cotes
        .iter()
        .find(|s| s.name == "oquenad")
        .is_some_and(|s| s.args.iter().any(|a| a == "--allow-maintenance-mode"))
}

/// Returns `true` when Day-0 Maintenance Mode should be staged for `oquenad`.
#[must_use]
pub fn should_enter_maintenance_mode(
    flag_enabled: bool,
    cotes: &[crate::SystemCotisSpec],
    day0_verified: bool,
    state_dir: &Path,
) -> bool {
    if !(flag_enabled || oquenad_allows_maintenance(cotes)) || day0_verified {
        return false;
    }
    let provisioned = state_dir.join("oquenad/provisioned.json");
    let node_cfg = state_dir.join("oquenad/node-config.json");
    !provisioned.exists() && !node_cfg.exists()
}

/// Atomically writes the Day-0 Maintenance Mode marker file (`0644`), optionally chowning it
/// to `oquenad`'s UID/GID so `oquenad` can unlink it under Landlock after provisioning.
pub fn write_maintenance_mode_marker(
    path: &Path,
    tpm_ek_fp: Option<&str>,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let body = serde_json::json!({
        "mode": "day0_maintenance",
        "reason": "unprovisioned_node",
        "tpm_ek_fingerprint": tpm_ek_fp,
        "created_unix_ms": now_unix_ms(),
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| format!("serialize marker: {e}"))?;
    let tmp = path.with_extension("mode.tmp");
    fs::write(&tmp, &bytes).map_err(|e| format!("write '{}': {e}", tmp.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod '{}': {e}", tmp.display()))?;
    }
    if geteuid().as_raw() == 0
        && let (Some(u), Some(g)) = (owner_uid, owner_gid)
    {
        rustix::fs::chown(&tmp, Some(Uid::from_raw(u)), Some(Gid::from_raw(g)))
            .map_err(|e| format!("chown '{}': {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename '{}': {e}", path.display()))?;
    Ok(())
}

fn collect_event_watch_dirs(cotes: &[crate::SystemCotisSpec]) -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/run/ibitus"),
        PathBuf::from("/run/ibitus/power"),
        PathBuf::from("/run/ibitus/power-pisasud"),
    ];
    for spec in cotes {
        if let Some(ref ready_path) = spec.ready_path
            && let Some(parent) = Path::new(ready_path).parent()
            && !parent.as_os_str().is_empty()
        {
            let p = parent.to_path_buf();
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    dirs
}

fn finish_host_power_action<D: ProcessDriver>(
    action: PowerAction,
    watchdog: &mut Option<WatchdogFeeder<LinuxWatchdog>>,
    supervisor: &mut Supervisor<D>,
    recovery_mounts: &[MountRecoverySpec],
) {
    if let Some(feeder) = watchdog.as_mut()
        && let Err(err) = feeder.disarm_for_shutdown()
    {
        eprintln!("ipisd warning: watchdog magic-close failed: {err}");
    }
    if let Err(err) = execute_host_power_action_with_recovery(action, recovery_mounts) {
        eprintln!("ipisd error: host power action failed ({err}); restarting System Cotes");
        if let Some(feeder) = watchdog.as_mut()
            && let Err(rearm_err) =
                feeder.rearm_after_failed_shutdown(std::time::Instant::now(), now_unix_ms())
        {
            eprintln!("ipisd warning: watchdog re-arm failed: {rearm_err}");
        }
        let _ = supervisor.start_all();
    }
}

fn resolve_single_cotis_power_uids(
    cotes: &[crate::SystemCotisSpec],
    name: &str,
    explicit_uid: Option<u32>,
) -> Vec<u32> {
    let mut allowed = vec![0u32];
    if let Some(uid) = cotes.iter().find(|s| s.name == name).and_then(|s| s.uid)
        && !allowed.contains(&uid)
    {
        allowed.push(uid);
    }
    if let Some(uid) = explicit_uid
        && !allowed.contains(&uid)
    {
        allowed.push(uid);
    }
    allowed
}

fn resolve_power_allowed_uids(
    cotes: &[crate::SystemCotisSpec],
    explicit_pisasud_uid: Option<u32>,
) -> Vec<u32> {
    let mut allowed = vec![0u32];
    for name in ["oquenad", "pisasud"] {
        if let Some(uid) = cotes.iter().find(|s| s.name == name).and_then(|s| s.uid)
            && !allowed.contains(&uid)
        {
            allowed.push(uid);
        }
    }
    if let Some(uid) = explicit_pisasud_uid
        && !allowed.contains(&uid)
    {
        allowed.push(uid);
    }
    allowed
}

fn parse_cotis_exec_args(args: &[String]) -> Result<CotisExecConfig, String> {
    let mut cgroup_procs = None;
    let mut uid = None;
    let mut gid = None;
    let mut supplementary_gids = Vec::new();
    let mut desired_caps = CapabilitySet::empty();
    let mut landlock_ro = Vec::new();
    let mut landlock_rw = Vec::new();
    let mut idx = 0usize;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--cgroup-procs" => {
                idx = idx.saturating_add(1);
                let raw = args
                    .get(idx)
                    .ok_or("--cgroup-procs requires a cgroup.procs path")?;
                let path = Path::new(raw);
                if !path.is_absolute()
                    || path.file_name().and_then(|n| n.to_str()) != Some("cgroup.procs")
                {
                    return Err(format!(
                        "invalid --cgroup-procs '{raw}': must be an absolute path ending in cgroup.procs"
                    ));
                }
                cgroup_procs = Some(path.to_path_buf());
            }
            "--uid" => {
                idx = idx.saturating_add(1);
                let raw = args.get(idx).ok_or("--uid requires a numeric UID")?;
                uid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --uid '{raw}': {e}"))?,
                );
            }
            "--gid" => {
                idx = idx.saturating_add(1);
                let raw = args.get(idx).ok_or("--gid requires a numeric GID")?;
                gid = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --gid '{raw}': {e}"))?,
                );
            }
            "--sup-gid" => {
                idx = idx.saturating_add(1);
                let raw = args.get(idx).ok_or("--sup-gid requires a numeric GID")?;
                supplementary_gids.push(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --sup-gid '{raw}': {e}"))?,
                );
            }
            "--cap" => {
                idx = idx.saturating_add(1);
                let raw = args.get(idx).ok_or("--cap requires a capability name")?;
                desired_caps |= capability_from_name(raw)?;
            }
            "--landlock-ro" => {
                idx = idx.saturating_add(1);
                let raw = args
                    .get(idx)
                    .ok_or("--landlock-ro requires an absolute path")?;
                let path = PathBuf::from(raw);
                if !path.is_absolute() {
                    return Err(format!("invalid --landlock-ro '{raw}': must be absolute"));
                }
                landlock_ro.push(path);
            }
            "--landlock-rw" => {
                idx = idx.saturating_add(1);
                let raw = args
                    .get(idx)
                    .ok_or("--landlock-rw requires an absolute path")?;
                let path = PathBuf::from(raw);
                if !path.is_absolute() {
                    return Err(format!("invalid --landlock-rw '{raw}': must be absolute"));
                }
                landlock_rw.push(path);
            }
            "--" => {
                idx = idx.saturating_add(1);
                break;
            }
            other => return Err(format!("unknown --cotis-exec flag '{other}'")),
        }
        idx = idx.saturating_add(1);
    }

    let command = args.get(idx..).unwrap_or(&[]).to_vec();
    let Some(exec_path) = command.first() else {
        return Err("missing System Cotis executable after '--'".to_owned());
    };
    validate_exec_path(exec_path).map_err(|e| e.to_string())?;

    Ok(CotisExecConfig {
        cgroup_procs,
        uid,
        gid,
        supplementary_gids,
        desired_caps,
        landlock_ro,
        landlock_rw,
        command,
    })
}

fn capability_from_name(name: &str) -> Result<CapabilitySet, String> {
    match name {
        "CAP_NET_ADMIN" => Ok(CapabilitySet::NET_ADMIN),
        "CAP_NET_BIND_SERVICE" => Ok(CapabilitySet::NET_BIND_SERVICE),
        "CAP_SYS_ADMIN" => Ok(CapabilitySet::SYS_ADMIN),
        "CAP_DAC_READ_SEARCH" => Ok(CapabilitySet::DAC_READ_SEARCH),
        "CAP_SYSLOG" => Ok(CapabilitySet::SYSLOG),
        "CAP_KILL" => Ok(CapabilitySet::KILL),
        "CAP_SETUID" => Ok(CapabilitySet::SETUID),
        "CAP_SETGID" => Ok(CapabilitySet::SETGID),
        "CAP_SETPCAP" => Ok(CapabilitySet::SETPCAP),
        "CAP_CHOWN" => Ok(CapabilitySet::CHOWN),
        "CAP_FOWNER" => Ok(CapabilitySet::FOWNER),
        "CAP_SYS_TIME" => Ok(CapabilitySet::SYS_TIME),
        "CAP_MKNOD" => Ok(CapabilitySet::MKNOD),
        other => Err(format!("unsupported capability '{other}'")),
    }
}

fn read_cap_last_cap(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map_or(MAX_CAP_BIT, |v| v.min(MAX_CAP_BIT))
}

fn iter_cap_bits(last_cap: u32) -> impl Iterator<Item = CapabilitySet> {
    (0..=last_cap.min(MAX_CAP_BIT))
        .filter_map(|bit| 1u64.checked_shl(bit).map(CapabilitySet::from_bits_retain))
}

fn write_pid_to_cgroup(procs_path: &Path, pid: i32) -> Result<(), String> {
    fs::write(procs_path, format!("{pid}\n"))
        .map_err(|e| format!("attach PID {pid} to '{}': {e}", procs_path.display()))
}

fn open_and_validate_exec_fd(exec_path: &str) -> Result<OwnedFd, String> {
    let fd = open(
        exec_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("exec target '{exec_path}' unavailable: {e}"))?;
    let st = fstat(&fd).map_err(|e| format!("fstat exec target '{exec_path}': {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("exec target '{exec_path}' is not a regular file"));
    }
    if (st.st_mode & 0o111) == 0 {
        return Err(format!("exec target '{exec_path}' is not executable"));
    }
    if (st.st_mode & 0o022) != 0 {
        return Err(format!(
            "exec target '{exec_path}' must not be group- or world-writable"
        ));
    }
    Ok(fd)
}

fn run_cotis_exec_args(args: &[String]) -> Result<(), String> {
    let cfg = parse_cotis_exec_args(args)?;
    let Some(exec_path) = cfg.command.first() else {
        return Err("missing System Cotis executable after '--'".to_owned());
    };
    let rest = cfg.command.get(1..).unwrap_or(&[]);

    // Ensure children never inherit PID 1's blocked signalfd signal mask.
    SigSet::empty()
        .thread_set_mask()
        .map_err(|e| format!("unblock signal mask: {e}"))?;

    if let Err(err) = setsid()
        && err != Errno::PERM
    {
        return Err(format!("setsid: {err}"));
    }

    if let Some(ref procs_path) = cfg.cgroup_procs {
        let self_pid = getpid().as_raw_nonzero().get();
        write_pid_to_cgroup(procs_path, self_pid)?;
    }

    let exec_fd = open_and_validate_exec_fd(exec_path)?;
    let last_cap = read_cap_last_cap(Path::new(CAP_LAST_CAP_PATH));

    clear_ambient_capability_set().map_err(|e| format!("clear ambient caps: {e}"))?;

    let has_setpcap = capabilities(None)
        .map(|sets| sets.effective.contains(CapabilitySet::SETPCAP))
        .unwrap_or(false);
    if has_setpcap {
        for bit in iter_cap_bits(last_cap) {
            if !cfg.desired_caps.contains(bit)
                && capability_is_in_bounding_set(bit).unwrap_or(false)
            {
                remove_capability_from_bounding_set(bit)
                    .map_err(|e| format!("drop bounding cap: {e}"))?;
            }
        }
        set_capabilities_secure_bits(
            CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED,
        )
        .map_err(|e| format!("set securebits NO_ROOT|NO_ROOT_LOCKED: {e}"))?;
    }

    let dropping_uid_with_caps = !cfg.desired_caps.is_empty() && cfg.uid.is_some();
    if dropping_uid_with_caps {
        set_keep_capabilities(true).map_err(|e| format!("PR_SET_KEEPCAPS=1: {e}"))?;
    }

    if cfg.uid.is_some()
        || cfg.gid.is_some()
        || !cfg.supplementary_gids.is_empty()
        || geteuid().as_raw() == 0
    {
        let sup_gids: Vec<Gid> = cfg
            .supplementary_gids
            .iter()
            .map(|&g| Gid::from_raw(g))
            .collect();
        set_thread_groups(&sup_gids).map_err(|e| format!("setgroups: {e}"))?;
    }

    if let Some(g) = cfg.gid {
        let rgid = Gid::from_raw(g);
        set_thread_res_gid(rgid, rgid, rgid).map_err(|e| format!("setresgid({g}): {e}"))?;
    }
    if let Some(u) = cfg.uid {
        let ruid = Uid::from_raw(u);
        set_thread_res_uid(ruid, ruid, ruid).map_err(|e| format!("setresuid({u}): {e}"))?;
    }

    if dropping_uid_with_caps {
        set_keep_capabilities(false).map_err(|e| format!("PR_SET_KEEPCAPS=0: {e}"))?;
    }

    if geteuid().as_raw() == 0 || !cfg.desired_caps.is_empty() || cfg.uid.is_some() {
        let apply_res = set_capabilities(
            None,
            CapabilitySets {
                effective: cfg.desired_caps,
                permitted: cfg.desired_caps,
                inheritable: cfg.desired_caps,
            },
        );
        if geteuid().as_raw() == 0 || !cfg.desired_caps.is_empty() {
            apply_res.map_err(|e| format!("capset: {e}"))?;
        }
    }

    for bit in iter_cap_bits(last_cap) {
        if cfg.desired_caps.contains(bit) {
            configure_capability_in_ambient_set(bit, true)
                .map_err(|e| format!("raise ambient cap: {e}"))?;
        }
    }

    set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    let landlock_profile = derive_cotis_landlock_profile(
        exec_path,
        rest,
        cfg.cgroup_procs.as_deref(),
        cfg.desired_caps,
        &cfg.landlock_ro,
        &cfg.landlock_rw,
    );
    match apply_cotis_landlock(&landlock_profile)? {
        LandlockOutcome::FullyEnforced | LandlockOutcome::PartiallyEnforced => {}
        LandlockOutcome::NotEnforced => {
            eprintln!(
                "ipisd warning: Landlock not enforced for '{}'",
                landlock_profile.cotis_name
            );
        }
    }
    apply_cotis_seccomp_for_cotis(&landlock_profile.cotis_name, cfg.desired_caps)?;

    let fd_path = format!("/proc/self/fd/{}", exec_fd.as_raw_fd());
    let mut cmd = Command::new(fd_path);
    cmd.arg0(exec_path).args(rest).env_clear();
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let err = cmd.exec();
    Err(format!("exec '{exec_path}' failed: {err}"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    fn s(val: &str) -> String {
        val.to_owned()
    }

    #[test]
    fn resolves_default_manifest_and_parses_cli_flags() {
        let dir = tempdir().unwrap();
        let primary = dir.path().join("usr-lib-system-cotes.toml");
        let fallback = dir.path().join("etc-system-cotes.toml");

        assert_eq!(resolve_default_manifest_path(&primary, &fallback), fallback);
        fs::write(&primary, "primary").unwrap();
        assert_eq!(resolve_default_manifest_path(&primary, &fallback), primary);

        let parsed = parse_cli_args(
            &[
                s("ipisd"),
                s("--allow-ephemeral-state"),
                s("--validate-manifest"),
                s("--state-device"),
                s("/dev/vdb1"),
            ],
            &primary,
            &fallback,
        )
        .unwrap();
        assert_eq!(parsed.manifest_path, primary);
        assert_eq!(parsed.state_device, PathBuf::from("/dev/vdb1"));
        assert!(parsed.dry_run);
        assert!(parsed.allow_ephemeral_state);

        let explicit = parse_cli_args(
            &[s("ipisd"), s("--manifest"), s("/tmp/custom.toml")],
            &primary,
            &fallback,
        )
        .unwrap();
        assert_eq!(explicit.manifest_path, PathBuf::from("/tmp/custom.toml"));
        assert!(!explicit.allow_ephemeral_state);
        assert!(!explicit.dry_run);

        assert!(parse_cli_args(&[s("ipisd"), s("--manifest")], &primary, &fallback).is_err());
        assert!(parse_cli_args(&[s("ipisd"), s("--state-device")], &primary, &fallback).is_err());
        assert!(parse_cli_args(&[s("ipisd"), s("--day0-seed")], &primary, &fallback).is_err());
        assert!(parse_cli_args(&[s("ipisd"), s("--day0-anchors")], &primary, &fallback).is_err());
        assert!(
            parse_cli_args(&[s("ipisd"), s("--watchdog-device")], &primary, &fallback).is_err()
        );
        assert!(
            parse_cli_args(&[s("ipisd"), s("--luks-sealed-blob")], &primary, &fallback).is_err()
        );
        assert!(parse_cli_args(&[s("ipisd"), s("--unknown")], &primary, &fallback).is_err());

        let w2c3 = parse_cli_args(
            &[
                s("ipisd"),
                s("--day0-seed"),
                s("/tmp/seed.json"),
                s("--day0-anchors"),
                s("/tmp/anchors.json"),
                s("--watchdog-device"),
                s("/dev/watchdog0"),
                s("--require-watchdog"),
                s("--require-luks2"),
                s("--luks-sealed-blob"),
                s("/boot/efi/EFI/ibitus/custom.sealed"),
            ],
            &primary,
            &fallback,
        )
        .unwrap();
        assert_eq!(w2c3.day0_seed, PathBuf::from("/tmp/seed.json"));
        assert_eq!(w2c3.day0_anchors, PathBuf::from("/tmp/anchors.json"));
        assert_eq!(w2c3.watchdog_device, PathBuf::from("/dev/watchdog0"));
        assert!(w2c3.require_watchdog);
        assert!(w2c3.require_luks2);
        assert_eq!(
            w2c3.luks_sealed_blob,
            PathBuf::from("/boot/efi/EFI/ibitus/custom.sealed")
        );
        assert_eq!(w2c3.pisasud_uid, None);

        let with_pisasud_uid = parse_cli_args(
            &[s("ipisd"), s("--pisasud-uid"), s("1003")],
            &primary,
            &fallback,
        )
        .unwrap();
        assert_eq!(with_pisasud_uid.pisasud_uid, Some(1003));
        assert!(parse_cli_args(&[s("ipisd"), s("--pisasud-uid")], &primary, &fallback).is_err());
        assert!(
            parse_cli_args(
                &[s("ipisd"), s("--pisasud-uid"), s("bad")],
                &primary,
                &fallback
            )
            .is_err()
        );

        let manifest = SystemManifest::from_toml_str(
            r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
uid = 1001
memory_max_bytes = 67108864
pids_max = 64
[[cotes]]
name = "pisasud"
exec_path = "/usr/libexec/ibitus/pisasud"
uid = 1002
memory_max_bytes = 67108864
pids_max = 64
"#,
        )
        .unwrap();
        assert_eq!(
            resolve_power_allowed_uids(&manifest.cotes, None),
            vec![0, 1001, 1002]
        );
        assert_eq!(
            resolve_power_allowed_uids(&manifest.cotes, Some(1002)),
            vec![0, 1001, 1002]
        );
        assert_eq!(
            resolve_power_allowed_uids(&manifest.cotes, Some(1009)),
            vec![0, 1001, 1002, 1009]
        );
    }

    #[test]
    fn validates_manifest_in_dry_run_and_rejects_non_pid1() {
        let dir = tempdir().unwrap();
        let manifest_path = dir.path().join("system-cotes.toml");
        fs::write(
            &manifest_path,
            r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 67108864
pids_max = 64
"#,
        )
        .unwrap();

        let path_str = manifest_path.to_str().unwrap().to_owned();
        run_from_args(&[
            s("ipisd"),
            s("--manifest"),
            path_str.clone(),
            s("--dry-run"),
        ])
        .expect("dry-run succeeds");

        let err = run_from_args(&[s("ipisd"), s("--manifest"), path_str.clone()])
            .expect_err("non-pid1 refused");
        assert!(err.contains("PID 1"));

        let missing_manifest = run_from_args(&[
            s("ipisd"),
            s("--manifest"),
            dir.path().join("missing.toml").to_str().unwrap().to_owned(),
        ])
        .unwrap_err();
        assert!(missing_manifest.contains("failed reading manifest"));

        let bad_flag = run_from_args(&[s("ipisd"), s("--bogus")]).unwrap_err();
        assert!(bad_flag.contains("unknown flag"));

        assert!(matches!(
            parse_cli_action(&[s("ipisd"), s("--help")], Path::new("/a"), Path::new("/b")),
            Ok(CliAction::Help)
        ));
        assert!(matches!(
            parse_cli_action(&[s("ipisd"), s("-h")], Path::new("/a"), Path::new("/b")),
            Ok(CliAction::Help)
        ));
        assert!(matches!(
            parse_cli_action(
                &[s("ipisd"), s("--version")],
                Path::new("/a"),
                Path::new("/b")
            ),
            Ok(CliAction::Version)
        ));
        assert!(matches!(
            parse_cli_action(&[s("ipisd"), s("-V")], Path::new("/a"), Path::new("/b")),
            Ok(CliAction::Version)
        ));
        assert!(run_from_args(&[s("ipisd"), s("--help")]).is_ok());
        assert!(run_from_args(&[s("ipisd"), s("--version")]).is_ok());

        let missing_dev = run_from_args(&[s("ipisd"), s("--state-device")]).unwrap_err();
        assert!(missing_dev.contains("requires a block device path"));

        run_from_args(&[
            s("ipisd"),
            s("--manifest"),
            path_str,
            s("--state-device"),
            s("/dev/vda6"),
            s("--allow-ephemeral-state"),
            s("--dry-run"),
        ])
        .expect("dry-run with --state-device and --allow-ephemeral-state succeeds");
    }

    #[test]
    fn parses_cotis_exec_flags_and_rejects_invalid_inputs() {
        let parsed = parse_cotis_exec_args(&[
            s("--cgroup-procs"),
            s("/sys/fs/cgroup/system/pisand/cgroup.procs"),
            s("--uid"),
            s("1004"),
            s("--gid"),
            s("1004"),
            s("--sup-gid"),
            s("1000"),
            s("--cap"),
            s("CAP_NET_ADMIN"),
            s("--cap"),
            s("CAP_SYS_TIME"),
            s("--"),
            s("/usr/libexec/ibitus/pisand"),
            s("--uds"),
            s("/run/ibitus/pisand.sock"),
        ])
        .unwrap();
        assert_eq!(
            parsed.cgroup_procs,
            Some(PathBuf::from("/sys/fs/cgroup/system/pisand/cgroup.procs"))
        );
        assert_eq!(parsed.uid, Some(1004));
        assert_eq!(parsed.gid, Some(1004));
        assert_eq!(parsed.supplementary_gids, vec![1000]);
        assert_eq!(
            parsed.desired_caps,
            CapabilitySet::NET_ADMIN | CapabilitySet::SYS_TIME
        );
        assert_eq!(
            parsed.command,
            vec![
                "/usr/libexec/ibitus/pisand",
                "--uds",
                "/run/ibitus/pisand.sock"
            ]
        );

        let all_allowed = [
            "CAP_NET_ADMIN",
            "CAP_NET_BIND_SERVICE",
            "CAP_SYS_ADMIN",
            "CAP_DAC_READ_SEARCH",
            "CAP_SYSLOG",
            "CAP_KILL",
            "CAP_SETUID",
            "CAP_SETGID",
            "CAP_SETPCAP",
            "CAP_CHOWN",
            "CAP_FOWNER",
            "CAP_SYS_TIME",
            "CAP_MKNOD",
        ];
        for name in all_allowed {
            assert!(capability_from_name(name).is_ok(), "missing {name}");
        }
        assert!(capability_from_name("CAP_SYS_PTRACE").is_err());

        for bad_args in [
            vec![s("--unknown")],
            vec![s("--")],
            vec![s("--cgroup-procs")],
            vec![s("--cgroup-procs"), s("relative/cgroup.procs")],
            vec![s("--cgroup-procs"), s("/etc/passwd")],
            vec![s("--uid")],
            vec![s("--uid"), s("not-a-num")],
            vec![s("--gid")],
            vec![s("--gid"), s("-1")],
            vec![s("--sup-gid")],
            vec![s("--sup-gid"), s("abc")],
            vec![s("--cap")],
            vec![s("--cap"), s("CAP_SYS_PTRACE")],
            vec![s("--landlock-ro")],
            vec![s("--landlock-ro"), s("relative/path")],
            vec![s("--landlock-rw")],
            vec![s("--landlock-rw"), s("relative/path")],
            vec![s("--"), s("//bin/sh")],
        ] {
            assert!(
                parse_cotis_exec_args(&bad_args).is_err(),
                "expected error for {bad_args:?}"
            );
        }

        assert!(
            run_from_args(&[
                s("ipisd"),
                s("--cotis-exec"),
                s("--"),
                s("/definitely/missing/cotis"),
            ])
            .is_err()
        );
    }

    #[test]
    fn reads_cap_last_cap_writes_cgroup_and_validates_exec_fd() {
        let dir = tempdir().unwrap();

        let cap_file = dir.path().join("cap_last_cap");
        assert_eq!(read_cap_last_cap(&cap_file), 63);
        fs::write(&cap_file, "40\n").unwrap();
        assert_eq!(read_cap_last_cap(&cap_file), 40);
        assert_eq!(iter_cap_bits(40).count(), 41);
        fs::write(&cap_file, "99\n").unwrap();
        assert_eq!(read_cap_last_cap(&cap_file), 63);
        fs::write(&cap_file, "garbage\n").unwrap();
        assert_eq!(read_cap_last_cap(&cap_file), 63);

        let procs_file = dir.path().join("cgroup.procs");
        write_pid_to_cgroup(&procs_file, 1234).unwrap();
        assert_eq!(fs::read_to_string(&procs_file).unwrap(), "1234\n");
        assert!(write_pid_to_cgroup(&dir.path().join("missing/cgroup.procs"), 1234).is_err());

        let valid_bin = dir.path().join("cotis-bin");
        fs::write(&valid_bin, b"#!/none").unwrap();
        fs::set_permissions(&valid_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_and_validate_exec_fd(valid_bin.to_str().unwrap()).is_ok());

        let non_exec = dir.path().join("cotis-noexec");
        fs::write(&non_exec, b"data").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            open_and_validate_exec_fd(non_exec.to_str().unwrap())
                .unwrap_err()
                .contains("not executable")
        );

        let group_writable = dir.path().join("cotis-gwrite");
        fs::write(&group_writable, b"data").unwrap();
        fs::set_permissions(&group_writable, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            open_and_validate_exec_fd(group_writable.to_str().unwrap())
                .unwrap_err()
                .contains("group- or world-writable")
        );

        let world_writable = dir.path().join("cotis-wwrite");
        fs::write(&world_writable, b"data").unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o757)).unwrap();
        assert!(
            open_and_validate_exec_fd(world_writable.to_str().unwrap())
                .unwrap_err()
                .contains("group- or world-writable")
        );

        let link = dir.path().join("cotis-link");
        std::os::unix::fs::symlink(&valid_bin, &link).unwrap();
        assert!(open_and_validate_exec_fd(link.to_str().unwrap()).is_err());

        let subdir = dir.path().join("cotis-dir");
        fs::create_dir_all(&subdir).unwrap();
        assert!(
            open_and_validate_exec_fd(subdir.to_str().unwrap())
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    #[test]
    fn maintenance_mode_flags_truth_table_and_marker_writer() {
        let dir = tempdir().unwrap();
        let primary = dir.path().join("primary.toml");
        let fallback = dir.path().join("fallback.toml");
        let parsed = parse_cli_args(
            &[
                s("ipisd"),
                s("--maintenance-if-unprovisioned"),
                s("--maintenance-marker"),
                s("/tmp/custom-maint.mode"),
            ],
            &primary,
            &fallback,
        )
        .unwrap();
        assert!(parsed.maintenance_if_unprovisioned);
        assert_eq!(
            parsed.maintenance_marker,
            PathBuf::from("/tmp/custom-maint.mode")
        );
        assert!(
            parse_cli_args(
                &[s("ipisd"), s("--maintenance-marker")],
                &primary,
                &fallback
            )
            .is_err()
        );

        let manifest_with_flag = SystemManifest::from_toml_str(
            r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
args = ["--allow-maintenance-mode"]
memory_max_bytes = 67108864
pids_max = 64
"#,
        )
        .unwrap();
        let manifest_no_flag = SystemManifest::from_toml_str(
            r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 67108864
pids_max = 64
"#,
        )
        .unwrap();

        let state = dir.path().join("state");
        fs::create_dir_all(state.join("oquenad")).unwrap();
        assert!(!should_enter_maintenance_mode(
            false,
            &manifest_no_flag.cotes,
            false,
            &state
        ));
        assert!(should_enter_maintenance_mode(
            true,
            &manifest_no_flag.cotes,
            false,
            &state
        ));
        assert!(should_enter_maintenance_mode(
            false,
            &manifest_with_flag.cotes,
            false,
            &state
        ));
        assert!(!should_enter_maintenance_mode(
            true,
            &manifest_with_flag.cotes,
            true,
            &state
        ));
        fs::write(state.join("oquenad/provisioned.json"), b"{}").unwrap();
        assert!(!should_enter_maintenance_mode(
            true,
            &manifest_with_flag.cotes,
            false,
            &state
        ));

        let marker = dir.path().join("run/oquenad/maintenance.mode");
        write_maintenance_mode_marker(&marker, Some(&"ab".repeat(32)), None, None).unwrap();
        let parsed_marker: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
        assert_eq!(parsed_marker["mode"].as_str(), Some("day0_maintenance"));
        assert_eq!(
            parsed_marker["tpm_ek_fingerprint"].as_str(),
            Some("ab".repeat(32).as_str())
        );

        assert!(
            export_tpm_ek_if_available(
                &dir.path().join("missing-tpm"),
                &dir.path().join("ek.json")
            )
            .unwrap()
            .is_none()
        );
    }
}
