// SPDX-License-Identifier: Apache-2.0
//! OCI Runtime Spec v1.0.2 bundle/state generation, safe POSIX `ustar` layer extraction,
//! and `overlayfs` mount-option validation (`#20`).

use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::digest;
use quatiara::v0::{CotisSpec, CotisState};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, fchmod, fstat, mkdirat, open, openat2,
    symlinkat, unlinkat,
};
use serde::{Deserialize, Serialize};

/// OCI Runtime Spec version emitted for Tier 1 bundles.
pub const OCI_SPEC_VERSION: &str = "1.0.2";
/// Maximum files extracted from a single uncompressed OCI `ustar` layer.
pub const MAX_LAYER_FILES: usize = 8_192;
/// Maximum total extracted bytes allowed from a single uncompressed OCI `ustar` layer (256 MiB).
pub const MAX_LAYER_BYTES: u64 = 256 * 1024 * 1024;
const TAR_BLOCK: usize = 512;

/// OCI Runtime Spec v1.0.2 top-level `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimeSpec {
    /// OCI runtime specification version string (`"1.0.2"`).
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    /// Container process configuration.
    pub process: OciProcess,
    /// Root filesystem descriptor.
    pub root: OciRoot,
    /// Container hostname.
    pub hostname: String,
    /// Configured mounts.
    pub mounts: Vec<OciMount>,
    /// Linux-specific isolation settings.
    pub linux: OciLinux,
}

/// OCI process execution section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciProcess {
    /// Always `false` for non-interactive container boot.
    pub terminal: bool,
    /// Unprivileged UID/GID identity.
    pub user: OciUser,
    /// Entrypoint executable and arguments.
    pub args: Vec<String>,
    /// Environment variables formatted as `KEY=VAL`.
    pub env: Vec<String>,
    /// Working directory inside container root.
    pub cwd: String,
    /// Prevents privilege escalation via `PR_SET_NO_NEW_PRIVS`.
    #[serde(rename = "noNewPrivileges")]
    pub no_new_privileges: bool,
}

/// OCI process numeric user identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciUser {
    /// Numeric UID (must be non-zero in production Tier 1).
    pub uid: u32,
    /// Numeric GID (must be non-zero in production Tier 1).
    pub gid: u32,
}

/// OCI root filesystem configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRoot {
    /// Relative path inside bundle directory (`"rootfs"`).
    pub path: String,
    /// Read-only rootfs flag.
    pub readonly: bool,
}

/// OCI mount entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciMount {
    /// Mount destination inside the container.
    pub destination: String,
    /// Filesystem or bind mount type.
    #[serde(rename = "type")]
    pub mount_type: String,
    /// Source path or filesystem pseudo-source.
    pub source: String,
    /// Mount options (`ro`, `nosuid`, `nodev`, `rshared`, etc.).
    pub options: Vec<String>,
}

/// OCI Linux isolation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLinux {
    /// Isolated Linux namespaces.
    pub namespaces: Vec<OciNamespace>,
    /// Cgroup v2 resource constraints.
    pub resources: OciLinuxResources,
    /// Optional cgroup path.
    #[serde(rename = "cgroupsPath")]
    pub cgroups_path: String,
}

/// OCI Linux namespace entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciNamespace {
    /// Namespace type (`pid`, `network`, `ipc`, `uts`, `mount`, `cgroup`).
    #[serde(rename = "type")]
    pub ns_type: String,
}

/// OCI cgroup v2 resource limits summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLinuxResources {
    /// Memory cap in bytes.
    pub memory_limit_bytes: u64,
    /// CPU quota in microseconds (`0` = unlimited).
    pub cpu_quota_micros: u64,
    /// CPU period in microseconds (`0` = default).
    pub cpu_period_micros: u64,
    /// Maximum PID count.
    pub pids_limit: u32,
}

/// OCI Runtime Spec v1.0.2 `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciContainerState {
    /// OCI runtime specification version (`"1.0.2"`).
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    /// Container (Cotis) identifier.
    pub id: String,
    /// Lifecycle status (`creating`, `created`, `running`, `stopped`).
    pub status: String,
    /// Host PID of container init when running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Absolute path to OCI bundle directory.
    pub bundle: String,
}

/// Builds an [`OciRuntimeSpec`] from a validated [`CotisSpec`].
pub fn build_oci_runtime_spec(
    spec: &CotisSpec,
    uid: u32,
    gid: u32,
    cgroups_path: &str,
    root_readonly: bool,
) -> Result<OciRuntimeSpec, String> {
    let limits = spec
        .limits
        .as_ref()
        .ok_or_else(|| "missing ResourceLimits for OCI runtime spec".to_owned())?;
    let mut env: Vec<String> = spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    env.sort();
    let mut mounts = vec![
        OciMount {
            destination: "/proc".to_owned(),
            mount_type: "proc".to_owned(),
            source: "proc".to_owned(),
            options: vec!["nosuid".to_owned(), "noexec".to_owned(), "nodev".to_owned()],
        },
        OciMount {
            destination: "/tmp".to_owned(),
            mount_type: "tmpfs".to_owned(),
            source: "tmpfs".to_owned(),
            options: vec![
                "nosuid".to_owned(),
                "noexec".to_owned(),
                "nodev".to_owned(),
                "size=16m".to_owned(),
            ],
        },
    ];
    for m in &spec.mounts {
        let mut opts = vec!["rbind".to_owned(), "nosuid".to_owned(), "nodev".to_owned()];
        if m.read_only {
            opts.push("ro".to_owned());
        }
        match quatiara::v0::MountPropagation::try_from(m.propagation) {
            Ok(quatiara::v0::MountPropagation::Rshared) => opts.push("rshared".to_owned()),
            Ok(quatiara::v0::MountPropagation::Rslave) => opts.push("rslave".to_owned()),
            _ => opts.push("rprivate".to_owned()),
        }
        mounts.push(OciMount {
            destination: m.destination.clone(),
            mount_type: "bind".to_owned(),
            source: m.source.clone(),
            options: opts,
        });
    }
    let namespaces = ["pid", "network", "ipc", "uts", "mount", "cgroup"]
        .into_iter()
        .map(|ns| OciNamespace {
            ns_type: ns.to_owned(),
        })
        .collect();
    Ok(OciRuntimeSpec {
        oci_version: OCI_SPEC_VERSION.to_owned(),
        process: OciProcess {
            terminal: false,
            user: OciUser { uid, gid },
            args: spec.command.clone(),
            env,
            cwd: "/".to_owned(),
            no_new_privileges: true,
        },
        root: OciRoot {
            path: "rootfs".to_owned(),
            readonly: root_readonly,
        },
        hostname: spec.cotis_id.clone(),
        mounts,
        linux: OciLinux {
            namespaces,
            resources: OciLinuxResources {
                memory_limit_bytes: limits.memory_max_bytes,
                cpu_quota_micros: limits.cpu_quota_micros,
                cpu_period_micros: limits.cpu_period_micros,
                pids_limit: limits.pids_max,
            },
            cgroups_path: cgroups_path.to_owned(),
        },
    })
}

fn atomic_write_json_0640<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize '{}': {e}", path.display()))?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| format!("open '{}': {e}", tmp.display()))?;
    f.write_all(&bytes)
        .map_err(|e| format!("write '{}': {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync '{}': {e}", tmp.display()))?;
    drop(f);
    fs::set_permissions(&tmp, Permissions::from_mode(0o640))
        .map_err(|e| format!("chmod '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename '{}': {e}", path.display()))
}

/// Persists `<cotis_dir>/bundle/config.json` atomically (`0o640`, `O_NOFOLLOW`).
pub fn write_oci_bundle_config(cotis_dir: &Path, spec: &OciRuntimeSpec) -> Result<PathBuf, String> {
    let path = cotis_dir.join("bundle/config.json");
    atomic_write_json_0640(&path, spec)?;
    Ok(path)
}

/// Persists `<cotis_dir>/state.json` matching OCI Runtime Spec v1.0.2 (`0o640`, `O_NOFOLLOW`).
pub fn write_oci_container_state(
    cotis_dir: &Path,
    cotis_id: &str,
    state: CotisState,
    pid: Option<u32>,
) -> Result<PathBuf, String> {
    let status = match state {
        CotisState::Allocated => "created",
        CotisState::Running | CotisState::Frozen => "running",
        CotisState::Stopped | CotisState::Failed | CotisState::Unspecified => "stopped",
    };
    let doc = OciContainerState {
        oci_version: OCI_SPEC_VERSION.to_owned(),
        id: cotis_id.to_owned(),
        status: status.to_owned(),
        pid,
        bundle: cotis_dir.join("bundle").display().to_string(),
    };
    let path = cotis_dir.join("state.json");
    atomic_write_json_0640(&path, &doc)?;
    Ok(path)
}

fn validate_overlay_path(path: &Path, label: &str) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 {label} path '{}'", path.display()))?;
    if !path.is_absolute()
        || raw.is_empty()
        || raw.contains(':')
        || raw.contains(',')
        || raw.contains('\0')
        || raw.contains("..")
    {
        return Err(format!("invalid overlayfs {label} path '{raw}'"));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "overlayfs {label} path '{raw}' must not be a symlink"
        ));
    }
    Ok(raw.to_owned())
}

/// Formats and validates Linux `overlayfs` mount options (`lowerdir=...,upperdir=...,workdir=...`),
/// rejecting option-injection characters (`:`, `,`, `\0`), relative paths, and symlinks.
pub fn format_overlayfs_options(
    lower_dirs: &[PathBuf],
    upper_dir: &Path,
    work_dir: &Path,
) -> Result<CString, String> {
    if lower_dirs.is_empty() {
        return Err("overlayfs requires at least one lowerdir".to_owned());
    }
    let mut lowers = Vec::with_capacity(lower_dirs.len());
    for dir in lower_dirs {
        lowers.push(validate_overlay_path(dir, "lowerdir")?);
    }
    let upper = validate_overlay_path(upper_dir, "upperdir")?;
    let work = validate_overlay_path(work_dir, "workdir")?;
    let opts = format!(
        "lowerdir={},upperdir={upper},workdir={work}",
        lowers.join(":")
    );
    CString::new(opts).map_err(|_| "overlayfs options contain interior NUL byte".to_owned())
}

fn parse_tar_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).trim().to_owned()
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let text = parse_tar_str(field);
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(&text, 8).map_err(|e| format!("invalid tar octal '{text}': {e}"))
}

fn sanitize_tar_rel_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty() || trimmed == "." {
        return Ok(PathBuf::new());
    }
    if trimmed.starts_with('/') || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(format!("unsafe tar entry path '{raw}'"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            _ => return Err(format!("unsafe tar path component in '{raw}'")),
        }
    }
    Ok(out)
}

fn is_safe_relative_symlink(link_target: &str, entry_rel: &Path) -> bool {
    if link_target.is_empty() || link_target.starts_with('/') || link_target.contains('\0') {
        return false;
    }
    let mut depth: i64 = entry_rel
        .parent()
        .map_or(0, |p| i64::try_from(p.components().count()).unwrap_or(0));
    for comp in Path::new(link_target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth = depth.saturating_add(1),
            Component::ParentDir => {
                depth = depth.saturating_sub(1);
                if depth < 0 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

const RESOLVE_STRICT_LAYER: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

fn ensure_dir_fd_strict(root_fd: &OwnedFd, rel_dir: &Path) -> Result<OwnedFd, String> {
    let mut cur = openat2(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_STRICT_LAYER,
    )
    .map_err(|e| format!("reopen layer root dirfd: {e}"))?;
    for comp in rel_dir.components() {
        let Component::Normal(name) = comp else {
            return Err(format!(
                "invalid layer path component in '{}'",
                rel_dir.display()
            ));
        };
        match mkdirat(&cur, name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(err) => {
                return Err(format!("tar mkdirat '{}': {err}", name.to_string_lossy()));
            }
        }
        cur = openat2(
            &cur,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_STRICT_LAYER,
        )
        .map_err(|e| format!("tar openat2 dir '{}': {e}", name.to_string_lossy()))?;
    }
    Ok(cur)
}

/// Safely extracts an uncompressed POSIX `ustar` OCI layer into `dest_dir` strictly anchored via
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, stripping SUID/SGID
/// bits and rejecting path traversal, chained symlink escapes, hardlinks, device nodes, and FIFOs.
pub fn extract_ustar_layer(
    tar_bytes: &[u8],
    dest_dir: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create layer dir '{}': {e}", dest_dir.display()))?;
    let root_fd = open(
        dest_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open layer root '{}': {e}", dest_dir.display()))?;
    let mut offset = 0usize;
    let mut files_seen = 0usize;
    let mut bytes_seen = 0u64;

    while offset.saturating_add(TAR_BLOCK) <= tar_bytes.len() {
        let hdr = &tar_bytes[offset..offset + TAR_BLOCK];
        offset += TAR_BLOCK;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = parse_tar_str(&hdr[0..100]);
        let prefix = parse_tar_str(&hdr[345..500]);
        let full_raw = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let rel = sanitize_tar_rel_path(&full_raw)?;
        let mode = u32::try_from(parse_tar_octal(&hdr[100..108])?).unwrap_or(0o644) & 0o0777;
        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];
        let linkname = parse_tar_str(&hdr[157..257]);
        let padded = usize::try_from(
            size.div_ceil(TAR_BLOCK as u64)
                .saturating_mul(TAR_BLOCK as u64),
        )
        .map_err(|_| "tar entry size overflow".to_owned())?;
        let data_len = usize::try_from(size).map_err(|_| "tar entry size overflow".to_owned())?;
        if offset.saturating_add(padded) > tar_bytes.len() {
            return Err("truncated tar layer archive".to_owned());
        }
        let payload = &tar_bytes[offset..offset + data_len];
        offset += padded;

        if rel.as_os_str().is_empty() {
            continue;
        }
        files_seen = files_seen.saturating_add(1);
        if files_seen > max_files {
            return Err(format!("tar layer exceeds max_files ({max_files})"));
        }
        let Some(leaf) = rel.file_name() else {
            return Err(format!("tar entry missing leaf filename: '{full_raw}'"));
        };
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        match typeflag {
            b'5' => {
                let dir_fd = ensure_dir_fd_strict(&root_fd, &rel)?;
                fchmod(&dir_fd, Mode::from_raw_mode(mode))
                    .map_err(|e| format!("tar fchmod dir '{full_raw}': {e}"))?;
            }
            0 | b'0' => {
                bytes_seen = bytes_seen.saturating_add(size);
                if bytes_seen > max_bytes {
                    return Err(format!("tar layer exceeds max_bytes ({max_bytes})"));
                }
                let parent_fd = ensure_dir_fd_strict(&root_fd, parent_rel)?;
                let file_fd = match openat2(
                    &parent_fd,
                    leaf,
                    OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::WRONLY
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(mode),
                    RESOLVE_STRICT_LAYER,
                ) {
                    Ok(fd) => fd,
                    Err(rustix::io::Errno::EXIST) => {
                        let st = rustix::fs::statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|e| format!("tar stat existing '{full_raw}': {e}"))?;
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            return Err(format!(
                                "tar refuses to overwrite non-regular entry '{full_raw}'"
                            ));
                        }
                        unlinkat(&parent_fd, leaf, AtFlags::empty())
                            .map_err(|e| format!("tar unlink existing '{full_raw}': {e}"))?;
                        openat2(
                            &parent_fd,
                            leaf,
                            OFlags::CREATE
                                | OFlags::EXCL
                                | OFlags::WRONLY
                                | OFlags::NOFOLLOW
                                | OFlags::CLOEXEC,
                            Mode::from_raw_mode(mode),
                            RESOLVE_STRICT_LAYER,
                        )
                        .map_err(|e| format!("tar openat2 '{full_raw}': {e}"))?
                    }
                    Err(err) => return Err(format!("tar openat2 '{full_raw}': {err}")),
                };
                fchmod(&file_fd, Mode::from_raw_mode(mode))
                    .map_err(|e| format!("tar fchmod '{full_raw}': {e}"))?;
                let mut f = File::from(file_fd);
                f.write_all(payload)
                    .map_err(|e| format!("tar write '{full_raw}': {e}"))?;
            }
            b'2' => {
                if !is_safe_relative_symlink(&linkname, &rel) {
                    return Err(format!("escaping tar symlink '{full_raw}' -> '{linkname}'"));
                }
                let parent_fd = ensure_dir_fd_strict(&root_fd, parent_rel)?;
                symlinkat(linkname.as_str(), &parent_fd, leaf)
                    .map_err(|e| format!("tar symlinkat '{full_raw}': {e}"))?;
            }
            other => {
                return Err(format!(
                    "unsupported/forbidden tar entry type '{}' for '{full_raw}'",
                    char::from(other)
                ));
            }
        }
    }
    Ok(())
}

fn read_and_verify_layer_blob(blob_path: &Path, expected_hex: &str) -> Result<Vec<u8>, String> {
    let fd = open(
        blob_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open layer blob '{}': {e}", blob_path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("stat layer blob '{}': {e}", blob_path.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!(
            "layer blob '{}' is not a regular file",
            blob_path.display()
        ));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if file_len > MAX_LAYER_BYTES {
        return Err(format!(
            "layer blob '{}' size {file_len} exceeds {MAX_LAYER_BYTES} byte limit",
            blob_path.display()
        ));
    }
    let mut reader = File::from(fd);
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read layer blob '{}': {e}", blob_path.display()))?;
        if n == 0 {
            break;
        }
        let next_len = u64::try_from(out.len().saturating_add(n)).unwrap_or(u64::MAX);
        if next_len > MAX_LAYER_BYTES {
            return Err(format!(
                "layer blob '{}' exceeded {MAX_LAYER_BYTES} byte limit while streaming",
                blob_path.display()
            ));
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        ctx.update(slice);
        out.extend_from_slice(slice);
    }
    let actual_hex: String = ctx
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual_hex != expected_hex {
        return Err(format!(
            "layer blob SHA-256 mismatch for '{}': expected {expected_hex}, got {actual_hex}",
            blob_path.display()
        ));
    }
    Ok(out)
}

fn validate_hex_digest(raw: &str) -> Option<String> {
    let hex = raw
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hex)
}

/// Resolves ordered `overlayfs` lowerdirs (top-most layer first) for `image_ref` from
/// `<state_dir>/images/registry.json`, lazily unpacking uncompressed `ustar` blobs into
/// `<state_dir>/images/layers/<hex>/`. Returns `Ok(Vec::new())` when no OCI layers exist.
pub fn resolve_overlay_lower_dirs(
    state_dir: &Path,
    image_ref: &str,
) -> Result<Vec<PathBuf>, String> {
    let reg_path = state_dir.join("images/registry.json");
    let Ok(raw_reg) = fs::read_to_string(&reg_path) else {
        return Ok(Vec::new());
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw_reg) else {
        return Ok(Vec::new());
    };
    let Some(images) = doc.get("images").and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    let Some(entry) = images
        .iter()
        .find(|i| i.get("image_ref").and_then(serde_json::Value::as_str) == Some(image_ref))
    else {
        return Ok(Vec::new());
    };
    let Some(layers) = entry
        .get("layer_digests")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(Vec::new());
    };
    let blobs_dir = state_dir.join("images/blobs/sha256");
    let layers_root = state_dir.join("images/layers");
    let mut dirs = Vec::new();
    for layer in layers {
        let Some(hex) = layer.as_str().and_then(validate_hex_digest) else {
            continue;
        };
        let unpacked = layers_root.join(&hex);
        if !unpacked.is_dir() {
            let blob_path = blobs_dir.join(&hex);
            let blob_bytes = read_and_verify_layer_blob(&blob_path, &hex)?;
            let stage = layers_root.join(format!(".{hex}.tmp.{}", std::process::id()));
            let _ = fs::remove_dir_all(&stage);
            let res = (|| -> Result<(), String> {
                extract_ustar_layer(&blob_bytes, &stage, MAX_LAYER_FILES, MAX_LAYER_BYTES)?;
                fs::rename(&stage, &unpacked)
                    .map_err(|e| format!("finalize layer dir '{}': {e}", unpacked.display()))
            })();
            if let Err(err) = res {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
        }
        dirs.push(unpacked);
    }
    // Linux overlayfs expects upper-most layer first in `lowerdir=...`.
    dirs.reverse();
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quatiara::v0::{CotisTier, MountPropagation, PrivateMount, ResourceLimits};
    use tempfile::tempdir;

    fn append_tar_entry(
        out: &mut Vec<u8>,
        name: &str,
        mode: u32,
        typeflag: u8,
        link: &str,
        data: &[u8],
    ) {
        let mut hdr = [0u8; TAR_BLOCK];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        let mode_s = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        let size_s = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[156] = typeflag;
        hdr[157..157 + link.len()].copy_from_slice(link.as_bytes());
        hdr[257..263].copy_from_slice(b"ustar\0");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % TAR_BLOCK;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, TAR_BLOCK - rem));
        }
    }

    #[test]
    fn builds_persists_oci_spec_state_and_formats_overlayfs_options() {
        let dir = tempdir().unwrap();
        let spec = CotisSpec {
            cotis_id: "app-oci-1".to_owned(),
            tier: CotisTier::Oci as i32,
            command: vec!["/usr/libexec/ibitus/worker".to_owned()],
            env: [("FOO".to_owned(), "bar".to_owned())].into_iter().collect(),
            limits: Some(ResourceLimits {
                memory_max_bytes: 32 * 1024 * 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                pids_max: 32,
                io_weight: 100,
            }),
            mounts: vec![PrivateMount {
                source: "/var/lib/ibitus/volumes/csi/pvc-1".to_owned(),
                destination: "/data".to_owned(),
                read_only: false,
                virtio_fs_dax: false,
                propagation: MountPropagation::Rshared as i32,
            }],
            trusted_workload: true,
            ..Default::default()
        };
        let oci =
            build_oci_runtime_spec(&spec, 65534, 65534, "/workloads/app-oci-1", true).unwrap();
        assert_eq!(oci.oci_version, "1.0.2");
        assert!(oci.process.no_new_privileges);
        assert!(oci.mounts[2].options.iter().any(|o| o == "rshared"));
        let cfg_path = write_oci_bundle_config(dir.path(), &oci).unwrap();
        assert!(cfg_path.exists());
        let state_path =
            write_oci_container_state(dir.path(), "app-oci-1", CotisState::Running, Some(42))
                .unwrap();
        let st_raw = fs::read_to_string(state_path).unwrap();
        assert!(st_raw.contains("\"status\": \"running\""));

        let opts = format_overlayfs_options(
            &[PathBuf::from("/layers/top"), PathBuf::from("/layers/base")],
            Path::new("/cotes/app/upper"),
            Path::new("/cotes/app/work"),
        )
        .unwrap();
        assert_eq!(
            opts.to_str().unwrap(),
            "lowerdir=/layers/top:/layers/base,upperdir=/cotes/app/upper,workdir=/cotes/app/work"
        );
        assert!(
            format_overlayfs_options(
                &[PathBuf::from("/bad,opt")],
                Path::new("/u"),
                Path::new("/w"),
            )
            .is_err()
        );
        assert!(format_overlayfs_options(&[], Path::new("/u"), Path::new("/w")).is_err());
    }

    #[test]
    fn extracts_ustar_layer_strips_suid_and_rejects_traversal_and_devices() {
        let dir = tempdir().unwrap();
        let mut tar = Vec::new();
        append_tar_entry(&mut tar, "bin/", 0o755, b'5', "", &[]);
        append_tar_entry(&mut tar, "bin/app", 0o4755, b'0', "", b"hello-oci");
        append_tar_entry(&mut tar, "bin/link", 0o777, b'2', "app", &[]);
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);

        let out = dir.path().join("layer");
        extract_ustar_layer(&tar, &out, 16, 4096).unwrap();
        assert_eq!(fs::read(out.join("bin/app")).unwrap(), b"hello-oci");
        assert_eq!(
            fs::metadata(out.join("bin/app"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7000,
            0,
            "SUID/SGID bits must be stripped"
        );
        assert_eq!(
            fs::read_link(out.join("bin/link")).unwrap(),
            PathBuf::from("app")
        );

        // Reject traversal, escaping symlink, and FIFO node.
        for bad in [
            ("../escape", b'0', "", b"x".as_slice()),
            ("a/b", b'2', "../../../etc/passwd", b"".as_slice()),
            ("dev/fifo", b'6', "", b"".as_slice()),
        ] {
            let mut bad_tar = Vec::new();
            append_tar_entry(&mut bad_tar, bad.0, 0o644, bad.1, bad.2, bad.3);
            bad_tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
            assert!(extract_ustar_layer(&bad_tar, &dir.path().join("bad"), 16, 4096).is_err());
        }

        // Chained symlink escape must be rejected fail-closed by openat2(RESOLVE_NO_SYMLINKS).
        let mut chain_tar = Vec::new();
        append_tar_entry(&mut chain_tar, "a", 0o777, b'2', "sub", &[]);
        append_tar_entry(&mut chain_tar, "a/pwn", 0o644, b'0', "", b"escape");
        chain_tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        assert!(extract_ustar_layer(&chain_tar, &dir.path().join("chain"), 16, 4096).is_err());

        // Resolve overlay lower dirs end-to-end with verified SHA-256 blobs.
        let mut tar2 = tar.clone();
        append_tar_entry(&mut tar2, "bin/extra", 0o644, b'0', "", b"layer2");
        tar2.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        let sha_hex = |data: &[u8]| -> String {
            digest::digest(&digest::SHA256, data)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let h1 = sha_hex(&tar);
        let h2 = sha_hex(&tar2);
        let blobs = dir.path().join("images/blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        fs::write(blobs.join(&h1), &tar).unwrap();
        fs::write(blobs.join(&h2), &tar2).unwrap();
        fs::write(
            dir.path().join("images/registry.json"),
            serde_json::json!({
                "schema_version": 3,
                "images": [{
                    "image_ref": "oci://local/demo:1",
                    "digest_sha256": format!("sha256:{}", "a".repeat(64)),
                    "layer_digests": [format!("sha256:{h1}"), format!("sha256:{h2}")]
                }]
            })
            .to_string(),
        )
        .unwrap();
        let lowers = resolve_overlay_lower_dirs(dir.path(), "oci://local/demo:1").unwrap();
        assert_eq!(lowers.len(), 2);
        assert!(lowers[0].ends_with(&h2), "top-most layer must come first");
        assert!(lowers[1].ends_with(&h1));

        // Tampered blob SHA-256 and oversized blob fail closed.
        let bad_hex = "f".repeat(64);
        fs::write(blobs.join(&bad_hex), b"tampered").unwrap();
        assert!(read_and_verify_layer_blob(&blobs.join(&bad_hex), &bad_hex).is_err());
        let huge_path = blobs.join("huge.blob");
        let huge_f = File::create(&huge_path).unwrap();
        huge_f.set_len(MAX_LAYER_BYTES + 1).unwrap();
        drop(huge_f);
        assert!(read_and_verify_layer_blob(&huge_path, &bad_hex).is_err());

        assert!(
            resolve_overlay_lower_dirs(dir.path(), "oci://local/missing:1")
                .unwrap()
                .is_empty()
        );
    }
}
