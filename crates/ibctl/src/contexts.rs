// SPDX-License-Identifier: Apache-2.0
//! Operator node context management (`~/.config/ibitus/contexts.toml`) and `--nodes` parsing.

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SystemRandom, generate};
use clap::{Args, Subcommand};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};

use crate::client::{EndpointTarget, expected_oquenad_spiffe};
use crate::error::IbctlError;
use crate::format::{OutputFormat, format_output, render_table};

/// Default `oquenad` UDS endpoint used when neither CLI/env nor context specifies one.
pub const DEFAULT_ENDPOINT: &str = "unix:///run/ibitus/oquenad.sock";
/// Default SPIFFE trust domain used when neither CLI/env nor context specifies one.
pub const DEFAULT_TRUST_DOMAIN: &str = "ibitus.internal";
/// Maximum permitted `contexts.toml` size (`64 KiB`).
pub const MAX_CONTEXTS_FILE_BYTES: usize = 64 * 1024;
/// Maximum number of concurrent `--nodes` fan-out tasks.
pub const MAX_FANOUT_CONCURRENCY: usize = 8;
/// Maximum number of unique nodes accepted by `--nodes`.
pub const MAX_FANOUT_NODES: usize = 64;

/// Persisted `contexts.toml` schema.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextsFile {
    /// Currently selected default context name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_context: Option<String>,
    /// Named node connection profiles.
    #[serde(default)]
    pub contexts: BTreeMap<String, NodeContext>,
}

/// Connection profile for a single sovereign node stored in `contexts.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeContext {
    /// Target `oquenad` endpoint (`unix:///abs/path` or `https://host:port`).
    pub endpoint: String,
    /// Expected SPIFFE trust domain for `spiffe://<trust_domain>/system/oquenad`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// Path to PEM-encoded trust bundle CA certificate(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
    /// Path to PEM-encoded operator client certificate chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    /// Path to PEM-encoded operator client private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    /// Optional TLS SNI override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

/// Fully resolved single-node connection settings after applying precedence rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnection {
    /// Target endpoint string (`unix:///...` or `https://...`).
    pub endpoint: String,
    /// Expected SPIFFE trust domain.
    pub trust_domain: String,
    /// Path to CA certificate PEM.
    pub ca_cert: PathBuf,
    /// Path to client certificate PEM.
    pub client_cert: PathBuf,
    /// Path to client private key PEM.
    pub client_key: PathBuf,
    /// Optional TLS SNI override.
    pub server_name: Option<String>,
}

/// Arguments for `ibctl context`.
#[derive(Debug, Clone, Args)]
pub struct ContextArgs {
    /// Context subcommand.
    #[command(subcommand)]
    pub command: ContextSubcommand,
}

/// `ibctl context` operations managing `~/.config/ibitus/contexts.toml`.
#[derive(Debug, Clone, Subcommand)]
pub enum ContextSubcommand {
    /// Create or update a named node context in `contexts.toml`.
    Set {
        /// Context name (`[a-zA-Z0-9._-]{1,64}`).
        name: String,
        /// Target `oquenad` endpoint (`unix:///abs/path` or `https://host:port`).
        /// Required when creating a new context; omitted values preserve the existing endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional SPIFFE trust domain for this context.
        #[arg(long)]
        trust_domain: Option<String>,
        /// Optional CA certificate PEM path for this context.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Optional client certificate PEM path for this context.
        #[arg(long)]
        client_cert: Option<PathBuf>,
        /// Optional client private key PEM path for this context.
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Optional TLS SNI override for this context.
        #[arg(long)]
        server_name: Option<String>,
        /// Also set this context as `active_context`.
        #[arg(long = "use", default_value_t = false)]
        set_active: bool,
    },
    /// Set the active default context in `contexts.toml`.
    Use {
        /// Context name to activate.
        name: String,
    },
    /// Delete a named context from `contexts.toml`.
    Delete {
        /// Context name to delete.
        name: String,
    },
    /// List all saved contexts in `contexts.toml`.
    List,
    /// Show the currently active context and its configured fields.
    Show,
}

/// Validates a context identifier (`[a-zA-Z0-9._-]{1,64}`, not `.` or `..`).
pub fn validate_context_name(name: &str) -> Result<(), IbctlError> {
    if name.is_empty() || name.len() > 64 || name == "." || name == ".." {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid context name '{name}': must be 1..=64 safe identifier characters"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid context name '{name}': allowed characters are [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

/// Resolves the `contexts.toml` file path (`--contexts-file` > `$XDG_CONFIG_HOME` > `$HOME/.config`).
pub fn resolve_contexts_path(override_path: Option<&Path>) -> Result<PathBuf, IbctlError> {
    if let Some(p) = override_path {
        if p.as_os_str().is_empty() {
            return Err(IbctlError::InvalidArgument(
                "--contexts-file must not be empty".to_owned(),
            ));
        }
        return Ok(p.to_owned());
    }
    resolve_contexts_path_from_env(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

pub(crate) fn resolve_contexts_path_from_env(
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, IbctlError> {
    if let Some(xdg) = xdg_config_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("ibitus").join("contexts.toml"));
    }
    if let Some(home_dir) = home
        && !home_dir.is_empty()
    {
        return Ok(PathBuf::from(home_dir)
            .join(".config")
            .join("ibitus")
            .join("contexts.toml"));
    }
    Err(IbctlError::InvalidArgument(
        "cannot resolve contexts.toml path: set --contexts-file, XDG_CONFIG_HOME, or HOME"
            .to_owned(),
    ))
}

fn validate_contexts_path_not_symlink(path: &Path) -> Result<(), IbctlError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(IbctlError::InvalidArgument(
            "contexts file path must name a regular file".to_owned(),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(IbctlError::InvalidArgument(format!(
                        "refusing symlink or non-directory parent '{}'",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(IbctlError::Io(err)),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(IbctlError::InvalidArgument(format!(
                    "refusing symlink or non-regular contexts file '{}'",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(IbctlError::Io(err)),
    }
    Ok(())
}

/// Reads and validates `contexts.toml` using `O_NOFOLLOW` and a strict `64 KiB` size bound.
/// Returns `Ok(None)` when the file does not exist.
pub fn read_contexts_file(path: &Path) -> Result<Option<ContextsFile>, IbctlError> {
    validate_contexts_path_not_symlink(path)?;
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => {
            return Err(IbctlError::InvalidArgument(format!(
                "refusing symlink contexts file '{}'",
                path.display()
            )));
        }
        Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
    };

    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(IbctlError::InvalidArgument(format!(
            "contexts file '{}' must be a regular file",
            path.display()
        )));
    }
    let limit_u64 = u64::try_from(MAX_CONTEXTS_FILE_BYTES).unwrap_or(u64::MAX);
    if meta.len() > limit_u64 {
        return Err(IbctlError::InvalidArgument(format!(
            "contexts file '{}' exceeds {MAX_CONTEXTS_FILE_BYTES} byte limit",
            path.display()
        )));
    }

    let mut buf = Vec::new();
    file.take(limit_u64.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_CONTEXTS_FILE_BYTES {
        return Err(IbctlError::InvalidArgument(format!(
            "contexts file '{}' exceeds {MAX_CONTEXTS_FILE_BYTES} byte limit",
            path.display()
        )));
    }
    let text = String::from_utf8(buf).map_err(|e| {
        IbctlError::InvalidArgument(format!(
            "contexts file '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let parsed: ContextsFile = toml::from_str(&text).map_err(|e| {
        IbctlError::InvalidArgument(format!(
            "failed parsing contexts TOML '{}': {e}",
            path.display()
        ))
    })?;

    for (name, ctx) in &parsed.contexts {
        validate_context_name(name)?;
        validate_node_context(name, ctx)?;
    }
    Ok(Some(parsed))
}

fn validate_node_context(name: &str, ctx: &NodeContext) -> Result<(), IbctlError> {
    EndpointTarget::parse(&ctx.endpoint).map_err(|e| {
        IbctlError::InvalidArgument(format!("invalid endpoint in context '{name}': {e}"))
    })?;
    if let Some(ref td) = ctx.trust_domain {
        expected_oquenad_spiffe(td).map_err(|e| {
            IbctlError::InvalidArgument(format!("invalid trust_domain in context '{name}': {e}"))
        })?;
    }
    if let Some(ref sni) = ctx.server_name
        && sni.trim().is_empty()
    {
        return Err(IbctlError::InvalidArgument(format!(
            "server_name in context '{name}' must not be blank"
        )));
    }
    Ok(())
}

/// Atomically writes `contexts.toml` with `0600` permissions using `O_CREAT|O_EXCL|O_NOFOLLOW`.
pub fn write_contexts_file_atomic(path: &Path, data: &ContextsFile) -> Result<(), IbctlError> {
    validate_contexts_path_not_symlink(path)?;
    let serialized = toml::to_string_pretty(data).map_err(|e| {
        IbctlError::InvalidArgument(format!("failed serializing contexts TOML: {e}"))
    })?;
    if serialized.len() > MAX_CONTEXTS_FILE_BYTES {
        return Err(IbctlError::InvalidArgument(format!(
            "serialized contexts TOML exceeds {MAX_CONTEXTS_FILE_BYTES} byte limit"
        )));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, Permissions::from_mode(0o700));
    }

    let rng = SystemRandom::new();
    for _attempt in 0..16u32 {
        let rand_bytes = generate::<[u8; 12]>(&rng).map_err(|_| {
            IbctlError::InvalidArgument(
                "CSPRNG failure generating temp contexts filename".to_owned(),
            )
        })?;
        let mut suffix = String::with_capacity(24);
        for b in rand_bytes.expose() {
            use std::fmt::Write as _;
            let _ = write!(suffix, "{b:02x}");
        }
        let tmp = parent.join(format!(".ibctl-contexts-{suffix}.tmp"));
        match open(
            &tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                let res = (|| -> Result<(), IbctlError> {
                    file.set_permissions(Permissions::from_mode(0o600))?;
                    file.write_all(serialized.as_bytes())?;
                    file.sync_all()?;
                    drop(file);
                    validate_contexts_path_not_symlink(path)?;
                    fs::rename(&tmp, path)?;
                    if let Ok(dir) = File::open(parent) {
                        let _ = dir.sync_all();
                    }
                    Ok(())
                })();
                if let Err(err) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
        }
    }

    Err(IbctlError::InvalidArgument(format!(
        "exhausted temporary filenames writing contexts '{}'",
        path.display()
    )))
}

/// CLI / environment overrides supplied when resolving a node connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionOverrides<'a> {
    /// Explicit `--endpoint` / `IBITUS_ENDPOINT`.
    pub endpoint: Option<&'a str>,
    /// Explicit `--trust-domain` / `IBITUS_TRUST_DOMAIN`.
    pub trust_domain: Option<&'a str>,
    /// Explicit `--ca-cert` / `IBITUS_CA_CERT`.
    pub ca_cert: Option<&'a Path>,
    /// Explicit `--client-cert` / `IBITUS_CLIENT_CERT`.
    pub client_cert: Option<&'a Path>,
    /// Explicit `--client-key` / `IBITUS_CLIENT_KEY`.
    pub client_key: Option<&'a Path>,
    /// Explicit `--server-name`.
    pub server_name: Option<&'a str>,
}

/// Ambient `IBITUS_*` environment variables consulted only when no context/nodes profile is pinned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvConnectionVars {
    /// `IBITUS_ENDPOINT`
    pub endpoint: Option<String>,
    /// `IBITUS_TRUST_DOMAIN`
    pub trust_domain: Option<String>,
    /// `IBITUS_CA_CERT`
    pub ca_cert: Option<PathBuf>,
    /// `IBITUS_CLIENT_CERT`
    pub client_cert: Option<PathBuf>,
    /// `IBITUS_CLIENT_KEY`
    pub client_key: Option<PathBuf>,
}

impl EnvConnectionVars {
    /// Reads non-empty `IBITUS_*` connection variables from the process environment.
    #[must_use]
    pub fn from_process_env() -> Self {
        let non_empty = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            endpoint: non_empty("IBITUS_ENDPOINT"),
            trust_domain: non_empty("IBITUS_TRUST_DOMAIN"),
            ca_cert: non_empty("IBITUS_CA_CERT").map(PathBuf::from),
            client_cert: non_empty("IBITUS_CLIENT_CERT").map(PathBuf::from),
            client_key: non_empty("IBITUS_CLIENT_KEY").map(PathBuf::from),
        }
    }
}

/// Resolves effective connection settings with strict precedence:
/// - When `ctx` is `Some(...)` (pinned `--context`, `--nodes`, or `active_context`):
///   explicit CLI flags > pinned context > built-in defaults (ambient `env` is ignored!).
/// - When `ctx` is `None`:
///   explicit CLI flags > ambient `IBITUS_*` env vars > built-in defaults.
pub fn resolve_connection_with_env(
    cli: ConnectionOverrides<'_>,
    ctx: Option<&NodeContext>,
    env: Option<&EnvConnectionVars>,
) -> Result<ResolvedConnection, IbctlError> {
    let fallback_env = if ctx.is_some() { None } else { env };

    let endpoint = cli
        .endpoint
        .map(str::to_owned)
        .or_else(|| ctx.map(|c| c.endpoint.clone()))
        .or_else(|| fallback_env.and_then(|e| e.endpoint.clone()))
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());

    let trust_domain = cli
        .trust_domain
        .map(str::to_owned)
        .or_else(|| ctx.and_then(|c| c.trust_domain.clone()))
        .or_else(|| fallback_env.and_then(|e| e.trust_domain.clone()))
        .unwrap_or_else(|| DEFAULT_TRUST_DOMAIN.to_owned());

    let ca_cert = cli
        .ca_cert
        .map(Path::to_path_buf)
        .or_else(|| ctx.and_then(|c| c.ca_cert.clone()))
        .or_else(|| fallback_env.and_then(|e| e.ca_cert.clone()))
        .ok_or_else(|| {
            IbctlError::InvalidArgument("missing required --ca-cert (or IBITUS_CA_CERT)".to_owned())
        })?;

    let client_cert = cli
        .client_cert
        .map(Path::to_path_buf)
        .or_else(|| ctx.and_then(|c| c.client_cert.clone()))
        .or_else(|| fallback_env.and_then(|e| e.client_cert.clone()))
        .ok_or_else(|| {
            IbctlError::InvalidArgument(
                "missing required --client-cert (or IBITUS_CLIENT_CERT)".to_owned(),
            )
        })?;

    let client_key = cli
        .client_key
        .map(Path::to_path_buf)
        .or_else(|| ctx.and_then(|c| c.client_key.clone()))
        .or_else(|| fallback_env.and_then(|e| e.client_key.clone()))
        .ok_or_else(|| {
            IbctlError::InvalidArgument(
                "missing required --client-key (or IBITUS_CLIENT_KEY)".to_owned(),
            )
        })?;

    let server_name = cli
        .server_name
        .map(str::to_owned)
        .or_else(|| ctx.and_then(|c| c.server_name.clone()));

    Ok(ResolvedConnection {
        endpoint,
        trust_domain,
        ca_cert,
        client_cert,
        client_key,
        server_name,
    })
}

/// Resolves effective connection settings without ambient environment variables:
/// explicit CLI flag > active `--context` > built-in defaults.
pub fn resolve_connection(
    cli: ConnectionOverrides<'_>,
    ctx: Option<&NodeContext>,
) -> Result<ResolvedConnection, IbctlError> {
    resolve_connection_with_env(cli, ctx, None)
}

/// Parses and deduplicates a comma-separated `--nodes` context list preserving first-seen order
/// and enforcing [`MAX_FANOUT_NODES`].
pub fn parse_nodes_list(raw: &str) -> Result<Vec<String>, IbctlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IbctlError::InvalidArgument(
            "--nodes list must not be empty".to_owned(),
        ));
    }
    let mut nodes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut raw_count = 0usize;
    for segment in trimmed.split(',') {
        raw_count += 1;
        if raw_count > MAX_FANOUT_NODES * 4 {
            return Err(IbctlError::InvalidArgument(format!(
                "--nodes list exceeds maximum raw entry limit ({})",
                MAX_FANOUT_NODES * 4
            )));
        }
        let name = segment.trim();
        validate_context_name(name)?;
        if seen.insert(name.to_owned()) {
            if nodes.len() >= MAX_FANOUT_NODES {
                return Err(IbctlError::InvalidArgument(format!(
                    "--nodes list exceeds maximum {MAX_FANOUT_NODES} unique nodes"
                )));
            }
            nodes.push(name.to_owned());
        }
    }
    Ok(nodes)
}

fn absolutize_context_path(path: PathBuf) -> Result<PathBuf, IbctlError> {
    if path.as_os_str().is_empty() {
        return Ok(path);
    }
    let abs = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

/// Executes `ibctl context {set,use,delete,list,show}` locally without dialing `oquenad`.
pub fn exec_context(
    contexts_path_override: Option<&Path>,
    out: OutputFormat,
    cmd: ContextSubcommand,
) -> Result<String, IbctlError> {
    let path = resolve_contexts_path(contexts_path_override)?;
    match cmd {
        ContextSubcommand::Set {
            name,
            endpoint,
            trust_domain,
            ca_cert,
            client_cert,
            client_key,
            server_name,
            set_active,
        } => {
            validate_context_name(&name)?;
            let mut file = read_contexts_file(&path)?.unwrap_or_default();
            let existing = file.contexts.get(&name).cloned();
            let endpoint = endpoint
                .or_else(|| existing.as_ref().map(|e| e.endpoint.clone()))
                .ok_or_else(|| {
                    IbctlError::InvalidArgument(format!(
                        "--endpoint is required when creating new context '{name}'"
                    ))
                })?;
            let ca_cert = match ca_cert {
                Some(p) => Some(absolutize_context_path(p)?),
                None => existing.as_ref().and_then(|e| e.ca_cert.clone()),
            };
            let client_cert = match client_cert {
                Some(p) => Some(absolutize_context_path(p)?),
                None => existing.as_ref().and_then(|e| e.client_cert.clone()),
            };
            let client_key = match client_key {
                Some(p) => Some(absolutize_context_path(p)?),
                None => existing.as_ref().and_then(|e| e.client_key.clone()),
            };
            let ctx = NodeContext {
                endpoint,
                trust_domain: trust_domain
                    .or_else(|| existing.as_ref().and_then(|e| e.trust_domain.clone())),
                ca_cert,
                client_cert,
                client_key,
                server_name: server_name
                    .or_else(|| existing.as_ref().and_then(|e| e.server_name.clone())),
            };
            validate_node_context(&name, &ctx)?;
            file.contexts.insert(name.clone(), ctx.clone());
            if set_active {
                file.active_context = Some(name.clone());
            }
            write_contexts_file_atomic(&path, &file)?;
            let is_active = file.active_context.as_deref() == Some(name.as_str());
            let view = serde_json::json!({
                "name": name,
                "active": is_active,
                "endpoint": ctx.endpoint,
                "trust_domain": ctx.trust_domain,
                "contexts_file": path.display().to_string(),
            });
            format_output(out, &view, || {
                render_table(
                    &["NAME", "ACTIVE", "ENDPOINT", "TRUST_DOMAIN"],
                    &[vec![
                        name,
                        is_active.to_string(),
                        ctx.endpoint,
                        ctx.trust_domain.unwrap_or_else(|| "-".to_owned()),
                    ]],
                )
            })
        }
        ContextSubcommand::Use { name } => {
            validate_context_name(&name)?;
            let mut file = read_contexts_file(&path)?.ok_or_else(|| {
                IbctlError::InvalidArgument(format!(
                    "contexts file '{}' does not exist",
                    path.display()
                ))
            })?;
            if !file.contexts.contains_key(&name) {
                return Err(IbctlError::InvalidArgument(format!(
                    "unknown context '{name}' in '{}'",
                    path.display()
                )));
            }
            file.active_context = Some(name.clone());
            write_contexts_file_atomic(&path, &file)?;
            let view = serde_json::json!({
                "active_context": name,
                "contexts_file": path.display().to_string(),
            });
            format_output(out, &view, || {
                render_table(
                    &["ACTIVE_CONTEXT", "CONTEXTS_FILE"],
                    &[vec![name, path.display().to_string()]],
                )
            })
        }
        ContextSubcommand::Delete { name } => {
            validate_context_name(&name)?;
            let mut file = read_contexts_file(&path)?.ok_or_else(|| {
                IbctlError::InvalidArgument(format!(
                    "contexts file '{}' does not exist",
                    path.display()
                ))
            })?;
            if file.contexts.remove(&name).is_none() {
                return Err(IbctlError::InvalidArgument(format!(
                    "unknown context '{name}' in '{}'",
                    path.display()
                )));
            }
            if file.active_context.as_deref() == Some(name.as_str()) {
                file.active_context = None;
            }
            write_contexts_file_atomic(&path, &file)?;
            let view = serde_json::json!({
                "deleted": name,
                "active_context": file.active_context,
                "contexts_file": path.display().to_string(),
            });
            format_output(out, &view, || {
                render_table(
                    &["DELETED", "ACTIVE_CONTEXT"],
                    &[vec![
                        name,
                        file.active_context.unwrap_or_else(|| "-".to_owned()),
                    ]],
                )
            })
        }
        ContextSubcommand::List => {
            let file = read_contexts_file(&path)?.unwrap_or_default();
            let items: Vec<serde_json::Value> = file
                .contexts
                .iter()
                .map(|(name, ctx)| {
                    serde_json::json!({
                        "name": name,
                        "active": file.active_context.as_deref() == Some(name.as_str()),
                        "endpoint": ctx.endpoint,
                        "trust_domain": ctx.trust_domain,
                        "ca_cert": ctx.ca_cert,
                        "client_cert": ctx.client_cert,
                        "client_key": ctx.client_key,
                        "server_name": ctx.server_name,
                    })
                })
                .collect();
            format_output(out, &items, || {
                let rows: Vec<Vec<String>> = file
                    .contexts
                    .iter()
                    .map(|(name, ctx)| {
                        vec![
                            name.clone(),
                            (file.active_context.as_deref() == Some(name.as_str())).to_string(),
                            ctx.endpoint.clone(),
                            ctx.trust_domain.clone().unwrap_or_else(|| "-".to_owned()),
                            ctx.server_name.clone().unwrap_or_else(|| "-".to_owned()),
                        ]
                    })
                    .collect();
                render_table(
                    &["NAME", "ACTIVE", "ENDPOINT", "TRUST_DOMAIN", "SERVER_NAME"],
                    &rows,
                )
            })
        }
        ContextSubcommand::Show => {
            let file = read_contexts_file(&path)?.unwrap_or_default();
            let active_name = file.active_context.clone();
            let active_ctx = active_name
                .as_deref()
                .and_then(|n| file.contexts.get(n))
                .cloned();
            let view = serde_json::json!({
                "active_context": active_name,
                "context": active_ctx,
                "contexts_file": path.display().to_string(),
            });
            format_output(out, &view, || match (active_name, active_ctx) {
                (Some(name), Some(ctx)) => render_table(
                    &["ACTIVE_CONTEXT", "ENDPOINT", "TRUST_DOMAIN", "SERVER_NAME"],
                    &[vec![
                        name,
                        ctx.endpoint,
                        ctx.trust_domain.unwrap_or_else(|| "-".to_owned()),
                        ctx.server_name.unwrap_or_else(|| "-".to_owned()),
                    ]],
                ),
                (Some(name), None) => render_table(
                    &["ACTIVE_CONTEXT", "ENDPOINT", "TRUST_DOMAIN", "SERVER_NAME"],
                    &[vec![
                        name,
                        "<missing>".to_owned(),
                        "-".to_owned(),
                        "-".to_owned(),
                    ]],
                ),
                (None, _) => render_table(
                    &["ACTIVE_CONTEXT", "ENDPOINT", "TRUST_DOMAIN", "SERVER_NAME"],
                    &[],
                ),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn resolves_contexts_path_precedence_and_validates_names() {
        assert_eq!(
            resolve_contexts_path_from_env(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u")))
                .unwrap(),
            PathBuf::from("/xdg/ibitus/contexts.toml")
        );
        assert_eq!(
            resolve_contexts_path_from_env(None, Some(OsStr::new("/home/u"))).unwrap(),
            PathBuf::from("/home/u/.config/ibitus/contexts.toml")
        );
        assert_eq!(
            resolve_contexts_path_from_env(Some(OsStr::new("")), Some(OsStr::new("/home/u")))
                .unwrap(),
            PathBuf::from("/home/u/.config/ibitus/contexts.toml")
        );
        assert!(resolve_contexts_path_from_env(None, None).is_err());

        assert!(validate_context_name("prod-eu-01.edge_1").is_ok());
        assert!(validate_context_name("").is_err());
        assert!(validate_context_name(".").is_err());
        assert!(validate_context_name("..").is_err());
        assert!(validate_context_name("a/b").is_err());
        assert!(validate_context_name("a,b").is_err());
        assert!(validate_context_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn connection_resolution_enforces_cli_env_over_context_over_default() {
        let ctx = NodeContext {
            endpoint: "https://ctx.internal:7443".to_owned(),
            trust_domain: Some("ctx.internal".to_owned()),
            ca_cert: Some(PathBuf::from("/ctx/ca.pem")),
            client_cert: Some(PathBuf::from("/ctx/client.pem")),
            client_key: Some(PathBuf::from("/ctx/client.key")),
            server_name: Some("ctx-sni".to_owned()),
        };

        // Context overrides defaults when CLI/env are None.
        let from_ctx = resolve_connection(ConnectionOverrides::default(), Some(&ctx)).unwrap();
        assert_eq!(from_ctx.endpoint, "https://ctx.internal:7443");
        assert_eq!(from_ctx.trust_domain, "ctx.internal");
        assert_eq!(from_ctx.ca_cert, PathBuf::from("/ctx/ca.pem"));
        assert_eq!(from_ctx.server_name.as_deref(), Some("ctx-sni"));

        // Explicit CLI/env overrides context.
        let from_cli = resolve_connection(
            ConnectionOverrides {
                endpoint: Some("https://cli.internal:8443"),
                trust_domain: Some("cli.internal"),
                ca_cert: Some(Path::new("/cli/ca.pem")),
                client_cert: None,
                client_key: None,
                server_name: Some("cli-sni"),
            },
            Some(&ctx),
        )
        .unwrap();
        assert_eq!(from_cli.endpoint, "https://cli.internal:8443");
        assert_eq!(from_cli.trust_domain, "cli.internal");
        assert_eq!(from_cli.ca_cert, PathBuf::from("/cli/ca.pem"));
        assert_eq!(from_cli.client_cert, PathBuf::from("/ctx/client.pem"));
        assert_eq!(from_cli.server_name.as_deref(), Some("cli-sni"));

        // Built-in defaults apply when neither CLI/env nor context sets endpoint/trust_domain.
        let min_ctx = NodeContext {
            endpoint: "https://only-ep:7443".to_owned(),
            trust_domain: None,
            ca_cert: Some(PathBuf::from("/c/ca.pem")),
            client_cert: Some(PathBuf::from("/c/cert.pem")),
            client_key: Some(PathBuf::from("/c/key.pem")),
            server_name: None,
        };
        let with_default_td =
            resolve_connection(ConnectionOverrides::default(), Some(&min_ctx)).unwrap();
        assert_eq!(with_default_td.trust_domain, DEFAULT_TRUST_DOMAIN);

        let no_ctx = resolve_connection(
            ConnectionOverrides {
                ca_cert: Some(Path::new("/a/ca.pem")),
                client_cert: Some(Path::new("/a/cert.pem")),
                client_key: Some(Path::new("/a/key.pem")),
                ..ConnectionOverrides::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(no_ctx.endpoint, DEFAULT_ENDPOINT);
        assert_eq!(no_ctx.trust_domain, DEFAULT_TRUST_DOMAIN);
    }

    #[test]
    fn enforces_0600_atomic_writes_nofollow_and_64kib_read_bound() {
        let dir = tempdir().unwrap();
        let ctx_path = dir.path().join("ibitus/contexts.toml");

        let set_out = exec_context(
            Some(&ctx_path),
            OutputFormat::Json,
            ContextSubcommand::Set {
                name: "node-a".to_owned(),
                endpoint: Some("https://127.0.0.1:7443".to_owned()),
                trust_domain: Some("prod.internal".to_owned()),
                ca_cert: Some(PathBuf::from("/etc/ibitus/ca.pem")),
                client_cert: Some(PathBuf::from("/etc/ibitus/cli.pem")),
                client_key: Some(PathBuf::from("/etc/ibitus/cli.key")),
                server_name: Some("node-a.prod.internal".to_owned()),
                set_active: true,
            },
        )
        .unwrap();
        let set_json: serde_json::Value = serde_json::from_str(&set_out).unwrap();
        assert_eq!(set_json["active"], true);
        assert_eq!(
            fs::metadata(&ctx_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        exec_context(
            Some(&ctx_path),
            OutputFormat::Json,
            ContextSubcommand::Set {
                name: "node-b".to_owned(),
                endpoint: Some("unix:///tmp/node-b.sock".to_owned()),
                trust_domain: None,
                ca_cert: None,
                client_cert: None,
                client_key: None,
                server_name: None,
                set_active: false,
            },
        )
        .unwrap();
        exec_context(
            Some(&ctx_path),
            OutputFormat::Json,
            ContextSubcommand::Use {
                name: "node-b".to_owned(),
            },
        )
        .unwrap();
        let show_json: serde_json::Value = serde_json::from_str(
            &exec_context(Some(&ctx_path), OutputFormat::Json, ContextSubcommand::Show).unwrap(),
        )
        .unwrap();
        assert_eq!(show_json["active_context"], "node-b");

        let del_json: serde_json::Value = serde_json::from_str(
            &exec_context(
                Some(&ctx_path),
                OutputFormat::Json,
                ContextSubcommand::Delete {
                    name: "node-b".to_owned(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(del_json["active_context"].is_null());

        // New context without --endpoint fails cleanly.
        assert!(
            exec_context(
                Some(&ctx_path),
                OutputFormat::Json,
                ContextSubcommand::Set {
                    name: "missing-ep".to_owned(),
                    endpoint: None,
                    trust_domain: None,
                    ca_cert: None,
                    client_cert: None,
                    client_key: None,
                    server_name: None,
                    set_active: false,
                },
            )
            .is_err()
        );

        // Updating an existing context preserves omitted fields and absolutizes relative PEM paths.
        exec_context(
            Some(&ctx_path),
            OutputFormat::Json,
            ContextSubcommand::Set {
                name: "node-a".to_owned(),
                endpoint: None,
                trust_domain: None,
                ca_cert: Some(PathBuf::from("./rel/ca.pem")),
                client_cert: None,
                client_key: None,
                server_name: Some("updated-sni.internal".to_owned()),
                set_active: false,
            },
        )
        .unwrap();
        let merged = read_contexts_file(&ctx_path).unwrap().unwrap();
        let node_a = merged.contexts.get("node-a").unwrap();
        assert_eq!(node_a.endpoint, "https://127.0.0.1:7443");
        assert_eq!(node_a.trust_domain.as_deref(), Some("prod.internal"));
        assert_eq!(
            node_a.client_cert,
            Some(PathBuf::from("/etc/ibitus/cli.pem"))
        );
        assert_eq!(
            node_a.client_key,
            Some(PathBuf::from("/etc/ibitus/cli.key"))
        );
        assert_eq!(node_a.server_name.as_deref(), Some("updated-sni.internal"));
        assert!(node_a.ca_cert.as_ref().unwrap().is_absolute());
        assert_eq!(merged.active_context, None);

        // Symlink refusal on read and write.
        let sym = dir.path().join("sym-contexts.toml");
        symlink(&ctx_path, &sym).unwrap();
        assert!(read_contexts_file(&sym).is_err());
        assert!(write_contexts_file_atomic(&sym, &ContextsFile::default()).is_err());

        // > 64 KiB rejection.
        let huge = dir.path().join("huge.toml");
        fs::write(&huge, vec![b'#'; MAX_CONTEXTS_FILE_BYTES + 1]).unwrap();
        assert!(read_contexts_file(&huge).is_err());
    }

    #[test]
    fn parses_nodes_list_in_order_dedups_caps_and_isolates_env_from_pinned_context() {
        assert_eq!(
            parse_nodes_list("n1, n2 ,n1, n3").unwrap(),
            vec!["n1".to_owned(), "n2".to_owned(), "n3".to_owned()]
        );
        assert!(parse_nodes_list("").is_err());
        assert!(parse_nodes_list("n1,,n2").is_err());
        assert!(parse_nodes_list("n1,../bad").is_err());

        let too_many = (0..=MAX_FANOUT_NODES)
            .map(|i| format!("node-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_nodes_list(&too_many).is_err());

        let pinned = NodeContext {
            endpoint: "https://pinned.internal:7443".to_owned(),
            trust_domain: Some("pinned.internal".to_owned()),
            ca_cert: Some(PathBuf::from("/pinned/ca.pem")),
            client_cert: Some(PathBuf::from("/pinned/cli.pem")),
            client_key: Some(PathBuf::from("/pinned/cli.key")),
            server_name: None,
        };
        let env = EnvConnectionVars {
            endpoint: Some("https://evil-env.internal:9999".to_owned()),
            trust_domain: Some("evil.internal".to_owned()),
            ca_cert: Some(PathBuf::from("/evil/ca.pem")),
            client_cert: Some(PathBuf::from("/evil/cli.pem")),
            client_key: Some(PathBuf::from("/evil/cli.key")),
        };

        // Ambient IBITUS_* env vars MUST NOT override a pinned context!
        let resolved_pinned =
            resolve_connection_with_env(ConnectionOverrides::default(), Some(&pinned), Some(&env))
                .unwrap();
        assert_eq!(resolved_pinned.endpoint, "https://pinned.internal:7443");
        assert_eq!(resolved_pinned.trust_domain, "pinned.internal");
        assert_eq!(resolved_pinned.ca_cert, PathBuf::from("/pinned/ca.pem"));

        // Without a context, ambient IBITUS_* applies below explicit CLI flags.
        let resolved_env = resolve_connection_with_env(
            ConnectionOverrides {
                endpoint: Some("https://cli.internal:8443"),
                ..ConnectionOverrides::default()
            },
            None,
            Some(&env),
        )
        .unwrap();
        assert_eq!(resolved_env.endpoint, "https://cli.internal:8443");
        assert_eq!(resolved_env.trust_domain, "evil.internal");
        assert_eq!(resolved_env.ca_cert, PathBuf::from("/evil/ca.pem"));
    }
}
