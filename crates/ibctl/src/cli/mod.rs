// SPDX-License-Identifier: Apache-2.0
//! Modular command-line dispatch across all 7 `quatiara.v0` services (`ibctl`).

mod args;
mod cotis;
#[cfg(test)]
mod docs_tests;
mod inspect;
mod node;
mod storage_pisan;

use std::ffi::OsString;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};
use tokio::task::JoinSet;

pub use args::*;
pub use cotis::{run_debug_session_interactive, run_debug_session_interactive_with_stderr};

use crate::client::{
    EndpointTarget, IbitusClient, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
};
use crate::contexts::{
    ConnectionOverrides, EnvConnectionVars, MAX_FANOUT_CONCURRENCY, NodeContext,
    ResolvedConnection, exec_context_with_options, parse_nodes_list, read_contexts_file,
    resolve_connection_with_env, resolve_contexts_path, validate_context_name,
};
use crate::doctor;
use crate::error::IbctlError;
pub use crate::format::OutputFormat;
use crate::format::{
    RenderOptions, detect_color_enabled, format_output, render_table_with_options, sanitize_cell,
};

/// Default per-RPC timeout in seconds for unary and snapshot operations.
pub const DEFAULT_UNARY_TIMEOUT_SECS: u64 = 30;
/// Default timeout in seconds for long-lived streaming RPCs (`kmsg --follow`, `capture`).
pub const DEFAULT_LONG_STREAM_TIMEOUT_SECS: u64 = 3600;

struct TrackingWriter<W> {
    inner: W,
    broken_pipe: bool,
}

impl<W> TrackingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            broken_pipe: false,
        }
    }
}

impl<W: Write> Write for TrackingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let res = self.inner.write(buf);
        if matches!(&res, Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe) {
            self.broken_pipe = true;
        }
        res
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let res = self.inner.flush();
        if matches!(&res, Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe) {
            self.broken_pipe = true;
        }
        res
    }
}

fn ignore_stdout_broken_pipe(
    res: Result<(), IbctlError>,
    stdout_broken_pipe: bool,
) -> Result<(), IbctlError> {
    if stdout_broken_pipe
        && matches!(&res, Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::BrokenPipe)
    {
        Ok(())
    } else {
        res
    }
}

/// Parses OS arguments (printing `--help` / `--version` cleanly to stdout with `Ok(())`),
/// executes the requested RPC, and streams formatted output to stdout.
pub async fn run_from_args<I, T>(args: I) -> Result<(), IbctlError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match IbctlCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let mut stdout = TrackingWriter::new(std::io::stdout());
            let res = write!(stdout, "{err}")
                .and_then(|()| stdout.flush())
                .map_err(IbctlError::from);
            return ignore_stdout_broken_pipe(res, stdout.broken_pipe);
        }
        Err(err) => return Err(IbctlError::Clap(err)),
    };
    let mut stdout = TrackingWriter::new(std::io::stdout());
    let stdin_is_tty = rustix::termios::isatty(std::io::stdin());
    let stdout_is_tty = rustix::termios::isatty(std::io::stdout());
    let color = detect_color_enabled();
    let res = Box::pin(execute_cli_to_writer_with_tty(
        cli,
        &mut stdout,
        stdin_is_tty,
        stdout_is_tty,
        color,
    ))
    .await;
    ignore_stdout_broken_pipe(res, stdout.broken_pipe)
}

fn transport_timeouts_for_rpc_secs(rpc_secs: u64) -> TransportTimeouts {
    let defaults = TransportTimeouts::default();
    let rpc = Duration::from_secs(rpc_secs.max(1));
    TransportTimeouts {
        connect: defaults.connect.min(rpc),
        tls_handshake: defaults.tls_handshake.min(rpc),
        rpc,
    }
}

async fn connect_for_resolved(
    conn: &ResolvedConnection,
    rpc_secs: u64,
) -> Result<IbitusClient, IbctlError> {
    let target = EndpointTarget::parse(&conn.endpoint).map_err(crate::client::ClientError::from)?;
    // Drop and zeroize client private key PEM immediately after building TLS config.
    let tls = {
        let materials =
            MtlsClientMaterials::from_pem_files(&conn.ca_cert, &conn.client_cert, &conn.client_key)
                .map_err(crate::client::ClientError::from)?;
        build_mtls_client_config(&materials, &conn.trust_domain)?
    };
    let timeouts = transport_timeouts_for_rpc_secs(rpc_secs);
    Ok(IbitusClient::connect(&target, tls, conn.server_name.as_deref(), timeouts).await?)
}

fn load_single_context(cli: &IbctlCli) -> Result<Option<NodeContext>, IbctlError> {
    if let Some(ref ctx_name) = cli.context {
        validate_context_name(ctx_name)?;
        let path = resolve_contexts_path(cli.contexts_file.as_deref())?;
        let file = read_contexts_file(&path)?.ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "contexts file '{}' does not exist",
                path.display()
            ))
        })?;
        let ctx = file.contexts.get(ctx_name).cloned().ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "unknown context '{ctx_name}' in '{}'",
                path.display()
            ))
        })?;
        return Ok(Some(ctx));
    }

    let path = match cli.contexts_file.as_deref() {
        Some(p) => resolve_contexts_path(Some(p))?,
        None => match resolve_contexts_path(None) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        },
    };
    let Some(file) = read_contexts_file(&path)? else {
        return Ok(None);
    };
    let Some(active_name) = file.active_context.as_deref() else {
        return Ok(None);
    };
    let ctx = file.contexts.get(active_name).cloned().ok_or_else(|| {
        IbctlError::InvalidArgument(format!(
            "active_context '{active_name}' not found in '{}'",
            path.display()
        ))
    })?;
    Ok(Some(ctx))
}

fn command_supports_fanout(cmd: &TopCommand) -> bool {
    !matches!(
        cmd,
        TopCommand::Context(_)
            | TopCommand::Completions { .. }
            | TopCommand::Reset(_)
            | TopCommand::Apply(_)
            | TopCommand::Diff { .. }
    ) && !matches!(
        cmd,
        TopCommand::Node(n) if matches!(n.command, NodeSubcommand::Reset(_))
    ) && !matches!(
        cmd,
        TopCommand::Inspect(i) if matches!(
            i.command,
            InspectSubcommand::Kmsg { follow: true, .. }
                | InspectSubcommand::Watch { follow: true, .. }
                | InspectSubcommand::Capture { .. }
                | InspectSubcommand::Bundle { .. }
                | InspectSubcommand::Metrics { raw: true, .. }
        )
    ) && !matches!(
        cmd,
        TopCommand::Storage(s) if matches!(s.command, StorageSubcommand::EscrowKey { out: Some(_), .. })
    ) && !matches!(
        cmd,
        TopCommand::Cotis(c) if matches!(
            c.command,
            CotisSubcommand::DebugSession { .. }
                | CotisSubcommand::Debug { interactive: true, .. }
                | CotisSubcommand::Exec(_)
                | CotisSubcommand::Attach(_)
                | CotisSubcommand::PortForward(_)
                | CotisSubcommand::Logs { follow: true, .. }
        )
    )
}

fn command_is_mutating(cmd: &TopCommand) -> bool {
    match cmd {
        TopCommand::Node(n) => matches!(
            n.command,
            NodeSubcommand::Reboot { dry_run: false, .. }
                | NodeSubcommand::Shutdown { dry_run: false, .. }
                | NodeSubcommand::Reset(_)
                | NodeSubcommand::InstallPolicy { dry_run: false, .. }
        ),
        TopCommand::Pisasu(p) => matches!(
            p.command,
            PisasuSubcommand::ConfirmBoot { .. }
                | PisasuSubcommand::Stage { dry_run: false, .. }
                | PisasuSubcommand::Commit { dry_run: false, .. }
                | PisasuSubcommand::Rollback { dry_run: false, .. }
                | PisasuSubcommand::Sysext(SysextArgs {
                    command: SysextSubcommand::Mount { .. } | SysextSubcommand::Unmount { .. }
                })
        ),
        TopCommand::Storage(s) => match &s.command {
            StorageSubcommand::CreateVolume { .. }
            | StorageSubcommand::PullImage(_)
            | StorageSubcommand::EscrowKey { .. } => true,
            StorageSubcommand::DeleteVolume { dry_run: false, .. }
            | StorageSubcommand::PruneImages { dry_run: false, .. }
            | StorageSubcommand::RemoveImage { dry_run: false, .. } => true,
            StorageSubcommand::Volume(v) => matches!(
                v.command,
                StorageVolumeSubcommand::Create { .. }
                    | StorageVolumeSubcommand::Delete { dry_run: false, .. }
            ),
            StorageSubcommand::Image(i) => matches!(
                i.command,
                StorageImageSubcommand::Pull(_)
                    | StorageImageSubcommand::Prune { dry_run: false, .. }
                    | StorageImageSubcommand::Remove { dry_run: false, .. }
            ),
            _ => false,
        },
        TopCommand::Pisan(p) => match &p.command {
            PisanSubcommand::Configure(_) | PisanSubcommand::WireguardPeer(_) => true,
            PisanSubcommand::WireguardRemove { dry_run: false, .. } => true,
            PisanSubcommand::Interface(i) => {
                matches!(i.command, PisanInterfaceSubcommand::Configure(_))
            }
            PisanSubcommand::Wireguard(w) => matches!(
                w.command,
                PisanWireguardSubcommand::AddPeer(_)
                    | PisanWireguardSubcommand::RemovePeer { dry_run: false, .. }
            ),
            _ => false,
        },
        TopCommand::Cotis(c) => matches!(
            c.command,
            CotisSubcommand::Allocate(_)
                | CotisSubcommand::Start { .. }
                | CotisSubcommand::Stop { .. }
                | CotisSubcommand::Freeze { .. }
                | CotisSubcommand::Thaw { .. }
                | CotisSubcommand::Free { dry_run: false, .. }
                | CotisSubcommand::Snapshot { .. }
                | CotisSubcommand::Restore { .. }
                | CotisSubcommand::Hotplug { .. }
                | CotisSubcommand::Debug { .. }
                | CotisSubcommand::Exec(_)
                | CotisSubcommand::Attach(_)
                | CotisSubcommand::PortForward(_)
        ),
        TopCommand::Reset(_) => true,
        TopCommand::Apply(a) => !a.dry_run,
        TopCommand::Aron(_)
        | TopCommand::Inspect(_)
        | TopCommand::Diff { .. }
        | TopCommand::Doctor(_)
        | TopCommand::Context(_)
        | TopCommand::Completions { .. } => false,
    }
}

fn destructive_target_info(cmd: &TopCommand) -> Option<(&'static str, String, bool, bool)> {
    match cmd {
        TopCommand::Node(n) => match &n.command {
            NodeSubcommand::Reboot {
                reason,
                yes,
                dry_run,
                ..
            } => Some(("node reboot", reason.clone(), *yes, *dry_run)),
            NodeSubcommand::Shutdown {
                reason,
                yes,
                dry_run,
                ..
            } => Some(("node shutdown", reason.clone(), *yes, *dry_run)),
            _ => None,
        },
        TopCommand::Storage(s) => match &s.command {
            StorageSubcommand::DeleteVolume { name, yes, dry_run } => {
                Some(("storage delete-volume", name.clone(), *yes, *dry_run))
            }
            StorageSubcommand::PruneImages {
                all: true,
                yes,
                dry_run,
            } => Some((
                "storage prune-images --all",
                "all images".to_owned(),
                *yes,
                *dry_run,
            )),
            StorageSubcommand::Volume(v) => match &v.command {
                StorageVolumeSubcommand::Delete { name, yes, dry_run } => {
                    Some(("storage volume delete", name.clone(), *yes, *dry_run))
                }
                _ => None,
            },
            StorageSubcommand::RemoveImage {
                image_ref,
                yes,
                dry_run,
            } => Some(("storage remove-image", image_ref.clone(), *yes, *dry_run)),
            StorageSubcommand::Image(i) => match &i.command {
                StorageImageSubcommand::Prune {
                    all: true,
                    yes,
                    dry_run,
                } => Some((
                    "storage image prune --all",
                    "all images".to_owned(),
                    *yes,
                    *dry_run,
                )),
                StorageImageSubcommand::Remove {
                    image_ref,
                    yes,
                    dry_run,
                } => Some(("storage image remove", image_ref.clone(), *yes, *dry_run)),
                _ => None,
            },
            _ => None,
        },
        TopCommand::Cotis(c) => match &c.command {
            CotisSubcommand::Free { id, yes, dry_run } => {
                Some(("cotis free", id.clone(), *yes, *dry_run))
            }
            _ => None,
        },
        TopCommand::Pisasu(p) => match &p.command {
            PisasuSubcommand::Rollback {
                reason,
                yes,
                dry_run,
            } => Some(("pisasu rollback", reason.clone(), *yes, *dry_run)),
            PisasuSubcommand::Commit {
                saga_id,
                reboot: true,
                yes,
                dry_run,
            } => Some(("pisasu commit --reboot", saga_id.clone(), *yes, *dry_run)),
            _ => None,
        },
        TopCommand::Pisan(p) => match &p.command {
            PisanSubcommand::WireguardRemove {
                iface,
                yes,
                dry_run,
                ..
            } => Some(("pisan wireguard-remove", iface.clone(), *yes, *dry_run)),
            PisanSubcommand::Wireguard(w) => match &w.command {
                PisanWireguardSubcommand::RemovePeer {
                    iface,
                    yes,
                    dry_run,
                    ..
                } => Some(("pisan wireguard remove-peer", iface.clone(), *yes, *dry_run)),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

fn dry_run_preview_info(cmd: &TopCommand) -> Option<(&'static str, String)> {
    if let Some((action, target, _, true)) = destructive_target_info(cmd) {
        return Some((action, target));
    }
    match cmd {
        TopCommand::Pisasu(p) => match &p.command {
            PisasuSubcommand::Commit {
                saga_id,
                reboot: false,
                dry_run: true,
                ..
            } => Some(("pisasu commit", saga_id.clone())),
            _ => None,
        },
        TopCommand::Storage(s) => match &s.command {
            StorageSubcommand::PruneImages {
                all: false,
                dry_run: true,
                ..
            } => Some(("storage prune-images", "unused images".to_owned())),
            StorageSubcommand::Image(i) => match &i.command {
                StorageImageSubcommand::Prune {
                    all: false,
                    dry_run: true,
                    ..
                } => Some(("storage image prune", "unused images".to_owned())),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

fn confirm_destructive_action_with_io<R: std::io::BufRead, W: Write>(
    action: &str,
    target: &str,
    yes: bool,
    is_tty: bool,
    mut reader: R,
    mut prompt_writer: W,
) -> Result<(), IbctlError> {
    if yes {
        return Ok(());
    }
    if !is_tty {
        return Err(IbctlError::InvalidArgument(format!(
            "destructive operation '{action}' ({target}) requires --yes in non-interactive mode"
        )));
    }
    write!(prompt_writer, "Confirm {action} ({target})? [y/N]: ")?;
    prompt_writer.flush()?;
    let mut answer = String::new();
    reader.read_line(&mut answer)?;
    let trimmed = answer.trim().to_ascii_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        Err(IbctlError::Aborted(format!(
            "aborted destructive operation '{action}' ({target})"
        )))
    }
}

fn validate_allocate_command_tokens(command: &[String]) -> Result<(), IbctlError> {
    let Some(first) = command.first() else {
        return Err(IbctlError::InvalidArgument(
            "cotis allocate --cmd requires an executable path".to_owned(),
        ));
    };
    if first.starts_with('-') {
        return Err(IbctlError::InvalidArgument(format!(
            "cotis allocate --cmd executable '{first}' must not start with '-'; pass executable flags after --"
        )));
    }
    Ok(())
}

fn validate_cli_preconditions_with_io<R: std::io::BufRead, W: Write>(
    cli: &IbctlCli,
    is_tty: bool,
    stdout_is_tty: bool,
    reader: R,
    prompt_writer: W,
) -> Result<(), IbctlError> {
    if cli.timeout_secs == Some(0) {
        return Err(IbctlError::InvalidArgument(
            "--timeout-secs must be >= 1".to_owned(),
        ));
    }
    if let TopCommand::Cotis(c) = &cli.command
        && let CotisSubcommand::Allocate(alloc) = &c.command
    {
        validate_allocate_command_tokens(&alloc.command)?;
    }
    if let TopCommand::Inspect(i) = &cli.command
        && let InspectSubcommand::Metrics {
            format: TelemetryFormatArg::OtlpGrpc,
            raw: true,
        } = &i.command
        && stdout_is_tty
    {
        return Err(IbctlError::InvalidArgument(
            "refusing to write raw binary OTLP protobuf bytes to an interactive TTY; redirect stdout or omit --raw"
                .to_owned(),
        ));
    }
    if let Some((action, target, yes, dry_run)) = destructive_target_info(&cli.command)
        && !dry_run
    {
        confirm_destructive_action_with_io(action, &target, yes, is_tty, reader, prompt_writer)?;
    }
    if let Some(ref nodes_raw) = cli.nodes
        && command_is_mutating(&cli.command)
    {
        let parsed = parse_nodes_list(nodes_raw)?;
        match cli.confirm_fleet {
            Some(n) if n == parsed.len() => {}
            Some(n) => {
                return Err(IbctlError::InvalidArgument(format!(
                    "--confirm-fleet {n} does not match target node count {}",
                    parsed.len()
                )));
            }
            None => {
                return Err(IbctlError::InvalidArgument(format!(
                    "mutating --nodes command across {} node(s) requires --confirm-fleet {}",
                    parsed.len(),
                    parsed.len()
                )));
            }
        }
    }
    Ok(())
}

fn validate_cli_preconditions_for_tty(
    cli: &IbctlCli,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> Result<(), IbctlError> {
    if stdin_is_tty {
        validate_cli_preconditions_with_io(
            cli,
            true,
            stdout_is_tty,
            std::io::stdin().lock(),
            std::io::stderr(),
        )
    } else {
        validate_cli_preconditions_with_io(
            cli,
            false,
            stdout_is_tty,
            std::io::empty(),
            std::io::stderr(),
        )
    }
}

fn render_dry_run_preview(
    opts: RenderOptions,
    action: &str,
    target: &str,
    nodes: Option<&[String]>,
) -> Result<String, IbctlError> {
    let view = serde_json::json!({
        "dry_run": true,
        "action": action,
        "target": target,
        "nodes": nodes,
    });
    let node_label = nodes.map_or_else(|| "-".to_owned(), |list| list.join(","));
    format_output(opts.format, &view, || {
        render_table_with_options(
            &["DRY_RUN", "ACTION", "TARGET", "NODES"],
            &[vec![
                "true".to_owned(),
                action.to_owned(),
                target.to_owned(),
                node_label,
            ]],
            opts,
        )
    })
}

struct NodeFanoutOutcome {
    ok: bool,
    result_json: Option<serde_json::Value>,
    table_text: Option<String>,
    error: Option<String>,
}

async fn execute_single_node_buffered(
    client: &IbitusClient,
    opts: RenderOptions,
    cmd: TopCommand,
    rpc_secs: u64,
) -> Result<String, IbctlError> {
    match cmd {
        TopCommand::Node(n) => node::exec_node(client, opts, n.command).await,
        TopCommand::Pisasu(p) => node::exec_pisasu(client, opts, p.command).await,
        TopCommand::Aron(a) => node::exec_aron(client, opts, a.command).await,
        TopCommand::Storage(s) => storage_pisan::exec_storage(client, opts, s.command).await,
        TopCommand::Pisan(p) => storage_pisan::exec_pisan(client, opts, p.command).await,
        TopCommand::Cotis(c) => cotis::exec_cotis(client, opts, c.command).await,
        TopCommand::Inspect(i) => {
            let mut buf = Vec::new();
            inspect::exec_inspect_to_writer(client, opts, i.command, &mut buf, rpc_secs, false)
                .await?;
            let rendered = String::from_utf8(buf).map_err(|e| {
                IbctlError::InvalidArgument(format!("non-UTF8 inspect output: {e}"))
            })?;
            Ok(rendered.trim_end_matches('\n').to_owned())
        }
        TopCommand::Reset(r) => node::exec_node(client, opts, NodeSubcommand::Reset(r)).await,
        TopCommand::Apply(a) => node::exec_apply(client, opts, &a.file, a.diff, a.dry_run).await,
        TopCommand::Diff { file } => node::exec_diff(client, opts, &file).await,
        TopCommand::Doctor(_) | TopCommand::Context(_) | TopCommand::Completions { .. } => {
            Err(IbctlError::InvalidArgument(
                "command cannot be dispatched as a buffered node RPC".to_owned(),
            ))
        }
    }
}

async fn execute_fanout_to_writer(
    cli: IbctlCli,
    opts: RenderOptions,
    nodes_raw: &str,
    rpc_secs: u64,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    if cli.endpoint.is_some() {
        return Err(IbctlError::InvalidArgument(
            "--endpoint cannot be used with --nodes".to_owned(),
        ));
    }
    if !command_supports_fanout(&cli.command) {
        return Err(IbctlError::InvalidArgument(
            "this subcommand is interactive, streaming, local, or file-output and does not support --nodes fan-out".to_owned(),
        ));
    }
    let node_names = parse_nodes_list(nodes_raw)?;
    if let Some((action, target)) = dry_run_preview_info(&cli.command) {
        let rendered = render_dry_run_preview(opts, action, &target, Some(&node_names))?;
        writeln!(writer, "{rendered}")?;
        writer.flush()?;
        return Ok(());
    }

    let path = resolve_contexts_path(cli.contexts_file.as_deref())?;
    let file = read_contexts_file(&path)?.ok_or_else(|| {
        IbctlError::InvalidArgument(format!(
            "contexts file '{}' does not exist (required for --nodes)",
            path.display()
        ))
    })?;

    let mut targets = Vec::with_capacity(node_names.len());
    for name in &node_names {
        let ctx = file.contexts.get(name).ok_or_else(|| {
            IbctlError::InvalidArgument(format!(
                "unknown context '{name}' in '{}' (--nodes)",
                path.display()
            ))
        })?;
        let conn = resolve_connection_with_env(
            ConnectionOverrides {
                endpoint: None,
                trust_domain: cli.trust_domain.as_deref(),
                ca_cert: cli.ca_cert.as_deref(),
                client_cert: cli.client_cert.as_deref(),
                client_key: cli.client_key.as_deref(),
                server_name: cli.server_name.as_deref(),
            },
            Some(ctx),
            None,
        )?;
        targets.push((name.clone(), conn));
    }

    let total = targets.len();
    let mut outcomes: Vec<Option<(String, NodeFanoutOutcome)>> = (0..total).map(|_| None).collect();
    let mut next_idx = 0usize;
    let mut join_set: JoinSet<(usize, String, NodeFanoutOutcome)> = JoinSet::new();

    let spawn_one = |join_set: &mut JoinSet<(usize, String, NodeFanoutOutcome)>,
                     idx: usize,
                     node_name: String,
                     conn: ResolvedConnection,
                     cmd: TopCommand,
                     opts: RenderOptions| {
        join_set.spawn(async move {
            let outcome = match connect_for_resolved(&conn, rpc_secs).await {
                Err(err) => NodeFanoutOutcome {
                    ok: false,
                    result_json: None,
                    table_text: None,
                    error: Some(sanitize_cell(&err.to_string())),
                },
                Ok(client) => match cmd {
                    TopCommand::Doctor(doc_args) => {
                        let report =
                            doctor::run_doctor_with_profile(&client, doc_args.profile).await;
                        let ok = report.healthy;
                        let error = (!ok).then(|| {
                            format!(
                                "doctor readiness check failed: {}/{} checks passed",
                                report.passed_checks, report.total_checks
                            )
                        });
                        let result_json = serde_json::to_value(&report).ok();
                        let table_text = doctor::render_doctor_report_with_options(
                            RenderOptions {
                                format: match opts.format {
                                    OutputFormat::Wide => OutputFormat::Wide,
                                    _ => OutputFormat::Table,
                                },
                                ..opts
                            },
                            &report,
                        )
                        .ok();
                        NodeFanoutOutcome {
                            ok,
                            result_json,
                            table_text,
                            error,
                        }
                    }
                    other => {
                        match execute_single_node_buffered(&client, opts, other, rpc_secs).await {
                            Ok(rendered) => match opts.format {
                                OutputFormat::Json => {
                                    let val = serde_json::from_str::<serde_json::Value>(&rendered)
                                        .unwrap_or(serde_json::Value::String(rendered));
                                    NodeFanoutOutcome {
                                        ok: true,
                                        result_json: Some(val),
                                        table_text: None,
                                        error: None,
                                    }
                                }
                                OutputFormat::Table | OutputFormat::Wide => NodeFanoutOutcome {
                                    ok: true,
                                    result_json: None,
                                    table_text: Some(rendered),
                                    error: None,
                                },
                            },
                            Err(err) => NodeFanoutOutcome {
                                ok: false,
                                result_json: None,
                                table_text: None,
                                error: Some(sanitize_cell(&err.to_string())),
                            },
                        }
                    }
                },
            };
            (idx, node_name, outcome)
        });
    };

    while next_idx < total && join_set.len() < MAX_FANOUT_CONCURRENCY {
        let (node_name, conn) = targets[next_idx].clone();
        spawn_one(
            &mut join_set,
            next_idx,
            node_name,
            conn,
            cli.command.clone(),
            opts,
        );
        next_idx += 1;
    }

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok((idx, node_name, outcome)) => {
                if let Some(slot) = outcomes.get_mut(idx) {
                    *slot = Some((node_name, outcome));
                }
            }
            Err(join_err) => {
                return Err(IbctlError::TaskJoin(join_err.to_string()));
            }
        }
        if next_idx < total {
            let (node_name, conn) = targets[next_idx].clone();
            spawn_one(
                &mut join_set,
                next_idx,
                node_name,
                conn,
                cli.command.clone(),
                opts,
            );
            next_idx += 1;
        }
    }

    let ordered: Vec<(String, NodeFanoutOutcome)> = outcomes.into_iter().flatten().collect();
    let failed_count = ordered.iter().filter(|(_, o)| !o.ok).count();

    match opts.format {
        OutputFormat::Json => {
            let json_items: Vec<serde_json::Value> = ordered
                .iter()
                .map(|(name, outcome)| {
                    if outcome.ok {
                        serde_json::json!({
                            "node": name,
                            "ok": true,
                            "result": outcome.result_json,
                        })
                    } else if let Some(ref res) = outcome.result_json {
                        serde_json::json!({
                            "node": name,
                            "ok": false,
                            "result": res,
                            "error": outcome.error.clone().unwrap_or_default(),
                        })
                    } else {
                        serde_json::json!({
                            "node": name,
                            "ok": false,
                            "error": outcome.error.clone().unwrap_or_default(),
                        })
                    }
                })
                .collect();
            let rendered = serde_json::to_string_pretty(&json_items)?;
            writeln!(writer, "{rendered}")?;
        }
        OutputFormat::Table | OutputFormat::Wide => {
            let mut sections = Vec::with_capacity(ordered.len());
            for (name, outcome) in &ordered {
                let status = if outcome.ok { "ok" } else { "error" };
                let header = format!("NODE  {}  STATUS  {}", sanitize_cell(name), status);
                let body = match (&outcome.table_text, &outcome.error) {
                    (Some(tbl), Some(err)) => format!("{tbl}\nerror: {err}"),
                    (Some(tbl), None) => tbl.clone(),
                    (None, Some(err)) => format!("error: {err}"),
                    (None, None) => String::new(),
                };
                if body.is_empty() {
                    sections.push(header);
                } else {
                    sections.push(format!("{header}\n{body}"));
                }
            }
            writeln!(writer, "{}", sections.join("\n\n"))?;
        }
    }
    writer.flush()?;

    if failed_count > 0 {
        return Err(IbctlError::FanoutFailed {
            failed: failed_count,
            total,
        });
    }
    Ok(())
}

fn resolve_single_connection(cli: &IbctlCli) -> Result<ResolvedConnection, IbctlError> {
    let active_ctx = load_single_context(cli)?;
    let env_vars = EnvConnectionVars::from_process_env();
    resolve_connection_with_env(
        ConnectionOverrides {
            endpoint: cli.endpoint.as_deref(),
            trust_domain: cli.trust_domain.as_deref(),
            ca_cert: cli.ca_cert.as_deref(),
            client_cert: cli.client_cert.as_deref(),
            client_key: cli.client_key.as_deref(),
            server_name: cli.server_name.as_deref(),
        },
        active_ctx.as_ref(),
        Some(&env_vars),
    )
}

/// Connects to `oquenad` using `cli` options and streams output into `writer` using non-interactive
/// TTY defaults (call [`run_from_args`] for interactive terminal detection).
pub async fn execute_cli_to_writer(
    cli: IbctlCli,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    Box::pin(execute_cli_to_writer_with_tty(
        cli, writer, false, false, false,
    ))
    .await
}

/// Connects to `oquenad` using `cli` options and explicit TTY/color flags.
pub async fn execute_cli_to_writer_with_tty(
    cli: IbctlCli,
    writer: &mut (dyn Write + Send),
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    color: bool,
) -> Result<(), IbctlError> {
    let opts = RenderOptions {
        format: cli.output,
        no_header: cli.no_header,
        color,
    };

    match &cli.command {
        TopCommand::Context(ctx_args) => {
            if cli.nodes.is_some() {
                return Err(IbctlError::InvalidArgument(
                    "--nodes is not supported with `ibctl context`".to_owned(),
                ));
            }
            let rendered = exec_context_with_options(
                cli.contexts_file.as_deref(),
                opts,
                ctx_args.command.clone(),
                &mut std::io::stderr(),
            )?;
            writeln!(writer, "{rendered}")?;
            writer.flush()?;
            return Ok(());
        }
        TopCommand::Completions { shell } => {
            if cli.nodes.is_some() {
                return Err(IbctlError::InvalidArgument(
                    "--nodes is not supported with `ibctl completions`".to_owned(),
                ));
            }
            let script = crate::completions::generate_completions(&IbctlCli::command(), *shell);
            write!(writer, "{script}")?;
            writer.flush()?;
            return Ok(());
        }
        _ => {}
    }

    validate_cli_preconditions_for_tty(&cli, stdin_is_tty, stdout_is_tty)?;

    let is_long_stream = matches!(
        &cli.command,
        TopCommand::Inspect(i) if matches!(
            i.command,
            InspectSubcommand::Kmsg { follow: true, .. }
                | InspectSubcommand::Watch { follow: true, .. }
                | InspectSubcommand::Capture { .. }
        )
    ) || matches!(
        &cli.command,
        TopCommand::Cotis(c) if matches!(
            c.command,
            CotisSubcommand::DebugSession { .. }
                | CotisSubcommand::Debug { interactive: true, .. }
                | CotisSubcommand::Logs { follow: true, .. }
                | CotisSubcommand::Exec(_)
                | CotisSubcommand::Attach(_)
                | CotisSubcommand::PortForward(_)
        )
    );
    let rpc_secs = match cli.timeout_secs {
        Some(secs) => secs.max(1),
        None if is_long_stream => DEFAULT_LONG_STREAM_TIMEOUT_SECS,
        None => DEFAULT_UNARY_TIMEOUT_SECS,
    };

    if let Some(nodes_raw) = cli.nodes.clone() {
        return execute_fanout_to_writer(cli, opts, &nodes_raw, rpc_secs, writer).await;
    }

    if let Some((action, target)) = dry_run_preview_info(&cli.command) {
        let rendered = render_dry_run_preview(opts, action, &target, None)?;
        writeln!(writer, "{rendered}")?;
        writer.flush()?;
        return Ok(());
    }

    if let TopCommand::Doctor(ref doc_args) = cli.command {
        let contexts_path = cli
            .contexts_file
            .clone()
            .or_else(|| resolve_contexts_path(None).ok());
        let conn_res = resolve_single_connection(&cli);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let connect_timeout = transport_timeouts_for_rpc_secs(rpc_secs).connect;
        let preflight = doctor::run_local_preflight(
            contexts_path.as_deref(),
            conn_res.as_ref(),
            connect_timeout,
            now_secs,
        )
        .await;
        if preflight.iter().any(|c| !c.passed) {
            let report = doctor::DoctorReport::from_profile_and_checks(
                doc_args.profile,
                preflight,
                Vec::new(),
            );
            return doctor::write_doctor_report(opts, &report, writer);
        }
        let conn = conn_res?;
        let client = connect_for_resolved(&conn, rpc_secs).await?;
        let mut remote = doctor::run_doctor_with_profile(&client, doc_args.profile).await;
        remote.preflight = preflight;
        return doctor::write_doctor_report(opts, &remote, writer);
    }

    if let TopCommand::Apply(ref a) = cli.command
        && let Some(ref cert_fp) = a.maintenance_fingerprint
    {
        let raw_endpoint = cli
            .endpoint
            .clone()
            .or_else(|| std::env::var("IBITUS_ENDPOINT").ok())
            .ok_or_else(|| {
                IbctlError::InvalidArgument(
                    "--maintenance-fingerprint requires --endpoint (or IBITUS_ENDPOINT)".to_owned(),
                )
            })?;
        let target =
            EndpointTarget::parse(&raw_endpoint).map_err(crate::client::ClientError::from)?;
        let tls = crate::maintenance::build_maintenance_client_config(
            cert_fp,
            a.tpm_ek_fingerprint.as_deref(),
        )?;
        let timeouts = transport_timeouts_for_rpc_secs(rpc_secs);
        let client =
            IbitusClient::connect(&target, tls, cli.server_name.as_deref(), timeouts).await?;
        let rendered = node::exec_apply(&client, opts, &a.file, a.diff, a.dry_run).await?;
        writeln!(writer, "{rendered}")?;
        writer.flush()?;
        return Ok(());
    }

    let conn = resolve_single_connection(&cli)?;
    let client = connect_for_resolved(&conn, rpc_secs).await?;

    match cli.command {
        TopCommand::Node(n) => {
            let rendered = node::exec_node(&client, opts, n.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisasu(p) => {
            let rendered = node::exec_pisasu(&client, opts, p.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Aron(a) => {
            let rendered = node::exec_aron(&client, opts, a.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Storage(s) => {
            let rendered = storage_pisan::exec_storage(&client, opts, s.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Pisan(p) => {
            let rendered = storage_pisan::exec_pisan(&client, opts, p.command).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Cotis(c) => {
            cotis::exec_cotis_to_writer(&client, opts, c.command, writer, rpc_secs).await?;
        }
        TopCommand::Inspect(i) => {
            inspect::exec_inspect_to_writer(
                &client,
                opts,
                i.command,
                writer,
                rpc_secs,
                stdout_is_tty,
            )
            .await?;
        }
        TopCommand::Reset(r) => {
            let rendered = node::exec_node(&client, opts, NodeSubcommand::Reset(r)).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Apply(a) => {
            let rendered = node::exec_apply(&client, opts, &a.file, a.diff, a.dry_run).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Diff { file } => {
            let rendered = node::exec_diff(&client, opts, &file).await?;
            writeln!(writer, "{rendered}")?;
        }
        TopCommand::Doctor(_) | TopCommand::Context(_) | TopCommand::Completions { .. } => {}
    }
    writer.flush()?;
    Ok(())
}

/// Connects to `oquenad` using `cli` options and returns buffered formatted output as a `String`.
pub async fn execute_cli(cli: IbctlCli) -> Result<String, IbctlError> {
    let mut buf = Vec::new();
    Box::pin(execute_cli_to_writer(cli, &mut buf)).await?;
    let rendered = String::from_utf8(buf)
        .map_err(|e| IbctlError::InvalidArgument(format!("non-UTF8 output buffer: {e}")))?;
    Ok(rendered.trim_end_matches('\n').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_endpoint_with_nodes_and_excludes_watch_follow_from_fanout() {
        assert!(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                "https://127.0.0.1:7443",
                "--nodes",
                "n1,n2",
                "node",
                "info",
            ])
            .is_err()
        );

        let watch_follow = IbctlCli::try_parse_from(["ibctl", "inspect", "watch", "--follow"])
            .unwrap()
            .command;
        assert!(!command_supports_fanout(&watch_follow));

        let watch_once = IbctlCli::try_parse_from(["ibctl", "inspect", "watch"])
            .unwrap()
            .command;
        assert!(command_supports_fanout(&watch_once));
    }

    struct FailingWriter {
        fail_write: Option<std::io::ErrorKind>,
        fail_flush: Option<std::io::ErrorKind>,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self.fail_write {
                Some(kind) => Err(std::io::Error::new(kind, "write failure")),
                None => Ok(buf.len()),
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            match self.fail_flush {
                Some(kind) => Err(std::io::Error::new(kind, "flush failure")),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn tracking_writer_records_only_broken_pipe_and_propagates_errors() {
        let mut w_write_epipe = TrackingWriter::new(FailingWriter {
            fail_write: Some(std::io::ErrorKind::BrokenPipe),
            fail_flush: None,
        });
        let err = w_write_epipe.write(b"hi").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(w_write_epipe.broken_pipe);

        let mut w_flush_epipe = TrackingWriter::new(FailingWriter {
            fail_write: None,
            fail_flush: Some(std::io::ErrorKind::BrokenPipe),
        });
        assert_eq!(w_flush_epipe.write(b"hi").unwrap(), 2);
        assert!(!w_flush_epipe.broken_pipe);
        let err = w_flush_epipe.flush().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(w_flush_epipe.broken_pipe);

        let mut w_other = TrackingWriter::new(FailingWriter {
            fail_write: Some(std::io::ErrorKind::PermissionDenied),
            fail_flush: Some(std::io::ErrorKind::ConnectionReset),
        });
        assert_eq!(
            w_other.write(b"hi").unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            w_other.flush().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert!(!w_other.broken_pipe);
    }

    #[test]
    fn ignore_stdout_broken_pipe_suppresses_only_stdout_epipe() {
        let stdout_epipe = Err(IbctlError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        )));
        assert!(ignore_stdout_broken_pipe(stdout_epipe, true).is_ok());

        let non_stdout_epipe = Err(IbctlError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "backend pipe closed",
        )));
        assert!(matches!(
            ignore_stdout_broken_pipe(non_stdout_epipe, false),
            Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::BrokenPipe
        ));

        let other_io = Err(IbctlError::Io(std::io::Error::other("doctor failed")));
        assert!(matches!(
            ignore_stdout_broken_pipe(other_io, true),
            Err(IbctlError::Io(err)) if err.kind() == std::io::ErrorKind::Other
        ));
    }

    #[test]
    fn transport_timeouts_cap_connect_and_tls_handshake_to_rpc_deadline() {
        let defaults = TransportTimeouts::default();

        let zero = transport_timeouts_for_rpc_secs(0);
        assert_eq!(zero.connect, Duration::from_secs(1));
        assert_eq!(zero.tls_handshake, Duration::from_secs(1));
        assert_eq!(zero.rpc, Duration::from_secs(1));

        let one = transport_timeouts_for_rpc_secs(1);
        assert_eq!(one.connect, Duration::from_secs(1));
        assert_eq!(one.tls_handshake, Duration::from_secs(1));
        assert_eq!(one.rpc, Duration::from_secs(1));

        let two = transport_timeouts_for_rpc_secs(2);
        assert_eq!(two.connect, Duration::from_secs(2));
        assert_eq!(two.tls_handshake, Duration::from_secs(2));
        assert_eq!(two.rpc, Duration::from_secs(2));

        let thirty = transport_timeouts_for_rpc_secs(30);
        assert_eq!(thirty.connect, defaults.connect);
        assert_eq!(thirty.tls_handshake, defaults.tls_handshake);
        assert_eq!(thirty.rpc, Duration::from_secs(30));
    }

    #[test]
    fn enforces_destructive_guards_fanout_exclusions_bare_bools_timeout_and_typed_errors() {
        // Destructive ops reject missing --yes in non-TTY mode; non-all prune-images passes.
        for args in [
            vec!["ibctl", "node", "reboot"],
            vec!["ibctl", "node", "shutdown"],
            vec!["ibctl", "storage", "delete-volume", "--name", "v1"],
            vec!["ibctl", "storage", "prune-images", "--all"],
            vec!["ibctl", "cotis", "free", "--id", "c1"],
            vec!["ibctl", "pisasu", "rollback"],
        ] {
            let cli = IbctlCli::try_parse_from(args.clone()).unwrap();
            let err = validate_cli_preconditions_with_io(
                &cli,
                false,
                false,
                std::io::empty(),
                Vec::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, IbctlError::InvalidArgument(_)),
                "expected InvalidArgument for {args:?}, got {err:?}"
            );
            let mut prompt = Vec::new();
            let aborted = validate_cli_preconditions_with_io(
                &cli,
                true,
                false,
                std::io::Cursor::new(b"n\n"),
                &mut prompt,
            )
            .unwrap_err();
            assert!(matches!(aborted, IbctlError::Aborted(_)));
            assert!(String::from_utf8_lossy(&prompt).contains("[y/N]"));
            assert!(
                validate_cli_preconditions_with_io(
                    &cli,
                    true,
                    false,
                    std::io::Cursor::new(b"yes\n"),
                    Vec::new(),
                )
                .is_ok()
            );
            let mut with_yes = args;
            with_yes.push("--yes");
            let cli_yes = IbctlCli::try_parse_from(with_yes).unwrap();
            assert!(
                validate_cli_preconditions_with_io(
                    &cli_yes,
                    false,
                    false,
                    std::io::empty(),
                    Vec::new(),
                )
                .is_ok()
            );
        }
        let prune_safe = IbctlCli::try_parse_from(["ibctl", "storage", "prune-images"]).unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &prune_safe,
                false,
                false,
                std::io::empty(),
                Vec::new(),
            )
            .is_ok()
        );

        // --timeout-secs 0 is rejected at parse time and in preconditions instead of clamping to 1s.
        assert!(
            IbctlCli::try_parse_from(["ibctl", "--timeout-secs", "0", "node", "info"]).is_err()
        );
        let mut zero_to = IbctlCli::try_parse_from(["ibctl", "node", "info"]).unwrap();
        zero_to.timeout_secs = Some(0);
        assert!(matches!(
            validate_cli_preconditions_with_io(
                &zero_to,
                false,
                false,
                std::io::empty(),
                Vec::new(),
            ),
            Err(IbctlError::InvalidArgument(_))
        ));

        // --nodes excludes reset, node reset, apply, diff, and inspect metrics --raw.
        for args in [
            vec!["ibctl", "reset", "--confirm-token", "RESET:n1"],
            vec!["ibctl", "node", "reset", "--confirm-token", "RESET:n1"],
            vec!["ibctl", "apply", "--file", "/tmp/c.toml"],
            vec!["ibctl", "diff", "--file", "/tmp/c.toml"],
            vec!["ibctl", "inspect", "metrics", "--raw"],
        ] {
            let cli = IbctlCli::try_parse_from(args.clone()).unwrap();
            assert!(
                !command_supports_fanout(&cli.command),
                "expected fanout exclusion for {args:?}"
            );
        }

        // Bare boolean flags --wipe-state and --clear-tpm-seal parse as true, explicit false as false.
        let bare = IbctlCli::try_parse_from([
            "ibctl",
            "node",
            "reset",
            "--confirm-token",
            "RESET:n1",
            "--wipe-state",
            "--clear-tpm-seal",
        ])
        .unwrap();
        if let TopCommand::Node(n) = bare.command
            && let NodeSubcommand::Reset(r) = n.command
        {
            assert!(r.wipe_state);
            assert!(r.clear_tpm_seal);
        } else {
            panic!("expected NodeResetArgs");
        }
        let explicit_false = IbctlCli::try_parse_from([
            "ibctl",
            "reset",
            "--confirm-token",
            "RESET:n1",
            "--wipe-state",
            "false",
            "--clear-tpm-seal",
            "false",
        ])
        .unwrap();
        if let TopCommand::Reset(r) = explicit_false.command {
            assert!(!r.wipe_state);
            assert!(!r.clear_tpm_seal);
        } else {
            panic!("expected Reset");
        }

        // Typed IbctlError display strings do NOT mislabel non-I/O failures as "I/O error:".
        let doc_err = IbctlError::DoctorUnhealthy {
            passed: 5,
            total: 7,
        };
        assert!(!doc_err.to_string().contains("I/O error:"));
        let fan_err = IbctlError::FanoutFailed {
            failed: 1,
            total: 3,
        };
        assert!(!fan_err.to_string().contains("I/O error:"));
        let dbg_err = IbctlError::DebugSessionExited(42);
        assert!(!dbg_err.to_string().contains("I/O error:"));
        let to_err = IbctlError::DebugSessionTimedOut(5);
        assert!(!to_err.to_string().contains("I/O error:"));
    }

    #[test]
    fn enforces_aliases_dry_run_fleet_confirm_tty_refusal_se8_and_help_hygiene() {
        // SE-8: TopCommand stays compact and parses safely on a 2 MiB thread stack.
        assert!(std::mem::size_of::<TopCommand>() <= 64);
        let parsed = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                IbctlCli::try_parse_from([
                    "ibctl",
                    "cotis",
                    "allocate",
                    "--cotis-id",
                    "c1",
                    "--tier",
                    "oci",
                    "--image",
                    "img",
                    "--cmd",
                    "/bin/true",
                ])
                .unwrap()
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(matches!(parsed.command, TopCommand::Cotis(_)));
        let sample_cli = IbctlCli::try_parse_from(["ibctl", "node", "info"]).unwrap();
        let fut = execute_cli(sample_cli);
        assert!(std::mem::size_of_val(&fut) <= 1024);
        drop(fut);

        // CLI-10: Zero literal backticks anywhere in Clap help output.
        fn assert_no_backticks(cmd: &clap::Command, path: &str) {
            let mut copy = cmd.clone();
            let help = copy.render_help().to_string();
            assert!(
                !help.contains('`'),
                "literal backtick in help for {path}: {help}"
            );
            for sub in cmd.get_subcommands() {
                if sub.get_name() != "help" {
                    assert_no_backticks(sub, &format!("{path} {}", sub.get_name()));
                }
            }
        }
        assert_no_backticks(&IbctlCli::command(), "ibctl");

        // CLI-3: All 8 destructive ops require --yes (or TTY prompt) unless --dry-run is set.
        for args in [
            vec!["ibctl", "node", "reboot"],
            vec!["ibctl", "node", "shutdown"],
            vec!["ibctl", "storage", "delete-volume", "--name", "v1"],
            vec!["ibctl", "storage", "prune-images", "--all"],
            vec!["ibctl", "cotis", "free", "--id", "c1"],
            vec!["ibctl", "pisasu", "rollback"],
            vec!["ibctl", "pisasu", "commit", "--reboot", "--saga-id", "s1"],
            vec![
                "ibctl",
                "pisan",
                "wireguard-remove",
                "--iface",
                "wg0",
                "--pubkey",
                "k",
            ],
        ] {
            let cli = IbctlCli::try_parse_from(args.clone()).unwrap();
            let err = validate_cli_preconditions_with_io(
                &cli,
                false,
                false,
                std::io::empty(),
                Vec::new(),
            )
            .unwrap_err();
            assert!(
                matches!(err, IbctlError::InvalidArgument(_)),
                "args={args:?}"
            );

            let mut prompt = Vec::new();
            let aborted = validate_cli_preconditions_with_io(
                &cli,
                true,
                false,
                std::io::Cursor::new(b"n\n"),
                &mut prompt,
            )
            .unwrap_err();
            assert!(matches!(aborted, IbctlError::Aborted(_)));
            assert!(String::from_utf8_lossy(&prompt).contains("[y/N]"));

            let mut with_yes = args.clone();
            with_yes.push("--yes");
            let cli_yes = IbctlCli::try_parse_from(with_yes).unwrap();
            assert!(
                validate_cli_preconditions_with_io(
                    &cli_yes,
                    false,
                    false,
                    std::io::empty(),
                    Vec::new()
                )
                .is_ok()
            );

            let mut with_dry = args;
            with_dry.push("--dry-run");
            let cli_dry = IbctlCli::try_parse_from(with_dry).unwrap();
            assert!(
                validate_cli_preconditions_with_io(
                    &cli_dry,
                    false,
                    false,
                    std::io::empty(),
                    Vec::new()
                )
                .is_ok()
            );
            assert!(dry_run_preview_info(&cli_dry.command).is_some());
        }

        // CLI-3: --confirm-fleet enforced on mutating --nodes calls.
        let fleet_missing =
            IbctlCli::try_parse_from(["ibctl", "--nodes", "n1,n2", "cotis", "start", "--id", "c1"])
                .unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &fleet_missing,
                false,
                false,
                std::io::empty(),
                Vec::new()
            )
            .is_err()
        );
        let fleet_wrong = IbctlCli::try_parse_from([
            "ibctl",
            "--nodes",
            "n1,n2",
            "--confirm-fleet",
            "1",
            "cotis",
            "start",
            "--id",
            "c1",
        ])
        .unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &fleet_wrong,
                false,
                false,
                std::io::empty(),
                Vec::new()
            )
            .is_err()
        );
        let fleet_ok = IbctlCli::try_parse_from([
            "ibctl",
            "--nodes",
            "n1,n2",
            "--confirm-fleet",
            "2",
            "cotis",
            "start",
            "--id",
            "c1",
        ])
        .unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &fleet_ok,
                false,
                false,
                std::io::empty(),
                Vec::new()
            )
            .is_ok()
        );

        // CLI-5/6 aliases parse cleanly.
        assert!(IbctlCli::try_parse_from(["ibctl", "update", "status"]).is_ok());
        assert!(IbctlCli::try_parse_from(["ibctl", "network", "interface", "list"]).is_ok());
        assert!(
            IbctlCli::try_parse_from([
                "ibctl",
                "network",
                "wg",
                "remove-peer",
                "--iface",
                "wg0",
                "--pubkey",
                "k",
                "--yes"
            ])
            .is_ok()
        );
        assert!(
            IbctlCli::try_parse_from(["ibctl", "identity", "mint-jwt", "--audience", "a", "--raw"])
                .is_ok()
        );
        assert!(IbctlCli::try_parse_from(["ibctl", "storage", "volume", "list"]).is_ok());
        assert!(IbctlCli::try_parse_from(["ibctl", "storage", "image", "list"]).is_ok());
        assert!(
            IbctlCli::try_parse_from([
                "ibctl",
                "inspect",
                "metrics",
                "--metrics-format",
                "otlp-grpc"
            ])
            .is_ok()
        );
        assert!(
            IbctlCli::try_parse_from(["ibctl", "inspect", "bundle", "--out-file", "/tmp/b.tar"])
                .is_ok()
        );

        // CLI-7: Refuse raw binary OTLP on interactive TTY.
        let otlp_raw = IbctlCli::try_parse_from([
            "ibctl",
            "inspect",
            "metrics",
            "--format",
            "otlp-grpc",
            "--raw",
        ])
        .unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &otlp_raw,
                false,
                true,
                std::io::empty(),
                Vec::new()
            )
            .is_err()
        );
        assert!(
            validate_cli_preconditions_with_io(
                &otlp_raw,
                false,
                false,
                std::io::empty(),
                Vec::new()
            )
            .is_ok()
        );

        // CLI-12: --timeout-secs 0 rejected at Clap parse time.
        assert!(
            IbctlCli::try_parse_from(["ibctl", "--timeout-secs", "0", "node", "info"]).is_err()
        );

        // CLI-13: --cmd starting with '-' rejected.
        let bad_cmd = IbctlCli::try_parse_from([
            "ibctl", "cotis", "allocate", "--id", "c1", "--tier", "oci", "--image", "img", "--cmd",
            "--oops",
        ])
        .unwrap();
        assert!(
            validate_cli_preconditions_with_io(
                &bad_cmd,
                false,
                false,
                std::io::empty(),
                Vec::new()
            )
            .is_err()
        );

        // CLI-6: --no-wipe-state and --no-clear-tpm-seal work cleanly.
        let no_flags = IbctlCli::try_parse_from([
            "ibctl",
            "reset",
            "--confirm-token",
            "RESET:n1",
            "--no-wipe-state",
            "--no-clear-tpm-seal",
        ])
        .unwrap();
        if let TopCommand::Reset(r) = no_flags.command {
            assert!(!r.effective_wipe_state());
            assert!(!r.effective_clear_tpm_seal());
        } else {
            panic!("expected Reset");
        }
    }
}
