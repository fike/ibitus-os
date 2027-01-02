// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust shell completion script generator (`bash`, `zsh`, `fish`) walking `IbctlCli::command()`.

use std::any::TypeId;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Arg, Command, ValueEnum, ValueHint};

/// Supported shell completion targets for `ibctl completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellKind {
    /// GNU Bash completion script.
    Bash,
    /// Zsh completion function (`#compdef ibctl`).
    Zsh,
    /// Fish shell completion definitions.
    Fish,
}

#[derive(Debug, Clone)]
struct OptSpec {
    long: Option<String>,
    short: Option<char>,
    takes_value: bool,
    is_path: bool,
    possible_values: Vec<String>,
    help: String,
}

#[derive(Debug, Clone)]
struct PosSpec {
    possible_values: Vec<String>,
    help: String,
}

#[derive(Debug, Clone)]
struct CmdNode {
    path: Vec<String>,
    aliases: Vec<String>,
    about: String,
    options: Vec<OptSpec>,
    positionals: Vec<PosSpec>,
    subcommands: Vec<CmdNode>,
}

fn collect_arg_specs(cmd: &Command, inherited_globals: &[OptSpec]) -> (Vec<OptSpec>, Vec<PosSpec>) {
    let mut options = Vec::new();
    let mut seen_longs = BTreeSet::new();
    let mut seen_shorts = BTreeSet::new();
    let mut positionals = Vec::new();

    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        if arg.is_positional() {
            let pvals = possible_value_names(arg);
            let help = arg.get_help().map_or_else(String::new, ToString::to_string);
            positionals.push(PosSpec {
                possible_values: pvals,
                help,
            });
            continue;
        }
        let spec = opt_spec_from_arg(arg);
        if let Some(ref l) = spec.long {
            seen_longs.insert(l.clone());
        }
        if let Some(s) = spec.short {
            seen_shorts.insert(s);
        }
        if spec.long.is_some() || spec.short.is_some() {
            options.push(spec);
        }
    }

    for global in inherited_globals {
        let dup_long = global.long.as_ref().is_some_and(|l| seen_longs.contains(l));
        let dup_short = global.short.is_some_and(|s| seen_shorts.contains(&s));
        if !dup_long && !dup_short {
            options.push(global.clone());
        }
    }

    (options, positionals)
}

fn possible_value_names(arg: &Arg) -> Vec<String> {
    arg.get_possible_values()
        .into_iter()
        .filter(|pv| !pv.is_hide_set())
        .map(|pv| pv.get_name().to_owned())
        .collect()
}

fn opt_spec_from_arg(arg: &Arg) -> OptSpec {
    let is_path = arg.get_value_parser().type_id() == TypeId::of::<PathBuf>()
        || matches!(
            arg.get_value_hint(),
            ValueHint::AnyPath
                | ValueHint::FilePath
                | ValueHint::DirPath
                | ValueHint::ExecutablePath
        );
    OptSpec {
        long: arg.get_long().map(str::to_owned),
        short: arg.get_short(),
        takes_value: arg.get_action().takes_values(),
        is_path,
        possible_values: possible_value_names(arg),
        help: arg.get_help().map_or_else(String::new, ToString::to_string),
    }
}

fn collect_tree(cmd: &Command, path: Vec<String>, inherited_globals: &[OptSpec]) -> CmdNode {
    let mut next_globals = inherited_globals.to_vec();
    for arg in cmd.get_arguments() {
        if !arg.is_hide_set() && !arg.is_positional() && arg.is_global_set() {
            let spec = opt_spec_from_arg(arg);
            if !next_globals
                .iter()
                .any(|g| g.long == spec.long && g.short == spec.short)
            {
                next_globals.push(spec);
            }
        }
    }

    let (options, positionals) = collect_arg_specs(cmd, inherited_globals);
    let mut subcommands = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let mut child_path = path.clone();
        child_path.push(sub.get_name().to_owned());
        subcommands.push(collect_tree(sub, child_path, &next_globals));
    }

    CmdNode {
        path,
        aliases: cmd.get_visible_aliases().map(str::to_owned).collect(),
        about: cmd
            .get_about()
            .map_or_else(String::new, ToString::to_string),
        options,
        positionals,
        subcommands,
    }
}

fn flatten_nodes<'a>(node: &'a CmdNode, out: &mut Vec<&'a CmdNode>) {
    out.push(node);
    for sub in &node.subcommands {
        flatten_nodes(sub, out);
    }
}

fn strip_controls(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .map(|c| {
            if matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn sanitize_bash_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "ibctl".to_owned()
    } else {
        out
    }
}

fn escape_bash_double_quoted(raw: &str) -> String {
    let clean = strip_controls(raw);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if matches!(ch, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn sanitize_token(raw: &str) -> String {
    strip_controls(raw)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
        .collect()
}

fn sanitize_shell_single_quoted(raw: &str) -> String {
    strip_controls(raw).replace('\'', "'\\''")
}

fn sanitize_zsh_desc(raw: &str) -> String {
    strip_controls(raw)
        .replace('\\', "\\\\")
        .replace(':', "\\:")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('\'', "'\\''")
}

fn zsh_fn_name(path: &[String]) -> String {
    let mut out = String::from("_");
    for (idx, seg) in path.iter().enumerate() {
        if idx > 0 {
            out.push('_');
        }
        for ch in seg.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
    }
    out
}

/// Generates a shell completion script for `cmd` in the requested `shell` dialect.
#[must_use]
pub fn generate_completions(cmd: &Command, shell: ShellKind) -> String {
    let mut built = cmd.clone();
    built.build();
    let root_name = built.get_name().to_owned();
    let tree = collect_tree(&built, vec![root_name], &[]);
    match shell {
        ShellKind::Bash => render_bash(&tree),
        ShellKind::Zsh => render_zsh(&tree),
        ShellKind::Fish => render_fish(&tree),
    }
}

fn render_bash(root: &CmdNode) -> String {
    let raw_bin = root.path.first().map_or("ibctl", String::as_str);
    let bin = sanitize_token(raw_bin);
    let fn_ident = sanitize_bash_ident(&bin);
    let mut nodes = Vec::new();
    flatten_nodes(root, &mut nodes);

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Bash completion for {bin} (generated by {bin} completions bash)"
    );
    let _ = writeln!(out, "_{fn_ident}() {{");
    let _ = writeln!(out, "    local cur prev cmd_path i word");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    prev=\"\"");
    let _ = writeln!(out, "    if [[ $COMP_CWORD -gt 0 ]]; then");
    let _ = writeln!(out, "        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out, "    cmd_path=\"{}\"", escape_bash_double_quoted(&bin));
    let _ = writeln!(out, "    local skip_next=0");
    let _ = writeln!(out, "    for ((i = 1; i < COMP_CWORD; i++)); do");
    let _ = writeln!(out, "        word=\"${{COMP_WORDS[i]}}\"");
    let _ = writeln!(out, "        if [[ $skip_next -eq 1 ]]; then");
    let _ = writeln!(out, "            skip_next=0");
    let _ = writeln!(out, "            continue");
    let _ = writeln!(out, "        fi");
    let _ = writeln!(out, "        case \"$word\" in");

    let mut value_flags = BTreeSet::new();
    for node in &nodes {
        for opt in &node.options {
            if opt.takes_value {
                if let Some(ref l) = opt.long {
                    let tok = sanitize_token(l);
                    if !tok.is_empty() {
                        value_flags.insert(format!("--{tok}"));
                    }
                }
                if let Some(s) = opt.short
                    && s.is_ascii_alphanumeric()
                {
                    value_flags.insert(format!("-{s}"));
                }
            }
        }
    }
    if !value_flags.is_empty() {
        let joined: Vec<&str> = value_flags.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "            {}) skip_next=1; continue ;;",
            joined.join("|")
        );
    }
    let _ = writeln!(out, "            -*) continue ;;");
    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "        case \"$cmd_path:$word\" in");
    for node in &nodes {
        let parent_key: Vec<String> = node.path.iter().map(|s| sanitize_token(s)).collect();
        let parent_joined = escape_bash_double_quoted(&parent_key.join(" "));
        for sub in &node.subcommands {
            let sub_name = sanitize_token(sub.path.last().map_or("", String::as_str));
            if !sub_name.is_empty() {
                let esc_sub = escape_bash_double_quoted(&sub_name);
                let _ = writeln!(
                    out,
                    "            \"{parent_joined}:{esc_sub}\") cmd_path=\"$cmd_path {esc_sub}\" ;;"
                );
                for alias in &sub.aliases {
                    let alias_tok = sanitize_token(alias);
                    if !alias_tok.is_empty() && alias_tok != sub_name {
                        let esc_alias = escape_bash_double_quoted(&alias_tok);
                        let _ = writeln!(
                            out,
                            "            \"{parent_joined}:{esc_alias}\") cmd_path=\"$cmd_path {esc_sub}\" ;;"
                        );
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "        esac");
    let _ = writeln!(out, "    done");
    let _ = writeln!(out);

    // Complete possible values when previous token is an enum-valued flag.
    let _ = writeln!(out, "    case \"$prev\" in");
    let mut emitted_enum_flags = BTreeSet::new();
    for node in &nodes {
        for opt in &node.options {
            if opt.possible_values.is_empty() {
                continue;
            }
            let mut keys = Vec::new();
            if let Some(ref l) = opt.long {
                let tok = sanitize_token(l);
                if !tok.is_empty() {
                    let flag = format!("--{tok}");
                    if emitted_enum_flags.insert(flag.clone()) {
                        keys.push(flag);
                    }
                }
            }
            if let Some(s) = opt.short
                && s.is_ascii_alphanumeric()
            {
                let flag = format!("-{s}");
                if emitted_enum_flags.insert(flag.clone()) {
                    keys.push(flag);
                }
            }
            if !keys.is_empty() {
                let vals: Vec<String> = opt
                    .possible_values
                    .iter()
                    .map(|v| escape_bash_double_quoted(v))
                    .collect();
                let _ = writeln!(
                    out,
                    "        {}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;;",
                    keys.join("|"),
                    vals.join(" ")
                );
            }
        }
    }
    let mut path_flags = BTreeSet::new();
    for node in &nodes {
        for opt in &node.options {
            if opt.takes_value && opt.possible_values.is_empty() && opt.is_path {
                if let Some(ref l) = opt.long {
                    let tok = sanitize_token(l);
                    if !tok.is_empty() {
                        path_flags.insert(format!("--{tok}"));
                    }
                }
                if let Some(s) = opt.short
                    && s.is_ascii_alphanumeric()
                {
                    path_flags.insert(format!("-{s}"));
                }
            }
        }
    }
    if !path_flags.is_empty() {
        let joined: Vec<&str> = path_flags.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "        {}) COMPREPLY=( $(compgen -f -- \"$cur\") ); return 0 ;;",
            joined.join("|")
        );
    }
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out);

    let _ = writeln!(out, "    case \"$cmd_path\" in");
    for node in &nodes {
        let key_parts: Vec<String> = node.path.iter().map(|s| sanitize_token(s)).collect();
        let key = escape_bash_double_quoted(&key_parts.join(" "));
        let mut flag_words = Vec::new();
        for opt in &node.options {
            if let Some(ref l) = opt.long {
                let tok = sanitize_token(l);
                if !tok.is_empty() {
                    flag_words.push(format!("--{tok}"));
                }
            }
            if let Some(s) = opt.short
                && s.is_ascii_alphanumeric()
            {
                flag_words.push(format!("-{s}"));
            }
        }
        flag_words.push("--help".to_owned());
        let mut word_words = Vec::new();
        for s in &node.subcommands {
            if let Some(last) = s.path.last() {
                let tok = sanitize_token(last);
                if !tok.is_empty() {
                    word_words.push(escape_bash_double_quoted(&tok));
                }
            }
            for alias in &s.aliases {
                let tok = sanitize_token(alias);
                if !tok.is_empty() {
                    word_words.push(escape_bash_double_quoted(&tok));
                }
            }
        }
        for pos in &node.positionals {
            word_words.extend(
                pos.possible_values
                    .iter()
                    .map(|v| escape_bash_double_quoted(v)),
            );
        }
        let _ = writeln!(out, "        \"{key}\")");
        let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
        let _ = writeln!(
            out,
            "                COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )",
            flag_words.join(" ")
        );
        let _ = writeln!(out, "            else");
        let _ = writeln!(
            out,
            "                COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )",
            word_words.join(" ")
        );
        let _ = writeln!(out, "            fi");
        let _ = writeln!(out, "            ;;");
    }
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "complete -o default -F _{fn_ident} {bin}");
    out
}

fn render_zsh(root: &CmdNode) -> String {
    let bin = sanitize_token(root.path.first().map_or("ibctl", String::as_str));
    let mut nodes = Vec::new();
    flatten_nodes(root, &mut nodes);

    let mut out = String::new();
    let _ = writeln!(out, "#compdef {bin}");
    let _ = writeln!(
        out,
        "# Zsh completion for {bin} (generated by {bin} completions zsh)"
    );
    let _ = writeln!(out);

    for node in nodes.iter().rev() {
        let fn_name = zsh_fn_name(&node.path);
        let _ = writeln!(out, "{fn_name}() {{");
        if !node.subcommands.is_empty() {
            let _ = writeln!(out, "    local context state state_descr line");
            let _ = writeln!(out, "    typeset -A opt_args");
        }
        let _ = writeln!(out, "    _arguments -C \\");
        for opt in &node.options {
            let desc = sanitize_zsh_desc(&opt.help);
            let value_spec = if opt.takes_value {
                if !opt.possible_values.is_empty() {
                    let vals: Vec<String> = opt
                        .possible_values
                        .iter()
                        .map(|v| sanitize_zsh_desc(v))
                        .collect();
                    format!(":value:({})", vals.join(" "))
                } else if opt.is_path {
                    ":file:_files".to_owned()
                } else {
                    ":value: ".to_owned()
                }
            } else {
                String::new()
            };
            if let Some(ref l) = opt.long {
                let tok = sanitize_token(l);
                if !tok.is_empty() {
                    let _ = writeln!(out, "        '--{tok}[{desc}]{value_spec}' \\");
                }
            }
            if let Some(s) = opt.short
                && s.is_ascii_alphanumeric()
            {
                let _ = writeln!(out, "        '-{s}[{desc}]{value_spec}' \\");
            }
        }
        let _ = writeln!(out, "        '(-h --help)'{{-h,--help}}'[Print help]' \\");
        if !node.subcommands.is_empty() {
            let _ = writeln!(out, "        '1: :->cmds' \\");
            let _ = writeln!(out, "        '*::arg:->args'");
            let _ = writeln!(out);
            let _ = writeln!(out, "    case \"$state\" in");
            let _ = writeln!(out, "        cmds)");
            let _ = writeln!(out, "            local -a commands");
            let _ = writeln!(out, "            commands=(");
            for sub in &node.subcommands {
                let name = sanitize_token(sub.path.last().map_or("", String::as_str));
                let about = sanitize_zsh_desc(&sub.about);
                let _ = writeln!(out, "                '{name}:{about}'");
                for alias in &sub.aliases {
                    let alias_tok = sanitize_token(alias);
                    if !alias_tok.is_empty() && alias_tok != name {
                        let _ = writeln!(
                            out,
                            "                '{alias_tok}:{about} (alias for {name})'"
                        );
                    }
                }
            }
            let _ = writeln!(out, "            )");
            let _ = writeln!(out, "            _describe 'command' commands");
            let _ = writeln!(out, "            ;;");
            let _ = writeln!(out, "        args)");
            let _ = writeln!(out, "            case \"$line[1]\" in");
            for sub in &node.subcommands {
                let name = sanitize_token(sub.path.last().map_or("", String::as_str));
                let sub_fn = zsh_fn_name(&sub.path);
                let mut labels = vec![name.clone()];
                for alias in &sub.aliases {
                    let alias_tok = sanitize_token(alias);
                    if !alias_tok.is_empty() && alias_tok != name {
                        labels.push(alias_tok);
                    }
                }
                let _ = writeln!(out, "                {}) {sub_fn} ;;", labels.join("|"));
            }
            let _ = writeln!(out, "            esac");
            let _ = writeln!(out, "            ;;");
            let _ = writeln!(out, "    esac");
        } else if let Some(pos) = node.positionals.first() {
            if !pos.possible_values.is_empty() {
                let desc = sanitize_zsh_desc(&pos.help);
                let vals: Vec<String> = pos
                    .possible_values
                    .iter()
                    .map(|v| sanitize_zsh_desc(v))
                    .collect();
                let _ = writeln!(out, "        '1:{desc}:({})'", vals.join(" "));
            } else {
                let _ = writeln!(out, "        '*:arg:_files'");
            }
        } else {
            let _ = writeln!(out, "        '*:arg:_default'");
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    let root_fn = zsh_fn_name(&root.path);
    let _ = writeln!(out, "if [ \"$funcstack[1]\" = \"{root_fn}\" ]; then");
    let _ = writeln!(out, "    {root_fn} \"$@\"");
    let _ = writeln!(out, "else");
    let _ = writeln!(out, "    compdef {root_fn} {bin}");
    let _ = writeln!(out, "fi");
    out
}

fn collect_ancestor_alias_map(
    node: &CmdNode,
    out: &mut std::collections::BTreeMap<Vec<String>, Vec<String>>,
) {
    out.insert(node.path.clone(), node.aliases.clone());
    for sub in &node.subcommands {
        collect_ancestor_alias_map(sub, out);
    }
}

fn fish_seg_cond(
    prefix: &[String],
    alias_map: &std::collections::BTreeMap<Vec<String>, Vec<String>>,
) -> String {
    let seg = prefix.last().map_or("", String::as_str);
    let mut names = vec![seg];
    if let Some(aliases) = alias_map.get(prefix) {
        for a in aliases {
            if a != seg {
                names.push(a.as_str());
            }
        }
    }
    format!("__fish_seen_subcommand_from {}", names.join(" "))
}

fn fish_condition(
    node: &CmdNode,
    alias_map: &std::collections::BTreeMap<Vec<String>, Vec<String>>,
) -> String {
    let mut parts = Vec::new();
    for len in 2..=node.path.len() {
        parts.push(fish_seg_cond(&node.path[..len], alias_map));
    }
    if node.path.len() == 1 {
        parts.push("__fish_use_subcommand".to_owned());
    } else if !node.subcommands.is_empty() {
        let mut children: Vec<&str> = Vec::new();
        for s in &node.subcommands {
            if let Some(last) = s.path.last() {
                children.push(last.as_str());
            }
            for a in &s.aliases {
                children.push(a.as_str());
            }
        }
        parts.push(format!(
            "not __fish_seen_subcommand_from {}",
            children.join(" ")
        ));
    }
    parts.join("; and ")
}

fn render_fish(root: &CmdNode) -> String {
    let bin = root.path.first().map_or("ibctl", String::as_str);
    let mut alias_map = std::collections::BTreeMap::new();
    collect_ancestor_alias_map(root, &mut alias_map);
    let mut nodes = Vec::new();
    flatten_nodes(root, &mut nodes);

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Fish completion for {bin} (generated by {bin} completions fish)"
    );
    let _ = writeln!(out, "complete -c {bin} -e");

    for node in &nodes {
        let cond = fish_condition(node, &alias_map);
        for sub in &node.subcommands {
            let name = sub.path.last().map_or("", String::as_str);
            let about = sanitize_shell_single_quoted(&sub.about);
            let _ = writeln!(
                out,
                "complete -c {bin} -f -n '{cond}' -a '{name}' -d '{about}'"
            );
            for alias in &sub.aliases {
                let alias_tok = sanitize_token(alias);
                if !alias_tok.is_empty() && alias_tok != name {
                    let esc_alias = sanitize_shell_single_quoted(&alias_tok);
                    let _ = writeln!(
                        out,
                        "complete -c {bin} -f -n '{cond}' -a '{esc_alias}' -d '{about} (alias for {name})'"
                    );
                }
            }
        }
        for pos in &node.positionals {
            if !pos.possible_values.is_empty() {
                let vals = pos.possible_values.join(" ");
                let help = sanitize_shell_single_quoted(&pos.help);
                let _ = writeln!(
                    out,
                    "complete -c {bin} -f -n '{cond}' -a '{vals}' -d '{help}'"
                );
            }
        }

        // Emit options only for root (globally) or leaf/subcommand local options.
        let opt_cond = if node.path.len() == 1 {
            None
        } else {
            let mut seg_conds = Vec::new();
            for len in 2..=node.path.len() {
                seg_conds.push(fish_seg_cond(&node.path[..len], &alias_map));
            }
            Some(seg_conds.join("; and "))
        };
        for opt in &node.options {
            // Avoid repeating root global options on every child in fish.
            if node.path.len() > 1
                && root
                    .options
                    .iter()
                    .any(|g| g.long == opt.long && g.short == opt.short)
            {
                continue;
            }
            let mut line = format!("complete -c {bin}");
            if let Some(ref c) = opt_cond {
                let _ = write!(line, " -n '{c}'");
            }
            if let Some(s) = opt.short {
                let _ = write!(line, " -s {s}");
            }
            if let Some(ref l) = opt.long {
                let _ = write!(line, " -l {l}");
            }
            if opt.takes_value {
                if !opt.possible_values.is_empty() {
                    let _ = write!(line, " -r -f -a '{}'", opt.possible_values.join(" "));
                } else if opt.is_path {
                    let _ = write!(line, " -r -F");
                } else {
                    let _ = write!(line, " -r -f");
                }
            }
            let desc = sanitize_shell_single_quoted(&opt.help);
            if !desc.is_empty() {
                let _ = write!(line, " -d '{desc}'");
            }
            let _ = writeln!(out, "{line}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;
    use crate::cli::IbctlCli;

    #[test]
    fn generates_bash_zsh_and_fish_completions_covering_fleet_and_debug_commands() {
        let cmd = IbctlCli::command();

        let bash = generate_completions(&cmd, ShellKind::Bash);
        assert!(bash.contains("complete -o default -F _ibctl ibctl"));
        assert!(bash.contains("compgen -f -- \"$cur\""));
        for flag in ["--file", "--ca-cert", "--out"] {
            assert!(bash.contains(flag), "bash completion missing {flag}");
        }
        assert!(bash.contains("install-policy"));
        assert!(bash.contains("debug-session"));
        assert!(bash.contains("doctor"));
        assert!(bash.contains("completions"));
        assert!(bash.contains("--context"));
        assert!(bash.contains("--nodes"));
        assert!(bash.contains("--contexts-file"));
        assert!(bash.contains("bash zsh fish"));
        for alias in ["update", "network", "identity", "wg"] {
            assert!(
                bash.contains(alias),
                "bash completion missing alias {alias}"
            );
        }
        assert!(bash.contains("\"ibctl:update\") cmd_path=\"$cmd_path pisasu\""));
        assert!(bash.contains("\"ibctl:network\") cmd_path=\"$cmd_path pisan\""));
        assert!(bash.contains("\"ibctl:identity\") cmd_path=\"$cmd_path aron\""));
        assert!(bash.contains("\"ibctl pisan:wg\") cmd_path=\"$cmd_path wireguard\""));

        let mut bash_check = std::process::Command::new("bash")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(bash_check.stdin.as_mut().unwrap(), bash.as_bytes()).unwrap();
        assert!(bash_check.wait().unwrap().success());

        let zsh = generate_completions(&cmd, ShellKind::Zsh);
        assert!(zsh.contains("#compdef ibctl"));
        assert!(!zsh.contains("COMPREPLY"));
        assert!(!zsh.contains("compgen"));
        assert!(zsh.contains("if [ \"$funcstack[1]\" = \"_ibctl\" ]; then"));
        assert!(zsh.contains("compdef _ibctl ibctl"));
        assert!(zsh.contains("--file["));
        assert!(zsh.contains(":file:_files"));
        assert!(zsh.contains("--ca-cert["));
        assert!(zsh.contains("--out["));
        assert!(zsh.contains("_ibctl_node"));
        assert!(zsh.contains("_ibctl_cotis"));
        assert!(zsh.contains("install-policy"));
        assert!(zsh.contains("debug-session"));
        assert!(zsh.contains("--context"));
        assert!(zsh.contains("--nodes"));
        for alias in ["update", "network", "identity", "wg"] {
            assert!(zsh.contains(alias), "zsh completion missing alias {alias}");
        }
        assert!(zsh.contains("pisasu|update) _ibctl_pisasu ;;"));
        assert!(zsh.contains("pisan|network) _ibctl_pisan ;;"));
        assert!(zsh.contains("aron|identity) _ibctl_aron ;;"));
        assert!(zsh.contains("wireguard|wg) _ibctl_pisan_wireguard ;;"));
        if std::path::Path::new("/usr/bin/zsh").exists() {
            let mut zsh_check = std::process::Command::new("/usr/bin/zsh")
                .arg("-n")
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(zsh_check.stdin.as_mut().unwrap(), zsh.as_bytes()).unwrap();
            assert!(zsh_check.wait().unwrap().success());
        }

        let fish = generate_completions(&cmd, ShellKind::Fish);
        assert!(fish.contains("complete -c ibctl -e"));
        assert!(fish.contains("-l file -r -F"));
        assert!(fish.contains("-l ca-cert -r -F"));
        assert!(fish.contains("-l out -r -F"));
        assert!(fish.contains("install-policy"));
        assert!(fish.contains("debug-session"));
        assert!(fish.contains("doctor"));
        assert!(fish.contains("-l context"));
        assert!(fish.contains("-l nodes"));
        assert!(fish.contains("bash zsh fish"));
        for alias in ["update", "network", "identity", "wg"] {
            assert!(
                fish.contains(&format!("-a '{alias}'")),
                "fish completion missing alias {alias}"
            );
        }
        assert!(fish.contains("__fish_seen_subcommand_from pisasu update"));
        assert!(fish.contains("__fish_seen_subcommand_from pisan network"));
        assert!(fish.contains("__fish_seen_subcommand_from aron identity"));
        assert!(fish.contains("__fish_seen_subcommand_from wireguard wg"));

        // Ensure malicious command metadata is escaped and passes bash -n with zero control bytes.
        let evil = Command::new("evil-cli")
            .subcommand(Command::new("sub").about("bad\n$(id) `whoami` 'quote'\x1b[31m"))
            .arg(
                Arg::new("mode")
                    .long("mode")
                    .value_parser(["$(id)", "`whoami`", "ok\x07"]),
            );
        let evil_bash = generate_completions(&evil, ShellKind::Bash);
        assert!(!evil_bash.contains('\x1b'));
        assert!(!evil_bash.contains('\x07'));
        assert!(evil_bash.contains("\\$(id)"));
        assert!(evil_bash.contains("\\`whoami\\`"));
        let mut evil_check = std::process::Command::new("bash")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(evil_check.stdin.as_mut().unwrap(), evil_bash.as_bytes())
            .unwrap();
        assert!(evil_check.wait().unwrap().success());
    }
}
