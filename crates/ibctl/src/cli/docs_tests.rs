// SPDX-License-Identifier: Apache-2.0
//! Automated CLI-vs-docs drift checks and `docs/` TOML/JSON example validation (`#118`, `#154`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Command, CommandFactory};
use tempfile::TempDir;

use super::IbctlCli;

fn docs_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs")
}

fn collect_leaf_commands(cmd: &Command, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    let subcommands: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .collect();
    if subcommands.is_empty() {
        if !prefix.is_empty() {
            out.push(prefix.clone());
        }
        return;
    }
    for sub in subcommands {
        prefix.push(sub.get_name().to_owned());
        collect_leaf_commands(sub, prefix, out);
        prefix.pop();
    }
}

fn split_markdown_row(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            cur.push('|');
            let _ = chars.next();
        } else if ch == '|' {
            cells.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur);
    cells
}

fn is_command_documented(section: &str, path: &[String]) -> bool {
    let literal = format!("ibctl {}", path.join(" "));
    if section.contains(&literal) {
        return true;
    }

    // Match rows written in compact reference form, e.g.:
    //   `ibctl node info` / `health` / `day0-status`
    //   `ibctl cotis {start,stop,freeze,thaw,free,get,list}`
    //   `ibctl pisasu sysext {list,mount ...,unmount ...}`
    let lines: Vec<&str> = section.lines().filter(|l| l.starts_with('|')).collect();
    for line in lines {
        let cells = split_markdown_row(line);
        let Some(cmd_col) = cells.get(1) else {
            continue;
        };
        if path.len() == 1 {
            if cmd_col.contains(&format!("ibctl {}", path[0])) {
                return true;
            }
            continue;
        }
        let parent_needle = format!("ibctl {} ", path[0]);
        if !cmd_col.contains(&parent_needle) {
            continue;
        }
        if path.len() == 2 {
            let leaf = &path[1];
            let token_match = cmd_col
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .any(|tok| tok == leaf);
            if token_match {
                return true;
            }
        } else if path.len() == 3 {
            let mid = &path[1];
            let leaf = &path[2];
            let mid_needle = format!("ibctl {} {}", path[0], mid);
            if cmd_col.contains(&mid_needle)
                && cmd_col
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                    .any(|tok| tok == leaf)
            {
                return true;
            }
        }
    }
    false
}

#[test]
fn cli_reference_doc_matches_ibctl_command_tree() {
    let doc_path = docs_root().join("reference/cli-and-daemons.md");
    let content = fs::read_to_string(&doc_path).expect("read cli-and-daemons.md");
    let start = content
        .find("## 1. `ibctl`")
        .expect("section 1 heading missing");
    let end = content[start..]
        .find("## 2.")
        .map(|off| start + off)
        .expect("section 2 heading missing");
    let ibctl_section = &content[start..end];

    let cli = IbctlCli::command();
    let global_start = ibctl_section
        .find("### Global Flags")
        .expect("Global Flags section missing");
    let sub_start = ibctl_section
        .find("### Subcommands")
        .expect("Subcommands section missing");
    let global_section = &ibctl_section[global_start..sub_start];
    let sub_section = &ibctl_section[sub_start..];

    let mut missing_flags = Vec::new();
    for arg in cli.get_arguments() {
        if !arg.is_global_set() {
            continue;
        }
        if let Some(long) = arg.get_long() {
            let flag = format!("--{long}");
            if !global_section.contains(&flag) {
                missing_flags.push(flag);
            }
        }
    }
    assert!(
        missing_flags.is_empty(),
        "undocumented global flags in docs/reference/cli-and-daemons.md: {missing_flags:?}"
    );

    let mut leaves = Vec::new();
    let mut prefix = Vec::new();
    collect_leaf_commands(&cli, &mut prefix, &mut leaves);
    assert!(!leaves.is_empty(), "expected non-empty ibctl command tree");

    let mut missing_cmds = Vec::new();
    for leaf in &leaves {
        if !is_command_documented(sub_section, leaf) {
            missing_cmds.push(format!("ibctl {}", leaf.join(" ")));
        }
    }
    assert!(
        missing_cmds.is_empty(),
        "undocumented subcommands in docs/reference/cli-and-daemons.md: {missing_cmds:?}"
    );
}

fn collect_markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read docs dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_markdown_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
    out.sort();
}

fn extract_fenced_blocks(md: &str, lang: &str) -> Vec<(usize, String)> {
    let opener = format!("```{lang}");
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut start_line = 0usize;
    let mut buf = String::new();
    for (idx, line) in md.lines().enumerate() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed == opener {
                in_block = true;
                start_line = idx + 1;
                buf.clear();
            }
        } else if trimmed == "```" {
            blocks.push((start_line, buf.clone()));
            in_block = false;
        } else {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    assert!(!in_block, "unclosed ```{lang} fence in markdown");
    blocks
}

#[test]
fn docs_toml_and_json_examples_parse_and_validate() {
    let mut md_files = Vec::new();
    collect_markdown_files(&docs_root(), &mut md_files);
    assert!(!md_files.is_empty(), "expected markdown files in docs/");

    let tmp = TempDir::new().expect("create temp dir");
    let mut contexts_checked = 0usize;
    let mut node_configs_checked = 0usize;
    let mut day0_seeds_checked = 0usize;
    let mut toml_total = 0usize;
    let mut json_total = 0usize;

    for md_path in md_files {
        let content = fs::read_to_string(&md_path).expect("read markdown file");
        let rel = md_path
            .strip_prefix(docs_root())
            .unwrap_or(&md_path)
            .display()
            .to_string();

        for (line_no, block) in extract_fenced_blocks(&content, "toml") {
            toml_total += 1;
            let parsed: toml::Value = toml::from_str(&block).unwrap_or_else(|e| {
                panic!("invalid TOML block in docs/{rel}:{line_no}: {e}");
            });
            let _ = parsed;

            if block.contains("[contexts.") {
                let p = tmp.path().join(format!("contexts-{contexts_checked}.toml"));
                fs::write(&p, &block).expect("write temp contexts.toml");
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o600))
                        .expect("chmod 0600 temp contexts.toml");
                }
                let cfg = crate::contexts::read_contexts_file(&p)
                    .unwrap_or_else(|e| {
                        panic!("invalid contexts.toml in docs/{rel}:{line_no}: {e}");
                    })
                    .expect("expected Some(ContextsFile)");
                assert!(
                    !cfg.contexts.is_empty(),
                    "contexts.toml in docs/{rel}:{line_no} must define at least one context"
                );
                contexts_checked += 1;
            } else if block.contains("[sysctls]") && block.contains("schema_version") {
                let p = tmp
                    .path()
                    .join(format!("node-config-{node_configs_checked}.toml"));
                fs::write(&p, &block).expect("write temp node-config.toml");
                let cfg = super::node::load_node_config_manifest(&p).unwrap_or_else(|e| {
                    panic!("invalid NodeConfig in docs/{rel}:{line_no}: {e}");
                });
                assert_eq!(cfg.schema_version, 1);
                assert!(!cfg.node_id.is_empty(), "node_id must be non-empty");
                assert!(
                    !cfg.trust_domain.is_empty(),
                    "trust_domain must be non-empty"
                );
                assert!(!cfg.sysctls.is_empty(), "sysctls must be non-empty");
                node_configs_checked += 1;
            }
        }

        for (line_no, block) in extract_fenced_blocks(&content, "json") {
            json_total += 1;
            let parsed: serde_json::Value = serde_json::from_str(&block).unwrap_or_else(|e| {
                panic!("invalid JSON block in docs/{rel}:{line_no}: {e}");
            });

            if block.contains("policy_cedar") {
                let p = tmp.path().join(format!("policy-bundle-{json_total}.json"));
                fs::write(&p, &block).expect("write temp policy bundle");
                super::node::load_policy_bundle_manifest(&p).unwrap_or_else(|e| {
                    panic!("invalid SignedPolicyBundle in docs/{rel}:{line_no}: {e}");
                });
            } else if block.contains("operator_bindings") {
                assert_eq!(
                    parsed.get("schema_version").and_then(|v| v.as_u64()),
                    Some(1),
                    "day0-seed schema_version mismatch in docs/{rel}:{line_no}"
                );
                for key in ["key_id", "signature_b64"] {
                    let s = parsed.get(key).and_then(|v| v.as_str()).unwrap_or("");
                    assert!(!s.is_empty(), "missing {key} in docs/{rel}:{line_no}");
                }
                let payload = parsed
                    .get("payload")
                    .and_then(|v| v.as_object())
                    .expect("day0-seed payload object");
                for key in ["node_id", "trust_domain"] {
                    let s = payload.get(key).and_then(|v| v.as_str()).unwrap_or("");
                    assert!(
                        !s.is_empty(),
                        "missing payload.{key} in docs/{rel}:{line_no}"
                    );
                }
                assert!(
                    payload
                        .get("expires_unix_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        > 0,
                    "day0-seed expires_unix_ms must be > 0 in docs/{rel}:{line_no}"
                );
                assert!(
                    !payload
                        .get("nts_servers")
                        .and_then(|v| v.as_array())
                        .is_none_or(Vec::is_empty),
                    "day0-seed nts_servers must be non-empty in docs/{rel}:{line_no}"
                );
                assert!(
                    !payload
                        .get("operator_bindings")
                        .and_then(|v| v.as_array())
                        .is_none_or(Vec::is_empty),
                    "day0-seed operator_bindings must be non-empty in docs/{rel}:{line_no}"
                );
                day0_seeds_checked += 1;
            }
        }
    }

    assert!(
        toml_total >= 1,
        "expected at least one TOML example in docs/"
    );
    assert!(
        json_total >= 1,
        "expected at least one JSON example in docs/"
    );
    assert!(
        contexts_checked >= 1,
        "expected at least one contexts.toml example in docs/"
    );
    assert!(
        node_configs_checked >= 1,
        "expected at least one node-config.toml example in docs/"
    );
    assert!(
        day0_seeds_checked >= 1,
        "expected at least one day0-seed.json example in docs/"
    );
}

#[test]
fn day2_doctor_example_matches_real_columns() {
    let doc_path = docs_root().join("how-to/day2-node-operations.md");
    let content = fs::read_to_string(&doc_path).expect("read day2-node-operations.md");
    let header_line = content
        .lines()
        .find(|l| l.contains("CHECK") && l.contains("DETAIL"))
        .expect("doctor table header line missing");
    let cols: Vec<&str> = header_line.split_whitespace().collect();
    assert_eq!(
        cols,
        vec!["CHECK", "NAME", "STATUS", "DETAIL", "HINT"],
        "doctor sample output must match render_table 5-column header"
    );

    let expected_checks: BTreeSet<&str> = [
        "mtls_node_info",
        "node_health",
        "clock_readiness",
        "aron_attestation",
        "state_partition",
        "pisasu_slot",
        "system_cotes",
    ]
    .into_iter()
    .collect();
    for check in expected_checks {
        assert!(
            content.contains(check),
            "day2-node-operations.md missing doctor check name '{check}'"
        );
    }
}
