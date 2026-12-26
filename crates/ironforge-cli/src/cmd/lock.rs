//! `ironforge lock` — BLAKE3 Merkle `context.lock` generator & drift verifier.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{
    generate_context_lock, load_context_lock, verify_context_lock, write_context_lock,
    ContextLockOptions, CONTEXT_LOCK_FILENAME,
};
use ironforge_protocol::CodingModelPin;
use serde::Serialize;

use crate::config::load_ironforge_config;
use crate::theme;

/// CLI arguments for `ironforge lock`.
#[derive(Debug, Args)]
pub struct LockArgs {
    /// Repository path to pin or verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output path for `context.lock` (or lockfile path when `--verify` is passed).
    /// Defaults to `<path>/context.lock`.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Verify repository state against an existing `context.lock` instead of generating one.
    #[arg(long)]
    pub verify: bool,

    /// Coding model digest pins to include (e.g. `anthropic:claude-opus-5.5@sha256:...`).
    #[arg(long = "model")]
    pub models: Vec<String>,

    /// Allow generating `context.lock` from TR39-sanitized text even if raw rules contain violations.
    #[arg(long)]
    pub allow_tr39: bool,
}

#[derive(Debug, Serialize)]
struct LockGenerateJson<'a> {
    mode: &'static str,
    repo_path: String,
    lock_path: String,
    lock_digest: &'a str,
    repo_root_digest: &'a str,
    rules_files_pinned: usize,
    mcp_servers_pinned: usize,
    build_control_files_pinned: usize,
    coding_models_pinned: usize,
    elapsed_ms: u128,
    context_lock: &'a ironforge_protocol::ContextLockV1,
}

#[derive(Debug, Serialize)]
struct LockVerifyJson<'a> {
    mode: &'static str,
    repo_path: String,
    lock_path: String,
    in_sync: bool,
    drift_count: usize,
    tr39_findings_count: usize,
    elapsed_ms: u128,
    drift_report: &'a ironforge_cleanroom::ContextDriftReport,
}

/// Executes `ironforge lock` and returns exit code (`0` on success/in-sync, `1` on drift).
pub fn run(args: &LockArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let lock_path = args
        .out
        .clone()
        .unwrap_or_else(|| args.path.join(CONTEXT_LOCK_FILENAME));

    if args.verify {
        let pinned = load_context_lock(&lock_path)
            .with_context(|| format!("failed to load context.lock at `{}`", lock_path.display()))?;
        let drift = verify_context_lock(&args.path, &pinned, &BTreeMap::new(), &args.models)
            .with_context(|| {
                format!(
                    "failed to verify `{}` against context.lock",
                    args.path.display()
                )
            })?;
        let elapsed_ms = start.elapsed().as_millis();

        if json_mode {
            let out = LockVerifyJson {
                mode: "verify",
                repo_path: args.path.display().to_string(),
                lock_path: lock_path.display().to_string(),
                in_sync: drift.in_sync,
                drift_count: drift.drifts.len(),
                tr39_findings_count: drift.tr39_findings.len(),
                elapsed_ms,
                drift_report: &drift,
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
            return Ok(i32::from(!drift.in_sync));
        }

        theme::print_banner(
            "GATE 1 · CONTEXT.LOCK MERKLE VERIFY",
            "Canonical RFC 8785 JCS + BLAKE3 Verification over Rules, MCP Tools & Build Control Files",
        );
        theme::print_kv(
            "Repository",
            &theme::white_bold(&args.path.display().to_string()),
        );
        theme::print_kv(
            "Lockfile",
            &theme::steel_blue(&lock_path.display().to_string()),
        );
        theme::print_kv(
            "Verification",
            &if drift.in_sync {
                format!(
                    "{}  {}",
                    theme::badge_pass("IN SYNC"),
                    theme::steel(&format!("({elapsed_ms} ms)"))
                )
            } else {
                format!(
                    "{}  {}",
                    theme::badge_fail("DRIFT DETECTED"),
                    theme::steel(&format!(
                        "({} drift(s), {} TR39 finding(s) · {elapsed_ms} ms)",
                        drift.drifts.len(),
                        drift.tr39_findings.len()
                    ))
                )
            },
        );

        if !drift.drifts.is_empty() {
            println!();
            let rows: Vec<Vec<(String, String)>> = drift
                .drifts
                .iter()
                .map(|d| {
                    let sev_plain = d.severity.to_string();
                    let kind_str = format!("{:?}", d.kind);
                    vec![
                        (sev_plain, theme::severity_label(d.severity)),
                        (kind_str.clone(), theme::amber_bold(&kind_str)),
                        (d.subject.clone(), theme::white_bold(&d.subject)),
                        (
                            theme::truncate_chars(&d.message, 52),
                            theme::truncate_chars(&d.message, 52),
                        ),
                    ]
                })
                .collect();
            theme::print_table(&["SEV", "DRIFT KIND", "SUBJECT", "DETAIL"], &rows);
        }

        return Ok(i32::from(!drift.in_sync));
    }

    let loaded_cfg = load_ironforge_config(&args.path, args.config.as_deref())?;
    let cfg = &loaded_cfg.config;

    let coding_models: Vec<CodingModelPin> = args
        .models
        .iter()
        .map(|m| {
            let provider = m.split_once(':').map_or("custom", |(p, _)| p).to_string();
            CodingModelPin {
                provider,
                model_id: m.clone(),
                openssf_oms_bundle: "rekor://ironforge-local-pin".to_string(),
            }
        })
        .collect();

    let mut opts = ContextLockOptions {
        coding_models,
        reject_tr39_violations: !args.allow_tr39,
        ..ContextLockOptions::default()
    }
    .with_extra_build_control_globs(cfg.cleanroom.extra_build_control_globs.clone())
    .with_extra_rules_paths(cfg.cleanroom.extra_rules_paths.iter().map(PathBuf::from));
    if loaded_cfg.source_path.is_some() {
        opts.pkggate_policy.per_version_min_age_days = cfg.pkggate.per_version_min_age_days;
        opts.pkggate_policy.require_trusted_publisher = cfg.pkggate.require_trusted_publisher;
        opts.pkggate_policy.alert_on_maintainer_drift = cfg.pkggate.alert_on_maintainer_drift;
    }

    let generated = generate_context_lock(&args.path, &opts).with_context(|| {
        format!(
            "failed to generate context.lock for `{}`",
            args.path.display()
        )
    })?;

    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directory `{}`", parent.display())
            })?;
        }
    }
    write_context_lock(&lock_path, &generated.lock)
        .with_context(|| format!("failed to write `{}`", lock_path.display()))?;
    let elapsed_ms = start.elapsed().as_millis();

    if json_mode {
        let out = LockGenerateJson {
            mode: "generate",
            repo_path: args.path.display().to_string(),
            lock_path: lock_path.display().to_string(),
            lock_digest: &generated.lock_digest,
            repo_root_digest: &generated.lock.repo_root_digest,
            rules_files_pinned: generated.lock.rules_files.len(),
            mcp_servers_pinned: generated.lock.mcp_servers.len(),
            build_control_files_pinned: generated.build_control_file_digests.len(),
            coding_models_pinned: generated.lock.coding_models.len(),
            elapsed_ms,
            context_lock: &generated.lock,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    theme::print_banner(
        "GATE 1 · CONTEXT.LOCK MERKLE PIN",
        "Deterministic RFC 8785 JCS + BLAKE3 Merkle Context Pinning",
    );
    theme::print_kv(
        "Repository",
        &theme::white_bold(&args.path.display().to_string()),
    );
    theme::print_kv(
        "Written",
        &theme::emerald_bold(&lock_path.display().to_string()),
    );
    theme::print_kv("lock_digest", &theme::steel_blue(&generated.lock_digest));
    theme::print_kv(
        "repo_root_digest",
        &theme::steel_blue(&generated.lock.repo_root_digest),
    );
    theme::print_kv(
        "build_tree_digest",
        &theme::steel_blue(&generated.lock.build_control_files.tree_digest),
    );
    theme::print_kv(
        "Pinned Counts",
        &theme::steel(&format!(
            "rules: {} · MCP servers: {} · build-control files: {} · models: {} · {elapsed_ms} ms",
            generated.lock.rules_files.len(),
            generated.lock.mcp_servers.len(),
            generated.build_control_file_digests.len(),
            generated.lock.coding_models.len()
        )),
    );

    if !generated.lock.mcp_servers.is_empty() {
        println!();
        let rows: Vec<Vec<(String, String)>> = generated
            .lock
            .mcp_servers
            .iter()
            .map(|m| {
                let root = theme::short_digest(&m.tools_list_merkle_root);
                vec![
                    (m.name.clone(), theme::white_bold(&m.name)),
                    (m.transport.clone(), theme::steel(&m.transport)),
                    (m.spiffe_id.clone(), theme::steel_blue(&m.spiffe_id)),
                    (root.clone(), theme::emerald_bold(&root)),
                ]
            })
            .collect();
        theme::print_table(
            &["MCP SERVER", "TRANSPORT", "SPIFFE ID", "TOOLS MERKLE ROOT"],
            &rows,
        );
    }

    println!();
    println!(
        "  {} {}",
        theme::badge_pass("PINNED"),
        theme::white_bold("Canonical RFC 8785 JCS context.lock written.")
    );
    Ok(0)
}
