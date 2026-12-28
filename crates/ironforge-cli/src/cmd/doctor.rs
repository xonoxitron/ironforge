//! `ironforge doctor` - Gate 1 Cleanroom diagnostic audit.

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{
    load_pkggate_metadata_file, run_doctor, DoctorGrade, DoctorOptions, DoctorReport,
    PkgGateOptions,
};

use crate::config::load_ironforge_config;
use crate::sarif::{doctor_to_sarif, write_sarif_file, OutputFormat};
use crate::theme;

/// CLI arguments for `ironforge doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Repository path to inspect.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Explicit path to a `context.lock` file (defaults to `<path>/context.lock`).
    #[arg(long)]
    pub context_lock: Option<PathBuf>,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Fail on `MEDIUM` findings in addition to `HIGH`/`CRITICAL`.
    #[arg(long)]
    pub strict: bool,

    /// Require a committed `context.lock` file in the repository.
    #[arg(long)]
    pub require_context_lock: bool,

    /// Output format on stdout (`human`, `json`, or `sarif`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write OASIS SARIF 2.1.0 JSON report to this file path (in addition to stdout rendering).
    #[arg(long)]
    pub sarif: Option<PathBuf>,
}

/// Executes `ironforge doctor` and returns the recommended process exit code (`0` or `1`).
pub fn run(args: &DoctorArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let out_fmt = OutputFormat::resolve(args.format, json_mode);
    let loaded_cfg = load_ironforge_config(&args.path, args.config.as_deref())?;
    let cfg = &loaded_cfg.config;

    let mut pkggate_opts = PkgGateOptions::default();
    if loaded_cfg.source_path.is_some() {
        pkggate_opts.policy.per_version_min_age_days = cfg.pkggate.per_version_min_age_days;
        pkggate_opts.policy.require_trusted_publisher = cfg.pkggate.require_trusted_publisher;
        pkggate_opts.policy.alert_on_maintainer_drift = cfg.pkggate.alert_on_maintainer_drift;
        pkggate_opts =
            pkggate_opts.with_allowlisted_packages(cfg.pkggate.allowlisted_packages.clone());
        if let Some(ref rel_meta) = cfg.pkggate.metadata_path {
            let meta_records = load_pkggate_metadata_file(&args.path, Path::new(rel_meta))
                .with_context(|| {
                    format!("failed to load pkggate.metadata_path `{rel_meta}` from ironforge.toml")
                })?;
            pkggate_opts.registry_metadata.extend(meta_records);
        }
    }

    let opts = DoctorOptions {
        context_lock_path: args.context_lock.clone(),
        strict: args.strict || (loaded_cfg.source_path.is_some() && cfg.cleanroom.strict),
        require_context_lock: args.require_context_lock
            || (loaded_cfg.source_path.is_some() && cfg.cleanroom.require_context_lock),
        pkggate: pkggate_opts,
        ..DoctorOptions::default()
    }
    .with_extra_rules_paths(cfg.cleanroom.extra_rules_paths.iter().map(PathBuf::from));

    let report = run_doctor(&args.path, &opts)
        .with_context(|| format!("Gate 1 cleanroom audit failed on `{}`", args.path.display()))?;

    let elapsed_ms = start.elapsed().as_millis();

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        Some(doctor_to_sarif(&report))
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

    match out_fmt {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Sarif => {
            if let Some(ref log) = sarif_log {
                println!("{}", log.to_json_pretty()?);
            }
        }
        OutputFormat::Markdown => {
            println!("{}", crate::markdown::IRONFORGE_PR_SUMMARY_MARKER);
            println!(
                "## IRONFORGE Gate 1 Cleanroom - **{}**",
                if report.passed { "PASS" } else { "FAIL" }
            );
            println!();
            println!(
                "- **Findings:** {} ({} ms)",
                report.findings.len(),
                elapsed_ms
            );
            if !report.findings.is_empty() {
                println!();
                println!("| Severity | Rule | Location | Message |");
                println!("| --- | --- | --- | --- |");
                for f in &report.findings {
                    let loc = match f.line {
                        Some(l) if l > 0 => format!("{}:{l}", f.file),
                        _ => f.file.clone(),
                    };
                    println!(
                        "| **{:?}** | `{}` | `{}` | {} |",
                        f.severity,
                        crate::markdown::escape_markdown_cell(&f.code),
                        crate::markdown::escape_markdown_cell(&loc),
                        crate::markdown::escape_markdown_cell(&f.message)
                    );
                }
            }
        }
        OutputFormat::Human => {
            render_human(&report, elapsed_ms);
        }
    }

    Ok(report.exit_code)
}

fn render_human(report: &DoctorReport, elapsed_ms: u128) {
    theme::print_banner(
        "GATE 1 · HERMETIC CLEANROOM DOCTOR",
        "TR39 Unicode Traps · MCP Rug Pulls · Clinejection Two-Plane CI · Per-Version PkgGate",
    );

    let grade_badge = match report.grade {
        DoctorGrade::Pass => theme::badge_pass("PASS"),
        DoctorGrade::Warn => theme::badge_warn("WARN"),
        DoctorGrade::Fail => theme::badge_fail("FAIL"),
    };

    theme::print_kv("Repository", &theme::white_bold(&report.repo_path));
    theme::print_kv(
        "Cleanroom Grade",
        &format!(
            "{grade_badge}  {}",
            theme::steel(&format!(
                "(critical: {}, high: {}, medium: {}, low: {}, info: {} · {elapsed_ms} ms)",
                report.summary.critical,
                report.summary.high,
                report.summary.medium,
                report.summary.low,
                report.summary.info
            ))
        ),
    );
    theme::print_kv(
        "context.lock",
        &if report.context_lock_present {
            let in_sync = report.context_drift.as_ref().is_none_or(|d| d.in_sync);
            if in_sync {
                theme::emerald_bold("PINNED & IN SYNC")
            } else {
                theme::crimson_bold("DRIFT DETECTED")
            }
        } else {
            theme::amber_bold("NOT PINNED (run `ironforge lock`)")
        },
    );
    theme::print_kv(
        "Coverage",
        &theme::steel(&format!(
            "rules files: {} · CI/build files: {} · dependencies: {} · pkggate root: {}",
            report.tr39.scanned_files.len(),
            report.quarantine.scanned_files.len(),
            report.pkggate.dependencies.len(),
            theme::short_digest(&report.pkggate.pkggate_lock_digest)
        )),
    );

    if report.findings.is_empty() {
        println!();
        println!(
            "  {} {}",
            theme::emerald_bold("✓"),
            theme::white_bold("Zero cleanroom hazards detected across all 4 Gate 1 modules.")
        );
        return;
    }

    println!();
    let rows: Vec<Vec<(String, String)>> = report
        .findings
        .iter()
        .map(|f| {
            let sev_plain = f.severity.to_string();
            let sev_col = theme::severity_label(f.severity);
            let mod_str = f.module.as_str().to_string();
            let loc = match (f.line, f.column) {
                (Some(l), Some(c)) => format!("{}:{l}:{c}", f.file),
                (Some(l), None) => format!("{}:{l}", f.file),
                _ => f.file.clone(),
            };
            let loc_trunc = theme::truncate_chars(&loc, 32);
            let msg_trunc = theme::truncate_chars(&f.message, 56);
            vec![
                (sev_plain, sev_col),
                (mod_str.clone(), theme::steel_blue(&mod_str)),
                (f.code.clone(), theme::amber_bold(&f.code)),
                (loc_trunc.clone(), theme::white_bold(&loc_trunc)),
                (msg_trunc.clone(), msg_trunc),
            ]
        })
        .collect();

    theme::print_table(&["SEV", "MODULE", "CODE", "LOCATION", "FINDING"], &rows);
    println!();
    println!(
        "  {} Run {} to inspect exact remediations or {} to pin clean context.",
        theme::molten_bold("Next:"),
        theme::steel_blue("ironforge doctor --json"),
        theme::steel_blue("ironforge lock")
    );
}
