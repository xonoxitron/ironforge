//! `ironforge doctor` — Gate 1 Cleanroom diagnostic audit.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{run_doctor, DoctorGrade, DoctorOptions, DoctorReport};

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

    /// Fail on `MEDIUM` findings in addition to `HIGH`/`CRITICAL`.
    #[arg(long)]
    pub strict: bool,

    /// Require a committed `context.lock` file in the repository.
    #[arg(long)]
    pub require_context_lock: bool,
}

/// Executes `ironforge doctor` and returns the recommended process exit code (`0` or `1`).
pub fn run(args: &DoctorArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let opts = DoctorOptions {
        context_lock_path: args.context_lock.clone(),
        strict: args.strict,
        require_context_lock: args.require_context_lock,
        ..DoctorOptions::default()
    };

    let report = run_doctor(&args.path, &opts)
        .with_context(|| format!("Gate 1 cleanroom audit failed on `{}`", args.path.display()))?;

    let elapsed_ms = start.elapsed().as_millis();

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(report.exit_code);
    }

    render_human(&report, elapsed_ms);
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
