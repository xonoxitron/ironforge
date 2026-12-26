//! Deterministic GitHub-Flavored Markdown (GFM) PR summary renderer for `ironforge verify` and
//! `ironforge scan` (`--format markdown` / `--markdown-out <PATH>`).
//!
//! Produces sticky-comment-ready Markdown suitable for `$GITHUB_STEP_SUMMARY` and PR comments with
//! strict HTML & GFM table cell escaping to prevent injection from hostile filenames or snippets.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use ironforge_cleanroom::{DoctorReport, Severity};
use ironforge_ledger::{
    BarrierMutationKind, BarrierProbeReport, CloneDriftFinding, CumulativeDeltaReport,
    ExtractedBarrierDetail,
};
use ironforge_protocol::SbmManifestV1;

/// Sticky PR comment marker emitted on the first line of every Markdown summary.
pub const IRONFORGE_PR_SUMMARY_MARKER: &str = "<!-- ironforge-pr-summary:v1 -->";

/// Structured inputs for rendering a deterministic GFM PR verification summary.
pub struct PrMarkdownContext<'a> {
    /// Target repository path label.
    pub repo_path: &'a str,
    /// Verified candidate commit SHA.
    pub commit_sha: &'a str,
    /// Optional `--diff-base` reference / range (e.g. `main..HEAD`).
    pub diff_base: Option<&'a str>,
    /// Changed repository paths detected relative to `--diff-base`.
    pub changed_files: &'a [String],
    /// Overall pass/fail verdict.
    pub passed: bool,
    /// Optional Gate 1 Cleanroom report (`Some` for `verify`, `None` for `scan`).
    pub gate1: Option<&'a DoctorReport>,
    /// Optional unsealed build-control file paths mutated in the diff.
    pub gate1_build_mutations: &'a [String],
    /// Gate 2 pass/fail verdict.
    pub gate2_passed: bool,
    /// Canonical `SBM/v1` BLAKE3 digest.
    pub manifest_digest: &'a str,
    /// Materialized `SBM/v1` manifest.
    pub manifest: &'a SbmManifestV1,
    /// Extracted barrier metadata for file-location attribution.
    pub barriers_detail: &'a [ExtractedBarrierDetail],
    /// Detected clone-family AuthZ drift findings.
    pub clone_drift: &'a [CloneDriftFinding],
    /// Differential 6-principal barrier probe reports.
    pub barrier_probes: &'a [BarrierProbeReport],
    /// Optional cumulative $N$-PR delta report.
    pub cumulative_delta: Option<&'a CumulativeDeltaReport>,
    /// Optional CycloneDX 1.6 `sbom_ref` URI.
    pub sbom_ref: Option<&'a str>,
    /// Wall-clock verification latency in milliseconds.
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MarkdownFindingRow {
    severity_rank: u8,
    rule: String,
    location: String,
    message: String,
    severity_label: &'static str,
}

/// Escapes untrusted text so it can be safely embedded inside a GitHub-Flavored Markdown table
/// cell without breaking columns or injecting raw HTML/script tags.
#[must_use]
pub fn escape_markdown_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("&#96;"),
            '\r' | '\n' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 || c == '\u{007F}' => {}
            c => out.push(c),
        }
    }
    out
}

const fn cleanroom_severity_rank(sev: Severity) -> (u8, &'static str) {
    match sev {
        Severity::Critical => (0, "CRITICAL"),
        Severity::High => (1, "HIGH"),
        Severity::Medium => (2, "MEDIUM"),
        Severity::Low => (3, "LOW"),
        Severity::Info => (4, "INFO"),
    }
}

/// Renders a deterministic GitHub-Flavored Markdown PR summary document.
#[must_use]
pub fn render_pr_markdown(ctx: &PrMarkdownContext<'_>) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "{IRONFORGE_PR_SUMMARY_MARKER}");
    let status = if ctx.passed { "VERIFIED" } else { "BLOCKED" };
    let _ = writeln!(out, "## IRONFORGE Security Verification — **{status}**");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Repository:** `{}`",
        escape_markdown_cell(ctx.repo_path)
    );
    let _ = writeln!(
        out,
        "- **Commit:** `{}`",
        escape_markdown_cell(ctx.commit_sha)
    );
    if let Some(diff_base) = ctx.diff_base {
        let _ = writeln!(
            out,
            "- **Diff Range:** `{}` ({} changed file(s))",
            escape_markdown_cell(diff_base),
            ctx.changed_files.len()
        );
    }
    let _ = writeln!(
        out,
        "- **SBM/v1 Digest:** `{}`",
        escape_markdown_cell(ctx.manifest_digest)
    );
    if let Some(sbom_ref) = ctx.sbom_ref {
        let _ = writeln!(
            out,
            "- **CycloneDX 1.6 SBOM:** `{}`",
            escape_markdown_cell(sbom_ref)
        );
    }
    let _ = writeln!(out, "- **Elapsed:** `{} ms`", ctx.elapsed_ms);
    let _ = writeln!(out);

    // Compact gate summary table
    let _ = writeln!(out, "| Gate | Status | Details |");
    let _ = writeln!(out, "| --- | --- | --- |");
    if let Some(g1) = ctx.gate1 {
        let g1_ok = g1.passed && ctx.gate1_build_mutations.is_empty();
        let g1_status = if g1_ok { "PASS" } else { "FAIL" };
        let g1_detail = if ctx.gate1_build_mutations.is_empty() {
            format!("{} finding(s)", g1.findings.len())
        } else {
            format!(
                "{} finding(s), {} unsealed build-control mutation(s)",
                g1.findings.len(),
                ctx.gate1_build_mutations.len()
            )
        };
        let _ = writeln!(
            out,
            "| Gate 1 · Cleanroom | **{g1_status}** | {} |",
            escape_markdown_cell(&g1_detail)
        );
    }

    let g2_status = if ctx.gate2_passed { "PASS" } else { "FAIL" };
    let g2_detail = if let Some(delta) = ctx.cumulative_delta {
        format!(
            "{:?} ({} new Tier-0 flow(s), {} mutated barrier(s), {} opaque escape(s))",
            delta.verdict,
            delta.new_unguarded_tier0_flows.len(),
            delta.mutated_barriers.len(),
            delta.new_opaque_escapes.len()
        )
    } else {
        let sink_tiers: BTreeMap<&str, ironforge_protocol::SinkTier> = ctx
            .manifest
            .sinks
            .iter()
            .map(|s| (s.id.as_str(), s.tier))
            .collect();
        let unguarded_t0 = ctx
            .manifest
            .unguarded_flows
            .iter()
            .filter(|u| {
                sink_tiers
                    .get(u.sink_id.as_str())
                    .is_some_and(|t| t.is_tier0())
            })
            .count();
        format!(
            "{unguarded_t0} unguarded Tier-0 flow(s), {} guarded flow(s), {} opaque escape(s)",
            ctx.manifest.guarded_flows.len(),
            ctx.manifest.opaque_escapes.len()
        )
    };
    let _ = writeln!(
        out,
        "| Gate 2 · Cumulative Ledger | **{g2_status}** | {} |",
        escape_markdown_cell(&g2_detail)
    );

    let failed_probes = ctx.barrier_probes.iter().filter(|p| !p.passed).count();
    let passed_probes = ctx.barrier_probes.len().saturating_sub(failed_probes);
    let probe_status = if failed_probes == 0 { "PASS" } else { "FAIL" };
    let _ = writeln!(
        out,
        "| Differential Barrier Probes | **{probe_status}** | {passed_probes}/{} passed ({failed_probes} failed) |",
        ctx.barrier_probes.len()
    );

    let clone_status = if ctx.clone_drift.is_empty() {
        "PASS"
    } else {
        "FAIL"
    };
    let _ = writeln!(
        out,
        "| Clone-Family AuthZ Drift | **{clone_status}** | {} drift finding(s) |",
        ctx.clone_drift.len()
    );

    if ctx.diff_base.is_some() {
        let _ = writeln!(
            out,
            "| Changed Files | INFO | {} file(s) in diff |",
            ctx.changed_files.len()
        );
    }

    // Collect findings deterministically
    let mut rows: Vec<MarkdownFindingRow> = Vec::new();
    if let Some(g1) = ctx.gate1 {
        for f in &g1.findings {
            let (rank, label) = cleanroom_severity_rank(f.severity);
            let loc = match f.line {
                Some(l) if l > 0 => format!("{}:{l}", f.file),
                _ => f.file.clone(),
            };
            rows.push(MarkdownFindingRow {
                severity_rank: rank,
                rule: f.code.clone(),
                location: loc,
                message: f.message.clone(),
                severity_label: label,
            });
        }
    }
    for path in ctx.gate1_build_mutations {
        rows.push(MarkdownFindingRow {
            severity_rank: 0,
            rule: "BUILD_CONTROL_UNSEALED_MUTATION".to_string(),
            location: path.clone(),
            message: format!(
                "Locked build/CI control file `{path}` was modified relative to diff base without an IntentSeal/v1 seal."
            ),
            severity_label: "CRITICAL",
        });
    }

    let entry_map: BTreeMap<&str, (&str, &str)> = ctx
        .manifest
        .entries
        .iter()
        .map(|e| (e.id.as_str(), (e.file.as_str(), e.route.as_str())))
        .collect();
    let sink_map: BTreeMap<&str, (ironforge_protocol::SinkTier, &str)> = ctx
        .manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), (s.tier, s.resource.as_str())))
        .collect();
    let barrier_files: BTreeMap<&str, &str> = ctx
        .barriers_detail
        .iter()
        .map(|b| (b.barrier.id.as_str(), b.file.as_str()))
        .collect();

    if let Some(delta) = ctx.cumulative_delta {
        for f in &delta.new_unguarded_tier0_flows {
            let file = entry_map.get(f.entry_id.as_str()).map_or(".", |(p, _)| *p);
            rows.push(MarkdownFindingRow {
                severity_rank: 0,
                rule: "LEDGER_BOUNDARY_EXPANSION_TIER0".to_string(),
                location: file.to_string(),
                message: format!(
                    "New unguarded Tier-0 flow `{}` -> `{}` ({})",
                    f.entry_route,
                    f.sink_resource,
                    f.sink_tier.as_datalog_symbol()
                ),
                severity_label: "CRITICAL",
            });
        }
        for f in &delta.new_unguarded_tier1_flows {
            let file = entry_map.get(f.entry_id.as_str()).map_or(".", |(p, _)| *p);
            rows.push(MarkdownFindingRow {
                severity_rank: 2,
                rule: "LEDGER_BOUNDARY_EXPANSION_TIER1".to_string(),
                location: file.to_string(),
                message: format!(
                    "New unguarded Tier-1 flow `{}` -> `{}`",
                    f.entry_route, f.sink_resource
                ),
                severity_label: "MEDIUM",
            });
        }
        for m in &delta.mutated_barriers {
            let file = barrier_files
                .get(m.barrier_id.as_str())
                .copied()
                .unwrap_or(".");
            let (rank, label, rule, msg) = match m.kind {
                BarrierMutationKind::BarrierRemoved => (
                    1,
                    "HIGH",
                    "LEDGER_BARRIER_REMOVED",
                    format!("Security barrier `{}` removed vs anchor", m.barrier_id),
                ),
                BarrierMutationKind::DigestMutated => {
                    if m.probe_passed == Some(false) {
                        (
                            0,
                            "CRITICAL",
                            "LEDGER_BARRIER_DIGEST_MUTATED",
                            format!("Barrier `{}` weakened and failed probes", m.barrier_id),
                        )
                    } else {
                        (
                            2,
                            "MEDIUM",
                            "LEDGER_BARRIER_DIGEST_MUTATED",
                            format!("Barrier `{}` AST digest mutated", m.barrier_id),
                        )
                    }
                }
            };
            rows.push(MarkdownFindingRow {
                severity_rank: rank,
                rule: rule.to_string(),
                location: file.to_string(),
                message: msg,
                severity_label: label,
            });
        }
        for esc in &delta.new_opaque_escapes {
            rows.push(MarkdownFindingRow {
                severity_rank: 1,
                rule: "LEDGER_OPAQUE_ESCAPE".to_string(),
                location: format!("{}:{}", esc.file, esc.line),
                message: format!("New opaque dynamic escape `{}`", esc.expression),
                severity_label: "HIGH",
            });
        }
    } else {
        for u in &ctx.manifest.unguarded_flows {
            let Some((tier, resource)) = sink_map.get(u.sink_id.as_str()) else {
                continue;
            };
            if !tier.is_tier0() {
                continue;
            }
            let (file, route) = entry_map
                .get(u.entry_id.as_str())
                .copied()
                .unwrap_or((".", u.entry_id.as_str()));
            rows.push(MarkdownFindingRow {
                severity_rank: 0,
                rule: "LEDGER_UNGUARDED_TIER0_FLOW".to_string(),
                location: file.to_string(),
                message: format!(
                    "Unguarded Tier-0 flow `{route}` -> `{resource}` ({})",
                    tier.as_datalog_symbol()
                ),
                severity_label: "CRITICAL",
            });
        }
        for esc in &ctx.manifest.opaque_escapes {
            rows.push(MarkdownFindingRow {
                severity_rank: 1,
                rule: "LEDGER_OPAQUE_ESCAPE".to_string(),
                location: format!("{}:{}", esc.file, esc.line),
                message: format!("Opaque dynamic escape `{}`", esc.expression),
                severity_label: "HIGH",
            });
        }
    }

    for c in ctx.clone_drift {
        rows.push(MarkdownFindingRow {
            severity_rank: 1,
            rule: "LEDGER_CLONE_AUTHZ_DRIFT".to_string(),
            location: format!("{}:{}", c.file, c.line),
            message: format!(
                "`{}` omits auth barrier present on {}/{} ({}%) siblings",
                c.fn_missing_barrier,
                c.guarded_siblings.len(),
                c.total_siblings,
                c.guarded_pct
            ),
            severity_label: "HIGH",
        });
    }

    for p in ctx.barrier_probes {
        if !p.passed {
            let file = barrier_files
                .get(p.barrier_id.as_str())
                .copied()
                .unwrap_or(".");
            rows.push(MarkdownFindingRow {
                severity_rank: 0,
                rule: "LEDGER_BARRIER_PROBE_PRIV_ESC".to_string(),
                location: file.to_string(),
                message: format!(
                    "Barrier `{}` failed differential probes ({} privilege escalation(s))",
                    p.barrier_id, p.privilege_escalation_count
                ),
                severity_label: "CRITICAL",
            });
        }
    }

    rows.sort();

    let _ = writeln!(out);
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "> All deterministic IRONFORGE gates passed with 0 blocking findings."
        );
    } else {
        let _ = writeln!(out, "<details open>");
        let _ = writeln!(out, "<summary>Findings ({})</summary>", rows.len());
        let _ = writeln!(out);
        let _ = writeln!(out, "| Severity | Rule | Location | Message |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for r in &rows {
            let _ = writeln!(
                out,
                "| **{}** | `{}` | `{}` | {} |",
                r.severity_label,
                escape_markdown_cell(&r.rule),
                escape_markdown_cell(&r.location),
                escape_markdown_cell(&r.message)
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "</details>");
    }

    if !ctx.changed_files.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "<details>");
        let _ = writeln!(
            out,
            "<summary>Changed Files ({})</summary>",
            ctx.changed_files.len()
        );
        let _ = writeln!(out);
        for f in ctx.changed_files {
            let _ = writeln!(out, "- `{}`", escape_markdown_cell(f));
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "</details>");
    }

    out
}

/// Writes a rendered Markdown summary to `path`, creating parent directories as needed.
pub fn write_markdown_file(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory for Markdown summary `{}`",
                    path.display()
                )
            })?;
        }
    }
    fs::write(path, body)
        .with_context(|| format!("failed to write Markdown summary `{}`", path.display()))
}
