//! Self-contained, zero-JS, zero-CDN Dark/Light HTML5 + inline SVG Build-Trust & SBM Report.
//!
//! All dynamic strings are strictly HTML-escaped to prevent XSS from untrusted filenames,
//! SARIF messages, CVE identifiers, or code snippets.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::Result;
use ironforge_cleanroom::{DoctorReport, Severity};
use ironforge_ledger::{
    BarrierProbeReport, CloneDriftFinding, CumulativeDeltaReport, SkippedFileRecord,
};
use ironforge_protocol::{
    EuCraComplianceReport, IngestedSarifReport, IngestedSarifSeverity, SarifPolicyEvaluation,
    SbmManifestV1,
};

use crate::keys;

/// Structured context rendered into a self-contained Dark/Light HTML+SVG Build-Trust & SBM Report.
pub struct HtmlReportContext<'a> {
    /// Repository path label.
    pub repo_path: &'a str,
    /// Commit SHA evaluated.
    pub commit_sha: &'a str,
    /// Overall verification verdict.
    pub passed: bool,
    /// Gate 1 Cleanroom report.
    pub gate1: Option<&'a DoctorReport>,
    /// Unsealed build-control file mutations relative to diff base.
    pub unsealed_build_mutations: &'a [String],
    /// Gate 2 pass/fail status.
    pub gate2_passed: bool,
    /// Canonical `SBM/v1` BLAKE3 digest.
    pub manifest_digest: &'a str,
    /// Materialized `SBM/v1` manifest.
    pub manifest: &'a SbmManifestV1,
    /// Detected clone-family AuthZ drift findings.
    pub clone_drift: &'a [CloneDriftFinding],
    /// Differential 6-principal barrier probe reports.
    pub barrier_probes: &'a [BarrierProbeReport],
    /// Non-UTF-8 / unreadable skipped source files from Gate 2 extraction.
    pub skipped_files: &'a [SkippedFileRecord],
    /// Optional cumulative N-PR delta report.
    pub cumulative_delta: Option<&'a CumulativeDeltaReport>,
    /// Optional ingested external OASIS SARIF 2.1.0 report (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/etc.).
    pub imported_sarif: Option<&'a IngestedSarifReport>,
    /// Optional policy evaluation of `imported_sarif`.
    pub imported_sarif_eval: Option<&'a SarifPolicyEvaluation>,
    /// Optional EU CRA 2027 compliance report.
    pub eu_cra: Option<&'a EuCraComplianceReport>,
    /// Optional CycloneDX 1.6 SBOM ref.
    pub sbom_ref: Option<&'a str>,
    /// Elapsed verification time in milliseconds.
    pub elapsed_ms: u128,
}

/// Strictly escapes untrusted text for safe inclusion inside HTML text nodes and attributes.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 && !matches!(c, '\n' | '\r' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Renders a standalone zero-JS, zero-CDN Dark/Light HTML5 + inline SVG report.
#[must_use]
pub fn render_build_trust_html(ctx: &HtmlReportContext<'_>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let verdict_text = if ctx.passed { "VERIFIED" } else { "BLOCKED" };
    let verdict_cls = if ctx.passed {
        "badge-pass"
    } else {
        "badge-fail"
    };

    let g1_findings_count = ctx.gate1.map_or(0, |g| g.findings.len());
    let g1_ok = ctx
        .gate1
        .is_none_or(|g| g.passed && ctx.unsealed_build_mutations.is_empty());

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
    let guarded_count = ctx.manifest.guarded_flows.len();
    let failed_probes = ctx.barrier_probes.iter().filter(|p| !p.passed).count();
    let sarif_total = ctx.imported_sarif.map_or(0, |r| r.total_findings);
    let sarif_ok = ctx.imported_sarif_eval.is_none_or(|e| e.passed);
    let sarif_kev = ctx.imported_sarif.map_or(0, |r| r.kev_count);
    let cra_passed = ctx
        .eu_cra
        .map_or(0, |r| r.checks.iter().filter(|c| c.passed).count());
    let cra_total = ctx.eu_cra.map_or(0, |r| r.checks.len());

    let mut html = String::with_capacity(16 * 1024);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\" />");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />"
    );
    let _ = writeln!(
        html,
        "<title>IRONFORGE v{version} Build-Trust &amp; SBM Report - {verdict_text}</title>"
    );
    let _ = writeln!(html, "<style>");
    html.push_str(REPORT_CSS);
    let _ = writeln!(html, "</style>");
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<div class=\"wrap\">");

    // Header
    let _ = writeln!(html, "<header class=\"hero\">");
    let _ = writeln!(html, "<div class=\"hero-top\">");
    let _ = writeln!(html, "<div>");
    let _ = writeln!(
        html,
        "<div class=\"eyebrow\">IRONFORGE v{version} | Zero-LLM Deterministic Build &amp; Merge Control Plane</div>"
    );
    let _ = writeln!(html, "<h1>Build-Trust &amp; Security-Boundary Report</h1>");
    let _ = writeln!(html, "</div>");
    let _ = writeln!(
        html,
        "<span class=\"badge {verdict_cls}\">{verdict_text}</span>"
    );
    let _ = writeln!(html, "</div>");

    let _ = writeln!(html, "<div class=\"meta-grid\">");
    write_meta_chip(&mut html, "Repository", ctx.repo_path);
    write_meta_chip(&mut html, "Commit SHA", ctx.commit_sha);
    write_meta_chip(&mut html, "SBM/v1 Digest", ctx.manifest_digest);
    if let Some(sbom) = ctx.sbom_ref {
        write_meta_chip(&mut html, "CycloneDX 1.6 SBOM", sbom);
    }
    write_meta_chip(&mut html, "Elapsed", &format!("{} ms", ctx.elapsed_ms));
    let _ = writeln!(html, "</div>");
    let _ = writeln!(html, "</header>");

    // KPI Cards
    let _ = writeln!(html, "<section class=\"kpi-grid\">");
    write_kpi_card(
        &mut html,
        "Gate 1: Cleanroom",
        if g1_ok { "PASS" } else { "FAIL" },
        &format!(
            "{g1_findings_count} finding(s), {} unsealed build edit(s)",
            ctx.unsealed_build_mutations.len()
        ),
        g1_ok,
    );
    write_kpi_card(
        &mut html,
        "Gate 2: SBM Datalog",
        if ctx.gate2_passed { "PASS" } else { "FAIL" },
        &format!(
            "{guarded_count} guarded, {unguarded_t0} unguarded T0, {} skipped src",
            ctx.skipped_files.len()
        ),
        ctx.gate2_passed,
    );
    write_kpi_card(
        &mut html,
        "Barrier Probes & Clones",
        if failed_probes == 0 && ctx.clone_drift.is_empty() {
            "PASS"
        } else {
            "FAIL"
        },
        &format!(
            "{}/{} probes pass, {} clone drift",
            ctx.barrier_probes.len().saturating_sub(failed_probes),
            ctx.barrier_probes.len(),
            ctx.clone_drift.len()
        ),
        failed_probes == 0 && ctx.clone_drift.is_empty(),
    );
    write_kpi_card(
        &mut html,
        "External SARIF 2.1.0",
        if ctx.imported_sarif.is_none() {
            "NONE"
        } else if sarif_ok {
            "PASS"
        } else {
            "BLOCKED"
        },
        &format!("{sarif_total} finding(s), {sarif_kev} CISA KEV"),
        sarif_ok,
    );
    let _ = writeln!(html, "</section>");

    // Inline SVG Security-Boundary Flow Topology + Severity Distribution
    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(
        html,
        "<h2>Security-Boundary Topology &amp; Flow Graph (SBM/v1)</h2>"
    );
    html.push_str(&render_sbm_topology_svg(ctx.manifest));
    let _ = writeln!(html, "</section>");

    // Inline SVG Severity Distribution Bar
    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(html, "<h2>Findings Severity Distribution</h2>");
    html.push_str(&render_severity_bar_svg(ctx));
    let _ = writeln!(html, "</section>");

    // Gate 1 Cleanroom Table
    if let Some(g1) = ctx.gate1 {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(
            html,
            "<h2>Gate 1: Hermetic Cleanroom Findings ({})</h2>",
            g1.findings.len() + ctx.unsealed_build_mutations.len()
        );
        if g1.findings.is_empty() && ctx.unsealed_build_mutations.is_empty() {
            let _ = writeln!(
                html,
                "<p class=\"ok-note\">All Gate 1 cleanroom checks (TR39, context.lock, Two-Plane CI, PkgGate) passed with 0 findings.</p>"
            );
        } else {
            let _ = writeln!(html, "<table><thead><tr><th>Severity</th><th>Module</th><th>Code</th><th>Location</th><th>Detail</th></tr></thead><tbody>");
            for path in ctx.unsealed_build_mutations {
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"pill sev-crit\">CRITICAL</span></td><td>BUILD_LOCK</td><td><code>BUILD_CONTROL_UNSEALED_MUTATION</code></td><td><code>{}</code></td><td>Modified locked build/CI control file without IntentSeal/v1</td></tr>",
                    escape_html(path)
                );
            }
            for f in &g1.findings {
                let sev_cls = match f.severity {
                    Severity::Critical => "sev-crit",
                    Severity::High => "sev-high",
                    Severity::Medium => "sev-med",
                    Severity::Low => "sev-low",
                    Severity::Info => "sev-info",
                };
                let loc = match f.line {
                    Some(l) if l > 0 => format!("{}:{l}", f.file),
                    _ => f.file.clone(),
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"pill {sev_cls}\">{}</span></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                    f.severity,
                    escape_html(f.module.as_str()),
                    escape_html(&f.code),
                    escape_html(&loc),
                    escape_html(&f.message),
                );
            }
            let _ = writeln!(html, "</tbody></table>");
        }
        let _ = writeln!(html, "</section>");
    }

    // Gate 2 SBM Unguarded Flows + Non-UTF-8 Skipped Files + Clone Drift + Barrier Probes
    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(
        html,
        "<h2>Gate 2: Cumulative Security-Boundary Ledger (SBM/v1)</h2>"
    );
    let _ = writeln!(
        html,
        "<p class=\"sub\">Entries: <strong>{}</strong> | Barriers: <strong>{}</strong> | Sinks: <strong>{}</strong> | Guarded Flows: <strong>{}</strong> | Unguarded Flows: <strong>{}</strong> | Opaque Escapes: <strong>{}</strong></p>",
        ctx.manifest.entries.len(),
        ctx.manifest.barriers.len(),
        ctx.manifest.sinks.len(),
        ctx.manifest.guarded_flows.len(),
        ctx.manifest.unguarded_flows.len(),
        ctx.manifest.opaque_escapes.len(),
    );

    if let Some(delta) = ctx.cumulative_delta {
        let _ = writeln!(
            html,
            "<div class=\"callout\"><strong>Cumulative N-PR Delta vs Anchor <code>{}</code>:</strong> Verdict <code>{:?}</code> | New Tier-0 Flows: <strong>{}</strong> | Mutated Barriers: <strong>{}</strong> | {}</div>",
            escape_html(&delta.anchor_commit_sha),
            delta.verdict,
            delta.new_unguarded_tier0_flows.len(),
            delta.mutated_barriers.len(),
            escape_html(&delta.wysiwys_delta_summary),
        );
    }

    if !ctx.manifest.unguarded_flows.is_empty() {
        let entry_map: BTreeMap<&str, &str> = ctx
            .manifest
            .entries
            .iter()
            .map(|e| (e.id.as_str(), e.route.as_str()))
            .collect();
        let sink_map: BTreeMap<&str, (&str, &str)> = ctx
            .manifest
            .sinks
            .iter()
            .map(|s| {
                (
                    s.id.as_str(),
                    (s.tier.as_datalog_symbol(), s.resource.as_str()),
                )
            })
            .collect();
        let _ = writeln!(html, "<h3>Unguarded Flows</h3>");
        let _ = writeln!(html, "<table><thead><tr><th>Sink Tier</th><th>Entrypoint</th><th>Sink Resource</th><th>Provenance</th></tr></thead><tbody>");
        for u in &ctx.manifest.unguarded_flows {
            let route = entry_map
                .get(u.entry_id.as_str())
                .copied()
                .unwrap_or(&u.entry_id);
            let (tier, res) = sink_map
                .get(u.sink_id.as_str())
                .copied()
                .unwrap_or(("UNKNOWN", &u.sink_id));
            let pill = if tier.starts_with("TIER0") {
                "sev-crit"
            } else {
                "sev-med"
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"pill {pill}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{:?}</td></tr>",
                escape_html(tier),
                escape_html(route),
                escape_html(res),
                u.source_kind,
            );
        }
        let _ = writeln!(html, "</tbody></table>");
    }

    if !ctx.skipped_files.is_empty() {
        let _ = writeln!(
            html,
            "<h3>Non-UTF-8 / Unreadable Source Files ({})</h3>",
            ctx.skipped_files.len()
        );
        let _ = writeln!(html, "<table><thead><tr><th>Severity</th><th>File</th><th>Reason</th><th>Hostile Bidi/Tag Bytes</th><th>Detail</th></tr></thead><tbody>");
        for sf in ctx.skipped_files {
            let (pill, sev_lbl) = if sf.has_bidi_or_tag_bytes {
                ("sev-crit", "CRITICAL")
            } else {
                ("sev-high", "HIGH")
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"pill {pill}\">{sev_lbl}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                escape_html(&sf.file),
                escape_html(sf.kind.as_str()),
                if sf.has_bidi_or_tag_bytes { "YES (TROJAN SOURCE)" } else { "no" },
                escape_html(&sf.detail),
            );
        }
        let _ = writeln!(html, "</tbody></table>");
    }

    if !ctx.clone_drift.is_empty() {
        let _ = writeln!(
            html,
            "<h3>Clone-Family AuthZ Drift ({})</h3>",
            ctx.clone_drift.len()
        );
        let _ = writeln!(html, "<table><thead><tr><th>Function</th><th>Location</th><th>Guarded Siblings</th><th>Jaccard</th></tr></thead><tbody>");
        for c in ctx.clone_drift {
            let _ = writeln!(
                html,
                "<tr><td><code>{}</code></td><td><code>{}:{}</code></td><td>{}/{} ({}%)</td><td>{:.2}</td></tr>",
                escape_html(&c.fn_missing_barrier),
                escape_html(&c.file),
                c.line,
                c.guarded_siblings.len(),
                c.total_siblings,
                c.guarded_pct,
                c.max_jaccard_similarity,
            );
        }
        let _ = writeln!(html, "</tbody></table>");
    }

    if !ctx.barrier_probes.is_empty() {
        let _ = writeln!(
            html,
            "<h3>6-Principal Behavioral Barrier Probes ({})</h3>",
            ctx.barrier_probes.len()
        );
        let _ = writeln!(html, "<table><thead><tr><th>Status</th><th>Barrier</th><th>Cases</th><th>Privilege Escalations</th></tr></thead><tbody>");
        for p in ctx.barrier_probes {
            let (pill, lbl) = if p.passed {
                ("sev-ok", "PASS")
            } else {
                ("sev-crit", "FAIL")
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"pill {pill}\">{lbl}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                escape_html(&p.barrier_id),
                p.cases.len(),
                p.privilege_escalation_count,
            );
        }
        let _ = writeln!(html, "</tbody></table>");
    }
    let _ = writeln!(html, "</section>");

    // Ingested External SARIF 2.1.0 Section
    if let Some(sarif) = ctx.imported_sarif {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(
            html,
            "<h2>Ingested External OASIS SARIF 2.1.0 Findings ({})</h2>",
            sarif.total_findings
        );
        let _ = writeln!(
            html,
            "<p class=\"sub\">Producers: <strong>{}</strong> | Critical: <strong>{}</strong> | High: <strong>{}</strong> | CISA KEV: <strong>{}</strong> | Unique CVEs: <strong>{}</strong></p>",
            escape_html(&sarif.source_tools.join(", ")),
            sarif.critical_count,
            sarif.high_count,
            sarif.kev_count,
            sarif.unique_cves.len(),
        );
        if let Some(ref sw) = sarif.shearwall_posture {
            let score_str = sw
                .overall_score_bps
                .map(|bps| format!("{:.2}% ({bps} bps)", f64::from(bps) / 100.0))
                .unwrap_or_else(|| "n/a".to_string());
            let grade = sw.posture_grade.as_deref().unwrap_or("n/a");
            let kb = sw.kb_corpus_blake3.as_deref().unwrap_or("n/a");
            let _ = writeln!(
                html,
                "<div class=\"callout\"><strong>SHEARWALL Posture Metadata:</strong> Grade <code>{}</code> | Score <code>{}</code> | KB BLAKE3 <code>{}</code></div>",
                escape_html(grade),
                escape_html(&score_str),
                escape_html(kb),
            );
        }
        if !sarif.findings.is_empty() {
            let _ = writeln!(html, "<table><thead><tr><th>Severity</th><th>Tool</th><th>Rule</th><th>CVEs / KEV</th><th>Location</th><th>Message</th></tr></thead><tbody>");
            for f in sarif.findings.iter().take(200) {
                let pill = match f.severity {
                    IngestedSarifSeverity::Critical => "sev-crit",
                    IngestedSarifSeverity::High => "sev-high",
                    IngestedSarifSeverity::Medium => "sev-med",
                    IngestedSarifSeverity::Low => "sev-low",
                    IngestedSarifSeverity::Info => "sev-info",
                };
                let mut cve_col = f.cves.join(", ");
                if f.cisa_kev {
                    if !cve_col.is_empty() {
                        cve_col.push(' ');
                    }
                    cve_col.push_str("[CISA-KEV]");
                }
                if cve_col.is_empty() {
                    cve_col.push('-');
                }
                let loc = match (&f.file, f.line) {
                    (Some(p), Some(l)) => format!("{p}:{l}"),
                    (Some(p), None) => p.clone(),
                    _ => f
                        .logical_locations
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "-".to_string()),
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"pill {pill}\">{}</span></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                    f.severity.as_str(),
                    escape_html(&f.source_tool),
                    escape_html(&f.rule_id),
                    escape_html(&cve_col),
                    escape_html(&loc),
                    escape_html(&f.message),
                );
            }
            let _ = writeln!(html, "</tbody></table>");
        }
        let _ = writeln!(html, "</section>");
    }

    // EU CRA 2027 Compliance Section
    if let Some(cra) = ctx.eu_cra {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(
            html,
            "<h2>EU Cyber Resilience Act 2027 ({}) - {cra_passed}/{cra_total} Checks Passed</h2>",
            escape_html(&cra.regulation)
        );
        let _ = writeln!(html, "<table><thead><tr><th>Status</th><th>Clause</th><th>Statutory Requirement</th><th>Evidence</th></tr></thead><tbody>");
        for c in &cra.checks {
            let (pill, lbl) = if c.passed {
                ("sev-ok", "PASS")
            } else {
                ("sev-crit", "FAIL")
            };
            let _ = writeln!(
                html,
                "<tr><td><span class=\"pill {pill}\">{lbl}</span></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(&c.clause),
                escape_html(&c.requirement),
                escape_html(&c.evidence),
            );
        }
        let _ = writeln!(html, "</tbody></table>");
        let _ = writeln!(html, "</section>");
    }

    let _ = writeln!(
        html,
        "<footer class=\"foot\">Generated deterministically by IRONFORGE v{version} (Zero-LLM TCB, 0 external JS/CDNs, #![forbid(unsafe_code)]).</footer>"
    );
    let _ = writeln!(html, "</div></body></html>");
    html
}

fn write_meta_chip(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<div class=\"meta-chip\"><span class=\"meta-label\">{}</span><code>{}</code></div>",
        escape_html(label),
        escape_html(value),
    );
}

fn write_kpi_card(out: &mut String, title: &str, value: &str, detail: &str, ok: bool) {
    let cls = if ok { "kpi-ok" } else { "kpi-fail" };
    let _ = writeln!(
        out,
        "<div class=\"kpi {cls}\"><div class=\"kpi-title\">{}</div><div class=\"kpi-val\">{}</div><div class=\"kpi-detail\">{}</div></div>",
        escape_html(title),
        escape_html(value),
        escape_html(detail),
    );
}

fn render_sbm_topology_svg(manifest: &SbmManifestV1) -> String {
    let max_entries = manifest.entries.len().min(8);
    let max_barriers = manifest.barriers.len().min(8);
    let max_sinks = manifest.sinks.len().min(8);
    let rows = max_entries.max(max_barriers).max(max_sinks).max(1);
    let height = 76 + rows * 44;

    let mut svg = String::with_capacity(4096);
    let _ = writeln!(
        svg,
        "<svg class=\"graph-svg\" viewBox=\"0 0 920 {height}\" role=\"img\" aria-label=\"SBM/v1 Security Boundary Flow Graph\">"
    );
    let _ = writeln!(
        svg,
        "<text x=\"125\" y=\"24\" text-anchor=\"middle\" class=\"svg-col\">ENTRYPOINTS ({})</text>",
        manifest.entries.len()
    );
    let _ = writeln!(
        svg,
        "<text x=\"460\" y=\"24\" text-anchor=\"middle\" class=\"svg-col\">AUTHZ BARRIERS ({})</text>",
        manifest.barriers.len()
    );
    let _ = writeln!(
        svg,
        "<text x=\"795\" y=\"24\" text-anchor=\"middle\" class=\"svg-col\">SENSITIVE SINKS ({})</text>",
        manifest.sinks.len()
    );

    let mut entry_y = BTreeMap::new();
    let mut barrier_y = BTreeMap::new();
    let mut sink_y = BTreeMap::new();

    for (idx, e) in manifest.entries.iter().take(max_entries).enumerate() {
        let y = 44 + idx * 44;
        entry_y.insert(e.id.as_str(), y + 15);
        let lbl = truncate_label(&e.route, 26);
        let _ = writeln!(
            svg,
            "<rect x=\"18\" y=\"{y}\" width=\"214\" height=\"30\" rx=\"6\" class=\"node-entry\" />"
        );
        let _ = writeln!(
            svg,
            "<text x=\"125\" y=\"{}\" text-anchor=\"middle\" class=\"svg-lbl\">{}</text>",
            y + 19,
            escape_html(&lbl)
        );
    }

    for (idx, b) in manifest.barriers.iter().take(max_barriers).enumerate() {
        let y = 44 + idx * 44;
        barrier_y.insert(b.id.as_str(), y + 15);
        let lbl = truncate_label(&b.id, 26);
        let _ = writeln!(
            svg,
            "<rect x=\"353\" y=\"{y}\" width=\"214\" height=\"30\" rx=\"6\" class=\"node-barrier\" />"
        );
        let _ = writeln!(
            svg,
            "<text x=\"460\" y=\"{}\" text-anchor=\"middle\" class=\"svg-lbl\">{}</text>",
            y + 19,
            escape_html(&lbl)
        );
    }

    for (idx, s) in manifest.sinks.iter().take(max_sinks).enumerate() {
        let y = 44 + idx * 44;
        sink_y.insert(s.id.as_str(), y + 15);
        let lbl = truncate_label(&s.resource, 26);
        let cls = if s.tier.is_tier0() {
            "node-sink-t0"
        } else {
            "node-sink"
        };
        let _ = writeln!(
            svg,
            "<rect x=\"688\" y=\"{y}\" width=\"214\" height=\"30\" rx=\"6\" class=\"{cls}\" />"
        );
        let _ = writeln!(
            svg,
            "<text x=\"795\" y=\"{}\" text-anchor=\"middle\" class=\"svg-lbl\">{}</text>",
            y + 19,
            escape_html(&lbl)
        );
    }

    // Draw guarded paths (emerald)
    for g in &manifest.guarded_flows {
        if let (Some(&ey), Some(&by), Some(&sy)) = (
            entry_y.get(g.entry_id.as_str()),
            barrier_y.get(g.barrier_id.as_str()),
            sink_y.get(g.sink_id.as_str()),
        ) {
            let _ = writeln!(
                svg,
                "<line x1=\"232\" y1=\"{ey}\" x2=\"353\" y2=\"{by}\" class=\"edge-ok\" />"
            );
            let _ = writeln!(
                svg,
                "<line x1=\"567\" y1=\"{by}\" x2=\"688\" y2=\"{sy}\" class=\"edge-ok\" />"
            );
        }
    }

    // Draw unguarded paths (crimson dashed direct bypass!)
    for u in &manifest.unguarded_flows {
        if let (Some(&ey), Some(&sy)) = (
            entry_y.get(u.entry_id.as_str()),
            sink_y.get(u.sink_id.as_str()),
        ) {
            let mid_y = ((ey + sy) / 2).saturating_sub(14);
            let _ = writeln!(
                svg,
                "<path d=\"M 232 {ey} Q 460 {mid_y} 688 {sy}\" class=\"edge-fail\" />"
            );
        }
    }

    if manifest.entries.is_empty() && manifest.sinks.is_empty() {
        let _ = writeln!(
            svg,
            "<text x=\"460\" y=\"64\" text-anchor=\"middle\" class=\"svg-lbl\">No external entrypoints or sensitive sinks discovered in this repository.</text>"
        );
    }

    let _ = writeln!(svg, "</svg>");
    svg
}

fn render_severity_bar_svg(ctx: &HtmlReportContext<'_>) -> String {
    let mut crit = ctx.unsealed_build_mutations.len();
    let mut high = ctx.clone_drift.len() + ctx.manifest.opaque_escapes.len();
    let mut med = 0usize;
    let mut low = 0usize;

    if let Some(g1) = ctx.gate1 {
        crit += g1.summary.critical;
        high += g1.summary.high;
        med += g1.summary.medium;
        low += g1.summary.low + g1.summary.info;
    }
    for sf in ctx.skipped_files {
        if sf.has_bidi_or_tag_bytes {
            crit += 1;
        } else {
            high += 1;
        }
    }
    crit += ctx.barrier_probes.iter().filter(|p| !p.passed).count();
    let sink_tiers: BTreeMap<&str, ironforge_protocol::SinkTier> = ctx
        .manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), s.tier))
        .collect();
    crit += ctx
        .manifest
        .unguarded_flows
        .iter()
        .filter(|u| {
            sink_tiers
                .get(u.sink_id.as_str())
                .is_some_and(|t| t.is_tier0())
        })
        .count();

    if let Some(sarif) = ctx.imported_sarif {
        crit += sarif.critical_count;
        high += sarif.high_count;
        med += sarif.medium_count;
        low += sarif.low_count + sarif.info_count;
    }

    let total = crit + high + med + low;
    let bar_w = 880.0f64;
    let mut svg = String::with_capacity(1024);
    let _ = writeln!(
        svg,
        "<svg class=\"bar-svg\" viewBox=\"0 0 920 66\" role=\"img\" aria-label=\"Severity Breakdown\">"
    );
    if total == 0 {
        let _ = writeln!(
            svg,
            "<rect x=\"20\" y=\"12\" width=\"880\" height=\"22\" rx=\"6\" class=\"bar-ok\" />"
        );
        let _ = writeln!(
            svg,
            "<text x=\"460\" y=\"52\" text-anchor=\"middle\" class=\"svg-lbl\">0 findings across all gates (100% clean)</text>"
        );
    } else {
        let tot_f = total as f64;
        let segments = [
            (crit, "bar-crit"),
            (high, "bar-high"),
            (med, "bar-med"),
            (low, "bar-low"),
        ];
        let mut x = 20.0f64;
        for (count, cls) in segments {
            if count == 0 {
                continue;
            }
            let w = ((count as f64) / tot_f) * bar_w;
            let _ = writeln!(
                svg,
                "<rect x=\"{x:.1}\" y=\"12\" width=\"{w:.1}\" height=\"22\" class=\"{cls}\" />"
            );
            x += w;
        }
        let _ = writeln!(
            svg,
            "<text x=\"20\" y=\"54\" class=\"svg-lbl\">CRITICAL: {crit}   |   HIGH: {high}   |   MEDIUM: {med}   |   LOW/INFO: {low}   |   TOTAL: {total}</text>"
        );
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn truncate_label(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i + 1 >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Writes the rendered HTML report to `path`, refusing symlinks and non-regular files.
pub fn write_html_file(path: &Path, html: &str) -> Result<()> {
    keys::write_regular_file_no_symlink(path, html.as_bytes(), "HTML report")
}

const REPORT_CSS: &str = r#"
:root {
  --bg: #0b1018;
  --surface: #131b27;
  --surface2: #192334;
  --border: #273449;
  --text: #e6edf7;
  --muted: #93a4bc;
  --accent: #ff6b2b;
  --ok: #22c55e;
  --warn: #f59e0b;
  --fail: #ef4444;
  --high: #f97316;
  --info: #38bdf8;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fb;
    --surface: #ffffff;
    --surface2: #eef2f7;
    --border: #d5dde8;
    --text: #111827;
    --muted: #4b5563;
    --accent: #d9480f;
    --ok: #15803d;
    --warn: #b45309;
    --fail: #b91c1c;
    --high: #c2410c;
    --info: #0369a1;
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 48px; }
.hero { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 24px; margin-bottom: 20px; }
.hero-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }
.eyebrow { font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent); font-weight: 700; margin-bottom: 6px; }
h1 { margin: 0; font-size: 26px; }
h2 { margin: 0 0 12px; font-size: 18px; }
h3 { margin: 18px 0 10px; font-size: 15px; color: var(--muted); }
.badge { padding: 8px 16px; border-radius: 999px; font-weight: 800; font-size: 13px; letter-spacing: 0.06em; }
.badge-pass { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid var(--ok); }
.badge-fail { background: rgba(239,68,68,0.16); color: var(--fail); border: 1px solid var(--fail); }
.meta-grid { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
.meta-chip { background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 12px; }
.meta-label { color: var(--muted); margin-right: 6px; font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-all; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--ok); border-radius: 12px; padding: 16px; }
.kpi-fail { border-left-color: var(--fail); }
.kpi-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.kpi-val { font-size: 22px; font-weight: 800; margin: 4px 0; }
.kpi-detail { font-size: 12px; color: var(--muted); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 20px; overflow-x: auto; }
.sub { color: var(--muted); font-size: 13px; margin-top: 0; }
.ok-note { color: var(--ok); font-weight: 600; margin: 4px 0 0; }
.callout { background: var(--surface2); border: 1px solid var(--border); border-left: 4px solid var(--accent); padding: 10px 14px; border-radius: 8px; margin: 12px 0; font-size: 13px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
.pill { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; }
.sev-crit { background: rgba(239,68,68,0.18); color: var(--fail); }
.sev-high { background: rgba(249,115,22,0.18); color: var(--high); }
.sev-med { background: rgba(245,158,11,0.18); color: var(--warn); }
.sev-low { background: rgba(56,189,248,0.18); color: var(--info); }
.sev-info { background: var(--surface2); color: var(--muted); }
.sev-ok { background: rgba(34,197,94,0.18); color: var(--ok); }
.graph-svg, .bar-svg { width: 100%; height: auto; display: block; }
.svg-col { fill: var(--muted); font-size: 11px; font-weight: 700; letter-spacing: 0.06em; }
.svg-lbl { fill: var(--text); font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.node-entry { fill: var(--surface2); stroke: var(--info); stroke-width: 1.5; }
.node-barrier { fill: var(--surface2); stroke: var(--ok); stroke-width: 1.5; }
.node-sink { fill: var(--surface2); stroke: var(--warn); stroke-width: 1.5; }
.node-sink-t0 { fill: var(--surface2); stroke: var(--fail); stroke-width: 1.8; }
.edge-ok { stroke: var(--ok); stroke-width: 1.6; fill: none; opacity: 0.85; }
.edge-fail { stroke: var(--fail); stroke-width: 2.0; stroke-dasharray: 6 4; fill: none; }
.bar-ok { fill: var(--ok); }
.bar-crit { fill: var(--fail); }
.bar-high { fill: var(--high); }
.bar-med { fill: var(--warn); }
.bar-low { fill: var(--info); }
.foot { text-align: center; color: var(--muted); font-size: 12px; margin-top: 24px; }
"#;
