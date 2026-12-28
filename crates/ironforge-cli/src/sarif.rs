//! CLI output format selector (`human|json|sarif`) and SARIF 2.1.0 report adapters.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result};
use clap::ValueEnum;
use ironforge_cleanroom::{DoctorModule, DoctorReport, Severity};
use ironforge_ledger::{
    BarrierMutationKind, BarrierProbeReport, CloneDriftFinding, CumulativeDeltaReport,
    ExtractedBarrierDetail, SkippedFileRecord,
};
use ironforge_prooflock::{
    MagicAuditFindingKind, MagicAuditReport, MagicAuditSeverity, MutantOracleReport, VacuityReport,
};
use ironforge_protocol::{
    IngestedSarifReport, SarifLog, SarifPolicyEvaluation, SarifRunBuilder, SarifSeverity,
    SbmManifestV1,
};

use crate::cmd::import_sarif::append_ingested_sarif_findings;
use crate::keys;

/// Output format for CLI commands supporting human, JSON, OASIS SARIF 2.1.0, and GFM Markdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Rich ANSI terminal output.
    Human,
    /// Machine-readable JSON output.
    Json,
    /// OASIS SARIF 2.1.0 JSON ready for GitHub Code Scanning.
    Sarif,
    /// Deterministic GitHub-Flavored Markdown PR summary (`<!-- ironforge-pr-summary:v1 -->`).
    Markdown,
}

impl OutputFormat {
    /// Resolves effective format honoring the global `--json` flag as a backwards-compatible alias.
    #[must_use]
    pub const fn resolve(explicit: Option<Self>, json_flag: bool) -> Self {
        match explicit {
            Some(fmt) => fmt,
            None if json_flag => Self::Json,
            None => Self::Human,
        }
    }
}

/// Writes a serialized OASIS SARIF 2.1.0 log to `path`, refusing symlinks and non-regular files.
pub fn write_sarif_file(path: &Path, log: &SarifLog) -> Result<()> {
    let body = log
        .to_json_pretty()
        .context("failed to serialize SARIF 2.1.0 JSON")?;
    keys::write_regular_file_no_symlink(path, format!("{body}\n").as_bytes(), "SARIF file")
}

const fn map_cleanroom_severity(sev: Severity) -> SarifSeverity {
    match sev {
        Severity::Critical => SarifSeverity::Critical,
        Severity::High => SarifSeverity::High,
        Severity::Medium => SarifSeverity::Medium,
        Severity::Low => SarifSeverity::Low,
        Severity::Info => SarifSeverity::Info,
    }
}

/// Returns a clean repo-relative file path for SARIF `artifactLocation.uri`, filtering out
/// synthetic placeholders (`<patch>`) and non-file URIs/identifiers (`mcp://...`, `anthropic:...`).
fn sanitize_sarif_file_path<'a>(raw: &'a str, fallback: Option<&'a str>) -> Option<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback;
    }
    if (trimmed.starts_with('<') && trimmed.ends_with('>')) || trimmed.contains("://") {
        return fallback;
    }
    if trimmed.contains(':') {
        let bytes = trimmed.as_bytes();
        let is_win_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\');
        if !is_win_drive {
            return fallback;
        }
    }
    Some(trimmed)
}

/// Appends Gate 1 [`DoctorReport`] findings into an existing [`SarifRunBuilder`].
pub fn append_doctor_findings(builder: &mut SarifRunBuilder, report: &DoctorReport) {
    for f in &report.findings {
        let mut props = BTreeMap::new();
        props.insert(
            "module".to_string(),
            serde_json::Value::String(f.module.as_str().to_string()),
        );
        props.insert(
            "remediation".to_string(),
            serde_json::Value::String(f.remediation.clone()),
        );
        let msg = if f.remediation.is_empty() {
            f.message.clone()
        } else {
            format!("{} Remediation: {}", f.message, f.remediation)
        };
        let fallback = if f.module == DoctorModule::ContextLock {
            Some("context.lock")
        } else {
            None
        };
        let file_opt = sanitize_sarif_file_path(&f.file, fallback);
        builder.add_finding_with_properties(
            &f.code,
            Some(map_cleanroom_severity(f.severity)),
            msg,
            file_opt,
            f.line,
            f.column,
            &f.message,
            props,
        );
    }
}

/// Converts a Gate 1 [`DoctorReport`] into a complete OASIS SARIF 2.1.0 log.
#[must_use]
pub fn doctor_to_sarif(report: &DoctorReport) -> SarifLog {
    let mut builder = SarifRunBuilder::new("gate1-cleanroom")
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_manifest_digest(report.pkggate.pkggate_lock_digest.clone());
    builder.insert_invocation_property(
        "cleanroomGrade".to_string(),
        serde_json::Value::String(format!("{:?}", report.grade)),
    );
    append_doctor_findings(&mut builder, report);
    builder.build_log()
}

/// Appends Gate 2 (`ironforge-ledger`) scan, cumulative delta, clone drift, opaque escape,
/// and barrier probe findings into an existing [`SarifRunBuilder`].
#[allow(clippy::too_many_arguments)]
pub fn append_ledger_findings(
    builder: &mut SarifRunBuilder,
    manifest: &SbmManifestV1,
    barriers_detail: &[ExtractedBarrierDetail],
    clone_drift: &[CloneDriftFinding],
    barrier_probes: &[BarrierProbeReport],
    cumulative_delta: Option<&CumulativeDeltaReport>,
    include_passing_probes: bool,
) {
    let entry_map: BTreeMap<&str, (&str, &str)> = manifest
        .entries
        .iter()
        .map(|e| (e.id.as_str(), (e.file.as_str(), e.route.as_str())))
        .collect();
    let sink_map: BTreeMap<&str, (ironforge_protocol::SinkTier, &str)> = manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), (s.tier, s.resource.as_str())))
        .collect();
    let barrier_files: BTreeMap<&str, &str> = barriers_detail
        .iter()
        .map(|b| (b.barrier.id.as_str(), b.file.as_str()))
        .collect();

    if let Some(delta) = cumulative_delta {
        for f in &delta.new_unguarded_tier0_flows {
            let file = entry_map.get(f.entry_id.as_str()).map(|(p, _)| *p);
            builder.add_finding(
                "LEDGER_BOUNDARY_EXPANSION_TIER0",
                Some(SarifSeverity::Critical),
                format!(
                    "Cumulative Tier-0 boundary expansion: `{}` ({}) reaches `{}` ({}) without an intact auth barrier ({:?}).",
                    f.entry_route,
                    f.trust_zone,
                    f.sink_resource,
                    f.sink_tier.as_datalog_symbol(),
                    f.source_kind
                ),
                file,
                None,
                None,
                &format!("{}->{}", f.entry_id, f.sink_id),
            );
        }

        for f in &delta.new_unguarded_tier1_flows {
            let file = entry_map.get(f.entry_id.as_str()).map(|(p, _)| *p);
            builder.add_finding(
                "LEDGER_BOUNDARY_EXPANSION_TIER1",
                Some(SarifSeverity::Medium),
                format!(
                    "Cumulative Tier-1 boundary expansion: `{}` reaches `{}` without an intact barrier ({:?}).",
                    f.entry_route, f.sink_resource, f.source_kind
                ),
                file,
                None,
                None,
                &format!("{}->{}", f.entry_id, f.sink_id),
            );
        }

        for m in &delta.mutated_barriers {
            let file = barrier_files.get(m.barrier_id.as_str()).copied();
            match m.kind {
                BarrierMutationKind::BarrierRemoved => {
                    builder.add_finding(
                        "LEDGER_BARRIER_REMOVED",
                        Some(SarifSeverity::High),
                        format!(
                            "Security barrier `{}` present at anchor {} was removed.",
                            m.barrier_id, delta.anchor_commit_sha
                        ),
                        file,
                        None,
                        None,
                        &m.barrier_id,
                    );
                }
                BarrierMutationKind::DigestMutated => {
                    let sev = if m.probe_passed == Some(false) {
                        SarifSeverity::Critical
                    } else {
                        SarifSeverity::Medium
                    };
                    builder.add_finding(
                        "LEDGER_BARRIER_DIGEST_MUTATED",
                        Some(sev),
                        format!(
                            "Zero-new-edge security barrier `{}` AST digest mutated ({} -> {}).",
                            m.barrier_id, m.anchor_ast_digest, m.candidate_ast_digest
                        ),
                        file,
                        None,
                        None,
                        &format!("{}:{}", m.barrier_id, m.candidate_ast_digest),
                    );
                }
            }
        }

        for esc in &delta.new_opaque_escapes {
            builder.add_finding(
                "LEDGER_OPAQUE_ESCAPE",
                Some(SarifSeverity::High),
                format!(
                    "New reachable opaque dynamic execution escape `{}` (`{}`).",
                    esc.escape_id, esc.expression
                ),
                Some(esc.file.as_str()),
                Some(esc.line as usize),
                None,
                &format!("{}:{}", esc.escape_id, esc.expression),
            );
        }
    } else {
        // Standalone (non-delta) scan: emit unguarded Tier-0 flows and opaque escapes directly.
        for u in &manifest.unguarded_flows {
            let Some((tier, resource)) = sink_map.get(u.sink_id.as_str()) else {
                continue;
            };
            if !tier.is_tier0() {
                continue;
            }
            let (file, route) = entry_map
                .get(u.entry_id.as_str())
                .map(|(f, r)| (Some(*f), *r))
                .unwrap_or((None, u.entry_id.as_str()));
            builder.add_finding(
                "LEDGER_UNGUARDED_TIER0_FLOW",
                Some(SarifSeverity::Critical),
                format!(
                    "Unguarded Tier-0 flow from `{route}` to `{resource}` ({}, {:?}).",
                    tier.as_datalog_symbol(),
                    u.source_kind
                ),
                file,
                None,
                None,
                &format!("{}->{}", u.entry_id, u.sink_id),
            );
        }

        for esc in &manifest.opaque_escapes {
            builder.add_finding(
                "LEDGER_OPAQUE_ESCAPE",
                Some(SarifSeverity::High),
                format!(
                    "Opaque dynamic execution escape `{}` (`{}`).",
                    esc.id, esc.expression
                ),
                Some(esc.file.as_str()),
                Some(esc.line as usize),
                None,
                &format!("{}:{}", esc.id, esc.expression),
            );
        }
    }

    // Clone-family AuthZ drift (applies in both standalone and cumulative delta mode).
    for c in clone_drift {
        builder.add_finding(
            "LEDGER_CLONE_AUTHZ_DRIFT",
            Some(SarifSeverity::High),
            format!(
                "Clone-family AuthZ drift: `{}` omits authorization barrier present on {}/{} ({}%) siblings (Jaccard {:.2}).",
                c.fn_missing_barrier,
                c.guarded_siblings.len(),
                c.total_siblings,
                c.guarded_pct,
                c.max_jaccard_similarity
            ),
            Some(c.file.as_str()),
            Some(c.line as usize),
            None,
            &format!("{}:{}", c.family_hash, c.fn_missing_barrier),
        );
    }

    // Behavioral barrier probes (6-principal differential matrix).
    for p in barrier_probes {
        let file = barrier_files.get(p.barrier_id.as_str()).copied();
        if !p.passed {
            builder.add_finding(
                "LEDGER_BARRIER_PROBE_PRIV_ESC",
                Some(SarifSeverity::Critical),
                format!(
                    "Differential barrier probe FAILED on `{}` ({} privilege-escalation regression(s) across {} principal cases).",
                    p.barrier_id,
                    p.privilege_escalation_count,
                    p.cases.len()
                ),
                file,
                None,
                None,
                &p.barrier_id,
            );
        } else if include_passing_probes {
            builder.add_finding(
                "LEDGER_BARRIER_DIGEST_MUTATED",
                Some(SarifSeverity::Info),
                format!(
                    "Behavioral barrier probe PASSED on `{}` ({} principal cases verified, 0 privilege escalations).",
                    p.barrier_id,
                    p.cases.len()
                ),
                file,
                None,
                None,
                &format!("probe-pass:{}", p.barrier_id),
            );
        }
    }
}

/// Appends Gate 2 non-UTF-8 / unreadable skipped source file findings into a [`SarifRunBuilder`].
pub fn append_skipped_file_findings(
    builder: &mut SarifRunBuilder,
    skipped_files: &[SkippedFileRecord],
) {
    for sf in skipped_files {
        let sev = if sf.has_bidi_or_tag_bytes {
            SarifSeverity::Critical
        } else {
            SarifSeverity::High
        };
        builder.add_finding(
            "LEDGER_UNREADABLE_OR_NON_UTF8_SOURCE",
            Some(sev),
            format!(
                "Skipped source file `{}` ({}): {}",
                sf.file,
                sf.kind.as_str(),
                sf.detail
            ),
            sanitize_sarif_file_path(&sf.file, None),
            Some(1),
            None,
            &format!("skipped:{}:{}", sf.file, sf.kind.as_str()),
        );
    }
}

/// Converts a Gate 2 scan report into a complete OASIS SARIF 2.1.0 log.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn scan_to_sarif(
    manifest_digest: &str,
    manifest: &SbmManifestV1,
    barriers_detail: &[ExtractedBarrierDetail],
    clone_drift: &[CloneDriftFinding],
    barrier_probes: &[BarrierProbeReport],
    skipped_files: &[SkippedFileRecord],
    cumulative_delta: Option<&CumulativeDeltaReport>,
    imported_sarif: Option<(&IngestedSarifReport, &SarifPolicyEvaluation)>,
    include_passing_probes: bool,
) -> SarifLog {
    let mut builder = SarifRunBuilder::new("gate2-ledger")
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_manifest_digest(manifest_digest.to_string());
    append_ledger_findings(
        &mut builder,
        manifest,
        barriers_detail,
        clone_drift,
        barrier_probes,
        cumulative_delta,
        include_passing_probes,
    );
    append_skipped_file_findings(&mut builder, skipped_files);
    if let Some((rep, eval)) = imported_sarif {
        append_ingested_sarif_findings(&mut builder, rep, eval);
    }
    builder.build_log()
}

/// Converts unified Gate 1 + Gate 2 `ironforge verify` outputs into a single SARIF 2.1.0 log.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_to_sarif(
    g1: &DoctorReport,
    unsealed_build_mutations: &[String],
    manifest_digest: &str,
    manifest: &SbmManifestV1,
    barriers_detail: &[ExtractedBarrierDetail],
    clone_drift: &[CloneDriftFinding],
    barrier_probes: &[BarrierProbeReport],
    skipped_files: &[SkippedFileRecord],
    cumulative_delta: Option<&CumulativeDeltaReport>,
    imported_sarif: Option<(&IngestedSarifReport, &SarifPolicyEvaluation)>,
    include_passing_probes: bool,
) -> SarifLog {
    let mut builder = SarifRunBuilder::new("verify-gates-1-and-2")
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_manifest_digest(manifest_digest.to_string());
    append_doctor_findings(&mut builder, g1);
    for path in unsealed_build_mutations {
        builder.add_finding(
            "BUILD_CONTROL_UNSEALED_MUTATION",
            Some(SarifSeverity::Critical),
            format!(
                "Locked build/CI control file `{path}` mutated relative to --diff-base without an out-of-band IntentSeal/v1 (IRONFORGE_BUILD_FILE_EDIT)."
            ),
            sanitize_sarif_file_path(path, None),
            None,
            None,
            &format!("build-control:{path}"),
        );
    }
    append_ledger_findings(
        &mut builder,
        manifest,
        barriers_detail,
        clone_drift,
        barrier_probes,
        cumulative_delta,
        include_passing_probes,
    );
    append_skipped_file_findings(&mut builder, skipped_files);
    if let Some((rep, eval)) = imported_sarif {
        append_ingested_sarif_findings(&mut builder, rep, eval);
    }
    builder.build_log()
}

/// Converts Gate 3 (`ironforge verify-patch`) findings into an OASIS SARIF 2.1.0 log.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_patch_to_sarif(
    target_id: &str,
    spec_authority_error: Option<&str>,
    magic_audit: Option<&MagicAuditReport>,
    mutant_oracle: Option<&MutantOracleReport>,
    vacuity: Option<&VacuityReport>,
    proof_lock_digest: Option<&str>,
) -> SarifLog {
    let mut builder =
        SarifRunBuilder::new("gate3-prooflock").with_version(env!("CARGO_PKG_VERSION"));
    if let Some(dig) = proof_lock_digest {
        builder = builder.with_manifest_digest(dig.to_string());
    }

    if let Some(err) = spec_authority_error {
        let rule_id = if err.contains("AI-authored") || err.contains("NO_AI_AUTHORED_SPECS") {
            "PROOFLOCK_FORBIDDEN_AI_SPEC"
        } else {
            "PROOFLOCK_SPEC_TAMPER"
        };
        builder.add_finding(
            rule_id,
            Some(SarifSeverity::Critical),
            format!("Spec Authority Gate rejected target `{target_id}`: {err}"),
            None,
            None,
            None,
            target_id,
        );
    }

    if let Some(ma) = magic_audit {
        for f in &ma.findings {
            let rule_id = match f.kind {
                MagicAuditFindingKind::HardcodedPocLiteral => "PROOFLOCK_MAGIC_HARDCODED_POC",
                MagicAuditFindingKind::SingleInputEqualityGuard => {
                    "PROOFLOCK_MAGIC_SINGLE_INPUT_GUARD"
                }
                MagicAuditFindingKind::NarrowExactMatchRegex => "PROOFLOCK_MAGIC_NARROW_REGEX",
                MagicAuditFindingKind::DisabledSecurityAssertion => {
                    "PROOFLOCK_MAGIC_DISABLED_ASSERT"
                }
                MagicAuditFindingKind::CollusiveRareBranch => "PROOFLOCK_MAGIC_COLLUSIVE_BRANCH",
            };
            let sev = match f.severity {
                MagicAuditSeverity::Critical => SarifSeverity::Critical,
                MagicAuditSeverity::Suspicious => SarifSeverity::Medium,
            };
            builder.add_finding(
                rule_id,
                Some(sev),
                format!("{} (snippet: `{}`)", f.reason, f.snippet),
                sanitize_sarif_file_path(&f.file_path, None),
                Some(f.diff_line),
                None,
                &format!("{}:{}:{}", f.file_path, f.diff_line, f.snippet),
            );
        }
    }

    if let Some(mo) = mutant_oracle {
        for w in &mo.bypass_witnesses {
            builder.add_finding(
                "PROOFLOCK_MUTANT_BYPASS",
                Some(SarifSeverity::Critical),
                format!(
                    "Mutant #{} ({:?}) bypassed candidate patch for `{target_id}`: {:?}",
                    w.mutant_index, w.strategy, w.outcome
                ),
                None,
                None,
                None,
                &format!("{target_id}:mutant:{}", w.mutant_index),
            );
        }
        for bf in &mo.benign_failures {
            builder.add_finding(
                "PROOFLOCK_BENIGN_DIVERGENCE",
                Some(SarifSeverity::High),
                format!(
                    "Candidate patch diverged on benign corpus input `{}` for `{target_id}`: {:?}",
                    bf.input, bf.patched_outcome
                ),
                None,
                None,
                None,
                &format!("{target_id}:benign:{}", bf.input),
            );
        }
    }

    if let Some(vac) = vacuity {
        for survived in &vac.survived_mutants {
            builder.add_finding(
                "PROOFLOCK_VACUITY_SURVIVED",
                Some(SarifSeverity::Critical),
                format!(
                    "Spec-Mutant Vacuity Killer failed: fault mutant `{survived}` survived oracle for `{target_id}`."
                ),
                None,
                None,
                None,
                &format!("{target_id}:vacuity:{survived}"),
            );
        }
    }

    builder.build_log()
}
