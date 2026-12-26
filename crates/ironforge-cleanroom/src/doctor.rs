//! Aggregated Cleanroom Diagnostics (`ironforge doctor`) for IRONFORGE Gate 1.
//!
//! Provides a single [`run_doctor`] entry point executing all four Gate 1 checks:
//! 1. TR39 Unicode & confusable/steganography scan (`tr39`)
//! 2. `context.lock` Merkle pin & MCP rug-pull drift verification (`context_lock`)
//! 3. Two-Plane CI Quarantine audit (`quarantine`)
//! 4. Per-Version `PkgGate` anti-slopsquatting & lifecycle-hook inspection (`pkggate`)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ironforge_protocol::ContextLockV1;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::context_lock::{
    discover_repo_mcp_pins_with_index, load_context_lock, verify_context_lock_with_index,
    ContextDriftKind, ContextDriftReport, CONTEXT_LOCK_FILENAME,
};
use crate::error::{ensure_repo_dir, resolve_contained_in_repo_optional, CleanroomError, Severity};
use crate::pkggate::{audit_repo_packages_with_index, PkgGateOptions, PkgGateReport};
use crate::quarantine::{audit_repo_ci_with_index, QuarantineReport};
use crate::repo_index::CleanroomRepoIndex;
use crate::tr39::{scan_repo_rules_with_index, Tr39RepoReport};

/// Canonical schema identifier for serialized `ironforge doctor` reports.
pub const DOCTOR_REPORT_SCHEMA_V1: &str = "ironforge.doctor.report/v1";

/// Cleanroom subsystem that emitted a [`DoctorFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DoctorModule {
    /// TR39 Unicode sanitizer & confusable/stego detector.
    Tr39,
    /// `context.lock` Merkle pinner & MCP drift verifier.
    ContextLock,
    /// Two-Plane CI Quarantine auditor.
    Quarantine,
    /// Per-Version `PkgGate` dependency & lifecycle-hook inspector.
    PkgGate,
}

impl DoctorModule {
    /// Returns a concise uppercase subsystem label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tr39 => "TR39",
            Self::ContextLock => "CONTEXT_LOCK",
            Self::Quarantine => "QUARANTINE",
            Self::PkgGate => "PKGGATE",
        }
    }
}

/// Overall pass/warn/fail exit grade computed for `ironforge doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DoctorGrade {
    /// Zero findings above `Info`.
    Pass,
    /// Zero `Critical`/`High` findings, but one or more `Medium`/`Low` warnings exist.
    Warn,
    /// One or more blocking (`Critical`/`High`, or `Medium` in strict mode) findings exist.
    Fail,
}

/// Aggregated finding counts broken down by [`Severity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeveritySummary {
    /// Number of `CRITICAL` findings.
    pub critical: usize,
    /// Number of `HIGH` findings.
    pub high: usize,
    /// Number of `MEDIUM` findings.
    pub medium: usize,
    /// Number of `LOW` findings.
    pub low: usize,
    /// Number of `INFO` findings.
    pub info: usize,
    /// Total findings across all severities.
    pub total: usize,
}

impl SeveritySummary {
    fn record(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
        self.total += 1;
    }
}

/// Unified finding record suitable for terminal rendering, JSON export, or SARIF conversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorFinding {
    /// Subsystem that produced this finding.
    pub module: DoctorModule,
    /// Stable uppercase finding code (e.g., `"TR39_TAG_CHARS"`, `"CI_CLINEJECTION_AI_AGENT"`).
    pub code: String,
    /// Finding severity.
    pub severity: Severity,
    /// Repository-relative file path or resource URI.
    pub file: String,
    /// Optional 1-indexed line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Optional 1-indexed column number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Human-readable description of the finding.
    pub message: String,
    /// Concrete remediation step.
    pub remediation: String,
}

/// Configuration options for [`run_doctor`].
#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    /// Optional explicit path to `context.lock` (defaults to `<repo_path>/context.lock`).
    pub context_lock_path: Option<PathBuf>,
    /// Optional live MCP `tools/list` JSON snapshots keyed by MCP URI for drift checking.
    pub live_mcp_tools: BTreeMap<String, JsonValue>,
    /// Optional observed coding model IDs to check against `context.lock` allowlists.
    pub observed_model_ids: Vec<String>,
    /// Extra agent prompt/rules paths to include in TR39 scanning.
    pub extra_rules_paths: Vec<PathBuf>,
    /// Policy and metadata options forwarded to `PkgGate`.
    pub pkggate: PkgGateOptions,
    /// When `true`, `Medium` findings also fail the overall exit grade.
    pub strict: bool,
    /// When `true`, emit a `Medium` finding if `context.lock` does not yet exist in the repo.
    pub require_context_lock: bool,
}

impl DoctorOptions {
    /// Appends extra repository-relative agent rules/prompt paths to scan during TR39 auditing.
    #[must_use]
    pub fn with_extra_rules_paths(
        mut self,
        extra_paths: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        self.extra_rules_paths.extend(extra_paths);
        self
    }
}

/// Rich structured diagnostic report produced by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Schema identifier ([`DOCTOR_REPORT_SCHEMA_V1`]).
    pub schema: String,
    /// Path of the audited repository.
    pub repo_path: String,
    /// `true` iff `grade != DoctorGrade::Fail`.
    pub passed: bool,
    /// Pass / Warn / Fail summary grade.
    pub grade: DoctorGrade,
    /// Recommended CLI process exit code (`0` on `Pass`/`Warn`, `1` on `Fail`).
    pub exit_code: i32,
    /// Severity breakdown across all aggregated findings.
    pub summary: SeveritySummary,
    /// Unified, deterministically sorted findings list.
    pub findings: Vec<DoctorFinding>,
    /// Full TR39 Unicode sub-report.
    pub tr39: Tr39RepoReport,
    /// Whether a `context.lock` file was discovered and verified.
    pub context_lock_present: bool,
    /// Full `context.lock` drift sub-report when `context.lock` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_drift: Option<ContextDriftReport>,
    /// Full Two-Plane CI Quarantine sub-report.
    pub quarantine: QuarantineReport,
    /// Full Per-Version `PkgGate` sub-report.
    pub pkggate: PkgGateReport,
}

fn drift_code(kind: ContextDriftKind) -> &'static str {
    match kind {
        ContextDriftKind::RulesFileDrift => "CONTEXT_LOCK_RULES_DRIFT",
        ContextDriftKind::McpToolRugPull => "CONTEXT_LOCK_MCP_RUG_PULL",
        ContextDriftKind::McpServerInventoryDrift => "CONTEXT_LOCK_MCP_UNPINNED",
        ContextDriftKind::BuildControlTreeDrift => "CONTEXT_LOCK_BUILD_TREE_DRIFT",
        ContextDriftKind::UnapprovedCodingModel => "CONTEXT_LOCK_UNAPPROVED_MODEL",
        ContextDriftKind::RepoRootDigestMismatch => "CONTEXT_LOCK_ROOT_MISMATCH",
    }
}

fn resolve_and_load_lock(
    repo_path: &Path,
    options: &DoctorOptions,
) -> Result<Option<ContextLockV1>, CleanroomError> {
    let resolved_lock_path: Option<PathBuf> = if let Some(ref explicit) = options.context_lock_path
    {
        if explicit.exists() || std::fs::symlink_metadata(explicit).is_ok() {
            Some(explicit.clone())
        } else {
            None
        }
    } else {
        resolve_contained_in_repo_optional(repo_path, Path::new(CONTEXT_LOCK_FILENAME))?
            .map(|(canon, _)| canon)
    };

    match resolved_lock_path {
        Some(ref lock_path) => Ok(Some(load_context_lock(lock_path)?)),
        None => Ok(None),
    }
}

fn run_doctor_with_loaded_lock(
    repo_path: &Path,
    options: &DoctorOptions,
    index: &CleanroomRepoIndex,
    pinned_lock: Option<ContextLockV1>,
) -> Result<DoctorReport, CleanroomError> {
    let pkggate_opts = if let Some(ref pinned) = pinned_lock {
        let mut merged = options.pkggate.clone();
        if merged.policy == ironforge_protocol::PkgGatePolicy::default() {
            merged.policy = pinned.pkggate_policy.clone();
        }
        merged
    } else {
        options.pkggate.clone()
    };

    // Execute (TR39 -> ContextLock/MCP) in parallel with (Quarantine, PkgGate) over the single
    // pre-walked repository index. All downstream outputs are deterministically sorted.
    let (tr39_and_lock_res, (quarantine_res, pkggate_res)) = rayon::join(
        || -> Result<_, CleanroomError> {
            let tr39 = scan_repo_rules_with_index(index)?;
            let lock_state = if let Some(ref pinned) = pinned_lock {
                let drift = verify_context_lock_with_index(
                    repo_path,
                    pinned,
                    &options.live_mcp_tools,
                    &options.observed_model_ids,
                    index,
                    Some(&tr39),
                )?;
                (true, Some(drift), Vec::new())
            } else {
                let discovered_mcps = discover_repo_mcp_pins_with_index(index)?;
                (false, None, discovered_mcps)
            };
            Ok((tr39, lock_state))
        },
        || {
            rayon::join(
                || audit_repo_ci_with_index(index),
                || audit_repo_packages_with_index(repo_path, &pkggate_opts, index),
            )
        },
    );

    let (tr39, (context_lock_present, context_drift, discovered_mcps)) = tr39_and_lock_res?;
    let quarantine = quarantine_res?;
    let pkggate = pkggate_res?;

    let mut findings = Vec::new();

    // 1. TR39 Unicode & rules findings.
    for f in &tr39.findings {
        findings.push(DoctorFinding {
            module: DoctorModule::Tr39,
            code: format!("TR39_{}", f.category.policy_class_name()),
            severity: f.severity,
            file: f.file.clone(),
            line: Some(f.line),
            column: Some(f.column),
            message: f.detail.clone(),
            remediation: format!(
                "Remove {} ({}) and re-pin sanitized rules with `ironforge lock`",
                f.codepoint,
                f.category.policy_class_name()
            ),
        });
    }

    // 2. `context.lock` drift or unpinned MCP / missing-lock findings.
    if let Some(ref drift) = context_drift {
        for d in &drift.drifts {
            findings.push(DoctorFinding {
                module: DoctorModule::ContextLock,
                code: drift_code(d.kind).to_string(),
                severity: d.severity,
                file: d.subject.clone(),
                line: None,
                column: None,
                message: d.message.clone(),
                remediation: d.remediation.clone(),
            });
        }
    } else {
        for pin in discovered_mcps {
            findings.push(DoctorFinding {
                module: DoctorModule::ContextLock,
                code: "CONTEXT_LOCK_MCP_UNPINNED".to_string(),
                severity: Severity::High,
                file: ".mcp.json".to_string(),
                line: None,
                column: None,
                message: format!(
                    "Unpinned MCP server `{}` (tools/list root {}) lacks a context.lock pin",
                    pin.name, pin.tools_list_merkle_root
                ),
                remediation:
                    "Pin approved MCP server manifests with `ironforge lock` to block silent tool rug pulls"
                        .to_string(),
            });
        }
        if options.require_context_lock {
            findings.push(DoctorFinding {
                module: DoctorModule::ContextLock,
                code: "CONTEXT_LOCK_MISSING".to_string(),
                severity: Severity::Medium,
                file: CONTEXT_LOCK_FILENAME.to_string(),
                line: None,
                column: None,
                message: "Repository does not yet have a committed `context.lock` cleanroom pin"
                    .to_string(),
                remediation:
                    "Run `ironforge lock` to pin rules files, MCP tools/list roots, and build/CI control files"
                        .to_string(),
            });
        }
    }

    // 3. Two-Plane CI Quarantine findings.
    for q in &quarantine.findings {
        findings.push(DoctorFinding {
            module: DoctorModule::Quarantine,
            code: q.rule_id.code().to_string(),
            severity: q.severity,
            file: q.file.clone(),
            line: Some(q.line),
            column: None,
            message: q.message.clone(),
            remediation: q.remediation.clone(),
        });
    }

    // 4. Per-Version `PkgGate` findings.
    for p in &pkggate.findings {
        findings.push(DoctorFinding {
            module: DoctorModule::PkgGate,
            code: p.kind.code().to_string(),
            severity: p.severity,
            file: p.file.clone(),
            line: Some(p.line),
            column: None,
            message: p.message.clone(),
            remediation: p.remediation.clone(),
        });
    }

    // Deterministic sorting: highest severity first, then file, line, module, code, message.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut summary = SeveritySummary::default();
    for f in &findings {
        summary.record(f.severity);
    }

    let has_blocking =
        summary.critical > 0 || summary.high > 0 || (options.strict && summary.medium > 0);
    let grade = if has_blocking {
        DoctorGrade::Fail
    } else if summary.medium > 0 || summary.low > 0 {
        DoctorGrade::Warn
    } else {
        DoctorGrade::Pass
    };
    let passed = grade != DoctorGrade::Fail;
    let exit_code = i32::from(!passed);

    Ok(DoctorReport {
        schema: DOCTOR_REPORT_SCHEMA_V1.to_string(),
        repo_path: repo_path.display().to_string(),
        passed,
        grade,
        exit_code,
        summary,
        findings,
        tr39,
        context_lock_present,
        context_drift,
        quarantine,
        pkggate,
    })
}

/// Runs the complete IRONFORGE Gate 1 Cleanroom diagnostic suite (`ironforge doctor`) over a
/// pre-walked [`CleanroomRepoIndex`].
pub fn run_doctor_with_index(
    repo_path: &Path,
    options: &DoctorOptions,
    index: &CleanroomRepoIndex,
) -> Result<DoctorReport, CleanroomError> {
    ensure_repo_dir(repo_path)?;
    let pinned_lock = resolve_and_load_lock(repo_path, options)?;
    run_doctor_with_loaded_lock(repo_path, options, index, pinned_lock)
}

/// Runs the complete IRONFORGE Gate 1 Cleanroom diagnostic suite (`ironforge doctor`) over
/// `repo_path`, walking the repository once and executing TR39 Unicode, `context.lock`,
/// Two-Plane CI Quarantine, and `PkgGate` in parallel.
pub fn run_doctor(
    repo_path: &Path,
    options: &DoctorOptions,
) -> Result<DoctorReport, CleanroomError> {
    ensure_repo_dir(repo_path)?;
    let pinned_lock = resolve_and_load_lock(repo_path, options)?;
    let build_globs: &[String] = pinned_lock
        .as_ref()
        .map(|l| l.build_control_files.globs.as_slice())
        .unwrap_or(&[]);
    let index = CleanroomRepoIndex::walk(repo_path, build_globs, &options.extra_rules_paths)?;
    run_doctor_with_loaded_lock(repo_path, options, &index, pinned_lock)
}
