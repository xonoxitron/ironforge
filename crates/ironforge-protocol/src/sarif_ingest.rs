//! Bi-directional OASIS SARIF 2.1.0 ingestor for `IRONFORGE`.
//!
//! Ingests real SARIF 2.1.0 logs emitted by `SHEARWALL`, `METAMORPH`, `BORESIGHT`, Semgrep,
//! CodeQL, and `IRONFORGE` itself directly into `IRONFORGE`'s deterministic verification and
//! `SBM/v1` Datalog pipeline (zero external dependencies beyond `serde_json` and `blake3`).
//!
//! Preserves:
//! - `security-severity` CVSS / numeric scores (and CVSS v4.0 scores from `METAMORPH`)
//! - CVE identifiers extracted deterministically from rule IDs, descriptions, messages, and tags
//! - CISA KEV flags (`kev`, `cisa_kev`, `in_kev`, `kevPriority`, `"cisa-kev"` tags) and EPSS
//! - `partialFingerprints` (including `primaryLocationLineHash` and `shearwallControlFingerprint/v1`)
//! - `SHEARWALL` posture metadata (`kbCorpusBlake3`, `snapshotBlake3`, `postureGrade`, `overallScoreBps`)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::blake3_digest;
use crate::error::ProtocolError;
use crate::sarif::{normalize_sarif_uri, SarifLevel, SARIF_VERSION_2_1_0};
use crate::sbm::{FlowSourceKind, SbmEntry, SbmManifestV1, SbmSink, SbmUnguardedFlow, SinkTier};

/// Canonical schema string for serialized SARIF ingestion reports.
pub const SARIF_INGEST_SCHEMA_V1: &str = "ironforge.sarif.ingest/v1";

/// Maximum permitted SARIF JSON payload size accepted by [`ingest_sarif_json`] (`32 MiB`).
pub const MAX_SARIF_INGEST_BYTES: usize = 32 * 1024 * 1024;

/// Maximum permitted results ingested across a single SARIF document (`50_000`).
pub const MAX_SARIF_INGEST_RESULTS: usize = 50_000;

/// Normalized severity derived from SARIF `security-severity`, CVSS score, and `level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IngestedSarifSeverity {
    /// Informational note (`security-severity < 1.0` or non-failing informational result).
    Info,
    /// Low severity (`0.1..4.0` or `level == "note"`).
    Low,
    /// Medium severity (`4.0..7.0` or `level == "warning"`).
    Medium,
    /// High severity (`7.0..9.0` or `level == "error"` without `>= 9.0` score).
    High,
    /// Critical severity (`security-severity >= 9.0`, CISA KEV, or explicit critical severity).
    Critical,
}

impl IngestedSarifSeverity {
    /// Returns an uppercase label for CLI and report output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }
}

/// Optional `SHEARWALL` invocation posture metadata captured from SARIF `runs[*].invocations[*]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShearwallPostureMeta {
    /// BLAKE3 digest of the `SHEARWALL` knowledge-base corpus (`kbCorpusBlake3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_corpus_blake3: Option<String>,
    /// BLAKE3 digest of the evaluated `SHEARWALL` snapshot (`snapshotBlake3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_blake3: Option<String>,
    /// Letter posture grade (e.g., `"A+"`, `"B"`, `"F"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture_grade: Option<String>,
    /// Weighted overall posture score in basis points (`0..=10000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_score_bps: Option<u32>,
}

/// Normalized finding extracted from an external OASIS SARIF 2.1.0 run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestedSarifFinding {
    /// Upstream producer tool driver name (e.g., `"SHEARWALL"`, `"METAMORPH"`, `"CodeQL"`, `"Semgrep"`).
    pub source_tool: String,
    /// Upstream producer semantic version if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tool_version: Option<String>,
    /// Stable SARIF `ruleId`.
    pub rule_id: String,
    /// Optional human-readable rule short description or name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// Raw SARIF level (`error`, `warning`, `note`).
    pub level: SarifLevel,
    /// Raw SARIF result `kind` (`"fail"`, `"review"`, `"open"`, `"informational"`, `"pass"`, etc.).
    pub kind: String,
    /// Normalized severity.
    pub severity: IngestedSarifSeverity,
    /// Parsed numeric `security-severity` / CVSS score when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_severity_score: Option<f64>,
    /// Finding message text.
    pub message: String,
    /// Normalized POSIX repo-relative artifact URI if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-indexed start line number if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-indexed start column if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Logical location names (`fullyQualifiedName` or `name`) if declared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logical_locations: Vec<String>,
    /// Sorted unique CVE identifiers extracted from rule metadata, message, tags, and properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// `true` if flagged as CISA KEV (`kevPriority`, `kev`, `cisa-kev`, `in_kev`).
    pub cisa_kev: bool,
    /// Optional EPSS probability (`0.0..=1.0`) when enriched by `BORESIGHT` or upstream scanners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    /// Preserved SARIF `partialFingerprints` map (e.g., `primaryLocationLineHash`, `shearwallControlFingerprint/v1`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
    /// Sorted unique rule/result tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Deterministic `"blake3:<64-hex>"` finding identifier.
    pub finding_digest: String,
}

impl IngestedSarifFinding {
    /// Returns `true` when this finding is a SARIF `kind == "review"` entry
    /// (for example, `SHEARWALL` `ManualVerify` missing-fact controls).
    #[must_use]
    pub fn is_review(&self) -> bool {
        self.kind.eq_ignore_ascii_case("review")
    }
}

/// Complete structured report produced by [`ingest_sarif_json`] or [`merge_ingested_sarif_reports`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestedSarifReport {
    /// Canonical schema identifier ([`SARIF_INGEST_SCHEMA_V1`]).
    pub schema: String,
    /// Validated SARIF version (`"2.1.0"`).
    pub sarif_version: String,
    /// Sorted unique producer tool names encountered across ingested runs.
    pub source_tools: Vec<String>,
    /// BLAKE3 digest of the raw ingested SARIF input(s).
    pub input_blake3: String,
    /// Optional `SHEARWALL` posture metadata extracted from invocation properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shearwall_posture: Option<ShearwallPostureMeta>,
    /// Total actionable findings ingested (excluding `kind == "pass"` / `"notApplicable"`).
    pub total_findings: usize,
    /// Count of `CRITICAL` findings.
    pub critical_count: usize,
    /// Count of `HIGH` findings.
    pub high_count: usize,
    /// Count of `MEDIUM` findings.
    pub medium_count: usize,
    /// Count of `LOW` findings.
    pub low_count: usize,
    /// Count of `INFO` findings.
    pub info_count: usize,
    /// Count of findings flagged as CISA KEV.
    pub kev_count: usize,
    /// Count of advisory SARIF `kind == "review"` (`ManualVerify`) findings.
    #[serde(default)]
    pub review_count: usize,
    /// Sorted unique CVEs across all ingested findings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_cves: Vec<String>,
    /// Deterministically sorted list of ingested findings.
    pub findings: Vec<IngestedSarifFinding>,
}

/// Build-gate fail-closed policy applied to an [`IngestedSarifReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifIngestPolicy {
    /// Block build if any `CRITICAL` finding is present (default: `true`).
    pub block_critical: bool,
    /// Block build if any `HIGH` finding is present (default: `false`).
    pub block_high: bool,
    /// Block build if any `MEDIUM` finding is present (default: `false`).
    pub block_medium: bool,
    /// Block build if any CISA KEV finding is present regardless of numeric score (default: `true`).
    pub block_cisa_kev: bool,
    /// Evaluate SARIF `kind == "review"` (`ManualVerify`) entries against blocking policy
    /// (default: `false`, treating `review` entries as advisory/informational unless opted in).
    #[serde(default)]
    pub fail_on_review: bool,
    /// Optional minimum `SHEARWALL` overall posture score in basis points (`0..=10000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_posture_score_bps: Option<u32>,
}

impl Default for SarifIngestPolicy {
    fn default() -> Self {
        Self {
            block_critical: true,
            block_high: false,
            block_medium: false,
            block_cisa_kev: true,
            fail_on_review: false,
            min_posture_score_bps: None,
        }
    }
}

/// Result of evaluating [`SarifIngestPolicy`] against an [`IngestedSarifReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifPolicyEvaluation {
    /// `true` iff zero blocking findings or posture-threshold violations occurred.
    pub passed: bool,
    /// Findings that violated the active fail-closed policy.
    pub blocking_findings: Vec<IngestedSarifFinding>,
    /// Advisory SARIF `kind == "review"` (`ManualVerify`) findings excluded from blocking by default.
    #[serde(default)]
    pub advisory_review_count: usize,
    /// Human-readable blocking reason summaries.
    pub blocking_reasons: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct RuleMeta {
    id: String,
    short_description: Option<String>,
    full_description: Option<String>,
    default_level: Option<SarifLevel>,
    security_severity: Option<f64>,
    kev_priority: bool,
    tags: Vec<String>,
    cves: Vec<String>,
}

/// Parses and validates an OASIS SARIF 2.1.0 JSON document into an [`IngestedSarifReport`].
///
/// Enforces bounded payload size ([`MAX_SARIF_INGEST_BYTES`]), strict `"2.1.0"` version check,
/// and deterministic sorting of findings, CVEs, and fingerprints.
pub fn ingest_sarif_json(raw_json: &str) -> Result<IngestedSarifReport, ProtocolError> {
    if raw_json.len() > MAX_SARIF_INGEST_BYTES {
        return Err(ProtocolError::InvalidSarif(format!(
            "SARIF input exceeds maximum permitted size ({MAX_SARIF_INGEST_BYTES} bytes)"
        )));
    }
    let root: Value = serde_json::from_str(raw_json)
        .map_err(|e| ProtocolError::InvalidSarif(format!("failed to parse SARIF JSON: {e}")))?;
    let Some(obj) = root.as_object() else {
        return Err(ProtocolError::InvalidSarif(
            "SARIF root must be a JSON object".to_string(),
        ));
    };

    let version = obj.get("version").and_then(Value::as_str).ok_or_else(|| {
        ProtocolError::InvalidSarif("missing required `version` field".to_string())
    })?;
    if version != SARIF_VERSION_2_1_0 {
        return Err(ProtocolError::InvalidSarif(format!(
            "unsupported SARIF version `{version}` (expected `{SARIF_VERSION_2_1_0}`)"
        )));
    }

    let runs = obj
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| ProtocolError::InvalidSarif("missing required `runs` array".to_string()))?;

    let mut source_tools_set: BTreeSet<String> = BTreeSet::new();
    let mut findings: Vec<IngestedSarifFinding> = Vec::new();
    let mut shearwall_posture: Option<ShearwallPostureMeta> = None;

    for run in runs {
        let Some(run_obj) = run.as_object() else {
            return Err(ProtocolError::InvalidSarif(
                "each entry in `runs` must be a JSON object".to_string(),
            ));
        };

        let driver = run_obj
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(Value::as_object);
        let source_tool = driver
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown-sarif-tool")
            .to_string();
        let source_tool_version = driver
            .and_then(|d| d.get("semanticVersion").or_else(|| d.get("version")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        source_tools_set.insert(source_tool.clone());

        // Index rules both by ruleId and by 0-based ruleIndex.
        let mut rules_by_id: BTreeMap<String, RuleMeta> = BTreeMap::new();
        let mut rules_by_index: Vec<RuleMeta> = Vec::new();
        if let Some(rules_arr) = driver
            .and_then(|d| d.get("rules"))
            .and_then(Value::as_array)
        {
            for r in rules_arr {
                let meta = parse_rule_meta(r);
                if !meta.id.is_empty() {
                    rules_by_id.insert(meta.id.clone(), meta.clone());
                }
                rules_by_index.push(meta);
            }
        }

        // Extract optional SHEARWALL invocation posture metadata.
        if let Some(invocations) = run_obj.get("invocations").and_then(Value::as_array) {
            for inv in invocations {
                if let Some(props) = inv.get("properties").and_then(Value::as_object) {
                    if let Some(sw) = parse_shearwall_posture_props(props) {
                        shearwall_posture = Some(sw);
                    }
                }
            }
        }

        let Some(results) = run_obj.get("results").and_then(Value::as_array) else {
            continue;
        };
        for res in results {
            if findings.len() >= MAX_SARIF_INGEST_RESULTS {
                return Err(ProtocolError::InvalidSarif(format!(
                    "SARIF input exceeds maximum permitted result count ({MAX_SARIF_INGEST_RESULTS})"
                )));
            }
            let Some(res_obj) = res.as_object() else {
                continue;
            };

            let kind = res_obj
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("fail")
                .to_string();
            // Skip explicitly passing or non-applicable entries.
            if matches!(kind.as_str(), "pass" | "notApplicable") {
                continue;
            }

            let rule_index = res_obj
                .get("ruleIndex")
                .and_then(Value::as_u64)
                .and_then(|i| usize::try_from(i).ok());
            let explicit_rule_id = res_obj
                .get("ruleId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let rule_meta = explicit_rule_id
                .and_then(|id| rules_by_id.get(id))
                .or_else(|| rule_index.and_then(|idx| rules_by_index.get(idx)));

            let rule_id = explicit_rule_id
                .map(str::to_string)
                .or_else(|| rule_meta.map(|m| m.id.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "UNSPECIFIED_RULE".to_string());

            let res_props = res_obj.get("properties").and_then(Value::as_object);

            let level = res_obj
                .get("level")
                .and_then(Value::as_str)
                .and_then(parse_sarif_level)
                .or_else(|| rule_meta.and_then(|m| m.default_level))
                .unwrap_or(SarifLevel::Warning);

            let security_severity_score = res_props
                .and_then(extract_security_severity_from_props)
                .or_else(|| rule_meta.and_then(|m| m.security_severity));

            let message = res_obj
                .get("message")
                .and_then(|m| m.get("text").or_else(|| m.get("markdown")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("External SARIF finding")
                .to_string();

            let (file, line, column, logical_locations) = extract_locations(res_obj);

            // Preserve all partialFingerprints verbatim.
            let mut partial_fingerprints = BTreeMap::new();
            if let Some(pf_obj) = res_obj
                .get("partialFingerprints")
                .and_then(Value::as_object)
            {
                for (k, v) in pf_obj {
                    if let Some(s) = v.as_str() {
                        partial_fingerprints.insert(k.clone(), s.to_string());
                    }
                }
            }

            // Collect tags from rule + result properties.
            let mut tags_set: BTreeSet<String> = BTreeSet::new();
            if let Some(rm) = rule_meta {
                for t in &rm.tags {
                    tags_set.insert(t.clone());
                }
            }
            if let Some(props) = res_props {
                collect_tags_from_props(props, &mut tags_set);
            }

            // Extract CVEs deterministically from ruleId, descriptions, message, tags, and properties.
            let mut cves_set: BTreeSet<String> = BTreeSet::new();
            extract_cves_into(&rule_id, &mut cves_set);
            extract_cves_into(&message, &mut cves_set);
            if let Some(rm) = rule_meta {
                for c in &rm.cves {
                    cves_set.insert(c.clone());
                }
                if let Some(ref sd) = rm.short_description {
                    extract_cves_into(sd, &mut cves_set);
                }
                if let Some(ref fd) = rm.full_description {
                    extract_cves_into(fd, &mut cves_set);
                }
            }
            for t in &tags_set {
                extract_cves_into(t, &mut cves_set);
            }
            if let Some(props) = res_props {
                extract_cves_from_value(&Value::Object(props.clone()), &mut cves_set, 0);
            }

            // Detect CISA KEV flags across SHEARWALL, BORESIGHT, METAMORPH, and generic SARIF.
            let cisa_kev = rule_meta.is_some_and(|m| m.kev_priority)
                || res_props.is_some_and(detect_kev_in_props)
                || tags_set.iter().any(|t| {
                    let lower = t.to_ascii_lowercase();
                    lower == "cisa-kev" || lower == "kev" || lower == "cisa_kev"
                });

            let epss = res_props.and_then(|p| {
                p.get("epss")
                    .or_else(|| p.get("epss_score"))
                    .and_then(parse_json_f64)
                    .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
            });

            let severity =
                classify_severity(level, &kind, security_severity_score, cisa_kev, res_props);

            let finding_digest = compute_finding_digest(
                &source_tool,
                &rule_id,
                file.as_deref(),
                line,
                &message,
                &partial_fingerprints,
            );

            findings.push(IngestedSarifFinding {
                source_tool: source_tool.clone(),
                source_tool_version: source_tool_version.clone(),
                rule_id,
                rule_name: rule_meta.and_then(|m| m.short_description.clone()),
                level,
                kind,
                severity,
                security_severity_score,
                message,
                file,
                line,
                column,
                logical_locations,
                cves: cves_set.into_iter().collect(),
                cisa_kev,
                epss,
                partial_fingerprints,
                tags: tags_set.into_iter().collect(),
                finding_digest,
            });
        }
    }

    Ok(finalize_ingested_report(
        source_tools_set.into_iter().collect(),
        blake3_digest(raw_json.as_bytes()),
        shearwall_posture,
        findings,
    ))
}

/// Deterministically merges multiple [`IngestedSarifReport`]s (e.g., `SHEARWALL` + `BORESIGHT`
/// + `METAMORPH` + Semgrep) into a single deduplicated report.
#[must_use]
pub fn merge_ingested_sarif_reports(reports: &[IngestedSarifReport]) -> IngestedSarifReport {
    let mut tools = BTreeSet::new();
    let mut findings_by_digest: BTreeMap<String, IngestedSarifFinding> = BTreeMap::new();
    let mut input_digests = Vec::with_capacity(reports.len());
    let mut posture: Option<ShearwallPostureMeta> = None;

    for r in reports {
        for t in &r.source_tools {
            tools.insert(t.clone());
        }
        input_digests.push(r.input_blake3.as_str());
        if let Some(ref sw) = r.shearwall_posture {
            // Keep the lowest score when multiple SHEARWALL reports are merged (fail closed!).
            match &posture {
                None => posture = Some(sw.clone()),
                Some(prev) => {
                    let prev_bps = prev.overall_score_bps.unwrap_or(u32::MAX);
                    let cur_bps = sw.overall_score_bps.unwrap_or(u32::MAX);
                    if cur_bps < prev_bps {
                        posture = Some(sw.clone());
                    }
                }
            }
        }
        for f in &r.findings {
            findings_by_digest
                .entry(f.finding_digest.clone())
                .or_insert_with(|| f.clone());
        }
    }

    let combined_input = crate::digest::blake3_merkle_root(&input_digests);
    finalize_ingested_report(
        tools.into_iter().collect(),
        combined_input,
        posture,
        findings_by_digest.into_values().collect(),
    )
}

impl IngestedSarifReport {
    /// Evaluates fail-closed policy thresholds (`CRITICAL`, `CISA KEV`, optional `HIGH`/`MEDIUM`,
    /// optional `fail_on_review`, and optional `SHEARWALL` `min_posture_score_bps`) against this
    /// ingested SARIF report.
    ///
    /// By default (`policy.fail_on_review == false`), SARIF `kind == "review"` (`ManualVerify`)
    /// entries are treated as advisory/informational and do not block CI or enter `SBM/v1`.
    #[must_use]
    pub fn evaluate_policy(&self, policy: &SarifIngestPolicy) -> SarifPolicyEvaluation {
        let mut blocking_findings = Vec::new();
        let mut blocking_reasons = Vec::new();
        let mut advisory_review_count = 0usize;

        for f in &self.findings {
            if f.is_review() && !policy.fail_on_review {
                advisory_review_count += 1;
                continue;
            }
            let mut blocked = false;
            if policy.block_cisa_kev && f.cisa_kev {
                blocked = true;
            }
            if policy.block_critical && f.severity == IngestedSarifSeverity::Critical {
                blocked = true;
            }
            if policy.block_high && f.severity >= IngestedSarifSeverity::High {
                blocked = true;
            }
            if policy.block_medium && f.severity >= IngestedSarifSeverity::Medium {
                blocked = true;
            }
            if blocked {
                blocking_findings.push(f.clone());
            }
        }

        if !blocking_findings.is_empty() {
            let kev_n = blocking_findings.iter().filter(|f| f.cisa_kev).count();
            let crit_n = blocking_findings
                .iter()
                .filter(|f| f.severity == IngestedSarifSeverity::Critical)
                .count();
            blocking_reasons.push(format!(
                "{} blocking external SARIF finding(s) ({} CRITICAL, {} CISA KEV)",
                blocking_findings.len(),
                crit_n,
                kev_n
            ));
        }

        if let (Some(min_bps), Some(ref sw)) =
            (policy.min_posture_score_bps, &self.shearwall_posture)
        {
            if let Some(actual_bps) = sw.overall_score_bps {
                if actual_bps < min_bps {
                    blocking_reasons.push(format!(
                        "SHEARWALL posture score {actual_bps} bps ({:.2}%) is below configured minimum {min_bps} bps ({:.2}%)",
                        f64::from(actual_bps) / 100.0,
                        f64::from(min_bps) / 100.0
                    ));
                }
            }
        }

        SarifPolicyEvaluation {
            passed: blocking_findings.is_empty() && blocking_reasons.is_empty(),
            blocking_findings,
            advisory_review_count,
            blocking_reasons,
        }
    }

    /// Projects blocking SARIF findings (`CRITICAL`, `CISA KEV`, or policy-blocked findings) into
    /// a schema-valid [`SbmManifestV1`] so external posture and vulnerability findings participate
    /// directly inside `IRONFORGE`'s Gate 2 Datalog SBM verification pipeline.
    #[must_use]
    pub fn to_external_sbm(&self, commit_sha: &str, policy: &SarifIngestPolicy) -> SbmManifestV1 {
        let eval = self.evaluate_policy(policy);
        let mut sbm = SbmManifestV1::new(commit_sha);
        let mut seen_entries = BTreeSet::new();
        let mut seen_sinks = BTreeSet::new();
        let mut seen_flows = BTreeSet::new();

        for f in &eval.blocking_findings {
            let short_dig = f
                .finding_digest
                .strip_prefix("blake3:")
                .unwrap_or(&f.finding_digest);
            let tag12: String = short_dig.chars().take(12).collect();
            let tool_slug = sanitize_slug(&f.source_tool);
            let rule_slug = sanitize_slug(&f.rule_id);

            let entry_id = format!("entry::sarif::{tool_slug}::{rule_slug}::{tag12}");
            let sink_id = format!("sink::sarif::{tool_slug}::{rule_slug}::{tag12}");
            let file_path = f
                .file
                .clone()
                .unwrap_or_else(|| format!("sarif://{tool_slug}"));
            let route = format!("SARIF[{}] {}", f.source_tool, f.rule_id);

            if seen_entries.insert(entry_id.clone()) {
                sbm.entries.push(SbmEntry {
                    id: entry_id.clone(),
                    trust_zone: "EXTERNAL_OR_MCP".to_string(),
                    route,
                    file: file_path,
                });
            }

            let tier = if f.cisa_kev || f.severity == IngestedSarifSeverity::Critical {
                SinkTier::Tier0Exec
            } else if f.severity == IngestedSarifSeverity::High {
                SinkTier::Tier0Secret
            } else {
                SinkTier::Tier1Standard
            };

            let cve_suffix = if f.cves.is_empty() {
                String::new()
            } else {
                format!(" [{}]", f.cves.join(","))
            };
            let kev_suffix = if f.cisa_kev { " [CISA-KEV]" } else { "" };
            let resource = format!(
                "sarif:{}:{}{}{}",
                tool_slug, f.rule_id, cve_suffix, kev_suffix
            );

            if seen_sinks.insert(sink_id.clone()) {
                sbm.sinks.push(SbmSink {
                    id: sink_id.clone(),
                    tier,
                    resource,
                    iac_arn: String::new(),
                });
            }

            if seen_flows.insert((entry_id.clone(), sink_id.clone())) {
                sbm.unguarded_flows.push(SbmUnguardedFlow {
                    entry_id,
                    sink_id,
                    source_kind: FlowSourceKind::Static,
                });
            }
        }

        sbm.entries.sort_by(|a, b| a.id.cmp(&b.id));
        sbm.sinks.sort_by(|a, b| a.id.cmp(&b.id));
        sbm.unguarded_flows.sort_by(|a, b| {
            a.entry_id
                .cmp(&b.entry_id)
                .then_with(|| a.sink_id.cmp(&b.sink_id))
        });
        sbm
    }
}

fn finalize_ingested_report(
    source_tools: Vec<String>,
    input_blake3: String,
    shearwall_posture: Option<ShearwallPostureMeta>,
    mut findings: Vec<IngestedSarifFinding>,
) -> IngestedSarifReport {
    findings.sort_by(|a, b| {
        b.cisa_kev
            .cmp(&a.cisa_kev)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.source_tool.cmp(&b.source_tool))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.finding_digest.cmp(&b.finding_digest))
    });

    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut info_count = 0usize;
    let mut kev_count = 0usize;
    let mut review_count = 0usize;
    let mut unique_cves = BTreeSet::new();

    for f in &findings {
        match f.severity {
            IngestedSarifSeverity::Critical => critical_count += 1,
            IngestedSarifSeverity::High => high_count += 1,
            IngestedSarifSeverity::Medium => medium_count += 1,
            IngestedSarifSeverity::Low => low_count += 1,
            IngestedSarifSeverity::Info => info_count += 1,
        }
        if f.cisa_kev {
            kev_count += 1;
        }
        if f.is_review() {
            review_count += 1;
        }
        for cve in &f.cves {
            unique_cves.insert(cve.clone());
        }
    }

    IngestedSarifReport {
        schema: SARIF_INGEST_SCHEMA_V1.to_string(),
        sarif_version: SARIF_VERSION_2_1_0.to_string(),
        source_tools,
        input_blake3,
        shearwall_posture,
        total_findings: findings.len(),
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        kev_count,
        review_count,
        unique_cves: unique_cves.into_iter().collect(),
        findings,
    }
}

fn parse_rule_meta(v: &Value) -> RuleMeta {
    let Some(obj) = v.as_object() else {
        return RuleMeta::default();
    };
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let short_description = obj
        .get("shortDescription")
        .and_then(|d| d.get("text"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| obj.get("name").and_then(Value::as_str).map(str::to_string));
    let full_description = obj
        .get("fullDescription")
        .and_then(|d| d.get("text"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            obj.get("help")
                .and_then(|h| h.get("text").or_else(|| h.get("markdown")))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let default_level = obj
        .get("defaultConfiguration")
        .and_then(|c| c.get("level"))
        .and_then(Value::as_str)
        .and_then(parse_sarif_level);

    let props = obj.get("properties").and_then(Value::as_object);
    let security_severity = props.and_then(extract_security_severity_from_props);
    let kev_priority = props.is_some_and(detect_kev_in_props);

    let mut tags_set = BTreeSet::new();
    if let Some(p) = props {
        collect_tags_from_props(p, &mut tags_set);
    }
    let mut cves_set = BTreeSet::new();
    extract_cves_into(&id, &mut cves_set);
    if let Some(ref sd) = short_description {
        extract_cves_into(sd, &mut cves_set);
    }
    if let Some(ref fd) = full_description {
        extract_cves_into(fd, &mut cves_set);
    }
    if let Some(p) = props {
        extract_cves_from_value(&Value::Object(p.clone()), &mut cves_set, 0);
    }

    RuleMeta {
        id,
        short_description,
        full_description,
        default_level,
        security_severity,
        kev_priority,
        tags: tags_set.into_iter().collect(),
        cves: cves_set.into_iter().collect(),
    }
}

fn parse_shearwall_posture_props(
    props: &serde_json::Map<String, Value>,
) -> Option<ShearwallPostureMeta> {
    let kb_corpus_blake3 = props
        .get("kbCorpusBlake3")
        .and_then(Value::as_str)
        .map(str::to_string);
    let snapshot_blake3 = props
        .get("snapshotBlake3")
        .and_then(Value::as_str)
        .map(str::to_string);
    let posture_grade = props
        .get("postureGrade")
        .and_then(Value::as_str)
        .map(str::to_string);
    let overall_score_bps = props
        .get("overallScoreBps")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v <= 10_000);

    if kb_corpus_blake3.is_some()
        || snapshot_blake3.is_some()
        || posture_grade.is_some()
        || overall_score_bps.is_some()
    {
        Some(ShearwallPostureMeta {
            kb_corpus_blake3,
            snapshot_blake3,
            posture_grade,
            overall_score_bps,
        })
    } else {
        None
    }
}

fn parse_sarif_level(raw: &str) -> Option<SarifLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" => Some(SarifLevel::Error),
        "warning" => Some(SarifLevel::Warning),
        "note" | "none" => Some(SarifLevel::Note),
        _ => None,
    }
}

fn parse_json_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

fn extract_security_severity_from_props(props: &serde_json::Map<String, Value>) -> Option<f64> {
    for key in [
        "security-severity",
        "securitySeverity",
        "cvss_v4_score",
        "cvss4Score",
        "cvssScore",
        "cvss",
    ] {
        if let Some(val) = props.get(key) {
            if let Some(score) = parse_json_f64(val) {
                if (0.0..=10.0).contains(&score) {
                    return Some(score);
                }
            }
        }
    }
    None
}

fn detect_kev_in_props(props: &serde_json::Map<String, Value>) -> bool {
    for key in [
        "kevPriority",
        "kev",
        "cisa_kev",
        "cisaKev",
        "in_kev",
        "inKev",
    ] {
        if let Some(v) = props.get(key) {
            match v {
                Value::Bool(true) => return true,
                Value::String(s) if s.eq_ignore_ascii_case("true") => return true,
                _ => {}
            }
        }
    }
    if let Some(arr) = props.get("tags").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let lower = s.trim().to_ascii_lowercase();
                if lower == "cisa-kev" || lower == "kev" || lower == "cisa_kev" {
                    return true;
                }
            }
        }
    }
    false
}

fn collect_tags_from_props(props: &serde_json::Map<String, Value>, out: &mut BTreeSet<String>) {
    if let Some(arr) = props.get("tags").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.insert(trimmed.to_string());
                }
            }
        }
    }
}

fn classify_severity(
    level: SarifLevel,
    kind: &str,
    score: Option<f64>,
    cisa_kev: bool,
    props: Option<&serde_json::Map<String, Value>>,
) -> IngestedSarifSeverity {
    if kind.eq_ignore_ascii_case("informational") {
        return IngestedSarifSeverity::Info;
    }
    if cisa_kev {
        return IngestedSarifSeverity::Critical;
    }
    if let Some(s) = score {
        if s >= 9.0 {
            return IngestedSarifSeverity::Critical;
        }
        if s >= 7.0 {
            return IngestedSarifSeverity::High;
        }
        if s >= 4.0 {
            return IngestedSarifSeverity::Medium;
        }
        if s > 0.0 {
            return IngestedSarifSeverity::Low;
        }
        return IngestedSarifSeverity::Info;
    }
    if let Some(raw_sev) = props
        .and_then(|p| p.get("severity"))
        .and_then(Value::as_str)
    {
        match raw_sev.trim().to_ascii_lowercase().as_str() {
            "critical" => return IngestedSarifSeverity::Critical,
            "high" => return IngestedSarifSeverity::High,
            "medium" | "moderate" => return IngestedSarifSeverity::Medium,
            "low" => return IngestedSarifSeverity::Low,
            "info" | "informational" => return IngestedSarifSeverity::Info,
            _ => {}
        }
    }
    match level {
        SarifLevel::Error => IngestedSarifSeverity::High,
        SarifLevel::Warning => IngestedSarifSeverity::Medium,
        SarifLevel::Note => IngestedSarifSeverity::Low,
    }
}

fn extract_locations(
    res_obj: &serde_json::Map<String, Value>,
) -> (Option<String>, Option<usize>, Option<usize>, Vec<String>) {
    let mut file = None;
    let mut line = None;
    let mut column = None;
    let mut logical_set = BTreeSet::new();

    if let Some(locs) = res_obj.get("locations").and_then(Value::as_array) {
        for loc in locs {
            if file.is_none() {
                if let Some(phys) = loc.get("physicalLocation") {
                    if let Some(uri) = phys
                        .get("artifactLocation")
                        .and_then(|a| a.get("uri"))
                        .and_then(Value::as_str)
                    {
                        let trimmed = uri.trim();
                        if !trimmed.is_empty() {
                            file = Some(normalize_sarif_uri(trimmed));
                        }
                    }
                    if let Some(reg) = phys.get("region") {
                        line = reg
                            .get("startLine")
                            .and_then(Value::as_u64)
                            .and_then(|n| usize::try_from(n).ok())
                            .filter(|&n| n > 0);
                        column = reg
                            .get("startColumn")
                            .and_then(Value::as_u64)
                            .and_then(|n| usize::try_from(n).ok())
                            .filter(|&n| n > 0);
                    }
                }
            }
            if let Some(logicals) = loc.get("logicalLocations").and_then(Value::as_array) {
                for l in logicals {
                    if let Some(name) = l
                        .get("fullyQualifiedName")
                        .or_else(|| l.get("name"))
                        .and_then(Value::as_str)
                    {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() {
                            logical_set.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }

    (file, line, column, logical_set.into_iter().collect())
}

/// Pure-Rust zero-regex CVE scanner extracting canonical `CVE-YYYY-NNNN...` tokens.
pub fn extract_cves_into(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 13 <= len {
        let is_prefix = (bytes[i] == b'C' || bytes[i] == b'c')
            && (bytes[i + 1] == b'V' || bytes[i + 1] == b'v')
            && (bytes[i + 2] == b'E' || bytes[i + 2] == b'e')
            && bytes[i + 3] == b'-';
        if !is_prefix {
            i += 1;
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let year_ok = bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit) && bytes[i + 8] == b'-';
        if !year_ok {
            i += 4;
            continue;
        }
        let mut end = i + 9;
        while end < len && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let id_digits = end - (i + 9);
        let boundary_ok = end == len || !bytes[end].is_ascii_alphanumeric();
        if (4..=7).contains(&id_digits) && boundary_ok {
            if let Ok(slice) = std::str::from_utf8(&bytes[i..end]) {
                out.insert(slice.to_ascii_uppercase());
            }
            i = end;
        } else {
            i += 4;
        }
    }
}

fn extract_cves_from_value(val: &Value, out: &mut BTreeSet<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    match val {
        Value::String(s) => extract_cves_into(s, out),
        Value::Array(arr) => {
            for v in arr.iter().take(256) {
                extract_cves_from_value(v, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for v in map.values().take(256) {
                extract_cves_from_value(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn compute_finding_digest(
    tool: &str,
    rule_id: &str,
    file: Option<&str>,
    line: Option<usize>,
    message: &str,
    fingerprints: &BTreeMap<String, String>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"ironforge.sarif.finding.v1\0");
    h.update(tool.as_bytes());
    h.update(&[0]);
    h.update(rule_id.as_bytes());
    h.update(&[0]);
    h.update(file.unwrap_or("").as_bytes());
    h.update(&[0]);
    h.update(line.unwrap_or(0).to_string().as_bytes());
    h.update(&[0]);
    if fingerprints.is_empty() {
        h.update(message.as_bytes());
    } else {
        for (k, v) in fingerprints {
            h.update(k.as_bytes());
            h.update(b"=");
            h.update(v.as_bytes());
            h.update(&[0]);
        }
    }
    format!("blake3:{}", hex::encode(h.finalize().as_bytes()))
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingests_shearwall_sarif_with_posture_kev_and_fingerprints() {
        let raw = r#"{
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SHEARWALL",
                        "semanticVersion": "0.2.0",
                        "rules": [{
                            "id": "SW-OCI-001",
                            "shortDescription": { "text": "Patched runc Leaky Vessels (CVE-2024-21626)" },
                            "defaultConfiguration": { "level": "error" },
                            "properties": {
                                "security-severity": "9.6",
                                "kevPriority": true,
                                "tags": ["security", "cisa-kev", "containers"]
                            }
                        }]
                    }
                },
                "invocations": [{
                    "executionSuccessful": true,
                    "properties": {
                        "kbCorpusBlake3": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "snapshotBlake3": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "postureGrade": "F",
                        "overallScoreBps": 1450
                    }
                }],
                "results": [{
                    "ruleId": "SW-OCI-001",
                    "level": "error",
                    "kind": "fail",
                    "message": { "text": "runc 1.1.9 vulnerable to CVE-2024-21626 container escape" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "deploy/k8s/node.yaml" },
                            "region": { "startLine": 12 }
                        },
                        "logicalLocations": [{ "fullyQualifiedName": "tier:T3/containers" }]
                    }],
                    "partialFingerprints": {
                        "shearwallControlFingerprint/v1": "deadbeef1234567890"
                    }
                }]
            }]
        }"#;

        let report = ingest_sarif_json(raw).expect("ingest shearwall sarif");
        assert_eq!(report.total_findings, 1);
        assert_eq!(report.critical_count, 1);
        assert_eq!(report.kev_count, 1);
        assert_eq!(report.unique_cves, vec!["CVE-2024-21626"]);

        let posture = report.shearwall_posture.as_ref().expect("posture");
        assert_eq!(posture.posture_grade.as_deref(), Some("F"));
        assert_eq!(posture.overall_score_bps, Some(1450));

        let f = &report.findings[0];
        assert_eq!(f.severity, IngestedSarifSeverity::Critical);
        assert!(f.cisa_kev);
        assert_eq!(
            f.partial_fingerprints
                .get("shearwallControlFingerprint/v1")
                .map(String::as_str),
            Some("deadbeef1234567890")
        );

        let policy = SarifIngestPolicy {
            min_posture_score_bps: Some(8000),
            ..SarifIngestPolicy::default()
        };
        let eval = report.evaluate_policy(&policy);
        assert!(!eval.passed);
        assert_eq!(eval.blocking_findings.len(), 1);
        assert_eq!(eval.blocking_reasons.len(), 2);

        let sbm = report.to_external_sbm("1111111111111111111111111111111111111111", &policy);
        sbm.validate().expect("external sbm valid");
        assert_eq!(sbm.unguarded_flows.len(), 1);
        assert_eq!(sbm.sinks[0].tier, SinkTier::Tier0Exec);
    }

    #[test]
    fn ingests_metamorph_boresight_semgrep_and_codeql_sarif() {
        let raw = r#"{
            "version": "2.1.0",
            "runs": [
                {
                    "tool": { "driver": { "name": "METAMORPH", "semanticVersion": "3.3.0", "rules": [] } },
                    "results": [{
                        "ruleId": "MM-SSRF-001",
                        "level": "error",
                        "message": { "text": "Confirmed IMDSv1 SSRF PoV (CVE-2025-1974)" },
                        "properties": { "cvss_v4_score": 9.3, "epss": 0.87 },
                        "partialFingerprints": { "primaryLocationLineHash": "abc123" }
                    }]
                },
                {
                    "tool": {
                        "driver": {
                            "name": "CodeQL",
                            "rules": [{
                                "id": "js/sql-injection",
                                "shortDescription": { "text": "Database query built from user-controlled sources" },
                                "properties": { "security-severity": "8.8" }
                            }]
                        }
                    },
                    "results": [{
                        "ruleIndex": 0,
                        "level": "error",
                        "message": { "text": "Unsanitized SQL query" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "./src\\db.js" },
                                "region": { "startLine": 44, "startColumn": 9 }
                            }
                        }]
                    }]
                }
            ]
        }"#;

        let report = ingest_sarif_json(raw).expect("ingest multi-run");
        assert_eq!(report.total_findings, 2);
        assert_eq!(report.critical_count, 1);
        assert_eq!(report.high_count, 1);
        assert_eq!(report.unique_cves, vec!["CVE-2025-1974"]);
        assert_eq!(report.findings[0].source_tool, "METAMORPH");
        assert_eq!(report.findings[0].epss, Some(0.87));
        assert_eq!(report.findings[1].file.as_deref(), Some("src/db.js"));
        assert_eq!(report.findings[1].rule_id, "js/sql-injection");
    }

    #[test]
    fn rejects_wrong_sarif_version() {
        let err = ingest_sarif_json(r#"{"version":"1.0.0","runs":[]}"#).unwrap_err();
        assert!(err.to_string().contains("unsupported SARIF version"));
    }

    #[test]
    fn shearwall_review_entries_are_advisory_by_default_while_fail_critical_and_high_block() {
        // 1. Review-only SHEARWALL SARIF (ManualVerify missing-fact controls with high/critical
        //    rule severity and kevPriority) MUST NOT block CI or project SBM sinks by default.
        let review_only_raw = r#"{
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SHEARWALL",
                        "semanticVersion": "0.2.0",
                        "rules": [
                            {
                                "id": "SW-NET-008",
                                "shortDescription": { "text": "IMDSv2 hop-limit enforcement" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": {
                                    "security-severity": "9.5",
                                    "kevPriority": true,
                                    "tags": ["security", "cisa-kev", "network"]
                                }
                            },
                            {
                                "id": "SW-OCI-003",
                                "shortDescription": { "text": "Rootless container runtime" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": {
                                    "security-severity": "7.8",
                                    "kevPriority": false,
                                    "tags": ["security", "containers"]
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "SW-NET-008",
                        "ruleIndex": 0,
                        "level": "note",
                        "kind": "review",
                        "message": { "text": "[SW-NET-008] Observed: Missing fact cloud.imds_v2 | ManualVerify" }
                    },
                    {
                        "ruleId": "SW-OCI-003",
                        "ruleIndex": 1,
                        "level": "note",
                        "kind": "review",
                        "message": { "text": "[SW-OCI-003] Observed: Missing fact oci.rootless | ManualVerify" }
                    }
                ]
            }]
        }"#;

        let review_report = ingest_sarif_json(review_only_raw).expect("ingest review-only sarif");
        assert_eq!(review_report.total_findings, 2);
        assert_eq!(review_report.review_count, 2);

        let default_policy = SarifIngestPolicy::default();
        let default_eval = review_report.evaluate_policy(&default_policy);
        assert!(
            default_eval.passed,
            "kind=review ManualVerify controls must not fail CI by default"
        );
        assert!(default_eval.blocking_findings.is_empty());
        assert_eq!(default_eval.advisory_review_count, 2);

        let default_sbm = review_report
            .to_external_sbm("2222222222222222222222222222222222222222", &default_policy);
        default_sbm.validate().expect("empty external sbm valid");
        assert!(
            default_sbm.unguarded_flows.is_empty(),
            "kind=review entries must not project into SBM/v1 by default"
        );

        // Explicit opt-in (`fail_on_review: true`) blocks CRITICAL/KEV review entries.
        let strict_review_policy = SarifIngestPolicy {
            fail_on_review: true,
            ..SarifIngestPolicy::default()
        };
        let strict_eval = review_report.evaluate_policy(&strict_review_policy);
        assert!(!strict_eval.passed);
        assert_eq!(strict_eval.advisory_review_count, 0);
        assert_eq!(strict_eval.blocking_findings.len(), 1);
        assert_eq!(strict_eval.blocking_findings[0].rule_id, "SW-NET-008");
        let strict_sbm = review_report.to_external_sbm(
            "2222222222222222222222222222222222222222",
            &strict_review_policy,
        );
        assert_eq!(strict_sbm.unguarded_flows.len(), 1);

        // 2. Mixed SHEARWALL SARIF: real `kind: "fail"` CRITICAL & HIGH still fail closed while
        //    `kind: "review"` ManualVerify entries stay advisory and excluded from SBM/v1.
        let mixed_raw = r#"{
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SHEARWALL",
                        "semanticVersion": "0.2.0",
                        "rules": [
                            {
                                "id": "SW-AIH-001",
                                "shortDescription": { "text": "Unauthenticated MCP server exposed" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": { "security-severity": "9.6", "kevPriority": false }
                            },
                            {
                                "id": "SW-AIH-004",
                                "shortDescription": { "text": "MCP stdio lacks seccomp confinement" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": { "security-severity": "7.5", "kevPriority": false }
                            },
                            {
                                "id": "SW-NET-008",
                                "shortDescription": { "text": "IMDSv2 hop-limit (missing offline fact)" },
                                "defaultConfiguration": { "level": "error" },
                                "properties": { "security-severity": "9.5", "kevPriority": true }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "SW-AIH-001",
                        "level": "error",
                        "kind": "fail",
                        "message": { "text": "Confirmed unauthenticated MCP listener on 0.0.0.0" }
                    },
                    {
                        "ruleId": "SW-AIH-004",
                        "level": "error",
                        "kind": "fail",
                        "message": { "text": "Confirmed missing seccomp profile on MCP host" }
                    },
                    {
                        "ruleId": "SW-NET-008",
                        "level": "note",
                        "kind": "review",
                        "message": { "text": "Missing offline fact; ManualVerify required" }
                    }
                ]
            }]
        }"#;

        let mixed_report = ingest_sarif_json(mixed_raw).expect("ingest mixed sarif");
        assert_eq!(mixed_report.total_findings, 3);
        assert_eq!(mixed_report.review_count, 1);

        // Default CRITICAL gate: blocks ONLY confirmed fail CRITICAL (SW-AIH-001), NOT SW-NET-008 review.
        let crit_eval = mixed_report.evaluate_policy(&SarifIngestPolicy::default());
        assert!(!crit_eval.passed);
        assert_eq!(crit_eval.advisory_review_count, 1);
        assert_eq!(crit_eval.blocking_findings.len(), 1);
        assert_eq!(crit_eval.blocking_findings[0].rule_id, "SW-AIH-001");

        // HIGH gate (`block_high: true`, default `fail_on_review: false`): blocks BOTH confirmed
        // fail CRITICAL and confirmed fail HIGH, while keeping kind=review advisory.
        let high_policy = SarifIngestPolicy {
            block_high: true,
            ..SarifIngestPolicy::default()
        };
        let high_eval = mixed_report.evaluate_policy(&high_policy);
        assert!(!high_eval.passed);
        assert_eq!(high_eval.advisory_review_count, 1);
        assert_eq!(high_eval.blocking_findings.len(), 2);
        let blocked_ids: Vec<&str> = high_eval
            .blocking_findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert!(blocked_ids.contains(&"SW-AIH-001"));
        assert!(blocked_ids.contains(&"SW-AIH-004"));
        assert!(!blocked_ids.contains(&"SW-NET-008"));

        let high_sbm =
            mixed_report.to_external_sbm("3333333333333333333333333333333333333333", &high_policy);
        assert_eq!(high_sbm.unguarded_flows.len(), 2);
    }
}
