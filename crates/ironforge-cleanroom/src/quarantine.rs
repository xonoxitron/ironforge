//! Two-Plane CI Quarantine Auditor for IRONFORGE Gate 1.
//!
//! Scans `.github/workflows/*.yml`, `Dockerfile*`, `Makefile`, and CI scripts for
//! *Clinejection* / *AIShellJack* and Plane-A → Plane-B contamination patterns:
//! - Untrusted issue/PR/comment/review expression interpolation flowing into shell `run:`
//!   blocks or AI coding agent invocations
//! - Dangerous `pull_request_target` checkouts of untrusted fork PR heads
//! - Shared build-cache poisoning across untrusted triggers or Plane-A cognitive jobs
//! - Production secrets (`secrets.*`, `NPM_TOKEN`, `AWS_*`, over-privileged `GITHUB_TOKEN`)
//!   exposed inside Plane-A untrusted cognitive jobs
//! - `permissions: write-all` / broad write scopes in untrusted or AI-agent workflows
//! - Remote `curl | sh` script execution and secret baking in `Dockerfile` / `Makefile` / CI scripts

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value as YamlValue;

use crate::error::{read_to_string_checked, CleanroomError, Severity, MAX_CLEANROOM_FILE_BYTES};
use crate::repo_index::{CleanroomRepoIndex, IndexedCiFile};

/// Specific Two-Plane CI Quarantine audit rule identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuarantineRuleId {
    /// Untrusted GitHub event field interpolated directly into a shell `run:` or script block.
    UntrustedExpressionInShell,
    /// Untrusted issue/PR/comment input flowing into an AI coding agent invocation (*Clinejection*).
    UntrustedExpressionInAiAgent,
    /// `pull_request_target` workflow checking out untrusted PR head code.
    PullRequestTargetUntrustedCheckout,
    /// Shared build cache (`actions/cache`, `setup-*` cache, `rust-cache`, `cache-to`) accessible
    /// from untrusted triggers or Plane-A cognitive jobs.
    SharedCachePoisoning,
    /// Secrets (`secrets.*`, `NPM_TOKEN`, `AWS_*`, etc.) exposed to a Plane-A untrusted or AI job.
    SecretsInPlaneAJob,
    /// Broad `write-all` or elevated write `GITHUB_TOKEN` permissions on an untrusted workflow/job.
    WriteAllPermissionsInUntrustedWorkflow,
    /// Unverified remote script piped directly to a shell (`curl ... | sh`, `wget ... | bash`).
    RemoteScriptPipeExecution,
    /// Secret or credential passed via `ARG`/`ENV` in a `Dockerfile`.
    SecretBakedInDockerfile,
    /// Unsafe package installation pattern in a CI script (`npm install` without lock/ignore-scripts).
    UnsafeCiInstallScript,
}

impl QuarantineRuleId {
    /// Returns a stable uppercase rule code suitable for CLI/SARIF output.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UntrustedExpressionInShell => "CI_UNTRUSTED_EXPR_SHELL",
            Self::UntrustedExpressionInAiAgent => "CI_CLINEJECTION_AI_AGENT",
            Self::PullRequestTargetUntrustedCheckout => "CI_PR_TARGET_CHECKOUT",
            Self::SharedCachePoisoning => "CI_SHARED_CACHE_POISONING",
            Self::SecretsInPlaneAJob => "CI_SECRETS_IN_PLANE_A",
            Self::WriteAllPermissionsInUntrustedWorkflow => "CI_WRITE_ALL_UNTRUSTED",
            Self::RemoteScriptPipeExecution => "CI_REMOTE_PIPE_EXEC",
            Self::SecretBakedInDockerfile => "CI_DOCKERFILE_SECRET",
            Self::UnsafeCiInstallScript => "CI_UNSAFE_INSTALL_SCRIPT",
        }
    }
}

/// Structured Two-Plane CI Quarantine violation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineFinding {
    /// Rule identifier.
    pub rule_id: QuarantineRuleId,
    /// Severity level.
    pub severity: Severity,
    /// Repository-relative file path.
    pub file: String,
    /// 1-indexed line number in `file`.
    pub line: usize,
    /// Optional CI job name where the issue occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_name: Option<String>,
    /// Concise human-readable description of the vulnerability.
    pub message: String,
    /// Short offending code or expression excerpt.
    pub evidence: String,
    /// Actionable Two-Plane Quarantine remediation instruction.
    pub remediation: String,
}

/// Aggregated CI quarantine audit report across a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Sorted list of CI/build files inspected.
    pub scanned_files: Vec<String>,
    /// Deterministic list of findings sorted by severity and location.
    pub findings: Vec<QuarantineFinding>,
    /// `true` iff zero findings were detected.
    pub clean: bool,
}

/// Attacker-controlled GitHub Actions context expression fragments.
const UNTRUSTED_GHA_EXPRESSIONS: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author",
    "github.event.commits",
    "github.event.pages",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author",
    "github.head_ref",
];

/// GitHub Actions triggers that execute in a privileged base-repo context on untrusted input.
const UNTRUSTED_WORKFLOW_TRIGGERS: &[&str] = &[
    "pull_request_target",
    "issue_comment",
    "issues",
    "pull_request_review_comment",
    "pull_request_review",
    "discussion",
    "discussion_comment",
    "workflow_run",
];

/// Sensitive secret variable patterns that must NEVER appear in Plane-A untrusted cognitive jobs.
const SENSITIVE_SECRET_MARKERS: &[&str] = &[
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "CARGO_REGISTRY_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GCP_SA_KEY",
    "GOOGLE_CREDENTIALS",
    "AZURE_CREDENTIALS",
    "DOCKER_PASSWORD",
    "DOCKERHUB_TOKEN",
    "GPG_PRIVATE_KEY",
    "SIGNING_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GH_PAT",
    "PERSONAL_ACCESS_TOKEN",
    "DEPLOY_KEY",
    "SSH_PRIVATE_KEY",
];

fn gha_expr_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\{\{\s*([^}]+?)\s*\}\}").ok())
        .as_ref()
}

fn secrets_expr_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}").ok())
        .as_ref()
}

fn ai_agent_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(^|[\s/;|&`'(])(claude|claude-code|cline|codex|aider|copilot-cli|swe-agent|openhands|cursor-agent|anthropic-cli|openai)\b|anthropics/claude-code-action|cline/|openai/codex-action|--dangerously-skip-permissions|--yolo",
        )
        .ok()
    })
    .as_ref()
}

fn pipe_to_shell_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(curl|wget)\b(?:[^|\n]|\\\r?\n)*\|\s*(sudo\s+)?(ba|da|z|k)?sh\b").ok()
    })
    .as_ref()
}

fn dockerfile_secret_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(ARG|ENV)\s+[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS)[A-Z0-9_]*(\s*=|\s+\S)",
        )
        .ok()
    })
    .as_ref()
}

fn untrusted_env_var_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\$\{?(ISSUE_TITLE|ISSUE_BODY|PR_TITLE|PR_BODY|COMMENT_BODY|REVIEW_BODY|COMMIT_MSG|HEAD_REF)\}?",
        )
        .ok()
    })
    .as_ref()
}

fn sensitive_secret_markers_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(SENSITIVE_SECRET_MARKERS)
            .ok()
    })
    .as_ref()
}

fn untrusted_gha_expr_ac() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(UNTRUSTED_GHA_EXPRESSIONS)
            .ok()
    })
    .as_ref()
}

fn find_line_containing(lower_lines: &[String], needle: &str, start_line: usize) -> usize {
    let needle_lower = needle.to_ascii_lowercase();
    for (idx, line) in lower_lines
        .iter()
        .enumerate()
        .skip(start_line.saturating_sub(1))
    {
        if line.contains(&needle_lower) {
            return idx + 1;
        }
    }
    for (idx, line) in lower_lines.iter().enumerate() {
        if line.contains(&needle_lower) {
            return idx + 1;
        }
    }
    start_line.max(1)
}

fn find_job_line(lines: &[&str], job_name: &str) -> usize {
    let target = format!("{job_name}:");
    for (idx, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with(&target) {
            return idx + 1;
        }
    }
    1
}

fn is_ai_agent_text(text: &str) -> bool {
    ai_agent_regex().is_some_and(|re| re.is_match(text))
}

fn expr_references_env_var(expr_lower: &str, var_lower: &str) -> bool {
    let dot_needle = format!("env.{var_lower}");
    let bytes = expr_lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = expr_lower.get(offset..).and_then(|s| s.find(&dot_needle)) {
        let pos = offset + rel;
        let before_ok = pos == 0
            || !bytes
                .get(pos - 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.');
        let after_pos = pos + dot_needle.len();
        let after_ok = after_pos >= bytes.len()
            || !bytes
                .get(after_pos)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if before_ok && after_ok {
            return true;
        }
        offset = pos + 1;
    }

    let sq_needle = format!("env['{var_lower}']");
    let dq_needle = format!("env[\"{var_lower}\"]");
    expr_lower.contains(&sq_needle) || expr_lower.contains(&dq_needle)
}

fn find_tainted_env_expressions(text: &str, tainted_env: &BTreeSet<String>) -> Vec<String> {
    if tainted_env.is_empty() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    if let Some(re) = gha_expr_regex() {
        for caps in re.captures_iter(text) {
            if let Some(expr_m) = caps.get(1) {
                let expr = expr_m.as_str().trim();
                let lower = expr.to_ascii_lowercase();
                for var in tainted_env {
                    if expr_references_env_var(&lower, &var.to_ascii_lowercase()) {
                        matches.push(expr.to_string());
                        break;
                    }
                }
            }
        }
    }
    matches
}

fn find_untrusted_expressions(text: &str) -> Vec<String> {
    let mut matches = Vec::new();
    if let Some(re) = gha_expr_regex() {
        for caps in re.captures_iter(text) {
            if let Some(expr_m) = caps.get(1) {
                let expr = expr_m.as_str().trim();
                let is_untrusted = if let Some(ac) = untrusted_gha_expr_ac() {
                    ac.is_match(expr)
                } else {
                    let lower = expr.to_ascii_lowercase();
                    UNTRUSTED_GHA_EXPRESSIONS
                        .iter()
                        .any(|pat| lower.contains(pat))
                };
                if is_untrusted {
                    matches.push(expr.to_string());
                }
            }
        }
    }
    matches
}

fn extract_workflow_triggers(root: &YamlValue) -> BTreeSet<String> {
    let mut triggers = BTreeSet::new();
    let Some(map) = root.as_mapping() else {
        return triggers;
    };

    // YAML 1.1 parsers may decode `on:` as Bool(true) or String("on").
    let on_val = map
        .get(YamlValue::String("on".to_string()))
        .or_else(|| map.get(YamlValue::Bool(true)));

    let Some(val) = on_val else {
        return triggers;
    };

    match val {
        YamlValue::String(s) => {
            triggers.insert(s.to_ascii_lowercase());
        }
        YamlValue::Sequence(seq) => {
            for item in seq {
                if let Some(s) = item.as_str() {
                    triggers.insert(s.to_ascii_lowercase());
                }
            }
        }
        YamlValue::Mapping(m) => {
            for (k, _) in m {
                if let Some(s) = k.as_str() {
                    triggers.insert(s.to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
    triggers
}

fn check_broad_permissions(perm_val: &YamlValue) -> Option<String> {
    if let Some(s) = perm_val.as_str() {
        if s.eq_ignore_ascii_case("write-all") {
            return Some("permissions: write-all".to_string());
        }
    }
    if let Some(map) = perm_val.as_mapping() {
        let mut risky = Vec::new();
        for (k, v) in map {
            let (Some(scope), Some(level)) = (k.as_str(), v.as_str()) else {
                continue;
            };
            if level.eq_ignore_ascii_case("write")
                && matches!(
                    scope.to_ascii_lowercase().as_str(),
                    "contents" | "packages" | "id-token" | "actions" | "workflows"
                )
            {
                risky.push(format!("{scope}: write"));
            }
        }
        if !risky.is_empty() {
            return Some(risky.join(", "));
        }
    }
    None
}

fn collect_yaml_strings<'a>(root: &'a YamlValue, out: &mut Vec<&'a str>) {
    let mut stack = vec![root];
    while let Some(val) = stack.pop() {
        match val {
            YamlValue::String(s) => out.push(s.as_str()),
            YamlValue::Sequence(seq) => {
                for item in seq.iter().rev() {
                    stack.push(item);
                }
            }
            YamlValue::Mapping(map) => {
                for (k, v) in map {
                    if let Some(ks) = k.as_str() {
                        out.push(ks);
                    }
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
}

/// Audits a single GitHub Actions workflow YAML file for *Clinejection*, `pull_request_target`
/// PwnRequest checkouts, shared build-cache poisoning, and Plane-A secret leakage.
pub fn audit_workflow_yaml(
    file: &str,
    content: &str,
) -> Result<Vec<QuarantineFinding>, CleanroomError> {
    if (content.len() as u64) > MAX_CLEANROOM_FILE_BYTES {
        return Err(CleanroomError::Io {
            path: PathBuf::from(file),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "workflow YAML exceeds cleanroom byte limit ({MAX_CLEANROOM_FILE_BYTES} bytes)"
                ),
            ),
        });
    }
    let mut doc: YamlValue =
        serde_yaml_ng::from_str(content).map_err(|source| CleanroomError::Yaml {
            context: file.to_string(),
            source,
        })?;
    doc.apply_merge().map_err(|source| CleanroomError::Yaml {
        context: file.to_string(),
        source,
    })?;
    let lines: Vec<&str> = content.lines().collect();
    let lower_lines: Vec<String> = lines.iter().map(|l| l.to_ascii_lowercase()).collect();
    let mut findings = Vec::new();

    let triggers = extract_workflow_triggers(&doc);
    let has_pr_target = triggers.contains("pull_request_target");
    let has_workflow_run = triggers.contains("workflow_run");
    let has_untrusted_trigger = triggers
        .iter()
        .any(|t| UNTRUSTED_WORKFLOW_TRIGGERS.contains(&t.as_str()));

    let root_map = doc.as_mapping();
    let mut wf_tainted_env: BTreeSet<String> = BTreeSet::new();
    let mut wf_env_strings: Vec<&str> = Vec::new();
    if let Some(wf_env) = root_map.and_then(|m| m.get(YamlValue::String("env".to_string()))) {
        collect_yaml_strings(wf_env, &mut wf_env_strings);
        if let Some(env_map) = wf_env.as_mapping() {
            for (ek, ev) in env_map {
                if let (Some(k), Some(v)) = (ek.as_str(), ev.as_str()) {
                    if !find_untrusted_expressions(v).is_empty() {
                        wf_tainted_env.insert(k.to_string());
                    }
                }
            }
        }
    }
    let wf_broad_perms = root_map
        .and_then(|m| m.get(YamlValue::String("permissions".to_string())))
        .and_then(check_broad_permissions);

    if let Some(ref perm_desc) = wf_broad_perms {
        if has_untrusted_trigger {
            let line = find_line_containing(&lower_lines, "permissions", 1);
            findings.push(QuarantineFinding {
                rule_id: QuarantineRuleId::WriteAllPermissionsInUntrustedWorkflow,
                severity: if perm_desc.contains("write-all") || has_pr_target {
                    Severity::Critical
                } else {
                    Severity::High
                },
                file: file.to_string(),
                line,
                job_name: None,
                message: format!(
                    "Workflow with untrusted trigger(s) grants elevated permissions ({perm_desc})"
                ),
                evidence: perm_desc.clone(),
                remediation: "Set workflow-level `permissions: read-all` or `{}` and isolate privileged steps into a Plane-B release workflow".to_string(),
            });
        }
    }

    let jobs_map = root_map
        .and_then(|m| m.get(YamlValue::String("jobs".to_string())))
        .and_then(YamlValue::as_mapping);

    if let Some(jobs) = jobs_map {
        let mut all_job_strings: Vec<&str> = Vec::new();
        for (job_key, job_val) in jobs {
            let job_name = job_key.as_str().unwrap_or("<unnamed>").to_string();
            let job_line = find_job_line(&lines, &job_name);
            let Some(job_map) = job_val.as_mapping() else {
                continue;
            };

            all_job_strings.clear();
            collect_yaml_strings(job_val, &mut all_job_strings);
            let job_is_ai =
                is_ai_agent_text(&job_name) || all_job_strings.iter().any(|&s| is_ai_agent_text(s));
            let is_plane_a_untrusted = has_untrusted_trigger || job_is_ai;

            // Track env vars bound to untrusted GitHub event expressions (workflow + job scope).
            let mut tainted_env_vars: BTreeSet<String> = wf_tainted_env.clone();
            if let Some(env_map) = job_map
                .get(YamlValue::String("env".to_string()))
                .and_then(YamlValue::as_mapping)
            {
                for (ek, ev) in env_map {
                    if let (Some(k), Some(v)) = (ek.as_str(), ev.as_str()) {
                        if !find_untrusted_expressions(v).is_empty() {
                            tainted_env_vars.insert(k.to_string());
                        }
                    }
                }
            }

            // Job-level broad permissions check on Plane-A / AI jobs.
            let job_broad_perms = job_map
                .get(YamlValue::String("permissions".to_string()))
                .and_then(check_broad_permissions);
            if let Some(ref perm_desc) = job_broad_perms {
                if is_plane_a_untrusted {
                    let line = find_line_containing(&lower_lines, "permissions", job_line);
                    findings.push(QuarantineFinding {
                        rule_id: QuarantineRuleId::WriteAllPermissionsInUntrustedWorkflow,
                        severity: if perm_desc.contains("write-all") || job_is_ai || has_pr_target {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        file: file.to_string(),
                        line,
                        job_name: Some(job_name.clone()),
                        message: format!(
                            "Plane-A/untrusted job `{job_name}` grants elevated permissions ({perm_desc})"
                        ),
                        evidence: perm_desc.clone(),
                        remediation:
                            "Restrict Plane-A job permissions to `contents: read` (zero write scopes)"
                                .to_string(),
                    });
                }
            }

            // Job-level (plus inherited workflow-level `env:`) secret leakage check in Plane-A / untrusted jobs.
            let has_write_perms = wf_broad_perms.is_some() || job_broad_perms.is_some();
            if is_plane_a_untrusted {
                if job_map
                    .get(YamlValue::String("secrets".to_string()))
                    .and_then(YamlValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("inherit"))
                {
                    let line = find_line_containing(&lower_lines, "secrets:", job_line);
                    findings.push(QuarantineFinding {
                        rule_id: QuarantineRuleId::SecretsInPlaneAJob,
                        severity: Severity::Critical,
                        file: file.to_string(),
                        line,
                        job_name: Some(job_name.clone()),
                        message: format!(
                            "Plane-A/untrusted job `{job_name}` forwards all repository secrets via `secrets: inherit`"
                        ),
                        evidence: "secrets: inherit".to_string(),
                        remediation: "Never use `secrets: inherit` in Plane-A/untrusted workflows; isolate secret-bearing steps in Plane B".to_string(),
                    });
                }

                let mut seen_secrets = BTreeSet::new();
                for &s in wf_env_strings.iter().chain(all_job_strings.iter()) {
                    if let Some(re) = secrets_expr_regex() {
                        for caps in re.captures_iter(s) {
                            if let Some(sec_name) = caps.get(1).map(|m| m.as_str()) {
                                let is_github_token = sec_name.eq_ignore_ascii_case("GITHUB_TOKEN");
                                // Flag any non-GITHUB_TOKEN secret in Plane-A, OR GITHUB_TOKEN when write perms/AI job present.
                                if (!is_github_token || has_write_perms)
                                    && seen_secrets.insert(sec_name.to_ascii_uppercase())
                                {
                                    let needle = format!("secrets.{sec_name}");
                                    let line =
                                        find_line_containing(&lower_lines, &needle, job_line);
                                    findings.push(QuarantineFinding {
                                        rule_id: QuarantineRuleId::SecretsInPlaneAJob,
                                        severity: Severity::Critical,
                                        file: file.to_string(),
                                        line,
                                        job_name: Some(job_name.clone()),
                                        message: format!(
                                            "Secret `secrets.{sec_name}` exposed in Plane-A untrusted/cognitive job `{job_name}`"
                                        ),
                                        evidence: format!("${{{{ secrets.{sec_name} }}}}"),
                                        remediation: "Remove all secrets from Plane-A cognitive/untrusted jobs; pass only a pure unified diff to an isolated Plane-B runner".to_string(),
                                    });
                                }
                            }
                        }
                    }
                    // Also check explicit sensitive secret env variable references (`NPM_TOKEN`, `AWS_*`).
                    if let Some(ac) = sensitive_secret_markers_ac() {
                        for m in ac.find_overlapping_iter(s) {
                            if let Some(&marker) =
                                SENSITIVE_SECRET_MARKERS.get(m.pattern().as_usize())
                            {
                                if seen_secrets.insert(marker.to_string()) {
                                    let line = find_line_containing(&lower_lines, marker, job_line);
                                    findings.push(QuarantineFinding {
                                        rule_id: QuarantineRuleId::SecretsInPlaneAJob,
                                        severity: Severity::Critical,
                                        file: file.to_string(),
                                        line,
                                        job_name: Some(job_name.clone()),
                                        message: format!(
                                            "Sensitive credential `{marker}` referenced inside Plane-A untrusted/cognitive job `{job_name}`"
                                        ),
                                        evidence: marker.to_string(),
                                        remediation: "Strip release/cloud credentials from Plane-A jobs and broker LLM access via keyless SPIFFE proxy".to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // Inspect each step inside the job.
            let Some(steps) = job_map
                .get(YamlValue::String("steps".to_string()))
                .and_then(YamlValue::as_sequence)
            else {
                continue;
            };

            for step in steps {
                let Some(step_map) = step.as_mapping() else {
                    continue;
                };

                let uses = step_map
                    .get(YamlValue::String("uses".to_string()))
                    .and_then(YamlValue::as_str)
                    .unwrap_or("");
                let run_cmd = step_map
                    .get(YamlValue::String("run".to_string()))
                    .and_then(YamlValue::as_str)
                    .unwrap_or("");
                let with_map = step_map
                    .get(YamlValue::String("with".to_string()))
                    .and_then(YamlValue::as_mapping);
                let step_env_map = step_map
                    .get(YamlValue::String("env".to_string()))
                    .and_then(YamlValue::as_mapping);

                let mut step_tainted_env = tainted_env_vars.clone();
                if let Some(env_m) = step_env_map {
                    for (ek, ev) in env_m {
                        if let (Some(k), Some(v)) = (ek.as_str(), ev.as_str()) {
                            if !find_untrusted_expressions(v).is_empty() {
                                step_tainted_env.insert(k.to_string());
                            }
                        }
                    }
                }

                let step_is_ai = is_ai_agent_text(uses) || is_ai_agent_text(run_cmd);

                // A. `pull_request_target` / `issue_comment` / `workflow_run` checking out untrusted PR/fork head!
                if (has_pr_target || has_workflow_run || triggers.contains("issue_comment"))
                    && uses.to_ascii_lowercase().starts_with("actions/checkout")
                {
                    if let Some(ref_val) = with_map
                        .and_then(|w| w.get(YamlValue::String("ref".to_string())))
                        .and_then(YamlValue::as_str)
                    {
                        let ref_lower = ref_val.to_ascii_lowercase();
                        if ref_lower.contains("pull_request.head")
                            || ref_lower.contains("github.head_ref")
                            || ref_lower.contains("refs/pull/")
                            || ref_lower.contains("workflow_run.head_sha")
                            || ref_lower.contains("workflow_run.head_branch")
                            || ref_lower.contains("github.event.pull_request.number")
                            || ref_lower.contains("github.event.issue.number")
                        {
                            let line = find_line_containing(&lower_lines, ref_val, job_line);
                            findings.push(QuarantineFinding {
                                rule_id: QuarantineRuleId::PullRequestTargetUntrustedCheckout,
                                severity: Severity::Critical,
                                file: file.to_string(),
                                line,
                                job_name: Some(job_name.clone()),
                                message: format!(
                                    "Workflow checks out untrusted PR/fork head (`{ref_val}`) under privileged `pull_request_target` / `issue_comment` / `workflow_run` trigger"
                                ),
                                evidence: format!("uses: {uses} / ref: {ref_val}"),
                                remediation: "Use `pull_request` for untrusted code execution or never execute checked-out PR code/scripts with write tokens or secrets".to_string(),
                            });
                        }
                    }
                }

                // B. Shared build-cache poisoning in untrusted / Plane-A jobs (*Clinejection* vector).
                if is_plane_a_untrusted {
                    let uses_lower = uses.to_ascii_lowercase();
                    let is_cache_write_action = (uses_lower.starts_with("actions/cache")
                        && !uses_lower.starts_with("actions/cache/restore"))
                        || uses_lower.contains("rust-cache")
                        || uses_lower.contains("sccache-action")
                        || uses_lower.contains("gradle/actions/setup-gradle");
                    let has_setup_cache = with_map.is_some_and(|w| {
                        w.get(YamlValue::String("cache".to_string()))
                            .is_some_and(|v| match v {
                                YamlValue::Bool(b) => *b,
                                YamlValue::String(s) => {
                                    let t = s.trim();
                                    !t.is_empty() && !t.eq_ignore_ascii_case("false")
                                }
                                _ => false,
                            })
                            || w.get(YamlValue::String("cache-to".to_string()))
                                .is_some_and(|v| match v {
                                    YamlValue::Null => false,
                                    YamlValue::Bool(b) => *b,
                                    YamlValue::String(s) => !s.trim().is_empty(),
                                    _ => true,
                                })
                    });
                    if is_cache_write_action || has_setup_cache {
                        let needle = if !uses.is_empty() { uses } else { "cache" };
                        let line = find_line_containing(&lower_lines, needle, job_line);
                        findings.push(QuarantineFinding {
                            rule_id: QuarantineRuleId::SharedCachePoisoning,
                            severity: if has_pr_target || job_is_ai {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            file: file.to_string(),
                            line,
                            job_name: Some(job_name.clone()),
                            message: format!(
                                "Plane-A/untrusted job `{job_name}` writes to a shared CI build cache via `{needle}` (Clinejection cache-poisoning vector)"
                            ),
                            evidence: needle.to_string(),
                            remediation: "Disable cache writes in Plane-A untrusted/AI jobs (zero shared cache between Plane A and Plane B)".to_string(),
                        });
                    }
                }

                // C. Untrusted expression interpolation in `run:` blocks or AI coding agent invocations.
                if !run_cmd.is_empty() {
                    let mut untrusted_exprs = find_untrusted_expressions(run_cmd);
                    untrusted_exprs
                        .extend(find_tainted_env_expressions(run_cmd, &step_tainted_env));
                    for expr in &untrusted_exprs {
                        let line = find_line_containing(&lower_lines, expr, job_line);
                        if step_is_ai || job_is_ai {
                            findings.push(QuarantineFinding {
                                rule_id: QuarantineRuleId::UntrustedExpressionInAiAgent,
                                severity: Severity::Critical,
                                file: file.to_string(),
                                line,
                                job_name: Some(job_name.clone()),
                                message: format!(
                                    "Untrusted GitHub event expression `{expr}` flows directly into AI coding agent step in job `{job_name}` (Clinejection)"
                                ),
                                evidence: format!("${{{{ {expr} }}}}"),
                                remediation: "Pass untrusted text only as TR39-sanitized data into a zero-secret, zero-cache Plane-A sandbox".to_string(),
                            });
                        } else {
                            findings.push(QuarantineFinding {
                                rule_id: QuarantineRuleId::UntrustedExpressionInShell,
                                severity: Severity::Critical,
                                file: file.to_string(),
                                line,
                                job_name: Some(job_name.clone()),
                                message: format!(
                                    "Untrusted GitHub event expression `{expr}` interpolated directly into shell `run:` script"
                                ),
                                evidence: format!("${{{{ {expr} }}}}"),
                                remediation: "Never interpolate untrusted `${{ github.event.* }}` into `run:`; bind via quoted env var and sanitize".to_string(),
                            });
                        }
                    }

                    // Also catch indirect env var propagation into AI coding agents (`claude -p "$ISSUE_TITLE"`).
                    if step_is_ai && untrusted_exprs.is_empty() {
                        for var in &step_tainted_env {
                            let dollar_var = format!("${var}");
                            let braced_var = format!("${{{var}}}");
                            if run_cmd.contains(&dollar_var) || run_cmd.contains(&braced_var) {
                                let line = find_line_containing(&lower_lines, var, job_line);
                                findings.push(QuarantineFinding {
                                    rule_id: QuarantineRuleId::UntrustedExpressionInAiAgent,
                                    severity: Severity::Critical,
                                    file: file.to_string(),
                                    line,
                                    job_name: Some(job_name.clone()),
                                    message: format!(
                                        "Untrusted issue/PR/comment env variable `${var}` passed into AI coding agent command in job `{job_name}`"
                                    ),
                                    evidence: dollar_var,
                                    remediation: "Quarantine AI agent execution inside a zero-secret, zero-cache Plane-A sandbox with TR39 sanitization".to_string(),
                                });
                            }
                        }
                    }

                    // Remote pipe-to-shell inside CI `run:`.
                    if let Some(re) = pipe_to_shell_regex() {
                        for m in re.find_iter(run_cmd) {
                            let line = find_line_containing(&lower_lines, m.as_str(), job_line);
                            findings.push(QuarantineFinding {
                                rule_id: QuarantineRuleId::RemoteScriptPipeExecution,
                                severity: Severity::Critical,
                                file: file.to_string(),
                                line,
                                job_name: Some(job_name.clone()),
                                message: "Unverified remote script piped directly into shell inside CI step".to_string(),
                                evidence: m.as_str().to_string(),
                                remediation: "Pin installer artifacts by SHA-256 digest instead of piping curl/wget to sh".to_string(),
                            });
                        }
                    }
                }

                // D. Untrusted expressions in `with:` inputs (e.g. `actions/github-script` or AI action `prompt:`).
                if let Some(w_map) = with_map {
                    for (wk, wv) in w_map {
                        let (Some(key), Some(val)) = (wk.as_str(), wv.as_str()) else {
                            continue;
                        };
                        let key_lower = key.to_ascii_lowercase();
                        let mut untrusted_exprs = find_untrusted_expressions(val);
                        untrusted_exprs
                            .extend(find_tainted_env_expressions(val, &step_tainted_env));
                        for expr in untrusted_exprs {
                            let line = find_line_containing(&lower_lines, &expr, job_line);
                            if step_is_ai || key_lower.contains("prompt") {
                                findings.push(QuarantineFinding {
                                    rule_id: QuarantineRuleId::UntrustedExpressionInAiAgent,
                                    severity: Severity::Critical,
                                    file: file.to_string(),
                                    line,
                                    job_name: Some(job_name.clone()),
                                    message: format!(
                                        "Untrusted expression `{expr}` injected into AI agent input `{key}`"
                                    ),
                                    evidence: format!("{key}: ${{{{ {expr} }}}}"),
                                    remediation: "Isolate AI prompt ingestion inside zero-secret Plane-A sandbox and sanitize via TR39".to_string(),
                                });
                            } else if key_lower == "script"
                                || uses.to_ascii_lowercase().contains("github-script")
                            {
                                findings.push(QuarantineFinding {
                                    rule_id: QuarantineRuleId::UntrustedExpressionInShell,
                                    severity: Severity::Critical,
                                    file: file.to_string(),
                                    line,
                                    job_name: Some(job_name.clone()),
                                    message: format!(
                                        "Untrusted expression `{expr}` interpolated directly into `{uses}` script input"
                                    ),
                                    evidence: format!("{key}: ${{{{ {expr} }}}}"),
                                    remediation: "Read event fields from the `context.payload` JS object rather than `${{ ... }}` interpolation".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    sort_findings(&mut findings);
    Ok(findings)
}

/// Audits a `Dockerfile` for baked secrets, unverified remote script execution, and unsafe installs.
#[must_use]
pub fn audit_dockerfile(file: &str, content: &str) -> Vec<QuarantineFinding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(re) = dockerfile_secret_regex() {
            if re.is_match(trimmed) {
                findings.push(QuarantineFinding {
                    rule_id: QuarantineRuleId::SecretBakedInDockerfile,
                    severity: Severity::High,
                    file: file.to_string(),
                    line: line_no,
                    job_name: None,
                    message: "Credential or secret passed via Dockerfile ARG/ENV (leaks into image history/layers)".to_string(),
                    evidence: trimmed.chars().take(100).collect(),
                    remediation: "Use BuildKit `--mount=type=secret` in Plane-B builds and never bake tokens into ARG/ENV".to_string(),
                });
            }
        }

        if let Some(re) = pipe_to_shell_regex() {
            if let Some(m) = re.find(trimmed) {
                findings.push(QuarantineFinding {
                    rule_id: QuarantineRuleId::RemoteScriptPipeExecution,
                    severity: Severity::Critical,
                    file: file.to_string(),
                    line: line_no,
                    job_name: None,
                    message: "Dockerfile pipes remote download directly into a shell".to_string(),
                    evidence: m.as_str().to_string(),
                    remediation: "Download artifact, verify SHA-256 checksum, then execute"
                        .to_string(),
                });
            }
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("npm install")
            && !lower.contains("--ignore-scripts")
            && !lower.contains("npm ci")
        {
            findings.push(QuarantineFinding {
                rule_id: QuarantineRuleId::UnsafeCiInstallScript,
                severity: Severity::Medium,
                file: file.to_string(),
                line: line_no,
                job_name: None,
                message: "Dockerfile runs `npm install` without lockfile (`npm ci`) or `--ignore-scripts`".to_string(),
                evidence: trimmed.chars().take(100).collect(),
                remediation: "Use `npm ci --ignore-scripts` with verified lockfile and WASI postinstall isolation".to_string(),
            });
        }
    }
    sort_findings(&mut findings);
    findings
}

/// Audits a `Makefile` or CI shell script for *AIShellJack* / *Clinejection* patterns,
/// remote pipe-to-shell execution, and secret exposure next to AI coding agents.
#[must_use]
pub fn audit_makefile_or_script(file: &str, content: &str) -> Vec<QuarantineFinding> {
    let mut findings = Vec::new();
    let file_uses_ai_agent = is_ai_agent_text(content);

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(re) = pipe_to_shell_regex() {
            if let Some(m) = re.find(trimmed) {
                findings.push(QuarantineFinding {
                    rule_id: QuarantineRuleId::RemoteScriptPipeExecution,
                    severity: Severity::Critical,
                    file: file.to_string(),
                    line: line_no,
                    job_name: None,
                    message: "Build/CI script pipes remote download directly into a shell"
                        .to_string(),
                    evidence: m.as_str().to_string(),
                    remediation: "Verify downloaded scripts against pinned SHA-256 digests"
                        .to_string(),
                });
            }
        }

        if is_ai_agent_text(trimmed) {
            if let Some(re) = untrusted_env_var_regex() {
                if let Some(m) = re.find(trimmed) {
                    findings.push(QuarantineFinding {
                        rule_id: QuarantineRuleId::UntrustedExpressionInAiAgent,
                        severity: Severity::Critical,
                        file: file.to_string(),
                        line: line_no,
                        job_name: None,
                        message: format!(
                            "Untrusted issue/PR/comment variable `{}` flows into AI agent invocation in `{file}`",
                            m.as_str()
                        ),
                        evidence: trimmed.chars().take(100).collect(),
                        remediation: "Sanitize untrusted inputs with TR39 and execute AI agents strictly inside zero-secret Plane-A sandboxes".to_string(),
                    });
                }
            }
        }

        if file_uses_ai_agent {
            if let Some(ac) = sensitive_secret_markers_ac() {
                if let Some(m) = ac.find(trimmed) {
                    if let Some(&marker) = SENSITIVE_SECRET_MARKERS.get(m.pattern().as_usize()) {
                        findings.push(QuarantineFinding {
                            rule_id: QuarantineRuleId::SecretsInPlaneAJob,
                            severity: Severity::Critical,
                            file: file.to_string(),
                            line: line_no,
                            job_name: None,
                            message: format!(
                                "Sensitive credential `{marker}` present in CI/build script that invokes an AI coding agent"
                            ),
                            evidence: trimmed.chars().take(100).collect(),
                            remediation: "Separate Plane-A AI execution from Plane-B secret-bearing build/publish scripts".to_string(),
                        });
                    }
                }
            }
        }
    }

    sort_findings(&mut findings);
    findings
}

pub(crate) fn classify_ci_file(rel_path: &str) -> Option<CiFileKind> {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    if (lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
    {
        return Some(CiFileKind::GithubWorkflow);
    }
    if file_name == "dockerfile"
        || file_name.starts_with("dockerfile.")
        || file_name.ends_with(".dockerfile")
    {
        return Some(CiFileKind::Dockerfile);
    }
    if file_name == "makefile"
        || file_name.ends_with(".mk")
        || file_name == "jenkinsfile"
        || ((lower.starts_with("ci/")
            || lower.starts_with("scripts/")
            || lower.starts_with(".github/"))
            && file_name.ends_with(".sh"))
    {
        return Some(CiFileKind::MakefileOrScript);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CiFileKind {
    GithubWorkflow,
    Dockerfile,
    MakefileOrScript,
}

fn sort_findings(findings: &mut [QuarantineFinding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
}

fn audit_indexed_ci_file(
    entry: &IndexedCiFile,
) -> Result<(String, Vec<QuarantineFinding>), CleanroomError> {
    let content = read_to_string_checked(&entry.abs_path)?;
    let findings = match entry.kind {
        CiFileKind::GithubWorkflow => audit_workflow_yaml(&entry.rel_path, &content)?,
        CiFileKind::Dockerfile => audit_dockerfile(&entry.rel_path, &content),
        CiFileKind::MakefileOrScript => audit_makefile_or_script(&entry.rel_path, &content),
    };
    Ok((entry.rel_path.clone(), findings))
}

/// Audits all CI/build files previously classified by [`CleanroomRepoIndex`] in parallel,
/// returning a deterministic [`QuarantineReport`].
pub fn audit_repo_ci_with_index(
    index: &CleanroomRepoIndex,
) -> Result<QuarantineReport, CleanroomError> {
    let targets = index.ci_files();
    let per_file: Vec<(String, Vec<QuarantineFinding>)> = if targets.len() <= 1 {
        let mut out = Vec::with_capacity(targets.len());
        for entry in targets {
            out.push(audit_indexed_ci_file(entry)?);
        }
        out
    } else {
        targets
            .par_iter()
            .map(audit_indexed_ci_file)
            .collect::<Result<Vec<_>, CleanroomError>>()?
    };

    let mut scanned_files = Vec::with_capacity(per_file.len());
    let mut findings = Vec::new();
    for (rel_str, file_findings) in per_file {
        scanned_files.push(rel_str);
        findings.extend(file_findings);
    }

    scanned_files.sort();
    sort_findings(&mut findings);

    Ok(QuarantineReport {
        scanned_files,
        clean: findings.is_empty(),
        findings,
    })
}

/// Walks `repo_root` and audits all GitHub Actions workflows, Dockerfiles, Makefiles,
/// and CI shell scripts for Two-Plane Quarantine violations.
pub fn audit_repo_ci(repo_root: &Path) -> Result<QuarantineReport, CleanroomError> {
    let index = CleanroomRepoIndex::walk(repo_root, &[], &[])?;
    audit_repo_ci_with_index(&index)
}
