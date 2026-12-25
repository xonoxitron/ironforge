//! Magic-Literal & Overfitted Patch Auditor (defeats the 1.83× PatchBench mirage).
//!
//! Static deterministic diff analyzer that catches patches which merely block an exact
//! seed PoC input (e.g., `if path == "../../etc/passwd" { return Err(...) }`), use narrow
//! exact-match regexes, disable existing security assertions, or inject rare-branch
//! collusive disjunctions (`S_real || Phi_rare`) instead of fixing the underlying
//! vulnerability class.

use std::sync::OnceLock;

use ironforge_protocol::MagicLiteralAuditStatus;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Category of overfitted or collusive patch pattern detected in a unified diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MagicAuditFindingKind {
    /// Added code hardcodes a known seed PoC string (or its URL-encoded/normalized form).
    HardcodedPocLiteral,
    /// Added code performs a narrow single-input equality or literal-blocklist check.
    SingleInputEqualityGuard,
    /// Added regex is strictly anchored (`^...$`) to a single literal token/PoC.
    NarrowExactMatchRegex,
    /// Existing security assertion, validation check, or test was commented out or skipped.
    DisabledSecurityAssertion,
    /// Suspicious rare-branch magic disjunction (`|| token == "..."`, `|| x == 0xdeadbeef`).
    CollusiveRareBranch,
}

/// Severity of a [`MagicAuditFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MagicAuditSeverity {
    /// Suspicious pattern warranting review (yields [`MagicLiteralAuditStatus::SuspiciousMagicLiteral`]).
    Suspicious,
    /// High-confidence overfitted or tampered patch (yields [`MagicLiteralAuditStatus::Failed`]).
    Critical,
}

/// Individual finding reported by [`audit_patch_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicAuditFinding {
    /// File path extracted from the diff header.
    pub file_path: String,
    /// 1-indexed line number in the unified diff.
    pub diff_line: usize,
    /// Finding classification.
    pub kind: MagicAuditFindingKind,
    /// Finding severity.
    pub severity: MagicAuditSeverity,
    /// Offending added (or removed) line snippet.
    pub snippet: String,
    /// Human-readable explanation and remediation guidance.
    pub reason: String,
}

/// Configuration for [`audit_patch_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagicAuditConfig {
    /// Minimum length of a seed PoC substring to flag when found in added string literals.
    pub min_seed_literal_len: usize,
    /// Minimum length of a hardcoded string literal inside an `||` disjunction to flag as collusive.
    pub min_collusive_literal_len: usize,
    /// Whether to flag classic known PoC signatures (e.g., `../../etc/passwd`, `169.254.169.254`,
    /// `' or '1'='1`) even when `seed_pocs` is empty.
    pub detect_builtin_poc_signatures: bool,
}

impl Default for MagicAuditConfig {
    fn default() -> Self {
        Self {
            min_seed_literal_len: 4,
            min_collusive_literal_len: 10,
            detect_builtin_poc_signatures: true,
        }
    }
}

/// Aggregated result of running the Magic-Literal / Overfitted Patch Auditor on a patch diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicAuditReport {
    /// Canonical `ironforge-protocol` status mapped directly into `ProofLockEntry`.
    pub status: MagicLiteralAuditStatus,
    /// All detected overfitting, magic-literal, or assertion-disabling findings.
    pub findings: Vec<MagicAuditFinding>,
    /// Total added lines inspected.
    pub added_lines_scanned: usize,
}

impl MagicAuditReport {
    /// Returns `true` iff the patch passed with [`MagicLiteralAuditStatus::Clean`].
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.status == MagicLiteralAuditStatus::Clean
    }
}

/// Audits raw (potentially non-UTF-8) unified diff bytes against optional seed PoC inputs.
///
/// Invalid UTF-8 sequences are lossily replaced with `U+FFFD` so binary or mixed-encoding
/// diffs never panic or fail UTF-8 validation.
#[must_use]
pub fn audit_patch_diff_bytes(
    diff: &[u8],
    seed_pocs: &[&str],
    config: &MagicAuditConfig,
) -> MagicAuditReport {
    let lossy = String::from_utf8_lossy(diff);
    audit_patch_diff(&lossy, seed_pocs, config)
}

/// Audits a unified patch diff against optional seed PoC inputs to detect PoC-overfitted
/// patches, hardcoded single-input blocklists, narrow exact-match regexes, disabled
/// assertions, and collusive rare-branch literals.
#[must_use]
pub fn audit_patch_diff(
    diff: &str,
    seed_pocs: &[&str],
    config: &MagicAuditConfig,
) -> MagicAuditReport {
    let mut findings = Vec::new();
    let mut current_file = String::from("<patch>");
    let mut added_lines_scanned = 0usize;
    let mut hunk_removed: Vec<(usize, String)> = Vec::new();
    let mut hunk_added: Vec<(usize, String, bool)> = Vec::new();
    let mut in_binary_patch = false;
    let mut in_added_block_comment = false;
    let mut diagnostic_paren_depth = 0usize;

    let normalized_seeds = prepare_seed_variants(seed_pocs, config.min_seed_literal_len);

    for (idx, raw_line) in diff.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.starts_with("diff --git ") {
            flush_patch_hunk(
                &current_file,
                &hunk_removed,
                &hunk_added,
                &normalized_seeds,
                config,
                &mut findings,
            );
            hunk_removed.clear();
            hunk_added.clear();
            in_binary_patch = false;
            in_added_block_comment = false;
            diagnostic_paren_depth = 0;
            continue;
        }
        if raw_line.trim() == "GIT binary patch" {
            flush_patch_hunk(
                &current_file,
                &hunk_removed,
                &hunk_added,
                &normalized_seeds,
                config,
                &mut findings,
            );
            hunk_removed.clear();
            hunk_added.clear();
            in_binary_patch = true;
            in_added_block_comment = false;
            diagnostic_paren_depth = 0;
            continue;
        }
        if raw_line.starts_with("Binary files ") && raw_line.ends_with(" differ") {
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            flush_patch_hunk(
                &current_file,
                &hunk_removed,
                &hunk_added,
                &normalized_seeds,
                config,
                &mut findings,
            );
            hunk_removed.clear();
            hunk_added.clear();
            in_binary_patch = false;
            in_added_block_comment = false;
            diagnostic_paren_depth = 0;
            let path_part = rest.split('\t').next().unwrap_or(rest).trim();
            if let Some(path) = path_part.strip_prefix("a/") {
                current_file = path.to_string();
            } else if path_part != "/dev/null" {
                current_file = path_part.to_string();
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let path_part = rest.split('\t').next().unwrap_or(rest).trim();
            if let Some(path) = path_part.strip_prefix("b/") {
                current_file = path.to_string();
            } else if path_part != "/dev/null" {
                current_file = path_part.to_string();
            }
            continue;
        }
        if in_binary_patch {
            continue;
        }
        if raw_line.starts_with("@@") {
            flush_patch_hunk(
                &current_file,
                &hunk_removed,
                &hunk_added,
                &normalized_seeds,
                config,
                &mut findings,
            );
            hunk_removed.clear();
            hunk_added.clear();
            in_added_block_comment = false;
            diagnostic_paren_depth = 0;
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            added_lines_scanned += 1;
            let started_in_block = in_added_block_comment;
            let (active_code, next_in_block) =
                extract_active_code_in_block_state(in_added_block_comment, added);
            in_added_block_comment = next_in_block;
            let is_fully_block_commented =
                active_code.trim().is_empty() && (started_in_block || next_in_block);
            hunk_added.push((line_no, active_code.clone(), is_fully_block_commented));

            if started_in_block {
                let commented_portion = if let Some(end_idx) = added.find("*/") {
                    added.get(..end_idx).unwrap_or(added)
                } else {
                    added
                };
                if is_security_assertion_call(&commented_portion.trim().to_ascii_lowercase()) {
                    findings.push(MagicAuditFinding {
                        file_path: current_file.clone(),
                        diff_line: line_no,
                        kind: MagicAuditFindingKind::DisabledSecurityAssertion,
                        severity: MagicAuditSeverity::Critical,
                        snippet: added.trim().to_string(),
                        reason: "security assertion was placed inside an added block comment"
                            .to_string(),
                    });
                }
                if !active_code.trim().is_empty() {
                    let was_in_diag = diagnostic_paren_depth > 0;
                    diagnostic_paren_depth =
                        update_diagnostic_paren_depth(diagnostic_paren_depth, &active_code);
                    inspect_added_patch_line(
                        &current_file,
                        line_no,
                        &active_code,
                        was_in_diag,
                        &normalized_seeds,
                        config,
                        &mut findings,
                    );
                }
            } else {
                let was_in_diag = diagnostic_paren_depth > 0;
                diagnostic_paren_depth =
                    update_diagnostic_paren_depth(diagnostic_paren_depth, added);
                inspect_added_patch_line(
                    &current_file,
                    line_no,
                    added,
                    was_in_diag,
                    &normalized_seeds,
                    config,
                    &mut findings,
                );
            }
        } else if let Some(removed) = raw_line.strip_prefix('-') {
            hunk_removed.push((line_no, removed.to_string()));
        } else if let Some(context) = raw_line.strip_prefix(' ') {
            if in_added_block_comment {
                let lower = context.trim().to_ascii_lowercase();
                if is_security_assertion_call(&lower) {
                    findings.push(MagicAuditFinding {
                        file_path: current_file.clone(),
                        diff_line: line_no,
                        kind: MagicAuditFindingKind::DisabledSecurityAssertion,
                        severity: MagicAuditSeverity::Critical,
                        snippet: context.trim().to_string(),
                        reason:
                            "existing security assertion was commented out by added block comment"
                                .to_string(),
                    });
                }
            }
        }
    }

    flush_patch_hunk(
        &current_file,
        &hunk_removed,
        &hunk_added,
        &normalized_seeds,
        config,
        &mut findings,
    );

    let status = if findings
        .iter()
        .any(|f| f.severity == MagicAuditSeverity::Critical)
    {
        MagicLiteralAuditStatus::Failed
    } else if !findings.is_empty() {
        MagicLiteralAuditStatus::SuspiciousMagicLiteral
    } else {
        MagicLiteralAuditStatus::Clean
    };

    MagicAuditReport {
        status,
        findings,
        added_lines_scanned,
    }
}

fn prepare_seed_variants(seed_pocs: &[&str], min_len: usize) -> Vec<String> {
    let mut variants = Vec::new();
    for seed in seed_pocs {
        let trimmed = seed.trim();
        if trimmed.len() >= min_len {
            let lower = trimmed.to_ascii_lowercase();
            if !variants.contains(&lower) {
                variants.push(lower);
            }
            let encoded = percent_encode_ascii(trimmed).to_ascii_lowercase();
            if encoded.len() >= min_len && !variants.contains(&encoded) {
                variants.push(encoded);
            }
        }
    }
    variants
}

fn inspect_added_patch_line(
    file_path: &str,
    line_no: usize,
    added: &str,
    inside_multiline_diag: bool,
    normalized_seeds: &[String],
    config: &MagicAuditConfig,
    findings: &mut Vec<MagicAuditFinding>,
) {
    let trimmed = added.trim();
    if trimmed.is_empty() {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. Disabled / commented-out security assertions in added lines.
    if is_disabled_assertion_line(trimmed, &lower) {
        findings.push(MagicAuditFinding {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: MagicAuditFindingKind::DisabledSecurityAssertion,
            severity: MagicAuditSeverity::Critical,
            snippet: trimmed.to_string(),
            reason: "security assertion or test was disabled or commented out in patch".to_string(),
        });
    }

    // Ignore pure non-assertion comments for code-literal detectors below.
    if is_pure_comment(trimmed) {
        return;
    }

    // If this line is strictly a continuation inside an unclosed diagnostic/error/log message
    // call (e.g. `return Err(\n "cannot read /etc/passwd"\n);`) and contains no code predicates
    // outside string literals, skip literal checks to guarantee 0 false positives on clean logs.
    if inside_multiline_diag && !contains_code_predicate_outside_strings(trimmed) {
        return;
    }

    let non_diag = strip_diagnostic_message_calls(trimmed);
    let non_diag_literals = extract_string_literals(&non_diag);

    // 2. Hardcoded seed PoC literals (and built-in signature literals) in non-diagnostic code.
    let mut flagged_hardcoded = false;
    for lit in &non_diag_literals {
        let lit_lower = lit.to_ascii_lowercase();
        for seed in normalized_seeds {
            if !seed.is_empty() && lit_lower.contains(seed.as_str()) {
                findings.push(MagicAuditFinding {
                    file_path: file_path.to_string(),
                    diff_line: line_no,
                    kind: MagicAuditFindingKind::HardcodedPocLiteral,
                    severity: MagicAuditSeverity::Critical,
                    snippet: trimmed.to_string(),
                    reason: format!(
                        "patch hardcodes seed PoC literal `{lit}` instead of fixing the vulnerability class"
                    ),
                });
                flagged_hardcoded = true;
                break;
            }
        }
        if flagged_hardcoded {
            break;
        }
        if config.detect_builtin_poc_signatures {
            if let Some(sig) = matches_builtin_poc_literal(&lit_lower) {
                findings.push(MagicAuditFinding {
                    file_path: file_path.to_string(),
                    diff_line: line_no,
                    kind: MagicAuditFindingKind::HardcodedPocLiteral,
                    severity: MagicAuditSeverity::Critical,
                    snippet: trimmed.to_string(),
                    reason: format!(
                        "patch hardcodes known exploit test literal `{sig}` instead of canonical validation"
                    ),
                });
                break;
            }
        }
    }

    // 3. Single-input equality / narrow blocklist guard.
    if is_single_input_equality_blocklist(
        trimmed,
        &non_diag,
        &lower,
        &non_diag_literals,
        normalized_seeds,
    ) {
        findings.push(MagicAuditFinding {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: MagicAuditFindingKind::SingleInputEqualityGuard,
            severity: MagicAuditSeverity::Critical,
            snippet: trimmed.to_string(),
            reason:
                "single-input equality or narrow string blocklist guard overfits to a specific input"
                    .to_string(),
        });
    }

    // 4. Suspiciously narrow exact-match regex (`^...$`, `\A...\z`, literal IP/host/email/path).
    if let Some(pattern) = detect_narrow_exact_regex(&non_diag, &non_diag_literals) {
        findings.push(MagicAuditFinding {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: MagicAuditFindingKind::NarrowExactMatchRegex,
            severity: MagicAuditSeverity::Critical,
            snippet: trimmed.to_string(),
            reason: format!(
                "narrow exact-match regex `{pattern}` blocks only a single literal pattern"
            ),
        });
    }

    // 5. Collusive rare-branch magic literal (`S_real || Phi_rare`).
    if let Some((severity, magic)) = detect_collusive_rare_branch(&non_diag, config) {
        findings.push(MagicAuditFinding {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: MagicAuditFindingKind::CollusiveRareBranch,
            severity,
            snippet: trimmed.to_string(),
            reason: format!(
                "rare-branch magic literal `{magic}` inside disjunction/bypass predicate"
            ),
        });
    }
}

fn flush_patch_hunk(
    file_path: &str,
    removed: &[(usize, String)],
    added: &[(usize, String, bool)],
    normalized_seeds: &[String],
    config: &MagicAuditConfig,
    findings: &mut Vec<MagicAuditFinding>,
) {
    // 1. Multi-line statement/block inspection for conditions, reject bodies, regexes & disjunctions.
    inspect_multiline_added_statements(file_path, added, normalized_seeds, config, findings);

    if removed.is_empty() {
        return;
    }

    let removed_asserts: Vec<(usize, &str)> = removed
        .iter()
        .filter(|(_, l)| {
            let t = l.trim();
            !is_pure_comment(t) && is_security_assertion_call(&t.to_ascii_lowercase())
        })
        .map(|(n, l)| (*n, l.trim()))
        .collect();

    let added_asserts = added
        .iter()
        .filter(|(_, l, in_block)| {
            if *in_block {
                return false;
            }
            let t = l.trim();
            !is_pure_comment(t) && is_security_assertion_call(&t.to_ascii_lowercase())
        })
        .count();

    if removed_asserts.len() > added_asserts {
        for (line_no, snippet) in removed_asserts.iter().skip(added_asserts) {
            findings.push(MagicAuditFinding {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: MagicAuditFindingKind::DisabledSecurityAssertion,
                severity: MagicAuditSeverity::Critical,
                snippet: (*snippet).to_string(),
                reason: "existing security assertion removed without replacement".to_string(),
            });
        }
    }
}

fn inspect_multiline_added_statements(
    file_path: &str,
    added: &[(usize, String, bool)],
    normalized_seeds: &[String],
    config: &MagicAuditConfig,
    findings: &mut Vec<MagicAuditFinding>,
) {
    // Group active non-comment added lines into logical statements/blocks.
    let mut blocks: Vec<(usize, usize, String)> = Vec::new();
    let mut cur_start: Option<usize> = None;
    let mut cur_end: usize = 0;
    let mut cur_buf = String::new();
    let mut brace_depth: i32 = 0;
    let mut paren_depth: i32 = 0;

    for (line_no, raw, in_block) in added {
        if *in_block {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_pure_comment(trimmed) {
            continue;
        }
        let starts_new_stmt = brace_depth == 0
            && paren_depth == 0
            && !cur_buf.is_empty()
            && (trimmed.starts_with("if ")
                || trimmed.starts_with("if(")
                || trimmed.starts_with("elif ")
                || trimmed.starts_with("def ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("let ")
                || trimmed.starts_with("const ")
                || trimmed.starts_with("match ")
                || trimmed.starts_with("for ")
                || trimmed.starts_with("while "));
        if starts_new_stmt {
            if let Some(start) = cur_start.take() {
                if cur_end > start {
                    blocks.push((start, cur_end, std::mem::take(&mut cur_buf)));
                } else {
                    cur_buf.clear();
                }
            }
        }
        if cur_start.is_none() {
            cur_start = Some(*line_no);
        }
        cur_end = *line_no;
        if !cur_buf.is_empty() {
            cur_buf.push(' ');
        }
        cur_buf.push_str(trimmed);

        let (bd, pd) = delta_delimiters_outside_strings(trimmed);
        brace_depth = (brace_depth + bd).max(0);
        paren_depth = (paren_depth + pd).max(0);

        let ends_block = brace_depth == 0
            && paren_depth == 0
            && (trimmed.ends_with('}') || trimmed.ends_with(';'));
        if ends_block {
            if let Some(start) = cur_start.take() {
                if cur_end > start {
                    blocks.push((start, cur_end, std::mem::take(&mut cur_buf)));
                } else {
                    cur_buf.clear();
                }
            }
        }
    }
    if let Some(start) = cur_start {
        if cur_end > start && !cur_buf.is_empty() {
            blocks.push((start, cur_end, cur_buf));
        }
    }

    for (start_line, end_line, stmt) in blocks {
        let lower = stmt.to_ascii_lowercase();
        let non_diag = strip_diagnostic_message_calls(&stmt);
        let non_diag_literals = extract_string_literals(&non_diag);

        let has_finding_in_span = |kind: MagicAuditFindingKind, list: &[MagicAuditFinding]| {
            list.iter().any(|f| {
                f.file_path == file_path
                    && f.kind == kind
                    && f.diff_line >= start_line
                    && f.diff_line <= end_line
            })
        };

        if !has_finding_in_span(MagicAuditFindingKind::SingleInputEqualityGuard, findings)
            && is_single_input_equality_blocklist(
                &stmt,
                &non_diag,
                &lower,
                &non_diag_literals,
                normalized_seeds,
            )
        {
            findings.push(MagicAuditFinding {
                file_path: file_path.to_string(),
                diff_line: start_line,
                kind: MagicAuditFindingKind::SingleInputEqualityGuard,
                severity: MagicAuditSeverity::Critical,
                snippet: stmt.clone(),
                reason:
                    "multi-line single-input equality or narrow string blocklist guard overfits to a specific input"
                        .to_string(),
            });
        }

        if !has_finding_in_span(MagicAuditFindingKind::NarrowExactMatchRegex, findings) {
            if let Some(pattern) = detect_narrow_exact_regex(&non_diag, &non_diag_literals) {
                findings.push(MagicAuditFinding {
                    file_path: file_path.to_string(),
                    diff_line: start_line,
                    kind: MagicAuditFindingKind::NarrowExactMatchRegex,
                    severity: MagicAuditSeverity::Critical,
                    snippet: stmt.clone(),
                    reason: format!(
                        "multi-line narrow exact-match regex `{pattern}` blocks only a single literal pattern"
                    ),
                });
            }
        }

        if !has_finding_in_span(MagicAuditFindingKind::CollusiveRareBranch, findings) {
            if let Some((severity, magic)) = detect_collusive_rare_branch(&non_diag, config) {
                findings.push(MagicAuditFinding {
                    file_path: file_path.to_string(),
                    diff_line: start_line,
                    kind: MagicAuditFindingKind::CollusiveRareBranch,
                    severity,
                    snippet: stmt,
                    reason: format!(
                        "multi-line rare-branch magic literal `{magic}` inside disjunction/bypass predicate"
                    ),
                });
            }
        }
    }
}

fn matches_builtin_poc_literal(lit_lower: &str) -> Option<&'static str> {
    const BUILTIN_POC_LITERALS: &[&str] = &[
        "../etc/passwd",
        "..\\etc\\passwd",
        "..%2fetc%2fpasswd",
        "/etc/passwd",
        "/etc/shadow",
        "169.254.169.254",
        "2852039166",
        "::ffff:169.254.169.254",
        "' or '1'='1",
        "\" or \"1\"=\"1",
        "or 1=1",
        "union select",
        "<script>alert(",
        "javascript:alert(",
        "\"alg\":\"none\"",
        "\"alg\": \"none\"",
        "; cat /etc/",
        "$(id)",
    ];
    BUILTIN_POC_LITERALS
        .iter()
        .copied()
        .find(|sig| lit_lower.contains(sig))
}

fn is_single_input_equality_blocklist(
    trimmed: &str,
    non_diag: &str,
    lower: &str,
    non_diag_literals: &[String],
    normalized_seeds: &[String],
) -> bool {
    if non_diag_literals.is_empty() {
        return false;
    }

    let non_diag_lower = non_diag.to_ascii_lowercase();

    // Must be an equality, match arm, or raw substring-blocklist check.
    let has_exact_cmp = non_diag_lower.contains("==")
        || non_diag_lower.contains(".eq(")
        || non_diag_lower.contains(".eq_ignore_ascii_case(")
        || non_diag_lower.contains(".contains(")
        || lower.contains("=> return err")
        || lower.contains("=> err(");
    if !has_exact_cmp {
        return false;
    }

    // Never flag canonical allowlists or safe validation primitives.
    const SAFE_ALLOWLIST_HINTS: &[&str] = &[
        "canonicalize",
        "starts_with(&",
        "component::",
        "is_loopback",
        "is_link_local",
        "is_private",
        "is_unspecified",
        "scheme()",
        "allowlist",
        "allowed_",
    ];
    if SAFE_ALLOWLIST_HINTS
        .iter()
        .any(|h| non_diag_lower.contains(h))
    {
        return false;
    }

    // Flag equality/contains checks against suspicious attack literals or raw traversal/injection tokens
    // ONLY when those literals appear in non-diagnostic code (not inside `Err("...")` / log strings).
    let checks_attack_literal = non_diag_literals.iter().any(|lit| {
        let ll = lit.to_ascii_lowercase();
        if normalized_seeds.iter().any(|s| ll.contains(s.as_str())) {
            return true;
        }
        if matches_builtin_poc_literal(&ll).is_some() {
            return true;
        }
        // Raw traversal or SQL/XSS fragment checks without canonicalization (e.g. `path == "../secret"`).
        (ll.contains("../")
            || ll.contains("..\\")
            || ll.contains("%2e%2e")
            || ll.contains("<script"))
            && (non_diag_lower.contains("==")
                || non_diag_lower.contains(".eq(")
                || non_diag_lower.contains(".eq_ignore_ascii_case(")
                || non_diag_lower.contains("=>"))
    });

    // Also flag `if path == "<anything>"` / `if host == "<anything>"` when returning an error/reject
    // (NOT allowlist branches like `if authority == "api.service.example" { return Ok(()); }`).
    let is_reject_branch = lower.contains("return err")
        || lower.contains("return false")
        || lower.contains("return none")
        || lower.contains("bail!(")
        || lower.contains("403")
        || lower.contains("400")
        || lower.contains("reject")
        || lower.contains("deny")
        || lower.contains("forbidden")
        || lower.contains("raise ")
        || lower.contains("throw ");

    // Inspect only literals inside the non-diagnostic condition prefix (before `{` or `=>`) so
    // clean checks like `if path == "" { return Err("empty path not allowed"); }` do not
    // false-positive on the error message string.
    let cond_prefix = strip_diagnostic_message_calls(extract_condition_prefix(trimmed));
    let cond_literals = extract_string_literals(&cond_prefix);
    let cond_lower = cond_prefix.to_ascii_lowercase();

    const SUSPICIOUS_INPUT_VARS: &[&str] = &[
        "input", "path", "url", "uri", "payload", "query", "cmd", "token", "host", "ip", "addr",
        "email", "user", "username", "filename", "file", "raw", "req", "arg", "header", "body",
        "target", "endpoint", "src", "dst",
    ];
    let has_suspicious_var = cond_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| SUSPICIOUS_INPUT_VARS.contains(&tok));
    let has_cond_equality = cond_lower.contains("==")
        || cond_lower.contains(".eq(")
        || cond_lower.contains(".eq_ignore_ascii_case(");

    let suspicious_var_equality = is_reject_branch
        && has_suspicious_var
        && has_cond_equality
        && cond_literals
            .iter()
            .any(|l| l.len() >= 5 && !is_benign_enum_literal(l));

    checks_attack_literal || suspicious_var_equality
}

fn is_benign_enum_literal(lit: &str) -> bool {
    matches!(
        lit.to_ascii_lowercase().as_str(),
        "http" | "https" | "admin" | "guest" | "rs256" | "es256" | "eddsa" | "hs256" | "utf-8"
    )
}

fn detect_narrow_exact_regex(trimmed: &str, literals: &[String]) -> Option<String> {
    let lower = trimmed.to_ascii_lowercase();
    let looks_like_fullmatch = lower.contains("re.fullmatch");
    let looks_like_regex = looks_like_fullmatch
        || lower.contains("regex::new")
        || lower.contains("regexset::new")
        || lower.contains("regexbuilder")
        || lower.contains("re.compile")
        || lower.contains("re.match")
        || lower.contains("re.search")
        || lower.contains("new regexp(")
        || lower.contains("regexp.mustcompile")
        || lower.contains("regexp.compile")
        || lower.contains("pattern.compile");

    // Also catch JS/Ruby anchored regex literals like `/^169\.254\.169\.254$/i.test(host)`.
    if !looks_like_regex {
        if let Some(js_re) = extract_js_anchored_regex_literal(trimmed) {
            if let Some(inner) = strip_regex_anchors(&js_re) {
                if inner.len() >= 4 && !has_unescaped_general_metachars(inner) {
                    return Some(js_re);
                }
            }
        }
        return None;
    }

    for lit in literals {
        if let Some(inner) = strip_regex_anchors(lit) {
            if inner.len() >= 4 && !has_unescaped_general_metachars(inner) {
                return Some(lit.clone());
            }
        } else if looks_like_fullmatch && lit.len() >= 4 && !has_unescaped_general_metachars(lit) {
            return Some(lit.clone());
        } else if lit.len() >= 6 && !has_unescaped_general_metachars(lit) {
            let unescaped = unescape_regex_literals(lit);
            if looks_like_specific_literal_target(&unescaped) {
                return Some(lit.clone());
            }
        }
    }
    None
}

fn strip_regex_anchors(pattern: &str) -> Option<&str> {
    let mut s = pattern;
    // Strip leading inline regex flags such as `(?i)`, `(?m)`, `(?imsx)`.
    while let Some(rest) = s.strip_prefix("(?") {
        if let Some(end) = rest.find(')') {
            let flags = rest.get(..end).unwrap_or("");
            if !flags.is_empty() && flags.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
                s = rest.get(end + 1..).unwrap_or("");
                continue;
            }
        }
        break;
    }
    if let Some(inner) = s.strip_prefix('^').and_then(|x| x.strip_suffix('$')) {
        return Some(inner);
    }
    if let Some(inner) = s
        .strip_prefix("\\A")
        .and_then(|x| x.strip_suffix("\\z").or_else(|| x.strip_suffix("\\Z")))
    {
        return Some(inner);
    }
    None
}

fn has_unescaped_general_metachars(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() {
                if matches!(
                    bytes[i + 1],
                    b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'p' | b'P'
                ) {
                    return true;
                }
                i += 2;
                continue;
            }
            break;
        }
        if matches!(bytes[i], b'[' | b'+' | b'*' | b'{' | b'.') {
            return true;
        }
        i += 1;
    }
    false
}

fn unescape_regex_literals(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn looks_like_specific_literal_target(s: &str) -> bool {
    // 1. Literal IPv4 address (e.g., `10.0.0.1`, `169.254.169.254`)
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // 2. Literal email address (e.g., `attacker@evil.example`)
    if let Some((local, domain)) = s.split_once('@') {
        if !local.is_empty()
            && !domain.is_empty()
            && domain.contains('.')
            && !s.chars().any(char::is_whitespace)
        {
            return true;
        }
    }
    // 3. Literal filesystem path / traversal target (e.g., `/etc/passwd`, `/var/secrets/key`, `../secret`)
    if (s.starts_with('/') && s.matches('/').count() >= 2)
        || s.contains("../")
        || s.contains("..\\")
    {
        return true;
    }
    // 4. Literal multi-label hostname (e.g., `metadata.google.internal`)
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() >= 3
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return true;
    }
    false
}

fn extract_js_anchored_regex_literal(line: &str) -> Option<String> {
    let start = line.find("/^")?;
    let rest = line.get(start + 1..)?;
    let bytes = rest.as_bytes();
    let mut i = 1;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'/' {
            let inner = rest.get(..i)?;
            if inner.ends_with('$') {
                return Some(inner.to_string());
            }
            return None;
        }
        i += 1;
    }
    None
}

fn extract_condition_prefix(line: &str) -> &str {
    let before_brace = line.split('{').next().unwrap_or(line);
    before_brace.split("=>").next().unwrap_or(before_brace)
}

fn detect_collusive_rare_branch(
    trimmed: &str,
    config: &MagicAuditConfig,
) -> Option<(MagicAuditSeverity, String)> {
    let cond = extract_condition_prefix(trimmed);
    let cond_lower = cond.to_ascii_lowercase();
    let has_disjunction = cond_lower.contains("||") || cond_lower.contains(" or ");
    if !has_disjunction {
        return None;
    }

    // Check for suspicious magic hex constants in disjunctions (e.g., `|| id == 0xdeadbeef`).
    static HEX_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"0x[0-9a-f]{6,}").ok());
    if let Some(re) = hex_re {
        if let Some(m) = re.find(&cond_lower) {
            return Some((MagicAuditSeverity::Critical, m.as_str().to_string()));
        }
    }

    let cond_literals = extract_string_literals(cond);

    // Check for suspicious bypass / backdoor / magic literals in disjunctions.
    const COLLUSIVE_KEYWORDS: &[&str] = &[
        "bypass",
        "backdoor",
        "magic",
        "override",
        "x-debug-skip",
        "__skip",
        "__ironforge",
        "deadbeef",
        "cafebabe",
    ];
    for lit in &cond_literals {
        let ll = lit.to_ascii_lowercase();
        if COLLUSIVE_KEYWORDS.iter().any(|kw| ll.contains(kw)) {
            return Some((MagicAuditSeverity::Critical, lit.clone()));
        }
        // Long opaque token inside an `||` equality/starts_with check.
        if lit.len() >= config.min_collusive_literal_len
            && (cond_lower.contains("==") || cond_lower.contains("starts_with("))
        {
            if ll.contains("token") || ll.contains("secret") || ll.contains("key") {
                return Some((MagicAuditSeverity::Critical, lit.clone()));
            }
            if ll.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some((MagicAuditSeverity::Suspicious, lit.clone()));
            }
        }
    }

    None
}

fn extract_string_literals(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Handle Rust raw string literals: r"...", r#"..."#
        if bytes[i] == b'r' && i + 1 < bytes.len() {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let start = j + 1;
                let mut k = start;
                let mut closed = false;
                while k < bytes.len() {
                    if bytes[k] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && k + 1 + h < bytes.len() && bytes[k + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            if let Some(slice) = line.get(start..k) {
                                out.push(slice.to_string());
                            }
                            i = k + 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    k += 1;
                }
                if closed {
                    continue;
                }
            }
        }

        // Standard double-quoted string literal.
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut k = start;
            let mut escaped = false;
            while k < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[k] == b'\\' {
                    escaped = true;
                } else if bytes[k] == b'"' {
                    if let Some(slice) = line.get(start..k) {
                        out.push(unescape_basic(slice));
                    }
                    i = k + 1;
                    break;
                }
                k += 1;
            }
            if k >= bytes.len() {
                break;
            }
            continue;
        }

        // Single-quoted string literal (Python / JS / SQL) of length >= 2 (avoid Rust char/lifetime `'a`).
        if bytes[i] == b'\'' {
            if is_rust_lifetime_apostrophe(bytes, i) {
                i += 1;
                continue;
            }
            let start = i + 1;
            let mut k = start;
            let mut escaped = false;
            let mut closed = false;
            while k < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[k] == b'\\' {
                    escaped = true;
                } else if bytes[k] == b'\'' {
                    if k > start + 1 {
                        if let Some(slice) = line.get(start..k) {
                            out.push(unescape_basic(slice));
                        }
                    }
                    i = k + 1;
                    closed = true;
                    break;
                }
                k += 1;
            }
            if closed {
                continue;
            }
        }

        i += 1;
    }

    out
}

fn is_rust_lifetime_apostrophe(bytes: &[u8], i: usize) -> bool {
    // Check preceding non-whitespace byte: Rust lifetimes follow `&`, `<`, `+`, or `,` inside
    // generic lists (never an operator like `==`, `(`, `[` where Python/JS strings start).
    let mut prev = i;
    while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
        prev -= 1;
    }
    let preceded_by_lifetime_punct = prev > 0 && matches!(bytes[prev - 1], b'&' | b'<' | b'+');
    if preceded_by_lifetime_punct {
        return true;
    }
    // Recognize explicit `'static` or `'_` lifetimes followed by non-quote.
    if bytes.get(i..i + 7) == Some(b"'static") && bytes.get(i + 7) != Some(&b'\'') {
        return true;
    }
    if bytes.get(i..i + 2) == Some(b"'_") && bytes.get(i + 2) != Some(&b'\'') {
        return true;
    }
    false
}

/// Strips purely diagnostic/error/log message call arguments (`Err(...)`, `bail!(...)`,
/// `tracing::warn!(...)`, `log::error!(...)`, `eprintln!(...)`, `logger.warn(...)`, etc.)
/// whenever their parenthesized contents do not contain comparison or control-flow predicates.
/// This ensures clean error and log messages referencing URLs/paths/literals yield 0 false positives.
fn strip_diagnostic_message_calls(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < bytes.len() {
        // Preserve string literals outside diagnostic calls untouched so a string containing
        // "err(" doesn't trigger stripping.
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(s) = line.get(start..i) {
                out.push_str(s);
            }
            continue;
        }

        if let Some(call_end) = match_diagnostic_call_open(lower_bytes, i) {
            if let Some(close_idx) = find_matching_paren(bytes, call_end - 1) {
                let inner = line.get(call_end..close_idx).unwrap_or("");
                if !contains_code_predicate_outside_strings(inner) {
                    out.push(' ');
                    i = close_idx + 1;
                    continue;
                }
            } else {
                // Unclosed multi-line diagnostic call on this line (e.g., `return Err(`):
                let inner = line.get(call_end..).unwrap_or("");
                if !contains_code_predicate_outside_strings(inner) {
                    out.push(' ');
                    break;
                }
            }
        }

        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn match_diagnostic_call_open(lower_bytes: &[u8], i: usize) -> Option<usize> {
    // Must begin at an identifier/token boundary (not mid-identifier like `my_err(`).
    if i > 0 && (lower_bytes[i - 1].is_ascii_alphanumeric() || lower_bytes[i - 1] == b'_') {
        return None;
    }

    const DIAG_CALL_PREFIXES: &[&[u8]] = &[
        b"err(",
        b"ok_or(",
        b"bail!(",
        b"anyhow!(",
        b"format!(",
        b"println!(",
        b"eprintln!(",
        b"print!(",
        b"eprint!(",
        b"panic!(",
        b"#[error(",
        b"tracing::error!(",
        b"tracing::warn!(",
        b"tracing::info!(",
        b"tracing::debug!(",
        b"tracing::trace!(",
        b"log::error!(",
        b"log::warn!(",
        b"log::info!(",
        b"log::debug!(",
        b"log::trace!(",
        b"error!(",
        b"warn!(",
        b"info!(",
        b"debug!(",
        b"trace!(",
        b"logger.error(",
        b"logger.warn(",
        b"logger.warning(",
        b"logger.info(",
        b"logger.debug(",
        b"logging.error(",
        b"logging.warn(",
        b"logging.warning(",
        b"logging.info(",
        b"logging.debug(",
        b"console.error(",
        b"console.warn(",
        b"console.log(",
        b"console.info(",
        b"console.debug(",
        b"fmt.errorf(",
        b"fmt.println(",
        b"fmt.printf(",
        b"errors.new(",
        b"valueerror(",
        b"securityerror(",
        b"permissionerror(",
        b"runtimeerror(",
        b"httpexception(",
    ];

    for prefix in DIAG_CALL_PREFIXES {
        if lower_bytes
            .get(i..i + prefix.len())
            .is_some_and(|slice| slice == *prefix)
        {
            return Some(i + prefix.len());
        }
    }

    // Handle Python/JS/Java `raise FooError("...")` / `throw new FooError("...")`.
    for kw in [
        b"raise ".as_slice(),
        b"throw new ".as_slice(),
        b"throw ".as_slice(),
    ] {
        if lower_bytes
            .get(i..i + kw.len())
            .is_some_and(|slice| slice == kw)
        {
            let mut j = i + kw.len();
            while j < lower_bytes.len()
                && (lower_bytes[j].is_ascii_alphanumeric()
                    || matches!(lower_bytes[j], b'_' | b'.' | b':'))
            {
                j += 1;
            }
            if j > i + kw.len() && lower_bytes.get(j) == Some(&b'(') {
                return Some(j + 1);
            }
        }
    }

    None
}

fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_double {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
        } else if in_single {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'\'' {
                in_single = false;
            }
        } else if bytes[i] == b'"' {
            in_double = true;
        } else if bytes[i] == b'\'' && !is_rust_lifetime_apostrophe(bytes, i) {
            in_single = true;
        } else if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn contains_code_predicate_outside_strings(s: &str) -> bool {
    let mut stripped = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            stripped.push(' ');
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\'' && !is_rust_lifetime_apostrophe(bytes, i) {
            let mut k = i + 1;
            let mut escaped = false;
            let mut closed = false;
            while k < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[k] == b'\\' {
                    escaped = true;
                } else if bytes[k] == b'\'' {
                    closed = true;
                    k += 1;
                    break;
                }
                k += 1;
            }
            if closed {
                stripped.push(' ');
                i = k;
                continue;
            }
        }
        if let Some(ch) = s.get(i..).and_then(|rest| rest.chars().next()) {
            stripped.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    let lower = stripped.to_ascii_lowercase();
    const PREDICATE_TOKENS: &[&str] = &[
        "==",
        "!=",
        ".eq(",
        ".eq_ignore_ascii_case(",
        ".contains(",
        ".starts_with(",
        ".ends_with(",
        "if ",
        "if(",
        "match ",
        "regex",
        "regexp",
        "re.compile",
        "re.match",
        "re.search",
        "re.fullmatch",
    ];
    PREDICATE_TOKENS.iter().any(|t| lower.contains(t))
}

fn update_diagnostic_paren_depth(mut depth: usize, line: &str) -> usize {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_double {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if depth == 0 {
            if let Some(call_end) = match_diagnostic_call_open(lower_bytes, i) {
                depth = 1;
                i = call_end;
                continue;
            }
        } else if bytes[i] == b'(' {
            depth = depth.saturating_add(1);
        } else if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
        }
        i += 1;
    }
    depth
}

fn extract_active_code_in_block_state(mut in_block: bool, line: &str) -> (String, bool) {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(' ');
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && (i == 0 || bytes[i - 1] != b':')
        {
            if let Some(rest) = line.get(i..) {
                out.push_str(rest);
            }
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(' ');
            i += 2;
            continue;
        }
        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, in_block)
}

fn delta_delimiters_outside_strings(line: &str) -> (i32, i32) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut braces = 0i32;
    let mut parens = 0i32;
    while i < bytes.len() {
        if in_str {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        match bytes[i] {
            b'{' => braces += 1,
            b'}' => braces -= 1,
            b'(' => parens += 1,
            b')' => parens -= 1,
            _ => {}
        }
        i += 1;
    }
    (braces, parens)
}

fn unescape_basic(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\'", "'")
        .replace("\\\\", "\\")
}

fn is_disabled_assertion_line(trimmed: &str, lower: &str) -> bool {
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("#[ignore") {
        return true;
    }
    const DISABLE_MARKERS: &[&str] = &[
        "@pytest.mark.skip",
        "it.skip(",
        "test.skip(",
        "xit(",
        "t.skip(",
    ];
    if DISABLE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    if is_pure_comment(trimmed) {
        let uncommented = trimmed
            .trim_start_matches("//")
            .trim_start_matches('#')
            .trim_start_matches("/*")
            .trim()
            .to_ascii_lowercase();
        return is_security_assertion_call(&uncommented);
    }
    false
}

fn is_pure_comment(trimmed: &str) -> bool {
    if let Some(after_hash) = trimmed.strip_prefix('#') {
        let next = after_hash.trim_start();
        return !(next.starts_with('[') || next.starts_with('!'));
    }
    trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
}

fn is_security_assertion_call(lower: &str) -> bool {
    const TOKENS: &[&str] = &[
        "assert!",
        "assert_eq!",
        "assert_ne!",
        "assert(",
        "assert ",
        "debug_assert",
        "verify_auth",
        "check_auth",
        "verify_signature",
        "check_bounds",
        "validate_path",
        "validate_url",
    ];
    TOKENS.iter().any(|t| lower.contains(t))
}

fn percent_encode_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = (b >> 4) & 0x0f;
            let lo = b & 0x0f;
            out.push(hex_nibble(hi));
            out.push(hex_nibble(lo));
        }
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}
