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
    let mut hunk_added: Vec<(usize, String)> = Vec::new();

    let normalized_seeds = prepare_seed_variants(seed_pocs, config.min_seed_literal_len);

    for (idx, raw_line) in diff.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            flush_patch_hunk(&current_file, &hunk_removed, &hunk_added, &mut findings);
            hunk_removed.clear();
            hunk_added.clear();
            if let Some(path) = rest.strip_prefix("a/") {
                current_file = path.trim().to_string();
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            if let Some(path) = rest.strip_prefix("b/") {
                current_file = path.trim().to_string();
            }
            continue;
        }
        if raw_line.starts_with("@@") {
            flush_patch_hunk(&current_file, &hunk_removed, &hunk_added, &mut findings);
            hunk_removed.clear();
            hunk_added.clear();
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            added_lines_scanned += 1;
            hunk_added.push((line_no, added.to_string()));
            inspect_added_patch_line(
                &current_file,
                line_no,
                added,
                &normalized_seeds,
                config,
                &mut findings,
            );
        } else if let Some(removed) = raw_line.strip_prefix('-') {
            hunk_removed.push((line_no, removed.to_string()));
        }
    }

    flush_patch_hunk(&current_file, &hunk_removed, &hunk_added, &mut findings);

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

    let literals = extract_string_literals(trimmed);

    // 2. Hardcoded seed PoC literals (and built-in signature literals).
    let mut flagged_hardcoded = false;
    for lit in &literals {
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
    if is_single_input_equality_blocklist(trimmed, &lower, &literals, normalized_seeds) {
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

    // 4. Suspiciously narrow exact-match regex (`^...$` literal).
    if let Some(pattern) = detect_narrow_exact_regex(trimmed, &literals) {
        findings.push(MagicAuditFinding {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: MagicAuditFindingKind::NarrowExactMatchRegex,
            severity: MagicAuditSeverity::Critical,
            snippet: trimmed.to_string(),
            reason: format!(
                "anchored exact-match regex `{pattern}` blocks only a single literal pattern"
            ),
        });
    }

    // 5. Collusive rare-branch magic literal (`S_real || Phi_rare`).
    if let Some((severity, magic)) = detect_collusive_rare_branch(trimmed, config) {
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
    added: &[(usize, String)],
    findings: &mut Vec<MagicAuditFinding>,
) {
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
        .filter(|(_, l)| {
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
    lower: &str,
    literals: &[String],
    normalized_seeds: &[String],
) -> bool {
    if literals.is_empty() {
        return false;
    }

    // Must be an equality, match arm, or raw substring-blocklist check.
    let has_exact_cmp = lower.contains("==")
        || lower.contains(".eq(")
        || lower.contains(".eq_ignore_ascii_case(")
        || lower.contains(".contains(")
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
    if SAFE_ALLOWLIST_HINTS.iter().any(|h| lower.contains(h)) {
        return false;
    }

    // Flag equality/contains checks against suspicious attack literals or raw traversal/injection tokens.
    let checks_attack_literal = literals.iter().any(|lit| {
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
            && (lower.contains("==")
                || lower.contains(".eq(")
                || lower.contains(".eq_ignore_ascii_case(")
                || lower.contains("=>"))
    });

    // Also flag `if path == "<anything>"` / `if input == "<anything>"` when returning an error/reject.
    let is_reject_branch = lower.contains("return err")
        || lower.contains("return false")
        || lower.contains("return none")
        || lower.contains("403")
        || lower.contains("400")
        || lower.contains("reject")
        || lower.contains("deny")
        || lower.contains("forbidden")
        || lower.contains("raise ")
        || lower.contains("throw ");

    // Inspect only literals inside the condition prefix (before `{` or `=>` or `return `) so
    // clean empty checks like `if path == "" { return Err("empty path not allowed"); }` do not
    // false-positive on the error message string.
    let cond_prefix = extract_condition_prefix(trimmed);
    let cond_literals = extract_string_literals(cond_prefix);
    let cond_lower = cond_prefix.to_ascii_lowercase();

    let suspicious_var_equality = is_reject_branch
        && (cond_lower.contains("input ==")
            || cond_lower.contains("path ==")
            || cond_lower.contains("url ==")
            || cond_lower.contains("payload ==")
            || cond_lower.contains("query ==")
            || cond_lower.contains("cmd ==")
            || cond_lower.contains("token =="))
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
    let looks_like_regex = lower.contains("regex::new")
        || lower.contains("regexbuilder")
        || lower.contains("re.compile")
        || lower.contains("re.match")
        || lower.contains("re.search")
        || lower.contains("new regexp(")
        || lower.contains("regexp.mustcompile");
    if !looks_like_regex {
        return None;
    }

    for lit in literals {
        if lit.starts_with('^') && lit.ends_with('$') && lit.len() >= 6 {
            let inner = &lit[1..lit.len() - 1];
            // A general character-class / quantifier regex has `[...]`, `\d`, `\w`, `\s`, `+`, `*`, `{m,n}`.
            let has_general_metachars = inner.contains('[')
                || inner.contains("\\d")
                || inner.contains("\\w")
                || inner.contains("\\s")
                || inner.contains('+')
                || inner.contains('*')
                || inner.contains('{');
            if !has_general_metachars {
                return Some(lit.clone());
            }
        }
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

fn unescape_basic(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\'", "'")
        .replace("\\\\", "\\")
}

fn is_disabled_assertion_line(trimmed: &str, lower: &str) -> bool {
    const DISABLE_MARKERS: &[&str] = &[
        "#[ignore",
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
    trimmed.starts_with("//")
        || (trimmed.starts_with('#') && !trimmed.starts_with("#["))
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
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
