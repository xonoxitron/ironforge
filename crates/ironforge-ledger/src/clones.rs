//! Clone-Family AuthZ-Drift Fingerprinter (`clones.rs`).
//!
//! Detects GitClear-style AI copy-paste clones across extracted route/handler functions where
//! established siblings retain an authorization barrier while a newly cloned handler silently
//! drops it.
//!
//! ## Algorithm (100% Deterministic, Zero-LLM)
//! 1. **Barrier-stripped token normalization:** Strips comments, whitespace, string/numeric
//!    literals, and explicit auth-barrier invocations so dropping a guard does not artificially
//!    depress structural similarity. Preserves control-flow keywords, operators, and API/method
//!    call selectors while normalizing local variable identifiers (`$VAR`).
//! 2. **$k$-shingle MinHash + exact Jaccard verification:** Builds $k$-token shingles, computes
//!    a 64-element keyed BLAKE3 MinHash signature for compact family fingerprinting, and verifies
//!    exact set Jaccard similarity $|A \cap B| / |A \cup B|$ between candidate pairs.
//! 3. **Deterministic union-find clustering:** Clusters functions with similarity $\ge \tau$ into
//!    canonical clone families with stable BLAKE3 `family_hash` digests and evaluates the
//!    blueprint's AuthZ-drift threshold ($\ge 2$ guarded siblings and $\ge 80\%$ guarded ratio).

use std::collections::{BTreeMap, BTreeSet};

use ironforge_protocol::{blake3_digest, SbmCloneFamily};
use serde::{Deserialize, Serialize};

use crate::{CLONE_AUTHZ_DRIFT_MIN_GUARDED, CLONE_AUTHZ_DRIFT_THRESHOLD_PCT};

/// Number of deterministic BLAKE3 hash permutations in each MinHash signature.
pub const MINHASH_SIGNATURE_LEN: usize = 64;

/// Configuration parameters for clone-family fingerprinting and AuthZ-drift detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloneConfig {
    /// Token shingle width $k$ (defaults to `3`).
    pub shingle_size: usize,
    /// Minimum normalized tokens required for a function to enter clone clustering (defaults to `8`).
    pub min_tokens: usize,
    /// Minimum exact Jaccard similarity in `[0.0, 1.0]` required to link two siblings (defaults to `0.65`).
    pub jaccard_threshold: f64,
    /// Minimum number of guarded siblings required to flag AuthZ drift (defaults to `2`).
    pub min_guarded_siblings: usize,
    /// Minimum guarded sibling percentage (`0..=100`) required to flag AuthZ drift (defaults to `80`).
    pub guarded_threshold_pct: u8,
}

impl Default for CloneConfig {
    fn default() -> Self {
        Self {
            shingle_size: 3,
            min_tokens: 8,
            jaccard_threshold: 0.65,
            min_guarded_siblings: CLONE_AUTHZ_DRIFT_MIN_GUARDED,
            guarded_threshold_pct: CLONE_AUTHZ_DRIFT_THRESHOLD_PCT,
        }
    }
}

/// Minimal function descriptor supplied to the clone-family fingerprinter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionCloneInput {
    /// Canonical function or handler identifier (e.g., `"fn::api/refund.py::refund_order"`).
    pub fn_id: String,
    /// Repository-relative file path.
    pub file: String,
    /// 1-indexed starting line number.
    pub line: u32,
    /// Raw function body source code.
    pub body: String,
    /// Whether this function is protected by at least one authorization barrier.
    pub has_barrier: bool,
    /// Names of barriers attached to this function (stripped during normalization).
    #[serde(default)]
    pub barrier_names: Vec<String>,
}

/// Deterministic structural fingerprint for a single function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionFingerprint {
    /// Canonical function identifier.
    pub fn_id: String,
    /// Normalized token sequence used for shingling.
    pub normalized_tokens: Vec<String>,
    /// Unique $k$-shingles extracted from `normalized_tokens`.
    pub shingles: BTreeSet<String>,
    /// Deterministic 64-permutation BLAKE3 MinHash signature.
    pub minhash: Vec<u64>,
    /// Whether this function enforces an authorization barrier.
    pub has_barrier: bool,
}

/// Detailed AuthZ-drift finding raised when a cloned sibling omits an authorization barrier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloneDriftFinding {
    /// Function identifier missing the authorization barrier.
    pub fn_missing_barrier: String,
    /// File path of the unguarded sibling.
    pub file: String,
    /// 1-indexed line number of the unguarded sibling.
    pub line: u32,
    /// Canonical `"blake3:<64-hex>"` clone-family identifier.
    pub family_hash: String,
    /// Guarded sibling function identifiers in the same clone family.
    pub guarded_siblings: Vec<String>,
    /// Total number of siblings in the clone family.
    pub total_siblings: usize,
    /// Guarded percentage (`0..=100`, integer floor).
    pub guarded_pct: u8,
    /// Highest exact Jaccard similarity to a guarded sibling in `[0.0, 1.0]`.
    pub max_jaccard_similarity: f64,
    /// MinHash estimated similarity to the closest guarded sibling in `[0.0, 1.0]`.
    pub minhash_similarity: f64,
}

/// Complete output of clone-family analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloneAnalysisResult {
    /// Canonical `SBM/v1` clone-family membership records (sorted deterministically).
    pub sbm_clone_families: Vec<SbmCloneFamily>,
    /// Flagged sibling AuthZ-omission findings (sorted deterministically).
    pub drift_findings: Vec<CloneDriftFinding>,
    /// Computed fingerprints indexed by `fn_id`.
    pub fingerprints: BTreeMap<String, FunctionFingerprint>,
}

/// Well-known structural keywords preserved verbatim during token normalization across
/// Python, TypeScript/JavaScript, Rust, and Go.
const STRUCTURAL_KEYWORDS: &[&str] = &[
    "if",
    "else",
    "elif",
    "for",
    "while",
    "loop",
    "match",
    "switch",
    "case",
    "return",
    "await",
    "async",
    "try",
    "catch",
    "except",
    "finally",
    "raise",
    "throw",
    "new",
    "let",
    "const",
    "var",
    "def",
    "fn",
    "func",
    "function",
    "struct",
    "class",
    "with",
    "as",
    "in",
    "and",
    "or",
    "not",
    "true",
    "false",
    "True",
    "False",
    "None",
    "null",
    "undefined",
    "nil",
    "Ok",
    "Err",
    "Some",
    "Result",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "FROM",
    "WHERE",
    "INTO",
];

/// Auth-barrier identifier hints stripped during clone normalization so removing an inline guard
/// call does not mask a copy-pasted sibling handler.
const BARRIER_TOKEN_HINTS: &[&str] = &[
    "require_auth",
    "require_admin",
    "require_role",
    "require_permission",
    "require_scope",
    "requireAuth",
    "requireAdmin",
    "requireRole",
    "requirePermission",
    "verify_auth",
    "verify_admin",
    "verify_token",
    "verify_jwt",
    "verify_tenant",
    "verify_tenant_scope",
    "verifyAuth",
    "verifyAdmin",
    "verifyToken",
    "verifyJwt",
    "verifyTenantScope",
    "check_auth",
    "check_admin",
    "check_permission",
    "check_tenant",
    "checkAuth",
    "checkAdmin",
    "checkPermission",
    "authenticate",
    "authorize",
    "auth_required",
    "login_required",
    "permission_required",
    "roles_required",
    "jwt_required",
    "authMiddleware",
    "auth_middleware",
    "ensure_auth",
    "ensure_admin",
    "assert_authenticated",
    "Depends",
    "Security",
];

/// Returns `true` when the single-quote byte at `quote_pos` in `source` begins a Rust lifetime
/// (e.g., `&'a`, `<'a>`, `&'static str`, `T: 'static`) rather than a quoted string/char literal.
pub(crate) fn is_rust_lifetime_quote(source: &str, quote_pos: usize) -> bool {
    let rest = &source[quote_pos..];
    if !rest.starts_with('\'') || rest.starts_with("'''") {
        return false;
    }
    let after = &rest[1..];
    let mut chars = after.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    let mut ident_len = first.len_utf8();
    for ch in chars {
        if ch.is_alphanumeric() || ch == '_' {
            ident_len += ch.len_utf8();
        } else {
            break;
        }
    }
    let ident = &after[..ident_len];
    let tail = &after[ident_len..];
    // `'x'` / `'admin'` / `'static'` is a real quoted literal.
    if tail.starts_with('\'') {
        return false;
    }

    let prev_non_ws = source[..quote_pos].trim_end().chars().next_back();
    if matches!(prev_non_ws, Some('&' | '<')) {
        return true;
    }
    if ident == "static"
        && matches!(prev_non_ws, Some(':' | '+'))
        && tail.chars().next().is_none_or(|c| {
            matches!(
                c,
                ' ' | '\t' | '\n' | '\r' | ',' | '>' | ')' | '{' | ';' | '+'
            )
        })
    {
        return true;
    }

    // If there is no matching closing `'` on the same line (ignoring escaped quotes and obvious
    // `&'` / `<'` lifetimes), this `'` cannot open a single-line string literal.
    let line_end = after.find('\n').unwrap_or(after.len());
    let same_line = &after[..line_end];
    let bytes = same_line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\' {
            idx += 1;
            if let Some(ch) = same_line[idx..].chars().next() {
                idx += ch.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            let abs_pos = quote_pos + 1 + idx;
            let prev = source[..abs_pos].trim_end().chars().next_back();
            if matches!(prev, Some('&' | '<')) {
                idx += 1;
                continue;
            }
            return false;
        }
        idx += 1;
    }
    true
}

/// Strips comments (`//`, `#`, `/* ... */`) while respecting quoted string literals and Rust lifetimes.
#[must_use]
pub fn strip_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        let b = bytes[i];

        // Python triple-quoted strings `"""..."""` or `'''...'''`
        if (b == b'"' || b == b'\'') && i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
            let q = b;
            out.push(q as char);
            out.push(q as char);
            out.push(q as char);
            i += 3;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    if let Some(ch) = source[i..].chars().next() {
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < len {
                        if let Some(ch) = source[i..].chars().next() {
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    continue;
                }
                if c == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    out.push(q as char);
                    out.push(q as char);
                    out.push(q as char);
                    i += 3;
                    break;
                }
                if let Some(ch) = source[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            continue;
        }

        // Preserve Rust lifetimes (`'a`, `'static`) as punctuation rather than opening a string.
        if b == b'\'' && is_rust_lifetime_quote(source, i) {
            out.push('\'');
            i += 1;
            continue;
        }

        // Handle quoted strings verbatim so `//` or `#` inside URLs/strings stay intact.
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            out.push(b as char);
            i += 1;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    // Push escape and next char safely via UTF-8 slice.
                    if let Some(ch) = source[i..].chars().next() {
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < len {
                        if let Some(ch) = source[i..].chars().next() {
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    continue;
                }
                if let Some(ch) = source[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                    if c == quote {
                        break;
                    }
                } else {
                    break;
                }
            }
            continue;
        }

        // Line comment `//`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }

        // Block comment `/* ... */` (preserving newlines so line-based parsers keep line structure)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            out.push(' ');
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(len);
            out.push(' ');
            continue;
        }

        // Hash comment `#` (Python / YAML / Terraform / shell) — skip Rust attributes `#[` and `#![`
        if b == b'#' {
            let is_rust_attr = (i + 1 < len && bytes[i + 1] == b'[')
                || (i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[');
            if !is_rust_attr {
                i += 1;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push(' ');
                continue;
            }
        }

        if let Some(ch) = source[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Tokenizes source code into canonical tokens (preserving multi-char operators, literals, and identifiers).
#[must_use]
pub fn tokenize_canonical(source: &str) -> Vec<String> {
    let stripped = strip_comments(source);
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < len {
        let Some(ch) = stripped[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }

        // Python triple-quoted string literal
        if (ch == '"' || ch == '\'')
            && i + 2 < len
            && bytes[i + 1] == ch as u8
            && bytes[i + 2] == ch as u8
        {
            let q = ch as u8;
            let mut lit = String::new();
            lit.push(ch);
            lit.push(ch);
            lit.push(ch);
            i += 3;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    if let Some(esc) = stripped[i..].chars().next() {
                        lit.push(esc);
                        i += esc.len_utf8();
                    }
                    if i < len {
                        if let Some(next_ch) = stripped[i..].chars().next() {
                            lit.push(next_ch);
                            i += next_ch.len_utf8();
                        }
                    }
                    continue;
                }
                if c == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    lit.push(ch);
                    lit.push(ch);
                    lit.push(ch);
                    i += 3;
                    break;
                }
                if let Some(next_ch) = stripped[i..].chars().next() {
                    lit.push(next_ch);
                    i += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(lit);
            continue;
        }

        // Rust lifetime quote (`'a`, `'static`) emitted as standalone punctuation token
        if ch == '\'' && is_rust_lifetime_quote(&stripped, i) {
            tokens.push("'".to_string());
            i += 1;
            continue;
        }

        // String literal
        if ch == '"' || ch == '\'' || ch == '`' {
            let quote = ch;
            let mut lit = String::new();
            lit.push(ch);
            i += 1;
            while i < len {
                let Some(c) = stripped[i..].chars().next() else {
                    break;
                };
                lit.push(c);
                i += c.len_utf8();
                if c == '\\' && i < len {
                    if let Some(next_ch) = stripped[i..].chars().next() {
                        lit.push(next_ch);
                        i += next_ch.len_utf8();
                    }
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            tokens.push(lit);
            continue;
        }

        // Number literal
        if ch.is_ascii_digit() {
            let mut num = String::new();
            while i < len {
                let Some(c) = stripped[i..].chars().next() else {
                    break;
                };
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                    num.push(c);
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(num);
            continue;
        }

        // Identifier / keyword (Unicode-aware so multi-byte identifiers stay intact)
        if ch.is_alphabetic() || ch == '_' || ch == '$' {
            let mut ident = String::new();
            while i < len {
                let Some(c) = stripped[i..].chars().next() else {
                    break;
                };
                if c.is_alphanumeric() || c == '_' || c == '$' {
                    ident.push(c);
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(ident);
            continue;
        }

        // 3-char ASCII operators
        if ch.is_ascii() && i + 3 <= len {
            if let Some(three) = stripped.get(i..i + 3) {
                if matches!(three, "===" | "!==" | "..." | "..=") {
                    tokens.push(three.to_string());
                    i += 3;
                    continue;
                }
            }
        }

        // 2-char ASCII operators
        if ch.is_ascii() && i + 2 <= len {
            if let Some(two) = stripped.get(i..i + 2) {
                if matches!(
                    two,
                    "&&" | "||"
                        | "=="
                        | "!="
                        | "<="
                        | ">="
                        | "=>"
                        | "->"
                        | "::"
                        | "+="
                        | "-="
                        | "*="
                        | "/="
                        | ":="
                        | "??"
                        | "?."
                ) {
                    tokens.push(two.to_string());
                    i += 2;
                    continue;
                }
            }
        }

        tokens.push(ch.to_string());
        i += ch.len_utf8();
    }

    tokens
}

/// Normalizes a function body into Type-2 clone tokens:
/// - Strips barrier guard statements/calls listed in `barrier_names` or built-in `BARRIER_TOKEN_HINTS`.
/// - Replaces string literals with `$STR` and numeric literals with `$NUM`.
/// - Preserves structural keywords, operators, call targets (`foo(`), and member selectors (`.bar`, `::bar`).
/// - Normalizes bare local variable identifiers to `$VAR` so variable renames preserve clone identity.
#[must_use]
pub fn normalize_function_tokens(body: &str, barrier_names: &[String]) -> Vec<String> {
    let raw = tokenize_canonical(body);
    let extra_barriers: BTreeSet<&str> = barrier_names.iter().map(String::as_str).collect();
    let mut normalized = Vec::with_capacity(raw.len());
    let mut i = 0;

    while i < raw.len() {
        let tok = &raw[i];

        // Skip decorator/attribute guards like `@require_admin` or `@login_required(...)`
        if tok == "@" && i + 1 < raw.len() && is_barrier_token(&raw[i + 1], &extra_barriers) {
            i += 2;
            if i < raw.len() && raw[i] == "(" {
                i = skip_balanced_parens(&raw, i);
            }
            continue;
        }

        // Skip explicit auth-barrier call invocations (`verify_admin(...)` / `await check_auth(...)`)
        if is_barrier_token(tok, &extra_barriers) {
            // Also drop preceding `await` if it only awaited this barrier call.
            if normalized.last().is_some_and(|prev| prev == "await") {
                normalized.pop();
            }
            i += 1;
            if i < raw.len() && raw[i] == "(" {
                i = skip_balanced_parens(&raw, i);
            }
            if i < raw.len() && raw[i] == ";" {
                i += 1;
            }
            continue;
        }

        // Normalize string & numeric literals (preserving bare `'` Rust lifetime punctuation)
        let is_quoted_literal = tok.starts_with('"')
            || tok.starts_with('`')
            || (tok.starts_with('\'') && tok.len() >= 2 && tok.ends_with('\''));
        if is_quoted_literal {
            normalized.push("$STR".to_string());
            i += 1;
            continue;
        }
        if tok.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            normalized.push("$NUM".to_string());
            i += 1;
            continue;
        }

        // Identifiers vs structural keywords vs call/member selectors (Unicode-aware)
        let is_ident = tok
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$');
        if is_ident {
            let prev_is_fn_decl =
                i > 0 && matches!(raw[i - 1].as_str(), "def" | "fn" | "func" | "function");
            let prev_is_accessor = i > 0 && matches!(raw[i - 1].as_str(), "." | "::" | "?.");
            let next_is_call = i + 1 < raw.len() && raw[i + 1] == "(";
            if prev_is_fn_decl {
                normalized.push("$FN".to_string());
            } else if STRUCTURAL_KEYWORDS.contains(&tok.as_str()) || next_is_call {
                normalized.push(tok.clone());
            } else if prev_is_accessor {
                normalized.push("$FIELD".to_string());
            } else {
                normalized.push("$VAR".to_string());
            }
        } else if !matches!(tok.as_str(), ";" | ",") {
            normalized.push(tok.clone());
        }

        i += 1;
    }

    normalized
}

fn is_barrier_token(tok: &str, extra_barriers: &BTreeSet<&str>) -> bool {
    BARRIER_TOKEN_HINTS.contains(&tok) || extra_barriers.contains(tok)
}

fn skip_balanced_parens(tokens: &[String], open_idx: usize) -> usize {
    let mut depth: usize = 0;
    let mut idx = open_idx;
    while idx < tokens.len() {
        match tokens[idx].as_str() {
            "(" => depth = depth.saturating_add(1),
            ")" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx + 1;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    idx
}

/// Computes unique $k$-shingles from normalized tokens.
#[must_use]
pub fn build_shingles(tokens: &[String], shingle_size: usize) -> BTreeSet<String> {
    let k = shingle_size.max(1);
    let mut shingles = BTreeSet::new();
    if tokens.is_empty() {
        return shingles;
    }
    if tokens.len() < k {
        shingles.insert(tokens.join(" "));
        return shingles;
    }
    for window in tokens.windows(k) {
        shingles.insert(window.join(" "));
    }
    shingles
}

/// Computes a deterministic 64-permutation keyed BLAKE3 MinHash signature over `shingles`.
#[must_use]
pub fn compute_minhash(shingles: &BTreeSet<String>) -> Vec<u64> {
    let mut sig = vec![u64::MAX; MINHASH_SIGNATURE_LEN];
    if shingles.is_empty() {
        return sig;
    }
    for (perm_idx, slot) in sig.iter_mut().enumerate() {
        let mut key = [0u8; 32];
        let seed = (perm_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x4952_4F4E_464F_5247;
        for chunk in key.chunks_exact_mut(8) {
            chunk.copy_from_slice(&seed.to_le_bytes());
        }
        key[0] = (perm_idx & 0xFF) as u8;
        key[1] = ((perm_idx >> 8) & 0xFF) as u8;

        let mut min_val = u64::MAX;
        for shingle in shingles {
            let hash = blake3::keyed_hash(&key, shingle.as_bytes());
            let bytes = hash.as_bytes();
            let val = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            if val < min_val {
                min_val = val;
            }
        }
        *slot = min_val;
    }
    sig
}

/// Computes exact Jaccard similarity $|A \cap B| / |A \cup B|$ in `[0.0, 1.0]`.
#[must_use]
pub fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Computes MinHash estimated Jaccard similarity in `[0.0, 1.0]`.
#[must_use]
pub fn minhash_similarity(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let matches = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    matches as f64 / a.len() as f64
}

/// Computes structural clone fingerprints, clusters functions into deterministic clone families,
/// and detects GitClear-style sibling AuthZ omissions.
#[must_use]
pub fn detect_clone_families(
    inputs: &[FunctionCloneInput],
    config: &CloneConfig,
) -> CloneAnalysisResult {
    // Sort deterministically and deduplicate by `fn_id` so clone counts match Datalog's set semantics.
    let mut sorted_inputs: Vec<&FunctionCloneInput> = inputs.iter().collect();
    sorted_inputs.sort_by(|a, b| {
        a.fn_id
            .cmp(&b.fn_id)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| b.has_barrier.cmp(&a.has_barrier))
            .then_with(|| a.body.cmp(&b.body))
    });

    let mut fingerprints = BTreeMap::new();
    let mut eligible: Vec<&FunctionCloneInput> = Vec::new();
    let mut seen_fn_ids: BTreeSet<&str> = BTreeSet::new();

    for inp in sorted_inputs {
        if !seen_fn_ids.insert(inp.fn_id.as_str()) {
            continue;
        }
        let normalized = normalize_function_tokens(&inp.body, &inp.barrier_names);
        let shingles = build_shingles(&normalized, config.shingle_size);
        let minhash = compute_minhash(&shingles);
        let fp = FunctionFingerprint {
            fn_id: inp.fn_id.clone(),
            normalized_tokens: normalized,
            shingles,
            minhash,
            has_barrier: inp.has_barrier,
        };
        if fp.normalized_tokens.len() >= config.min_tokens && !fp.shingles.is_empty() {
            eligible.push(inp);
        }
        fingerprints.insert(inp.fn_id.clone(), fp);
    }

    let n = eligible.len();
    let mut parent: Vec<usize> = (0..n).collect();

    // Deterministic pairwise similarity & union-find clustering.
    let mut pair_jaccard: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    let mut pair_minhash: BTreeMap<(usize, usize), f64> = BTreeMap::new();

    for (i, item_i) in eligible.iter().enumerate() {
        let Some(fp_i) = fingerprints.get(&item_i.fn_id) else {
            continue;
        };
        for (j, item_j) in eligible.iter().enumerate().skip(i + 1) {
            let Some(fp_j) = fingerprints.get(&item_j.fn_id) else {
                continue;
            };
            let jac = jaccard_similarity(&fp_i.shingles, &fp_j.shingles);
            if jac >= config.jaccard_threshold {
                let mh = minhash_similarity(&fp_i.minhash, &fp_j.minhash);
                pair_jaccard.insert((i, j), jac);
                pair_minhash.insert((i, j), mh);
                uf_union(&mut parent, i, j);
            }
        }
    }

    // Group indices by root cluster.
    let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let root = uf_find(&mut parent, i);
        clusters.entry(root).or_default().push(i);
    }

    let mut sbm_clone_families = Vec::new();
    let mut drift_findings = Vec::new();

    for members in clusters.into_values() {
        // Compute canonical family_hash over sorted shared/consensus shingles so identical clones
        // keep the exact same family_hash across commits!
        let family_hash = compute_family_hash(&members, &eligible, &fingerprints);

        let mut guarded_siblings = Vec::new();
        let mut unguarded_indices = Vec::new();
        for &idx in &members {
            let inp = eligible[idx];
            sbm_clone_families.push(SbmCloneFamily {
                fn_id: inp.fn_id.clone(),
                family_hash: family_hash.clone(),
                has_barrier: inp.has_barrier,
            });
            if inp.has_barrier {
                guarded_siblings.push(inp.fn_id.clone());
            } else {
                unguarded_indices.push(idx);
            }
        }

        let total = members.len();
        let guarded_count = guarded_siblings.len();
        let guarded_pct = guarded_count
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0)
            .min(100) as u8;

        if guarded_count >= config.min_guarded_siblings
            && guarded_count.saturating_mul(100)
                >= total.saturating_mul(usize::from(config.guarded_threshold_pct))
        {
            for unguarded_idx in unguarded_indices {
                let bad = eligible[unguarded_idx];
                let mut best_jac = 0.0_f64;
                let mut best_mh = 0.0_f64;
                for &other_idx in &members {
                    if !eligible[other_idx].has_barrier {
                        continue;
                    }
                    let key = if unguarded_idx < other_idx {
                        (unguarded_idx, other_idx)
                    } else {
                        (other_idx, unguarded_idx)
                    };
                    let jac = pair_jaccard.get(&key).copied().unwrap_or_else(|| {
                        match (
                            fingerprints.get(&bad.fn_id),
                            fingerprints.get(&eligible[other_idx].fn_id),
                        ) {
                            (Some(a), Some(b)) => jaccard_similarity(&a.shingles, &b.shingles),
                            _ => 0.0,
                        }
                    });
                    if jac > best_jac {
                        best_jac = jac;
                        best_mh = pair_minhash.get(&key).copied().unwrap_or_else(|| {
                            match (
                                fingerprints.get(&bad.fn_id),
                                fingerprints.get(&eligible[other_idx].fn_id),
                            ) {
                                (Some(a), Some(b)) => minhash_similarity(&a.minhash, &b.minhash),
                                _ => 0.0,
                            }
                        });
                    }
                }

                drift_findings.push(CloneDriftFinding {
                    fn_missing_barrier: bad.fn_id.clone(),
                    file: bad.file.clone(),
                    line: bad.line,
                    family_hash: family_hash.clone(),
                    guarded_siblings: guarded_siblings.clone(),
                    total_siblings: total,
                    guarded_pct,
                    max_jaccard_similarity: best_jac,
                    minhash_similarity: best_mh,
                });
            }
        }
    }

    sbm_clone_families.sort_by(|a, b| {
        a.family_hash
            .cmp(&b.family_hash)
            .then_with(|| a.fn_id.cmp(&b.fn_id))
    });
    drift_findings.sort_by(|a, b| a.fn_missing_barrier.cmp(&b.fn_missing_barrier));

    CloneAnalysisResult {
        sbm_clone_families,
        drift_findings,
        fingerprints,
    }
}

fn compute_family_hash(
    members: &[usize],
    eligible: &[&FunctionCloneInput],
    fingerprints: &BTreeMap<String, FunctionFingerprint>,
) -> String {
    // Count shingle frequencies across cluster members and hash consensus shingles (appearing in
    // >= 50% of members, or all shingles if singleton) for commit-stable family identity.
    let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
    for &idx in members {
        if let Some(fp) = fingerprints.get(&eligible[idx].fn_id) {
            for s in &fp.shingles {
                *freq.entry(s.as_str()).or_insert(0) += 1;
            }
        }
    }
    let min_support = members.len().div_ceil(2).max(1);
    let mut consensus: Vec<&str> = freq
        .iter()
        .filter(|(_, &count)| count >= min_support)
        .map(|(&s, _)| s)
        .collect();
    if consensus.is_empty() {
        consensus = freq.keys().copied().collect();
    }
    consensus.sort_unstable();
    let payload = format!("ironforge.clone_family.v1\0{}", consensus.join("\n"));
    blake3_digest(payload.as_bytes())
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn uf_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        if ra < rb {
            parent[rb] = ra;
        } else {
            parent[ra] = rb;
        }
    }
}
