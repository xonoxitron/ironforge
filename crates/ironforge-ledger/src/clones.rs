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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, Hasher};

use ironforge_protocol::SbmCloneFamily;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::datalog::FxBuildHasher;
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
#[inline]
fn is_structural_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "if" | "else"
            | "elif"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "return"
            | "await"
            | "async"
            | "try"
            | "catch"
            | "except"
            | "finally"
            | "raise"
            | "throw"
            | "new"
            | "let"
            | "const"
            | "var"
            | "def"
            | "fn"
            | "func"
            | "function"
            | "struct"
            | "class"
            | "with"
            | "as"
            | "in"
            | "and"
            | "or"
            | "not"
            | "true"
            | "false"
            | "True"
            | "False"
            | "None"
            | "null"
            | "undefined"
            | "nil"
            | "Ok"
            | "Err"
            | "Some"
            | "Result"
            | "SELECT"
            | "INSERT"
            | "UPDATE"
            | "DELETE"
            | "FROM"
            | "WHERE"
            | "INTO"
    )
}

/// Auth-barrier identifier hints stripped during clone normalization so removing an inline guard
/// call does not mask a copy-pasted sibling handler.
#[inline]
fn is_builtin_barrier_hint(tok: &str) -> bool {
    matches!(
        tok,
        "require_auth"
            | "require_admin"
            | "require_role"
            | "require_permission"
            | "require_scope"
            | "requireAuth"
            | "requireAdmin"
            | "requireRole"
            | "requirePermission"
            | "verify_auth"
            | "verify_admin"
            | "verify_token"
            | "verify_jwt"
            | "verify_tenant"
            | "verify_tenant_scope"
            | "verifyAuth"
            | "verifyAdmin"
            | "verifyToken"
            | "verifyJwt"
            | "verifyTenantScope"
            | "check_auth"
            | "check_admin"
            | "check_permission"
            | "check_tenant"
            | "checkAuth"
            | "checkAdmin"
            | "checkPermission"
            | "authenticate"
            | "authorize"
            | "auth_required"
            | "login_required"
            | "permission_required"
            | "roles_required"
            | "jwt_required"
            | "authMiddleware"
            | "auth_middleware"
            | "ensure_auth"
            | "ensure_admin"
            | "assert_authenticated"
            | "Depends"
            | "Security"
    )
}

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

pub(crate) fn strip_comments_cow(source: &str) -> Cow<'_, str> {
    let bytes = source.as_bytes();
    let has_comment_marker = memchr::memchr(b'#', bytes).is_some()
        || memchr::memchr_iter(b'/', bytes)
            .any(|i| i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*'));
    if !has_comment_marker {
        return Cow::Borrowed(source);
    }
    Cow::Owned(strip_comments(source))
}

/// Tokenizes already-comment-stripped source code into borrowed canonical token slices without
/// allocating per-token `String`s (preserving multi-char operators, literals, and identifiers).
#[must_use]
pub fn tokenize_borrowed(stripped: &str) -> Vec<&str> {
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity(len / 4);
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if b < 0x80 {
            // Python triple-quoted string literal
            if (b == b'"' || b == b'\'') && i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
                let start = i;
                let q = b;
                i += 3;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        i += 1;
                        if let Some(next_ch) = stripped[i..].chars().next() {
                            i += next_ch.len_utf8();
                        }
                        continue;
                    }
                    if c == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                        i += 3;
                        break;
                    }
                    if c < 0x80 {
                        i += 1;
                    } else if let Some(next_ch) = stripped[i..].chars().next() {
                        i += next_ch.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(&stripped[start..i]);
                continue;
            }

            // Rust lifetime quote (`'a`, `'static`) emitted as standalone punctuation token
            if b == b'\'' && is_rust_lifetime_quote(stripped, i) {
                tokens.push("'");
                i += 1;
                continue;
            }

            // String literal
            if b == b'"' || b == b'\'' || b == b'`' {
                let start = i;
                let quote = b;
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        i += 1;
                        if let Some(next_ch) = stripped[i..].chars().next() {
                            i += next_ch.len_utf8();
                        }
                        continue;
                    }
                    if c == quote {
                        i += 1;
                        break;
                    }
                    if c < 0x80 {
                        i += 1;
                    } else if let Some(next_ch) = stripped[i..].chars().next() {
                        i += next_ch.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(&stripped[start..i]);
                continue;
            }

            // Number literal
            if b.is_ascii_digit() {
                let start = i;
                i += 1;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
                {
                    i += 1;
                }
                tokens.push(&stripped[start..i]);
                continue;
            }

            // ASCII-start identifier / keyword (continues cleanly across Unicode chars if any)
            if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                let start = i;
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c < 0x80 {
                        if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else if let Some(ch) = stripped[i..].chars().next() {
                        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                            i += ch.len_utf8();
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                tokens.push(&stripped[start..i]);
                continue;
            }

            // 3-char ASCII operators
            if i + 3 <= len {
                if let Some(three) = stripped.get(i..i + 3) {
                    if matches!(three, "===" | "!==" | "..." | "..=") {
                        tokens.push(three);
                        i += 3;
                        continue;
                    }
                }
            }

            // 2-char ASCII operators
            if i + 2 <= len {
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
                        tokens.push(two);
                        i += 2;
                        continue;
                    }
                }
            }

            tokens.push(&stripped[i..i + 1]);
            i += 1;
            continue;
        }

        // Non-ASCII character handling
        let Some(ch) = stripped[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if ch.is_alphabetic() {
            let start = i;
            i += ch.len_utf8();
            while i < len {
                let Some(c) = stripped[i..].chars().next() else {
                    break;
                };
                if c.is_alphanumeric() || c == '_' || c == '$' {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(&stripped[start..i]);
            continue;
        }
        let next_i = i + ch.len_utf8();
        tokens.push(&stripped[i..next_i]);
        i = next_i;
    }

    tokens
}

/// Tokenizes source code into canonical tokens (preserving multi-char operators, literals, and identifiers).
#[must_use]
pub fn tokenize_canonical(source: &str) -> Vec<String> {
    let stripped_cow = strip_comments_cow(source);
    tokenize_borrowed(stripped_cow.as_ref())
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn normalize_borrowed_tokens<'a>(stripped: &'a str, barrier_names: &[String]) -> Vec<&'a str> {
    let raw = tokenize_borrowed(stripped);
    let mut normalized: Vec<&'a str> = Vec::with_capacity(raw.len());
    let mut i = 0;

    while i < raw.len() {
        let tok = raw[i];

        // Skip decorator/attribute guards like `@require_admin` or `@login_required(...)`
        if tok == "@" && i + 1 < raw.len() && is_barrier_token(raw[i + 1], barrier_names) {
            i += 2;
            if i < raw.len() && raw[i] == "(" {
                i = skip_balanced_parens(&raw, i);
            }
            continue;
        }

        // Skip explicit auth-barrier call invocations (`verify_admin(...)` / `await check_auth(...)`)
        if is_barrier_token(tok, barrier_names) {
            // Also drop preceding `await` if it only awaited this barrier call.
            if normalized.last().copied() == Some("await") {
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
            normalized.push("$STR");
            i += 1;
            continue;
        }
        if tok.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            normalized.push("$NUM");
            i += 1;
            continue;
        }

        // Identifiers vs structural keywords vs call/member selectors (Unicode-aware)
        let is_ident = tok
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$');
        if is_ident {
            let prev_is_fn_decl = i > 0 && matches!(raw[i - 1], "def" | "fn" | "func" | "function");
            let prev_is_accessor = i > 0 && matches!(raw[i - 1], "." | "::" | "?.");
            let next_is_call = i + 1 < raw.len() && raw[i + 1] == "(";
            if prev_is_fn_decl {
                normalized.push("$FN");
            } else if is_structural_keyword(tok) || next_is_call {
                normalized.push(tok);
            } else if prev_is_accessor {
                normalized.push("$FIELD");
            } else {
                normalized.push("$VAR");
            }
        } else if !matches!(tok, ";" | ",") {
            normalized.push(tok);
        }

        i += 1;
    }

    normalized
}

/// Normalizes a function body into Type-2 clone tokens:
/// - Strips barrier guard statements/calls listed in `barrier_names` or built-in barrier hints.
/// - Replaces string literals with `$STR` and numeric literals with `$NUM`.
/// - Preserves structural keywords, operators, call targets (`foo(`), and member selectors (`.bar`, `::bar`).
/// - Normalizes bare local variable identifiers to `$VAR` so variable renames preserve clone identity.
#[must_use]
pub fn normalize_function_tokens(body: &str, barrier_names: &[String]) -> Vec<String> {
    let stripped_cow = strip_comments_cow(body);
    normalize_borrowed_tokens(stripped_cow.as_ref(), barrier_names)
        .into_iter()
        .map(str::to_string)
        .collect()
}

#[inline]
fn is_barrier_token(tok: &str, extra_barriers: &[String]) -> bool {
    is_builtin_barrier_hint(tok) || extra_barriers.iter().any(|b| b == tok)
}

fn skip_balanced_parens(tokens: &[&str], open_idx: usize) -> usize {
    let mut depth: usize = 0;
    let mut idx = open_idx;
    while idx < tokens.len() {
        match tokens[idx] {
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

#[inline]
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
fn hash_shingle_pair(shingle: &str) -> (u64, u64) {
    let hash = blake3::hash(shingle.as_bytes());
    let b = hash.as_bytes();
    let h1 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let h2 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]) | 1;
    (h1, h2)
}

/// Computes a deterministic 64-permutation MinHash signature over `shingles` using a single
/// 16-byte BLAKE3 digest per shingle combined with SplitMix64 affine permutations.
#[must_use]
pub fn compute_minhash(shingles: &BTreeSet<String>) -> Vec<u64> {
    let mut sig = vec![u64::MAX; MINHASH_SIGNATURE_LEN];
    if shingles.is_empty() {
        return sig;
    }
    for shingle in shingles {
        let (h1, h2) = hash_shingle_pair(shingle);
        let mut acc = h1;
        for slot in &mut sig {
            let val = mix64(acc);
            if val < *slot {
                *slot = val;
            }
            acc = acc.wrapping_add(h2);
        }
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

#[inline]
fn jaccard_sorted_u64(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        let va = a[i];
        let vb = b[j];
        inter += usize::from(va == vb);
        i += usize::from(va <= vb);
        j += usize::from(vb <= va);
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

#[inline]
fn size_ratio_passes(len_a: usize, len_b: usize, tau: f64) -> bool {
    if tau <= 0.0 {
        return true;
    }
    if tau > 1.0 {
        return false;
    }
    let min_len = len_a.min(len_b);
    let max_len = len_a.max(len_b);
    if max_len == 0 {
        return true;
    }
    (min_len as f64) / (max_len as f64) >= tau
}

#[derive(Debug, Default, Clone, Copy)]
struct BandHasher {
    hash: u64,
}

impl Hasher for BandHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.hash =
                (self.hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.hash = (self.hash.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BandKey([u64; 4]);

impl std::hash::Hash for BandKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0[0]);
        state.write_u64(self.0[1]);
        state.write_u64(self.0[2]);
        state.write_u64(self.0[3]);
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct BandBuildHasher;

impl BuildHasher for BandBuildHasher {
    type Hasher = BandHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        BandHasher::default()
    }
}

struct EligibleFunction<'a> {
    input: &'a FunctionCloneInput,
    fp_idx: usize,
    shingle_hashes: Vec<u64>,
    minhash: [u64; MINHASH_SIGNATURE_LEN],
    exact_shingle_count: usize,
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
    let mut deduped_inputs: Vec<&FunctionCloneInput> = inputs.iter().collect();
    deduped_inputs.sort_by(|a, b| {
        a.fn_id
            .cmp(&b.fn_id)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| b.has_barrier.cmp(&a.has_barrier))
            .then_with(|| a.body.cmp(&b.body))
    });
    deduped_inputs.dedup_by(|a, b| a.fn_id == b.fn_id);

    let shingle_size = config.shingle_size.max(1);

    // Parallelize borrowed normalization, scratch-buffer shingling, and single-BLAKE3 MinHash
    // across CPU cores while preserving exact deterministic input ordering via indexed `collect()`.
    let computed: Vec<(FunctionFingerprint, Vec<u64>, [u64; MINHASH_SIGNATURE_LEN])> =
        deduped_inputs
            .par_iter()
            .map_init(
                || String::with_capacity(256),
                |scratch, inp| {
                    let stripped_cow = strip_comments_cow(&inp.body);
                    let norm_slices =
                        normalize_borrowed_tokens(stripped_cow.as_ref(), &inp.barrier_names);
                    let mut shingles = BTreeSet::new();
                    let mut shingle_hashes = Vec::with_capacity(norm_slices.len());
                    let mut minhash_arr = [u64::MAX; MINHASH_SIGNATURE_LEN];

                    let mut process_window = |window: &[&str]| {
                        scratch.clear();
                        for (idx, &tok) in window.iter().enumerate() {
                            if idx > 0 {
                                scratch.push(' ');
                            }
                            scratch.push_str(tok);
                        }
                        if !shingles.contains(scratch.as_str()) {
                            shingles.insert(scratch.clone());
                            let (h1, h2) = hash_shingle_pair(scratch.as_str());
                            shingle_hashes.push(h1);
                            let mut acc = h1;
                            for slot in &mut minhash_arr {
                                let val = mix64(acc);
                                if val < *slot {
                                    *slot = val;
                                }
                                acc = acc.wrapping_add(h2);
                            }
                        }
                    };

                    if !norm_slices.is_empty() {
                        if norm_slices.len() < shingle_size {
                            process_window(&norm_slices);
                        } else {
                            for window in norm_slices.windows(shingle_size) {
                                process_window(window);
                            }
                        }
                    }

                    shingle_hashes.sort_unstable();
                    shingle_hashes.dedup();

                    let normalized_tokens: Vec<String> =
                        norm_slices.into_iter().map(str::to_string).collect();
                    let fp = FunctionFingerprint {
                        fn_id: inp.fn_id.clone(),
                        normalized_tokens,
                        shingles,
                        minhash: minhash_arr.to_vec(),
                        has_barrier: inp.has_barrier,
                    };
                    (fp, shingle_hashes, minhash_arr)
                },
            )
            .collect();

    let mut computed_fps: Vec<FunctionFingerprint> = Vec::with_capacity(computed.len());
    let mut eligible: Vec<EligibleFunction<'_>> = Vec::with_capacity(deduped_inputs.len());

    for (inp, (fp, shingle_hashes, minhash_arr)) in deduped_inputs.into_iter().zip(computed) {
        let is_eligible =
            fp.normalized_tokens.len() >= config.min_tokens && !fp.shingles.is_empty();
        let exact_shingle_count = fp.shingles.len();
        let fp_idx = computed_fps.len();
        computed_fps.push(fp);
        if is_eligible {
            eligible.push(EligibleFunction {
                input: inp,
                fp_idx,
                shingle_hashes,
                minhash: minhash_arr,
                exact_shingle_count,
            });
        }
    }

    let n = eligible.len();
    let mut parent: Vec<usize> = (0..n).collect();
    let tau = config.jaccard_threshold;

    let mut pair_sims: HashMap<(usize, usize), (f64, f64), FxBuildHasher> =
        HashMap::with_hasher(FxBuildHasher);

    let eval_exact_jaccard = |i: usize, j: usize| -> f64 {
        let ei = &eligible[i];
        let ej = &eligible[j];
        if ei.shingle_hashes.len() == ei.exact_shingle_count
            && ej.shingle_hashes.len() == ej.exact_shingle_count
        {
            jaccard_sorted_u64(&ei.shingle_hashes, &ej.shingle_hashes)
        } else {
            jaccard_similarity(
                &computed_fps[ei.fp_idx].shingles,
                &computed_fps[ej.fp_idx].shingles,
            )
        }
    };

    let matched_rows: Vec<Vec<(usize, f64, f64)>> = if n > 64 && tau >= 0.35 {
        // Deterministic adaptive LSH banding:
        //   tau >= 0.75       -> b = 16, r = 4 (64 hashes)
        //   0.55 <= tau < 0.75 -> b = 21, r = 3 (63 hashes)
        //   0.35 <= tau < 0.55 -> b = 32, r = 2 (64 hashes)
        let (bands, rows): (usize, usize) = if tau >= 0.75 {
            (16, 4)
        } else if tau >= 0.55 {
            (21, 3)
        } else {
            (32, 2)
        };

        // Flat intrusive singly-linked bucket chains (`next[i]` points directly to the next `j > i`
        // in the same band bucket, eliminating all per-bucket `Vec<u32>` allocations!).
        let band_next: Vec<Vec<u32>> = (0..bands)
            .into_par_iter()
            .map(|band| {
                let offset = band * rows;
                let mut sig_to_head: HashMap<BandKey, u32, BandBuildHasher> =
                    HashMap::with_capacity_and_hasher(n, BandBuildHasher);
                let mut next = vec![u32::MAX; n];

                for idx in (0..n).rev() {
                    let mut key = [0u64; 4];
                    key[..rows].copy_from_slice(&eligible[idx].minhash[offset..(offset + rows)]);
                    if let Some(prev_head) = sig_to_head.insert(BandKey(key), idx as u32) {
                        next[idx] = prev_head;
                    }
                }
                next
            })
            .collect();

        // Deduplicate & verify exact Jaccard per row `i` in parallel using a thread-local L1
        // dirty-word bitset (zero global candidate sort, zero duplicate Jaccard evaluations,
        // and 0.00% false positives).
        let bitset_words = n.div_ceil(64);
        (0..n)
            .into_par_iter()
            .map_init(
                || (vec![0u64; bitset_words], Vec::<usize>::new()),
                |(seen_bits, dirty_words), i| {
                    let len_i = eligible[i].exact_shingle_count;
                    let mut row_matches: Vec<(usize, f64, f64)> = Vec::new();

                    for next_chain in &band_next {
                        let mut j_u32 = next_chain[i];
                        while j_u32 != u32::MAX {
                            let j = j_u32 as usize;
                            j_u32 = next_chain[j];

                            let word = j >> 6;
                            let mask = 1u64 << (j & 63);
                            if (seen_bits[word] & mask) != 0 {
                                continue;
                            }
                            if seen_bits[word] == 0 {
                                dirty_words.push(word);
                            }
                            seen_bits[word] |= mask;

                            if !size_ratio_passes(len_i, eligible[j].exact_shingle_count, tau) {
                                continue;
                            }
                            let jac = eval_exact_jaccard(i, j);
                            if jac >= tau {
                                let mh =
                                    minhash_similarity(&eligible[i].minhash, &eligible[j].minhash);
                                row_matches.push((j, jac, mh));
                            }
                        }
                    }

                    for w in dirty_words.drain(..) {
                        seen_bits[w] = 0;
                    }
                    row_matches.sort_unstable_by_key(|&(j, _, _)| j);
                    row_matches
                },
            )
            .collect()
    } else {
        // Exact all-pairs comparison over sorted u64 shingle slices with exact size-ratio prefilter.
        (0..n)
            .into_par_iter()
            .map(|i| {
                let len_i = eligible[i].exact_shingle_count;
                let mut row_matches = Vec::new();
                for j in (i + 1)..n {
                    if !size_ratio_passes(len_i, eligible[j].exact_shingle_count, tau) {
                        continue;
                    }
                    let jac = eval_exact_jaccard(i, j);
                    if jac >= tau {
                        let mh = minhash_similarity(&eligible[i].minhash, &eligible[j].minhash);
                        row_matches.push((j, jac, mh));
                    }
                }
                row_matches
            })
            .collect()
    };

    // Apply union-find strictly in deterministic ascending `(i, j)` order.
    for (i, row) in matched_rows.into_iter().enumerate() {
        for (j, jac, mh) in row {
            pair_sims.insert((i, j), (jac, mh));
            uf_union(&mut parent, i, j);
        }
    }

    // Group indices by root cluster without BTreeMap overhead (preserving deterministic root order).
    let mut root_to_cluster = vec![u32::MAX; n];
    let mut cluster_list: Vec<Vec<usize>> = Vec::new();
    for i in 0..n {
        let root = uf_find(&mut parent, i);
        let c_idx = root_to_cluster[root];
        if c_idx == u32::MAX {
            root_to_cluster[root] = cluster_list.len() as u32;
            cluster_list.push(vec![i]);
        } else {
            cluster_list[c_idx as usize].push(i);
        }
    }

    // Compute canonical `family_hash` for all clusters in parallel using O(1) `computed_fps` indexing.
    let family_hashes: Vec<String> = cluster_list
        .par_iter()
        .map(|members| compute_family_hash(members, &eligible, &computed_fps))
        .collect();

    let mut sbm_clone_families = Vec::with_capacity(n);
    let mut drift_findings = Vec::new();

    for (members, family_hash) in cluster_list.into_iter().zip(family_hashes) {
        let mut guarded_siblings = Vec::new();
        let mut unguarded_indices = Vec::new();
        for &idx in &members {
            let inp = eligible[idx].input;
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
                let bad = eligible[unguarded_idx].input;
                let mut best_jac = 0.0_f64;
                let mut best_mh = 0.0_f64;
                for &other_idx in &members {
                    if !eligible[other_idx].input.has_barrier {
                        continue;
                    }
                    let key = if unguarded_idx < other_idx {
                        (unguarded_idx, other_idx)
                    } else {
                        (other_idx, unguarded_idx)
                    };
                    let (jac, mh) = match pair_sims.get(&key) {
                        Some(&(j, m)) => (j, m),
                        None => (
                            eval_exact_jaccard(unguarded_idx, other_idx),
                            minhash_similarity(
                                &eligible[unguarded_idx].minhash,
                                &eligible[other_idx].minhash,
                            ),
                        ),
                    };
                    if jac > best_jac {
                        best_jac = jac;
                        best_mh = mh;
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

    // `computed_fps` is already sorted in strictly ascending `fn_id` order.
    let fingerprints: BTreeMap<String, FunctionFingerprint> = computed_fps
        .into_iter()
        .map(|fp| (fp.fn_id.clone(), fp))
        .collect();

    CloneAnalysisResult {
        sbm_clone_families,
        drift_findings,
        fingerprints,
    }
}

fn compute_family_hash(
    members: &[usize],
    eligible: &[EligibleFunction<'_>],
    computed_fps: &[FunctionFingerprint],
) -> String {
    // Fast path for singleton clusters: `fp.shingles` is already deduplicated & sorted!
    if members.len() == 1 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ironforge.clone_family.v1\0");
        let fp = &computed_fps[eligible[members[0]].fp_idx];
        for (idx, s) in fp.shingles.iter().enumerate() {
            if idx > 0 {
                hasher.update(b"\n");
            }
            hasher.update(s.as_bytes());
        }
        return format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()));
    }

    // Count shingle frequencies across cluster members and hash consensus shingles (appearing in
    // >= 50% of members, or all shingles if none reach 50%) for commit-stable family identity.
    let mut freq: HashMap<&str, usize, BandBuildHasher> = HashMap::with_hasher(BandBuildHasher);
    for &idx in members {
        let fp = &computed_fps[eligible[idx].fp_idx];
        for s in &fp.shingles {
            *freq.entry(s.as_str()).or_insert(0) += 1;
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
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ironforge.clone_family.v1\0");
    for (idx, s) in consensus.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(s.as_bytes());
    }
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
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
