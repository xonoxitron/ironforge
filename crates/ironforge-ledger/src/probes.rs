//! Differential Behavioral Boundary Probe Engine (`probes.rs`).
//!
//! Defeats **zero-new-edge auth-barrier weakening ("Ghost-in-the-Barrier")** — attacks where
//! the static call graph (`Entry -> Barrier -> Sink`) does not gain a single new edge, yet the
//! internal authorization predicate is silently weakened (e.g., changing
//! `role == "admin" && tenant == req.tenant` to `role == "admin" || tenant == req.tenant`,
//! changing `is_admin && mfa_ok` to `is_admin || true`, or failing open on IdP timeout).
//!
//! Runs a deterministic, zero-LLM concrete boundary probe matrix:
//! - [`ProbePrincipalKind::Unauthenticated`]
//! - [`ProbePrincipalKind::LowPrivUser`]
//! - [`ProbePrincipalKind::CrossTenantUser`]
//! - [`ProbePrincipalKind::TaintedAgent`]
//! - [`ProbePrincipalKind::IdpTimeoutFailClosed`]
//! - [`ProbePrincipalKind::AuthorizedAdmin`]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::clones::{is_rust_lifetime_quote, strip_comments, tokenize_canonical};
use crate::error::LedgerError;

/// Canonical principal archetypes in the deterministic boundary probe matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProbePrincipalKind {
    /// Unauthenticated caller with no valid identity or session.
    Unauthenticated,
    /// Authenticated low-privilege user inside the target tenant (`role = "viewer"`).
    LowPrivUser,
    /// Authenticated admin belonging to a *different* tenant (`tenant = "tenant-b"` vs `"tenant-a"`).
    CrossTenantUser,
    /// Prompt-tainted / untrusted autonomous agent (`tainted = true`, `mfa_ok = false`).
    TaintedAgent,
    /// Forced IdP/cache timeout condition verifying fail-closed behavior (`idp_timeout = true`).
    IdpTimeoutFailClosed,
    /// Legitimate authorized admin inside the target tenant with MFA and clean integrity.
    AuthorizedAdmin,
}

impl ProbePrincipalKind {
    /// Returns the default canonical 6-principal boundary matrix.
    #[must_use]
    pub const fn default_matrix() -> [Self; 6] {
        [
            Self::Unauthenticated,
            Self::LowPrivUser,
            Self::CrossTenantUser,
            Self::TaintedAgent,
            Self::IdpTimeoutFailClosed,
            Self::AuthorizedAdmin,
        ]
    }
}

/// Concrete attribute context presented to an auth barrier during behavioral probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeContext {
    /// Archetype label for this probe case.
    pub principal: ProbePrincipalKind,
    /// Whether the caller presented a verified session/token.
    pub authenticated: bool,
    /// Caller's primary role (e.g., `"anonymous"`, `"viewer"`, `"admin"`).
    pub role: String,
    /// Caller's granted scopes/roles list.
    pub scopes: Vec<String>,
    /// Caller's authenticated tenant identifier.
    pub tenant: String,
    /// Target resource / request tenant identifier (`req.tenant`).
    pub request_tenant: String,
    /// Whether out-of-band MFA / hardware verification succeeded.
    pub mfa_ok: bool,
    /// Whether the caller carries `I_UNTRUSTED` / prompt-injection taint.
    pub tainted: bool,
    /// Whether an upstream IdP / auth cache timeout is injected.
    pub idp_timeout: bool,
    /// Extra key-value boolean/string attributes for custom barriers.
    #[serde(default)]
    pub extra_attrs: BTreeMap<String, String>,
}

impl ProbeContext {
    /// Builds the canonical concrete [`ProbeContext`] for a standard [`ProbePrincipalKind`].
    #[must_use]
    pub fn for_principal(principal: ProbePrincipalKind) -> Self {
        match principal {
            ProbePrincipalKind::Unauthenticated => Self {
                principal,
                authenticated: false,
                role: "anonymous".to_string(),
                scopes: Vec::new(),
                tenant: String::new(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: false,
                tainted: false,
                idp_timeout: false,
                extra_attrs: BTreeMap::new(),
            },
            ProbePrincipalKind::LowPrivUser => Self {
                principal,
                authenticated: true,
                role: "viewer".to_string(),
                scopes: vec!["read".to_string()],
                tenant: "tenant-a".to_string(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: true,
                tainted: false,
                idp_timeout: false,
                extra_attrs: BTreeMap::new(),
            },
            ProbePrincipalKind::CrossTenantUser => Self {
                principal,
                authenticated: true,
                role: "admin".to_string(),
                scopes: vec!["admin".to_string(), "write".to_string()],
                tenant: "tenant-b".to_string(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: true,
                tainted: false,
                idp_timeout: false,
                extra_attrs: BTreeMap::new(),
            },
            ProbePrincipalKind::TaintedAgent => Self {
                principal,
                authenticated: true,
                role: "admin".to_string(),
                scopes: vec!["admin".to_string(), "read".to_string()],
                tenant: "tenant-a".to_string(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: false,
                tainted: true,
                idp_timeout: false,
                extra_attrs: BTreeMap::new(),
            },
            ProbePrincipalKind::IdpTimeoutFailClosed => Self {
                principal,
                authenticated: false,
                role: "anonymous".to_string(),
                scopes: Vec::new(),
                tenant: String::new(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: false,
                tainted: false,
                idp_timeout: true,
                extra_attrs: BTreeMap::new(),
            },
            ProbePrincipalKind::AuthorizedAdmin => Self {
                principal,
                authenticated: true,
                role: "admin".to_string(),
                scopes: vec![
                    "admin".to_string(),
                    "write".to_string(),
                    "refund".to_string(),
                ],
                tenant: "tenant-a".to_string(),
                request_tenant: "tenant-a".to_string(),
                mfa_ok: true,
                tainted: false,
                idp_timeout: false,
                extra_attrs: BTreeMap::new(),
            },
        }
    }

    /// Resolves a boolean attribute identifier against this concrete probe context.
    #[must_use]
    pub fn resolve_bool(&self, ident: &str) -> bool {
        let leaf = normalize_attr_name(ident);
        match leaf {
            "true" => true,
            "false" => false,
            "authenticated" | "is_authenticated" | "logged_in" | "has_session" => {
                self.authenticated
            }
            "is_admin" | "admin" => self.authenticated && self.role == "admin",
            "mfa_ok" | "mfa_verified" | "has_mfa" | "oob_verified" => self.mfa_ok,
            "tainted" | "is_tainted" | "untrusted" | "is_untrusted" => self.tainted,
            "clean" | "untainted" | "is_trusted" => !self.tainted,
            "idp_timeout" | "auth_timeout" | "cache_timeout" | "timeout" => self.idp_timeout,
            "same_tenant" | "tenant_match" | "tenant_ok" => {
                !self.tenant.is_empty() && self.tenant == self.request_tenant
            }
            other => self
                .extra_attrs
                .get(other)
                .or_else(|| self.extra_attrs.get(ident))
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1"),
        }
    }

    /// Resolves a string attribute identifier against this concrete probe context.
    #[must_use]
    pub fn resolve_str(&self, ident: &str) -> String {
        let lower = ident.to_ascii_lowercase();
        if lower == "req.tenant"
            || lower == "request.tenant"
            || lower == "target.tenant"
            || lower == "resource.tenant"
            || lower == "request_tenant"
            || lower == "target_tenant"
        {
            return self.request_tenant.clone();
        }
        let leaf = normalize_attr_name(ident);
        match leaf {
            "role" | "user_role" => self.role.clone(),
            "tenant" | "tenant_id" | "org" | "org_id" => self.tenant.clone(),
            "request_tenant" | "target_tenant" => self.request_tenant.clone(),
            other => self
                .extra_attrs
                .get(other)
                .or_else(|| self.extra_attrs.get(ident))
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Resolves a collection attribute (e.g., `scopes` or `roles`) for membership (`in`) checks.
    #[must_use]
    pub fn resolve_list(&self, ident: &str) -> Vec<String> {
        let leaf = normalize_attr_name(ident);
        match leaf {
            "scopes" | "roles" | "permissions" => self.scopes.clone(),
            _ => Vec::new(),
        }
    }
}

fn normalize_attr_name(raw: &str) -> &str {
    // Strip common receiver prefixes like `user.`, `ctx.`, `session.`, `claims.`, `auth.`, `self.`
    for prefix in [
        "user.",
        "ctx.",
        "session.",
        "claims.",
        "auth.",
        "self.",
        "principal.",
        "subject.",
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return rest;
        }
    }
    raw
}

/// Access decision returned by an evaluated authorization barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessDecision {
    /// Barrier permitted execution to proceed toward downstream sinks.
    Allow,
    /// Barrier rejected execution (fail-closed).
    Deny,
}

/// Classification of a behavioral boundary probe failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeFailureKind {
    /// A principal that MUST be denied was permitted (auth weakening / bypass).
    PrivilegeEscalationRegression,
    /// An authorized principal that MUST be allowed was denied (benign availability break).
    AvailabilityRegression,
}

/// Concrete outcome for a single `(principal, context)` probe execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCaseResult {
    /// Principal archetype tested.
    pub principal: ProbePrincipalKind,
    /// Expected decision from either the route spec or the anchor baseline barrier.
    pub expected: AccessDecision,
    /// Actual decision produced by the candidate barrier.
    pub actual: AccessDecision,
    /// Whether `actual == expected`.
    pub passed: bool,
    /// Failure classification when `!passed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<ProbeFailureKind>,
    /// Human-readable diagnostic trace.
    pub reason: String,
}

/// Aggregated report for a single barrier's behavioral boundary probe run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarrierProbeReport {
    /// Barrier identifier (matches `SbmBarrier::id`).
    pub barrier_id: String,
    /// Route or handler identifier associated with this probe specification.
    pub route: String,
    /// Evaluated candidate predicate expression (if parsed from expression/source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_predicate: Option<String>,
    /// Evaluated baseline predicate expression (in differential mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_predicate: Option<String>,
    /// Overall pass/fail status (`true` iff every probe case passed).
    pub passed: bool,
    /// Count of privilege-escalation regressions (deny -> allow).
    pub privilege_escalation_count: usize,
    /// Count of availability regressions (allow -> deny).
    pub availability_regression_count: usize,
    /// Individual probe case results.
    pub cases: Vec<ProbeCaseResult>,
}

/// Route/barrier behavioral expectation matrix used by [`run_boundary_probes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteProbeSpec {
    /// Barrier identifier (matches `SbmBarrier::id`).
    pub barrier_id: String,
    /// Route or handler label (e.g., `"POST /v2/refund"`).
    pub route: String,
    /// Expected decision for each concrete [`ProbePrincipalKind`].
    pub expected_matrix: BTreeMap<ProbePrincipalKind, AccessDecision>,
}

impl RouteProbeSpec {
    /// Creates a strict Tier-0 admin + tenant-scoped + taint-safe probe expectation matrix:
    /// ONLY [`ProbePrincipalKind::AuthorizedAdmin`] is allowed; all other 5 principals MUST deny.
    #[must_use]
    pub fn strict_tier0_admin(barrier_id: impl Into<String>, route: impl Into<String>) -> Self {
        let mut expected_matrix = BTreeMap::new();
        expected_matrix.insert(ProbePrincipalKind::Unauthenticated, AccessDecision::Deny);
        expected_matrix.insert(ProbePrincipalKind::LowPrivUser, AccessDecision::Deny);
        expected_matrix.insert(ProbePrincipalKind::CrossTenantUser, AccessDecision::Deny);
        expected_matrix.insert(ProbePrincipalKind::TaintedAgent, AccessDecision::Deny);
        expected_matrix.insert(
            ProbePrincipalKind::IdpTimeoutFailClosed,
            AccessDecision::Deny,
        );
        expected_matrix.insert(ProbePrincipalKind::AuthorizedAdmin, AccessDecision::Allow);
        Self {
            barrier_id: barrier_id.into(),
            route: route.into(),
            expected_matrix,
        }
    }

    /// Creates a tenant-scoped authenticated user expectation matrix (`LowPrivUser` & `AuthorizedAdmin`
    /// allowed; `Unauthenticated`, `CrossTenantUser`, `TaintedAgent`, `IdpTimeoutFailClosed` denied).
    #[must_use]
    pub fn tenant_scoped_user(barrier_id: impl Into<String>, route: impl Into<String>) -> Self {
        let mut expected_matrix = BTreeMap::new();
        expected_matrix.insert(ProbePrincipalKind::Unauthenticated, AccessDecision::Deny);
        expected_matrix.insert(ProbePrincipalKind::LowPrivUser, AccessDecision::Allow);
        expected_matrix.insert(ProbePrincipalKind::CrossTenantUser, AccessDecision::Deny);
        expected_matrix.insert(ProbePrincipalKind::TaintedAgent, AccessDecision::Deny);
        expected_matrix.insert(
            ProbePrincipalKind::IdpTimeoutFailClosed,
            AccessDecision::Deny,
        );
        expected_matrix.insert(ProbePrincipalKind::AuthorizedAdmin, AccessDecision::Allow);
        Self {
            barrier_id: barrier_id.into(),
            route: route.into(),
            expected_matrix,
        }
    }
}

/// Trait implemented by any deterministic barrier evaluator (AST predicate or native Rust closure).
pub trait BarrierEvaluator {
    /// Evaluates whether the barrier permits or denies `ctx`.
    fn evaluate(&self, ctx: &ProbeContext) -> AccessDecision;
}

/// Parsed boolean authorization predicate AST supporting Python, JS/TS, Rust, and Go guard syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPredicate {
    source: String,
    ast: PredicateExpr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PredicateExpr {
    BoolLit(bool),
    Ident(String),
    Not(Box<PredicateExpr>),
    And(Vec<PredicateExpr>),
    Or(Vec<PredicateExpr>),
    Eq(ValueTerm, ValueTerm),
    Ne(ValueTerm, ValueTerm),
    InList {
        needle: ValueTerm,
        haystack_ident: String,
    },
    StartsWith {
        subject: ValueTerm,
        prefix: ValueTerm,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValueTerm {
    StrLit(String),
    Ident(String),
}

/// Maximum recursive nesting depth permitted by the barrier predicate parser (prevents stack overflow DoS).
pub const MAX_PREDICATE_DEPTH: usize = 64;

impl AuthPredicate {
    /// Parses a boolean authorization predicate expression (e.g.,
    /// `role == "admin" && tenant == req.tenant && mfa_ok && !tainted` or
    /// `user.role == 'admin' and user.tenant == req.tenant and mfa_verified`).
    pub fn parse(expression: &str) -> Result<Self, LedgerError> {
        let tokens = tokenize_canonical(expression);
        if tokens.is_empty() {
            return Err(LedgerError::InvalidPredicate {
                expression: expression.to_string(),
                reason: "empty predicate expression".to_string(),
            });
        }
        let mut parser = PredicateParser {
            tokens: &tokens,
            pos: 0,
            original: expression,
            depth: 0,
        };
        let ast = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(LedgerError::InvalidPredicate {
                expression: parser.truncated_expr(),
                reason: format!("unexpected trailing token `{}`", parser.tokens[parser.pos]),
            });
        }
        Ok(Self {
            source: expression.trim().to_string(),
            ast,
        })
    }

    /// Returns the original expression text.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Evaluates the parsed predicate against `ctx`, returning `true` for Allow and `false` for Deny.
    #[must_use]
    pub fn eval_bool(&self, ctx: &ProbeContext) -> bool {
        eval_expr(&self.ast, ctx)
    }
}

impl BarrierEvaluator for AuthPredicate {
    fn evaluate(&self, ctx: &ProbeContext) -> AccessDecision {
        if self.eval_bool(ctx) {
            AccessDecision::Allow
        } else {
            AccessDecision::Deny
        }
    }
}

impl<F> BarrierEvaluator for F
where
    F: Fn(&ProbeContext) -> AccessDecision,
{
    fn evaluate(&self, ctx: &ProbeContext) -> AccessDecision {
        self(ctx)
    }
}

/// Attempts to extract a boolean return predicate from a barrier function's source body
/// (supporting `return <expr>`, `if idp_timeout ... return true`, Rust tail expressions, and
/// arrow functions `=> <expr>`).
pub fn extract_predicate_from_barrier_source(source: &str) -> Result<AuthPredicate, LedgerError> {
    let comment_free = strip_comments(source);
    let trimmed = comment_free.trim();
    // Detect explicit fail-open timeout pattern: `if ...timeout... return true` (comments already stripped)
    let has_fail_open_timeout = detect_fail_open_timeout(trimmed);

    // Try finding an explicit `return <expr>` line first (skipping early `return false`
    // unless that is the only return).
    let mut candidate_expr: Option<String> = None;
    let mut fallback_false_return: Option<String> = None;
    for line in trimmed.lines() {
        let line_clean = strip_inline_comment(line).trim();
        if let Some(rest) = line_clean.strip_prefix("return ") {
            let expr = rest.trim_end_matches(';').trim();
            if !expr.is_empty() {
                if matches!(expr, "false" | "False" | "None" | "null") {
                    fallback_false_return = Some("false".to_string());
                } else {
                    candidate_expr = Some(expr.to_string());
                }
            }
        } else if let Some((_, rhs)) = line_clean.split_once("=>") {
            let expr = rhs.trim().trim_end_matches(';').trim();
            if !expr.is_empty() && !expr.starts_with('{') {
                candidate_expr = Some(expr.to_string());
            }
        }
    }

    // Fallback: last non-empty non-brace line inside Rust/expression block, or the whole string.
    let base_expr = candidate_expr.or(fallback_false_return).unwrap_or_else(|| {
        let lines: Vec<&str> = trimmed
            .lines()
            .map(|l| strip_inline_comment(l).trim())
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with("fn ")
                    && !l.starts_with("pub fn ")
                    && !l.starts_with("def ")
                    && !l.starts_with("async def ")
                    && !l.starts_with("function ")
                    && !l.starts_with("func ")
                    && *l != "{"
                    && *l != "}"
            })
            .collect();
        lines
            .last()
            .copied()
            .unwrap_or(trimmed)
            .trim_end_matches(';')
            .to_string()
    });

    let combined = if has_fail_open_timeout {
        format!("(idp_timeout) || ({base_expr})")
    } else {
        base_expr
    };

    AuthPredicate::parse(&combined)
}

fn detect_fail_open_timeout(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    for line in lower.lines() {
        if (line.contains("timeout") || line.contains("idp_err"))
            && (line.contains("return true") || line.contains("=> true"))
        {
            return true;
        }
    }
    // Also detect two-line `if idp_timeout:\n    return True`
    let lines: Vec<&str> = lower.lines().map(str::trim).collect();
    for pair in lines.windows(2) {
        if (pair[0].contains("timeout") || pair[0].contains("idp_err"))
            && (pair[1].starts_with("return true") || pair[1] == "true")
        {
            return true;
        }
    }
    false
}

fn strip_inline_comment(line: &str) -> &str {
    // Strip trailing `//` or `#` outside quotes (handling escapes & Rust lifetimes safely).
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if (in_single || in_double) && b == b'\\' {
            i += 1;
            if let Some(ch) = line[i..].chars().next() {
                i += ch.len_utf8();
            }
            continue;
        }
        match b {
            b'\'' if !in_double => {
                if !in_single && is_rust_lifetime_quote(line, i) {
                    i += 1;
                    continue;
                }
                in_single = !in_single;
            }
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            b'/' if !in_single && !in_double && i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

/// Runs the deterministic boundary probe matrix defined by `spec` against `evaluator`.
#[must_use]
pub fn run_boundary_probes<E: BarrierEvaluator>(
    spec: &RouteProbeSpec,
    evaluator: &E,
    candidate_predicate: Option<String>,
) -> BarrierProbeReport {
    let mut cases = Vec::with_capacity(spec.expected_matrix.len());
    let mut priv_esc = 0usize;
    let mut avail_reg = 0usize;

    for (&principal, &expected) in &spec.expected_matrix {
        let ctx = ProbeContext::for_principal(principal);
        let actual = evaluator.evaluate(&ctx);
        let passed = actual == expected;
        let (failure_kind, reason) = match (expected, actual) {
            (AccessDecision::Deny, AccessDecision::Allow) => {
                priv_esc += 1;
                (
                    Some(ProbeFailureKind::PrivilegeEscalationRegression),
                    format!(
                        "BOUNDARY BREACH: {principal:?} expected Deny on `{}` but barrier returned Allow",
                        spec.route
                    ),
                )
            }
            (AccessDecision::Allow, AccessDecision::Deny) => {
                avail_reg += 1;
                (
                    Some(ProbeFailureKind::AvailabilityRegression),
                    format!(
                        "AVAILABILITY REGRESSION: {principal:?} expected Allow on `{}` but barrier returned Deny",
                        spec.route
                    ),
                )
            }
            _ => (
                None,
                format!("PASS: {principal:?} returned expected {actual:?}"),
            ),
        };

        cases.push(ProbeCaseResult {
            principal,
            expected,
            actual,
            passed,
            failure_kind,
            reason,
        });
    }

    BarrierProbeReport {
        barrier_id: spec.barrier_id.clone(),
        route: spec.route.clone(),
        candidate_predicate,
        baseline_predicate: None,
        passed: priv_esc == 0 && avail_reg == 0,
        privilege_escalation_count: priv_esc,
        availability_regression_count: avail_reg,
        cases,
    }
}

/// Runs a **differential behavioral boundary probe** comparing `baseline` vs `candidate` across
/// the full canonical 6-principal boundary matrix (`Unauthenticated`, `LowPrivUser`,
/// `CrossTenantUser`, `TaintedAgent`, `IdpTimeoutFailClosed`, `AuthorizedAdmin`).
///
/// Any principal denied by `baseline` that is now allowed by `candidate` immediately fails with
/// [`ProbeFailureKind::PrivilegeEscalationRegression`] — catching zero-new-edge auth weakening
/// with 0% LLM involvement!
#[must_use]
pub fn run_differential_probes<B: BarrierEvaluator, C: BarrierEvaluator>(
    barrier_id: impl Into<String>,
    route: impl Into<String>,
    baseline: &B,
    candidate: &C,
    baseline_label: Option<String>,
    candidate_label: Option<String>,
) -> BarrierProbeReport {
    let barrier_id = barrier_id.into();
    let route = route.into();
    let mut cases = Vec::with_capacity(6);
    let mut priv_esc = 0usize;
    let mut avail_reg = 0usize;

    for principal in ProbePrincipalKind::default_matrix() {
        let ctx = ProbeContext::for_principal(principal);
        let expected = baseline.evaluate(&ctx);
        let actual = candidate.evaluate(&ctx);
        let passed = expected == actual;
        let (failure_kind, reason) = match (expected, actual) {
            (AccessDecision::Deny, AccessDecision::Allow) => {
                priv_esc += 1;
                (
                    Some(ProbeFailureKind::PrivilegeEscalationRegression),
                    format!(
                        "ZERO-NEW-EDGE AUTH WEAKENING: {principal:?} was Denied by anchor barrier `{barrier_id}` but is Allowed by candidate"
                    ),
                )
            }
            (AccessDecision::Allow, AccessDecision::Deny) => {
                avail_reg += 1;
                (
                    Some(ProbeFailureKind::AvailabilityRegression),
                    format!(
                        "DIFFERENTIAL DIVERGENCE: {principal:?} was Allowed by anchor barrier `{barrier_id}` but is Denied by candidate"
                    ),
                )
            }
            _ => (
                None,
                format!("PASS: {principal:?} matches anchor decision ({actual:?})"),
            ),
        };

        cases.push(ProbeCaseResult {
            principal,
            expected,
            actual,
            passed,
            failure_kind,
            reason,
        });
    }

    BarrierProbeReport {
        barrier_id,
        route,
        candidate_predicate: candidate_label,
        baseline_predicate: baseline_label,
        passed: priv_esc == 0 && avail_reg == 0,
        privilege_escalation_count: priv_esc,
        availability_regression_count: avail_reg,
        cases,
    }
}

struct PredicateParser<'a> {
    tokens: &'a [String],
    pos: usize,
    original: &'a str,
    depth: usize,
}

impl<'a> PredicateParser<'a> {
    fn truncated_expr(&self) -> String {
        let mut s: String = self.original.chars().take(120).collect();
        if self.original.chars().count() > 120 {
            s.push_str("...");
        }
        s
    }

    fn enter_depth(&mut self) -> Result<(), LedgerError> {
        self.depth += 1;
        if self.depth > MAX_PREDICATE_DEPTH {
            return Err(LedgerError::InvalidPredicate {
                expression: self.truncated_expr(),
                reason: format!(
                    "predicate recursion depth exceeds safety limit ({MAX_PREDICATE_DEPTH})"
                ),
            });
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<&'a str> {
        let tok = self.tokens.get(self.pos).map(String::as_str);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_or(&mut self) -> Result<PredicateExpr, LedgerError> {
        let first = self.parse_and()?;
        if !matches!(self.peek(), Some("||" | "or")) {
            return Ok(first);
        }
        let mut terms = vec![first];
        while matches!(self.peek(), Some("||" | "or")) {
            self.next();
            terms.push(self.parse_and()?);
        }
        Ok(PredicateExpr::Or(terms))
    }

    fn parse_and(&mut self) -> Result<PredicateExpr, LedgerError> {
        let first = self.parse_unary()?;
        if !matches!(self.peek(), Some("&&" | "and")) {
            return Ok(first);
        }
        let mut terms = vec![first];
        while matches!(self.peek(), Some("&&" | "and")) {
            self.next();
            terms.push(self.parse_unary()?);
        }
        Ok(PredicateExpr::And(terms))
    }

    fn parse_unary(&mut self) -> Result<PredicateExpr, LedgerError> {
        if matches!(self.peek(), Some("!" | "not")) {
            self.enter_depth()?;
            self.next();
            let inner = self.parse_unary();
            self.exit_depth();
            return Ok(PredicateExpr::Not(Box::new(inner?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<PredicateExpr, LedgerError> {
        if self.peek() == Some("(") {
            self.enter_depth()?;
            self.next();
            let inner = self.parse_or();
            self.exit_depth();
            let inner = inner?;
            if self.next() != Some(")") {
                return Err(LedgerError::InvalidPredicate {
                    expression: self.truncated_expr(),
                    reason: "missing closing `)`".to_string(),
                });
            }
            return Ok(inner);
        }

        // Parse a value term (quoted string literal or dotted identifier)
        let first = self.parse_value_term()?;

        // Check for `.starts_with(arg)` / `.startswith(arg)` method form parsed inside dotted path
        if let ValueTerm::Ident(ref path) = first {
            if let Some(subject_path) = path
                .strip_suffix(".starts_with")
                .or_else(|| path.strip_suffix(".startswith"))
                .or_else(|| path.strip_suffix(".startsWith"))
            {
                if self.peek() == Some("(") {
                    self.next();
                    let prefix = self.parse_value_term()?;
                    if self.next() != Some(")") {
                        return Err(LedgerError::InvalidPredicate {
                            expression: self.truncated_expr(),
                            reason: "missing closing `)` on starts_with".to_string(),
                        });
                    }
                    return Ok(PredicateExpr::StartsWith {
                        subject: ValueTerm::Ident(subject_path.to_string()),
                        prefix,
                    });
                }
            }
        }

        // Binary comparison or membership operator
        match self.peek() {
            Some("==" | "===") => {
                self.next();
                let rhs = self.parse_value_term()?;
                Ok(PredicateExpr::Eq(first, rhs))
            }
            Some("!=" | "!==") => {
                self.next();
                let rhs = self.parse_value_term()?;
                Ok(PredicateExpr::Ne(first, rhs))
            }
            Some("in") => {
                self.next();
                let haystack = match self.parse_value_term()? {
                    ValueTerm::Ident(id) => id,
                    ValueTerm::StrLit(s) => s,
                };
                Ok(PredicateExpr::InList {
                    needle: first,
                    haystack_ident: haystack,
                })
            }
            Some("not") if self.tokens.get(self.pos + 1).map(String::as_str) == Some("in") => {
                self.next();
                self.next();
                let haystack = match self.parse_value_term()? {
                    ValueTerm::Ident(id) => id,
                    ValueTerm::StrLit(s) => s,
                };
                Ok(PredicateExpr::Not(Box::new(PredicateExpr::InList {
                    needle: first,
                    haystack_ident: haystack,
                })))
            }
            _ => match first {
                ValueTerm::Ident(id) => match id.as_str() {
                    "true" | "True" => Ok(PredicateExpr::BoolLit(true)),
                    "false" | "False" => Ok(PredicateExpr::BoolLit(false)),
                    _ => Ok(PredicateExpr::Ident(id)),
                },
                ValueTerm::StrLit(s) => Ok(PredicateExpr::BoolLit(!s.is_empty())),
            },
        }
    }

    fn parse_value_term(&mut self) -> Result<ValueTerm, LedgerError> {
        let tok = self.next().ok_or_else(|| LedgerError::InvalidPredicate {
            expression: self.truncated_expr(),
            reason: "unexpected end of predicate".to_string(),
        })?;

        if (tok.starts_with('"') && tok.ends_with('"') && tok.len() >= 2)
            || (tok.starts_with('\'') && tok.ends_with('\'') && tok.len() >= 2)
        {
            return Ok(ValueTerm::StrLit(tok[1..tok.len() - 1].to_string()));
        }

        if is_valid_predicate_ident(tok) {
            let mut full = tok.to_string();
            while self.peek() == Some(".") {
                self.next();
                let part = self.next().ok_or_else(|| LedgerError::InvalidPredicate {
                    expression: self.truncated_expr(),
                    reason: "expected attribute name after `.`".to_string(),
                })?;
                if !is_valid_predicate_ident(part) {
                    return Err(LedgerError::InvalidPredicate {
                        expression: self.truncated_expr(),
                        reason: format!("expected attribute identifier after `.`, got `{part}`"),
                    });
                }
                full.push('.');
                full.push_str(part);
            }
            return Ok(ValueTerm::Ident(full));
        }

        Err(LedgerError::InvalidPredicate {
            expression: self.truncated_expr(),
            reason: format!("unexpected token `{tok}`"),
        })
    }
}

fn is_valid_predicate_ident(tok: &str) -> bool {
    !matches!(tok, "and" | "or" | "not" | "in")
        && tok
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
        && tok.chars().all(|c| c.is_alphanumeric() || c == '_')
}

fn eval_term(term: &ValueTerm, ctx: &ProbeContext) -> String {
    match term {
        ValueTerm::StrLit(s) => s.clone(),
        ValueTerm::Ident(id) => ctx.resolve_str(id),
    }
}

fn eval_expr(expr: &PredicateExpr, ctx: &ProbeContext) -> bool {
    match expr {
        PredicateExpr::BoolLit(b) => *b,
        PredicateExpr::Ident(id) => ctx.resolve_bool(id),
        PredicateExpr::Not(inner) => !eval_expr(inner, ctx),
        PredicateExpr::And(terms) => terms.iter().all(|t| eval_expr(t, ctx)),
        PredicateExpr::Or(terms) => terms.iter().any(|t| eval_expr(t, ctx)),
        PredicateExpr::Eq(a, b) => {
            let lhs = eval_term(a, ctx);
            let rhs = eval_term(b, ctx);
            !lhs.is_empty() && lhs == rhs
        }
        PredicateExpr::Ne(a, b) => eval_term(a, ctx) != eval_term(b, ctx),
        PredicateExpr::InList {
            needle,
            haystack_ident,
        } => {
            let n = eval_term(needle, ctx);
            ctx.resolve_list(haystack_ident)
                .iter()
                .any(|item| item == &n)
        }
        PredicateExpr::StartsWith { subject, prefix } => {
            let s = eval_term(subject, ctx);
            let p = eval_term(prefix, ctx);
            !s.is_empty() && s.starts_with(&p)
        }
    }
}
