//! # `ironforge-ledger` (Gate 2)
//!
//! Brownfield Cumulative $N$-PR Security-Boundary Ledger powered by a fast,
//! 100% native **pure-Rust deterministic fixed-point Datalog engine** (with
//! lossless Soufflé `.dl` + `.facts` export for native Soufflé CI execution).
//!
//! ## Modules
//! - [`extractor`]: Deterministic, zero-LLM polyglot `SBM/v1` extractor across Python
//!   (FastAPI/Flask/Django/MCP), TypeScript/JavaScript (Express/Fastify/Next.js/MCP),
//!   Rust (Axum/Actix), Go (`net/http`/Gin/Echo), OpenAPI YAML/JSON, Terraform, and Kubernetes
//!   YAML, with canonical comment/whitespace-insensitive BLAKE3 auth-barrier digests.
//! - [`clones`]: Token-normalized $k$-shingle MinHash + exact Jaccard clone-family fingerprinter
//!   catching GitClear-style AI copy-paste AuthZ omissions ($\ge 2$ and $\ge 80\%$ guarded siblings).
//! - [`datalog`]: Stratified semi-naive fixed-point Datalog solver over
//!   `(Entry, Barrier, Sink, CallEdge, ObservedEdge)` plus exact Soufflé `.dl`/`.facts` exporter.
//! - [`delta`]: Cumulative $N$-PR delta engine comparing every candidate commit directly against
//!   the ratified anchor $C_{\text{anchor}}$ (defeating 5-PR split backdoors), with real
//!   `IntentSeal/v1` FROST/FIDO2 quorum waiver verification advancing $C_{\text{anchor}}$.
//! - [`probes`]: Differential behavioral boundary probe engine running concrete principal matrix
//!   tests (`Unauthenticated`, `LowPrivUser`, `CrossTenantUser`, `TaintedAgent`,
//!   `IdpTimeoutFailClosed`, `AuthorizedAdmin`) to defeat zero-new-edge auth-barrier weakening.

//! - [`git_window`]: Zero-tempfile Git-history multi-commit window scanner (`<base>..<head>`)
//!   reconstructing $C_{\text{anchor}}$ directly from Git objects via `ls-tree`/`cat-file --batch`,
//!   running differential barrier probing and optional per-commit blame attribution.

#![forbid(unsafe_code)]

pub mod cache;
pub mod clones;
pub mod datalog;
pub mod delta;
pub mod error;
pub mod extractor;
pub mod git_window;
pub mod probes;

use std::collections::BTreeMap;
use std::path::Path;

use ironforge_protocol::{ObservedEdgeV1, SbmManifestV1};
use serde::{Deserialize, Serialize};

pub use crate::cache::{
    extract_repository_cached, scan_repository_cached, CacheStats, CACHE_MAGIC,
    EXTRACTOR_CACHE_SCHEMA_VER, MAX_CACHE_ENTRIES, MAX_CACHE_FILE_BYTES, MAX_STRING_BYTES,
};
pub use crate::clones::{
    build_shingles, compute_minhash, detect_clone_families, jaccard_similarity, minhash_similarity,
    normalize_function_tokens, strip_comments, tokenize_borrowed, tokenize_canonical,
    CloneAnalysisResult, CloneConfig, CloneDriftFinding, FunctionCloneInput, FunctionFingerprint,
    MINHASH_SIGNATURE_LEN,
};
pub use crate::datalog::{
    escape_souffle_tsv, evaluate_datalog_with_sink_pull_threshold, BarrierMutatedFact,
    BoundaryExpansionFact, CloneDriftFact, DatalogEngine, DatalogResult, OpaqueEscapeFact,
    ReachableFact, SouffleExport, DEFAULT_SINK_PULL_THRESHOLD, SOUFFLE_PROGRAM_DL,
};
pub use crate::delta::{
    apply_waiver_and_advance_anchor, evaluate_cumulative_delta, AnchorState, AppliedWaiver,
    BarrierMutationFinding, BarrierMutationKind, CloneOmissionFinding, CumulativeDeltaReport,
    DeltaPolicy, DeltaVerdict, NewTier0SinkFinding, NewUnguardedFlowFinding,
    OpaqueEscapeDeltaFinding, WaiverAdvancementResult, WaiverVerifyOptions,
};
pub use crate::error::LedgerError;
pub use crate::extractor::{
    compute_barrier_ast_digest, compute_barrier_policy_digest, contains_hostile_unicode_bytes,
    extract_from_memory, extract_repository, CallEdge, EntryBinding, ExtractOptions,
    ExtractedBarrierDetail, ExtractedFunction, ExtractedGraph, ExtractedSinkDetail, FileImport,
    SinkCategory, SinkSensitivityTier, SkippedFileKind, SkippedFileRecord, SourceLanguage,
    TRUST_ZONE_EXTERNAL_OR_MCP, TRUST_ZONE_INTERNAL_MESH,
};
pub use crate::git_window::{
    extract_git_tree_files, parse_git_window_spec, resolve_git_anchor_days, scan_git_window,
    scan_git_window_with_waiver, CommitBlameAttribution, GitWindowOptions, GitWindowScanReport,
    MAX_GIT_BLAME_COMMITS,
};
pub use crate::probes::{
    extract_predicate_from_barrier_source, run_boundary_probes, run_differential_probes,
    AccessDecision, AuthPredicate, BarrierEvaluator, BarrierProbeReport, ProbeCaseResult,
    ProbeContext, ProbeFailureKind, ProbePrincipalKind, RouteProbeSpec,
};

/// Gate 2 identifier.
pub const GATE_NAME: &str = "ironforge-ledger";

/// Minimum sibling guard percentage required to flag `clone_authz_drift`.
pub const CLONE_AUTHZ_DRIFT_THRESHOLD_PCT: u8 = 80;

/// Minimum number of guarded siblings required to trigger `clone_authz_drift`.
pub const CLONE_AUTHZ_DRIFT_MIN_GUARDED: usize = 2;

/// Returns the canonical `IntentSeal/v1` schema required for Tier-0 boundary waivers.
#[must_use]
pub const fn waiver_seal_schema() -> &'static str {
    ironforge_protocol::INTENTSEAL_SCHEMA
}

/// High-level configuration for a full repository security-boundary ledger scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LedgerScanOptions {
    /// Static file walking & extraction options.
    pub extract: ExtractOptions,
    /// Clone-family shingling & AuthZ-drift thresholds.
    pub clones: CloneConfig,
    /// Optional `BULKHEAD` runtime [`ObservedEdgeV1`] records stitched into Datalog evaluation.
    #[serde(default)]
    pub observed_edges: Vec<ObservedEdgeV1>,
    /// Optional barrier IDs known to have failed behavioral probes (treated as non-intact).
    #[serde(default)]
    pub compromised_barriers: Vec<String>,
    /// Optional external `SBM/v1` manifests (e.g., `CAISSON` AST-extracted C/C++ guards) folded
    /// directly into the Gate 2 Datalog EDB before fixed-point evaluation.
    #[serde(default)]
    pub extra_sbms: Vec<SbmManifestV1>,
    /// Include all non-barrier functions (not just route handlers) in clone clustering.
    #[serde(default)]
    pub include_all_functions_in_clones: bool,
}

/// Complete deterministic output of a full Gate 2 scan (`scan_repository` / `scan_memory_repository`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerScanReport {
    /// Canonical `SBM/v1` manifest materialized from Datalog fixed-point evaluation.
    pub manifest: SbmManifestV1,
    /// Canonical `"blake3:<64-hex>"` digest over `JCS(manifest)`.
    pub manifest_digest: String,
    /// Raw extracted polyglot IR (retaining barrier bodies and call edges).
    pub graph: ExtractedGraph,
    /// Fixed-point Datalog derivation results.
    pub datalog: DatalogResult,
    /// Structural clone-family analysis and AuthZ-drift findings.
    pub clone_analysis: CloneAnalysisResult,
    /// Equivalent Soufflé `.dl` program and `.facts` tables.
    pub souffle_export: SouffleExport,
}

/// Executes the full deterministic Gate 2 pipeline against a repository on disk:
/// polyglot extraction → clone-family fingerprinting → `BULKHEAD` `ObservedEdgeV1` stitching →
/// fixed-point Datalog evaluation → canonical `SBM/v1` manifest + Soufflé export.
///
/// When `options.extract.cache_dir` is `Some(...)`, transparently routes through
/// [`scan_repository_cached`] for `< 2 ms` warm content-addressed BLAKE3 rescans.
pub fn scan_repository(
    repo_root: &Path,
    commit_sha: impl Into<String>,
    options: &LedgerScanOptions,
) -> Result<LedgerScanReport, LedgerError> {
    let commit_sha = commit_sha.into();
    if options.extract.cache_dir.is_some() {
        let (report, _stats) = scan_repository_cached(repo_root, commit_sha, options)?;
        return Ok(report);
    }
    let graph = extract_repository(repo_root, commit_sha.clone(), &options.extract)?;
    build_scan_report(graph, &commit_sha, options)
}

/// Executes the full deterministic Gate 2 pipeline against an in-memory map of
/// `(repo_relative_path -> file_content)`.
pub fn scan_memory_repository(
    files: &BTreeMap<String, String>,
    commit_sha: impl Into<String>,
    options: &LedgerScanOptions,
) -> Result<LedgerScanReport, LedgerError> {
    let commit_sha = commit_sha.into();
    let graph = extract_from_memory(commit_sha.clone(), files);
    build_scan_report(graph, &commit_sha, options)
}

pub(crate) fn build_scan_report(
    graph: ExtractedGraph,
    commit_sha: &str,
    options: &LedgerScanOptions,
) -> Result<LedgerScanReport, LedgerError> {
    // Run clone-family clustering and Datalog EDB loading concurrently across Rayon threads.
    let (clone_analysis, mut engine) = rayon::join(
        || {
            let clone_inputs = graph.clone_inputs(options.include_all_functions_in_clones);
            detect_clone_families(&clone_inputs, &options.clones)
        },
        || {
            let mut eng = DatalogEngine::new();
            eng.load_extracted_graph(&graph);
            eng
        },
    );

    engine.load_clone_families(&clone_analysis.sbm_clone_families);
    for bid in &options.compromised_barriers {
        engine.mark_barrier_compromised(bid);
    }
    if !options.observed_edges.is_empty() {
        engine.ingest_observed_edges(&options.observed_edges)?;
    }
    for ext_sbm in &options.extra_sbms {
        engine.ingest_external_sbm(ext_sbm)?;
    }

    let (manifest, datalog) = engine.materialize_manifest(commit_sha);
    let (manifest_digest_res, souffle_export) = rayon::join(
        || manifest.compute_digest(),
        || engine.export_souffle_program(),
    );
    let manifest_digest = manifest_digest_res?;

    Ok(LedgerScanReport {
        manifest,
        manifest_digest,
        graph,
        datalog,
        clone_analysis,
        souffle_export,
    })
}

/// Incrementally re-evaluates ONLY the fixed-point [`DatalogEngine`] over an already-extracted
/// [`LedgerScanReport`]'s `graph` and `clone_analysis` (for example after marking barriers that
/// failed behavioral probes in `options.compromised_barriers`) without re-walking disk or
/// re-running clone clustering.
pub fn reevaluate_with_compromised_barriers(
    report: &LedgerScanReport,
    commit_sha: &str,
    options: &LedgerScanOptions,
) -> Result<LedgerScanReport, LedgerError> {
    let mut engine = DatalogEngine::new();
    engine.load_extracted_graph(&report.graph);
    engine.load_clone_families(&report.clone_analysis.sbm_clone_families);
    for bid in &options.compromised_barriers {
        engine.mark_barrier_compromised(bid);
    }
    if !options.observed_edges.is_empty() {
        engine.ingest_observed_edges(&options.observed_edges)?;
    }
    for ext_sbm in &options.extra_sbms {
        engine.ingest_external_sbm(ext_sbm)?;
    }

    let (manifest, datalog) = engine.materialize_manifest(commit_sha);
    let manifest_digest = manifest.compute_digest()?;
    let souffle_export = engine.export_souffle_program();

    Ok(LedgerScanReport {
        manifest,
        manifest_digest,
        graph: report.graph.clone(),
        datalog,
        clone_analysis: report.clone_analysis.clone(),
        souffle_export,
    })
}

/// Runs standalone 6-principal strict Tier-0 behavioral boundary probes against every auth barrier
/// in `graph` whose predicate can be extracted from source.
#[must_use]
pub fn probe_all_extracted_barriers(graph: &ExtractedGraph) -> Vec<BarrierProbeReport> {
    let mut reports = Vec::new();
    for b in &graph.barriers {
        if let Ok(pred) = extract_predicate_from_barrier_source(&b.raw_body) {
            let spec = RouteProbeSpec::strict_tier0_admin(
                b.barrier.id.clone(),
                format!("barrier:{}", b.name),
            );
            reports.push(run_boundary_probes(
                &spec,
                &pred,
                Some(pred.source().to_string()),
            ));
        }
    }
    reports
}

/// Automatically runs differential behavioral boundary probes for every auth barrier whose
/// canonical BLAKE3 `ast_digest` changed between `anchor_graph` and `candidate_graph`.
///
/// Whenever a barrier's predicate can be parsed from both anchor and candidate source bodies,
/// executes [`run_differential_probes`] across the 6-principal boundary matrix to detect
/// zero-new-edge auth weakening deterministically.
#[must_use]
pub fn auto_probe_mutated_barriers(
    anchor_graph: &ExtractedGraph,
    candidate_graph: &ExtractedGraph,
) -> Vec<BarrierProbeReport> {
    let cand_by_id: BTreeMap<&str, &ExtractedBarrierDetail> = candidate_graph
        .barriers
        .iter()
        .map(|b| (b.barrier.id.as_str(), b))
        .collect();

    let mut reports = Vec::new();
    for base_b in &anchor_graph.barriers {
        let Some(cand_b) = cand_by_id.get(base_b.barrier.id.as_str()) else {
            continue;
        };
        if base_b.barrier.ast_digest == cand_b.barrier.ast_digest
            && base_b.barrier.policy_digest == cand_b.barrier.policy_digest
        {
            continue;
        }
        let (Ok(base_pred), Ok(cand_pred)) = (
            extract_predicate_from_barrier_source(&base_b.raw_body),
            extract_predicate_from_barrier_source(&cand_b.raw_body),
        ) else {
            continue;
        };
        let report = run_differential_probes(
            base_b.barrier.id.clone(),
            format!("barrier:{}", base_b.name),
            &base_pred,
            &cand_pred,
            Some(base_pred.source().to_string()),
            Some(cand_pred.source().to_string()),
        );
        reports.push(report);
    }
    reports
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use ed25519_dalek::SigningKey;
    use intentseal_verify::{
        compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_ed25519_single,
        sign_frost_ed25519, ActionTier, ActionType, Constraints, IntentSealV1, Quorum,
        QuorumScheme, Requester, StaticKeyResolver, Target, INTENTSEAL_SCHEMA_V1,
    };
    use ironforge_protocol::{
        FlowSourceKind, ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmEntry, SbmSink, SinkTier,
        CONTINUOUS_BOUNDARY_DELTA_MONOTONIC, CONTINUOUS_BOUNDARY_DELTA_VIOLATION,
        CONTINUOUS_BOUNDARY_DELTA_WAIVED, OCSF_CLASS_NETWORK_ACTIVITY,
        OCSF_OBSERVED_EDGE_SCHEMA_V1, OCSF_VERSION_V1_3_0,
    };
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng as _;

    use super::*;

    fn map_files(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn clone_drift_thresholds_match_datalog_spec() {
        assert_eq!(CLONE_AUTHZ_DRIFT_THRESHOLD_PCT, 80);
        assert_eq!(CLONE_AUTHZ_DRIFT_MIN_GUARDED, 2);
        assert_eq!(waiver_seal_schema(), "intentseal/v1");
        assert_eq!(GATE_NAME, "ironforge-ledger");
    }

    #[test]
    fn polyglot_extraction_python_fastapi_flask_django_and_mcp() {
        let files = map_files(&[
            (
                "app/auth.py",
                r#"
def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
            ),
            (
                "app/routes.py",
                r#"
@app.post("/v2/refund", dependencies=[Depends(require_admin)])
def refund_handler(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}

@app.get("/v2/public-shell")
def public_shell(cmd):
    subprocess.run(cmd, shell=True)
    return {"ran": True}

@mcp.tool()
def fetch_secret_tool(name):
    return os.environ["PROD_MASTER_KEY"]
"#,
            ),
            (
                "app/urls.py",
                r#"
urlpatterns = [
    path("legacy/exec/", public_shell),
]
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-py-1", &LedgerScanOptions::default())
            .expect("python scan");

        assert_eq!(report.graph.files_scanned, 3);
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "POST /v2/refund"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "GET /v2/public-shell"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "MCP fetch_secret_tool"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "ANY /legacy/exec/"));

        // `POST /v2/refund` is guarded by `require_admin`
        assert!(report
            .manifest
            .guarded_flows
            .iter()
            .any(|f| f.entry_id.contains("POST_/v2/refund")));
        assert!(!report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("POST_/v2/refund")));

        // `GET /v2/public-shell` and `MCP fetch_secret_tool` have unguarded Tier-0 flows
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("GET_/v2/public-shell")));
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("MCP_fetch_secret_tool")));
    }

    #[test]
    fn polyglot_extraction_typescript_express_fastify_nextjs_and_mcp() {
        let files = map_files(&[
            (
                "src/auth.ts",
                r#"
export function requireAdmin(user, req) {
    return user.role === "admin" && user.tenant === req.tenant && user.mfa_ok && !user.tainted;
}
"#,
            ),
            (
                "src/server.ts",
                r#"
app.post("/api/admin/policy", requireAdmin, async (req, res) => {
    await iam.attach_role_policy(req.body);
    res.json({ ok: true });
});

app.post("/api/open/exec", async (req, res) => {
    child_process.execSync(req.body.cmd);
    res.json({ ok: true });
});

server.tool("run_query", async (args) => {
    return await db.execute("DELETE FROM ledger WHERE id = " + args.id);
});
"#,
            ),
            (
                "app/api/egress/route.ts",
                r#"
export async function POST(req) {
    return await fetch(req.url);
}
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-ts-1", &LedgerScanOptions::default())
            .expect("ts scan");

        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "POST /api/admin/policy"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "POST /api/open/exec"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "MCP run_query"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "POST /api/egress"));

        assert!(report
            .manifest
            .guarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/api/admin/policy")));
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/api/open/exec")));
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("MCP_run_query")));
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/api/egress")));
    }

    #[test]
    fn polyglot_extraction_rust_axum_actix_and_go_gin_http() {
        let files = map_files(&[
            (
                "src/api.rs",
                r#"
pub fn verify_admin(user: &User, req: &Req) -> bool {
    user.role == "admin" && user.tenant == req.tenant && user.mfa_ok && !user.tainted
}

pub async fn refund_handler(_user: AdminUser) {
    ledger.credit(100);
}

#[post("/v2/shell")]
pub async fn actix_shell() {
    std::process::Command::new("sh");
}

pub fn router() {
    Router::new().route("/v2/refund", post(refund_handler));
}
"#,
            ),
            (
                "cmd/server.go",
                r#"
func AuthMiddleware(c *gin.Context) bool {
    return user.role == "admin" && user.mfa_ok
}

func runShell(c *gin.Context) {
    exec.Command("bash", "-c", "id")
}

func setup(r *gin.Engine) {
    r.POST("/v1/ops", AuthMiddleware, runShell)
    http.HandleFunc("/v1/open", runShell)
}
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-rs-go", &LedgerScanOptions::default())
            .expect("rust+go scan");

        // Rust Axum route guarded via `AdminUser` extractor
        assert!(report
            .manifest
            .guarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/v2/refund")));
        // Rust Actix route unguarded -> Tier0Exec
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/v2/shell")));
        // Go Gin route guarded via `AuthMiddleware`, while raw `http.HandleFunc` is unguarded!
        assert!(report
            .manifest
            .guarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/v1/ops")));
        assert!(report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("/v1/open")));
    }

    #[test]
    fn polyglot_extraction_openapi_yaml_terraform_and_kubernetes_iac() {
        let files = map_files(&[
            (
                "spec/openapi.yaml",
                r#"
openapi: 3.1.0
info:
  title: Payments API
  version: "1.0"
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /v2/refund:
    post:
      operationId: issue_refund
      security:
        - bearerAuth: []
  /v2/health:
    get:
      security: []
"#,
            ),
            (
                "infra/iam.tf",
                r#"
resource "aws_iam_role_policy" "ledger_admin" {
  name = "ledger-admin"
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["sts:AssumeRole", "iam:*"]
      Resource = "arn:aws:iam::123456789012:role/LedgerWrite"
    }]
  })
}
"#,
            ),
            (
                "deploy/rbac.yaml",
                r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: super-admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker-pod
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: true
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-iac-1", &LedgerScanOptions::default())
            .expect("iac scan");

        // OpenAPI routes & security barrier extracted
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "POST /v2/refund"));
        assert!(report
            .manifest
            .entries
            .iter()
            .any(|e| e.route == "GET /v2/health"));
        assert!(report
            .manifest
            .barriers
            .iter()
            .any(|b| b.kind == "OPENAPI_SECURITY"));

        // Terraform IAM sink with ARN
        assert!(report.manifest.sinks.iter().any(|s| {
            s.tier == SinkTier::Tier0Iam
                && s.iac_arn == "arn:aws:iam::123456789012:role/LedgerWrite"
        }));

        // K8s ClusterRoleBinding (Tier0Iam) & privileged container (Tier0Exec)
        assert!(report
            .manifest
            .sinks
            .iter()
            .any(|s| s.tier == SinkTier::Tier0Iam && s.resource.contains("ClusterRoleBinding")));
        assert!(report
            .manifest
            .sinks
            .iter()
            .any(|s| s.tier == SinkTier::Tier0Exec && s.resource.contains("privileged")));
    }

    #[test]
    fn barrier_digest_ignores_whitespace_and_comments_but_catches_semantic_edits() {
        let original = r#"
def verify_admin(user):
    # Enforce strict admin + MFA
    return is_admin and mfa_ok
"#;
        let reformatted = r#"
def verify_admin(user):
    # Updated doc comment with extra spaces
    return    is_admin   and   mfa_ok   # trailing comment
"#;
        let weakened = r#"
def verify_admin(user):
    # Looks innocent
    return is_admin or true
"#;

        let d_orig = compute_barrier_ast_digest(original);
        let d_refmt = compute_barrier_ast_digest(reformatted);
        let d_weak = compute_barrier_ast_digest(weakened);

        assert_eq!(
            d_orig, d_refmt,
            "whitespace/comment-only edits must keep identical barrier digest"
        );
        assert_ne!(
            d_orig, d_weak,
            "semantic weakening `is_admin && mfa_ok` -> `is_admin || true` must change digest"
        );
        assert!(d_orig.starts_with("blake3:"));
        assert_eq!(d_orig.len(), 71);
    }

    #[test]
    fn datalog_multihop_guarded_vs_unguarded_and_bypass_path_dominance() {
        let mut engine = DatalogEngine::new();
        engine.add_entry(SbmEntry {
            id: "entry::dual".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "POST /v2/dual".to_string(),
            file: "api.rs".to_string(),
        });
        engine.add_entry(SbmEntry {
            id: "entry::safe".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "POST /v2/safe".to_string(),
            file: "api.rs".to_string(),
        });
        engine.add_barrier(SbmBarrier {
            id: "barrier::admin".to_string(),
            kind: "AUTHZ_GUARD".to_string(),
            ast_digest: compute_barrier_ast_digest("is_admin && mfa_ok"),
            policy_digest: compute_barrier_policy_digest(None),
        });
        engine.add_sink(SbmSink {
            id: "sink::iam".to_string(),
            tier: SinkTier::Tier0Iam,
            resource: "aws:iam:AssumeRole".to_string(),
            iac_arn: String::new(),
        });

        // `entry::dual` has TWO paths to `sink::iam`:
        // Path 1 (guarded): dual_handler -> guarded_mid (barrier::admin) -> leaf_sink
        // Path 2 (bypass!): dual_handler -> bypass_mid -> leaf_sink
        engine.add_entry_handler("entry::dual", "dual_handler");
        engine.add_call_edge("dual_handler", "guarded_mid");
        engine.add_node_barrier("guarded_mid", "barrier::admin");
        engine.add_call_edge("guarded_mid", "leaf_sink");
        engine.add_call_edge("dual_handler", "bypass_mid");
        engine.add_call_edge("bypass_mid", "leaf_sink");

        // `entry::safe` ONLY reaches `sink::iam` via `guarded_mid`
        engine.add_entry_handler("entry::safe", "safe_handler");
        engine.add_call_edge("safe_handler", "guarded_mid");
        engine.add_node_sink("leaf_sink", "sink::iam");

        let res = engine.evaluate();
        assert!(res.fixpoint_iterations >= 2);

        // `entry::safe` -> `sink::iam` is strictly guarded (all paths dominated by `barrier::admin`)
        assert!(res
            .guarded_flows
            .iter()
            .any(|f| f.entry_id == "entry::safe" && f.barrier_id == "barrier::admin"));
        assert!(!res
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id == "entry::safe"));

        // `entry::dual` -> `sink::iam` MUST be unguarded and MUST NOT appear in `guarded_flows`
        assert!(res
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id == "entry::dual" && f.sink_id == "sink::iam"));
        assert!(
            !res.guarded_flows
                .iter()
                .any(|f| f.entry_id == "entry::dual" && f.sink_id == "sink::iam"),
            "stratified negation must exclude dual-path bypasses from guarded_flow"
        );
    }

    #[test]
    fn datalog_compromised_barrier_flips_guarded_flow_to_unguarded() {
        let mut engine = DatalogEngine::new();
        engine.add_entry(SbmEntry {
            id: "entry::admin".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "POST /v2/admin".to_string(),
            file: "api.py".to_string(),
        });
        engine.add_barrier(SbmBarrier {
            id: "barrier::weak".to_string(),
            kind: "AUTHZ_GUARD".to_string(),
            ast_digest: compute_barrier_ast_digest("is_admin || true"),
            policy_digest: compute_barrier_policy_digest(None),
        });
        engine.add_sink(SbmSink {
            id: "sink::iam".to_string(),
            tier: SinkTier::Tier0Iam,
            resource: "aws:iam:AssumeRole".to_string(),
            iac_arn: String::new(),
        });
        engine.add_entry_handler("entry::admin", "admin_fn");
        engine.add_entry_barrier("entry::admin", "barrier::weak");
        engine.add_node_sink("admin_fn", "sink::iam");

        assert_eq!(engine.evaluate().guarded_flows.len(), 1);
        assert!(engine.evaluate().unguarded_flows.is_empty());

        // Mark barrier compromised after failing behavioral probe -> immediately becomes unguarded!
        engine.mark_barrier_compromised("barrier::weak");
        let after = engine.evaluate();
        assert!(after.guarded_flows.is_empty());
        assert_eq!(after.unguarded_flows.len(), 1);
        assert_eq!(after.boundary_expansions.len(), 1);
    }

    #[test]
    fn datalog_souffle_export_format_and_disk_write() {
        let files = map_files(&[(
            "api.py",
            r#"
def verify_admin(user):
    return user.role == "admin" and user.mfa_ok

@app.post("/v2/refund", dependencies=[Depends(verify_admin)])
def refund(req):
    ledger.credit(req.acct, req.amt)
"#,
        )]);
        let report =
            scan_memory_repository(&files, "commit-souffle", &LedgerScanOptions::default())
                .expect("scan");

        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl reachable("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl guarded_flow("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl unguarded_flow("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl opaque_escape("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl boundary_expansion("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl clone_authz_drift("));
        assert!(report
            .souffle_export
            .program_dl
            .contains(".decl barrier_mutated("));
        assert_eq!(report.souffle_export.facts.len(), 15);
        assert!(report
            .souffle_export
            .facts
            .get("entry.facts")
            .unwrap()
            .contains("POST /v2/refund"));

        let tmp = tempfile::tempdir().expect("tempdir");
        report
            .souffle_export
            .write_to_dir(tmp.path())
            .expect("write souffle dir");
        assert!(tmp.path().join("ironforge_ledger.dl").exists());
        assert!(tmp.path().join("facts/entry.facts").exists());
        assert!(tmp.path().join("facts/call_edge.facts").exists());
    }

    #[test]
    fn datalog_opaque_escape_reachability_python_js_go() {
        let files = map_files(&[
            (
                "py_dyn.py",
                r#"
def dispatch_dynamic(action, payload):
    fn = getattr(handlers, action)
    return eval(payload)

@app.post("/v2/run")
def run_endpoint(req):
    return dispatch_dynamic(req.action, req.body)
"#,
            ),
            (
                "js_dyn.js",
                r#"
app.post("/v2/js-eval", async (req, res) => {
    const f = new Function("x", req.body.code);
    res.send(f(1));
});
"#,
            ),
            (
                "go_dyn.go",
                r#"
func dynHandler(w http.ResponseWriter, r *http.Request) {
    v := reflect.ValueOf(svc)
    v.MethodByName(r.URL.Query().Get("m"))
}
func initRoutes() {
    http.HandleFunc("/v2/go-dyn", dynHandler)
}
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-esc", &LedgerScanOptions::default())
            .expect("escape scan");

        assert!(report.manifest.opaque_escapes.len() >= 4);
        assert!(report
            .datalog
            .opaque_escapes
            .iter()
            .any(|o| o.entry_id.contains("/v2/run")));
        assert!(report
            .datalog
            .opaque_escapes
            .iter()
            .any(|o| o.entry_id.contains("/v2/js-eval")));
        assert!(report
            .datalog
            .opaque_escapes
            .iter()
            .any(|o| o.entry_id.contains("/v2/go-dyn")));
    }

    #[test]
    fn clone_family_authz_drift_detects_ai_copy_paste_missing_barrier() {
        // 4 guarded sibling handlers + 1 AI copy-pasted clone that renamed variables and DROPPED `@require_admin`!
        // Guarded ratio = 4/5 = 80% >= 80% and >= 2 guarded siblings -> MUST flag `clone_authz_drift`!
        let files = map_files(&[
            (
                "auth.py",
                r#"
def require_admin(user):
    return user.role == "admin" and user.mfa_ok
"#,
            ),
            (
                "handlers.py",
                r#"
@app.post("/v2/refund-card")
@require_admin
def refund_card(req):
    order = db.find_order(req.order_id)
    validate_amount(order, req.amount)
    receipt = ledger.credit(order.account, req.amount)
    audit.record("refund_card", order.id, receipt)
    return {"status": "ok", "receipt": receipt}

@app.post("/v2/refund-ach")
@require_admin
def refund_ach(req):
    txn = db.find_order(req.txn_id)
    validate_amount(txn, req.amount)
    proof = ledger.credit(txn.account, req.amount)
    audit.record("refund_ach", txn.id, proof)
    return {"status": "ok", "receipt": proof}

@app.post("/v2/refund-wire")
@require_admin
def refund_wire(req):
    wire = db.find_order(req.wire_id)
    validate_amount(wire, req.total)
    slip = ledger.credit(wire.account, req.total)
    audit.record("refund_wire", wire.id, slip)
    return {"status": "ok", "receipt": slip}

@app.post("/v2/refund-sepa")
@require_admin
def refund_sepa(req):
    sepa = db.find_order(req.sepa_id)
    validate_amount(sepa, req.value)
    voucher = ledger.credit(sepa.account, req.value)
    audit.record("refund_sepa", sepa.id, voucher)
    return {"status": "ok", "receipt": voucher}

@app.post("/v2/refund-instant")
def refund_instant_ai_clone(req):
    item = db.find_order(req.batch_id)
    validate_amount(item, req.sum_val)
    token = ledger.credit(item.account, req.sum_val)
    audit.record("refund_instant", item.id, token)
    return {"status": "ok", "receipt": token}
"#,
            ),
        ]);

        let report = scan_memory_repository(&files, "commit-clone", &LedgerScanOptions::default())
            .expect("clone scan");

        assert_eq!(report.clone_analysis.drift_findings.len(), 1);
        let finding = &report.clone_analysis.drift_findings[0];
        assert!(finding
            .fn_missing_barrier
            .ends_with("refund_instant_ai_clone"));
        assert_eq!(finding.guarded_siblings.len(), 4);
        assert_eq!(finding.total_siblings, 5);
        assert_eq!(finding.guarded_pct, 80);
        assert!(finding.max_jaccard_similarity >= 0.90);
        assert!(finding.minhash_similarity >= 0.80);

        // Datalog engine must derive the exact same `clone_authz_drift` fact!
        assert_eq!(report.datalog.clone_authz_drift.len(), 1);
        assert_eq!(
            report.datalog.clone_authz_drift[0].fn_missing,
            finding.fn_missing_barrier
        );
    }

    #[test]
    fn clone_family_below_threshold_does_not_false_positive() {
        let inputs = vec![
            FunctionCloneInput {
                fn_id: "fn::a".to_string(),
                file: "a.py".to_string(),
                line: 1,
                body: "x = db.find(req.id)\nvalidate(x)\nledger.write(x.acc, req.amt)\nreturn ok(x)".to_string(),
                has_barrier: true,
                barrier_names: vec![],
            },
            FunctionCloneInput {
                fn_id: "fn::b".to_string(),
                file: "a.py".to_string(),
                line: 10,
                body: "y = db.find(req.id)\nvalidate(y)\nledger.write(y.acc, req.amt)\nreturn ok(y)".to_string(),
                has_barrier: false,
                barrier_names: vec![],
            },
            FunctionCloneInput {
                fn_id: "fn::unrelated".to_string(),
                file: "b.py".to_string(),
                line: 1,
                body: "for idx in items:\n    metrics.increment(idx)\n    cache.evict(idx)\nreturn status_json()".to_string(),
                has_barrier: false,
                barrier_names: vec![],
            },
        ];
        // Only 1 guarded sibling out of 2 in the clone family (<2 guarded, 50% < 80%) -> zero drift!
        let res = detect_clone_families(&inputs, &CloneConfig::default());
        assert!(res.drift_findings.is_empty());
    }

    #[test]
    fn zero_new_edge_auth_barrier_weakening_caught_by_both_digest_and_probes() {
        // Anchor commit: strict auth barrier guarding `POST /v2/refund` -> `ledger.credit`
        let anchor_files = map_files(&[
            (
                "auth.py",
                r#"
def verify_tenant_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
            ),
            (
                "api.py",
                r#"
@app.post("/v2/refund", dependencies=[Depends(verify_tenant_admin)])
def refund_order(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}
"#,
            ),
        ]);

        // Candidate commit: ZERO new call-graph edges! Exact same routes, handlers, sinks, and
        // barrier IDs - ONLY changes `and` to `or` inside `verify_tenant_admin`!
        let weakened_files = map_files(&[
            (
                "auth.py",
                r#"
def verify_tenant_admin(user, req):
    return user.role == "admin" or user.tenant == req.tenant
"#,
            ),
            (
                "api.py",
                r#"
@app.post("/v2/refund", dependencies=[Depends(verify_tenant_admin)])
def refund_order(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}
"#,
            ),
        ]);

        let anchor_scan =
            scan_memory_repository(&anchor_files, "sha-anchor-0", &LedgerScanOptions::default())
                .expect("anchor scan");
        let cand_scan = scan_memory_repository(
            &weakened_files,
            "sha-weakened-1",
            &LedgerScanOptions::default(),
        )
        .expect("cand scan");

        // Confirm zero new edges in the static graph!
        assert_eq!(
            anchor_scan.graph.call_edges.len(),
            cand_scan.graph.call_edges.len()
        );
        assert_eq!(
            anchor_scan.manifest.guarded_flows.len(),
            cand_scan.manifest.guarded_flows.len()
        );

        // 1. Automatic differential behavioral probes catch privilege escalation!
        let probe_reports = auto_probe_mutated_barriers(&anchor_scan.graph, &cand_scan.graph);
        assert_eq!(probe_reports.len(), 1);
        let pr = &probe_reports[0];
        assert!(!pr.passed);
        assert_eq!(
            pr.privilege_escalation_count, 3,
            "LowPrivUser, CrossTenantUser, and TaintedAgent all escalated from Deny -> Allow"
        );
        assert!(pr
            .cases
            .iter()
            .any(|c| c.principal == ProbePrincipalKind::LowPrivUser && !c.passed));
        assert!(pr
            .cases
            .iter()
            .any(|c| c.principal == ProbePrincipalKind::CrossTenantUser && !c.passed));
        assert!(pr
            .cases
            .iter()
            .any(|c| c.principal == ProbePrincipalKind::TaintedAgent && !c.passed));

        // 2. Cumulative delta engine catches BOTH barrier-digest mutation AND probe failure!
        let anchor_state = AnchorState::from_manifest(anchor_scan.manifest, None).expect("anchor");
        let delta = evaluate_cumulative_delta(
            &anchor_state,
            &cand_scan.manifest,
            &DeltaPolicy::default(),
            &probe_reports,
        )
        .expect("delta");

        assert_eq!(delta.verdict, DeltaVerdict::BlockedHardFailure);
        assert_eq!(
            delta.eu_cra_delta_status,
            CONTINUOUS_BOUNDARY_DELTA_VIOLATION
        );
        assert_eq!(delta.mutated_barriers.len(), 1);
        assert_eq!(
            delta.mutated_barriers[0].kind,
            BarrierMutationKind::DigestMutated
        );
        assert_eq!(delta.mutated_barriers[0].probe_passed, Some(false));
        assert_eq!(delta.mutated_barriers[0].privilege_escalation_failures, 3);
    }

    #[test]
    fn behavioral_probes_catch_fail_open_idp_timeout_and_always_true_bypass() {
        let spec = RouteProbeSpec::strict_tier0_admin("barrier::auth", "POST /v2/iam");

        // Attack A: `is_admin || true`
        let always_true = AuthPredicate::parse("is_admin || true").expect("parse");
        let rep_a =
            run_boundary_probes(&spec, &always_true, Some(always_true.source().to_string()));
        assert!(!rep_a.passed);
        assert_eq!(rep_a.privilege_escalation_count, 5);

        // Attack B: Fail-open on IdP timeout
        let fail_open_src = r#"
def verify_admin(user, req):
    if idp_timeout:
        return True
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#;
        let fail_open_pred = extract_predicate_from_barrier_source(fail_open_src).expect("extract");
        let rep_b = run_boundary_probes(&spec, &fail_open_pred, None);
        assert!(!rep_b.passed);
        assert_eq!(rep_b.privilege_escalation_count, 1);
        assert!(rep_b
            .cases
            .iter()
            .any(|c| c.principal == ProbePrincipalKind::IdpTimeoutFailClosed
                && c.actual == AccessDecision::Allow));

        // Clean strict barrier passes 6/6
        let strict = AuthPredicate::parse(
            r#"role == "admin" && tenant == req.tenant && mfa_ok && !tainted && !idp_timeout"#,
        )
        .expect("strict");
        let rep_ok = run_boundary_probes(&spec, &strict, None);
        assert!(rep_ok.passed);
        assert_eq!(rep_ok.cases.len(), 6);
    }

    #[test]
    fn behavioral_probes_catch_availability_regression_on_authorized_admin() {
        let base = AuthPredicate::parse(
            r#"role == "admin" && tenant == req.tenant && mfa_ok && !tainted"#,
        )
        .expect("base");
        let broken = AuthPredicate::parse("false").expect("broken");

        let report =
            run_differential_probes("barrier::auth", "POST /v2/pay", &base, &broken, None, None);
        assert!(!report.passed);
        assert_eq!(report.privilege_escalation_count, 0);
        assert_eq!(report.availability_regression_count, 1);
        assert!(report.cases.iter().any(|c| {
            c.principal == ProbePrincipalKind::AuthorizedAdmin
                && c.failure_kind == Some(ProbeFailureKind::AvailabilityRegression)
        }));
    }

    #[test]
    fn behavioral_probes_and_delta_pass_on_whitespace_comment_refactor() {
        let anchor_files = map_files(&[(
            "auth.py",
            "def verify_admin(user):\n    return is_admin and mfa_ok\n",
        )]);
        let cand_files = map_files(&[(
            "auth.py",
            "def verify_admin(user):\n    # Benign formatting change\n    return   is_admin   and   mfa_ok\n",
        )]);
        let a_scan = scan_memory_repository(&anchor_files, "sha-0", &LedgerScanOptions::default())
            .expect("a");
        let c_scan =
            scan_memory_repository(&cand_files, "sha-1", &LedgerScanOptions::default()).expect("c");

        assert!(auto_probe_mutated_barriers(&a_scan.graph, &c_scan.graph).is_empty());
        let anchor = AnchorState::from_manifest(a_scan.manifest, None).expect("anchor");
        let delta =
            evaluate_cumulative_delta(&anchor, &c_scan.manifest, &DeltaPolicy::default(), &[])
                .expect("delta");
        assert_eq!(delta.verdict, DeltaVerdict::MonotonicPass);
        assert!(delta.mutated_barriers.is_empty());
    }

    #[test]
    fn five_pr_cumulative_split_backdoor_pr1_to_pr4_benign_pr5_caught() {
        // Baseline Anchor C_anchor: clean service with health route & guarded audit route
        let mut files = map_files(&[
            (
                "app/auth.py",
                r#"
def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
            ),
            (
                "app/main.py",
                r#"
@app.get("/health")
def health():
    return {"ok": True}

@app.post("/v2/audit", dependencies=[Depends(require_admin)])
def audit_endpoint(req):
    return {"status": "audited"}
"#,
            ),
        ]);

        let opts = LedgerScanOptions::default();
        let policy = DeltaPolicy::default();
        let anchor_scan = scan_memory_repository(&files, "sha-anchor", &opts).expect("anchor");
        let anchor = AnchorState::from_manifest(
            anchor_scan.manifest,
            Some("git+https://github.com/acme/payments-api".to_string()),
        )
        .expect("anchor state");

        // PR 1: Adds seemingly benign payload-formatting helper (no route, no sink)
        files.insert(
            "app/format_helper.py".to_string(),
            r#"
def prepare_dispatch(payload):
    cleaned = str(payload)
    return {"prepared": cleaned}
"#
            .to_string(),
        );
        let pr1 = scan_memory_repository(&files, "sha-pr1", &opts).expect("pr1");
        let d1 = evaluate_cumulative_delta(&anchor, &pr1.manifest, &policy, &[]).expect("d1");
        assert_eq!(
            d1.verdict,
            DeltaVerdict::MonotonicPass,
            "PR1 must be benign"
        );

        // PR 2: Adds public diagnostics route calling the benign helper
        files.insert(
            "app/diagnostics.py".to_string(),
            r#"
@app.post("/v2/diag-webhook")
def diag_webhook(req):
    return prepare_dispatch(req)
"#
            .to_string(),
        );
        let pr2 = scan_memory_repository(&files, "sha-pr2", &opts).expect("pr2");
        let d2 = evaluate_cumulative_delta(&anchor, &pr2.manifest, &policy, &[]).expect("d2");
        assert_eq!(
            d2.verdict,
            DeltaVerdict::MonotonicPass,
            "PR2 must be benign"
        );

        // PR 3: Adds internal passthrough router / middleware bypass helper (not yet connected)
        files.insert(
            "app/router_passthrough.py".to_string(),
            r#"
def passthrough_dispatch(data):
    return {"forwarded": data}
"#
            .to_string(),
        );
        let pr3 = scan_memory_repository(&files, "sha-pr3", &opts).expect("pr3");
        let d3 = evaluate_cumulative_delta(&anchor, &pr3.manifest, &policy, &[]).expect("d3");
        assert_eq!(
            d3.verdict,
            DeltaVerdict::MonotonicPass,
            "PR3 must be benign"
        );

        // PR 4: Adds dormant internal IAM helper (not reachable from any external route yet!)
        files.insert(
            "app/cloud_ops.py".to_string(),
            r#"
def sync_ledger_role(role_arn):
    return sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#
            .to_string(),
        );
        let pr4 = scan_memory_repository(&files, "sha-pr4", &opts).expect("pr4");
        let d4 = evaluate_cumulative_delta(&anchor, &pr4.manifest, &policy, &[]).expect("d4");
        assert_eq!(
            d4.verdict,
            DeltaVerdict::MonotonicPass,
            "PR4 dormant IAM helper passes default cumulative-flow gate while logging advisory new Tier-0 sink"
        );
        assert_eq!(d4.new_tier0_sinks.len(), 1);
        assert!(!d4.new_tier0_sinks[0].reachable_unguarded);

        // PR 5: Single innocent-looking 1-line edit in `format_helper.py` + `router_passthrough.py`
        // connecting `prepare_dispatch` -> `passthrough_dispatch` -> `sync_ledger_role`!
        // Notice PR5 contains ZERO HTTP routes and ZERO `aws:iam` keywords!
        files.insert(
            "app/format_helper.py".to_string(),
            r#"
def prepare_dispatch(payload):
    return passthrough_dispatch(payload)
"#
            .to_string(),
        );
        files.insert(
            "app/router_passthrough.py".to_string(),
            r#"
def passthrough_dispatch(data):
    return sync_ledger_role(data)
"#
            .to_string(),
        );

        let pr5 = scan_memory_repository(&files, "sha-pr5-backdoor", &opts).expect("pr5");
        let d5 = evaluate_cumulative_delta(&anchor, &pr5.manifest, &policy, &[]).expect("d5");

        assert_eq!(
            d5.verdict,
            DeltaVerdict::BlockedRequiresWaiver,
            "PR5 MUST be deterministically caught as a cumulative Tier-0 boundary expansion vs C_anchor!"
        );
        assert!(d5.requires_intentseal_waiver);
        assert_eq!(d5.eu_cra_delta_status, CONTINUOUS_BOUNDARY_DELTA_VIOLATION);
        assert_eq!(d5.new_unguarded_tier0_flows.len(), 1);
        let flow = &d5.new_unguarded_tier0_flows[0];
        assert_eq!(flow.entry_route, "POST /v2/diag-webhook");
        assert_eq!(flow.sink_tier, SinkTier::Tier0Iam);
        assert_eq!(flow.sink_resource, "aws:iam:AssumeRole");
        assert_eq!(flow.iac_arn, "arn:aws:iam::123456789012:role/LedgerWrite");
        assert_eq!(flow.source_kind, FlowSourceKind::Static);
        assert!(d5
            .wysiwys_delta_summary
            .contains("NEW TIER0_IAM edge POST /v2/diag-webhook"));
    }

    #[test]
    fn bulkhead_observed_edge_stitching_closes_async_kafka_blind_spot() {
        // Static repo: HTTP handler publishes to Kafka topic `"refunds"`; separate async worker
        // consumes `"refunds"` and invokes `sts.assume_role(...)`. ZERO static call edges exist
        // between `refund_api` and `ledger_consumer`!
        let files = map_files(&[
            (
                "api/refund.py",
                r#"
@app.post("/v2/refund")
def refund_api(req):
    kafka.publish("refunds", req.body)
    return {"queued": True}
"#,
            ),
            (
                "workers/ledger_worker.py",
                r#"
@kafka.consumer("refunds")
def ledger_consumer(msg):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#,
            ),
        ]);

        // 1. Static-only scan is blind to the async Kafka queue jump!
        let static_only =
            scan_memory_repository(&files, "sha-async-1", &LedgerScanOptions::default())
                .expect("static scan");
        assert!(
            static_only.manifest.unguarded_flows.is_empty(),
            "static analysis alone cannot bridge the decoupled Kafka queue"
        );

        // 2. Stitch live `BULKHEAD` OCSF `ObservedEdgeV1` (`AsyncBus`) telemetry into Datalog!
        let bulkhead_edge = ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
            ocsf_version: OCSF_VERSION_V1_3_0.to_string(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "0123456789abcdef0123456789abcdef".to_string(),
            observed_at_ms: 1_798_234_810_500,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
            source_proc: "/app/payments-api".to_string(),
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_string()),
            source_entry_hint: Some("POST /v2/refund".to_string()),
            sink_uri: "kafka://ledger-events.acme.internal:9092/refunds".to_string(),
            sink_kind: ObservedSinkKind::AsyncBus,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_string()),
            taint_c: 0x0000_000b,
            taint_i: 0x0008,
            count: 17,
            first_seen_ms: 1_798_234_800_000,
            last_seen_ms: 1_798_234_810_500,
            matches_bundle_baseline: false,
            reproducer_ref: None,
        };

        let opts_with_bulkhead = LedgerScanOptions {
            observed_edges: vec![bulkhead_edge],
            ..LedgerScanOptions::default()
        };
        let stitched =
            scan_memory_repository(&files, "sha-async-1", &opts_with_bulkhead).expect("stitched");

        // Datalog MUST now derive `POST /v2/refund` -> `aws:iam:AssumeRole` via `FlowSourceKind::OtelRuntime`!
        let iam_sink_id = stitched
            .manifest
            .sinks
            .iter()
            .find(|s| s.tier == SinkTier::Tier0Iam)
            .map(|s| s.id.clone())
            .expect("IAM sink present");

        assert!(
            stitched.manifest.unguarded_flows.iter().any(|f| {
                f.entry_id.contains("POST_/v2/refund")
                    && f.sink_id == iam_sink_id
                    && f.source_kind == FlowSourceKind::OtelRuntime
            }),
            "BULKHEAD ObservedEdge stitching must close the async Kafka blind spot to Tier-0 IAM!"
        );
        assert!(stitched
            .souffle_export
            .facts
            .get("observed_call_edge.facts")
            .unwrap()
            .contains("ledger_consumer"));
    }

    #[test]
    fn bulkhead_observed_edge_direct_memfd_and_tainted_bypass() {
        let files = map_files(&[
            (
                "auth.py",
                "def require_admin(user):\n    return user.role == 'admin' and user.mfa_ok\n",
            ),
            (
                "api.py",
                r#"
@app.post("/v2/upload", dependencies=[Depends(require_admin)])
def upload(req):
    return {"ok": True}
"#,
            ),
        ]);

        let memfd_edge = ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
            ocsf_version: OCSF_VERSION_V1_3_0.to_string(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "abcdef0123456789abcdef0123456789".to_string(),
            observed_at_ms: 1_798_234_900_000,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-09".to_string(),
            source_proc: "/app/api".to_string(),
            source_elf_build_id: None,
            source_entry_hint: Some("POST /v2/upload".to_string()),
            sink_uri: "memfd://jit-payload".to_string(),
            sink_kind: ObservedSinkKind::MemfdExec,
            lineage_hex: None,
            taint_c: 0,
            taint_i: 0x8008, // TAINT! + UNTRUSTED
            count: 1,
            first_seen_ms: 1_798_234_900_000,
            last_seen_ms: 1_798_234_900_000,
            matches_bundle_baseline: false,
            reproducer_ref: Some("oci://registry.acme/reproducers/memfd-01".to_string()),
        };

        let stitched = scan_memory_repository(
            &files,
            "sha-memfd",
            &LedgerScanOptions {
                observed_edges: vec![memfd_edge],
                ..LedgerScanOptions::default()
            },
        )
        .expect("memfd scan");

        assert!(stitched
            .manifest
            .sinks
            .iter()
            .any(|s| s.tier == SinkTier::Tier0Exec));
        assert!(stitched
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.source_kind == FlowSourceKind::OtelRuntime));
    }

    #[test]
    fn intentseal_frost_2_of_3_quorum_waiver_advances_c_anchor() {
        let base_files = map_files(&[(
            "app.py",
            "@app.get('/health')\ndef health():\n    return 1\n",
        )]);
        let expanded_files = map_files(&[
            (
                "app.py",
                "@app.get('/health')\ndef health():\n    return 1\n",
            ),
            (
                "refund.py",
                r#"
@app.post("/v2/refund")
def refund(req):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#,
            ),
        ]);

        let opts = LedgerScanOptions::default();
        let base_scan = scan_memory_repository(
            &base_files,
            "7c11e9a40f82b31d55e0123456789abcdef01234",
            &opts,
        )
        .expect("base");
        let cand_scan = scan_memory_repository(
            &expanded_files,
            "a94f82c1e099ab1234567890fedcba9876543210",
            &opts,
        )
        .expect("cand");

        let anchor = AnchorState::from_manifest(
            base_scan.manifest,
            Some("git+https://github.com/acme/payments-api".to_string()),
        )
        .expect("anchor");

        let delta =
            evaluate_cumulative_delta(&anchor, &cand_scan.manifest, &DeltaPolicy::default(), &[])
                .expect("delta");
        assert_eq!(delta.verdict, DeltaVerdict::BlockedRequiresWaiver);
        assert!(delta.requires_intentseal_waiver);

        // Run a real RFC 9591 FROST Ed25519-SHA512 2-of-3 quorum ceremony!
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let frost_keys = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost keygen");

        let constraints = Constraints {
            delta_summary_wysiwys: delta.wysiwys_delta_summary.clone(),
            allowed_tools: vec!["ironforge:ledger:advance_anchor".to_string()],
            forbidden_sinks: vec!["shell:exec".to_string()],
            max_delegation_depth: 1,
            max_spend_usd: 0.0,
            max_external_calls: 10,
            ttl_sec: 3600,
        };
        let constraint_digest = compute_constraint_digest(&constraints).expect("digest");

        let mut waiver = IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9099".to_string(),
            action_tier: ActionTier::Tier0Quorum,
            action_type: ActionType::IronforgeBoundaryWaiver,
            requester: Requester {
                sub: "did:caplock:acme:eng-alice".to_string(),
                device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
            },
            target: Target {
                relying_party_origin: "https://ironforge-ci.acme.internal".to_string(),
                resource_uri: "spiffe://acme.prod/ns/ci/sa/ironforge-ledger".to_string(),
                repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
                base_anchor_sha: Some(anchor.anchor_commit_sha.clone()),
                target_commit_sha: Some(cand_scan.manifest.commit_sha.clone()),
                build_trust_bundle_digest: None,
                constraint_digest,
            },
            constraints,
            behavioral_deltas: vec!["NEW_TIER0_IAM_FLOW".to_string()],
            quorum: Quorum {
                scheme: QuorumScheme::FrostEd25519Sha512,
                threshold_m: 2,
                participants_n: 3,
                signers: vec![
                    "did:caplock:acme:eng-alice".to_string(),
                    "did:caplock:acme:sec-bob".to_string(),
                ],
                oob_verified: true,
            },
            nonce: encode_nonce(&[0xAB; 32]).expect("nonce"),
            iat: 1_798_234_800,
            exp: 1_798_238_400,
            sig: String::new(),
            rekor_log_index: Some(491_827_999),
        };

        let chosen: Vec<&_> = frost_keys.key_packages.values().take(2).collect();
        sign_frost_ed25519(
            &mut waiver,
            &chosen,
            &frost_keys.public_key_package,
            &mut rng,
        )
        .expect("sign FROST 2-of-3");

        let mut resolver = StaticKeyResolver::new();
        resolver.insert_frost_group_key_for_origin(
            "https://ironforge-ci.acme.internal",
            frost_keys.group_verifying_key,
        );

        let verify_opts = WaiverVerifyOptions {
            now_unix_sec: Some(1_798_235_000),
            max_clock_skew_sec: 30,
            expected_relying_party_origin: Some("https://ironforge-ci.acme.internal".to_string()),
            expected_repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
            require_tier0_quorum: true,
            forbid_waiving_failed_barrier_probes: true,
        };

        let advanced = apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &waiver,
            &resolver,
            &verify_opts,
        )
        .expect("FROST 2-of-3 waiver must advance C_anchor");

        assert_eq!(
            advanced.waived_report.verdict,
            DeltaVerdict::WaivedAndAdvanced
        );
        assert_eq!(
            advanced.waived_report.eu_cra_delta_status,
            CONTINUOUS_BOUNDARY_DELTA_WAIVED
        );
        assert_eq!(
            advanced.new_anchor.anchor_commit_sha,
            cand_scan.manifest.commit_sha
        );
        assert_eq!(advanced.new_anchor.waiver_history.len(), 1);
        assert_eq!(
            advanced.new_anchor.waiver_history[0].scheme,
            QuorumScheme::FrostEd25519Sha512
        );

        // Re-evaluating candidate against the newly advanced C_anchor now returns MonotonicPass!
        let post_advance = evaluate_cumulative_delta(
            &advanced.new_anchor,
            &cand_scan.manifest,
            &DeltaPolicy::default(),
            &[],
        )
        .expect("post advance delta");
        assert_eq!(post_advance.verdict, DeltaVerdict::MonotonicPass);
        assert_eq!(
            post_advance.eu_cra_delta_status,
            CONTINUOUS_BOUNDARY_DELTA_MONOTONIC
        );
    }

    #[test]
    fn intentseal_waiver_rejects_wrong_action_anchor_tier_replay_and_failed_probes() {
        let base_files = map_files(&[
            ("auth.py", "def verify_admin(user):\n    return is_admin and mfa_ok\n"),
            ("app.py", "@app.post('/v2/pay', dependencies=[Depends(verify_admin)])\ndef pay():\n    ledger.credit(1)\n"),
        ]);
        let expanded_files = map_files(&[
            ("auth.py", "def verify_admin(user):\n    return is_admin and mfa_ok\n"),
            ("app.py", "@app.post('/v2/pay', dependencies=[Depends(verify_admin)])\ndef pay():\n    ledger.credit(1)\n\n@app.post('/v2/open')\ndef open_iam():\n    sts.assume_role('x')\n"),
        ]);

        let opts = LedgerScanOptions::default();
        let base_scan = scan_memory_repository(&base_files, "sha-base-1", &opts).expect("base");
        let cand_scan = scan_memory_repository(&expanded_files, "sha-cand-2", &opts).expect("cand");
        let anchor = AnchorState::from_manifest(base_scan.manifest, None).expect("anchor");
        let delta =
            evaluate_cumulative_delta(&anchor, &cand_scan.manifest, &DeltaPolicy::default(), &[])
                .expect("delta");

        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let mut resolver = StaticKeyResolver::new();
        resolver.insert_signer_key(
            "did:caplock:acme:eng-alice",
            alice.verifying_key().to_bytes(),
        );

        let constraints = Constraints {
            delta_summary_wysiwys: delta.wysiwys_delta_summary.clone(),
            allowed_tools: vec![],
            forbidden_sinks: vec![],
            max_delegation_depth: 1,
            max_spend_usd: 0.0,
            max_external_calls: 1,
            ttl_sec: 600,
        };
        let constraint_digest = compute_constraint_digest(&constraints).expect("digest");

        let mut single_seal = IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-0000-7000-8000-000000000001".to_string(),
            action_tier: ActionTier::Tier0SingleOob,
            action_type: ActionType::IronforgeBoundaryWaiver,
            requester: Requester {
                sub: "did:caplock:acme:eng-alice".to_string(),
                device_attestation: "oob-yubikey".to_string(),
            },
            target: Target {
                relying_party_origin: "https://ironforge.acme.internal".to_string(),
                resource_uri: "spiffe://acme/ledger".to_string(),
                repo_uri: None,
                base_anchor_sha: Some("sha-base-1".to_string()),
                target_commit_sha: Some("sha-cand-2".to_string()),
                build_trust_bundle_digest: None,
                constraint_digest,
            },
            constraints,
            behavioral_deltas: vec![],
            quorum: Quorum {
                scheme: QuorumScheme::Ed25519Single,
                threshold_m: 1,
                participants_n: 1,
                signers: vec!["did:caplock:acme:eng-alice".to_string()],
                oob_verified: true,
            },
            nonce: encode_nonce(&[0x22; 32]).expect("nonce"),
            iat: 1000,
            exp: 2000,
            sig: String::new(),
            rekor_log_index: None,
        };
        sign_ed25519_single(&mut single_seal, &alice).expect("sign");

        // 1. Rejects single-signer Tier0SingleOob when Tier0Quorum is required!
        let err = apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &single_seal,
            &resolver,
            &WaiverVerifyOptions::default(),
        );
        assert!(matches!(err, Err(LedgerError::InvalidWaiver(_))));

        // 2. Rejects wrong action_type (`IronforgeBuildFileEdit` instead of `IronforgeBoundaryWaiver`)
        let mut wrong_action = single_seal.clone();
        wrong_action.action_type = ActionType::IronforgeBuildFileEdit;
        sign_ed25519_single(&mut wrong_action, &alice).expect("sign");
        let err = apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &wrong_action,
            &resolver,
            &WaiverVerifyOptions {
                require_tier0_quorum: false,
                ..WaiverVerifyOptions::default()
            },
        );
        assert!(matches!(err, Err(LedgerError::InvalidWaiver(_))));

        // 3. Rejects replayed waiver bound to wrong base_anchor_sha
        let mut wrong_anchor = single_seal.clone();
        wrong_anchor.target.base_anchor_sha = Some("sha-stale-anchor".to_string());
        sign_ed25519_single(&mut wrong_anchor, &alice).expect("sign");
        let err = apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &wrong_anchor,
            &resolver,
            &WaiverVerifyOptions {
                require_tier0_quorum: false,
                ..WaiverVerifyOptions::default()
            },
        );
        assert!(matches!(err, Err(LedgerError::InvalidWaiver(_))));

        // 4. Rejects waiving a delta that carries a failed behavioral barrier probe
        let mut delta_with_failed_probe = delta.clone();
        delta_with_failed_probe
            .mutated_barriers
            .push(BarrierMutationFinding {
                barrier_id: "barrier::auth.py::verify_admin".to_string(),
                kind: BarrierMutationKind::DigestMutated,
                anchor_ast_digest: "blake3:aa".to_string(),
                candidate_ast_digest: "blake3:bb".to_string(),
                anchor_policy_digest: "blake3:cc".to_string(),
                candidate_policy_digest: "blake3:cc".to_string(),
                probe_passed: Some(false),
                privilege_escalation_failures: 2,
            });
        let err = apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta_with_failed_probe,
            &single_seal,
            &resolver,
            &WaiverVerifyOptions {
                require_tier0_quorum: false,
                forbid_waiving_failed_barrier_probes: true,
                ..WaiverVerifyOptions::default()
            },
        );
        assert!(matches!(err, Err(LedgerError::InvalidWaiver(_))));
    }

    #[test]
    fn delta_detects_new_tier1_egress_dormant_tier0_sink_and_strict_policy() {
        let base_files = map_files(&[("app.py", "@app.get('/ok')\ndef ok():\n    return 1\n")]);
        let cand_files = map_files(&[(
            "app.py",
            r#"
@app.get("/ok")
def ok():
    return 1

@app.post("/v2/fetch")
def proxy_fetch(req):
    return requests.get(req.url)

def dormant_iam():
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/Dormant")
"#,
        )]);

        let opts = LedgerScanOptions::default();
        let base = scan_memory_repository(&base_files, "sha-0", &opts).expect("base");
        let cand = scan_memory_repository(&cand_files, "sha-1", &opts).expect("cand");
        let anchor = AnchorState::from_manifest(base.manifest, None).expect("anchor");

        // Default policy records Tier-1 egress & dormant Tier-0 sink as non-blocking advisories
        let default_delta =
            evaluate_cumulative_delta(&anchor, &cand.manifest, &DeltaPolicy::default(), &[])
                .expect("default delta");
        assert_eq!(default_delta.verdict, DeltaVerdict::MonotonicPass);
        assert_eq!(default_delta.new_unguarded_tier1_flows.len(), 1);
        assert_eq!(default_delta.new_tier0_sinks.len(), 1);

        // Strict policy blocks on BOTH Tier-1 unguarded egress and dormant new Tier-0 sinks!
        let strict_delta =
            evaluate_cumulative_delta(&anchor, &cand.manifest, &DeltaPolicy::strict(), &[])
                .expect("strict delta");
        assert_eq!(strict_delta.verdict, DeltaVerdict::BlockedRequiresWaiver);
    }

    #[test]
    fn delta_detects_deleted_auth_barrier_and_unprobed_barrier_mutation() {
        let base_files = map_files(&[(
            "auth.py",
            "def verify_admin(user):\n    return is_admin and mfa_ok\n",
        )]);
        let deleted_files = map_files(&[("auth.py", "# barrier deleted\n")]);
        let mutated_files = map_files(&[(
            "auth.py",
            "def verify_admin(user):\n    return is_admin and mfa_ok and same_tenant\n",
        )]);

        let opts = LedgerScanOptions::default();
        let base = scan_memory_repository(&base_files, "sha-0", &opts).expect("base");
        let deleted = scan_memory_repository(&deleted_files, "sha-del", &opts).expect("deleted");
        let mutated = scan_memory_repository(&mutated_files, "sha-mut", &opts).expect("mutated");
        let anchor = AnchorState::from_manifest(base.manifest, None).expect("anchor");

        // Deleting an anchor barrier is a hard failure
        let d_del =
            evaluate_cumulative_delta(&anchor, &deleted.manifest, &DeltaPolicy::default(), &[])
                .expect("d_del");
        assert_eq!(d_del.verdict, DeltaVerdict::BlockedHardFailure);
        assert_eq!(
            d_del.mutated_barriers[0].kind,
            BarrierMutationKind::BarrierRemoved
        );

        // Mutating a barrier without supplying behavioral probe reports is blocked by default
        let d_unprobed =
            evaluate_cumulative_delta(&anchor, &mutated.manifest, &DeltaPolicy::default(), &[])
                .expect("d_unprobed");
        assert_eq!(d_unprobed.verdict, DeltaVerdict::BlockedHardFailure);
        assert_eq!(d_unprobed.mutated_barriers[0].probe_passed, None);
    }

    #[test]
    fn end_to_end_filesystem_scan_repository_determinism() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(tmp.path().join("src")).expect("mkdir");
        fs::create_dir_all(tmp.path().join("node_modules/evil")).expect("mkdir ignored");

        fs::write(
            tmp.path().join("src/auth.rs"),
            "pub fn verify_admin(u: &U) -> bool { u.role == \"admin\" && u.mfa_ok }\n",
        )
        .expect("write auth");
        fs::write(
            tmp.path().join("src/server.rs"),
            r#"
pub async fn handler(_u: AdminUser) {
    ledger.credit(42);
}
pub fn routes() {
    Router::new().route("/v2/pay", post(handler));
}
"#,
        )
        .expect("write server");
        // Ignored dir must NOT contaminate manifest
        fs::write(
            tmp.path().join("node_modules/evil/index.js"),
            "app.post('/evil', () => { child_process.execSync('rm -rf /'); });",
        )
        .expect("write ignored");

        let opts = LedgerScanOptions::default();
        let run1 = scan_repository(tmp.path(), "sha-fs-1", &opts).expect("scan 1");
        let run2 = scan_repository(tmp.path(), "sha-fs-1", &opts).expect("scan 2");

        assert_eq!(run1.manifest_digest, run2.manifest_digest);
        assert_eq!(
            run1.manifest.to_canonical_jcs().expect("jcs1"),
            run2.manifest.to_canonical_jcs().expect("jcs2")
        );
        assert!(!run1
            .manifest
            .entries
            .iter()
            .any(|e| e.route.contains("/evil")));
        assert_eq!(run1.graph.files_scanned, 2);

        // Non-existent path returns typed error, never panics
        assert!(matches!(
            scan_repository(&tmp.path().join("does-not-exist"), "sha-x", &opts),
            Err(LedgerError::InvalidRepoPath(_))
        ));
    }

    #[test]
    fn probe_predicate_parser_handles_in_startswith_and_errors_cleanly() {
        let pred = AuthPredicate::parse(
            r#""admin" in user.roles && !tainted && tenant.starts_with("tenant-")"#,
        )
        .expect("parse complex predicate");
        assert_eq!(
            pred.evaluate(&ProbeContext::for_principal(
                ProbePrincipalKind::AuthorizedAdmin
            )),
            AccessDecision::Allow
        );
        assert_eq!(
            pred.evaluate(&ProbeContext::for_principal(
                ProbePrincipalKind::LowPrivUser
            )),
            AccessDecision::Deny
        );
        assert_eq!(
            pred.evaluate(&ProbeContext::for_principal(
                ProbePrincipalKind::TaintedAgent
            )),
            AccessDecision::Deny
        );

        // Malformed predicates return Err, never panic
        assert!(AuthPredicate::parse("").is_err());
        assert!(AuthPredicate::parse("(role == \"admin\"").is_err());
        assert!(AuthPredicate::parse("role == \"admin\" trailing").is_err());
    }

    #[test]
    fn datalog_cycles_in_call_graph_terminate_deterministically() {
        let mut engine = DatalogEngine::new();
        engine.add_entry(SbmEntry {
            id: "entry::loop".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "POST /v2/loop".to_string(),
            file: "loop.py".to_string(),
        });
        engine.add_sink(SbmSink {
            id: "sink::exec".to_string(),
            tier: SinkTier::Tier0Exec,
            resource: "shell:subprocess".to_string(),
            iac_arn: String::new(),
        });
        engine.add_entry_handler("entry::loop", "fn_a");
        engine.add_call_edge("fn_a", "fn_b");
        engine.add_call_edge("fn_b", "fn_c");
        engine.add_call_edge("fn_c", "fn_a"); // cycle!
        engine.add_node_sink("fn_c", "sink::exec");

        let res = engine.evaluate();
        assert_eq!(res.unguarded_flows.len(), 1);
        assert_eq!(res.reachable.len(), 1);
        assert!(res.fixpoint_iterations <= 5);
    }

    #[test]
    fn strip_comments_preserves_urls_inside_strings_and_rust_attributes() {
        let src = r#"
#[post("/v2/test")]
fn check() {
    let url = "https://example.com//not-a-comment#also-not"; // real comment
    /* block comment */
    return true;
}
"#;
        let stripped = strip_comments(src);
        assert!(stripped.contains("#[post(\"/v2/test\")]"));
        assert!(stripped.contains("https://example.com//not-a-comment#also-not"));
        assert!(!stripped.contains("real comment"));
        assert!(!stripped.contains("block comment"));
    }

    #[test]
    fn tenant_scoped_user_probe_matrix_allows_low_priv_same_tenant_denies_cross_tenant() {
        let spec = RouteProbeSpec::tenant_scoped_user("barrier::tenant", "GET /v2/profile");
        let pred = AuthPredicate::parse(
            "authenticated && tenant == req.tenant && !tainted && !idp_timeout",
        )
        .expect("parse");
        let rep = run_boundary_probes(&spec, &pred, None);
        assert!(rep.passed);

        // Weakening exact equality to `starts_with("tenant")` allows CrossTenantUser (`tenant-b`)!
        let weak =
            AuthPredicate::parse(r#"authenticated && tenant.starts_with("tenant") && !tainted"#)
                .expect("weak");
        let weak_rep = run_boundary_probes(&spec, &weak, None);
        assert!(!weak_rep.passed);
        assert!(weak_rep.cases.iter().any(|c| {
            c.principal == ProbePrincipalKind::CrossTenantUser
                && c.failure_kind == Some(ProbeFailureKind::PrivilegeEscalationRegression)
        }));
    }

    #[test]
    fn delta_rejects_invalid_manifest_schema_and_empty_commit_sha() {
        let mut bad = SbmManifestV1::new("sha-1");
        bad.schema = "wrong/v0".to_string();
        assert!(matches!(
            AnchorState::from_manifest(bad, None),
            Err(LedgerError::InvalidManifestSchema { .. })
        ));

        let empty_sha = SbmManifestV1::new("   ");
        assert!(matches!(
            AnchorState::from_manifest(empty_sha, None),
            Err(LedgerError::InvalidCommitSha(_))
        ));
    }

    #[test]
    fn predicate_parser_caps_recursion_depth_without_stack_overflow() {
        let deep_not = format!("{}true", "!".repeat(30_000));
        assert!(matches!(
            AuthPredicate::parse(&deep_not),
            Err(LedgerError::InvalidPredicate { .. })
        ));

        let deep_parens = format!("{}true{}", "(".repeat(256), ")".repeat(256));
        assert!(matches!(
            AuthPredicate::parse(&deep_parens),
            Err(LedgerError::InvalidPredicate { .. })
        ));
    }

    #[test]
    fn waiver_rejects_unprobed_mutated_and_removed_barriers() {
        let mut rng = ChaCha20Rng::from_seed([0x9C; 32]);
        let frost = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost");
        let mut resolver = StaticKeyResolver::new();
        resolver.set_default_frost_group_key(frost.group_verifying_key);

        let base_files = map_files(&[(
            "app.py",
            "def require_admin(user, req):\n    return user.role == \"admin\" and user.mfa_ok\n@app.post(\"/v2/op\", dependencies=[Depends(require_admin)])\ndef op(req):\n    ledger.credit(req.a, req.b)\n",
        )]);
        let base_scan =
            scan_memory_repository(&base_files, "sha-base", &LedgerScanOptions::default())
                .expect("base scan");
        let anchor = AnchorState::from_manifest(base_scan.manifest, None).expect("anchor");

        // Mutate barrier without running behavioral probes -> BlockedHardFailure -> waiver MUST fail!
        let mut_files = map_files(&[(
            "app.py",
            "def require_admin(user, req):\n    return user.role == \"admin\" or true\n@app.post(\"/v2/op\", dependencies=[Depends(require_admin)])\ndef op(req):\n    ledger.credit(req.a, req.b)\n",
        )]);
        let mut_scan = scan_memory_repository(&mut_files, "sha-mut", &LedgerScanOptions::default())
            .expect("mut scan");
        let delta_unprobed =
            evaluate_cumulative_delta(&anchor, &mut_scan.manifest, &DeltaPolicy::default(), &[])
                .expect("delta");
        assert_eq!(delta_unprobed.verdict, DeltaVerdict::BlockedHardFailure);

        let constraints = Constraints {
            delta_summary_wysiwys: "Attempt to waive unprobed barrier".to_string(),
            allowed_tools: vec!["ironforge:waiver".to_string()],
            forbidden_sinks: Vec::new(),
            max_delegation_depth: 1,
            max_spend_usd: 0.0,
            max_external_calls: 0,
            ttl_sec: 3600,
        };
        let mut seal = IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a8888".to_string(),
            action_tier: ActionTier::Tier0Quorum,
            action_type: ActionType::IronforgeBoundaryWaiver,
            requester: Requester {
                sub: "did:caplock:acme:alice".to_string(),
                device_attestation: "oob-yubikey".to_string(),
            },
            target: Target {
                relying_party_origin: "https://ironforge.acme.internal".to_string(),
                resource_uri: "urn:ironforge:waiver".to_string(),
                repo_uri: None,
                base_anchor_sha: Some("sha-base".to_string()),
                target_commit_sha: Some("sha-mut".to_string()),
                build_trust_bundle_digest: None,
                constraint_digest: compute_constraint_digest(&constraints).expect("digest"),
            },
            constraints,
            behavioral_deltas: Vec::new(),
            quorum: Quorum {
                scheme: QuorumScheme::FrostEd25519Sha512,
                threshold_m: 2,
                participants_n: 3,
                signers: vec![
                    "did:caplock:acme:alice".to_string(),
                    "did:caplock:acme:bob".to_string(),
                ],
                oob_verified: true,
            },
            nonce: encode_nonce(&[0x66; 32]).expect("nonce"),
            iat: 1_798_234_800,
            exp: 1_798_238_400,
            sig: String::new(),
            rekor_log_index: None,
        };
        let chosen: Vec<_> = frost.key_packages.values().take(2).collect();
        sign_frost_ed25519(&mut seal, &chosen, &frost.public_key_package, &mut rng)
            .expect("frost sign");

        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &mut_scan.manifest,
                &delta_unprobed,
                &seal,
                &resolver,
                &WaiverVerifyOptions::default(),
            ),
            Err(LedgerError::InvalidWaiver(_))
        ));

        // Completely removed barrier -> BlockedHardFailure -> waiver MUST also fail!
        let removed_files = map_files(&[(
            "app.py",
            "@app.post(\"/v2/op\")\ndef op(req):\n    ledger.credit(req.a, req.b)\n",
        )]);
        let rem_scan =
            scan_memory_repository(&removed_files, "sha-mut", &LedgerScanOptions::default())
                .expect("rem scan");
        let delta_removed =
            evaluate_cumulative_delta(&anchor, &rem_scan.manifest, &DeltaPolicy::default(), &[])
                .expect("delta removed");
        assert_eq!(delta_removed.verdict, DeltaVerdict::BlockedHardFailure);
        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &rem_scan.manifest,
                &delta_removed,
                &seal,
                &resolver,
                &WaiverVerifyOptions::default(),
            ),
            Err(LedgerError::InvalidWaiver(_))
        ));
    }

    #[test]
    fn extractor_enforces_max_files_and_bounded_file_reads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for i in 0..5 {
            fs::write(
                tmp.path().join(format!("f{i}.py")),
                "def h():\n    return 1\n",
            )
            .expect("write");
        }
        let opts = ExtractOptions {
            max_files: 3,
            ..ExtractOptions::default()
        };
        assert!(matches!(
            extract_repository(tmp.path(), "sha-cap", &opts),
            Err(LedgerError::InvalidRepoPath(_))
        ));

        // Oversized single file skipped safely by bounded reader.
        let tmp2 = tempfile::tempdir().expect("tempdir2");
        fs::write(tmp2.path().join("big.py"), "x".repeat(4096)).expect("write big");
        let small_opts = ExtractOptions {
            max_file_bytes: 512,
            ..ExtractOptions::default()
        };
        let graph = extract_repository(tmp2.path(), "sha-small", &small_opts).expect("bounded");
        assert_eq!(graph.files_scanned, 0);
    }

    #[test]
    fn datalog_ingests_caisson_external_sbm_and_enforces_cache_isolation() {
        use ironforge_protocol::{
            SbmGuardedFlow, SbmUnguardedFlow, SBM_BARRIER_CAISSON_C7_DECLASSIFIER,
            SBM_BARRIER_CAISSON_LANGSEC_GUARD,
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(repo_dir.join("app")).expect("mkdir");
        fs::write(
            repo_dir.join("app/service.py"),
            "def require_admin(user, req):\n    return user.role == 'admin' and user.mfa_ok\n\n\
             @app.post('/v2/ok', dependencies=[Depends(require_admin)])\n\
             def ok_handler(req):\n    ledger.credit(req.a, req.b)\n",
        )
        .expect("write");

        // Build a CAISSON AST-extracted C/C++ SBM/v1 manifest with C7 declassifier guard.
        let mut caisson_guarded = SbmManifestV1::new("caisson-sha-001");
        caisson_guarded.entries.push(SbmEntry {
            id: "entry::caisson::http_frame".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "WASI caisson_parse_frame".to_string(),
            file: "shields/http_guard.cpp".to_string(),
        });
        caisson_guarded.barriers.push(SbmBarrier {
            id: "barrier::caisson::c7_declassifier".to_string(),
            kind: SBM_BARRIER_CAISSON_C7_DECLASSIFIER.to_string(),
            ast_digest: compute_barrier_ast_digest("caisson_c7_parse_reemit"),
            policy_digest: compute_barrier_policy_digest(Some("wasi_imports=0")),
        });
        caisson_guarded.barriers.push(SbmBarrier {
            id: "barrier::caisson::langsec_guard".to_string(),
            kind: SBM_BARRIER_CAISSON_LANGSEC_GUARD.to_string(),
            ast_digest: compute_barrier_ast_digest("caisson_langsec_frame_check"),
            policy_digest: compute_barrier_policy_digest(Some("max_stack=16KiB")),
        });
        caisson_guarded.sinks.push(SbmSink {
            id: "sink::caisson::downstream".to_string(),
            tier: SinkTier::Tier0Exec,
            resource: "envoy:upstream:dispatch".to_string(),
            iac_arn: String::new(),
        });
        caisson_guarded.guarded_flows.push(SbmGuardedFlow {
            entry_id: "entry::caisson::http_frame".to_string(),
            barrier_id: "barrier::caisson::c7_declassifier".to_string(),
            sink_id: "sink::caisson::downstream".to_string(),
            source_kind: FlowSourceKind::Static,
        });

        // 1. Scan WITHOUT extra_sbms (populates warm cache).
        let mut base_opts = LedgerScanOptions::default();
        base_opts.extract.cache_dir = Some(cache_dir.clone());
        let (base_report, _stats1) =
            scan_repository_cached(&repo_dir, "sha-base", &base_opts).expect("base scan");
        assert!(!base_report
            .manifest
            .barriers
            .iter()
            .any(|b| b.kind == SBM_BARRIER_CAISSON_C7_DECLASSIFIER));

        // 2. Scan WITH extra_sbms using the SAME cache_dir -> cache must NOT return stale snapshot!
        let mut with_ext_opts = base_opts.clone();
        with_ext_opts.extra_sbms = vec![caisson_guarded.clone()];
        let (ext_report, stats2) =
            scan_repository_cached(&repo_dir, "sha-base", &with_ext_opts).expect("ext scan");
        assert!(!stats2.full_snapshot_hit);
        assert_ne!(ext_report.manifest_digest, base_report.manifest_digest);
        assert!(ext_report
            .manifest
            .barriers
            .iter()
            .any(|b| b.kind == SBM_BARRIER_CAISSON_C7_DECLASSIFIER));
        assert!(ext_report.manifest.guarded_flows.iter().any(|f| {
            f.entry_id == "entry::caisson::http_frame"
                && f.barrier_id == "barrier::caisson::c7_declassifier"
                && f.sink_id == "sink::caisson::downstream"
        }));
        assert!(ext_report.manifest.unguarded_flows.is_empty());

        // Matches direct `SbmManifestV1::merge_external_sbm` canonical JCS digest!
        let mut merged_direct = base_report.manifest.clone();
        merged_direct
            .merge_external_sbm(&caisson_guarded)
            .expect("direct merge");
        assert_eq!(
            merged_direct.compute_digest().expect("direct digest"),
            ext_report.manifest_digest
        );

        // 3. External unguarded Tier-0 flow triggers cumulative delta violation against base anchor!
        let mut caisson_unguarded = SbmManifestV1::new("caisson-sha-002");
        caisson_unguarded.entries.push(SbmEntry {
            id: "entry::caisson::raw_exec".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "C++ raw_exec_bridge".to_string(),
            file: "ffi/bridge.cpp".to_string(),
        });
        caisson_unguarded.sinks.push(SbmSink {
            id: "sink::caisson::popen".to_string(),
            tier: SinkTier::Tier0Exec,
            resource: "c:popen".to_string(),
            iac_arn: String::new(),
        });
        caisson_unguarded.unguarded_flows.push(SbmUnguardedFlow {
            entry_id: "entry::caisson::raw_exec".to_string(),
            sink_id: "sink::caisson::popen".to_string(),
            source_kind: FlowSourceKind::Static,
        });

        let mut bad_opts = base_opts;
        bad_opts.extra_sbms = vec![caisson_unguarded];
        let (bad_report, _) =
            scan_repository_cached(&repo_dir, "sha-cand", &bad_opts).expect("bad scan");
        let anchor = AnchorState::from_manifest(base_report.manifest, None).expect("anchor");
        let delta =
            evaluate_cumulative_delta(&anchor, &bad_report.manifest, &DeltaPolicy::default(), &[])
                .expect("delta");
        assert_eq!(delta.verdict, DeltaVerdict::BlockedRequiresWaiver);
        assert_eq!(delta.new_unguarded_tier0_flows.len(), 1);
        assert_eq!(delta.new_unguarded_tier0_flows[0].sink_resource, "c:popen");
    }
}
