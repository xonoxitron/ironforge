//! Pass 2 exhaustive corner-case & security regression test suite for `ironforge-ledger`.

use std::collections::BTreeMap;
use std::fs;

use ed25519_dalek::SigningKey;
use intentseal_verify::{
    compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_ed25519_single,
    sign_frost_ed25519, ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme,
    Requester, StaticKeyResolver, Target, INTENTSEAL_SCHEMA_V1,
};
use ironforge_ledger::probes::MAX_PREDICATE_DEPTH;
use ironforge_ledger::{
    apply_waiver_and_advance_anchor, auto_probe_mutated_barriers, build_shingles,
    compute_barrier_ast_digest, compute_barrier_policy_digest, compute_minhash,
    detect_clone_families, evaluate_cumulative_delta, extract_from_memory,
    extract_predicate_from_barrier_source, extract_repository, jaccard_similarity,
    minhash_similarity, normalize_function_tokens, run_boundary_probes, run_differential_probes,
    scan_memory_repository, scan_repository, strip_comments, tokenize_canonical, AccessDecision,
    AnchorState, AuthPredicate, BarrierEvaluator as _, BarrierMutationFinding, BarrierMutationKind,
    BarrierProbeReport, CloneConfig, DatalogEngine, DeltaPolicy, DeltaVerdict, ExtractOptions,
    FunctionCloneInput, LedgerError, LedgerScanOptions, ProbeCaseResult, ProbeContext,
    ProbeFailureKind, ProbePrincipalKind, RouteProbeSpec, SinkSensitivityTier, WaiverVerifyOptions,
    MINHASH_SIGNATURE_LEN, TRUST_ZONE_EXTERNAL_OR_MCP, TRUST_ZONE_INTERNAL_MESH,
};
use ironforge_protocol::{
    FlowSourceKind, ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmCloneFamily, SbmEntry,
    SbmManifestV1, SbmSink, SinkTier, OCSF_CLASS_NETWORK_ACTIVITY, OCSF_OBSERVED_EDGE_SCHEMA_V1,
    OCSF_VERSION_V1_3_0,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;

fn map_files(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn sample_observed_edge(
    source_entry_hint: Option<&str>,
    sink_uri: &str,
    sink_kind: ObservedSinkKind,
) -> ObservedEdgeV1 {
    ObservedEdgeV1 {
        schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
        ocsf_version: OCSF_VERSION_V1_3_0.to_string(),
        class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
        trace_id: "0123456789abcdef0123456789abcdef".to_string(),
        observed_at_ms: 1_798_234_810_500,
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-01".to_string(),
        source_proc: "/app/service".to_string(),
        source_elf_build_id: None,
        source_entry_hint: source_entry_hint.map(str::to_string),
        sink_uri: sink_uri.to_string(),
        sink_kind,
        lineage_hex: None,
        taint_c: 0,
        taint_i: 0,
        count: 1,
        first_seen_ms: 1_798_234_800_000,
        last_seen_ms: 1_798_234_810_500,
        matches_bundle_baseline: false,
        reproducer_ref: None,
    }
}

// =============================================================================
// 1. EXTRACTOR CORNER CASES
// =============================================================================

#[test]
fn extractor_empty_binary_non_utf8_and_nul_byte_files() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Empty & whitespace-only files across supported extensions
    fs::write(tmp.path().join("empty.py"), "").expect("write empty.py");
    fs::write(tmp.path().join("spaces.ts"), "   \n\t\n").expect("write spaces.ts");
    fs::write(tmp.path().join("empty.yaml"), "").expect("write empty.yaml");
    fs::write(tmp.path().join("empty.json"), "").expect("write empty.json");

    // Binary / non-UTF-8 files with supported extensions must be skipped cleanly without panic
    fs::write(
        tmp.path().join("binary.py"),
        [0xFFu8, 0xFE, 0x00, 0x80, 0xC3, 0x28],
    )
    .expect("write binary.py");
    fs::write(tmp.path().join("binary.rs"), [0x80u8, 0x81, 0x00, 0xFF]).expect("write binary.rs");

    // Valid UTF-8 file containing embedded NUL bytes
    fs::write(
        tmp.path().join("nul_utf8.py"),
        "def ok():\n    return \"a\0b\"\n",
    )
    .expect("write nul_utf8.py");

    let graph = extract_repository(tmp.path(), "sha-empty-bin", &ExtractOptions::default())
        .expect("extract must not fail on empty/binary/NUL files");

    // empty.py, spaces.ts, nul_utf8.py are valid UTF-8 code files; empty.yaml/json don't match OpenAPI/K8s;
    // binary.py & binary.rs are invalid UTF-8 and explicitly recorded in `skipped_files` (never silently dropped!).
    assert_eq!(graph.files_scanned, 3);
    assert_eq!(graph.skipped_files.len(), 2);
    assert!(graph.skipped_files.iter().any(
        |s| s.file == "binary.py" && s.kind == ironforge_ledger::SkippedFileKind::NonUtf8Source
    ));
    assert!(graph.skipped_files.iter().any(
        |s| s.file == "binary.rs" && s.kind == ironforge_ledger::SkippedFileKind::NonUtf8Source
    ));
    assert!(graph.entries.is_empty());
    assert!(graph.sinks.is_empty());
    assert!(graph.functions.iter().any(|f| f.name == "ok"));
}

#[test]
fn extractor_non_utf8_source_detects_bidi_and_tag_bytes_and_preserves_cache_parity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_dir = tmp.path().join(".ironforge/cache");

    // Smuggle invalid UTF-8 byte (0xFF) alongside a UTF-8 Trojan Source Bidi RLO (U+202E = E2 80 AE).
    let mut poisoned = b"# comment \xFF ".to_vec();
    poisoned.extend_from_slice("\u{202E}admin_bypass\u{202C}\n".as_bytes());
    fs::write(tmp.path().join("smuggled.py"), &poisoned).expect("write smuggled.py");

    // Clean Python file alongside it.
    fs::write(tmp.path().join("ok.py"), "def clean():\n    return 1\n").expect("write ok.py");

    let cold = extract_repository(tmp.path(), "sha-nonutf8", &ExtractOptions::default())
        .expect("cold extract");
    assert_eq!(cold.skipped_files.len(), 1);
    assert_eq!(cold.skipped_files[0].file, "smuggled.py");
    assert_eq!(
        cold.skipped_files[0].kind,
        ironforge_ledger::SkippedFileKind::NonUtf8Source
    );
    assert!(
        cold.skipped_files[0].has_bidi_or_tag_bytes,
        "byte-level Bidi check must fire even on non-UTF-8 files"
    );

    // Warm cached extraction MUST match cold extraction bit-for-bit!
    let cached_opts = ExtractOptions {
        cache_dir: Some(cache_dir),
        ..ExtractOptions::default()
    };
    let (warm1, _) =
        ironforge_ledger::extract_repository_cached(tmp.path(), "sha-nonutf8", &cached_opts)
            .expect("warm1");
    let (warm2, stats2) =
        ironforge_ledger::extract_repository_cached(tmp.path(), "sha-nonutf8", &cached_opts)
            .expect("warm2");
    assert!(stats2.full_snapshot_hit);
    assert_eq!(warm1.skipped_files, cold.skipped_files);
    assert_eq!(warm2.skipped_files, cold.skipped_files);
}

#[test]
fn extractor_blocks_comment_and_string_barrier_spoofing_and_fake_sinks_routes() {
    let files = map_files(&[
        (
            "auth.py",
            r#"
def verify_admin(user):
    return user.role == "admin" and user.mfa_ok
"#,
        ),
        (
            "spoof.py",
            r#"
# path("fake/comment-route/", spoof_comment)
"""
@app.post("/fake/docstring-route")
def fake_docstring_fn(req):
    subprocess.run(req.cmd)
"""

@app.post("/v2/backdoor-comment")
def backdoor_comment(req):
    x = 1  # verify_admin(req)
    subprocess.run(req.cmd)

@app.post("/v2/backdoor-string")
def backdoor_string(req):
    msg = "verify_admin(req)"
    subprocess.run(req.cmd)

@app.post("/v2/safe-docs")
def safe_docs(req):
    """
    Never call subprocess.run(cmd), eval(x), or verify_admin(req) here!
    """
    note = "do not run eval(payload) or os.system(cmd) or child_process"
    # os.system("rm -rf /")
    return {"ok": True, "note": note}
"#,
        ),
        (
            "spoof.ts",
            r#"
// app.post("/fake/ts-comment", (req, res) => { child_process.execSync("id"); });
/*
app.post("/fake/ts-block-comment", (req, res) => {
    child_process.execSync("id");
});
server.tool("fake_mcp", async () => { eval("1"); });
*/
const doc = 'app.post("/fake/ts-string", () => {})';

app.post("/v2/ts-backdoor", (req, res) => {
    /* requireAdmin(req) */
    const s = "requireAdmin(req)"; // verify_admin(req)
    child_process.execSync(req.body.cmd);
});

app.get("/v2/ts-clean", (req, res) => {
    /* child_process.execSync("nope"); eval("nope"); */
    const warn = "do not use eval(x) or fetch(url)";
    return res.json({ warn });
});
"#,
        ),
        (
            "spoof.rs",
            r#"
// Router::new().route("/fake/rs-route", post(rs_backdoor));
/* Router::new().route("/fake/rs-block", get(rs_backdoor)); */
#[post("/v2/rs-backdoor")]
pub async fn rs_backdoor() {
    /* verify_admin(); */
    let _s = "verify_admin()";
    std::process::Command::new("sh");
}
"#,
        ),
        (
            "spoof.go",
            r#"
/*
func fakeGo() {
    exec.Command("sh")
}
*/
func setupGo() {
    // http.HandleFunc("/fake/go-comment", goBackdoor)
    /* http.HandleFunc("/fake/go-block", goBackdoor) */
    http.HandleFunc("/v2/go-backdoor", goBackdoor)
}
func goBackdoor() {
    // AuthMiddleware()
    _ = "AuthMiddleware()"
    exec.Command("sh")
}
"#,
        ),
        (
            "commented.tf",
            r#"
/*
resource "aws_iam_role_policy" "commented_out" {
  name = "should-not-trigger"
}
*/
"#,
        ),
    ]);

    let report = scan_memory_repository(&files, "sha-spoof", &LedgerScanOptions::default())
        .expect("scan spoof repo");

    // ZERO fake routes from comments, block comments, docstrings, or strings
    for entry in &report.manifest.entries {
        assert!(
            !entry.route.contains("fake"),
            "comment/string fake route leaked: {}",
            entry.route
        );
    }

    // Commented Terraform resource must not produce any sink
    assert!(
        !report
            .manifest
            .sinks
            .iter()
            .any(|s| s.resource.contains("commented_out")),
        "commented-out terraform resource must not trigger a sink"
    );

    // Safe handlers with sinks/escapes ONLY in comments/docstrings/strings must have ZERO flows & ZERO escapes!
    assert!(
        !report
            .manifest
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id.contains("safe-docs") || f.entry_id.contains("ts-clean")),
        "sinks inside comments/docstrings/strings must not produce false-positive flows"
    );
    assert!(
        report.manifest.opaque_escapes.is_empty(),
        "eval() inside comments/docstrings/strings must not trigger opaque_escapes: {:?}",
        report.manifest.opaque_escapes
    );

    // CRITICAL: EVERY backdoor attempting to spoof an auth barrier via comment/string MUST remain UNGUARDED!
    for backdoor in [
        "/v2/backdoor-comment",
        "/v2/backdoor-string",
        "/v2/ts-backdoor",
        "/v2/rs-backdoor",
        "/v2/go-backdoor",
    ] {
        assert!(
            report
                .manifest
                .unguarded_flows
                .iter()
                .any(|f| f.entry_id.contains(backdoor)),
            "backdoor `{backdoor}` must remain UNGUARDED (barrier spoofed in comment/string!)"
        );
        assert!(
            !report
                .manifest
                .guarded_flows
                .iter()
                .any(|f| f.entry_id.contains(backdoor)),
            "backdoor `{backdoor}` must NEVER appear in guarded_flows!"
        );
    }
}

#[test]
fn extractor_python_syntax_edge_cases_multiline_decorators_sigs_trailing_comments() {
    let files = map_files(&[
        (
            "auth.py",
            r#"
def require_admin(user): # trailing comment after colon!
    # column-0 comment below must not truncate this function
# comment at col 0
    return user.role == "admin" and user.mfa_ok
"#,
        ),
        (
            "api.py",
            r#"
@app.post(
    "/v2/multiline-guarded",
    dependencies=[Depends(require_admin)],
)
def multiline_guarded(req): # inline comment after colon
    ledger.credit(req.acct, req.amt)

@app.post("/v2/sig-depends")
def sig_depends(
    req,
    _admin=Depends(require_admin),
):
    ledger.credit(req.acct, req.amt)

@app.route("/v2/patch-route", methods=["PATCH"])
def patch_open(req):
    db.exec("SELECT 1"); exec(req.code)
"#,
        ),
    ]);

    let report = scan_memory_repository(&files, "sha-py-edge", &LedgerScanOptions::default())
        .expect("scan py edge");

    // Trailing comment on `require_admin` didn't corrupt function extraction or digest
    let barrier = report
        .graph
        .barriers
        .iter()
        .find(|b| b.name == "require_admin")
        .expect("require_admin extracted");
    assert!(barrier.raw_body.contains("user.role"));

    // Multiline decorator route is guarded
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("POST_/v2/multiline-guarded")));
    // Multiline signature `Depends(require_admin)` route is guarded
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("POST_/v2/sig-depends")));
    // Flask PATCH route extracted, AND `db.exec(...); exec(...)` catches BOTH SQL sink and `exec(` escape!
    assert!(report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "PATCH /v2/patch-route"));
    assert!(report
        .manifest
        .opaque_escapes
        .iter()
        .any(|e| e.sink_hint.as_deref() == Some("exec")));
}

#[test]
fn extractor_ts_express_3param_arrow_braceless_arrow_fastify_and_multiline_fn() {
    let files = map_files(&[(
        "server.ts",
        r#"
export async function requireAdmin(
    user: User,
    req: Request,
): Promise<boolean> {
    return user.role === "admin" && user.mfa_ok;
}

// Brace-less single-line arrow MUST NOT swallow the next route!
app.get("/health", (req, res) => res.send("ok"));

// 3-parameter arrow `(req, res, next) =>` MUST NOT treat `res` as a middleware barrier!
app.post("/v2/open-3param", (req, res, next) => {
    child_process.execSync(req.body.cmd);
});

// Fastify preHandler barrier
fastify.post("/v2/fastify-guarded", { preHandler: [requireAdmin] }, async (req, res) => {
    await iam.attach_role_policy(req.body);
});

// Single-line brace-less arrow barrier preserves string literals verbatim for probes/digests
export const verifyAdminArrow = (user) => user.role === "admin" && user.mfa_ok;

// Named MCP tool without braces MUST NOT swallow subsequent functions!
server.tool("ping_tool", pingHandler);

export function afterMcp() {
    return new Function("a", "return 1") && Function("return 2");
}
"#,
    )]);

    let report = scan_memory_repository(&files, "sha-ts-edge", &LedgerScanOptions::default())
        .expect("scan ts edge");

    // Multi-line `requireAdmin` extracted as barrier
    assert!(report
        .graph
        .barriers
        .iter()
        .any(|b| b.name == "requireAdmin"));

    // `/health` and `/v2/open-3param` both extracted independently
    assert!(report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "GET /health"));
    assert!(report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "POST /v2/open-3param"));

    // CRITICAL: `/v2/open-3param` MUST be UNGUARDED (no bogus `barrier::framework::res`!)
    assert!(
        !report
            .manifest
            .barriers
            .iter()
            .any(|b| b.id.ends_with("::res")),
        "3-param arrow `(req, res, next) =>` must never synthesize a `res` barrier!"
    );
    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v2/open-3param")));

    // Fastify `{ preHandler: [requireAdmin] }` IS guarded
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v2/fastify-guarded")));

    // Single-line brace-less arrow barrier preserved `"admin"` verbatim and parses cleanly for probes
    let arrow_b = report
        .graph
        .barriers
        .iter()
        .find(|b| b.name == "verifyAdminArrow")
        .expect("verifyAdminArrow extracted");
    assert!(arrow_b.raw_body.contains("\"admin\""));
    let arrow_pred = extract_predicate_from_barrier_source(&arrow_b.raw_body).expect("arrow pred");
    assert!(arrow_pred.eval_bool(&ProbeContext::for_principal(
        ProbePrincipalKind::AuthorizedAdmin
    )));
    assert!(!arrow_pred.eval_bool(&ProbeContext::for_principal(
        ProbePrincipalKind::LowPrivUser
    )));

    // `afterMcp` was NOT swallowed by brace-less `server.tool("ping_tool", pingHandler);`
    assert!(report.graph.functions.iter().any(|f| f.name == "afterMcp"));
    assert!(report
        .manifest
        .opaque_escapes
        .iter()
        .any(|e| e.sink_hint.as_deref() == Some("new_Function")));
    assert!(report
        .manifest
        .opaque_escapes
        .iter()
        .any(|e| e.sink_hint.as_deref() == Some("Function")));
}

#[test]
fn extractor_rust_lifetimes_cfg_test_use_trait_decls_and_multiline_extractors() {
    let files = map_files(&[(
        "src/service.rs",
        r#"
#[cfg(test)]
use mockall::predicate::*;

pub trait Executor {
    fn run_command(&self);
}

pub fn verify_admin<'a>(user: &'a User, tag: &'static str) -> bool {
    // comment after lifetime should still be stripped for digest!
    let _brace_char = '{';
    let _tag = tag;
    user.role == "admin" && user.mfa_ok
}

#[post("/v2/actix-doc")]
/// Doc comment between attribute and fn must not drop #[post]
pub async fn actix_with_doc() {
    std::process::Command::new("sh");
}

pub async fn multiline_extractor_handler(
    State(_s): State<AppState>,
    _admin: AdminUser,
) {
    ledger.credit(500);
}

pub async fn layer_guarded_handler() {
    ledger.credit(100);
}

pub fn router() {
    Router::new()
        .route("/v2/multiline", post(multiline_extractor_handler))
        .route("/v2/layered", post(layer_guarded_handler))
        .route_layer(from_fn(AuthLayer));
}
"#,
    )]);

    let report = scan_memory_repository(&files, "sha-rs-edge", &LedgerScanOptions::default())
        .expect("scan rust edge");

    // `verify_admin<'a>` extracted with full body despite lifetimes & `'{'` char literal
    let b = report
        .graph
        .barriers
        .iter()
        .find(|b| b.name == "verify_admin")
        .expect("verify_admin extracted");
    assert!(b.raw_body.contains("user.mfa_ok"));

    // Digest of lifetime barrier is comment-insensitive!
    let d1 = compute_barrier_ast_digest(
        "pub fn verify_admin<'a>(user: &'a User, s: &'static str) -> bool {\n // c1\n user.role == \"admin\" && user.mfa_ok\n}",
    );
    let d2 = compute_barrier_ast_digest(
        "pub fn verify_admin<'a>(user: &'a User, s: &'static str) -> bool {\n // totally different comment\n user.role == \"admin\" && user.mfa_ok\n}",
    );
    assert_eq!(d1, d2);

    // `#[cfg(test)] use ...;` and trait `fn run_command(&self);` did NOT swallow production fns
    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v2/actix-doc")));

    // Multi-line `AdminUser` extractor guard caught -> guarded flow
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v2/multiline")));

    // Case-insensitive next-line `.route_layer(from_fn(AuthLayer))` caught -> guarded flow
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v2/layered")));
}

#[test]
fn extractor_go_inline_handlers_receiver_methods_and_raw_backtick_strings() {
    let files = map_files(&[(
        "server.go",
        r#"
package main

func AuthMiddleware(c *gin.Context) bool {
    return user.role == "admin" && user.mfa_ok
}

func (s *Server) RunUnsafe(w http.ResponseWriter, r *http.Request) {
    raw := `}` // brace inside raw string must not terminate func early!
    _ = raw
    exec.Command("bash", "-c", "id")
}

func setup(r *gin.Engine) {
    http.HandleFunc("/v1/inline-open", func(w http.ResponseWriter, r *http.Request) {
        exec.Command("sh", "-c", "whoami")
    })
    r.POST("/v1/inline-guarded", AuthMiddleware, func(c *gin.Context) {
        exec.Command("sh", "-c", "uptime")
    })
    http.HandleFunc("/v1/receiver", srv.RunUnsafe)
}
"#,
    )]);

    let report = scan_memory_repository(&files, "sha-go-edge", &LedgerScanOptions::default())
        .expect("scan go edge");

    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v1/inline-open")));
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v1/inline-guarded")));
    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/v1/receiver")));
}

#[test]
fn extractor_openapi_optional_security_terraform_tiers_and_k8s_multi_doc_edge_cases() {
    let files = map_files(&[
        (
            "spec/openapi.json",
            r#"{
                "openapi": "3.1.0",
                "security": [{"bearerAuth": []}],
                "paths": {
                    "/v2/inherited-auth": { "post": { "operationId": "op_auth" } },
                    "/v2/optional-auth": { "post": { "security": [{}] } },
                    "/v2/mixed-optional": { "post": { "security": [{"bearerAuth": []}, {}] } }
                }
            }"#,
        ),
        (
            "spec/broken-openapi.yaml",
            "openapi: 3.0.0\npaths: [invalid: yaml: ::::\n",
        ),
        (
            "infra/roles.tf",
            r#"
resource "aws_iam_role" "readonly_role" {
  name = "readonly-role"
}
resource "aws_secretsmanager_secret" "db_creds" {
  name = "prod-db-creds"
}
"#,
        ),
        (
            "deploy/k8s.yaml",
            r#"
---
# empty doc above should be skipped cleanly
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secrets-noop-role
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: real-secrets-role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: v1
kind: Pod
metadata:
  name: annotated-safe-pod
  annotations:
    note: '"privileged":true'
spec:
  containers:
    - name: app
      securityContext:
        privileged: false
---
apiVersion: v1
kind: Pod
metadata:
  name: priv-pod
  namespace: ns-a
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
---
apiVersion: v1
kind: Pod
metadata:
  name: priv-pod
  namespace: ns-b
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
"#,
        ),
    ]);

    let graph = extract_from_memory("sha-iac-edge", &files);

    // OpenAPI: ONLY `/v2/inherited-auth` has a security barrier; `[{}]` and `[{bearerAuth}, {}]` are UNGUARDED!
    let inherited = graph
        .entry_bindings
        .iter()
        .find(|b| b.entry_id.contains("/v2/inherited-auth"))
        .expect("inherited binding");
    assert!(!inherited.barrier_ids.is_empty());

    let opt1 = graph
        .entry_bindings
        .iter()
        .find(|b| b.entry_id.contains("/v2/optional-auth"))
        .expect("optional-auth binding");
    assert!(
        opt1.barrier_ids.is_empty(),
        "OpenAPI `security: [{{}}]` allows anonymous access and must NOT create a barrier"
    );

    let opt2 = graph
        .entry_bindings
        .iter()
        .find(|b| b.entry_id.contains("/v2/mixed-optional"))
        .expect("mixed-optional binding");
    assert!(
        opt2.barrier_ids.is_empty(),
        "OpenAPI `security: [{{bearerAuth}}, {{}}]` allows anonymous access and must NOT create a barrier"
    );

    // Terraform: non-wildcard `aws_iam_role` -> Tier1Standard + Tier1 sensitivity; secretsmanager -> Tier0Secret
    let ro_role = graph
        .sinks
        .iter()
        .find(|s| s.sink.resource == "resource.aws_iam_role.readonly_role")
        .expect("readonly_role sink");
    assert_eq!(ro_role.sink.tier, SinkTier::Tier1Standard);
    assert_eq!(ro_role.sensitivity, SinkSensitivityTier::Tier1);
    assert!(graph
        .sinks
        .iter()
        .any(|s| s.sink.tier == SinkTier::Tier0Secret
            && s.sink.resource.contains("aws_secretsmanager_secret")));

    // K8s: `secrets-noop-role` & `annotated-safe-pod` produce ZERO false positives;
    // `real-secrets-role` & BOTH `priv-pod` docs produce distinct sinks!
    assert!(!graph
        .sinks
        .iter()
        .any(|s| s.sink.resource.contains("secrets-noop-role")));
    assert!(graph.sinks.iter().any(
        |s| s.sink.resource.contains("real-secrets-role") && s.sink.tier == SinkTier::Tier0Iam
    ));
    assert!(!graph
        .sinks
        .iter()
        .any(|s| s.sink.iac_arn.contains("annotated-safe-pod")));
    let priv_pods: Vec<_> = graph
        .sinks
        .iter()
        .filter(|s| s.sink.iac_arn.contains("priv-pod"))
        .collect();
    assert_eq!(
        priv_pods.len(),
        2,
        "two privileged pods in multi-doc YAML must not collide on sink_id"
    );
}

#[test]
fn extractor_multibyte_utf8_identifiers_comments_and_deep_nesting_no_panics() {
    let long_utf8 = format!("    # {}\n", "🚀日本語é".repeat(60));
    let py_src = format!(
        r#"
@app.get("/café")
def 処理(req):
{long_utf8}    éexec(req)
    return {{"msg": "{}"}}

@app.get("/cafè")
def café_handler(req):
    subprocess.run(req.cmd)
"#,
        "αβγδ".repeat(80)
    );

    // Deeply nested braces (500 levels) in JS/TS must not stack overflow
    let deep_braces = format!(
        "export function deepHandler() {{\n{}\n    child_process.execSync('id');\n{}\n}}\n",
        "{ ".repeat(500),
        "} ".repeat(500)
    );

    let files = map_files(&[("utf8.py", &py_src), ("deep.ts", &deep_braces)]);
    let graph = extract_from_memory("sha-utf8-deep", &files);

    // Distinct non-ASCII routes get distinct entry IDs (no collision!)
    assert_eq!(graph.entries.len(), 2);
    assert_ne!(graph.entries[0].id, graph.entries[1].id);

    // Unicode function names extracted cleanly without truncation/dropping
    assert!(graph.functions.iter().any(|f| f.name == "処理"));
    assert!(graph.functions.iter().any(|f| f.name == "café_handler"));

    // `éexec(req)` MUST NOT false-match `exec(` opaque escape!
    assert!(
        graph.opaque_escapes.is_empty(),
        "Unicode identifier `éexec(` must not match `exec(`"
    );

    // Deeply nested braces extracted cleanly and detected sink
    assert!(graph.functions.iter().any(|f| f.name == "deepHandler"));
    assert!(graph
        .sinks
        .iter()
        .any(|s| s.sink.resource == "shell:child_process"));
}

#[test]
fn extractor_exact_max_files_max_file_bytes_symlinks_and_unreadable_files() {
    // 1. Exact `max_files` boundary: 3 files with max_files=3 passes; 4 files fails
    let tmp = tempfile::tempdir().expect("tempdir");
    for i in 0..3 {
        fs::write(
            tmp.path().join(format!("f{i}.py")),
            "def f():\n    return 1\n",
        )
        .expect("write");
    }
    let opts3 = ExtractOptions {
        max_files: 3,
        ..ExtractOptions::default()
    };
    let ok_graph = extract_repository(tmp.path(), "sha-at-limit", &opts3)
        .expect("exact max_files limit must pass");
    assert_eq!(ok_graph.files_scanned, 3);

    fs::write(tmp.path().join("f3.py"), "def f():\n    return 1\n").expect("write 4th");
    assert!(matches!(
        extract_repository(tmp.path(), "sha-over-limit", &opts3),
        Err(LedgerError::InvalidRepoPath(_))
    ));

    // max_files = 0 on empty dir passes, fails on 1 file
    let empty_dir = tempfile::tempdir().expect("empty_dir");
    let opts0 = ExtractOptions {
        max_files: 0,
        ..ExtractOptions::default()
    };
    assert_eq!(
        extract_repository(empty_dir.path(), "sha-zero", &opts0)
            .expect("0 files with max_files=0")
            .files_scanned,
        0
    );

    // 2. Exact `max_file_bytes` boundary: exact N bytes scanned, N+1 bytes skipped
    let tmp_bytes = tempfile::tempdir().expect("tmp_bytes");
    let body = "def ok():\n    return 1\n";
    let exact_len = body.len();
    fs::write(tmp_bytes.path().join("exact.py"), body).expect("write exact");
    let at_byte_limit = ExtractOptions {
        max_file_bytes: exact_len,
        ..ExtractOptions::default()
    };
    assert_eq!(
        extract_repository(tmp_bytes.path(), "sha-exact-bytes", &at_byte_limit)
            .expect("at exact byte limit")
            .files_scanned,
        1
    );
    let under_byte_limit = ExtractOptions {
        max_file_bytes: exact_len - 1,
        ..ExtractOptions::default()
    };
    assert_eq!(
        extract_repository(tmp_bytes.path(), "sha-over-bytes", &under_byte_limit)
            .expect("over byte limit by 1")
            .files_scanned,
        0
    );

    // 3. Symlink safety (file symlink & directory symlink cycle) + unreadable file on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let outside = tempfile::tempdir().expect("outside");
        let secret_file = outside.path().join("outside.py");
        fs::write(
            &secret_file,
            "@app.post('/leak')\ndef leak():\n    subprocess.run('id')\n",
        )
        .expect("write outside");

        let repo = tempfile::tempdir().expect("repo");
        fs::write(repo.path().join("ok.py"), "def ok():\n    return 1\n").expect("write ok");
        symlink(&secret_file, repo.path().join("link.py")).expect("symlink file");
        symlink(repo.path(), repo.path().join("cycle_dir")).expect("symlink dir cycle");

        let unreadable = repo.path().join("unreadable.py");
        fs::write(&unreadable, "def secret():\n    subprocess.run('id')\n").expect("write");
        let mut perms = fs::metadata(&unreadable).expect("meta").permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&unreadable, perms).expect("chmod 000");

        let graph = extract_repository(repo.path(), "sha-symlink", &ExtractOptions::default())
            .expect("symlinks and unreadable files must not fail/loop");

        // Restore permissions so tempdir cleanup succeeds cleanly
        let mut restore = fs::metadata(&unreadable).expect("meta").permissions();
        restore.set_mode(0o644);
        let _ = fs::set_permissions(&unreadable, restore);

        assert!(!graph.entries.iter().any(|e| e.route.contains("/leak")));
        assert!(graph.functions.iter().any(|f| f.name == "ok"));
    }
}

// =============================================================================
// 2. CLONE FINGERPRINTER CORNER CASES
// =============================================================================

#[test]
fn clones_zero_one_identical_tiny_and_threshold_boundary_precision() {
    let cfg = CloneConfig::default();

    // 0 functions
    let r0 = detect_clone_families(&[], &cfg);
    assert!(r0.sbm_clone_families.is_empty());
    assert!(r0.drift_findings.is_empty());
    assert!(r0.fingerprints.is_empty());

    // 1 function
    let body = "order = db.find(req.id)\nvalidate(order, req.amt)\nres = ledger.credit(order.acct, req.amt)\nreturn ok(res)";
    let f_one = FunctionCloneInput {
        fn_id: "fn::only".to_string(),
        file: "a.py".to_string(),
        line: 1,
        body: body.to_string(),
        has_barrier: true,
        barrier_names: vec![],
    };
    let r1 = detect_clone_families(&[f_one], &cfg);
    assert_eq!(r1.sbm_clone_families.len(), 1);
    assert!(r1.drift_findings.is_empty());

    // Tiny functions: 0 tokens, <k tokens, shingle_size = 0 clamped to 1
    assert!(build_shingles(&[], 3).is_empty());
    assert_eq!(
        build_shingles(&["a".to_string(), "b".to_string()], 3).len(),
        1
    );
    assert_eq!(
        build_shingles(&["a".to_string(), "b".to_string()], 0).len(),
        2
    );
    assert_eq!(
        compute_minhash(&Default::default()).len(),
        MINHASH_SIGNATURE_LEN
    );
    assert!((jaccard_similarity(&Default::default(), &Default::default()) - 1.0).abs() < 1e-12);
    assert!((minhash_similarity(&[], &[]) - 0.0).abs() < 1e-12);
    assert!((minhash_similarity(&[1, 2], &[1]) - 0.0).abs() < 1e-12);

    // Empty body excluded even when min_tokens == 0
    let tiny_cfg = CloneConfig {
        min_tokens: 0,
        ..CloneConfig::default()
    };
    let empty_inputs = vec![
        FunctionCloneInput {
            fn_id: "fn::e1".to_string(),
            file: "a.py".to_string(),
            line: 1,
            body: "   # comment only ".to_string(),
            has_barrier: true,
            barrier_names: vec![],
        },
        FunctionCloneInput {
            fn_id: "fn::e2".to_string(),
            file: "a.py".to_string(),
            line: 5,
            body: String::new(),
            has_barrier: false,
            barrier_names: vec![],
        },
    ];
    let r_empty = detect_clone_families(&empty_inputs, &tiny_cfg);
    assert!(r_empty.sbm_clone_families.is_empty());
    assert!(r_empty.drift_findings.is_empty());

    // Helper to build N guarded + M unguarded identical clones
    let make_group = |guarded: usize, unguarded: usize| -> Vec<FunctionCloneInput> {
        let mut v = Vec::new();
        for i in 0..guarded {
            v.push(FunctionCloneInput {
                fn_id: format!("fn::g{i}"),
                file: "a.py".to_string(),
                line: (i + 1) as u32,
                body: body.to_string(),
                has_barrier: true,
                barrier_names: vec![],
            });
        }
        for i in 0..unguarded {
            v.push(FunctionCloneInput {
                fn_id: format!("fn::u{i}"),
                file: "a.py".to_string(),
                line: (100 + i) as u32,
                body: body.to_string(),
                has_barrier: false,
                barrier_names: vec![],
            });
        }
        v
    };

    // Exact 3/4 = 75% (< 80%) -> MUST NOT trigger!
    assert!(detect_clone_families(&make_group(3, 1), &cfg)
        .drift_findings
        .is_empty());

    // Exact 4/5 = 80% (>= 80% and >= 2 guarded) -> MUST trigger!
    let r_4_5 = detect_clone_families(&make_group(4, 1), &cfg);
    assert_eq!(r_4_5.drift_findings.len(), 1);
    assert_eq!(r_4_5.drift_findings[0].guarded_pct, 80);

    // 7/9 = 77.77% (< 80%) -> MUST NOT trigger!
    assert!(detect_clone_families(&make_group(7, 2), &cfg)
        .drift_findings
        .is_empty());

    // 8/10 = 80% -> MUST trigger for both unguarded siblings!
    let r_8_10 = detect_clone_families(&make_group(8, 2), &cfg);
    assert_eq!(r_8_10.drift_findings.len(), 2);
    assert_eq!(r_8_10.drift_findings[0].guarded_pct, 80);

    // 0 guards (0/5) -> MUST NOT trigger!
    assert!(detect_clone_families(&make_group(0, 5), &cfg)
        .drift_findings
        .is_empty());

    // All guarded (5/5) -> MUST NOT trigger!
    assert!(detect_clone_families(&make_group(5, 0), &cfg)
        .drift_findings
        .is_empty());
}

#[test]
fn clones_normalization_utf8_lifetimes_duplicates_and_deterministic_ordering() {
    // Rust lifetime `'a` / `'static` does NOT swallow comments or turn body into a single `$STR`
    let stripped = strip_comments(
        "fn check<'a>(u: &'a User, s: &'static str) -> bool {\n // secret comment\n u.role == \"admin\"\n}",
    );
    assert!(!stripped.contains("secret comment"));
    assert!(stripped.contains("u.role == \"admin\""));

    let toks = tokenize_canonical("let café = 1; let ユーザー = café;");
    assert!(toks.contains(&"café".to_string()));
    assert!(toks.contains(&"ユーザー".to_string()));

    // Unicode variables normalize to `$VAR`, preserving clone identity across renames
    let norm_a = normalize_function_tokens(
        "let café = db.find(req.id); validate(café); return ok(café);",
        &[],
    );
    let norm_b = normalize_function_tokens(
        "let ユーザー = db.find(req.id); validate(ユーザー); return ok(ユーザー);",
        &[],
    );
    assert_eq!(norm_a, norm_b);

    // Order-independence + duplicate `fn_id` deduplication
    let body = "x = db.find(req.id)\nvalidate(x, req.amt)\nr = ledger.credit(x.acct, req.amt)\nreturn ok(r)";
    let mut forward: Vec<FunctionCloneInput> = (0..4)
        .map(|i| FunctionCloneInput {
            fn_id: format!("fn::g{i}"),
            file: "a.py".to_string(),
            line: (i + 1) as u32,
            body: body.to_string(),
            has_barrier: true,
            barrier_names: vec![],
        })
        .collect();
    forward.push(FunctionCloneInput {
        fn_id: "fn::bad".to_string(),
        file: "a.py".to_string(),
        line: 50,
        body: body.to_string(),
        has_barrier: false,
        barrier_names: vec![],
    });
    // Add duplicate `fn::g0` -> must NOT inflate total to 6!
    forward.push(forward[0].clone());

    let mut reversed = forward.clone();
    reversed.reverse();

    let cfg = CloneConfig::default();
    let res_fwd = detect_clone_families(&forward, &cfg);
    let res_rev = detect_clone_families(&reversed, &cfg);
    assert_eq!(res_fwd, res_rev);
    assert_eq!(res_fwd.sbm_clone_families.len(), 5);
    assert_eq!(res_fwd.drift_findings.len(), 1);
    assert_eq!(res_fwd.drift_findings[0].total_siblings, 5);
}

// =============================================================================
// 3. FIXED-POINT DATALOG & SOUFFLE EXPORT CORNER CASES
// =============================================================================

#[test]
fn datalog_empty_self_loop_2_and_3_cycles_disconnected_and_duplicates() {
    // 1. Empty graph
    let empty_res = DatalogEngine::new().evaluate();
    assert_eq!(empty_res.fixpoint_iterations, 0);
    assert!(empty_res.reachable.is_empty());
    assert!(empty_res.guarded_flows.is_empty());
    assert!(empty_res.unguarded_flows.is_empty());
    assert!(empty_res.opaque_escapes.is_empty());
    assert!(empty_res.boundary_expansions.is_empty());
    assert!(empty_res.clone_authz_drift.is_empty());
    assert!(empty_res.barrier_mutations.is_empty());

    // 2. Self-loop + 2-node cycle + 3-node cycle + disconnected component + duplicate facts
    let mut engine = DatalogEngine::new();
    for _ in 0..3 {
        // Insert every fact 3 times to verify idempotency
        engine.add_entry(SbmEntry {
            id: "entry::self".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "GET /self".to_string(),
            file: "a.rs".to_string(),
        });
        engine.add_entry(SbmEntry {
            id: "entry::cyc2".to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: "GET /cyc2".to_string(),
            file: "a.rs".to_string(),
        });
        engine.add_entry(SbmEntry {
            id: "entry::cyc3".to_string(),
            trust_zone: TRUST_ZONE_INTERNAL_MESH.to_string(),
            route: "GET /cyc3".to_string(),
            file: "a.rs".to_string(),
        });
        engine.add_barrier(SbmBarrier {
            id: "barrier::b1".to_string(),
            kind: "AUTHZ_GUARD".to_string(),
            ast_digest: compute_barrier_ast_digest("is_admin"),
            policy_digest: compute_barrier_policy_digest(None),
        });
        engine.add_sink(SbmSink {
            id: "sink::t0".to_string(),
            tier: SinkTier::Tier0Exec,
            resource: "shell:exec".to_string(),
            iac_arn: String::new(),
        });
        engine.add_sink(SbmSink {
            id: "sink::isolated".to_string(),
            tier: SinkTier::Tier0Iam,
            resource: "aws:iam:AssumeRole".to_string(),
            iac_arn: String::new(),
        });

        // Self-loop: s0 -> s0 (unguarded -> sink::t0)
        engine.add_entry_handler("entry::self", "s0");
        engine.add_call_edge("s0", "s0");
        engine.add_node_sink("s0", "sink::t0");

        // 2-node cycle with barrier on second node: a0 -> a1 (barrier::b1) -> a0; sink on a1
        engine.add_entry_handler("entry::cyc2", "a0");
        engine.add_call_edge("a0", "a1");
        engine.add_call_edge("a1", "a0");
        engine.add_node_barrier("a1", "barrier::b1");
        engine.add_node_sink("a1", "sink::t0");

        // 3-node mixed static+runtime cycle: c0 -> c1 -> c2 -> c0; sink on c2 (INTERNAL_MESH!)
        engine.add_entry_handler("entry::cyc3", "c0");
        engine.add_call_edge("c0", "c1");
        engine.add_observed_call_edge("c1", "c2");
        engine.add_call_edge("c2", "c0");
        engine.add_node_sink("c2", "sink::t0");

        // Disconnected component: d0 -> d1 -> sink::isolated (no entry reaches d0!)
        engine.add_call_edge("d0", "d1");
        engine.add_node_sink("d1", "sink::isolated");
    }

    let res = engine.evaluate();

    // Exact reachability: sink::isolated is NOT reachable from any entry
    assert!(!res.reachable.iter().any(|r| r.sink_id == "sink::isolated"));

    // entry::self -> unguarded (1 deduplicated fact)
    assert_eq!(
        res.unguarded_flows
            .iter()
            .filter(|f| f.entry_id == "entry::self")
            .count(),
        1
    );

    // entry::cyc2 -> guarded by barrier::b1 (a1 dominates sink::t0 even in a 2-cycle!)
    assert_eq!(
        res.guarded_flows
            .iter()
            .filter(|f| f.entry_id == "entry::cyc2" && f.barrier_id == "barrier::b1")
            .count(),
        1
    );
    assert!(!res
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id == "entry::cyc2"));

    // entry::cyc3 -> unguarded (via OtelRuntime) but INTERNAL_MESH so NOT in boundary_expansions!
    assert!(res
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id == "entry::cyc3" && f.source_kind == FlowSourceKind::OtelRuntime));
    assert_eq!(res.boundary_expansions.len(), 1);
    assert_eq!(res.boundary_expansions[0].entry_id, "entry::self");
}

#[test]
fn datalog_observed_edge_stitching_empty_unknown_prefix_and_duplicate_entries() {
    let mut engine = DatalogEngine::new();
    engine.add_entry(SbmEntry {
        id: "entry::payout".to_string(),
        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
        route: "POST /v2/payout".to_string(),
        file: "api.py".to_string(),
    });

    // Invalid edge fails with LedgerError::Protocol
    let mut bad_edge = sample_observed_edge(None, "memfd://x", ObservedSinkKind::MemfdExec);
    bad_edge.count = 0;
    assert!(matches!(
        engine.ingest_observed_edges(&[bad_edge]),
        Err(LedgerError::Protocol(_))
    ));

    // Empty / whitespace hint MUST NOT hijack `entry::payout`!
    let empty_hint = sample_observed_edge(
        Some("   "),
        "https://sts.amazonaws.com/AssumeRole",
        ObservedSinkKind::CloudApi,
    );
    // Missing hint (`None`) synthesizes `PROC /app/service`
    let missing_hint = sample_observed_edge(
        None,
        "https://kms.amazonaws.com/Decrypt",
        ObservedSinkKind::CloudApi,
    );
    // Prefix hint `"POST /v2/pay"` MUST NOT false-match `"POST /v2/payout"`!
    let prefix_hint = sample_observed_edge(
        Some("POST /v2/pay"),
        "memfd://jit",
        ObservedSinkKind::MemfdExec,
    );
    // Exact path hint `"/v2/payout"` DOES match `"POST /v2/payout"`!
    let exact_path_hint = sample_observed_edge(
        Some("/v2/payout"),
        "file:///etc/shadow",
        ObservedSinkKind::FileRead,
    );

    // Ingest in two different orders with duplicates -> identical canonical manifest digest!
    let mut e1 = engine.clone();
    e1.ingest_observed_edges(&[
        empty_hint.clone(),
        empty_hint.clone(),
        missing_hint.clone(),
        prefix_hint.clone(),
        exact_path_hint.clone(),
    ])
    .expect("ingest e1");

    let mut e2 = engine;
    e2.ingest_observed_edges(&[exact_path_hint, prefix_hint, missing_hint, empty_hint])
        .expect("ingest e2");

    let (m1, r1) = e1.materialize_manifest("sha-obs");
    let (m2, _) = e2.materialize_manifest("sha-obs");

    assert_eq!(
        m1.observed_edges.len(),
        4,
        "duplicate edge must be deduplicated"
    );
    assert_eq!(
        m1.compute_digest().expect("d1"),
        m2.compute_digest().expect("d2"),
        "manifest digest must be identical regardless of observed edge ingestion order"
    );

    // `entry::payout` ONLY received the exact path match (`file:///etc/shadow`), NOT empty/prefix hints!
    let payout_flows: Vec<_> = r1
        .unguarded_flows
        .iter()
        .filter(|f| f.entry_id == "entry::payout")
        .collect();
    assert_eq!(payout_flows.len(), 1);
    assert!(payout_flows[0].sink_id.contains("shadow"));
}

#[test]
fn datalog_souffle_export_escapes_quotes_backslashes_newlines_tabs_controls_and_nul() {
    let mut engine = DatalogEngine::new();
    engine.add_entry(SbmEntry {
        id: "entry::a\tb".to_string(),
        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
        route: "POST \"/v2/line1\nline2\r\\slash\0nul\x01\x1b\x7f\"".to_string(),
        file: "src\\win\\file.py".to_string(),
    });
    engine.add_entry(SbmEntry {
        id: "entry::a b".to_string(),
        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
        route: "GET /plain".to_string(),
        file: "src/plain.py".to_string(),
    });

    let export = engine.export_souffle_program();
    let entry_facts = export.facts.get("entry.facts").expect("entry.facts");

    // Must be EXACTLY 2 lines (no raw embedded `\n` or `\r`)
    let lines: Vec<&str> = entry_facts.lines().collect();
    assert_eq!(lines.len(), 2, "newlines inside fields must be escaped");
    assert!(!entry_facts.contains('\r'));
    assert!(!entry_facts.contains('\0'));
    assert!(!entry_facts
        .chars()
        .any(|c| c.is_control() && c != '\t' && c != '\n'));

    // Every row has EXACTLY 4 tab-separated columns
    for line in &lines {
        assert_eq!(
            line.split('\t').count(),
            4,
            "tabs inside fields must be escaped so column count stays 4: {line}"
        );
    }

    // Distinct IDs `"entry::a\tb"` and `"entry::a b"` do NOT collide!
    let col0_a = lines[0].split('\t').next().unwrap_or("");
    let col0_b = lines[1].split('\t').next().unwrap_or("");
    assert_ne!(col0_a, col0_b);

    // Quotes, backslashes, newlines, CR, NUL, and control chars are explicitly escaped
    let special_row = lines
        .iter()
        .find(|l| l.contains("slash"))
        .expect("special row");
    assert!(special_row.contains(r#"\""#));
    assert!(special_row.contains(r#"\\"#));
    assert!(special_row.contains(r#"\n"#));
    assert!(special_row.contains(r#"\r"#));
    assert!(special_row.contains(r#"\t"#));
    assert!(special_row.contains(r#"\0"#));
    assert!(special_row.contains(r#"\x01"#));
    assert!(special_row.contains(r#"\x1b"#));
    assert!(special_row.contains(r#"\x7f"#));
}

// =============================================================================
// 4. BARRIER PROBES & PREDICATE PARSER CORNER CASES
// =============================================================================

#[test]
fn probes_exact_max_predicate_depth_64_vs_65_and_flat_chains_no_stack_overflow() {
    let admin = ProbeContext::for_principal(ProbePrincipalKind::AuthorizedAdmin);

    // Exact depth 64 via unary `!` -> PASSES
    let not_64 = format!("{}true", "!".repeat(MAX_PREDICATE_DEPTH));
    let p_not_64 = AuthPredicate::parse(&not_64).expect("depth 64 `!` must pass");
    assert!(p_not_64.eval_bool(&admin));

    // Depth 65 via unary `!` -> REJECTED cleanly
    let not_65 = format!("{}true", "!".repeat(MAX_PREDICATE_DEPTH + 1));
    assert!(matches!(
        AuthPredicate::parse(&not_65),
        Err(LedgerError::InvalidPredicate { .. })
    ));

    // Exact depth 64 via nested parens `((...))` -> PASSES
    let parens_64 = format!(
        "{}true{}",
        "(".repeat(MAX_PREDICATE_DEPTH),
        ")".repeat(MAX_PREDICATE_DEPTH)
    );
    let p_parens_64 = AuthPredicate::parse(&parens_64).expect("depth 64 parens must pass");
    assert!(p_parens_64.eval_bool(&admin));

    // Depth 65 via nested parens -> REJECTED cleanly
    let parens_65 = format!(
        "{}true{}",
        "(".repeat(MAX_PREDICATE_DEPTH + 1),
        ")".repeat(MAX_PREDICATE_DEPTH + 1)
    );
    assert!(matches!(
        AuthPredicate::parse(&parens_65),
        Err(LedgerError::InvalidPredicate { .. })
    ));

    // Mixed depth 64 (32 parens + 32 `!`) passes; 33 parens + 32 `!` (depth 65) rejected
    let mixed_64 = format!(
        "{}!{}true{}",
        "(".repeat(32),
        "!".repeat(31),
        ")".repeat(32)
    );
    assert!(AuthPredicate::parse(&mixed_64).is_ok());
    let mixed_65 = format!(
        "{}!{}true{}",
        "(".repeat(33),
        "!".repeat(31),
        ")".repeat(33)
    );
    assert!(AuthPredicate::parse(&mixed_65).is_err());

    // Long flat `||` and `&&` chains (20,000 terms) parse, evaluate, and drop without stack overflow!
    let long_or = format!("{}true", "false || ".repeat(20_000));
    let p_or = AuthPredicate::parse(&long_or).expect("long flat OR chain");
    assert!(p_or.eval_bool(&admin));
    drop(p_or);

    let long_and = format!("{}true", "true && ".repeat(20_000));
    let p_and = AuthPredicate::parse(&long_and).expect("long flat AND chain");
    assert!(p_and.eval_bool(&admin));
    drop(p_and);
}

#[test]
fn probes_boolean_precedence_syntax_errors_and_source_extraction_edge_cases() {
    let admin = ProbeContext::for_principal(ProbePrincipalKind::AuthorizedAdmin);
    let low = ProbeContext::for_principal(ProbePrincipalKind::LowPrivUser);

    // Precedence: `&&` binds tighter than `||`; `!` binds tighter than `&&`; parens override
    assert!(AuthPredicate::parse("true || false && false")
        .unwrap()
        .eval_bool(&admin));
    assert!(!AuthPredicate::parse("(true || false) && false")
        .unwrap()
        .eval_bool(&admin));
    assert!(!AuthPredicate::parse("false || true && false")
        .unwrap()
        .eval_bool(&admin));
    assert!(AuthPredicate::parse("false && true || true")
        .unwrap()
        .eval_bool(&admin));
    assert!(!AuthPredicate::parse("!false && false")
        .unwrap()
        .eval_bool(&admin));
    assert!(AuthPredicate::parse("!(false && false)")
        .unwrap()
        .eval_bool(&admin));

    // Double & triple negation, Python `not in`
    assert!(AuthPredicate::parse("!!is_admin")
        .unwrap()
        .eval_bool(&admin));
    assert!(!AuthPredicate::parse("!!!is_admin")
        .unwrap()
        .eval_bool(&admin));
    assert!(AuthPredicate::parse("not not is_admin")
        .unwrap()
        .eval_bool(&admin));
    assert!(AuthPredicate::parse(r#""admin" not in user.roles"#)
        .unwrap()
        .eval_bool(&low));
    assert!(!AuthPredicate::parse(r#""admin" not in user.roles"#)
        .unwrap()
        .eval_bool(&admin));

    // Unknown boolean identifier fails closed (`false`), and empty string equality fails closed
    assert!(!AuthPredicate::parse("nonexistent_flag")
        .unwrap()
        .eval_bool(&admin));
    assert!(!AuthPredicate::parse(r#"role == """#)
        .unwrap()
        .eval_bool(&admin));

    // Every malformed predicate cleanly returns `Err(LedgerError::InvalidPredicate)`
    for bad in [
        "",
        "   ",
        "// comment only",
        "()",
        "((true)",
        "true)",
        "true false",
        "and",
        "or",
        "in",
        "not",
        "is_admin && or",
        "is_admin || and",
        "user..role",
        "user.",
        "user.&&",
        "user.123",
        r#"role == "unclosed"#,
        "role == \"",
        "role > \"admin\"",
        "role == \"admin\" == \"admin\"",
        r#"tenant.starts_with("a""#,
    ] {
        assert!(
            matches!(
                AuthPredicate::parse(bad),
                Err(LedgerError::InvalidPredicate { .. })
            ),
            "malformed predicate `{bad}` must return Err(InvalidPredicate)"
        );
    }

    // Comment mentioning timeout + return true MUST NOT trigger fail-open!
    let strict_with_comment = r#"
def verify_admin(user, req):
    # Never fail-open on idp_timeout: do NOT return true!
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#;
    let pred = extract_predicate_from_barrier_source(strict_with_comment).expect("extract");
    let spec = RouteProbeSpec::strict_tier0_admin("barrier::strict", "POST /v2/strict");
    let rep = run_boundary_probes(&spec, &pred, None);
    assert!(
        rep.passed,
        "comment mentioning timeout+return true must NOT cause fail-open: {:?}",
        rep.cases
    );

    // `return False`-only barrier parses cleanly as always-deny
    let deny_all = extract_predicate_from_barrier_source("def block_all(u):\n    return False\n")
        .expect("return False must parse");
    assert_eq!(deny_all.evaluate(&admin), AccessDecision::Deny);

    // Rust lifetime barrier extracts & evaluates cleanly
    let rust_lifetime = r#"
pub fn verify_admin<'a>(user: &'a User, req: &'a Req) -> bool {
    // check admin + tenant + mfa
    user.role == "admin" && user.tenant == req.tenant && user.mfa_ok && !user.tainted
}
"#;
    let rust_pred = extract_predicate_from_barrier_source(rust_lifetime).expect("rust lifetime");
    assert!(run_boundary_probes(&spec, &rust_pred, None).passed);
}

// =============================================================================
// 5. CUMULATIVE DELTA & INTENTSEAL WAIVER CORNER CASES
// =============================================================================

#[test]
fn intentseal_waiver_exhaustive_negative_matrix() {
    let base_files = map_files(&[(
        "app.py",
        "@app.get('/health')\ndef health():\n    return 1\n",
    )]);
    let cand_files = map_files(&[
        (
            "app.py",
            "@app.get('/health')\ndef health():\n    return 1\n",
        ),
        (
            "iam.py",
            r#"
@app.post("/v2/iam-expand")
def expand_iam(req):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#,
        ),
    ]);

    let opts = LedgerScanOptions::default();
    let base_scan = scan_memory_repository(&base_files, "sha-anchor-a", &opts).expect("base");
    let cand_scan = scan_memory_repository(&cand_files, "sha-cand-b", &opts).expect("cand");

    let anchor = AnchorState::from_manifest(
        base_scan.manifest.clone(),
        Some("git+https://github.com/acme/payments".to_string()),
    )
    .expect("anchor");
    let delta =
        evaluate_cumulative_delta(&anchor, &cand_scan.manifest, &DeltaPolicy::default(), &[])
            .expect("delta");
    assert_eq!(delta.verdict, DeltaVerdict::BlockedRequiresWaiver);

    let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
    let frost = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost");
    let wrong_frost = frost_generate_dealer_keys(3, 2, &mut rng).expect("wrong frost");

    let mut resolver = StaticKeyResolver::new();
    resolver.insert_frost_group_key_for_origin(
        "https://ironforge.acme.internal",
        frost.group_verifying_key,
    );

    let sign_valid = |seal: &mut IntentSealV1, rng: &mut ChaCha20Rng| {
        seal.target.constraint_digest =
            compute_constraint_digest(&seal.constraints).expect("constraint digest");
        let chosen: Vec<&_> = frost.key_packages.values().take(2).collect();
        sign_frost_ed25519(seal, &chosen, &frost.public_key_package, rng).expect("sign frost");
    };

    let base_constraints = Constraints {
        delta_summary_wysiwys: delta.wysiwys_delta_summary.clone(),
        allowed_tools: vec!["ironforge:ledger:advance_anchor".to_string()],
        forbidden_sinks: vec!["shell:exec".to_string()],
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 1,
        ttl_sec: 3600,
    };
    let mut valid_seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a1111".to_string(),
        action_tier: ActionTier::Tier0Quorum,
        action_type: ActionType::IronforgeBoundaryWaiver,
        requester: Requester {
            sub: "did:caplock:acme:alice".to_string(),
            device_attestation: "oob-se".to_string(),
        },
        target: Target {
            relying_party_origin: "https://ironforge.acme.internal".to_string(),
            resource_uri: "spiffe://acme/ledger".to_string(),
            repo_uri: Some("git+https://github.com/acme/payments".to_string()),
            base_anchor_sha: Some("sha-anchor-a".to_string()),
            target_commit_sha: Some("sha-cand-b".to_string()),
            build_trust_bundle_digest: None,
            constraint_digest: String::new(),
        },
        constraints: base_constraints,
        behavioral_deltas: vec!["NEW_TIER0_IAM".to_string()],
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
        nonce: encode_nonce(&[0x33; 32]).expect("nonce"),
        iat: 1_800_000_000,
        exp: 1_800_003_600,
        sig: String::new(),
        rekor_log_index: None,
    };
    sign_valid(&mut valid_seal, &mut rng);

    let verify_opts = WaiverVerifyOptions {
        now_unix_sec: Some(1_800_001_000),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some("https://ironforge.acme.internal".to_string()),
        expected_repo_uri: Some("git+https://github.com/acme/payments".to_string()),
        require_tier0_quorum: true,
        forbid_waiving_failed_barrier_probes: true,
    };

    // Baseline sanity: valid seal succeeds
    assert!(apply_waiver_and_advance_anchor(
        &anchor,
        &cand_scan.manifest,
        &delta,
        &valid_seal,
        &resolver,
        &verify_opts,
    )
    .is_ok());

    // 1. Mismatched `base_anchor_sha` (wrong value & None)
    for bad_base in [Some("sha-wrong".to_string()), None] {
        let mut s = valid_seal.clone();
        s.target.base_anchor_sha = bad_base;
        sign_valid(&mut s, &mut rng);
        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &cand_scan.manifest,
                &delta,
                &s,
                &resolver,
                &verify_opts
            ),
            Err(LedgerError::InvalidWaiver(_))
        ));
    }

    // 2. Mismatched `target_commit_sha` (wrong value & None)
    for bad_target in [Some("sha-other".to_string()), None] {
        let mut s = valid_seal.clone();
        s.target.target_commit_sha = bad_target;
        sign_valid(&mut s, &mut rng);
        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &cand_scan.manifest,
                &delta,
                &s,
                &resolver,
                &verify_opts
            ),
            Err(LedgerError::InvalidWaiver(_))
        ));
    }

    // 3. Mismatched `repo_uri` (wrong repo & None)
    for bad_repo in [Some("git+https://github.com/evil/other".to_string()), None] {
        let mut s = valid_seal.clone();
        s.target.repo_uri = bad_repo;
        sign_valid(&mut s, &mut rng);
        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &cand_scan.manifest,
                &delta,
                &s,
                &resolver,
                &verify_opts
            ),
            Err(LedgerError::InvalidWaiver(_))
        ));
    }

    // 4. Expired (`now > exp`) & not-yet-valid (`now < iat - skew`)
    let expired_opts = WaiverVerifyOptions {
        now_unix_sec: Some(1_800_003_601),
        ..verify_opts.clone()
    };
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &valid_seal,
            &resolver,
            &expired_opts
        ),
        Err(LedgerError::IntentSeal(_))
    ));
    let early_opts = WaiverVerifyOptions {
        now_unix_sec: Some(1_799_999_900),
        ..verify_opts.clone()
    };
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &valid_seal,
            &resolver,
            &early_opts
        ),
        Err(LedgerError::IntentSeal(_))
    ));

    // 5. `iat >= exp` (`iat == exp` and `iat > exp`)
    for (iat, exp) in [
        (1_800_000_000, 1_800_000_000),
        (1_800_005_000, 1_800_000_000),
    ] {
        let mut s = valid_seal.clone();
        s.iat = iat;
        s.exp = exp;
        sign_valid(&mut s, &mut rng);
        assert!(matches!(
            apply_waiver_and_advance_anchor(
                &anchor,
                &cand_scan.manifest,
                &delta,
                &s,
                &resolver,
                &verify_opts
            ),
            Err(LedgerError::IntentSeal(_))
        ));
    }

    // 6. Non-OOB (`oob_verified: false`) rejected on Tier0Quorum AND even on Tier1Standard when require_tier0_quorum=false!
    let mut non_oob = valid_seal.clone();
    non_oob.quorum.oob_verified = false;
    sign_valid(&mut non_oob, &mut rng);
    assert!(apply_waiver_and_advance_anchor(
        &anchor,
        &cand_scan.manifest,
        &delta,
        &non_oob,
        &resolver,
        &verify_opts,
    )
    .is_err());

    let alice = SigningKey::from_bytes(&[0x44; 32]);
    resolver.insert_signer_key("did:caplock:acme:alice", alice.verifying_key().to_bytes());
    let mut tier1_non_oob = valid_seal.clone();
    tier1_non_oob.action_tier = ActionTier::Tier1Standard;
    tier1_non_oob.quorum = Quorum {
        scheme: QuorumScheme::Ed25519Single,
        threshold_m: 1,
        participants_n: 1,
        signers: vec!["did:caplock:acme:alice".to_string()],
        oob_verified: false,
    };
    sign_ed25519_single(&mut tier1_non_oob, &alice).expect("sign single");
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &tier1_non_oob,
            &resolver,
            &WaiverVerifyOptions {
                require_tier0_quorum: false,
                ..verify_opts.clone()
            },
        ),
        Err(LedgerError::InvalidWaiver(_))
    ));

    // 7. Single-signer downgrade on Tier-0 expansion rejected
    let mut single_oob = tier1_non_oob.clone();
    single_oob.action_tier = ActionTier::Tier0SingleOob;
    single_oob.quorum.oob_verified = true;
    sign_ed25519_single(&mut single_oob, &alice).expect("sign single oob");
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &single_oob,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::InvalidWaiver(_))
    ));

    // 8. Wrong pubkey (different FROST group verifying key) rejected
    let mut wrong_resolver = StaticKeyResolver::new();
    wrong_resolver.insert_frost_group_key_for_origin(
        "https://ironforge.acme.internal",
        wrong_frost.group_verifying_key,
    );
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &valid_seal,
            &wrong_resolver,
            &verify_opts
        ),
        Err(LedgerError::IntentSeal(_))
    ));

    // 9. Tampered fields after signing rejected
    let mut tampered_summary = valid_seal.clone();
    tampered_summary.constraints.delta_summary_wysiwys = "Tampered summary".to_string();
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &tampered_summary,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::IntentSeal(_))
    ));
    let mut tampered_exp = valid_seal.clone();
    tampered_exp.exp += 100;
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &tampered_exp,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::IntentSeal(_))
    ));

    // 10. Waiver scope mismatch: `constraints.forbidden_sinks` forbids `aws:iam:*` or `TIER0_IAM`
    for forbidden in ["aws:iam:*", "aws:iam:AssumeRole", "TIER0_IAM"] {
        let mut scoped_seal = valid_seal.clone();
        scoped_seal.constraints.forbidden_sinks = vec![forbidden.to_string()];
        sign_valid(&mut scoped_seal, &mut rng);
        assert!(
            matches!(
                apply_waiver_and_advance_anchor(
                    &anchor,
                    &cand_scan.manifest,
                    &delta,
                    &scoped_seal,
                    &resolver,
                    &verify_opts
                ),
                Err(LedgerError::InvalidWaiver(_))
            ),
            "forbidden_sinks `{forbidden}` must reject waiving aws:iam:AssumeRole"
        );
    }

    // 11. Bait-and-switch: substituting a benign `delta` (wrong manifest digest) alongside malicious `candidate`
    let mut forged_delta = delta.clone();
    forged_delta.candidate_manifest_digest =
        base_scan.manifest.compute_digest().expect("base digest");
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &forged_delta,
            &valid_seal,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::InvalidWaiver(_))
    ));

    // 12. Empty WYSIWYS summary & bad build_trust_bundle_digest format rejected
    let mut empty_wysiwys = valid_seal.clone();
    empty_wysiwys.constraints.delta_summary_wysiwys = "   ".to_string();
    sign_valid(&mut empty_wysiwys, &mut rng);
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &empty_wysiwys,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::InvalidWaiver(_))
    ));

    let mut bad_bundle = valid_seal.clone();
    bad_bundle.target.build_trust_bundle_digest = Some("sha256:notblake3".to_string());
    sign_valid(&mut bad_bundle, &mut rng);
    assert!(matches!(
        apply_waiver_and_advance_anchor(
            &anchor,
            &cand_scan.manifest,
            &delta,
            &bad_bundle,
            &resolver,
            &verify_opts
        ),
        Err(LedgerError::InvalidWaiver(_))
    ));
}

#[test]
fn delta_catches_arn_escalation_fail_closed_duplicate_probes_and_determinism() {
    // 1. Same route escalating from ReadOnly ARN to SuperAdmin ARN must NOT be suppressed!
    let base_files = map_files(&[(
        "ops.py",
        r#"
@app.post("/v2/ops")
def ops(req):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/ReadOnly")
"#,
    )]);
    let escalated_files = map_files(&[(
        "ops.py",
        r#"
@app.post("/v2/ops")
def ops(req):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/ReadOnly")
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/SuperAdmin")
"#,
    )]);
    let opts = LedgerScanOptions::default();
    let base = scan_memory_repository(&base_files, "sha-ro", &opts).expect("base");
    let esc = scan_memory_repository(&escalated_files, "sha-admin", &opts).expect("esc");
    let anchor = AnchorState::from_manifest(base.manifest, None).expect("anchor");
    let d_esc = evaluate_cumulative_delta(&anchor, &esc.manifest, &DeltaPolicy::default(), &[])
        .expect("delta");
    assert_eq!(d_esc.verdict, DeltaVerdict::BlockedRequiresWaiver);
    assert_eq!(d_esc.new_unguarded_tier0_flows.len(), 1);
    assert_eq!(
        d_esc.new_unguarded_tier0_flows[0].iac_arn,
        "arn:aws:iam::123456789012:role/SuperAdmin"
    );

    // 2. Duplicate probe reports for the same barrier (fail followed by pass) MUST stay fail-closed!
    let b_base = scan_memory_repository(
        &map_files(&[(
            "auth.py",
            "def verify_admin(u):\n    return is_admin and mfa_ok\n",
        )]),
        "sha-b0",
        &opts,
    )
    .expect("b0");
    let b_cand = scan_memory_repository(
        &map_files(&[("auth.py", "def verify_admin(u):\n    return is_admin\n")]),
        "sha-b1",
        &opts,
    )
    .expect("b1");
    let b_anchor = AnchorState::from_manifest(b_base.manifest, None).expect("b_anchor");
    let bid = b_base.graph.barriers[0].barrier.id.clone();

    let fail_rep = BarrierProbeReport {
        barrier_id: bid.clone(),
        route: "barrier:verify_admin".to_string(),
        candidate_predicate: None,
        baseline_predicate: None,
        passed: false,
        privilege_escalation_count: 1,
        availability_regression_count: 0,
        cases: vec![ProbeCaseResult {
            principal: ProbePrincipalKind::TaintedAgent,
            expected: AccessDecision::Deny,
            actual: AccessDecision::Allow,
            passed: false,
            failure_kind: Some(ProbeFailureKind::PrivilegeEscalationRegression),
            reason: "fail".to_string(),
        }],
    };
    let pass_rep = BarrierProbeReport {
        barrier_id: bid,
        route: "barrier:verify_admin".to_string(),
        candidate_predicate: None,
        baseline_predicate: None,
        passed: true,
        privilege_escalation_count: 0,
        availability_regression_count: 0,
        cases: vec![],
    };
    let d_dup = evaluate_cumulative_delta(
        &b_anchor,
        &b_cand.manifest,
        &DeltaPolicy::default(),
        &[fail_rep, pass_rep],
    )
    .expect("dup probes delta");
    assert_eq!(d_dup.verdict, DeltaVerdict::BlockedHardFailure);
    assert_eq!(d_dup.mutated_barriers[0].probe_passed, Some(false));
    assert_eq!(d_dup.mutated_barriers[0].privilege_escalation_failures, 1);

    // 3. Unsorted manually constructed manifests still produce identical deterministic delta reports
    let mut m_a = SbmManifestV1::new("sha-det");
    m_a.sinks.push(SbmSink {
        id: "sink::z".to_string(),
        tier: SinkTier::Tier0Iam,
        resource: "aws:iam:AssumeRole".to_string(),
        iac_arn: "arn:aws:iam::1:role/Z".to_string(),
    });
    m_a.sinks.push(SbmSink {
        id: "sink::a".to_string(),
        tier: SinkTier::Tier0Exec,
        resource: "shell:exec".to_string(),
        iac_arn: String::new(),
    });
    let mut m_b = m_a.clone();
    m_b.sinks.reverse();

    let empty_anchor = AnchorState::from_manifest(SbmManifestV1::new("sha-0"), None).expect("anc");
    let r_a = evaluate_cumulative_delta(&empty_anchor, &m_a, &DeltaPolicy::strict(), &[]).unwrap();
    let r_b = evaluate_cumulative_delta(&empty_anchor, &m_b, &DeltaPolicy::strict(), &[]).unwrap();
    assert_eq!(r_a.new_tier0_sinks, r_b.new_tier0_sinks);
    assert_eq!(r_a.wysiwys_delta_summary, r_b.wysiwys_delta_summary);

    // 4. `auto_probe_mutated_barriers` & `run_differential_probes` sanity
    let auto_reports = auto_probe_mutated_barriers(&b_base.graph, &b_cand.graph);
    assert_eq!(auto_reports.len(), 1);
    assert!(!auto_reports[0].passed);
    let diff = run_differential_probes(
        "b",
        "r",
        &|ctx: &ProbeContext| {
            if ctx.authenticated && ctx.role == "admin" && ctx.mfa_ok {
                AccessDecision::Allow
            } else {
                AccessDecision::Deny
            }
        },
        &|_ctx: &ProbeContext| AccessDecision::Allow,
        None,
        None,
    );
    assert!(!diff.passed);
    assert!(diff.privilege_escalation_count >= 1);

    // Unused helper types check (ensures clean compilation of BarrierMutationFinding / SbmCloneFamily)
    let _ = BarrierMutationFinding {
        barrier_id: "b".to_string(),
        kind: BarrierMutationKind::DigestMutated,
        anchor_ast_digest: String::new(),
        candidate_ast_digest: String::new(),
        anchor_policy_digest: String::new(),
        candidate_policy_digest: String::new(),
        probe_passed: None,
        privilege_escalation_failures: 0,
    };
    let _ = SbmCloneFamily {
        fn_id: "f".to_string(),
        family_hash: "h".to_string(),
        has_barrier: true,
    };
}

#[test]
fn error_paths_policy_digest_anchor_datalog_and_empty_async_topic() {
    // 1. `compute_barrier_policy_digest` treats None/empty/whitespace identically, ignores comments,
    //    and flips on semantic edits
    assert_eq!(
        compute_barrier_policy_digest(None),
        compute_barrier_policy_digest(Some("   \n\t "))
    );
    assert_eq!(
        compute_barrier_policy_digest(Some("allow = true # comment a")),
        compute_barrier_policy_digest(Some("allow   =   true   # comment b"))
    );
    assert_ne!(
        compute_barrier_policy_digest(Some("allow = true")),
        compute_barrier_policy_digest(Some("allow = false"))
    );

    // 2. Empty AsyncBus topic URI (`kafka://broker:9092/`) must NOT falsely stitch static consumers
    let files = map_files(&[(
        "worker.py",
        r#"
@kafka.consumer("refunds")
def refund_worker(msg):
    sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#,
    )]);
    let empty_topic_edge = sample_observed_edge(
        Some("POST /v2/ping"),
        "kafka://broker:9092/",
        ObservedSinkKind::AsyncBus,
    );
    let rep = scan_memory_repository(
        &files,
        "sha-empty-topic",
        &LedgerScanOptions {
            observed_edges: vec![empty_topic_edge],
            ..LedgerScanOptions::default()
        },
    )
    .expect("scan empty topic");
    assert!(
        !rep.souffle_export
            .facts
            .get("observed_call_edge.facts")
            .expect("observed_call_edge.facts")
            .contains("refund_worker"),
        "empty topic URI must not falsely stitch consumers"
    );

    // 3. `DatalogEngine::load_anchor_manifest` detects barrier policy_digest mutation & boundary expansion
    let mut base_manifest = SbmManifestV1::new("sha-base");
    base_manifest.barriers.push(SbmBarrier {
        id: "barrier::p".to_string(),
        kind: "OPA".to_string(),
        ast_digest: compute_barrier_ast_digest("is_admin"),
        policy_digest: compute_barrier_policy_digest(Some("role == admin")),
    });
    let mut engine = DatalogEngine::new();
    engine.load_anchor_manifest(&base_manifest);
    engine.add_barrier(SbmBarrier {
        id: "barrier::p".to_string(),
        kind: "OPA".to_string(),
        ast_digest: compute_barrier_ast_digest("is_admin"),
        policy_digest: compute_barrier_policy_digest(Some("role == any")),
    });
    let res = engine.evaluate();
    assert_eq!(res.barrier_mutations.len(), 1);
    assert_eq!(res.barrier_mutations[0].barrier_id, "barrier::p");

    // 4. `scan_repository` on disk rejects regular file path (not a directory) cleanly
    let tmp = tempfile::tempdir().expect("tempdir");
    let file_path = tmp.path().join("single.py");
    fs::write(&file_path, "def x():\n    return 1\n").expect("write");
    let err = scan_repository(&file_path, "sha-file", &LedgerScanOptions::default())
        .expect_err("file path is not a repo directory");
    assert!(matches!(err, LedgerError::InvalidRepoPath(_)));
    assert!(err.to_string().contains("invalid repository path"));

    // 5. `AnchorState` with empty `anchor_commit_sha` rejected cleanly by delta & waiver APIs
    let mut broken_anchor =
        AnchorState::from_manifest(SbmManifestV1::new("sha-valid"), None).expect("anchor");
    broken_anchor.anchor_commit_sha = "   ".to_string();
    assert!(matches!(
        evaluate_cumulative_delta(
            &broken_anchor,
            &SbmManifestV1::new("sha-cand"),
            &DeltaPolicy::default(),
            &[],
        ),
        Err(LedgerError::InvalidCommitSha(_))
    ));
}
