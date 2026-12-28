//! `ironforge bench` - Built-in deterministic multi-core performance benchmark suite.
//!
//! Benchmarks all nine critical IRONFORGE hot paths with deterministic synthetic corpora:
//! 1. `repo_500_polyglot` - 500-file polyglot repo cold extraction, full Gate 2 scan, and Gate 1 doctor
//! 2. `repo_500_warm_cache` - 500-file BLAKE3-cached warm rescan (0-edit snapshot & 1-file edit)
//! 3. `datalog_10000_facts` - 10,000-fact Flat-CSR bit-parallel stratified Datalog fixed-point solve
//! 4. `clones_1000_functions` - 1,000-function borrowed-token MinHash + adaptive LSH clone detection
//! 5. `tr39_4mib_throughput` - 4 MiB clean ASCII SIMD-BLAKE3 + fused SWAR TR39 scanner throughput
//! 6. `tr39_1mib_hostile` - 1 MiB hostile mixed-Unicode (141,155 findings) L1-table TR39 throughput
//! 7. `pkggate_1000_lockfile` - 1,000-package zero-copy npm `package-lock.json` parse + name audit
//! 8. `mutants_200_subprocess` - 200-variant parallel subprocess & persistent-worker Mutant-PoC oracle
//! 9. `sbom_1000_cyclonedx` - 1,000-package deterministic CycloneDX 1.6 SBOM + validation + JCS ref
//!
//! Emits `ironforge.bench.report/v1` JSON (`--json`) with `v0.1.0` speedup comparisons and
//! supports CI regression gating via `--baseline <file.json> --fail-on-regression <pct>`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context as _, Result};
use clap::{Args, ValueEnum};
use ironforge_cleanroom::{
    check_package_name, inspect_package_lock_json, run_doctor, scan_text, DoctorOptions,
    PackageEcosystem, ParsedDependency,
};
use ironforge_ledger::{
    detect_clone_families, extract_repository, scan_repository, scan_repository_cached,
    CloneConfig, DatalogEngine, ExtractOptions, FunctionCloneInput, LedgerScanOptions,
};
use ironforge_prooflock::{
    FnPatchTarget, MutantOracle, MutantOracleConfig, PersistentSubprocessPatchTarget,
    PropertyClass, SubprocessPatchTarget, TargetOutcome,
};
use ironforge_protocol::{SbmBarrier, SbmEntry, SbmSink, SinkTier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use crate::cmd::sbom::build_cyclonedx_from_dependencies;
use crate::keys;
use crate::theme;

/// Canonical schema identifier for `ironforge bench --json`.
pub const BENCH_REPORT_SCHEMA_V1: &str = "ironforge.bench.report/v1";

/// Selectable benchmark suite filter for `ironforge bench --suite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BenchSuite {
    /// Run all 9 benchmark suites.
    All,
    /// 500-file polyglot repo cold extraction, full Gate 2 scan, and Gate 1 doctor.
    Repo,
    /// 500-file warm BLAKE3-cached rescan (0-edit snapshot & 1-file edit).
    WarmCache,
    /// 10,000-fact Datalog fixed-point solve.
    Datalog,
    /// 1,000-function clone family detection.
    Clones,
    /// TR39 Unicode scanner clean ASCII throughput (4 MiB).
    Tr39,
    /// TR39 Unicode scanner hostile mixed-Unicode throughput (1 MiB, 141,155 findings).
    Tr39Hostile,
    /// 1,000-package `PkgGate` lockfile parse + name checks.
    Pkggate,
    /// 200-variant parallel Mutant-PoC oracle (subprocess + persistent worker + in-process).
    Mutants,
    /// 1,000-package deterministic CycloneDX 1.6 SBOM generation + validation + JCS digest.
    Sbom,
}

/// CLI arguments for `ironforge bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Benchmark suite to run.
    #[arg(long, value_enum, default_value_t = BenchSuite::All)]
    pub suite: BenchSuite,

    /// Measured iterations per suite after 1 warmup iteration.
    #[arg(long, default_value_t = 5)]
    pub iterations: usize,

    /// Polyglot repository file count for the `repo` suite.
    #[arg(long, default_value_t = 500)]
    pub files: usize,

    /// EDB fact count target for the `datalog` suite.
    #[arg(long, default_value_t = 10_000)]
    pub facts: usize,

    /// Function count for the `clones` suite.
    #[arg(long, default_value_t = 1_000)]
    pub functions: usize,

    /// Clean ASCII buffer size in MiB for the `tr39` suite.
    #[arg(long, default_value_t = 4)]
    pub tr39_mib: usize,

    /// Mutant variant count for the `mutants` suite (`60..=200`).
    #[arg(long, default_value_t = 200)]
    pub mutations: usize,

    /// Lockfile package count for the `pkggate` suite.
    #[arg(long, default_value_t = 1_000)]
    pub lockfile_pkgs: usize,

    /// Rayon thread pool size override (`0` = all available logical cores).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,

    /// Include real subprocess Mutant-PoC benchmark (`/bin/sh -c 'exit 1'`).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub include_subprocess: bool,

    /// Optional prior `ironforge bench --json` report for regression comparison.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Fail with exit code `1` if any suite regresses by more than this percentage vs `--baseline`.
    #[arg(long, requires = "baseline")]
    pub fail_on_regression: Option<f64>,
}

/// Individual suite timing & throughput summary in `ironforge.bench.report/v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchSuiteResult {
    /// Stable suite identifier (e.g., `"repo_500_polyglot"`).
    pub id: String,
    /// Primary measurement unit (`"ms"` for latency, `"MB/s"` for throughput).
    pub unit: String,
    /// Median (p50) measurement across iterations.
    pub p50: f64,
    /// 95th percentile measurement across iterations.
    pub p95: f64,
    /// Minimum measurement across iterations (or maximum for higher-is-better throughput).
    pub min: f64,
    /// Derived throughput metric.
    pub throughput: f64,
    /// Derived throughput unit (e.g., `"files/sec"`, `"facts/sec"`, `"MB/s"`).
    pub throughput_unit: String,
    /// Measured `v0.1.0` reference p50 baseline on identical workload parameters.
    pub v01_reference_p50: f64,
    /// Speedup factor relative to `v0.1.0` reference (`> 1.0` means faster).
    pub speedup_vs_v01: f64,
    /// Additional suite-specific sub-timings and determinism checksums.
    pub details: JsonValue,
}

/// Regression item flagged when comparing against `--baseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchRegressionItem {
    /// Suite ID that regressed.
    pub suite_id: String,
    /// Unit of measurement (`"ms"` or `"MB/s"`).
    pub unit: String,
    /// Baseline p50 value.
    pub baseline_p50: f64,
    /// Current measured p50 value.
    pub current_p50: f64,
    /// Regression percentage (`> 0.0` indicates slower than baseline).
    pub regression_pct: f64,
}

/// Regression gate summary included in `ironforge.bench.report/v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchRegressionCheck {
    /// Optional path to baseline JSON file.
    pub baseline_path: Option<String>,
    /// Optional regression threshold percentage.
    pub threshold_pct: Option<f64>,
    /// Whether all compared suites stayed within threshold.
    pub passed: bool,
    /// Any suites that exceeded the regression threshold.
    pub regressions: Vec<BenchRegressionItem>,
}

/// Top-level `ironforge.bench.report/v1` JSON report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReportV1 {
    /// Must equal [`BENCH_REPORT_SCHEMA_V1`].
    pub schema: String,
    /// IRONFORGE CLI semantic version.
    pub ironforge_version: String,
    /// Operating system identifier (`std::env::consts::OS`).
    pub os: String,
    /// CPU architecture identifier (`std::env::consts::ARCH`).
    pub arch: String,
    /// Active Rayon worker thread count used for the run.
    pub threads: usize,
    /// Measured iterations per suite (excluding 1 warmup).
    pub iterations: usize,
    /// Ordered benchmark suite results.
    pub suites: Vec<BenchSuiteResult>,
    /// Baseline regression check summary.
    pub regression_check: BenchRegressionCheck,
}

/// Executes `ironforge bench` and returns exit code (`0` on pass, `1` on regression failure).
pub fn run(args: &BenchArgs, json_mode: bool) -> Result<i32> {
    if args.iterations == 0 {
        bail!("--iterations must be >= 1");
    }
    if !(60..=200).contains(&args.mutations) {
        bail!("--mutations must be in 60..=200 (got {})", args.mutations);
    }
    if let Some(pct) = args.fail_on_regression {
        if !pct.is_finite() || pct < 0.0 {
            bail!("--fail-on-regression must be a finite non-negative percentage (got `{pct}`)");
        }
    }

    let active_threads = if args.threads > 0 {
        args.threads
    } else {
        rayon::current_num_threads()
    };

    let suites = if args.threads > 0 {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(args.threads)
            .build()
            .context("failed to initialize custom Rayon thread pool")?;
        pool.install(|| execute_suites(args))?
    } else {
        execute_suites(args)?
    };

    let regression_check =
        evaluate_regressions(&suites, args.baseline.as_ref(), args.fail_on_regression)?;

    let report = BenchReportV1 {
        schema: BENCH_REPORT_SCHEMA_V1.to_string(),
        ironforge_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        threads: active_threads,
        iterations: args.iterations,
        suites,
        regression_check,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        render_human(&report);
    }

    Ok(i32::from(!report.regression_check.passed))
}

fn execute_suites(args: &BenchArgs) -> Result<Vec<BenchSuiteResult>> {
    let mut results = Vec::new();
    let run_all = args.suite == BenchSuite::All;

    if run_all || args.suite == BenchSuite::Repo {
        results.push(bench_repo_polyglot(args.files, args.iterations)?);
    }
    if run_all || args.suite == BenchSuite::WarmCache {
        results.push(bench_repo_warm_cache(args.files, args.iterations)?);
    }
    if run_all || args.suite == BenchSuite::Datalog {
        results.push(bench_datalog(args.facts, args.iterations)?);
    }
    if run_all || args.suite == BenchSuite::Clones {
        results.push(bench_clones(args.functions, args.iterations)?);
    }
    if run_all || args.suite == BenchSuite::Tr39 {
        results.push(bench_tr39(args.tr39_mib, args.iterations));
    }
    if run_all || args.suite == BenchSuite::Tr39Hostile {
        results.push(bench_tr39_hostile(args.iterations));
    }
    if run_all || args.suite == BenchSuite::Pkggate {
        results.push(bench_pkggate(args.lockfile_pkgs, args.iterations)?);
    }
    if run_all || args.suite == BenchSuite::Mutants {
        results.push(bench_mutants(
            args.mutations,
            args.iterations,
            args.include_subprocess,
        )?);
    }
    if run_all || args.suite == BenchSuite::Sbom {
        results.push(bench_sbom_cyclonedx(args.lockfile_pkgs, args.iterations)?);
    }

    Ok(results)
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_ms(mut samples: Vec<f64>) -> (f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);
    let min = samples.first().copied().unwrap_or(0.0);
    (round2(p50), round2(p95), round2(min))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn populate_bench_polyglot_repo(root: &Path, num_files: usize) -> Result<()> {
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(root.join(".github/workflows"))?;

    fs::write(
        root.join(".cursorrules"),
        "# Clean deterministic engineering rules\nNever disable auth checks or hardcode secrets.\n",
    )?;
    fs::write(root.join("Makefile"), "all:\n\tcargo check\n")?;
    fs::write(
        root.join("package.json"),
        r#"{"name":"bench-app","version":"1.0.0","dependencies":{"lodash":"4.17.21","express":"4.19.2"}}"#,
    )?;
    fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )?;

    for i in 0..num_files {
        let sub = src_dir.join(format!("mod_{:02}", i % 10));
        if i < 10 {
            fs::create_dir_all(&sub)?;
        }
        match i % 4 {
            0 => {
                // Python FastAPI route with auth barrier + Tier-0 DB sink
                let body = format!(
                    "def require_auth_{i}(user, tenant):\n    return user.authenticated and user.role == 'admin' and user.tenant_id == tenant\n\n@app.post('/v2/orders/{i}')\ndef handle_order_{i}(req, user):\n    if not require_auth_{i}(user, req.tenant):\n        return 403\n    total = req.amount + {i}\n    db.execute('UPDATE ledger SET amt = %s WHERE id = %s', (total, req.id))\n    return {{'ok': True, 'total': total}}\n"
                );
                fs::write(sub.join(format!("service_{i:04}.py")), body)?;
            }
            1 => {
                // TypeScript Express route
                let body = format!(
                    "export function verifyToken{i}(ctx: any): boolean {{ return ctx.authenticated && ctx.hasRole('admin'); }}\napp.post('/api/v1/payout/{i}', verifyToken{i}, async (req, res) => {{\n  const val = req.body.amount + {i};\n  await stripe.refunds.create({{ amount: val }});\n  res.json({{ ok: true }});\n}});\n"
                );
                fs::write(sub.join(format!("handler_{i:04}.ts")), body)?;
            }
            2 => {
                // Rust handler
                let body = format!(
                    "pub fn check_policy_{i}(is_auth: bool, is_admin: bool) -> bool {{ is_auth && is_admin }}\npub fn route_transfer_{i}(is_auth: bool, is_admin: bool, id: u64) -> Result<u64, &'static str> {{\n    if !check_policy_{i}(is_auth, is_admin) {{ return Err(\"denied\"); }}\n    let next = id.saturating_add({i});\n    Ok(next)\n}}\n"
                );
                fs::write(sub.join(format!("worker_{i:04}.rs")), body)?;
            }
            _ => {
                // Go HTTP handler
                let body = format!(
                    "package svc\nfunc CheckScope{i}(authed bool, admin bool) bool {{ return authed && admin }}\nfunc HandleExport{i}(authed bool, admin bool) string {{\n\tif !CheckScope{i}(authed, admin) {{ return \"forbidden\" }}\n\treturn \"ok_{i}\"\n}}\n"
                );
                fs::write(sub.join(format!("endpoint_{i:04}.go")), body)?;
            }
        }
    }
    Ok(())
}

fn bench_repo_polyglot(num_files: usize, iterations: usize) -> Result<BenchSuiteResult> {
    let tmp = tempfile::tempdir().context("failed to create temp bench repo")?;
    let root = tmp.path();
    populate_bench_polyglot_repo(root, num_files)?;
    let commit_sha = "0123456789abcdef0123456789abcdef01234567";

    let extract_opts = ExtractOptions::default();
    let scan_opts = LedgerScanOptions::default();
    let doc_opts = DoctorOptions::default();

    // Warmup
    let warm_scan = scan_repository(root, commit_sha, &scan_opts)?;
    let manifest_digest = warm_scan.manifest_digest.clone();
    let _ = run_doctor(root, &doc_opts)?;

    let mut extract_ms = Vec::with_capacity(iterations);
    let mut scan_ms = Vec::with_capacity(iterations);
    let mut doctor_ms = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let g = extract_repository(root, commit_sha, &extract_opts)?;
        extract_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        debug_assert!(g.files_scanned >= num_files);

        let t1 = Instant::now();
        let rep = scan_repository(root, commit_sha, &scan_opts)?;
        scan_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
        if rep.manifest_digest != manifest_digest {
            bail!(
                "non-deterministic SBM/v1 manifest digest detected across bench iterations: {} vs {}",
                manifest_digest,
                rep.manifest_digest
            );
        }

        let t2 = Instant::now();
        let _doc = run_doctor(root, &doc_opts)?;
        doctor_ms.push(t2.elapsed().as_secs_f64() * 1000.0);
    }

    let (ext_p50, _, _) = summarize_ms(extract_ms);
    let (scan_p50, scan_p95, scan_min) = summarize_ms(scan_ms);
    let (doc_p50, _, _) = summarize_ms(doctor_ms);

    let v01_ref = 312.53;
    let throughput = if scan_p50 > 0.0 {
        round2(num_files as f64 / (scan_p50 / 1000.0))
    } else {
        0.0
    };
    let speedup = if scan_p50 > 0.0 {
        round2(v01_ref / scan_p50)
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("repo_{num_files}_polyglot"),
        unit: "ms".to_string(),
        p50: scan_p50,
        p95: scan_p95,
        min: scan_min,
        throughput,
        throughput_unit: "files/sec".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "files": num_files,
            "extract_p50_ms": ext_p50,
            "doctor_p50_ms": doc_p50,
            "entries": warm_scan.manifest.entries.len(),
            "barriers": warm_scan.manifest.barriers.len(),
            "sinks": warm_scan.manifest.sinks.len(),
            "manifest_digest": manifest_digest,
        }),
    })
}

fn bench_repo_warm_cache(num_files: usize, iterations: usize) -> Result<BenchSuiteResult> {
    let tmp = tempfile::tempdir().context("failed to create temp warm-cache bench repo")?;
    let root = tmp.path();
    populate_bench_polyglot_repo(root, num_files)?;
    let commit_sha = "0123456789abcdef0123456789abcdef01234567";
    let cache_dir = root.join(".ironforge/cache");

    let cold_opts = LedgerScanOptions::default();
    let cold_rep = scan_repository(root, commit_sha, &cold_opts)?;
    let cold_digest = cold_rep.manifest_digest.clone();

    let mut cached_opts = LedgerScanOptions::default();
    cached_opts.extract.cache_dir = Some(cache_dir);

    // Cold populate pass
    let t_cold = Instant::now();
    let (populated, pop_stats) = scan_repository_cached(root, commit_sha, &cached_opts)?;
    let cold_populate_ms = round2(t_cold.elapsed().as_secs_f64() * 1000.0);
    if populated.manifest_digest != cold_digest {
        bail!(
            "cached scan digest mismatch vs cold scan: {} vs {}",
            populated.manifest_digest,
            cold_digest
        );
    }

    // Warmup 0-edit hit
    let (warm0, warm0_stats) = scan_repository_cached(root, commit_sha, &cached_opts)?;
    if !warm0_stats.full_snapshot_hit || warm0.manifest_digest != cold_digest {
        bail!("warm 0-edit rescan did not achieve a bit-identical full snapshot hit");
    }

    let mut warm_0_ms = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let (rep, st) = scan_repository_cached(root, commit_sha, &cached_opts)?;
        warm_0_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        if !st.full_snapshot_hit || rep.manifest_digest != cold_digest {
            bail!("warm 0-edit cache parity failed during bench iteration");
        }
    }

    // Measure 1-file incremental edit rescan (editing service_0000.py each iteration).
    let edit_target = root.join("src/mod_00/service_0000.py");
    let mut warm_1_ms = Vec::with_capacity(iterations);
    let mut last_edit_hits = 0usize;
    if edit_target.is_file() {
        for iter_idx in 0..iterations {
            let edited = format!(
                "# incremental edit iteration {iter_idx}\ndef require_auth_0(user, tenant):\n    return user.authenticated and user.role == 'admin' and user.tenant_id == tenant\n\n@app.post('/v2/orders/0')\ndef handle_order_0(req, user):\n    if not require_auth_0(user, req.tenant):\n        return 403\n    total = req.amount + {iter_idx}\n    db.execute('UPDATE ledger SET amt = %s WHERE id = %s', (total, req.id))\n    return {{'ok': True, 'total': total}}\n"
            );
            fs::write(&edit_target, edited)?;
            let t1 = Instant::now();
            let (_rep, st) = scan_repository_cached(root, commit_sha, &cached_opts)?;
            warm_1_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
            last_edit_hits = st.cache_hits;
        }
    }

    let (p50, p95, min) = summarize_ms(warm_0_ms);
    let (edit1_p50, _, _) = if warm_1_ms.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        summarize_ms(warm_1_ms)
    };

    let v01_ref = 312.53;
    let throughput = if p50 > 0.0 {
        round2(num_files as f64 / (p50 / 1000.0))
    } else {
        0.0
    };
    let speedup = if p50 > 0.0 {
        round2(v01_ref / p50)
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("repo_{num_files}_warm_cache"),
        unit: "ms".to_string(),
        p50,
        p95,
        min,
        throughput,
        throughput_unit: "files/sec".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "files": num_files,
            "cold_populate_ms": cold_populate_ms,
            "cold_cache_misses": pop_stats.cache_misses,
            "warm_0_full_snapshot_hit": warm0_stats.full_snapshot_hit,
            "warm_1_edit_p50_ms": edit1_p50,
            "warm_1_edit_cache_hits": last_edit_hits,
            "manifest_digest": cold_digest,
        }),
    })
}

fn bench_datalog(target_facts: usize, iterations: usize) -> Result<BenchSuiteResult> {
    // Construct a realistic multi-hop cyclic call graph with ~target_facts EDB tuples
    // matching the v0.1.0 baseline workload (~58 fixpoint iterations, ~40,000 reachable tuples
    // across shared service layers with barriers and cycles).
    let mut engine = DatalogEngine::new();
    let scale = (target_facts as f64 / 10_000.0).clamp(0.05, 4.0);
    let num_entries = ((80.0 * scale.sqrt()).round() as usize).clamp(8, 120);
    let num_sinks = ((500.0 * scale.sqrt()).round() as usize).clamp(20, 800);
    let num_barriers = (num_entries / 2).clamp(4, 60);
    let chain_len = 56usize;
    let num_nodes = target_facts.clamp(120, 40_000);

    let mut fact_count = 0usize;
    for b in 0..num_barriers {
        engine.add_barrier(SbmBarrier {
            id: format!("barrier::auth_{b}"),
            kind: "AUTHZ_MIDDLEWARE".to_string(),
            ast_digest: format!("blake3:{:064x}", b + 1),
            policy_digest: format!("blake3:{:064x}", b + 1000),
        });
        fact_count += 1;
    }

    for s in 0..num_sinks {
        engine.add_sink(SbmSink {
            id: format!("sink::t0_{s}"),
            tier: if s % 2 == 0 {
                SinkTier::Tier0Iam
            } else {
                SinkTier::Tier0Secret
            },
            resource: format!("aws:iam:Role_{s}"),
            iac_arn: format!("arn:aws:iam::123456789012:role/Role{s}"),
        });
        fact_count += 1;
    }

    // Shared spine of length `chain_len` reaching all `num_sinks` so entries traverse ~58 hops
    // and derive ~num_entries * num_sinks (~40,000 at 10k facts) reachable tuples.
    let spine_len = chain_len.min(num_nodes / 2).max(4);
    for e in 0..num_entries {
        let eid = format!("entry::route_{e}");
        engine.add_entry(SbmEntry {
            id: eid.clone(),
            trust_zone: "EXTERNAL_OR_MCP".to_string(),
            route: format!("POST /v2/op/{e}"),
            file: format!("src/api_{e}.rs"),
        });
        // Stagger entry handlers across the start of the spine
        let root_node = format!("fn::n_{}", e % 8);
        engine.add_entry_handler(&eid, &root_node);
        fact_count += 2;
        if e % 3 == 0 {
            engine.add_entry_barrier(&eid, format!("barrier::auth_{}", e % num_barriers));
            fact_count += 1;
        }
    }

    for i in 0..spine_len {
        let u = format!("fn::n_{i}");
        let v = format!("fn::n_{}", i + 1);
        engine.add_call_edge(&u, &v);
        fact_count += 1;
        if i % 11 == 5 {
            engine.add_node_barrier(&u, format!("barrier::auth_{}", i % num_barriers));
            fact_count += 1;
        }
    }
    // Cycle inside the spine
    engine.add_call_edge(
        format!("fn::n_{spine_len}"),
        format!("fn::n_{}", spine_len / 2),
    );
    fact_count += 1;

    // Attach all sinks onto tail nodes reachable from the spine
    for s in 0..num_sinks {
        let sink_node = format!("fn::n_{}", spine_len + 1 + (s % 16));
        if s < 16 {
            engine.add_call_edge(format!("fn::n_{spine_len}"), &sink_node);
            fact_count += 1;
        }
        engine.add_node_sink(&sink_node, format!("sink::t0_{s}"));
        fact_count += 1;
    }

    // Fill remaining EDB facts with background service modules & local cycles up to target_facts.
    let mut i = spine_len + 20;
    while fact_count < target_facts && i + 2 < num_nodes {
        let u = format!("fn::n_{i}");
        let v = format!("fn::n_{}", i + 1);
        engine.add_call_edge(&u, &v);
        fact_count += 1;
        if i % 13 == 0 && fact_count < target_facts {
            engine.add_call_edge(&v, format!("fn::n_{}", i.saturating_sub(5)));
            fact_count += 1;
        }
        if i % 17 == 0 && fact_count < target_facts {
            engine.add_node_barrier(&u, format!("barrier::auth_{}", i % num_barriers));
            fact_count += 1;
        }
        i += 1;
    }

    // Warmup
    let warm = engine.evaluate();

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let res = engine.evaluate();
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        debug_assert_eq!(res.reachable.len(), warm.reachable.len());
    }

    let (p50, p95, min) = summarize_ms(samples);
    let v01_ref = 8_669.15;
    let throughput = if p50 > 0.0 {
        round2(fact_count as f64 / (p50 / 1000.0))
    } else {
        0.0
    };
    let speedup = if p50 > 0.0 {
        round2(v01_ref / p50)
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("datalog_{}_facts", target_facts),
        unit: "ms".to_string(),
        p50,
        p95,
        min,
        throughput,
        throughput_unit: "facts/sec".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "edb_facts": fact_count,
            "fixpoint_iterations": warm.fixpoint_iterations,
            "reachable_tuples": warm.reachable.len(),
            "guarded_flows": warm.guarded_flows.len(),
            "unguarded_flows": warm.unguarded_flows.len(),
        }),
    })
}

fn bench_clones(num_functions: usize, iterations: usize) -> Result<BenchSuiteResult> {
    // 50 families x 5 clones (250) + remaining genuinely diverse functions (750 for N=1000)
    let family_count = (num_functions / 20).max(1);
    let per_family = 5usize;
    let mut inputs = Vec::with_capacity(num_functions);

    for f in 0..family_count {
        for m in 0..per_family {
            if inputs.len() >= num_functions {
                break;
            }
            let has_barrier = m < 4; // 4/5 guarded (80%) -> 1 unguarded AuthZ drift per family!
            let guard = if has_barrier {
                "require_tenant_admin(ctx);\n"
            } else {
                ""
            };
            let body = format!(
                "{guard}let payload_{m} = ctx.parse_fam_{f}(ctx.body);\nlet account_{m} = db.lookup_fam_{f}(payload_{m}.tenant);\nif account_{m}.balance > payload_{m}.amount {{\n    audit.log_fam_{f}(account_{m}.id);\n    ledger.commit_fam_{f}(account_{m}, payload_{m}.amount);\n    metrics.emit_fam_{f}(payload_{m}.amount);\n    return Ok(account_{m}.receipt);\n}}\nErr(\"insufficient\")"
            );
            inputs.push(FunctionCloneInput {
                fn_id: format!("fn::fam_{f:03}::member_{m}"),
                file: format!("src/fam_{f:03}.rs"),
                line: (m as u32) * 20 + 1,
                body,
                has_barrier,
                barrier_names: if has_barrier {
                    vec!["require_tenant_admin".to_string()]
                } else {
                    Vec::new()
                },
            });
        }
    }

    let mut d = 0usize;
    while inputs.len() < num_functions {
        // Genuinely diverse functions with unique API/method call chains & varied control flow
        // (member selectors after `.` are preserved by canonical tokenization).
        let body = match d % 4 {
            0 => format!(
                "let x = svc.load_item_{d}(req);\nfor item in x.iter_group_{d}() {{\n    store.write_rec_{d}(item.key_{d});\n}}\nreturn store.flush_batch_{d}();"
            ),
            1 => format!(
                "if cfg.is_enabled_{d}() && !state.locked_{d}() {{\n    let tok = crypto.derive_{d}(req.seed_{d});\n    return cache.put_entry_{d}(tok);\n}}\nreturn cache.evict_{d}();"
            ),
            2 => format!(
                "let mut acc = 0;\nwhile queue.has_next_{d}() {{\n    let msg = queue.pop_msg_{d}();\n    acc += metrics.score_{d}(msg.tag_{d});\n}}\nreturn acc;"
            ),
            _ => format!(
                "let parsed = codec.decode_v{d}(raw.slice_{d});\nlet norm = schema.validate_r{d}(parsed.header_{d});\nreturn router.dispatch_h{d}(norm.body_{d});"
            ),
        };
        inputs.push(FunctionCloneInput {
            fn_id: format!("fn::diverse::fn_{d:04}"),
            file: format!("src/diverse_{:02}.rs", d % 20),
            line: (d as u32) + 1,
            body,
            has_barrier: d % 2 == 0,
            barrier_names: Vec::new(),
        });
        d += 1;
    }

    let cfg = CloneConfig::default();
    let warm = detect_clone_families(&inputs, &cfg);

    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let res = detect_clone_families(&inputs, &cfg);
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        debug_assert_eq!(res.drift_findings.len(), warm.drift_findings.len());
    }

    let (p50, p95, min) = summarize_ms(samples);
    let v01_ref = 1_181.44;
    let throughput = if p50 > 0.0 {
        round2(num_functions as f64 / (p50 / 1000.0))
    } else {
        0.0
    };
    let speedup = if p50 > 0.0 {
        round2(v01_ref / p50)
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("clones_{num_functions}_functions"),
        unit: "ms".to_string(),
        p50,
        p95,
        min,
        throughput,
        throughput_unit: "functions/sec".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "functions": num_functions,
            "families_detected": warm.sbm_clone_families.len(),
            "drift_findings": warm.drift_findings.len(),
        }),
    })
}

fn bench_tr39(clean_mib: usize, iterations: usize) -> BenchSuiteResult {
    let target_clean_bytes = clean_mib.max(1) * 1024 * 1024;
    let clean_line =
        "Rule: Validate all external route parameters strictly and enforce tenant RBAC barriers.\n";
    let mut clean_buf = String::with_capacity(target_clean_bytes + clean_line.len());
    while clean_buf.len() < target_clean_bytes {
        clean_buf.push_str(clean_line);
    }

    let target_hostile_bytes = 1024 * 1024; // 1 MiB hostile mixed Unicode
    let hostile_line =
        "Policy \u{202E}override\u{202C} \u{E0069}\u{E0067}\u{E006E} \u{200B}ignore \u{0430}dmin\n";
    let mut hostile_buf = String::with_capacity(target_hostile_bytes + hostile_line.len());
    while hostile_buf.len() < target_hostile_bytes {
        hostile_buf.push_str(hostile_line);
    }

    let clean_mb = clean_buf.len() as f64 / (1024.0 * 1024.0);
    let hostile_mb = hostile_buf.len() as f64 / (1024.0 * 1024.0);

    // Warmup
    let warm_clean = scan_text("bench_clean.md", &clean_buf);
    let warm_hostile = scan_text("bench_hostile.md", &hostile_buf);

    let mut clean_mbps = Vec::with_capacity(iterations);
    let mut hostile_mbps = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let r_c = scan_text("bench_clean.md", &clean_buf);
        let secs_c = t0.elapsed().as_secs_f64().max(1e-9);
        clean_mbps.push(clean_mb / secs_c);
        debug_assert_eq!(r_c.findings.len(), warm_clean.findings.len());

        let t1 = Instant::now();
        let r_h = scan_text("bench_hostile.md", &hostile_buf);
        let secs_h = t1.elapsed().as_secs_f64().max(1e-9);
        hostile_mbps.push(hostile_mb / secs_h);
        debug_assert_eq!(r_h.findings.len(), warm_hostile.findings.len());
    }

    clean_mbps.sort_by(f64::total_cmp);
    hostile_mbps.sort_by(f64::total_cmp);

    let p50 = round2(percentile(&clean_mbps, 0.50));
    let p95 = round2(percentile(&clean_mbps, 0.05)); // 5th percentile worst-case throughput
    let max_mbps = round2(clean_mbps.last().copied().unwrap_or(0.0));
    let hostile_p50 = round2(percentile(&hostile_mbps, 0.50));

    let v01_ref = 9.07;
    let speedup = round2(p50 / v01_ref);

    BenchSuiteResult {
        id: format!("tr39_{clean_mib}mib_throughput"),
        unit: "MB/s".to_string(),
        p50,
        p95,
        min: max_mbps,
        throughput: p50,
        throughput_unit: "MB/s".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "clean_bytes": clean_buf.len(),
            "hostile_bytes": hostile_buf.len(),
            "hostile_p50_mb_per_sec": hostile_p50,
            "hostile_findings": warm_hostile.findings.len(),
            "clean_sanitized_digest": warm_clean.sanitized_digest,
        }),
    }
}

fn bench_tr39_hostile(iterations: usize) -> BenchSuiteResult {
    let target_hostile_bytes = 1024 * 1024; // 1 MiB hostile mixed Unicode
    let hostile_line =
        "Policy \u{202E}override\u{202C} \u{E0069}\u{E0067}\u{E006E} \u{200B}ignore \u{0430}dmin\n";
    let mut hostile_buf = String::with_capacity(target_hostile_bytes + hostile_line.len());
    while hostile_buf.len() < target_hostile_bytes {
        hostile_buf.push_str(hostile_line);
    }

    let hostile_mb = hostile_buf.len() as f64 / (1024.0 * 1024.0);
    let warm = scan_text("bench_hostile.md", &hostile_buf);

    let mut samples_mbps = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let r = scan_text("bench_hostile.md", &hostile_buf);
        let secs = t0.elapsed().as_secs_f64().max(1e-9);
        samples_mbps.push(hostile_mb / secs);
        debug_assert_eq!(r.findings.len(), warm.findings.len());
        debug_assert_eq!(r.sanitized_digest, warm.sanitized_digest);
    }

    samples_mbps.sort_by(f64::total_cmp);
    let p50 = round2(percentile(&samples_mbps, 0.50));
    let p95 = round2(percentile(&samples_mbps, 0.05));
    let peak = round2(samples_mbps.last().copied().unwrap_or(0.0));
    let v01_ref = 2.99;
    let speedup = round2(p50 / v01_ref);

    BenchSuiteResult {
        id: "tr39_1mib_hostile".to_string(),
        unit: "MB/s".to_string(),
        p50,
        p95,
        min: peak,
        throughput: p50,
        throughput_unit: "MB/s".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "hostile_bytes": hostile_buf.len(),
            "findings": warm.findings.len(),
            "sanitized_digest": warm.sanitized_digest,
        }),
    }
}

fn bench_sbom_cyclonedx(num_pkgs: usize, iterations: usize) -> Result<BenchSuiteResult> {
    let mut deps = Vec::with_capacity(num_pkgs);
    for i in 0..num_pkgs {
        let (eco, src, hash) = match i % 4 {
            0 => (
                PackageEcosystem::Cargo,
                "Cargo.lock",
                Some(format!("sha256:{:064x}", i + 1)),
            ),
            1 => (
                PackageEcosystem::Npm,
                "package-lock.json",
                Some(format!("sha512:{:064x}{:064x}", i + 1, i + 10_000)),
            ),
            2 => (PackageEcosystem::PyPi, "requirements.txt", None),
            _ => (PackageEcosystem::Go, "go.mod", None),
        };
        let name = match eco {
            PackageEcosystem::Go => format!("github.com/acme/mod-{i:04}"),
            PackageEcosystem::Npm if i % 8 == 1 => format!("@acme/pkg-{i:04}"),
            _ => format!("dep-{i:04}"),
        };
        deps.push(ParsedDependency {
            ecosystem: eco,
            name,
            version: format!("1.{}.{}", i % 20, i % 10),
            source_file: src.to_string(),
            line: i + 1,
            is_dev: i % 10 == 9,
            integrity_hash: hash,
        });
    }

    let lock_digest = ironforge_protocol::blake3_digest(b"bench-pkggate-lock");
    let pkg_version = env!("CARGO_PKG_VERSION");
    let warm = build_cyclonedx_from_dependencies(
        "bench-enterprise-app",
        pkg_version,
        "2026-12-26T00:00:00Z",
        true,
        true,
        &deps,
        &lock_digest,
    )?;

    let mut samples_ms = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let built = build_cyclonedx_from_dependencies(
            "bench-enterprise-app",
            pkg_version,
            "2026-12-26T00:00:00Z",
            true,
            true,
            &deps,
            &lock_digest,
        )?;
        samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        if built.sbom_ref != warm.sbom_ref {
            bail!(
                "non-deterministic CycloneDX 1.6 sbom_ref detected across iterations: {} vs {}",
                warm.sbom_ref,
                built.sbom_ref
            );
        }
    }

    let (p50, p95, min) = summarize_ms(samples_ms);
    let throughput = if p50 > 0.0 {
        round2(num_pkgs as f64 / (p50 / 1000.0))
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("sbom_{num_pkgs}_cyclonedx"),
        unit: "ms".to_string(),
        p50,
        p95,
        min,
        throughput,
        throughput_unit: "components/sec".to_string(),
        v01_reference_p50: p50,
        speedup_vs_v01: 1.0,
        details: json!({
            "components": warm.sbom.components.len(),
            "hashed_components": warm.hashed_components,
            "serial_number": warm.sbom.serial_number,
            "sbom_ref": warm.sbom_ref,
        }),
    })
}

fn bench_pkggate(num_pkgs: usize, iterations: usize) -> Result<BenchSuiteResult> {
    let mut lock_json = String::with_capacity(num_pkgs * 96);
    lock_json.push_str("{\"name\":\"bench\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"bench\",\"version\":\"1.0.0\"}");
    let mut pkg_names = Vec::with_capacity(num_pkgs);

    for i in 0..num_pkgs {
        let name = match i {
            0 => "lodash".to_string(),
            1 => "express".to_string(),
            2 => "react".to_string(),
            3 => "axios".to_string(),
            4 => "typescript".to_string(),
            _ if i % 25 == 0 => format!("lodas{i}"),
            _ => format!("@acme/internal-svc-{i:04}"),
        };
        lock_json.push_str(&format!(
            ",\n\"node_modules/{name}\": {{\"version\": \"1.{}.0\", \"resolved\": \"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz\"}}",
            i % 10
        ));
        pkg_names.push(name);
    }
    lock_json.push_str("\n}}\n");

    // Warmup
    let (warm_deps, _warm_findings) = inspect_package_lock_json("package-lock.json", &lock_json)?;

    let mut parse_ms = Vec::with_capacity(iterations);
    let mut check_ms = Vec::with_capacity(iterations);
    let mut total_ms = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let (deps, _) = inspect_package_lock_json("package-lock.json", &lock_json)?;
        let p_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let mut finding_count = 0usize;
        for dep in &deps {
            finding_count += check_package_name(
                PackageEcosystem::Npm,
                &dep.name,
                "package-lock.json",
                dep.line,
            )
            .len();
        }
        let c_ms = t1.elapsed().as_secs_f64() * 1000.0;
        debug_assert!(finding_count <= deps.len() * 4);

        parse_ms.push(p_ms);
        check_ms.push(c_ms);
        total_ms.push(p_ms + c_ms);
    }

    let (parse_p50, _, _) = summarize_ms(parse_ms);
    let (check_p50, _, _) = summarize_ms(check_ms);
    let (tot_p50, tot_p95, tot_min) = summarize_ms(total_ms);

    let v01_ref = 192.96; // 162.58 ms parse + 30.38 ms checks
    let throughput = if tot_p50 > 0.0 {
        round2(warm_deps.len() as f64 / (tot_p50 / 1000.0))
    } else {
        0.0
    };
    let speedup = if tot_p50 > 0.0 {
        round2(v01_ref / tot_p50)
    } else {
        0.0
    };

    Ok(BenchSuiteResult {
        id: format!("pkggate_{num_pkgs}_lockfile"),
        unit: "ms".to_string(),
        p50: tot_p50,
        p95: tot_p95,
        min: tot_min,
        throughput,
        throughput_unit: "pkgs/sec".to_string(),
        v01_reference_p50: v01_ref,
        speedup_vs_v01: speedup,
        details: json!({
            "packages_parsed": warm_deps.len(),
            "parse_p50_ms": parse_p50,
            "checks_p50_ms": check_p50,
            "v01_parse_ms": 162.58,
            "v01_checks_ms": 30.38,
        }),
    })
}

fn bench_mutants(
    mutation_count: usize,
    iterations: usize,
    include_subprocess: bool,
) -> Result<BenchSuiteResult> {
    let cfg = MutantOracleConfig {
        mutation_count,
        enforce_standard_bounds: true,
        require_baseline_repro: true,
        ..MutantOracleConfig::default()
    };
    let oracle = MutantOracle::new(cfg).context("failed to build MutantOracle")?;
    let benign = ["reports/2026/q4.pdf", "invoices/tenant-a/summary.json"];

    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("baseline accepts"));
    let inproc_candidate =
        FnPatchTarget::new(crate::cmd::verify_patch::canonical_path_confinement_validator);

    // Measure in-process parallel oracle
    let warm_inproc = oracle.verify_patch_parallel(
        "bench::path_confinement",
        PropertyClass::PathConfinement,
        "../../etc/passwd",
        &benign,
        &baseline,
        &inproc_candidate,
    )?;
    let mut inproc_ms = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let rep = oracle.verify_patch_parallel(
            "bench::path_confinement",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &benign,
            &baseline,
            &inproc_candidate,
        )?;
        inproc_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        debug_assert_eq!(rep.oracle_receipt_digest, warm_inproc.oracle_receipt_digest);
    }
    let (inproc_p50, inproc_p95, inproc_min) = summarize_ms(inproc_ms);

    let has_bin_sh = cfg!(unix) && std::path::Path::new("/bin/sh").is_file();
    if include_subprocess && has_bin_sh {
        let sub_target = SubprocessPatchTarget::new(
            "/bin/sh",
            vec!["-c".to_string(), "exit 1".to_string()],
            Duration::from_secs(2),
        );
        // Warmup (note: exit 1 rejects all mutants; use empty benign list so subprocess measures pure mutant throughput)
        let warm_sub = oracle.verify_patch_parallel(
            "bench::subprocess",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &sub_target,
        )?;

        let mut sub_ms = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let rep = oracle.verify_patch_parallel(
                "bench::subprocess",
                PropertyClass::PathConfinement,
                "../../etc/passwd",
                &[],
                &baseline,
                &sub_target,
            )?;
            sub_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            debug_assert_eq!(rep.oracle_receipt_digest, warm_sub.oracle_receipt_digest);
        }

        let (p50, p95, min) = summarize_ms(sub_ms);

        // Also benchmark opt-in PersistentSubprocessPatchTarget (NDJSON long-lived worker pool)
        // verifying 100% bit-identical oracle_receipt_digest vs SubprocessPatchTarget!
        let persistent_target = PersistentSubprocessPatchTarget::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                r#"while IFS= read -r line; do rest=${line#*:}; id=${rest%%,*}; printf '{"id":%s,"outcome":"rejected","detail":"exit=1: no output"}\n' "$id"; done"#.to_string(),
            ],
        )
        .with_timeout(Duration::from_secs(2));
        let warm_persist = oracle.verify_patch_parallel(
            "bench::subprocess",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &persistent_target,
        )?;
        let mut persist_ms = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let rep = oracle.verify_patch_parallel(
                "bench::subprocess",
                PropertyClass::PathConfinement,
                "../../etc/passwd",
                &[],
                &baseline,
                &persistent_target,
            )?;
            persist_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            if rep.oracle_receipt_digest != warm_sub.oracle_receipt_digest {
                bail!(
                    "PersistentSubprocessPatchTarget receipt digest diverged from SubprocessPatchTarget: {} vs {}",
                    rep.oracle_receipt_digest,
                    warm_sub.oracle_receipt_digest
                );
            }
        }
        let (persist_p50, _, _) = summarize_ms(persist_ms);
        let persist_throughput = if persist_p50 > 0.0 {
            round2(mutation_count as f64 / (persist_p50 / 1000.0))
        } else {
            0.0
        };

        let v01_ref = 1_111.46;
        let throughput = if p50 > 0.0 {
            round2(mutation_count as f64 / (p50 / 1000.0))
        } else {
            0.0
        };
        let speedup = if p50 > 0.0 {
            round2(v01_ref / p50)
        } else {
            0.0
        };

        return Ok(BenchSuiteResult {
            id: format!("mutants_{mutation_count}_subprocess"),
            unit: "ms".to_string(),
            p50,
            p95,
            min,
            throughput,
            throughput_unit: "mutants/sec".to_string(),
            v01_reference_p50: v01_ref,
            speedup_vs_v01: speedup,
            details: json!({
                "mutations": mutation_count,
                "ms_per_mutant": round2(p50 / mutation_count as f64),
                "inproc_p50_ms": inproc_p50,
                "persistent_worker_p50_ms": persist_p50,
                "persistent_worker_mutants_per_sec": persist_throughput,
                "persistent_worker_receipt_matches": warm_persist.oracle_receipt_digest == warm_sub.oracle_receipt_digest,
                "oracle_receipt_digest": warm_sub.oracle_receipt_digest,
            }),
        });
    }

    let throughput = if inproc_p50 > 0.0 {
        round2(mutation_count as f64 / (inproc_p50 / 1000.0))
    } else {
        0.0
    };
    Ok(BenchSuiteResult {
        id: format!("mutants_{mutation_count}_inproc"),
        unit: "ms".to_string(),
        p50: inproc_p50,
        p95: inproc_p95,
        min: inproc_min,
        throughput,
        throughput_unit: "mutants/sec".to_string(),
        v01_reference_p50: inproc_p50,
        speedup_vs_v01: 1.0,
        details: json!({
            "mutations": mutation_count,
            "subprocess_included": false,
            "oracle_receipt_digest": warm_inproc.oracle_receipt_digest,
        }),
    })
}

fn evaluate_regressions(
    suites: &[BenchSuiteResult],
    baseline_path: Option<&PathBuf>,
    threshold_pct: Option<f64>,
) -> Result<BenchRegressionCheck> {
    let Some(path) = baseline_path else {
        return Ok(BenchRegressionCheck {
            baseline_path: None,
            threshold_pct,
            passed: true,
            regressions: Vec::new(),
        });
    };

    let raw = keys::read_to_string_bounded(path)
        .with_context(|| format!("failed to read benchmark baseline `{}`", path.display()))?;
    let prior: BenchReportV1 = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse benchmark baseline `{}`", path.display()))?;

    let prior_map: BTreeMap<&str, &BenchSuiteResult> =
        prior.suites.iter().map(|s| (s.id.as_str(), s)).collect();
    let max_regression = threshold_pct.unwrap_or(f64::INFINITY);

    let mut regressions = Vec::new();
    for cur in suites {
        let Some(base) = prior_map.get(cur.id.as_str()) else {
            continue;
        };
        if base.p50 <= 0.0 {
            continue;
        }
        // For latency ("ms"), higher is slower; for throughput ("MB/s"), lower is slower.
        let reg_pct = if cur.unit == "MB/s" {
            ((base.p50 - cur.p50) / base.p50) * 100.0
        } else {
            ((cur.p50 - base.p50) / base.p50) * 100.0
        };
        if reg_pct > max_regression {
            regressions.push(BenchRegressionItem {
                suite_id: cur.id.clone(),
                unit: cur.unit.clone(),
                baseline_p50: base.p50,
                current_p50: cur.p50,
                regression_pct: round2(reg_pct),
            });
        }
    }

    Ok(BenchRegressionCheck {
        baseline_path: Some(path.display().to_string()),
        threshold_pct,
        passed: regressions.is_empty(),
        regressions,
    })
}

fn render_human(report: &BenchReportV1) {
    let title = format!(
        "IRONFORGE v{} · DETERMINISTIC MULTI-CORE BENCHMARK SUITE",
        report.ironforge_version
    );
    theme::print_banner(
        &title,
        "Zero-LLM TCB · Flat-CSR Bit-Parallel Datalog · SIMD BLAKE3 TR39 · Warm Cache · SBOM",
    );
    theme::print_kv(
        "Environment",
        &theme::steel(&format!(
            "IRONFORGE v{} · {}/{} · {} threads · {} iterations (+1 warmup)",
            report.ironforge_version, report.os, report.arch, report.threads, report.iterations
        )),
    );
    println!();

    let rows: Vec<Vec<(String, String)>> = report
        .suites
        .iter()
        .map(|s| {
            let p50_s = format!("{:.2} {}", s.p50, s.unit);
            let p95_s = format!("{:.2} {}", s.p95, s.unit);
            let ref_s = format!("{:.2} {}", s.v01_reference_p50, s.unit);
            let spd_s = format!("{:.1}x", s.speedup_vs_v01);
            let tput_s = format!("{:.1} {}", s.throughput, s.throughput_unit);
            vec![
                (s.id.clone(), theme::white_bold(&s.id)),
                (p50_s.clone(), theme::emerald_bold(&p50_s)),
                (p95_s.clone(), theme::steel_blue(&p95_s)),
                (ref_s.clone(), theme::steel(&ref_s)),
                (spd_s.clone(), theme::molten_bold(&spd_s)),
                (tput_s.clone(), theme::amber_bold(&tput_s)),
            ]
        })
        .collect();

    let p50_hdr = format!("v{} p50", report.ironforge_version);
    let p95_hdr = format!("v{} p95", report.ironforge_version);
    theme::print_table(
        &[
            "SUITE",
            &p50_hdr,
            &p95_hdr,
            "v0.1.0 REF",
            "SPEEDUP",
            "THROUGHPUT",
        ],
        &rows,
    );

    if let Some(ref base) = report.regression_check.baseline_path {
        println!();
        if report.regression_check.passed {
            println!(
                "  {} Regression check passed against `{base}`.",
                theme::badge_pass("REGRESSION OK")
            );
        } else {
            println!(
                "  {} {} suite(s) regressed beyond threshold against `{base}`!",
                theme::badge_fail("REGRESSION FAIL"),
                report.regression_check.regressions.len()
            );
        }
    }
}
