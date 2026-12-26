# Changelog

All notable changes to **IRONFORGE** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Performance (10×–342× Hot-Path Speedups, Zero Wire Changes)
- **Interned `u32` CSR Stratified Datalog Engine (`ironforge-ledger/src/datalog.rs`):**
  - Replaced `BTreeSet<(String, ...)>` fixpoint loops with lexicographically sorted `SymbolTable` (`u32` IDs), flat `Vec<Vec<u32>>` CSR adjacency/barrier tables, dense bitset + deterministic safe-Rust `FxBuildHasher` fast paths, and double-buffered frontier swaps.
  - **10,000-fact Datalog fixpoint (`58` iters, `40,000` reachable tuples):** `8,669.15 ms` → **`25.35 ms` p50 (`342.0×` speedup, `394,477 facts/sec`)** with 100% bit-identical `SBM/v1` and Soufflé `.dl`/`.facts` output.
- **1×-BLAKE3 MinHash + Adaptive LSH Banding + Branchless Integer Shingles (`ironforge-ledger/src/clones.rs`):**
  - Replaced 64× `blake3::keyed_hash` per shingle with a single 16-byte BLAKE3 hash + SplitMix64 affine permutations, `rayon::par_iter()` parallel fingerprinting, sorted `Vec<u64>` two-pointer Jaccard intersection, exact size-ratio prefiltering, and deterministic adaptive LSH banding with exact Jaccard verification (`0.00%` false positives).
  - **1,000-function clone family detection (`50×5` families + `750` diverse):** `1,181.44 ms` → **`10.54 ms` p50 (`112.1×` speedup, `94,877 fns/sec`)** with bit-identical `SbmCloneFamily.family_hash`.
- **Modularized Multi-Core Polyglot Extractor + Aho-Corasick Sinks (`ironforge-ledger/src/extractor/`):**
  - Split monolithic `extractor.rs` into 7 focused submodules (`mod.rs`, `sanitizer.rs`, `sinks.rs`, `python.rs`, `ts_js.rs`, `rust_go.rs`, `iac_openapi.rs`), parallelized extraction with `rayon::par_iter()` preserving deterministic sorted order across thread counts, replaced 64 per-line `.contains()` scans with single-pass `OnceLock<AhoCorasick>`, added `memchr(b'(')` + ASCII backward callee fast-path, `Cow`-backed single-pass line sanitization, and incremental `reevaluate_with_compromised_barriers`.
  - **500-file polyglot repository scan:** extract `67.29 ms` → **`7.71 ms` (`8.7×`)**; full Gate 2 scan `312.53 ms` → **`22.28 ms` (`14.0×`, `22,442 files/sec`)**.
- **TR39 SIMD ASCII Fast-Path, O(L) `PkgGate` Line Index & Single-Walk `doctor` (`ironforge-cleanroom`):**
  - Added whole-buffer & per-line pure-ASCII fast paths with `memchr::memmem` prefiltering and reusable non-ASCII scratch buffers in `tr39.rs`: **`9.07 MB/s` → `1,197.58 MB/s` p50 (`1,377 MB/s` peak, `132.0×` speedup)** on clean ASCII and `2.99 MB/s` → **`28.08 MB/s` (`9.4×`)** on hostile Unicode.
  - Replaced quadratic `find_json_key_line` / `find_toml_line` scans with single-pass O(L) `memchr` line indices, length-bucketed `OnceLock<PopularCorpusIndex>`, and stack-buffered `[usize; 65]` ASCII `damerau_levenshtein`: **1,000-package lockfile audit `192.96 ms` → `1.85 ms` (`104.3×` speedup, `540,541 pkgs/sec`)**.
  - Unified 5 separate `WalkDir` passes into a single parallel `CleanroomRepoIndex` (`src/repo_index.rs`) + `AhoCorasick` CI quarantine markers: **500-file `run_doctor` `6.12 ms` → `1.35 ms` (`4.5×`)**.
- **Bounded Parallel Subprocess Mutant-PoC Oracle + Adaptive Poll Backoff (`ironforge-prooflock`):**
  - Replaced fixed `5 ms` `try_wait` sleeps with progressive adaptive polling (`50 µs` → `200 µs` → `1 ms` → `5 ms`), inline `<= 4 KiB` stdin writes, and bounded `rayon` parallel execution (`verify_patch_parallel`, `verify_spec_non_vacuous_parallel`, `SyncPatchTarget`) with bit-identical `oracle_receipt_digest`.
  - **200-variant subprocess Mutant-PoC (`/bin/sh -c 'exit 1'`):** `1,111.46 ms` → **`43.06 ms` p50 (`25.8×` speedup, `0.22 ms/mutant`, `4,645 mutants/sec`)**; 200-variant in-process oracle **`0.53 ms`**.
- **RFC 8785 JCS ASCII Fast-Path & Exact Float Roundtrip (`intentseal-verify`):**
  - Added ASCII byte-order fast-path to UTF-16 §3.2.3 object key sorting and enabled `#![no_std]` `serde_json/float_roundtrip` after `proptest` uncovered a 1-ULP decimal float parse drift in default `serde_json`.

### Added
- **Native OASIS SARIF 2.1.0 Export (`ironforge-protocol/src/sarif.rs`, `--format sarif`, `--sarif <PATH>`):**
  - Schema-valid SARIF 2.1.0 JSON ready for GitHub Code Scanning across `doctor`, `scan`, `verify`, and `verify-patch` with full 47-rule catalog, `security-severity` / `precision` metadata, `%SRCROOT%` POSIX URI normalization, and stable 32-hex BLAKE3 `primaryLocationLineHash` partial fingerprints.
- **Live Git-History Multi-Commit Window Scanner (`ironforge-ledger/src/git_window.rs`, `ironforge scan --git-window <base>..HEAD`):**
  - Zero-tempfile, argv-only Git reconstruction (`rev-parse --verify --end-of-options`, `ls-tree -r -l -z`, single-pipe `cat-file --batch`) with flag-injection defense, shallow-clone diagnostics, automatic differential barrier probing, `--git-anchor-days <DAYS>`, `--git-window-worktree`, `--git-blame-commits` split-backdoor commit attribution, and `IntentSeal/v1` FROST waiver advancement.
- **Declarative `ironforge.toml` Configuration (`ironforge-protocol/src/config.rs`, `--config <PATH>`):**
  - Strict `schema_version = 1` + `#[serde(deny_unknown_fields)]` repository config auto-discovered at `<repo_root>/ironforge.toml` (refusing symlinks & enforcing immutable TCB guardrails such as `default_mutations ∈ 60..=200` and non-configurable `NO_AI_AUTHORED_SPECS`), pinned automatically inside `context.lock` build-control globs.
- **Built-in Deterministic Benchmark Suite (`ironforge bench [--suite ...] [--threads N] [--baseline FILE --fail-on-regression PCT] [--json]`):**
  - Emits `ironforge.bench.report/v1` JSON benchmarking all 6 hot paths with deterministic corpus digests and CI regression gating.
- **Property-Based Fuzzing & Integration Suite (`200 → 280` Tests, `+80` New):**
  - Added `28` `proptest` property-based fuzzers (`dev-dependencies` only) across `intentseal-verify`, `ironforge-cleanroom`, `ironforge-ledger`, and `ironforge-prooflock` plus `52` new unit/integration tests covering SARIF 2.1.0, live Git 5-PR split backdoors & barrier weakening, dense-vs-sparse (`>16,384`-symbol) Datalog parity, `ironforge.toml`, multi-thread determinism, and `ironforge bench`.
- **CI Hygiene:** Added SARIF 2.1.0 self-dogfooding & `ironforge bench --json` smoke checks in `.github/workflows/ci.yml`; verified 100% `deny.toml`-allowed licenses (zero `chrono`, zero `serde_yaml`).

## [0.1.0] - 2026-12-25

### Added
- **Protocol #1 (`crates/intentseal-verify`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`):**
  - Strict RFC 8785 JCS canonicalization (rejecting non-finite `f32`/`f64`, normalizing `-0.0 -> 0`, UTF-16 §3.2.3 key ordering, `MAX_JCS_DEPTH=128`), `IntentSeal/v1` verification across `ED25519_SINGLE`, `ED25519_THRESHOLD_MULTISIG` (with duplicate-pubkey rejection), and real RFC 9591 2-of-3 `FROST_ED25519_SHA512`, plus malleable `(R, S+L)` / small-order key rejection and `u64::MAX` overflow-safe expiry/clock-skew checks (`19/19` `--no-default-features`, `22/22` full).
- **Canonical Wire Contracts & EU CRA 2027 (`crates/ironforge-protocol`):**
  - `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 PAE signing/verification with multi-sig key-rotation fallback & dedup, `mcp_root`, `agent_checksum`), `ContextLockV1` (path-containment & duplicate-key guards), `SbmManifestV1`, `ObservedEdgeV1` (OCSF NDJSON/array), `ProofLockV1` (`NO_AI_AUTHORED_SPECS`), deterministic CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM, and 6-check EU CRA Annex I compliance evaluator.
- **Gate 1 — Hermetic Context & Two-Plane CI Cleanroom (`crates/ironforge-cleanroom`):**
  - TR39 Unicode Tag/Bidi/zero-width/fullwidth/homoglyph/Markdown-image sanitizer, BLAKE3 Merkle `context.lock` pinner with symlink/containment defense, MCP `tools/list` rug-pull detector (`.mcp.json` & `.vscode/mcp.json`), hardened build-control diff lock with `IntentSeal/v1` out-of-band Tier-0 verification, *Clinejection* Two-Plane CI quarantine auditor (YAML anchors/merges/block scalars/`workflow_run`), and per-version 14-day `PkgGate` slopsquatting/typosquatting/maintainer-drift/`postinstall` inspector.
- **Gate 2 — Cumulative $N$-PR Security-Boundary Ledger (`crates/ironforge-ledger`):**
  - Comment/string-safe polyglot `SBM/v1` extractor (Python, TypeScript/JS, Rust, Go, OpenAPI, Terraform, Kubernetes YAML), pure-Rust stratified semi-naive fixed-point Datalog engine + injective Soufflé `.dl`/`.facts` exporter, cumulative $N$-PR delta vs $C_{\text{anchor}}$ defeating 5-PR split backdoors & ARN/waiver bait-and-switch, `BULKHEAD` `ObservedEdgeV1` runtime stitching, normalized $k$-shingle MinHash + Jaccard clone-family AuthZ-drift detection, and 6-principal differential behavioral boundary probes.
- **Gate 3 — Externally-Anchored Adversarial Proof-Gate (`crates/ironforge-prooflock`):**
  - Spec Authority Gate enforcing `NO_AI_AUTHORED_SPECS` across all 4 authorized roots (`IntentSeal/v1`, signed CTI packs, verified `BULKHEAD` reproducers, deterministic reference oracles), comment/multi-line-safe spec-diff tamper guard, condition-only magic-literal & overfitted patch diff auditor, Tier-1 `60–200` variant `ChaCha20Rng` property-mutation differential oracle across 9 property classes, `8/8` Spec-Mutant Vacuity Killer, and Ed25519-signed `proof.lock` + offline Tier-2/3 formal certificate verifier.
- **Enterprise CLI & Realistic Fixtures (`crates/ironforge-cli`, `examples/`):**
  - Single static `ironforge` binary with Molten-Steel `owo-colors` UX and global `--json` across all 9 subcommands (`doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `verify`, `demo`), `0600` secret keyset protection, plus `examples/vulnerable_repo/` and `examples/clean_repo/`.
- **Governance, Agent Indexing, CI/CD & Containers:**
  - `ARCHITECTURE.md`, `THREAT_MODEL.md`, `llms.txt` (`llmstxt.org`), `docs/EU_CRA_COMPLIANCE.md`, `docs/GETTING_STARTED.md`, `docs/assets/logo.svg`, `.github/workflows/{ci,release,security-audit}.yml`, `deny.toml`, `Makefile`, multi-stage `Dockerfile`, and Plane-A/Plane-B `docker-compose.yml`.
  - **200 / 200** workspace tests passing (`19/19` `#![no_std]`), zero `unsafe`, zero non-test panics, zero `fmt`/`clippy`/`rustdoc` warnings.

[Unreleased]: https://github.com/xonoxitron/ironforge/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/xonoxitron/ironforge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xonoxitron/ironforge/releases/tag/v0.1.0
