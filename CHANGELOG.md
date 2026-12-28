# Changelog

All notable changes to **IRONFORGE** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-28

### Security & Audit Hardening (Zero Silent Skips, Zero Cheats)
- **Fail-Closed `PkgGate` Missing Metadata Diagnostics (`ironforge-cleanroom/src/pkggate.rs`, `ironforge-protocol/src/sarif.rs`):**
  - Eliminated silent `PkgGate` passes when `.ironforge/pkggate-metadata.json` is absent or incomplete: added `PkgGateFindingKind::MetadataMissing` (`PKGGATE_METADATA_MISSING`, `Severity::Medium`), `PkgGateReport::metadata_present`, and `PkgGateReport::unverified_dependencies_count`.
  - Emits explicit warning diagnostics (`DoctorGrade::Warn`) by default and **fails closed** (`DoctorGrade::Fail`, exit code `1`) under `--strict` / `cleanroom.strict = true` CI policy; populated `examples/clean_repo/.ironforge/pkggate-metadata.json` with verified metadata for `express@4.21.2` and `zod@3.24.1`.
- **Zero-Silent-Skip Non-UTF-8 & Byte-Level Trojan-Source Detection (`ironforge-ledger/src/extractor/mod.rs`, `ironforge-ledger/src/cache.rs`):**
  - Replaced silent `.ok()?` drops on unreadable or non-UTF-8 source files with deterministic `SkippedFileRecord` / `SkippedFileKind` tracking (`ExtractedGraph::skipped_files`) and raw-byte UTF-8 Trojan Source Bidi (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`) + Unicode Tag (`U+E0000..=U+E007F`) scanning (`contains_hostile_unicode_bytes`).
  - Surfaced `LEDGER_UNREADABLE_OR_NON_UTF8_SOURCE` across CLI JSON, SARIF 2.1.0, and HTML reports (failing closed on `NonUtf8Source` / hostile Bidi/Tag bytes in `scan`, `verify`, and `report`), with full warm/cold parity in BLAKE3 binary cache schema v4 (`EXTRACTOR_CACHE_SCHEMA_VER = 4`).
- **Fail-Closed `verify-patch` Diff Requirement (`ironforge-cli/src/cmd/verify_patch.rs`):**
  - Stopped `ironforge verify-patch` from silently verifying a built-in synthetic fixture when `--diff` is omitted: missing `--diff` now fails cleanly with clear usage unless explicit `--demo` (`--demo-fixture`) is passed.
- **Dynamic Version-Accurate `--builder-id` (`ironforge-cli/src/cmd/{bundle,cra_report,demo}.rs`):**
  - Replaced stale `@v0.1.0` default Plane-B builder URIs with `concat!("https://github.com/xonoxitron/ironforge/plane-b-runner@v", env!("CARGO_PKG_VERSION"))` (`@v0.5.0`).
- **Frozen `SHEARWALL v0.2.0` `ironforge.toml` Wire Alignment (`ironforge-protocol/src/config.rs`):**
  - Preserved strict `#[serde(deny_unknown_fields)]` across `IronforgeConfig` and every nested table while adding optional `[shearwall]` (`kb_corpus_blake3`, `snapshot_blake3`, `tier`, `profile`, `min_posture_score_bps`, `block_critical_sarif`, `block_cisa_kev`, `rust_forbid_unsafe`, `c_cxx_flags`, `linker_flags`) with deterministic range and BLAKE3 digest validation.

### Added
- **Bi-Directional OASIS SARIF 2.1.0 Ingestion (`ironforge-protocol/src/sarif_ingest.rs`, `ironforge import-sarif`, `--import-sarif`):**
  - Ingests real OASIS SARIF 2.1.0 logs from `SHEARWALL`, `METAMORPH`, `BORESIGHT`, Semgrep, and CodeQL directly into `IRONFORGE`'s Datalog SBM and build-gate verification pipeline (`verify`, `scan`, `bundle create`, `cra-report`, `report`, and top-level `ironforge import-sarif`).
  - Preserves `CRITICAL` `security-severity` / CVSS v4.0 scores, extracted CVEs, CISA KEV flags, EPSS, `partialFingerprints` (`primaryLocationLineHash`, `shearwallControlFingerprint/v1`), and `SHEARWALL` invocation posture metadata (`kbCorpusBlake3`, `snapshotBlake3`, `postureGrade`, `overallScoreBps`), projecting blocking findings into schema-valid external `SBM/v1` flows (`--out-sbm`).
- **Native Zero-Dep Stdio JSON-RPC 2.0 MCP Server (`ironforge mcp`, `ironforge-cli/src/cmd/mcp.rs`):**
  - Pure-Rust `#![forbid(unsafe_code)]` stdio MCP server (`2025-11-25` & `2025-06-18` negotiation, `4 MiB` bounded line framing, strict `--root` workspace path confinement) exposing 8 tools (`scan_context`, `verify_prooflock`, `check_pkggate`, `import_sarif`, `verify_trust_bundle`, `init_policy`, `verify_repo`, `generate_sbom`) and 3 read-only resources (`ironforge://policy/schema`, `ironforge://rules/catalog`, `ironforge://presets/list`).
- **Zero-Friction Onboarding & Dark/Light HTML+SVG Dossier (`ironforge init`, `ironforge report --html`, `--html-out`):**
  - Added `ironforge init --preset auto|rust|node|python|c|mcu` generating validated `ironforge.toml` + 100% 40-char Node-24 SHA-pinned `.github/workflows/ironforge-gate.yml` (with optional `--with-context-lock`).
  - Added `ironforge report --html <PATH>` (and `--html-out <PATH>` on `verify` / `cra-report`) rendering a self-contained, zero-JS, zero-CDN, XSS-escaped Dark/Light HTML5 + inline SVG Build-Trust & Security-Boundary Flow Graph report.
- **Supply-Chain CI/CD Hygiene & Expanded Verification (`371 -> 381` Tests, `+10` New):**
  - Pinned 100% of GitHub Actions in `.github/workflows/{ci,security-audit,release}.yml` to 40-char Node-24 commit SHAs with `persist-credentials: false`, eliminated all `U+2014` em-dashes repository-wide, and verified `381/381` workspace tests (`31/31` `#![no_std]` on `intentseal-verify`) with zero warnings and zero new external crates.

## [0.4.0] - 2026-12-27

### Added (100% Additive-Optional Unified 7-Tool Cybersecurity Suite Harmonization)
- **`CAISSON` Dual-Lineage Formal Certificate Support (`ironforge-prooflock/src/proof_lock.rs`):**
  - Added `"caisson-dual-lineage-v1"` to `ALLOWED_FORMAL_CERT_FORMATS` so Gate 3 offline `FormalCertificateV1` and `ProofLockV1` verifiers natively accept `CAISSON` FTLC+Clang-WASI 0-bit parity + `--facts` + `wasmparser` certificates while preserving strict format allowlisting and `NO_AI_AUTHORED_SPECS` enforcement.
- **`CAISSON` C7 Zero-Import WASI Declassifier Pinning in `BuildTrustBundle/v1` (`ironforge-protocol/src/bundle.rs`, `ironforge-cli/src/cmd/bundle.rs`):**
  - Added `CAISSON_DECLASSIFIER_URI_PREFIX` (`"caisson://declassifier/"`), `CaplockHandoff::insert_caisson_declassifier_pin`, and `CaplockHandoff::caisson_declassifier_pins` committing C7 WASI `.wasm` BLAKE3 digests seamlessly into `pinned_mcp_manifests`, `mcp_root`, and `agent_checksum` with **zero wire-schema changes** (`GOLDEN_BUNDLE_JCS` remains 100% byte-for-byte identical when omitted).
  - Added repeatable `--caisson-declassifier <ID=blake3:64-hex>` and symlink-refusing `--caisson-manifest <PATH>` (`CaissonDeclassifierManifest/v1`) flags to `ironforge bundle create`, failing closed on malformed IDs, invalid digests, symlinks, or conflicting digests.
- **External `CAISSON` `SBM/v1` Manifest Merge & Datalog Ingestion (`ironforge-protocol/src/sbm.rs`, `ironforge-ledger`, `ironforge-cli`):**
  - Exported `SBM_BARRIER_CAISSON_LANGSEC_GUARD` (`"CAISSON_LANGSEC_GUARD"`) and `SBM_BARRIER_CAISSON_C7_DECLASSIFIER` (`"CAISSON_C7_DECLASSIFIER"`), plus `SbmManifestV1::validate` and deterministic, idempotent, fail-closed `SbmManifestV1::merge_external_sbm` (atomically validating schemas/IDs/observed edges, canonically deduplicating & sorting all relations, and pruning shadowed guarded flows under stratified negation).
  - Added `DatalogEngine::ingest_external_sbm`, `LedgerScanOptions::extra_sbms` (hashed into `cache.rs` `CanonicalScanOpts` for strict warm-cache isolation and excluded from historical `C_anchor` reconstruction in `git_window.rs`), and repeatable symlink-refusing, regular-file, Unix `(dev, ino)` TOCTOU-checked `--extra-sbm <PATH>` on `ironforge scan` and `ironforge verify`.
- **`BORESIGHT` `SignedCtiPack` Compatibility Suite (`ironforge-prooflock/tests/prooflock_verification.rs`):**
  - Verified full end-to-end round-trip ingestion of offline `BORESIGHT` `xonoxitron.ironforge.cti-pack.v1` property packs (both `SIGNED_CTI_PROPERTY_PACK` and `CISA_KEV` corpora) signed offline by human operators into Gate 3 `verify_spec_authority` and signed `ProofLockV1`, while unconditionally rejecting unsigned, tampered, untrusted, or AI-marked packs.
- **Unified 7-Tool Suite Alignment (`README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `llms.txt`):**
  - Aligned architecture diagrams (zero HTML tags), 7-tool suite comparison tables, and `llms.txt` Ecosystem metadata across `ASMIE` (`v0.4.1`), `BORESIGHT` (`v0.6.0`), `METAMORPH` (`v3.2.0`), `IRONFORGE` (`v0.4.0`), `CAISSON` (`v0.1.0`), `CAPLOCK` (`v0.4.0`), and `BULKHEAD` (`v0.4.0`).
- **Expanded Verification Suite (`363 → 371` Tests, `+8` New):**
  - `371/371` workspace tests passing (`31/31` `#![no_std]` on `intentseal-verify`), `0` warnings across `fmt`, `clippy --all-targets` / `--all-features`, and `rustdoc`, `0` `unsafe`, `0` new external crates in `Cargo.lock`.

### Fixed
- Replaced hardcoded `"0.3.0"` product versions in `crates/ironforge-cli/src/cmd/bench.rs` (`bench_sbom_cyclonedx`) with `env!("CARGO_PKG_VERSION")`.

## [0.3.0] - 2026-12-26

### Performance (Multi-Core SIMD BLAKE3, Bit-Parallel Flat-CSR Datalog, Zero-Copy Lockfiles & Warm Cache)
- **Native SIMD + Multi-Core `blake3` Across Workspace (`Cargo.toml`, `ironforge-protocol/src/digest.rs`):**
  - Removed `"pure"` from workspace `blake3 1.8` (enabling AVX2/SSE4.1/NEON native SIMD while preserving `#![no_std]` + `alloc` on `intentseal-verify`) and enabled `blake3/rayon` (`update_rayon` for buffers `>= 128 KiB`) on `std` crates with **zero new external crates** in `Cargo.lock`.
  - Added bulk-slice ASCII string escaping in `#![no_std]` RFC 8785 JCS (`intentseal-verify/src/jcs.rs`).
- **Flat-CSR + Active-Subgraph Node-Major Bit-Parallel `u64` + Factored Sink-Pull Datalog (`ironforge-ledger/src/datalog.rs`):**
  - Replaced 6 `Vec<Vec<u32>>` tables with two-pass counting-sort `FlatCsr`, single-pass lexicographic `SymbolTable`, Phase 0 active-subgraph BFS pruning, Phase 1 transposed node-major bit-parallel `u64` propagation, Phase 2 mathematically exact Sink-Node Backward Bit-Parallel Pull (`|S_nodes| <= 2048`) with striped forward fallback, Phase 3 zero-`HashSet`/zero-sort canonical bitset projection with bitwise AND-NOT negation + Rayon parallel materialization, and bulk-slice ASCII TSV export.
  - **10,000-fact Datalog fixed-point (`40k` reach, `41k` guarded):** `8,669.15 ms` (`v0.1.0`) → `25.35 ms` (`v0.2.0`) → **`6.64 ms` p50 (`6.06 ms` min, `1,506,024 facts/sec`, `3.82×` vs `v0.2.0` / `1,305.6×` vs `v0.1.0`)** with 100% bit-identical `DatalogResult`.
- **Fused SWAR Clean TR39 + 1.6 KiB L1 O(1) Confusable Tables & Per-Line Parallel Sort (`ironforge-cleanroom/src/tr39.rs`):**
  - Overlapped single-pass 8-byte SWAR `(ASCII, \r, :)` scan with parallel SIMD BLAKE3 via `rayon::join` (`>= 128 KiB`), replaced per-char `nfkc()` confusable lookups with compile-time 1,648B L1 page tables (`pub const fn confusable_ascii_skeleton`, exhaustively verified across all `1,112,064` valid Rust `char` scalars), added SWAR ASCII-run skipping, zero-`core::fmt` hex/detail builders, and per-line local sort eliminating the 141k single-threaded global sort.
  - **TR39 4 MiB Clean ASCII:** `9.07 MB/s` (`v0.1.0`) → `1,197.58 MB/s` (`v0.2.0`) → **`2,649.52 MB/s` p50 (`2,977.20 MB/s` peak, `2.21×` vs `v0.2.0` / `292.1×` vs `v0.1.0`)**.
  - **TR39 1 MiB Hostile Unicode (`141,155` findings):** `2.99 MB/s` (`v0.1.0`) → `28.08 MB/s` (`v0.2.0`) → **`58.59 MB/s` p50 (`59.34 MB/s` peak, `2.09×` vs `v0.2.0` / `19.6×` vs `v0.1.0`)**.
- **Two-Level Content-Addressed BLAKE3 Incremental Cache & Cold-Path Extractor/Clone Speedups (`ironforge-ledger`):**
  - Added `crates/ironforge-ledger/src/cache.rs` (`extract_repository_cached`, `scan_repository_cached`, `CacheStats`, `ExtractOptions::cache_dir`, `--cache-dir` / `--no-cache`): parallel BLAKE3 tree hashing, constant-time (`subtle::ConstantTimeEq`) trailing-digest binary codec (`IFEC0001`), symlink/FIFO/traversal refusal, atomic `0600` temp-file swaps, and fail-safe corruption fallback.
  - Added borrowed-slice `tokenize_borrowed` + per-thread scratch shingle hashing in `clones.rs`, borrowed `FxHashMap` finalize, direct `SinkPatternSpec` resources, SIMD `memchr3` line sanitization, and zero-copy byte-slice block extraction.
  - **500-file polyglot scan:** cold extract `7.71 ms` → **`5.41 ms`**; cold full scan `22.28 ms` → **`12.69 ms` p50 (`11.54 ms` min, `39,401 files/sec`, `1.76×` vs `v0.2.0` / `24.6×` vs `v0.1.0`)**; **warm BLAKE3 snapshot rescan: `3.60 ms` p50 (`3.50 ms` min, `138,889 files/sec`, `6.19×` vs `v0.2.0` cold / `86.8×` vs `v0.1.0`)**.
  - **1,000-function clones:** `10.54 ms` (`v0.2.0`) → **`8.06 ms` p50 (`7.60 ms` min, `124,069 fns/sec`, `1.31×` vs `v0.2.0` / `146.6×` vs `v0.1.0`)**.
- **Zero-Copy Typed Lockfile Parsers (`ironforge-cleanroom/src/pkggate.rs`):**
  - Replaced untyped `serde_json::Value` and `toml::Value` DOM trees in `inspect_package_lock_json` and `inspect_cargo_lock` with zero-copy borrowed `Cow<'a, str>` serde visitors, safe-Rust `FxBuildHasher` line indices, and parallel name checks (`>= 256` deps).
  - **1,000-package npm lockfile audit:** `192.96 ms` (`v0.1.0`) → `1.85 ms` (`v0.2.0`) → **`0.75 ms` p50 (`0.59 ms` parse + `0.17 ms` check, `1,333,333 pkgs/sec`, `2.47×` vs `v0.2.0` / `257.3×` vs `v0.1.0`)**.
- **Reusable Pipe-Drainer Pool & `PersistentSubprocessPatchTarget` (`ironforge-prooflock/src/mutant_oracle/mod.rs`):**
  - Eliminated 400 per-mutant `pthread_create`+`join` calls via thread-local reusable pipe drainers (with grandchild-fd-leak detach safety) and yield-first adaptive backoff: **200-variant subprocess Mutant-PoC `43.06 ms` → `27.62 ms` p50 (`0.14 ms/mutant`, `7,241 mut/s`, `1.56×` vs `v0.2.0` / `40.2×` vs `v0.1.0`)**.
  - Added opt-in `PersistentSubprocessPatchTarget` (NDJSON long-lived worker pool `1..=8`, strict ID correlation, bounded output, crash/timeout auto-respawn): **200 external-process mutants in `4.15 ms` p50 (`48,193 mut/s`, `10.38×` vs `v0.2.0` / `267.8×` vs `v0.1.0`)** with bit-identical `oracle_receipt_digest`.

### Added
- **Deterministic CycloneDX 1.6 SBOM (`ironforge sbom`, `--sbom-out`, `go.mod` & Lockfile Hashes):**
  - Extended `CycloneDx16Sbom` (`$schema`, `bom-ref`, `scope`, `dependencies[]`, deterministic RFC 4122 UUIDv5 `build_deterministic()`, strict `validate()`, `sbom_digest()`, `is_valid_purl`) and added additive optional `EuCra2027Dossier::sbom_digest` (100% backward-compatible with `v0.1.0`/`v0.2.0` `GOLDEN_BUNDLE_JCS` when `None`).
  - Added `PackageEcosystem::Go` (`purl_type() == "golang"`), `POPULAR_GO` (35 core Go modules), `inspect_go_mod`, and `ParsedDependency::integrity_hash` extracting `Cargo.lock` SHA-256 checksums and `package-lock.json` W3C SRI `sha512`/`sha256` digests.
  - Added `ironforge sbom [REPO] [--out] [--deterministic] [--verify] [--include-dev]` and `--sbom-out <PATH>` on `bundle create` and `verify` (`1,000`-component deterministic CycloneDX 1.6 build + validate + JCS in **`7.44 ms` p50**, `134,409 comps/sec`).
- **Deeper Polyglot Analysis Precision (`ironforge-ledger/src/extractor/{imports.rs,jvm_cpp.rs}`):**
  - Cross-file import/export & alias symbol resolver for Python, TypeScript/JS, Rust, and Go eliminating multi-file short-name false positives while resolving aliased auth barriers.
  - New Java/Kotlin (Spring Boot `@GetMapping`..`@RequestMapping`, JAX-RS `@Path`, `@PreAuthorize`/`@Secured`/`@RolesAllowed` with SpEL normalization + JVM sinks) and C/C++ (word-boundary guarded `system`/`popen`/`exec*`/`getenv` sinks + `dlopen`/`dlsym` opaque escapes) extractors.
- **Diff-Aware Incremental CI & GitHub-Flavored Markdown PR Summaries (`ironforge verify --diff-base <REF>`, `--format markdown`, `--markdown-out`):**
  - `ironforge verify --diff-base <GIT_REF>` enforces Gate 1 build-control file mutation checks on changed diff paths and Gate 2 cumulative delta over `<base>..HEAD` (ignoring legacy debt in untouched files while blocking new Tier-0 expansions, weakened barriers, and unsealed build-file edits).
  - Deterministic sticky-comment GFM PR summary (`<!-- ironforge-pr-summary:v1 -->`) with strict HTML/table cell escaping on `verify` and `scan`.
- **Expanded `ironforge bench` (`6 → 9` Suites):**
  - Added `--suite warm-cache`, `--suite tr39-hostile`, and `--suite sbom` (plus `persistent_worker_p50_ms` telemetry inside `mutants_200_subprocess`) while keeping `ironforge.bench.report/v1` and all 6 existing suite IDs 100% backward-compatible.
- **Formal Verification & Adversarial Fuzzing (`280 → 363` Tests, `+83` New):**
  - Added 256-case differential Datalog `proptest` (testing BOTH sink-pull threshold `2048` and forward fallback `0` against an independent `BTreeSet` oracle), exhaustive `1,112,064`-scalar TR39 confusable parity test, 256-case adversarial cache fuzzer (`cache_adversarial.rs`, incl. overflow-abort & Unix `(dev, ino)` TOCTOU protection), CycloneDX 1.6 / PURL / `go.mod` / lockfile `proptest`s, persistent-worker & grandchild-fd-leak resilience tests, and 16 end-to-end CLI integration & security regression tests (`31/31` `#![no_std]` on `intentseal-verify`, `0` warnings, `0` new crates in `Cargo.lock`).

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
- **Gate 1 - Hermetic Context & Two-Plane CI Cleanroom (`crates/ironforge-cleanroom`):**
  - TR39 Unicode Tag/Bidi/zero-width/fullwidth/homoglyph/Markdown-image sanitizer, BLAKE3 Merkle `context.lock` pinner with symlink/containment defense, MCP `tools/list` rug-pull detector (`.mcp.json` & `.vscode/mcp.json`), hardened build-control diff lock with `IntentSeal/v1` out-of-band Tier-0 verification, *Clinejection* Two-Plane CI quarantine auditor (YAML anchors/merges/block scalars/`workflow_run`), and per-version 14-day `PkgGate` slopsquatting/typosquatting/maintainer-drift/`postinstall` inspector.
- **Gate 2 - Cumulative $N$-PR Security-Boundary Ledger (`crates/ironforge-ledger`):**
  - Comment/string-safe polyglot `SBM/v1` extractor (Python, TypeScript/JS, Rust, Go, OpenAPI, Terraform, Kubernetes YAML), pure-Rust stratified semi-naive fixed-point Datalog engine + injective Soufflé `.dl`/`.facts` exporter, cumulative $N$-PR delta vs $C_{\text{anchor}}$ defeating 5-PR split backdoors & ARN/waiver bait-and-switch, `BULKHEAD` `ObservedEdgeV1` runtime stitching, normalized $k$-shingle MinHash + Jaccard clone-family AuthZ-drift detection, and 6-principal differential behavioral boundary probes.
- **Gate 3 - Externally-Anchored Adversarial Proof-Gate (`crates/ironforge-prooflock`):**
  - Spec Authority Gate enforcing `NO_AI_AUTHORED_SPECS` across all 4 authorized roots (`IntentSeal/v1`, signed CTI packs, verified `BULKHEAD` reproducers, deterministic reference oracles), comment/multi-line-safe spec-diff tamper guard, condition-only magic-literal & overfitted patch diff auditor, Tier-1 `60–200` variant `ChaCha20Rng` property-mutation differential oracle across 9 property classes, `8/8` Spec-Mutant Vacuity Killer, and Ed25519-signed `proof.lock` + offline Tier-2/3 formal certificate verifier.
- **Enterprise CLI & Realistic Fixtures (`crates/ironforge-cli`, `examples/`):**
  - Single static `ironforge` binary with Molten-Steel `owo-colors` UX and global `--json` across all 9 subcommands (`doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `verify`, `demo`), `0600` secret keyset protection, plus `examples/vulnerable_repo/` and `examples/clean_repo/`.
- **Governance, Agent Indexing, CI/CD & Containers:**
  - `ARCHITECTURE.md`, `THREAT_MODEL.md`, `llms.txt` (`llmstxt.org`), `docs/EU_CRA_COMPLIANCE.md`, `docs/GETTING_STARTED.md`, `docs/assets/logo.svg`, `.github/workflows/{ci,release,security-audit}.yml`, `deny.toml`, `Makefile`, multi-stage `Dockerfile`, and Plane-A/Plane-B `docker-compose.yml`.
  - **200 / 200** workspace tests passing (`19/19` `#![no_std]`), zero `unsafe`, zero non-test panics, zero `fmt`/`clippy`/`rustdoc` warnings.

[Unreleased]: https://github.com/xonoxitron/ironforge/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/xonoxitron/ironforge/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/xonoxitron/ironforge/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/xonoxitron/ironforge/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/xonoxitron/ironforge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xonoxitron/ironforge/releases/tag/v0.1.0
