<p align="center">
  <img src="docs/assets/logo.svg" alt="IRONFORGE — Post-Human Software Factory Control Plane" width="880" />
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/ironforge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/ironforge/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/ironforge/releases/tag/v0.4.0"><img src="https://img.shields.io/badge/Version-v0.4.0-0D47A1?style=flat-square" alt="Version v0.4.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-FF5722?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2021%20%7C%20100%25%20Safe-DEA584?style=flat-square&logo=rust&logoColor=white" alt="Rust Edition 2021" /></a>
  <a href="docs/EU_CRA_COMPLIANCE.md"><img src="https://img.shields.io/badge/EU%20CRA%202027-CE--Marking%20Ready-0D47A1?style=flat-square" alt="EU CRA 2027 Ready" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Runtime%20LLM%20TCB-0%25%20Deterministic-FF5722?style=flat-square" alt="Zero-LLM TCB" /></a>
  <a href="ARCHITECTURE.md#5-latency--ci-overhead-budget"><img src="https://img.shields.io/badge/Prod%20Runtime%20Tax-0.00%25-2EA043?style=flat-square" alt="0% Prod Tax" /></a>
</p>

<p align="center">
  <strong>Hermetic Cleanroom · Cumulative N-PR Security-Boundary Ledger · Externally-Anchored Adversarial Proof-Gate</strong><br/>
  <em>Deterministic Rust + Pure-Rust Fixed-Point Datalog control plane sealing autonomous AI software pipelines ahead of the December 11, 2027 EU Cyber Resilience Act mandate.</em>
</p>

<p align="center">
  <a href="#5-minute-quickstart-zero-saas-zero-llm-keys">Quickstart</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="#live-verification--measured-benchmarks">Benchmarks</a> ·
  <a href="#unified-7-tool-xonoxitron-cybersecurity-suite">Ecosystem</a> ·
  <a href="#documentation--governance">Docs</a> ·
  <a href="llms.txt"><code>llms.txt</code></a>
</p>

---

## Why IRONFORGE Exists

Autonomous AI engineering broke every assumption of legacy AppSec and CI/CD:

- **79%–83% of functionally working AI-agent code is vulnerable** (*SusVibes*, ICML 2026), with **+322% privilege-escalation drift** and AI copy-paste clones (**12.3%**) overtaking refactoring (**9.5%**).
- **5-PR split backdoors evade 93% of single-diff review monitors** (*SHADE-Arena* / *SCHEMEs*), while LLM-worker + LLM-verifier loops spontaneously develop **94% unprompted collusion** (`arXiv:2609.24967`) and compilation-preserving edits collapse LLM vulnerability detectors to **0.12% Complete Resistance** (`arXiv:2602.00305`).
- **PoC-only patch checks inflate repair scores by 1.83×** (*PatchBench*, `arXiv:2609.04075`), while upstream compromises (*Clinejection*, *s1ngularity/Nx*, **19.7%** package slopsquatting) poison build pipelines *before* `git commit`.
- **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** mandates 24h active-exploitation reporting (live September 11, 2026) and full **CE-marking provenance & vulnerability compliance on December 11, 2027** (fines up to €15M or 2.5% global turnover).

**IRONFORGE** assumes every coding agent, prompt context, MCP server, and unverified diff is **100% adversarial**. It enforces build and merge security strictly inside a **~25K LoC deterministic Rust + Datalog Trusted Computing Base (TCB)** with **zero runtime LLMs**, **zero kernel drivers**, and **0.00% production runtime overhead**, emitting cryptographically signed **`BuildTrustBundle/v1`** attestations.

---

## Architecture Overview

IRONFORGE seals software delivery across **three deterministic compile-time gates** separating an untrusted **Plane A (Cognitive Forge)** from a hermetic, zero-LLM **Plane B (Privileged Release Vault)**:

```mermaid
flowchart TB
    U["Untrusted Cognitive Inputs (Issues / PRs / Docs / Remote MCP / Registries)"] --> G1
    subgraph G1["GATE 1: Hermetic Context & Two-Plane CI Cleanroom (ironforge-cleanroom)"]
        C1["BLAKE3 context.lock: TR39 Unicode Stripper + MCP tools/list Merkle Root + Build-Control File Lock"]
        C2["Plane A Untrusted Forge (0 Secrets, 0 Shared Cache) --[Pure Typed Unified Diff]--> Exit Membrane"]
        C3["Per-Version 14d PkgGate + Maintainer Ownership-Drift + Isolated postinstall Jail"]
    end

    G1 -->|"Build/CI File Edit?"| IS1["Out-of-Band IntentSeal/v1 (FIDO2 / FROST Quorum)"]
    G1 --> G2
    IS1 -->|"Verified"| G2

    subgraph G2["GATE 2: Cumulative N-PR Security-Boundary Ledger (ironforge-ledger)"]
        L1["Multi-Language SBM/v1 Extractor (Routes, AuthZ Barriers, Tier-0 Sinks, IaC/IAM, AST Clone Families)"]
        L2["Pure-Rust Deterministic Fixed-Point Datalog Engine (+ .dl Souffle Export) vs Anchor Commit C_anchor"]
        L3["Barrier-Digest Watcher + Differential Behavioral Boundary Probes (Catches Zero-New-Edge Auth Weakening)"]
    end

    G2 -->|"Unratified Tier-0 Expansion"| IS2["Out-of-Band IntentSeal/v1 Waiver (Advances C_anchor)"]
    G2 --> G3
    IS2 -->|"Verified"| G3

    subgraph G3["GATE 3: Externally-Anchored Adversarial Proof-Gate (ironforge-prooflock)"]
        P1["Spec Authority Gate (HARD BAN on AI-Authored Specs; IntentSeal / CTI / Reference Oracles Only)"]
        P2["Tier-1 Deterministic Mutant-PoC Oracle (60-200 Mutations) + Spec-Mutant Vacuity & Magic-Literal Audit"]
        P3["Optional Tier-2/3 Offline proof.lock Plugin ABI (AutoVerus / VERT / Carcara-Lean4 Checkers)"]
    end

    G3 --> PB["PLANE B: Hermetic Rebuild & Signed BuildTrustBundle/v1 + EU CRA 2027 Dossier"]
    PB -->|"Pinned MCP Roots + Tier-0 EBDP Sinks"| CL["CAPLOCK (L7 Authority & Taint Mesh)"]
    PB -->|"Expected Service Edges + Shared-Daemon Profile + KEV Symbols"| BH["BULKHEAD (eBPF Causal Containment)"]
    BH -.->|"OCSF ObservedEdge + Sanitized Reproducers"| G2
```

> Full design specifications live in [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

---

## `<5-Minute` Quickstart (Zero SaaS, Zero LLM Keys)

```bash
# Build the optimized static CLI binary (100% native Rust; no external souffle or clang required)
cargo build --release --bin ironforge

# 0. Run the self-contained end-to-end Post-Human Software Factory showcase (~22 ms!)
./target/release/ironforge demo

# 1. Instant ground-truth Gate 1 cleanroom audit (+ native GitHub Code Scanning SARIF 2.1.0)
./target/release/ironforge doctor examples/vulnerable_repo --sarif /tmp/doctor.sarif
./target/release/ironforge doctor examples/clean_repo

# 2. Gate 2 polyglot SBM/v1 (Py/TS/JS/Rust/Go/Java/Kotlin/C/C++) + optional CAISSON --extra-sbm + PR Markdown
./target/release/ironforge scan examples/clean_repo
./target/release/ironforge scan examples/vulnerable_repo --format sarif
./target/release/ironforge verify . --diff-base main --format markdown --sarif /tmp/verify.sarif --sbom-out /tmp/sbom.cdx.json

# 2b. Optional offline threat-intel enrichment via BORESIGHT (zero cloud)
# ironforge verify . --sarif /tmp/if.sarif && boresight enrich /tmp/if.sarif --fail-on kev

# 3. Deterministic CycloneDX 1.6 SBOM generation & strict schema/digest verification
./target/release/ironforge sbom examples/clean_repo --deterministic --out /tmp/clean.cdx.json
./target/release/ironforge sbom --verify /tmp/clean.cdx.json

# 4. Generate & verify canonical RFC 8785 JCS context.lock (also seals ironforge.toml!)
./target/release/ironforge lock examples/clean_repo --verify

# 5. Gate 3 Spec Authority (NO_AI_AUTHORED_SPECS) + parallel 100-variant Mutant-PoC + 8/8 Vacuity
./target/release/ironforge verify-patch --mutations 100 --out-prooflock /tmp/proof.lock.json

# 6. Built-in 9-suite multi-core benchmark suite (reproduce release speedups locally or in CI)
./target/release/ironforge bench --json

# 7. Mint a 2-of-3 RFC 9591 FROST IntentSeal/v1 + sign & verify a DSSE BuildTrustBundle/v1
#    (optionally pinning CAISSON C7 WASI declassifiers via --caisson-declassifier or --caisson-manifest)
./target/release/ironforge seal init --scheme frost --out /tmp/frost.json --out-pubkey /tmp/frost.pub
./target/release/ironforge seal init --scheme ed25519 --out /tmp/plane-b.json --out-pubkey /tmp/plane-b.pub
./target/release/ironforge bundle create \
  --repo examples/clean_repo \
  --subject oci://registry.acme/payments-api:v4.12.0 \
  --subject-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --sign-key /tmp/plane-b.json \
  --proof-lock /tmp/proof.lock.json \
  --sbom-out /tmp/sealed.cdx.json \
  --out /tmp/bundle.dsse.json
./target/release/ironforge bundle verify /tmp/bundle.dsse.json --pubkey /tmp/plane-b.pub

# 8. Emit CycloneDX 1.6 SBOM + SPDX 3.0 AI-BOM + EU CRA Dec 11, 2027 Annex I readiness report
./target/release/ironforge cra-report --repo examples/clean_repo --bundle /tmp/bundle.dsse.json --pubkey /tmp/plane-b.pub --out /tmp/eu-cra
```

> Every subcommand supports global `--json`; `verify` and `scan` natively emit **OASIS SARIF 2.1.0** (`--format sarif` / `--sarif`), **GitHub-Flavored Markdown PR summaries** (`--format markdown` / `--markdown-out`), and use a BLAKE3 content-addressed incremental cache (`--cache-dir` / `--no-cache`).

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for CI/CD integration, Plane-A/Plane-B container setups, and `CAPLOCK`/`BULKHEAD` wiring.

---

## Workspace Crate Layout

IRONFORGE is organized as a strict `#![forbid(unsafe_code)]` Rust workspace of **6 focused crates**:

| Crate | Path | `no_std` | Responsibility |
|---|---|:-:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | Shared Protocol #1 verifier: RFC 8785 JCS canonicalization, `IntentSeal/v1` Ed25519 / FROST $M$-of-$N$ quorum & expiry/nonce verification. |
| **`ironforge-protocol`** | [`crates/ironforge-protocol`](crates/ironforge-protocol) | No | Canonical schemas & JCS/BLAKE3 serialization for `context.lock`, `SBM/v1` (incl. `CAISSON` external SBM merge), `proof.lock`, `BuildTrustBundle/v1` (incl. `caisson://declassifier/<id>` pins), OCSF `ObservedEdge`, EU CRA 2027 dossiers, OASIS SARIF 2.1.0, and `ironforge.toml`. |
| **`ironforge-cleanroom`** | [`crates/ironforge-cleanroom`](crates/ironforge-cleanroom) | No | Gate 1: Fused SWAR + SIMD BLAKE3 TR39 Unicode defense (`2.65 GB/s` clean / `58.6 MB/s` hostile, 1.6 KiB L1 tables), single-walk `CleanroomRepoIndex`, MCP `tools/list` Merkle pinning, build-control locks, zero-copy `PkgGate` (npm/PyPI/Cargo/`go.mod` + SRI/SHA-256 hashes), Plane-A/B diff membrane. |
| **`ironforge-ledger`** | [`crates/ironforge-ledger`](crates/ironforge-ledger) | No | Gate 2: Multi-core `SBM/v1` extraction (Py/TS/JS/Rust/Go/Java/Kotlin/C/C++/IaC/OpenAPI) with cross-file import/alias resolver, external `CAISSON` `SBM/v1` Datalog ingestion, BLAKE3 incremental cache (`3.60 ms` warm), borrowed-token LSH clones, Flat-CSR bit-parallel + sink-pull Datalog (`6.64 ms`), `--git-window`, barrier probes. |
| **`ironforge-prooflock`** | [`crates/ironforge-prooflock`](crates/ironforge-prooflock) | No | Gate 3: Spec Authority Gate (`NO_AI_AUTHORED_SPECS`, incl. signed `BORESIGHT` CTI property packs), reusable pipe-drainer subprocess & persistent NDJSON worker Tier-1 Mutant-PoC oracle (`4.15 ms` worker / `27.62 ms` spawn), Spec-Mutant vacuity checker, offline `proof.lock` & formal certificate verifier (incl. `caisson-dual-lineage-v1`). |
| **`ironforge-cli`** | [`crates/ironforge-cli`](crates/ironforge-cli) | No | Single static `ironforge` binary delivering `doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `sbom`, `verify`, `demo`, and `bench` (`--json`, `--format sarif|markdown`, `--diff-base`, `--extra-sbm`, `--caisson-declassifier`, `--caisson-manifest`, `--sbom-out`, `--cache-dir`, `ironforge.toml`). |

---

## Target Latency & CI Overhead Budget

| Execution Stage | Target Budget (p50 / p95) | Production Runtime Tax |
|---|---:|---:|
| Local `context.lock` MCP/Rules verification | `0.18 ms / 0.45 ms` | `0.00%` |
| `ironforge doctor` / `scan --window 30d` | `45 s / 3.5 min` | `0.00%` |
| Incremental PR `SBM/v1` + Datalog + Clone Drift | `1.8 s / 6.5 s` | `0.00%` |
| Differential Behavioral Boundary Probes (on Barrier edits) | `4.0 s / 15.0 s` | `0.00%` |
| Tier-1 Adversarial Mutant-PoC Gate (60–200 mutations) | `18 s / 55 s` | `0.00%` |
| Optional Tier-2/3 Offline `proof.lock` Verification | `14 ms / 80 ms` | `0.00%` |
| **Total CI Overhead (Feature PR / Security or Tier-0 PR)** | **`<8 s` / `25–70 s`** | **`0.00%`** |

---

## Live Verification & Measured Benchmarks (`v0.1.0` → `v0.2.0` → `v0.3.0`)

All results below were measured live on the optimized release binary (`./target/release/ironforge bench --json`, Rust 1.96, Linux x86_64 6c/12t, **0 runtime LLMs**, **0.00% production runtime tax**, `#![forbid(unsafe_code)]`, **0 new external crates**, **0 warnings** across `fmt`, `clippy -D warnings`, and `RUSTDOCFLAGS="-D warnings" cargo doc`):

### Measured `v0.1.0` → `v0.2.0` → `v0.3.0` Release Benchmark Speedups (`ironforge bench --json`)

| Hot-Path Benchmark Workload | `v0.1.0` p50 | `v0.2.0` p50 | **`v0.3.0` p50** (`min`/`peak`) | Throughput (`v0.3.0`) | **Speedup vs `v0.2` / `v0.1`** |
|---|---:|---:|---:|---:|---:|
| **10,000-Fact Datalog Fixed-Point** (`40k` reach, `41k` guarded) | `8,669.15 ms` | `25.35 ms` | **`6.64 ms`** (`6.06 ms` min) | `1,506,024 facts/s` | **`3.82×`** / **`1,305.6×`** |
| **TR39 Clean 4 MiB ASCII Scanner** (SIMD BLAKE3 + SWAR) | `9.07 MB/s` | `1,197.58 MB/s` | **`2,649.52 MB/s`** (`2,977.20` peak) | `2.65 GB/s` (`2.98 GB/s` peak) | **`2.21×`** / **`292.1×`** |
| **TR39 Hostile 1 MiB Unicode** (`141,155` findings) | `2.99 MB/s` | `28.08 MB/s` | **`58.59 MB/s`** (`59.34` peak) | `58.59 MB/s` | **`2.09×`** / **`19.6×`** |
| **1,000-Package `PkgGate` Lockfile Audit** (zero-copy + checks) | `192.96 ms` | `1.85 ms` | **`0.75 ms`** (`0.59` + `0.17`) | `1,333,333 pkgs/s` | **`2.47×`** / **`257.3×`** |
| **200-Variant Subprocess Mutant-PoC** (spawn / persistent worker) | `1,111.46 ms` | `43.06 ms` | **`27.62 ms`** / **`4.15 ms`** | `7,241` / **`48,193 mut/s`** | **`1.56×`** (`10.4×`) / **`40.2×`** (`267.8×`) |
| **500-File Polyglot Repo Cold Scan** (extract / scan / `doctor`) | `67.29` / `312.53` / `6.12 ms` | `7.71` / `22.28` / `1.35 ms` | **`5.41`** / **`12.69`** / **`1.31 ms`** | `39,401 files/s` | **`1.76×`** / **`24.6×`** |
| **500-File Warm BLAKE3-Cached Rescan** (`full_snapshot_hit`, NEW) | — | — | **`3.60 ms`** (`3.50 ms` min) | `138,889 files/s` | **`6.19×` vs v0.2** / **`86.8×` vs v0.1** |
| **1,000-Function Clone Family Detection** (`50×5` + `750` diverse) | `1,181.44 ms` | `10.54 ms` | **`8.06 ms`** (`7.60 ms` min) | `124,069 fns/s` | **`1.31×`** / **`146.6×`** |
| **1,000-Component Deterministic CycloneDX 1.6 SBOM** (NEW) | — | — | **`7.44 ms`** (`6.90 ms` min) | `134,409 comps/s` | Validated + canonical JCS |

### Workspace Test Suite (`cargo test --workspace --locked` — **371 / 371 Passed, 0 Failed**)

| Crate | Tests Passed | Key Verified Properties |
|---|---:|---|
| `intentseal-verify` (`#![no_std]` + `alloc`) | **34 / 34** | Bulk-slice RFC 8785 JCS (`float_roundtrip`, ASCII/UTF-16 §3.2.3, `MAX_JCS_DEPTH=128`), native SIMD BLAKE3 `#![no_std]` golden vectors, `IntentSeal/v1` (Ed25519, multisig, 2-of-3 FROST), malleable sig & clock-overflow guards + **`proptest` JCS fuzzers** (**`31/31`** under `--no-default-features`) |
| `ironforge-protocol` | **42 / 42** | `BuildTrustBundle/v1` DSSE PAE golden vectors & backward-compatible optional `sbom_digest`, `caisson://declassifier/<id>` pinning on `CaplockHandoff`, `SbmManifestV1::merge_external_sbm` determinism & stratified fail-closed pruning, `mcp_root`, `agent_checksum`, `ContextLockV1`, `ObservedEdgeV1`, `ProofLockV1`, deterministic UUIDv5 CycloneDX 1.6 + strict `validate()`/`is_valid_purl`, SPDX 3.0 AI-BOM, EU CRA 2027, SARIF 2.1.0, `ironforge.toml` + **CycloneDX/BLAKE3 `proptest`s** |
| `ironforge-cleanroom` (Gate 1) | **91 / 91** | Fused SWAR + SIMD BLAKE3 TR39 (`2.65 GB/s`), **exhaustive `1,112,064`-scalar L1 confusable parity**, single-walk `CleanroomRepoIndex`, MCP rug pulls, build locks, *Clinejection* CI quarantine, zero-copy `PkgGate` (npm/PyPI/Cargo/`go.mod` + SRI/SHA-256 hashes) + **`proptest` fuzzers** |
| `ironforge-ledger` (Gate 2) | **100 / 100** | Parallel polyglot extraction (Py/TS/JS/Rust/Go/Java/Kotlin/C/C++), cross-file import/alias resolver, `CAISSON` external `SBM/v1` Datalog ingestion & warm cache isolation, Flat-CSR bit-parallel + sink-pull Datalog (**256-case differential oracle** vs textbook `BTreeSet` for both pull & forward thresholds), two-level BLAKE3 incremental cache (**256-case adversarial/symlink/overflow fuzzer**), borrowed-token LSH clones, `--git-window`, barrier probes |
| `ironforge-prooflock` (Gate 3) | **61 / 61** | `NO_AI_AUTHORED_SPECS` ban, signed `BORESIGHT` `xonoxitron.ironforge.cti-pack.v1` ingestion/round-trip, CTI/`BULKHEAD` expiry guards, shared `diff_util` spec/magic auditors, reusable pipe-drainer pool (grandchild-fd-leak resilience) + `PersistentSubprocessPatchTarget` NDJSON worker pool (crash/hang/flood respawn + bit-identical `oracle_receipt_digest`), `8/8` vacuity, Tier-2/3 certs incl. `"caisson-dual-lineage-v1"` + **`proptest` fuzzers** |
| `ironforge-cli` | **43 / 43** | End-to-end live binary tests for all 11 subcommands (`doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `sbom`, `verify`, `demo`, `bench`), `--caisson-declassifier` & `--caisson-manifest` bundle pins, `--extra-sbm` symlink-safe merge & Datalog blocking, SARIF 2.1.0, diff-aware `verify --diff-base` (legacy-debt ignore, shallow-clone hints, build-file block), GFM Markdown PR summary escaping, symlink-refusing file writes, cold-vs-warm `--cache-dir` parity, `bundle --sbom-out`, and `1` vs `4` thread `bench` determinism |
| **Total Workspace** | **371 / 371** | **`+8` new `v0.4.0` harmonization tests over `v0.3.0` · `31/31` `#![no_std]` · `0` warnings · `0` `unsafe` · `0` non-test `.unwrap()`/`.expect()`/`panic!`** |

### Measured Release Binary Transcript — `ironforge demo` (`22 ms` Total)

```text
[GATE 1] Hermetic Context & Two-Plane CI Cleanroom (ironforge-cleanroom)   — 8 ms
  CAUGHT   TR39 Unicode Smuggling      15 findings (U+E0000 Tags + U+202E Bidi in .cursorrules)
  CAUGHT   MCP tools/list Rug Pull     Silent description prompt-injection mutated BLAKE3 Merkle root
  CAUGHT   Clinejection Two-Plane CI   4 findings (issue.body -> claude + NPM_TOKEN + actions/cache)
  CAUGHT   PkgGate Slopsquat + Hook    5 findings (2d release age, slopsquat, curl|sh postinstall)
  BLOCKED  Unsealed Makefile Edit      Plane-A build-control mutation rejected (no IntentSeal/v1)
  PASSED   FROST Build File Seal       2-of-3 RFC 9591 FROST IRONFORGE_BUILD_FILE_EDIT authorized

[GATE 2] Cumulative N-PR Security-Boundary Ledger (ironforge-ledger)       — 10 ms
  PASS x4  5-PR Split Backdoor PR1..4  Individually benign helper, route, adapter & dormant IAM -> MonotonicPass
  BLOCKED  5-PR Split Backdoor PR5     1-line bridge caught vs C_anchor (NEW TIER0_IAM edge GET /v2/public/status)
  BLOCKED  Zero-New-Edge Barrier Edit  && -> || caught by BLAKE3 digest + 6-principal probes (3 priv-esc)
  CAUGHT   Clone-Family AuthZ Drift    AI copy-paste expedite_payout missing barrier (4/5 (80%) guarded)
  STITCHED BULKHEAD Kafka Edge         ObservedEdgeV1 (OtelRuntime) closed async producer -> AssumeRole gap
  WAIVED   2-of-3 FROST Waiver         RFC 9591 FROST group advanced C_anchor -> c000000000

[GATE 3] Externally-Anchored Adversarial Proof-Gate (ironforge-prooflock)  — 5 ms
  BLOCKED  NO_AI_AUTHORED_SPECS        AI-authored acceptance spec unconditionally rejected
  PASSED   2-of-3 FROST Spec Lock      External human FROST IRONFORGE_SPEC_LOCK verified
  KILLED   Overfitted Patch Mirage     Magic-Literal FAILED + 99/100 mutant bypasses exposed
  PASSED   Canonicalizing Fix Oracle   CLEAN magic audit · 0/100 bypasses · 0.0 benign divergence
  PASSED   Spec-Mutant Vacuity Killer  8/8 (100.0%) intentional fault mutants killed -> proof.lock signed

[PLANE B] Signed BuildTrustBundle/v1 DSSE Envelope & EU CRA 2027 Dossier   — <1 ms
  DSSE Verification   [ED25519 PAE VERIFIED]
  EU CRA 2027 Status  [CE-MARKING READY]  6/6 Annex I & Article 13 checks PASS
  [FACTORY SEALED]    All 3 IRONFORGE Gates + Plane-B DSSE + EU CRA 2027 Verified Live (24 ms)
```

### Measured Fixture Transcripts — `examples/vulnerable_repo` vs `examples/clean_repo`

- **`ironforge doctor examples/vulnerable_repo`** (`3 ms`, exit `1`): `FAIL` — **17 findings** (`11 CRITICAL`, `5 HIGH`, `1 MEDIUM`) catching `TR39_BIDI_OVERRIDE`, `TR39_ZERO_WIDTH_JOINER`, `CONTEXT_LOCK_MCP_UNPINNED` (2 unpinned MCP servers), `CI_CLINEJECTION_AI_AGENT`, `CI_SECRETS_IN_PLANE_A`, `CI_SHARED_CACHE_POISONING`, `CI_WRITE_ALL_UNTRUSTED`, `PKGGATE_DANGEROUS_HOOK`, `PKGGATE_SLOPSQUAT`, `PKGGATE_TYPOSQUAT`, `PKGGATE_RELEASE_AGE`, `PKGGATE_MAINTAINER_DRIFT`, and `PKGGATE_NO_TRUSTED_PUBLISHER`.
- **`ironforge doctor examples/clean_repo`** (`3 ms`, exit `0`): `PASS` — **0 findings**, `context.lock` `PINNED & IN SYNC`.
- **`ironforge scan examples/vulnerable_repo`** (`5 ms`, exit `1`): `BOUNDARY VIOLATION` — flags unguarded `TIER0_BILLING` route `POST /v2/payout/expedite -> billing:ledger:mutate` AND **Clone-Family AuthZ Drift** (`fn::app/service.py::expedite_payout`, `4/5 (80%)` guarded siblings, Jaccard `1.00`).
- **`ironforge scan examples/clean_repo`** (`5 ms`, exit `0`): `BOUNDARY CLEAN` — 4 guarded routes, 0 unguarded Tier-0 flows, 0 clone AuthZ drift, and `barrier::app/service.py::require_admin` passes `6/6` behavioral boundary probes (`0` privilege escalations).

---

## Unified 7-Tool `xonoxitron` Cybersecurity Suite

All seven repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, and Linux eBPF containment lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["ASMIE (v0.4.1, MIT) - Bare-Metal Assembly/C99 LLM Substrate (2.9KB MCU to 671B MoE, :11434 Sidecar)"]
        BS["BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Recon, Int8 Vectors & SARIF/SBOM/OCSF Enricher"]
        MM["METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research, Variant Hunting & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, N-PR Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["CAISSON (v0.1.0, Apache-2.0) - Dual-Lineage LangSec Foundry (Jailed FTLC + Clang-WASI, .bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint, C7 Declassifiers, <50ms Epoch Kill"]
        BH["BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Airlock Min-Cut, RAM-KEV, .bee Watchdog"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    AS -->|"Embedded libasmie Submodule (ASPX Prefix, LoRA)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    BS -.->|"Offline MCP 2025-06-18 (Pinned behind Proxy)"| CL
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"Zero-Trust L7 Broker & FIDES Sandboxing"| AS
    CL -.->|"L7 Broker & FIDES Sandboxing"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL

    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6 + SARIF"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH

    CL -->|"16B X-Caplock-Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms EpochTree Subtree Revoke)"| CL
    BH -->|"OCSF ObservedEdgeV1 & Sanitized Reproducers"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Version & License | Plane | Core Role |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | `v0.4.1` · MIT | Bare-Metal Local AI Inference Substrate | Pure multi-ISA assembly + freestanding ISO C99 LLM engine (`2.9 KB` Nano-MCU to `671B+` MoE, `2.39x` OpenBLAS, TurboQuant KV, MXFP4, DeltaNet, `.asml` LoRA, `ASPX` prefix, OpenAI/Ollama `:11434` sidecar, MCP `2025-06-18`, Linux sandbox, 6 zero-dep SDKs). Strictly outside the zero-LLM defense TCB; powers `BORESIGHT` submodule & air-gapped `METAMORPH`. |
| **0B** | 🎯 [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) | `v0.6.0` · MIT | Offline Threat-Intel, Recon & Enrich Plane | 100% local offline threat-intel, recon, Int8 vector retrieval & SARIF/SBOM/OCSF enricher powered natively by `ASMIE` (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `1,863` KEV, `74,840` Int8 `ARAG v1` vectors, MCP `2025-06-18`, KEV/CTI/PoV seed & `xonoxitron.metamorph.prior-art.v1` exporter). |
| **0C** | 🦋 [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | `v3.2.0` · Apache-2.0 | Autonomous Zero-Day Research & PoV Factory | 9-stage differential vulnerability-research, variant-hunting & authorized red/purple-team PoV factory (`M->H`, 16 fail-closed gates, 33 playbooks + `index.json`, PoC quarantine/lint, CVE 5.1 / CVSS 4.0 dossiers, 47-kind agent-trap bypass, multi-agent swarm) consuming air-gapped `ASMIE` (`:11434`) & `BORESIGHT` prior-art. Strictly outside the zero-LLM defense TCB (`NO_AI_AUTHORED_SPECS`). |
| **1** | 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) *(this repository)* | `v0.4.0` · Apache-2.0 | Pre-Deploy Build, Supply-Chain & Merge Control Plane | Pure Rust (`0` runtime LLMs): hermetic TR39/MCP `context.lock`, cumulative $N$-PR Flat-CSR Datalog `SBM/v1` ledger, Gate 3 `NO_AI_AUTHORED_SPECS` `ProofLock`, RFC 9591 FROST `IntentSeal/v1`, deterministic CycloneDX 1.6 SBOM, and signed EU CRA 2027 `BuildTrustBundle/v1`. |
| **2** | 🧱 [**`xonoxitron/caisson`**](https://github.com/xonoxitron/caisson) | `v0.1.0` · Apache-2.0 | Out-of-Band LangSec `.bee` & C7 Declassifier Foundry | Out-of-band split-plane dual-lineage foundry (jailed `ftlc-caisson` + `--facts` certifier + 200-mutant PoV + outer Clang ASan/WASI MVP + `wasmparser` + FROST `IntentSeal/v1`) compiling signed `BULKHEAD` `EnvoyWasm` `.bee` shields and `CAPLOCK` C7 zero-import WASI declassifiers. |
| **3** | 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | `v0.4.0` · Apache-2.0 | Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Broker | Pure Rust (`0` runtime LLMs, `0` kernel drivers): `0.28 us` offline Biscuit tokens, single/batch `EBDP/v1`, `54 ns` `FIDES` `(C,I)` dynamic taint gate + pinned C7 declassifiers, `32 ns` wait-free epoch revocation + gossip sync, `5.67 GB/s` `CHeaT` tripwires, `140 ns` GCRA velocity breaker, hash-chained OCSF audit ledger, and keyless LLM/MCP broker. |
| **4** | ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | `v0.4.0` · Apache-2.0 | Linux eBPF CO-RE Sensing, Min-Cut, RAM-KEV & Forensics | Pure Rust + static eBPF CO-RE (`0` runtime LLMs, `0` Ring-0 kmods): 64B `CausalEdge` flight recorder (`48B` peak stack), `5-283 us` Airlock Dinic min-cut + Split-Isolation, `22 ms` cached ELF RAM-KEV, JIT-LLM malware sniffer, `.bee` admission/shadow-gate/`<10 ms` watchdog, `10.1M/s` SIEM compression, and `<24h` atomic EU CRA forensics. |

Related companion projects by [`@xonoxitron`](https://github.com/xonoxitron): [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

---

## Documentation & Governance

- [llms.txt](llms.txt) — Coding-agent & LLM architecture, API, wire-contract, and CLI index (`llmstxt.org`)
- [ARCHITECTURE.md](ARCHITECTURE.md) — TCB boundaries, pure-Rust Datalog engine + `.dl` export, Plane A/B isolation, canonical schemas
- [THREAT_MODEL.md](THREAT_MODEL.md) — Adversary model, R1–R6 hardening matrix, honest residual risks
- [docs/EU_CRA_COMPLIANCE.md](docs/EU_CRA_COMPLIANCE.md) — Regulation (EU) 2024/2847 CE-marking & dossier mapping
- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) — Local & CI setup guide
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure & TCB security policy
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development workflow & determinism standards
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [CHANGELOG.md](CHANGELOG.md) — Release history

## Keywords

`AI code security` · `autonomous coding agents` · `supply chain security` · `DevSecOps` · `AppSec` · `CI/CD security` · `deterministic Datalog` · `SLSA provenance` · `in-toto DSSE` · `CycloneDX SBOM` · `SPDX 3.0 AI-BOM` · `EU Cyber Resilience Act` · `EU CRA 2027` · `MCP security` · `TR39 Unicode smuggling` · `slopsquatting defense` · `RFC 9591 FROST` · `IntentSeal` · `mutant testing` · `Rust security`

## License

Created by **Matteo Pisani ([@xonoxitron](https://github.com/xonoxitron))** · Licensed under the [Apache License, Version 2.0](LICENSE).
