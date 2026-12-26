<p align="center">
  <img src="docs/assets/logo.svg" alt="IRONFORGE — Post-Human Software Factory Control Plane" width="880" />
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/ironforge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/ironforge/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/ironforge/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/Version-v0.2.0-0D47A1?style=flat-square" alt="Version v0.2.0" /></a>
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
  <a href="#xonoxitron-deterministic-ai-security-stack">Ecosystem</a> ·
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

# 0. Run the self-contained end-to-end Post-Human Software Factory showcase (~24 ms!)
./target/release/ironforge demo

# 1. Instant ground-truth Gate 1 cleanroom audit (+ native GitHub Code Scanning SARIF 2.1.0)
./target/release/ironforge doctor examples/vulnerable_repo --sarif /tmp/doctor.sarif
./target/release/ironforge doctor examples/clean_repo

# 2. Gate 2 polyglot SBM/v1 + live Git-history multi-commit window scan + split-backdoor blame
./target/release/ironforge scan examples/clean_repo
./target/release/ironforge scan examples/vulnerable_repo --format sarif
./target/release/ironforge scan . --git-window main..HEAD --git-blame-commits --sarif /tmp/scan.sarif

# 3. Generate & verify canonical RFC 8785 JCS context.lock (also seals ironforge.toml!)
./target/release/ironforge lock examples/clean_repo --verify

# 4. Gate 3 Spec Authority (NO_AI_AUTHORED_SPECS) + parallel 100-variant Mutant-PoC + 8/8 Vacuity
./target/release/ironforge verify-patch --mutations 100 --out-prooflock /tmp/proof.lock.json

# 5. Built-in multi-core benchmark suite (reproduce v0.2.0 speedups locally or in CI)
./target/release/ironforge bench --json

# 6. Mint a 2-of-3 RFC 9591 FROST IntentSeal/v1 + sign & verify a DSSE BuildTrustBundle/v1
./target/release/ironforge seal init --scheme frost --out /tmp/frost.json --out-pubkey /tmp/frost.pub
./target/release/ironforge seal init --scheme ed25519 --out /tmp/plane-b.json --out-pubkey /tmp/plane-b.pub
./target/release/ironforge bundle create \
  --repo examples/clean_repo \
  --subject oci://registry.acme/payments-api:v4.12.0 \
  --subject-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --sign-key /tmp/plane-b.json \
  --proof-lock /tmp/proof.lock.json \
  --out /tmp/bundle.dsse.json
./target/release/ironforge bundle verify /tmp/bundle.dsse.json --pubkey /tmp/plane-b.pub

# 7. Emit CycloneDX 1.6 SBOM + SPDX 3.0 AI-BOM + EU CRA Dec 11, 2027 Annex I readiness report
./target/release/ironforge cra-report --repo examples/clean_repo --bundle /tmp/bundle.dsse.json --pubkey /tmp/plane-b.pub --out /tmp/eu-cra
```

> Every subcommand supports global `--json`, and `doctor` / `scan` / `verify` / `verify-patch` natively emit **OASIS SARIF 2.1.0** (`--format sarif` / `--sarif <PATH>`) for drop-in GitHub Code Scanning uploads plus declarative `ironforge.toml` configuration (sealed by `context.lock`).

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for CI/CD integration, Plane-A/Plane-B container setups, and `CAPLOCK`/`BULKHEAD` wiring.

---

## Workspace Crate Layout

IRONFORGE is organized as a strict `#![forbid(unsafe_code)]` Rust workspace of **6 focused crates**:

| Crate | Path | `no_std` | Responsibility |
|---|---|:-:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | Shared Protocol #1 verifier: RFC 8785 JCS canonicalization, `IntentSeal/v1` Ed25519 / FROST $M$-of-$N$ quorum & expiry/nonce verification. |
| **`ironforge-protocol`** | [`crates/ironforge-protocol`](crates/ironforge-protocol) | No | Canonical schemas & JCS/BLAKE3 serialization for `context.lock`, `SBM/v1`, `proof.lock`, `BuildTrustBundle/v1`, OCSF `ObservedEdge`, EU CRA 2027 dossiers, OASIS SARIF 2.1.0, and `ironforge.toml`. |
| **`ironforge-cleanroom`** | [`crates/ironforge-cleanroom`](crates/ironforge-cleanroom) | No | Gate 1: SIMD-accelerated TR39 Unicode defense (`1.2 GB/s`), single-walk `CleanroomRepoIndex`, MCP `tools/list` Merkle pinning, build-control locks, O(L) `PkgGate`, Plane-A/B diff membrane. |
| **`ironforge-ledger`** | [`crates/ironforge-ledger`](crates/ironforge-ledger) | No | Gate 2: Multi-core `SBM/v1` extraction, 1×-BLAKE3 MinHash + adaptive LSH clone drift, interned `u32` CSR fixed-point Datalog (+ `.dl` export), zero-tempfile `--git-window` history scanner, barrier probes. |
| **`ironforge-prooflock`** | [`crates/ironforge-prooflock`](crates/ironforge-prooflock) | No | Gate 3: Spec Authority Gate (`NO_AI_AUTHORED_SPECS`), parallel bounded-pool Tier-1 Mutant-PoC differential oracle, Spec-Mutant vacuity checker, offline `proof.lock` & formal certificate verifier. |
| **`ironforge-cli`** | [`crates/ironforge-cli`](crates/ironforge-cli) | No | Single static `ironforge` binary delivering `doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `verify`, `demo`, and `bench` (`--json`, `--format sarif`, `--sarif`, `--git-window`, `ironforge.toml`). |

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

## Live Verification & Measured Benchmarks (`v0.1.0` → `v0.2.0`)

All results below were measured live on the optimized release binary (`target/release/ironforge bench --json`, Rust 1.96, Linux x86_64 6c/12t, **0 runtime LLMs**, **0.00% production runtime tax**, `#![forbid(unsafe_code)]`, **0 warnings** across `fmt`, `clippy -D warnings`, and `RUSTDOCFLAGS="-D warnings" cargo doc`):

### Measured `v0.1.0` → `v0.2.0` Release Benchmark Speedups (`ironforge bench --json`)

| Hot-Path Benchmark Workload | `v0.1.0` p50 | **`v0.2.0` p50** | Throughput (`v0.2.0`) | **Speedup** |
|---|---:|---:|---:|---:|
| **10,000-Fact Datalog Fixed-Point** (`58` iters, `40k` reachable) | `8,669.15 ms` | **`25.35 ms`** | `394,477 facts/s` | **`342.0×`** |
| **TR39 Unicode Scanner** (`4 MiB` clean ASCII / `1 MiB` hostile) | `9.07` / `2.99 MB/s` | **`1,197.58`** / **`28.08 MB/s`** | `1.20 GB/s` (`1.38 GB/s` peak) | **`132.0×`** / **`9.4×`** |
| **1,000-Function Clone Family Detection** (`50×5` + `750` diverse) | `1,181.44 ms` | **`10.54 ms`** | `94,877 fns/s` | **`112.1×`** |
| **1,000-Package `PkgGate` Lockfile Audit** (parse + name checks) | `192.96 ms` (`162.58` + `30.38`) | **`1.85 ms`** (`1.53` + `0.32`) | `540,541 pkgs/s` | **`104.3×`** |
| **200-Variant Subprocess Mutant-PoC Oracle** (`/bin/sh -c 'exit 1'`) | `1,111.46 ms` (`5.56 ms/mut`) | **`43.06 ms`** (`0.22 ms/mut`) | `4,645 mut/s` (`0.53 ms` in-proc) | **`25.8×`** |
| **500-File Polyglot Repo Full Scan** (extract / scan / `doctor`) | `67.29` / `312.53` / `6.12 ms` | **`7.71`** / **`22.28`** / **`1.35 ms`** | `22,442 files/s` | **`8.7×`** / **`14.0×`** / **`4.5×`** |

### Workspace Test Suite (`cargo test --workspace --locked` — **280 / 280 Passed, 0 Failed**)

| Crate | Tests Passed | Key Verified Properties |
|---|---:|---|
| `intentseal-verify` (`#![no_std]` + `alloc`) | **30 / 30** | Strict RFC 8785 JCS (`float_roundtrip` exact IEEE-754, ASCII sort fast-path, UTF-16 §3.2.3, `MAX_JCS_DEPTH=128`), `IntentSeal/v1` golden vectors (Ed25519, multisig, real 2-of-3 FROST), malleable sig & clock-overflow guards + **6 `proptest` JCS fuzzers** (`27/27` under `--no-default-features`) |
| `ironforge-protocol` | **26 / 26** | `BuildTrustBundle/v1` DSSE PAE golden vectors & key-rotation dedup, `mcp_root`, `agent_checksum`, `ContextLockV1`, `ObservedEdgeV1`, `ProofLockV1`, CycloneDX 1.6 & SPDX 3.0 EU CRA builders, **OASIS SARIF 2.1.0 emitter (47-rule catalog)**, and **`ironforge.toml` config guardrails** |
| `ironforge-cleanroom` (Gate 1) | **74 / 74** | SIMD ASCII TR39 fast-path (`1.2 GB/s`), single-walk `CleanroomRepoIndex` parallel `doctor`, MCP rug pulls, build locks + FROST seals, *Clinejection* Aho-Corasick CI quarantine, O(L) `PkgGate` + **8 `proptest` fuzzers** (arbitrary UTF-8/bytes TR39, diff canonicalization, DL metric, MCP Merkle invariance) |
| `ironforge-ledger` (Gate 2) | **74 / 74** | Parallel 7-module polyglot extraction, interned `u32` CSR Datalog (dense + `>16,384`-symbol sparse parity), 1×-BLAKE3 MinHash + adaptive LSH clones, live Git `--git-window` 5-PR split backdoor & `--git-blame-commits`, barrier weakening probes, `BULKHEAD` Kafka stitching + **8 `proptest` fuzzers** (cyclic termination, monotonicity, LSH 0% FP, TSV injectivity) |
| `ironforge-prooflock` (Gate 3) | **52 / 52** | `NO_AI_AUTHORED_SPECS` unconditional ban, CTI/`BULKHEAD` expiry guards, shared `diff_util` spec/magic diff auditors, parallel bounded-pool `MutantOracle` + adaptive subprocess polling + `8/8` parallel vacuity parity, Tier-2/3 certs + **6 `proptest` fuzzers** |
| `ironforge-cli` | **24 / 24** | End-to-end live binary tests for all 10 subcommands (`doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `verify`, `demo`, `bench`), SARIF 2.1.0 validation, live temp-Git `--git-window` 5-PR split backdoor & barrier weakening, `ironforge.toml` + `context.lock` tamper drift, and `1` vs `4` thread `bench` determinism |
| **Total Workspace** | **280 / 280** | **`28` `proptest` fuzzers · `0` warnings · `0` `unsafe` · `0` non-test `.unwrap()`/`.expect()`/`panic!`** |

### Measured Release Binary Transcript — `ironforge demo` (`24 ms` Total)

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

## `xonoxitron` Deterministic AI-Security Stack

**IRONFORGE**, **CAPLOCK**, and **BULKHEAD** each run **100% standalone** on Day 1 and compose seamlessly across the full autonomous-software lifecycle over four open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, and `KillSignal/v1` / `OCSF ObservedEdge`):

| Repository | Plane | License | Core Role |
| :--- | :--- | :---: | :--- |
| 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | Build & Merge Control Plane | Apache-2.0 | Hermetic TR39/MCP `context.lock`, cumulative $N$-PR Datalog boundary ledger, Mutant-PoC ProofLock, RFC 9591 FROST `IntentSeal/v1`, and signed EU CRA 2027 `BuildTrustBundle/v1` |
| 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | Cross-OS L7 Authority & IFC Mesh | Apache-2.0 | `3 µs` offline Biscuit capability tokens, `FIDES` `(C,I)` dynamic taint gate, `<50 ms` recursive epoch revocation, `CHeaT` tripwires, and keyless LLM inference broker |
| ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | Linux eBPF Host Containment Plane | Apache-2.0 | Verifier-safe eBPF CO-RE 64B causal flight recorder, sub-200ms Airlock Dinic min-cut, live RAM-KEV ELF reachability, JIT-LLM malware sniffer, and `<24h` atomic EU CRA forensics |

1. **`IntentSeal/v1`** — Consumes out-of-band FIDO2/FROST human quorum seals for build-control file edits, Tier-0 $N$-PR boundary waivers, and externally anchored security specs.
2. **`BuildTrustBundle/v1`** — Emits signed `in-toto` / Sigstore OCI bundles carrying Cognitive-SLSA provenance, `CAPLOCK` pinned MCP Merkle roots & Tier-0 sinks, `BULKHEAD` expected service edges & RAM-KEV symbol maps, and the **EU CRA Dec 11, 2027** compliance dossier.
3. **`LineageTaint/v1` (`16B X-Caplock-Lineage`)** — Bridged between `CAPLOCK` and `BULKHEAD` for runtime enforcement of pinned manifests.
4. **`OCSF ObservedEdge` Feedback Loop** — Ingests runtime edges and sanitized exploit reproducers from `BULKHEAD` into `ironforge-ledger` and `ironforge-prooflock` to close async-bus/reflection blind spots permanently.

Related security & bare-metal projects by [`@xonoxitron`](https://github.com/xonoxitron): [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel) · [`boresight`](https://github.com/xonoxitron/boresight) · [`metamorph`](https://github.com/xonoxitron/metamorph) · [`asmie`](https://github.com/xonoxitron/asmie) · [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio)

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
