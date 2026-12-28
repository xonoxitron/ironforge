# IRONFORGE Architecture

## 1. Design Philosophy & Core Invariants

IRONFORGE is a **build-and-merge security control plane** engineered for high-velocity autonomous software factories (100k+ LOC/day AI-assisted development). Its architecture obeys four non-negotiable engineering invariants:

1. **Zero Runtime LLMs in the Trusted Computing Base (TCB):** Every accept/reject decision—cleanroom integrity, cumulative $N$-PR boundary expansion, sibling clone drift, barrier probe verification, mutant-PoC execution, and `BuildTrustBundle/v1` issuance—is 100% deterministic. Coding LLMs operate exclusively upstream in untrusted sandboxes.
2. **100% Safe, Pure-Rust Core (`#![forbid(unsafe_code)]`):** The entire workspace compiles natively with standard `cargo` on Linux/macOS/Windows without requiring external C compilers (`clang`) or proprietary kernel modules.
3. **Pure-Rust Deterministic Fixed-Point Datalog + `.dl` Soufflé Export:** Cumulative $N$-PR trust-boundary reasoning executes inside an embedded semi-naive/fixed-point pure-Rust Datalog solver in `ironforge-ledger`, ensuring deterministic, zero-external-dependency execution in CI and local developer environments while supporting lossless `.dl` export for external Soufflé audits and fleet-scale analysis.
4. **Strict Plane-A / Plane-B Privilege Separation:** Untrusted AI coding sessions run in Plane A with zero production secrets, zero signing credentials, and zero shared writeable CI caches. Only a pure typed unified diff may cross the Plane-A exit membrane into Plane B, where deterministic gates execute before hermetic rebuild and cryptographic signing.

---

## 2. Two-Plane & Three-Gate System Topology

```mermaid
flowchart LR
    subgraph PA["Plane A: Untrusted Cognitive Forge"]
        A1["AI Coding Agents / MCP Tools / Untrusted Dependencies"]
        A2["Zero Secrets · Zero Shared CI Cache · Read-Only Context"]
    end

    subgraph TCB["IRONFORGE Deterministic Rust TCB (~25K LoC · 0% Runtime LLM)"]
        G1["Gate 1: ironforge-cleanroom\ncontext.lock + TR39 + PkgGate + Build Lock"]
        G2["Gate 2: ironforge-ledger\nSBM/v1 + Fixed-Point Datalog + Barrier Probes"]
        G3["Gate 3: ironforge-prooflock\nSpec Authority + Tier-1 Mutant-PoC + proof.lock"]
        IV["intentseal-verify (#![no_std])\nJCS + Ed25519 / FROST M-of-N"]
        G1 --> G2 --> G3
        IV -.-> G1
        IV -.-> G2
        IV -.-> G3
    end

    subgraph PB["Plane B: Privileged Release Vault"]
        B1["Hermetic Rebuild (Clean Cache)"]
        B2["BuildTrustBundle/v1 + EU CRA 2027 Dossier"]
        B1 --> B2
    end

    PA -->|"Pure Typed Unified Diff"| G1
    G3 -->|"All Gates Verified"| PB
```

---

## 3. Crate Dependency Graph & TCB Boundaries

```mermaid
flowchart TD
    CLI["ironforge-cli (bin: ironforge)"]
    CLN["ironforge-cleanroom (Gate 1)"]
    LDG["ironforge-ledger (Gate 2)"]
    PRF["ironforge-prooflock (Gate 3)"]
    PRT["ironforge-protocol (Wire Schemas & JCS)"]
    ISV["intentseal-verify (#![no_std] + alloc)"]

    CLI --> CLN
    CLI --> LDG
    CLI --> PRF
    CLI --> PRT
    CLN --> PRT
    LDG --> PRT
    PRF --> PRT
    PRT --> ISV
```

### Crate Responsibilities

| Crate | TCB Role | Key Primitives |
|---|---|---|
| `intentseal-verify` | Shared Protocol #1 cryptographic verifier (`#![no_std]` + `alloc`) | Bulk-slice RFC 8785 JCS canonicalization, native SIMD `#![no_std]` BLAKE3, `IntentSeal/v1` envelope validation, Ed25519 & FROST $M$-of-$N$ signature verification, timestamp & nonce checks, tier/action matching. |
| `ironforge-protocol` | Canonical data contracts, DSSE, SARIF 2.1.0, config & EU CRA 2027 builders | `context.lock`, `SBM/v1` (incl. `SBM_BARRIER_CAISSON_LANGSEC_GUARD`, `SBM_BARRIER_CAISSON_C7_DECLASSIFIER`, and `SbmManifestV1::merge_external_sbm`), `proof.lock`, `BuildTrustBundle/v1` (`in-toto` + DSSE v1.0 + additive optional `sbom_digest` + `CaplockHandoff::insert_caisson_declassifier_pin`), deterministic UUIDv5 CycloneDX 1.6 SBOM + strict `validate()`/`is_valid_purl`, SPDX 3.0 AI-BOM, EU CRA 2027 evaluator, OASIS SARIF 2.1.0 (`sarif.rs`), `ironforge.toml` (`config.rs`), multi-core SIMD BLAKE3 (`blake3/rayon`). |
| `ironforge-cleanroom` | Gate 1: Hermetic Context & Build Cleanroom | Fused SWAR + SIMD BLAKE3 TR39 Unicode sanitizer (`2.65 GB/s` clean, `58.6 MB/s` hostile, 1.6 KiB L1 O(1) confusable page tables), single-walk parallel `CleanroomRepoIndex`, MCP `tools/list` Merkle pinning, build-control glob lock (`Makefile`, `build.rs`, workflows, `package.json`, `ironforge.toml`, `specs/security/**`), zero-copy `PkgGate` (npm, PyPI, Cargo, `go.mod` + SRI/SHA-256 hashes), Plane-A/B diff membrane & *Clinejection* CI analyzer. |
| `ironforge-ledger` | Gate 2: Cumulative $N$-PR Boundary Ledger | Modular multi-core `SBM/v1` extractor (Python, TS/JS, Go, Rust, Java/Kotlin Spring & JAX-RS, C/C++, Terraform/K8s/IAM, OpenAPI/MCP) with cross-file import/alias symbol resolver (`imports.rs`), external `CAISSON` `SBM/v1` ingestion (`DatalogEngine::ingest_external_sbm`), two-level BLAKE3 incremental cache (`cache.rs`, `3.60 ms` warm), borrowed-token MinHash + adaptive LSH clones, Flat-CSR active-subgraph node-major bit-parallel + sink-pull Datalog (`6.64 ms`) + Soufflé `.dl` export, `--git-window`, barrier watcher & 6-principal probes, `BULKHEAD` `ObservedEdge` ingestion. |
| `ironforge-prooflock` | Gate 3: Adversarial Proof-Gate & Offline `proof.lock` Verifier | Spec Authority Gate (**hard ban on AI-authored specs**; supports signed `BORESIGHT` `xonoxitron.ironforge.cti-pack.v1` `SignedCtiPack`), shared `diff_util` spec/magic diff auditors, reusable pipe-drainer subprocess & opt-in `PersistentSubprocessPatchTarget` NDJSON worker pool (`4.15 ms` worker / `27.62 ms` spawn across 200 mutants), parallel `8/8` Spec-Mutant Vacuity Killer, and offline Tier-2/3 `proof.lock` certificate verification (`alethe-carcara-v1`, `autoverus-v1`, `vert-wasm-bmc-v1`, `lean4-export-v1`, `caisson-dual-lineage-v1`). |
| `ironforge-cli` | Operator & CI UX | Single static `ironforge` binary supporting `doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `sbom`, `verify`, `demo`, and `bench` with deterministic exit codes, `--json`, OASIS SARIF 2.1.0, GFM Markdown PR summaries (`--format markdown` / `--markdown-out`), `--diff-base`, `--extra-sbm`, `--caisson-declassifier`, `--caisson-manifest`, `--sbom-out`, `--cache-dir`, `--git-window`, and `ironforge.toml`. |

---

## 4. Core Wire & Artifact Contracts

### 4.1 `context.lock` (`ironforge.context.lock/v1`)
Committed at the repository root in RFC 8785 JCS canonical form. Pins:
- Sanitized AI rules files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, etc.) with BLAKE3 digests after TR39 stripping.
- `build_control_files` glob lock requiring out-of-band `IntentSeal/v1` on any mutation.
- Remote/local MCP servers with `tools_list_merkle_root` BLAKE3 digests and `I_UNTRUSTED` taint defaults.
- Allowed coding model digests (OpenSSF Model Signing / Rekor log references).
- `pkggate_policy` enforcing per-version 14-day minimum age, trusted publishers, maintainer-drift alerts, and zero-network `postinstall` isolation.

### 4.2 Security-Boundary Manifest (`SBM/v1`) & Datalog Relations
The embedded fixed-point Datalog engine evaluates the exact canonical relations exported to Soufflé `.dl`:
- `entry(id, trust_zone, route, file)`
- `barrier(id, kind, ast_digest, policy_digest)`
- `sink(id, tier, resource, iac_arn)`
- `flows_guarded(e, b, s, source_kind)` (`static` | `otel_runtime`)
- `flows_unguarded(e, s, source_kind)`
- `clone_family(fn_id, family_hash, has_barrier)`
- `anchor_unguarded(e, s)` and `anchor_barrier(id, ast_digest, policy_digest)`

Derived blocking invariants:
1. **`boundary_expansion(e, s, tier)`** — New unguarded path from `EXTERNAL_OR_MCP` to `TIER0_IAM`, `TIER0_SECRET`, `TIER0_EXEC`, or `TIER0_BILLING` accumulated across $N$ commits since $C_{\text{anchor}}$.
2. **`clone_authz_drift(fn_missing, family_hash)`** — Unguarded function belonging to a clone family where $\ge 2$ and $\ge 80\%$ of siblings enforce an authorization barrier.
3. **`barrier_mutated(b, old_digest, new_digest)`** — Content-addressed digest mutation on a registered `Barrier`, triggering mandatory Differential Behavioral Boundary Probes to catch zero-new-edge auth weakening.

### 4.3 `proof.lock` (`ironforge.proof.lock/v1`)
Records verifiable proof entries under `spec_authority_policy: "NO_AI_AUTHORED_SPECS"`, binding each target's `target_ast_digest` to its externally anchored `spec_origin` (including human FROST `IntentSeal/v1`, operator-signed `BORESIGHT` `xonoxitron.ironforge.cti-pack.v1` `SignedCtiPack`, `BULKHEAD` sanitized reproducers, or deterministic reference oracles), vacuity kill ratio, magic-literal audit status, Tier-1 mutant-PoC bypass count (`0` required), and optional Tier-2/3 offline certificate digest (`alethe-carcara-v1`, `autoverus-v1`, `vert-wasm-bmc-v1`, `lean4-export-v1`, or `caisson-dual-lineage-v1`).

### 4.4 `BuildTrustBundle/v1` (`https://in-toto.io/Statement/v1`)
Signed Plane-B release attestation consumed by:
- **`CAPLOCK`** (`caplock_handoff`): `pinned_mcp_manifests` (natively carrying both MCP `tools/list` BLAKE3 roots and `caisson://declassifier/<id>` C7 zero-import WASI declassifier digests), `tier0_ebdp_sinks`, `intentseal_refs`.
- **`BULKHEAD`** (`bulkhead_handoff`): `elf_build_ids`, `shared_daemon_profile`, `expected_service_edges`, `kev_symbol_map`, `symbol_digest_map_oci`.
- **EU CRA 2027 Compliance Portals** (`eu_cra_2027_dossier`): `EU-2024-2847`, CycloneDX 1.6 SBOM ref, SPDX 3.0 AI-BOM ref, `continuous_boundary_delta`, Rekor UUID.

---

## 5. Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🔥 IRONFORGE`** is Pillar 1 (Pre-Deploy Build, Supply-Chain & Merge Control Plane) of the Unified 9-Pillar `xonoxitron` Cybersecurity Suite. Each pillar runs 100% standalone on Day 1 with 0% functional overlap; `⚡ ASMIE` (`v0.5.0`), `🎯 BORESIGHT` (`v0.6.0`), `💀 METAMORPH` (`v3.2.0`), and `🛡️ BOUNTY-REPORT-STUDIO` (`v1.3.0`) operate strictly outside the zero-LLM deterministic Rust defense TCB (`🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`). See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel, Authorized Offense & Disclosure (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
        BRS["🛡️ BOUNTY-REPORT-STUDIO (v1.3.0, MIT) - Zero-Dep Offline Bug Bounty & Disclosure Workbench"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.1.1, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.1.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"KEV-Enriched SARIF 2.1.0"| BRS
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL
    OP -->|"IntentSeal/v1 (Silicon eFuse / SL5 Locks)"| SW

    SW -->|"ironforge.toml / caplock.toml / bulkhead-hardening.toml"| IF
    SW -->|"Starter LangSec .csn Guards"| CS
    SW -->|"caplock.toml & T4 Landlock Profiles"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

---

## 6. Latency & CI Overhead Budget

| Stage | Target p50 | Target p95 | Production Tax |
|---|---:|---:|---:|
| Local `context.lock` check | 0.18 ms | 0.45 ms | 0.00% |
| `ironforge doctor` / `scan --window 30d` | 45 s | 3.5 min | 0.00% |
| Incremental PR `SBM/v1` + Datalog + Clones | 1.8 s | 6.5 s | 0.00% |
| Differential Behavioral Boundary Probes | 4.0 s | 15.0 s | 0.00% |
| Tier-1 Mutant-PoC Gate (60–200 mutations) | 18 s | 55 s | 0.00% |
| Optional Tier-2/3 Offline `proof.lock` Check | 14 ms | 80 ms | 0.00% |
| **Combined CI Budget (Feature / Security PR)** | **`<8 s`** | **`25–70 s`** | **`0.00%`** |
