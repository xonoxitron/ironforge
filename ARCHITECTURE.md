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
| `intentseal-verify` | Shared Protocol #1 cryptographic verifier (`#![no_std]` + `alloc`) | RFC 8785 JCS canonicalization, `IntentSeal/v1` envelope validation, Ed25519 & FROST $M$-of-$N$ signature verification, timestamp & nonce checks, tier/action matching. |
| `ironforge-protocol` | Canonical data contracts, DSSE & EU CRA 2027 builders | `context.lock`, `SBM/v1` (`Entry`, `Barrier`, `Sink`, `CloneFamily`, `ObservedEdge`), `proof.lock`, `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 signing/verification), CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM, EU CRA 2027 compliance evaluator, BLAKE3 Merkle roots. |
| `ironforge-cleanroom` | Gate 1: Hermetic Context & Build Cleanroom | Unicode TR39 sanitizer (rejecting bidi overrides, Unicode tag characters, zero-width joiners, external Markdown image exfil URIs), MCP `tools/list` Merkle pinning, build-control file glob lock (`Makefile`, `build.rs`, workflows, `package.json`, `specs/security/**`), per-version 14-day `PkgGate` + maintainer ownership-drift checks, Plane-A/B diff membrane & *Clinejection* CI cache analyzer. |
| `ironforge-ledger` | Gate 2: Cumulative $N$-PR Boundary Ledger | Multi-language `SBM/v1` extraction (Python, TS/JS, Go, Rust, Terraform/K8s/IAM, OpenAPI/MCP), normalized AST clone-family fingerprinting, pure-Rust deterministic fixed-point Datalog engine + Soufflé `.dl` export, rolling delta $\Delta_{\text{boundary}}(C_{\text{anchor}} \to C_t)$, sibling clone authz drift (`>=80%` guarded siblings), content-addressed barrier watcher & differential behavioral boundary probes, `BULKHEAD` `ObservedEdge` ingestion. |
| `ironforge-prooflock` | Gate 3: Adversarial Proof-Gate & Offline `proof.lock` Verifier | Spec Authority Gate (**hard ban on AI-authored specs**—accepts only `IntentSeal/v1` human specs, signed CTI Property Packs, verified `BULKHEAD` reproducers, or deterministic reference oracles), Tier-1 zero-LLM Mutant-PoC differential oracle (`60–200` deterministic variants across 9 property classes), Spec-Mutant Vacuity Killer (`8/8` intentional broken-validator fault mutants targeting 100% kill + magic-literal overfit audit), and optional Tier-2/3 offline `proof.lock` certificate verification (`alethe-carcara-v1`, `autoverus-v1`, `vert-wasm-bmc-v1`, `lean4-export-v1`). Plane-B `BuildTrustBundle/v1` DSSE signing and EU CRA 2027 report generation live in `ironforge-protocol` and `ironforge-cli`. |
| `ironforge-cli` | Operator & CI UX | Single static `ironforge` binary supporting `doctor`, `lock`, `scan`, `verify-patch`, `bundle` (`create`/`verify`), `seal` (`init`/`sign`/`verify`), `cra-report`, `verify`, and `demo` subcommands with deterministic exit codes and global `--json` / Molten-Steel human output modes. |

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
Records verifiable proof entries under `spec_authority_policy: "NO_AI_AUTHORED_SPECS"`, binding each target's `target_ast_digest` to its externally anchored `spec_origin`, vacuity kill ratio, magic-literal audit status, Tier-1 mutant-PoC bypass count (`0` required), and optional Tier-2/3 offline certificate digest (`alethe-carcara-v1` / Lean 4).

### 4.4 `BuildTrustBundle/v1` (`https://in-toto.io/Statement/v1`)
Signed Plane-B release attestation consumed by:
- **`CAPLOCK`** (`caplock_handoff`): `pinned_mcp_manifests`, `tier0_ebdp_sinks`, `intentseal_refs`.
- **`BULKHEAD`** (`bulkhead_handoff`): `elf_build_ids`, `shared_daemon_profile`, `expected_service_edges`, `kev_symbol_map`, `symbol_digest_map_oci`.
- **EU CRA 2027 Compliance Portals** (`eu_cra_2027_dossier`): `EU-2024-2847`, CycloneDX 1.6 SBOM ref, SPDX 3.0 AI-BOM ref, `continuous_boundary_delta`, Rekor UUID.

---

## 5. Latency & CI Overhead Budget

| Stage | Target p50 | Target p95 | Production Tax |
|---|---:|---:|---:|
| Local `context.lock` check | 0.18 ms | 0.45 ms | 0.00% |
| `ironforge doctor` / `scan --window 30d` | 45 s | 3.5 min | 0.00% |
| Incremental PR `SBM/v1` + Datalog + Clones | 1.8 s | 6.5 s | 0.00% |
| Differential Behavioral Boundary Probes | 4.0 s | 15.0 s | 0.00% |
| Tier-1 Mutant-PoC Gate (60–200 mutations) | 18 s | 55 s | 0.00% |
| Optional Tier-2/3 Offline `proof.lock` Check | 14 ms | 80 ms | 0.00% |
| **Combined CI Budget (Feature / Security PR)** | **`<8 s`** | **`25–70 s`** | **`0.00%`** |
