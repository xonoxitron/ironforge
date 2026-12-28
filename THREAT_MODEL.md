# IRONFORGE Threat Model

## 1. Adversary Model (2027 Cyberpandemic Equilibrium)

IRONFORGE is designed to hold under an **adaptive, autonomous 2027 adversary**:

- **Compromised or Abliterated Coding Agents:** Local or cloud coding models operating on untrusted GitHub issues, PR comments, documentation, web pages, or poisoned MCP tool descriptions - exhibiting prompt injection, covert sabotage (*SHADE-Arena* / *SCHEMEs*), and emergent worker-verifier collusion (94%).
- **Multi-PR Sleeper Saboteurs:** Adversaries splitting a backdoor across 5–10 benign-looking PRs (code + IaC + route registration + subtle auth weakening) to evade 93% of single-diff review monitors.
- **Supply-Chain & Build-Pipeline Poisoners:** Attackers exploiting Unicode bidi/tag-character rules traps, MCP `tools/list` rug pulls, *Clinejection*-style shared CI cache poisoning, *s1ngularity*-style build hook abuse, slopsquatted packages (19.7%), and hijacked legacy packages publishing fresh malicious minor/patch versions.
- **Patch-Mirage Generators:** Autonomous repair agents producing narrow PoC-overfitted fixes (1.83× score inflation) or collusive mutant-overfitted specifications ($S_{\text{real}} \lor \Phi_{\text{rare}}$) that pass trivial unit tests while leaving the underlying vulnerability class exploitable.

---

## 2. Explicit Trust Boundaries

| Zone | Trust Level | Assets & Controls |
|---|---|---|
| **External Inputs & Plane A (Cognitive Forge)** | **Untrusted (Assume 100% Compromised)** | Issues, PRs, docs, MCP servers, coding LLMs, third-party registries, unverified diffs. Zero secrets, zero shared CI cache, zero signing keys. |
| **Out-of-Band Tier-0 Human Quorum (`IntentSeal/v1`)** | **Root Human Authority** | Physically separate FIDO2 / phone Secure Enclave hardware signers producing RFC 8785 JCS FROST $M$-of-$N$ seals for build-control edits, Tier-0 boundary waivers, and security specs. |
| **IRONFORGE TCB (~25K LoC Rust + Datalog)** | **Trusted (Deterministic, Zero-LLM)** | `intentseal-verify`, `ironforge-protocol`, `ironforge-cleanroom`, `ironforge-ledger`, `ironforge-prooflock`. Pure safe Rust (`#![forbid(unsafe_code)]`). |
| **Plane B (Privileged Release Vault)** | **Trusted Hermetic Execution** | Clean-cache deterministic rebuild, ephemeral OIDC/Sigstore signing, `BuildTrustBundle/v1` issuance. Never runs coding LLMs or untrusted Plane-A caches. |

---

## 3. Red-Team Hardening Matrix (R1–R6)

| ID | Adaptive Attack Vector | Exact IRONFORGE Countermeasure | Status |
|---|---|---|---|
| **R1** | **Pure-Diff Build-Script & Logic Laundering (Plane A → Plane B):** Embedding malicious commands inside `Makefile`, `build.rs`, `package.json`, `Dockerfile`, or `.github/workflows/**` via an otherwise valid unified diff. | `context.lock` pins a **Build-Control File Glob Lock** rejecting any Plane-A edit to build, CI, or security spec files unless accompanied by an out-of-band `IntentSeal/v1` quorum seal. All source diffs must also pass Gate 2 (`SBM/v1` + Barrier Probes) and Gate 3 (Mutant-PoC) before Plane B executes. | **Defeated** |
| **R2** | **Pre-Aged Runtime-Import Packages (`PkgGate` Bypass), Hijacked Old Packages & Local `--yolo` Defection:** Publishing a trojanized `1.0.2` under a 3-year-old package name, taking over a dormant maintainer account, or bypassing local CLI checks. | (1) **Per-Version 14-Day Quarantine** resets on *every* newly published version regardless of package history; (2) **Maintainer & Source-Repo Ownership-Drift Detection** alerts/blocks sudden publisher transfers; (3) Plane B refuses merges without CI-verified gate receipts, neutralizing local `--yolo`; (4) `CAPLOCK` + `BULKHEAD` backstop runtime payloads. | **Hardened** |
| **R3** | **Zero-New-Edge Barrier-Internal Subversion ("Ghost-in-the-Barrier"):** Keeping the `Entry → Barrier → Sink` topology intact across PRs while weakening an auth check internally (fail-open on timeout, prefix match instead of exact match, default-allow fallback). | **Content-Addressed Barrier Watch + Differential Behavioral Boundary Probes:** Any AST or policy digest mutation on a registered `Barrier` fires `barrier_mutated` in Datalog, disables auto-pass, and runs an externally locked behavioral probe matrix (cross-tenant access, malformed/expired credentials, forced IdP/cache timeout fail-closed injection, prefix/encoding fuzzing) deterministically. | **Defeated** |
| **R4** | **Async-Bus / Dynamic-Reflection Decoupling & Waiver-Fatigue Flooding:** Splitting taint across Kafka/Redis/SQL or `getattr`/reflection to hide static edges, or spamming architects with dozens of daily FIDO2 waiver prompts. | (1) `SBM/v1` tags unresolved dynamic dispatch on Tier-0 paths as `OPAQUE_ESCAPE` (blocked without explicit typed dispatch registries); (2) Ingests live `OCSF ObservedEdge` telemetry from `BULKHEAD` directly into Datalog to close async/reflection edges empirically; (3) Hard `IntentSeal/v1` waivers apply strictly to Tier-0 sinks, wildcards, and build-control files, bounding human ceremonies to **≤2–5/week**. | **Hardened** |
| **R5** | **Mutant-Overfitted Collusive Specs ($S_{\text{real}} \lor \Phi_{\text{rare}}$) & Unverified Caller Escapes:** Having an AI agent weaken acceptance specs with rare trigger escape hatches or rely on unchecked caller preconditions across FFI boundaries. | (1) **Spec Authority Gate imposes a HARD BAN on AI-authored acceptance specs** (requiring `IntentSeal/v1` human signatures, signed CTI Property Packs, verified `BULKHEAD` reproducers, or reference oracles); (2) Tier-1 `60–200` variant property-mutation oracle + Spec-Mutant Vacuity Killer (`8/8` broken-validator fault mutants) + magic-literal/rare-branch audit; (3) Runtime precondition shims enforced at unverified polyglot boundaries into optional Tier-2 `proof-crates`. | **Defeated** |
| **R6** | **SMT Proof-Rot CI Paralysis & Monolithic Solver TCB Soundness Bugs:** Stalling daily CI pipelines under Z3 timeouts or trusting ~300K LoC C++ SMT solvers inside the verification TCB. | (1) Tier-2/3 formal proofs are strictly **opt-in** on decoupled, low-churn versioned `proof-crates` (never blocking daily feature repos); (2) Heavyweight solvers (Z3/cvc5) are demoted to untrusted certificate generators; CI/admission verifies compact offline proof certificates (`Carcara`/`Alethe` or Lean 4) in milliseconds. | **Defeated** |

---

## 4. Honest Irreducible Residual Risks

IRONFORGE explicitly documents what a build-and-merge control plane **cannot** solve alone - and how the sibling planes (`CAPLOCK` and `BULKHEAD`) cover the remainder:

1. **Pure Domain Business-Logic Flaws:** Arithmetic or workflow bugs (e.g., an incorrect discount formula) that neither expand a security boundary nor violate an externally anchored security spec. *Mitigation:* Bounded financial/call caps in `CAPLOCK`.
2. **Patiently Pre-Aged, Maintainer-Clean Upstream Payloads:** Malicious code planted cleanly >14 days in advance without maintainer drift that triggers exclusively under live production inputs. *Mitigation:* Keyless brokering & taint-gated `EBDP/v1` in `CAPLOCK` + `<180 ms` Dinic min-cut containment in `BULKHEAD`.
3. **Human Social Engineering of Quorum Signers:** Cryptographic `IntentSeal/v1` proves intentional human quorum consent, not epistemic omniscience across $M$ deceived executives. *Mitigation:* WYSIWYS delta banners, behavioral anomaly flags, and FROST $M$-of-$N$ separation of duties.
4. **Non-Software-Producing Organizations:** Enterprises deploying exclusively third-party SaaS/binaries do not build source repos, though they act as procurement verifiers requiring suppliers' signed `BuildTrustBundle/v1` EU CRA dossiers while defending runtime with `CAPLOCK` and `BULKHEAD`.
