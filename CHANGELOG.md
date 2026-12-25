# Changelog

All notable changes to **IRONFORGE** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- **Protocol #1 (`crates/intentseal-verify`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`):**
  - RFC 8785 JCS canonicalization, `IntentSeal/v1` verification across `ED25519_SINGLE`, `ED25519_THRESHOLD_MULTISIG`, and real RFC 9591 2-of-3 `FROST_ED25519_SHA512`, plus strict expiry/clock-skew/origin/quorum/tier enforcement.
- **Canonical Wire Contracts & EU CRA 2027 (`crates/ironforge-protocol`):**
  - `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 signing/verification, `mcp_root`, `agent_checksum`), `ContextLockV1`, `SbmManifestV1`, `ObservedEdgeV1` (OCSF NDJSON), `ProofLockV1` (`NO_AI_AUTHORED_SPECS`), CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM, and EU CRA Annex I compliance evaluator.
- **Gate 1 — Hermetic Context & Two-Plane CI Cleanroom (`crates/ironforge-cleanroom`):**
  - TR39 Unicode Tag/Bidi/zero-width/homoglyph/Markdown-image sanitizer, BLAKE3 Merkle `context.lock` pinner, MCP `tools/list` rug-pull detector, hardened build-control diff lock with `IntentSeal/v1` out-of-band Tier-0 verification, *Clinejection* Two-Plane CI quarantine auditor, and per-version 14-day `PkgGate` slopsquatting/typosquatting/maintainer-drift/`postinstall` inspector.
- **Gate 2 — Cumulative $N$-PR Security-Boundary Ledger (`crates/ironforge-ledger`):**
  - Polyglot `SBM/v1` extractor (Python, TypeScript/JS, Rust, Go, OpenAPI, Terraform, Kubernetes YAML), pure-Rust stratified semi-naive fixed-point Datalog engine + Soufflé `.dl`/`.facts` exporter, cumulative $N$-PR delta vs $C_{\text{anchor}}$ defeating 5-PR split backdoors, `BULKHEAD` `ObservedEdgeV1` runtime stitching, normalized $k$-shingle MinHash + Jaccard clone-family AuthZ-drift detection, and 6-principal differential behavioral boundary probes.
- **Gate 3 — Externally-Anchored Adversarial Proof-Gate (`crates/ironforge-prooflock`):**
  - Spec Authority Gate enforcing `NO_AI_AUTHORED_SPECS` across all 4 authorized roots (`IntentSeal/v1`, signed CTI packs, verified `BULKHEAD` reproducers, deterministic reference oracles), magic-literal & overfitted patch diff auditor, Tier-1 `60–200` variant `ChaCha20Rng` property-mutation differential oracle across 9 property classes, `8/8` Spec-Mutant Vacuity Killer, and Ed25519-signed `proof.lock` + offline Tier-2/3 formal certificate verifier.
- **Enterprise CLI & Realistic Fixtures (`crates/ironforge-cli`, `examples/`):**
  - Single static `ironforge` binary with Molten-Steel `owo-colors` UX and global `--json` across all 9 subcommands (`doctor`, `lock`, `scan`, `verify-patch`, `bundle`, `seal`, `cra-report`, `verify`, `demo`), plus `examples/vulnerable_repo/` and `examples/clean_repo/`.
- **Governance, CI/CD & Containers:**
  - `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/EU_CRA_COMPLIANCE.md`, `docs/GETTING_STARTED.md`, `docs/assets/logo.svg`, `.github/workflows/{ci,release,security-audit}.yml`, `deny.toml`, `Makefile`, multi-stage `Dockerfile`, and Plane-A/Plane-B `docker-compose.yml`.
