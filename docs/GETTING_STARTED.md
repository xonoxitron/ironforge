# Getting Started with IRONFORGE

IRONFORGE compiles and runs **100% natively in safe Rust** with zero external `souffle` binaries, zero C compilers (`clang`), zero LLM API keys, and zero kernel drivers.

---

## 1. Prerequisites

- **Rust toolchain:** Rust 1.85+ (tested on `rustc 1.96.0`, edition 2021)
- **Git:** `git 2.30+`
- *(Optional)* **Docker / Docker Compose** for Plane-A / Plane-B container isolation demos

---

## 2. Build & Verify Locally

```bash
git clone https://github.com/xonoxitron/ironforge.git
cd ironforge

# Verify workspace compilation, lints, and tests
cargo check --workspace
cargo test --workspace

# Build the optimized static CLI binary
cargo build --release --bin ironforge
./target/release/ironforge --help
```

Or use the provided `Makefile`:

```bash
make check
make test
make release
```

---

## 3. Five-Minute Observe-Only Quickstart

IRONFORGE is designed to deliver immediate ground-truth risk visibility in under five minutes without breaking existing workflows:

### Step 0 — Run the Live Post-Human Software Factory Demo
See all 3 gates (Cleanroom, Cumulative N-PR Datalog Ledger, ProofLock) and signed Plane-B `BuildTrustBundle/v1` + EU CRA 2027 attestation in action in under 50 ms:

```bash
./target/release/ironforge demo
```

### Step 1 — Run `ironforge doctor`
Audit your repository for upstream AI supply-chain hazards:
- Invisible Unicode TR39 traps (`BIDI_OVERRIDE`, Unicode Tag characters `U+E0000..U+E007F`, zero-width joiners) in `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or prompts
- Unpinned remote MCP server configurations
- *Clinejection*-class shared CI cache and unsafe workflow triggers
- Unlocked build-control files (`Makefile`, `build.rs`, `.github/workflows/**`, `package.json`, `pyproject.toml`)
- Newly published dependencies violating the 14-day per-version `PkgGate` quarantine

```bash
./target/release/ironforge doctor examples/vulnerable_repo
./target/release/ironforge doctor examples/clean_repo
```

### Step 2 — Run `ironforge scan`
Inspect cumulative $N$-PR security-boundary drift, unguarded sibling copy-paste clones, `BULKHEAD` `ObservedEdgeV1` runtime telemetry, and 6-principal behavioral boundary probes:

```bash
./target/release/ironforge scan examples/clean_repo
./target/release/ironforge scan examples/vulnerable_repo
```

### Step 3 — Pin & Verify `context.lock`
Generate or verify a canonical RFC 8785 JCS `context.lock` with BLAKE3 Merkle roots:

```bash
./target/release/ironforge lock examples/clean_repo --verify
```

### Step 4 — Verify & Emit Signed `BuildTrustBundle/v1` + EU CRA 2027 Report
Run unified Gate 1 + Gate 2 checks, verify a patch with Gate 3 (`verify-patch`), sign an `in-toto` DSSE v1.0 `BuildTrustBundle/v1`, and emit the EU CRA 2027 dossier:

```bash
./target/release/ironforge verify examples/clean_repo
./target/release/ironforge verify-patch --mutations 100 --out-prooflock /tmp/proof.lock.json
./target/release/ironforge seal init --scheme ed25519 --out /tmp/plane-b.json --out-pubkey /tmp/plane-b.pub
./target/release/ironforge bundle create \
  --repo examples/clean_repo \
  --subject oci://registry.acme/payments-api:v4.12.0 \
  --subject-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --sign-key /tmp/plane-b.json \
  --proof-lock /tmp/proof.lock.json \
  --out /tmp/build-trust-bundle.dsse.json
./target/release/ironforge bundle verify /tmp/build-trust-bundle.dsse.json --pubkey /tmp/plane-b.pub
./target/release/ironforge cra-report --repo examples/clean_repo --bundle /tmp/build-trust-bundle.dsse.json --pubkey /tmp/plane-b.pub --out /tmp/eu-cra
```

---

## 4. Enterprise Workflows: Diff-Aware CI, Deterministic CycloneDX 1.6 SBOM, PR Markdown, SARIF 2.1.0 & Warm Cache

### Diff-Aware Incremental PR CI + Sticky Markdown Summary + SARIF 2.1.0
Run `ironforge verify --diff-base <REF>` in PR CI so legacy debt in untouched files never blocks a clean PR, while any new cumulative Tier-0 flow, barrier weakening, clone AuthZ drift, or unsealed build-control file mutation blocks merge—emitting SARIF 2.1.0, a sticky GitHub-Flavored Markdown PR summary (`$GITHUB_STEP_SUMMARY`), and a deterministic CycloneDX 1.6 SBOM in a single pass:

```yaml
- name: IRONFORGE Diff-Aware Gates 1 + 2 Verification
  run: |
    ironforge verify . \
      --diff-base origin/main \
      --sarif ironforge.sarif \
      --markdown-out "$GITHUB_STEP_SUMMARY" \
      --sbom-out sbom.cyclonedx-1.6.json
- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ironforge.sarif
```

### Deterministic CycloneDX 1.6 SBOM Generation & Verification (`ironforge sbom`)
Generate reproducible CycloneDX 1.6 SBOMs across `Cargo.lock`/`Cargo.toml`, `package-lock.json`/`package.json`, `requirements*.txt`/`pyproject.toml`, and `go.mod` with cryptographic `SHA-256`/`SHA-512` lockfile hashes and strict schema/PURL/dependency verification:

```bash
./target/release/ironforge sbom . --deterministic --out sbom.cyclonedx-1.6.json
./target/release/ironforge sbom --verify sbom.cyclonedx-1.6.json --json
```

### Incremental BLAKE3 Extraction Cache (`--cache-dir` / `--no-cache`)
`ironforge scan` and `ironforge verify` automatically use a two-level BLAKE3 content-addressed binary cache (`.ironforge/cache`, symlink- and tamper-hardened, falling back cleanly on read-only workspaces) for sub-4 ms warm rescans. Pass `--cache-dir <PATH>` to share a CI cache directory or `--no-cache` to force a cold scan.

### Live Git-History Multi-Commit Window Scanning (`--git-window`)
Catch 5-PR split backdoors and zero-new-edge auth weakening directly on any live Git repository without temporary checkouts (`git ls-tree` + single-pipe `cat-file --batch` in memory):

```bash
# Scan cumulative delta from main to HEAD and blame offending commits on violation
ironforge scan . --git-window main..HEAD --git-blame-commits --sarif scan.sarif

# Or scan a rolling 30-day lookback window
ironforge scan . --git-anchor-days 30 --git-blame-commits
```

> **GitHub Actions Note:** Use `fetch-depth: 0` on `actions/checkout` so Git history back to `<base_ref>` is available locally.

### Declarative `ironforge.toml` Configuration (Sealed by `context.lock`)
Create an `ironforge.toml` (`schema_version = 1`, `deny_unknown_fields`) at your repository root. Because `ironforge.toml` is pinned in `DEFAULT_BUILD_CONTROL_GLOBS`, any coding agent attempting to silently weaken `PkgGate` age floors or allowlist rogue packages is blocked by Gate 1 unless authorized by an out-of-band `IntentSeal/v1`:

```toml
schema_version = 1

[cleanroom]
strict = false
require_context_lock = true
extra_build_control_globs = ["deploy/helm/**"]

[pkggate]
per_version_min_age_days = 14
require_trusted_publisher = true
alert_on_maintainer_drift = true
allowlisted_packages = ["@acme/internal-auth"]

[prooflock]
default_mutations = 120
subprocess_timeout_ms = 2000
```

### Built-in Multi-Core Benchmark Suite (`ironforge bench`)
Reproduce IRONFORGE's release hot-path performance or gate CI against performance regressions:

```bash
./target/release/ironforge bench
./target/release/ironforge bench --json > bench-baseline.json
./target/release/ironforge bench --baseline bench-baseline.json --fail-on-regression 15 --json
```

---

## 5. Two-Plane CI Quarantine with Docker Compose

The included [`docker-compose.yml`](../docker-compose.yml) demonstrates strict Plane-A / Plane-B separation:

- **`plane-a-forge`**: Read-only root filesystem, `network_mode: none`, `cap_drop: [ALL]`, zero secrets, outputting only a pure unified diff into a bounded exchange volume.
- **`plane-b-verifier`**: Reads the workspace read-only and runs `ironforge verify /workspace/examples/clean_repo` to demonstrate hermetic Gate 1 + Gate 2 verification.

```bash
docker compose run --rm plane-b-verifier
```

---

## 6. Composing the Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🔥 IRONFORGE`** runs **100% standalone** on Day 1, and composes natively with all sibling repositories across the 9-pillar suite (`⚡ ASMIE`, `🎯 BORESIGHT`, `💀 METAMORPH`, `🛡️ BOUNTY-REPORT-STUDIO`, `🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`) over open wire contracts with zero runtime LLMs in any blocking path (see the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 complete recipes):

- **`🎯 BORESIGHT` (Pillar 0B - Offline Threat Intelligence & Enrichment) & `🛡️ BOUNTY-REPORT-STUDIO` (Pillar 0D - Disclosure Workbench):**
  - Enrich IRONFORGE SARIF 2.1.0 or deterministic CycloneDX 1.6 SBOM artifacts offline against CISA KEV, 6.3K+ CVEs, and 15.3K+ HackerOne precedents, or import SARIF directly into redacted disclosure dossiers:
    ```bash
    ironforge verify . --sarif /tmp/if.sarif && boresight enrich /tmp/if.sarif --fail-on kev
    bounty-studio import-sarif /tmp/if.sarif --program hackerone -o /tmp/draft.json
    ```
  - Operator-signed `BORESIGHT` CTI property packs (`xonoxitron.ironforge.cti-pack.v1`) feed directly into IRONFORGE Gate 3 (`SignedCtiPack`) while strictly preserving `NO_AI_AUTHORED_SPECS`.
- **`🏗️ CAISSON` (Pillar 2 - Watertight LangSec Parser & Wasm Sandbox Foundry):**
  - Fold `CAISSON` AST-extracted C/C++ `SBM/v1` manifests (`CAISSON_LANGSEC_GUARD` / `CAISSON_C7_DECLASSIFIER`) directly into IRONFORGE Gate 2 Datalog evaluation:
    ```bash
    ironforge scan . --extra-sbm dist/caisson-c7.sbm.json --json
    ```
  - Pin `CAISSON`-compiled zero-import C7 WASI declassifiers into `BuildTrustBundle/v1` (`caplock_handoff.pinned_mcp_manifests["caisson://declassifier/<id>"]`) without changing the wire schema:
    ```bash
    ironforge bundle create \
      --repo examples/clean_repo \
      --subject oci://registry.acme/payments-api:v4.12.0 \
      --subject-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
      --sign-key /tmp/plane-b.json \
      --caisson-declassifier json-c7-v1=blake3:<64-hex> \
      --out /tmp/build-trust-bundle.dsse.json
    ```
  - Verify `CAISSON` offline dual-lineage formal certificates (`certificate_format: "caisson-dual-lineage-v1"`) natively in Gate 3 `proof.lock`.
- **`IntentSeal/v1`** (`crates/intentseal-verify`): Supply out-of-band FIDO2/FROST quorum seals when intentionally editing locked build/CI files, ratifying a new Tier-0 boundary anchor $C_{\text{anchor}}$, or anchoring security specifications.
- **`🔐 CAPLOCK` (Pillar 3 - Cross-OS L7 Capability & IFC Mesh):** Consume `predicate.caplock_handoff` from `BuildTrustBundle/v1` to pin live MCP `tools/list` BLAKE3 roots, `caisson://declassifier/<id>` C7 declassifier digests, and default-deny Tier-0 `EBDP/v1` sinks.
- **`⚓ BULKHEAD` (Pillar 4 - Linux eBPF Host Containment Plane):** Consume `predicate.bulkhead_handoff` to pre-seed expected service edges, multi-tenant `shared_daemon_profile` immutability weights, and RAM-KEV symbol maps; stream `OCSF ObservedEdgeV1` records back into `ironforge-ledger` to close async-bus and dynamic-reflection edges.
- **`🧱 SHEARWALL` (Pillar 5 - Silicon-to-Supercluster Dynamic Hardening Engine):** Synthesize conflict-free `ironforge.toml` policies from live target snapshots (`shearwall export --format suite`) and verify 55-regulation coverage offline with `shearwall-bridge`.
