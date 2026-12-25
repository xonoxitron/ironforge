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
git clone https://github.com/ironforge-sec/ironforge.git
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

## 4. Two-Plane CI Quarantine with Docker Compose

The included [`docker-compose.yml`](../docker-compose.yml) demonstrates strict Plane-A / Plane-B separation:

- **`plane-a-forge`**: Read-only root filesystem, `network_mode: none`, `cap_drop: [ALL]`, zero secrets, outputting only a pure unified diff into a bounded exchange volume.
- **`plane-b-verifier`**: Reads the workspace read-only and runs `ironforge verify /workspace/examples/clean_repo` to demonstrate hermetic Gate 1 + Gate 2 verification.

```bash
docker compose run --rm plane-b-verifier
```

---

## 5. Integrating With CAPLOCK & BULKHEAD

IRONFORGE runs 100% standalone, and interoperates natively over open Apache-2.0 wire contracts:

- **`IntentSeal/v1`** (`crates/intentseal-verify`): Supply out-of-band FIDO2/FROST quorum seals when intentionally editing locked build/CI files, ratifying a new Tier-0 boundary anchor $C_{\text{anchor}}$, or anchoring security specifications.
- **`CAPLOCK` handoff**: Consume `predicate.caplock_handoff` from `BuildTrustBundle/v1` to pin live MCP `tools/list` BLAKE3 roots and default-deny Tier-0 `EBDP/v1` sinks.
- **`BULKHEAD` handoff**: Consume `predicate.bulkhead_handoff` to pre-seed expected service edges, multi-tenant `shared_daemon_profile` immutability weights, and RAM-KEV symbol maps; stream `OCSF ObservedEdge` records back into `ironforge-ledger` to close async-bus and dynamic-reflection edges.
