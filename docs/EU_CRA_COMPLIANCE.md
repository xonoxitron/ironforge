# EU Cyber Resilience Act (EU CRA) 2027 Compliance Mapping

**Applicable Regulation:** Regulation (EU) 2024/2847 of the European Parliament and of the Council (Cyber Resilience Act)

## Statutory Enforcement Milestones

| Date | Statutory Obligation | IRONFORGE Readiness |
|---|---|---|
| **September 11, 2026** | Mandatory **24-hour early warning** & **72-hour vulnerability notification** to ENISA/CSIRTs for actively exploited vulnerabilities and severe incidents (Article 14). | Instant Merkle ledger queries across `BuildTrustBundle/v1` artifacts + `BULKHEAD` `ObservedEdge`/reproducer loop verify affected releases and mutant-tested hotfixes in minutes. |
| **December 11, 2027** | **Full EU CRA Enforcement & CE Marking** for all Products with Digital Elements (PDEs) placed on the EU market. Non-compliance penalties up to **€15M or 2.5% of global annual turnover**. | Automated emission of signed **`BuildTrustBundle/v1`** attestations containing `eu_cra_2027_dossier`, SBOM/AI-BOM references, Cognitive-SLSA provenance, and continuous monotonic boundary-delta proofs. |

---

## Mapping IRONFORGE Gates to EU CRA Annex I Essential Requirements

| EU CRA Annex I Requirement | Statutory Objective | IRONFORGE Deterministic Control | Verifiable Evidence in `BuildTrustBundle/v1` |
|---|---|---|---|
| **Annex I, Part I (1) - Security by Design & Default** | Products must be designed, developed, and produced with an appropriate level of cybersecurity based on risks. | Gate 2 (`ironforge-ledger`) enforces monotonic security boundaries across cumulative $N$-PR histories and prevents unguarded AI copy-paste clone drift. | `eu_cra_2027_dossier.continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION"` |
| **Annex I, Part I (2)(a) - Delivered Without Known Exploitable Vulnerabilities** | Products shall be made available on the market without known exploitable vulnerabilities. | Gate 3 (`ironforge-prooflock`) runs deterministic Tier-1 Mutant-PoC differential verification (60–200 mutations) against externally anchored specs and CTI Property Packs - eliminating 1.83× fake-patch mirages. | `proof_lock.digest`, `proof_lock.verified: true`, `mutant_bypass_count: 0` |
| **Annex I, Part I (2)(c)–(e) - Access Control, Confidentiality & Integrity Protection** | Protect against unauthorized access and preserve integrity of data, commands, programs, and configurations. | Gate 1 (`ironforge-cleanroom`) seals rules files (TR39 Unicode defense), locks build/CI control files behind `IntentSeal/v1`, pins MCP `tools/list` Merkle roots, and isolates Plane-A untrusted agents from Plane-B release keys. | `cognitive_slsa.context_lock_root`, `cognitive_slsa.tr39_prompt_digest`, `caplock_handoff.intentseal_refs` |
| **Annex I, Part I (2)(f) - Minimize Attack Surface** | Limit external interfaces and eliminate unintended privileged pathways. | Gate 2 flags unratified `EXTERNAL_OR_MCP → TIER0_*` edges and unresolved `OPAQUE_ESCAPE` dynamic sinks; emits `bulkhead_handoff.expected_service_edges` for runtime enforcement. | `caplock_handoff.tier0_ebdp_sinks`, `bulkhead_handoff.expected_service_edges` |
| **Annex I, Part II (1) - Software Bill of Materials (SBOM)** | Identify and document vulnerabilities and components in a machine-readable SBOM covering at least top-level dependencies. | Plane B emits standardized CycloneDX 1.6 SBOM and SPDX 3.0 AI-BOM references alongside `pkggate_lock_digest` (14-day per-version quarantine + maintainer drift verification). | `eu_cra_2027_dossier.sbom_ref`, `eu_cra_2027_dossier.aibom_ref`, `cognitive_slsa.pkggate_lock_digest` |
| **Annex I, Part II (2) & (4) - Effective Remediation & Regular Security Testing** | Address vulnerabilities without delay and apply effective, regular security testing and reviews. | Externally anchored Spec Authority Gate + Differential Behavioral Boundary Probes on every `Barrier` mutation + continuous `BULKHEAD` reproducer verification loop. | `proof_lock` entries bound to `target_ast_digest` and `intentseal_rekor_uuid` |
| **Article 13 & Annex VII - Technical Documentation & EU Declaration of Conformity** | Maintain auditable technical documentation demonstrating conformity for 10 years / support period. | Signed `in-toto` Statement v1 (`https://ironforge.dev/BuildTrustBundle/v1`) anchored to Sigstore/Rekor transparency logs (`rekor_uuid`) for immutable third-party procurement & regulator verification. | Complete `BuildTrustBundle/v1` OCI attestation + `eu_cra_2027_dossier.rekor_uuid` |

---

## Canonical `eu_cra_2027_dossier` Block Inside `BuildTrustBundle/v1`

```json
{
  "eu_cra_2027_dossier": {
    "regulation": "EU-2024-2847",
    "sbom_ref": "cyclonedx-1.6://blake3:aa12...",
    "aibom_ref": "spdx-3.0-ai://blake3:bb34...",
    "continuous_boundary_delta": "MONOTONIC_ZERO_UNRATIFIED_EXPANSION",
    "rekor_uuid": "24296fb24b8ad77a..."
  }
}
```

## Procurement & Third-Party Verification Workflow

Organizations that consume third-party software (including non-software-producing enterprises) can verify supplier releases offline using IRONFORGE without trusting supplier dashboards:

1. Fetch the release's OCI attestation (`BuildTrustBundle/v1`).
2. Verify the Sigstore / Ed25519 signature and Rekor transparency inclusion proof.
3. Confirm `proof_lock.verified == true`, `continuous_boundary_delta == "MONOTONIC_ZERO_UNRATIFIED_EXPANSION"`, and valid `intentseal_refs` for any ratified Tier-0 waivers.
4. Forward `caplock_handoff` to `CAPLOCK` and `bulkhead_handoff` to `BULKHEAD` to enforce build-verified invariants at runtime.
