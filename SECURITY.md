# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.5.x` (`main`) | Yes | Active production release security maintenance (`v0.5.0`) |
| `< 0.5.0` | No | Upgrade to `v0.5.0` |

## Scope of the IRONFORGE Trusted Computing Base (TCB)

Security vulnerabilities in any of the following components are treated as **Critical / High** priority:

- **`intentseal-verify`**: Signature forgery, RFC 8785 JCS canonicalization ambiguity, FROST quorum threshold bypass, replay/expiry bypass.
- **`ironforge-cleanroom`**: TR39 Unicode evasion (bidi/tag/invisible characters surviving sanitization), build-control glob lock bypass, MCP `tools/list` Merkle collision/bypass, `PkgGate` per-version quarantine bypass, Plane-A → Plane-B diff smuggling.
- **`ironforge-ledger`**: Fixed-point Datalog soundness bugs, cumulative $N$-PR boundary-expansion false negatives, sibling clone authz drift bypass, barrier-digest watch bypass.
- **`ironforge-prooflock`**: Spec Authority Gate bypass (allowing AI-authored acceptance specs), vacuity check evasion, Mutant-PoC oracle escape, `BuildTrustBundle/v1` attestation forgery.

## Reporting a Vulnerability

**Do NOT open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via:
1. **GitHub Private Vulnerability Reporting** *(preferred)*: [https://github.com/xonoxitron/ironforge/security/advisories/new](https://github.com/xonoxitron/ironforge/security/advisories/new)
2. **Direct Maintainer Contact:** Contact [`@xonoxitron`](https://github.com/xonoxitron) privately via GitHub.

Please include:
1. Affected crate(s), commit SHA or version, and reproduction steps
2. Minimal proof-of-concept input (e.g., crafted diff, `context.lock`, `IntentSeal/v1` JSON, or `SBM/v1` fixture)
3. Assessed impact against [THREAT_MODEL.md](THREAT_MODEL.md) (e.g., R1–R6)

## Response & EU CRA Disclosure SLAs

In alignment with **Regulation (EU) 2024/2847 (EU Cyber Resilience Act, Article 14)**:
- **Acknowledgment:** Within **24 hours** of receipt
- **Initial Triage & Severity Rating:** Within **72 hours**
- **Actively Exploited Vulnerability Early Warning:** Within **24 hours** to affected downstream consumers and applicable CSIRTs/ENISA where required
- **Coordinated Patch & Advisory:** Target **7–14 days** for Critical/High TCB flaws, accompanied by a deterministic regression test in `ironforge-prooflock`
