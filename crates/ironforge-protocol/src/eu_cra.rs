//! CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM, and EU Cyber Resilience Act (EU CRA 2027) compliance
//! dossier & report builders.

use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::bundle::{BuildTrustBundleStatement, EuCra2027Dossier};
use crate::context_lock::ContextLockV1;
use crate::digest::{blake3_digest, is_valid_prefixed_digest, BLAKE3_PREFIX};
use crate::error::ProtocolError;

/// Statutory regulation identifier for the EU Cyber Resilience Act (Dec 11, 2027 full enforcement).
pub const EU_CRA_REGULATION_ID: &str = "EU-2024-2847";

/// CycloneDX format identifier.
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";

/// CycloneDX specification version emitted by IRONFORGE.
pub const CYCLONEDX_SPEC_VERSION: &str = "1.6";

/// SPDX 3.0.1 JSON-LD context URI for AI-BOM exports.
pub const SPDX_3_0_CONTEXT_URI: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";

/// Canonical monotonic boundary-delta verdict (zero unratified Tier-0 expansion).
pub const CONTINUOUS_BOUNDARY_DELTA_MONOTONIC: &str = "MONOTONIC_ZERO_UNRATIFIED_EXPANSION";

/// Boundary-delta verdict when Tier-0 expansion was explicitly ratified by an `IntentSeal/v1` quorum.
pub const CONTINUOUS_BOUNDARY_DELTA_WAIVED: &str = "INTENTSEAL_QUORUM_WAIVED";

/// Boundary-delta verdict when an unratified Tier-0 expansion was detected.
pub const CONTINUOUS_BOUNDARY_DELTA_VIOLATION: &str = "UNRATIFIED_EXPANSION_DETECTED";

// ============================================================================
// CycloneDX 1.6 SBOM Builder
// ============================================================================

/// Machine-readable CycloneDX 1.6 Software Bill of Materials (EU CRA Annex I, Part II(1)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDx16Sbom {
    /// Fixed format marker (`"CycloneDX"`).
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    /// Fixed specification version (`"1.6"`).
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    /// Unique BOM URN (`"urn:uuid:<uuid>"`).
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    /// Monotonic BOM revision counter.
    pub version: u32,
    /// Generation metadata, tooling, and root application component.
    pub metadata: CycloneDxMetadata,
    /// Dependency components verified by `PkgGate`.
    #[serde(default)]
    pub components: Vec<CycloneDxComponent>,
    /// IRONFORGE compliance properties (`eu_cra.regulation`, `pkggate.min_age_days`, etc.).
    #[serde(default)]
    pub properties: Vec<CycloneDxProperty>,
}

/// CycloneDX 1.6 `metadata` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxMetadata {
    /// RFC 3339 UTC timestamp of BOM generation.
    pub timestamp: String,
    /// Tooling that produced this BOM.
    pub tools: Vec<CycloneDxTool>,
    /// Root product/application component being attested.
    pub component: CycloneDxComponent,
}

/// CycloneDX 1.6 generator tool descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxTool {
    /// Tool vendor or organization.
    pub vendor: String,
    /// Tool binary/crate name.
    pub name: String,
    /// Tool semantic version.
    pub version: String,
}

/// CycloneDX 1.6 software component entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxComponent {
    /// Component type (`"application"`, `"library"`, `"container"`, etc.).
    #[serde(rename = "type")]
    pub component_type: String,
    /// Component name.
    pub name: String,
    /// Component version string.
    pub version: String,
    /// Package URL (`purl`), e.g. `"pkg:cargo/blake3@1.8.9"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Cryptographic hashes of the component artifact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CycloneDxHash>,
    /// Component-scoped key-value properties (e.g., `pkggate:age_days`, `pkggate:trusted_publisher`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

/// CycloneDX 1.6 hash entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxHash {
    /// Hash algorithm name (e.g., `"SHA-256"`, `"BLAKE3"`).
    pub alg: String,
    /// Lowercase hexadecimal digest bytes.
    pub content: String,
}

/// CycloneDX 1.6 key-value property pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycloneDxProperty {
    /// Property key.
    pub name: String,
    /// Property value.
    pub value: String,
}

/// Fluent builder producing deterministic [`CycloneDx16Sbom`] documents.
#[derive(Debug, Clone)]
pub struct CycloneDx16Builder {
    serial_number: String,
    timestamp: String,
    root_component: CycloneDxComponent,
    components: Vec<CycloneDxComponent>,
    properties: Vec<CycloneDxProperty>,
}

impl CycloneDx16Builder {
    /// Starts a new CycloneDX 1.6 SBOM builder for the given root product.
    #[must_use]
    pub fn new(
        product_name: impl Into<String>,
        product_version: impl Into<String>,
        timestamp_rfc3339: impl Into<String>,
        serial_uuid: impl Into<String>,
    ) -> Self {
        let serial_raw = serial_uuid.into();
        let serial_number = if serial_raw.starts_with("urn:uuid:") {
            serial_raw
        } else {
            format!("urn:uuid:{serial_raw}")
        };
        Self {
            serial_number,
            timestamp: timestamp_rfc3339.into(),
            root_component: CycloneDxComponent {
                component_type: "application".to_string(),
                name: product_name.into(),
                version: product_version.into(),
                purl: None,
                hashes: Vec::new(),
                properties: Vec::new(),
            },
            components: Vec::new(),
            properties: vec![CycloneDxProperty {
                name: "ironforge:regulation".to_string(),
                value: EU_CRA_REGULATION_ID.to_string(),
            }],
        }
    }

    /// Sets the root component's `purl`.
    #[must_use]
    pub fn with_root_purl(mut self, purl: impl Into<String>) -> Self {
        self.root_component.purl = Some(purl.into());
        self
    }

    /// Appends a verified dependency component to the SBOM.
    #[must_use]
    pub fn add_component(mut self, component: CycloneDxComponent) -> Self {
        self.components.push(component);
        self
    }

    /// Appends a top-level IRONFORGE property to the SBOM.
    #[must_use]
    pub fn add_property(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.properties.push(CycloneDxProperty {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Finalizes the [`CycloneDx16Sbom`] with components deterministically sorted by `(name, version, purl)`.
    #[must_use]
    pub fn build(mut self) -> CycloneDx16Sbom {
        self.components.sort_by(|a, b| {
            (&a.name, &a.version, &a.purl, &a.component_type).cmp(&(
                &b.name,
                &b.version,
                &b.purl,
                &b.component_type,
            ))
        });
        CycloneDx16Sbom {
            bom_format: CYCLONEDX_BOM_FORMAT.to_string(),
            spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
            serial_number: self.serial_number,
            version: 1,
            metadata: CycloneDxMetadata {
                timestamp: self.timestamp,
                tools: vec![CycloneDxTool {
                    vendor: "IRONFORGE".to_string(),
                    name: "ironforge-protocol".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
                component: self.root_component,
            },
            components: self.components,
            properties: self.properties,
        }
    }
}

impl CycloneDx16Sbom {
    /// Serializes this CycloneDX 1.6 SBOM into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes the canonical `EuCra2027Dossier::sbom_ref` URI:
    /// `"cyclonedx-1.6://blake3:<64-lowercase-hex>"`.
    pub fn sbom_ref(&self) -> Result<String, ProtocolError> {
        let jcs = self.to_canonical_jcs()?;
        Ok(format!("cyclonedx-1.6://{}", blake3_digest(jcs.as_bytes())))
    }
}

// ============================================================================
// SPDX 3.0 AI-BOM Builder
// ============================================================================

/// SPDX 3.0 AI Profile Bill of Materials capturing coding models, MCP roots, and TR39 prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spdx30AiBom {
    /// JSON-LD context URI (`"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"`).
    #[serde(rename = "@context")]
    pub context: String,
    /// Document SPDX identifier URI.
    #[serde(rename = "spdxId")]
    pub spdx_id: String,
    /// SPDX 3.0 document type (`"SpdxDocument"`).
    #[serde(rename = "type")]
    pub doc_type: String,
    /// Document name.
    pub name: String,
    /// Creation metadata.
    #[serde(rename = "creationInfo")]
    pub creation_info: Spdx30CreationInfo,
    /// `"blake3:<64-hex>"` root digest of the pinned `context.lock`.
    pub context_lock_root: String,
    /// `"blake3:<64-hex>"` digest of TR39-sanitized rules/prompt inputs.
    pub tr39_prompt_digest: String,
    /// AI models (`ai_AIPackage`) authorized during software creation.
    #[serde(default)]
    pub ai_packages: Vec<Spdx30AiPackage>,
    /// Pinned MCP tool surfaces (`software_Package`) available to coding agents.
    #[serde(default)]
    pub mcp_tools: Vec<Spdx30McpToolElement>,
    /// Applicable statutory regulation identifier (`"EU-2024-2847"`).
    pub regulation: String,
}

/// SPDX 3.0 `creationInfo` metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spdx30CreationInfo {
    /// SPDX specification version (`"3.0.1"`).
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    /// RFC 3339 UTC timestamp.
    pub created: String,
    /// Tool/agent identifier that created the AI-BOM.
    #[serde(rename = "createdUsing")]
    pub created_using: Vec<String>,
}

/// SPDX 3.0 AI Profile (`ai_AIPackage`) entry describing an authorized coding model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spdx30AiPackage {
    /// Element SPDX ID.
    #[serde(rename = "spdxId")]
    pub spdx_id: String,
    /// SPDX 3.0 AI profile element type (`"ai_AIPackage"`).
    #[serde(rename = "type")]
    pub element_type: String,
    /// Model provider or local OCI registry class.
    pub provider: String,
    /// Content-addressed model identifier (`"anthropic:claude-opus-5.5@sha256:..."`).
    pub model_id: String,
    /// OpenSSF Model Signing / Rekor provenance bundle reference.
    pub openssf_oms_bundle: String,
    /// Autonomy classification (`"PLANE_A_UNTRUSTED_SANDBOX"`).
    pub autonomy_type: String,
}

/// SPDX 3.0 element pinning a Model Context Protocol (MCP) server manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spdx30McpToolElement {
    /// Element SPDX ID.
    #[serde(rename = "spdxId")]
    pub spdx_id: String,
    /// MCP server URI (e.g., `"mcp://github-readonly"`).
    pub name: String,
    /// SPIFFE workload identity.
    pub spiffe_id: String,
    /// `"blake3:<64-hex>"` Merkle root of pinned `tools/list`.
    pub tools_list_merkle_root: String,
    /// Taint classification assigned to tool responses.
    pub allowed_data_taint: String,
}

/// Fluent builder producing deterministic [`Spdx30AiBom`] documents.
#[derive(Debug, Clone)]
pub struct Spdx30AiBomBuilder {
    spdx_id: String,
    name: String,
    created: String,
    context_lock_root: String,
    tr39_prompt_digest: String,
    ai_packages: Vec<Spdx30AiPackage>,
    mcp_tools: Vec<Spdx30McpToolElement>,
}

impl Spdx30AiBomBuilder {
    /// Creates a new SPDX 3.0 AI-BOM builder.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        document_namespace_id: impl Into<String>,
        created_rfc3339: impl Into<String>,
        context_lock_root: impl Into<String>,
        tr39_prompt_digest: impl Into<String>,
    ) -> Self {
        Self {
            spdx_id: document_namespace_id.into(),
            name: name.into(),
            created: created_rfc3339.into(),
            context_lock_root: context_lock_root.into(),
            tr39_prompt_digest: tr39_prompt_digest.into(),
            ai_packages: Vec::new(),
            mcp_tools: Vec::new(),
        }
    }

    /// Populates AI models and pinned MCP servers directly from a [`ContextLockV1`] document.
    #[must_use]
    pub fn from_context_lock(
        name: impl Into<String>,
        document_namespace_id: impl Into<String>,
        created_rfc3339: impl Into<String>,
        context_lock: &ContextLockV1,
        tr39_prompt_digest: impl Into<String>,
    ) -> Self {
        let mut builder = Self::new(
            name,
            document_namespace_id,
            created_rfc3339,
            context_lock.repo_root_digest.clone(),
            tr39_prompt_digest,
        );
        let mut sorted_models: Vec<_> = context_lock.coding_models.iter().collect();
        sorted_models.sort_by(|a, b| (&a.model_id, &a.provider).cmp(&(&b.model_id, &b.provider)));
        for (idx, model) in sorted_models.into_iter().enumerate() {
            builder = builder.add_ai_package(Spdx30AiPackage {
                spdx_id: format!("urn:spdx:ironforge:ai-model:{idx}"),
                element_type: "ai_AIPackage".to_string(),
                provider: model.provider.clone(),
                model_id: model.model_id.clone(),
                openssf_oms_bundle: model.openssf_oms_bundle.clone(),
                autonomy_type: "PLANE_A_UNTRUSTED_SANDBOX".to_string(),
            });
        }
        let mut sorted_mcps: Vec<_> = context_lock.mcp_servers.iter().collect();
        sorted_mcps.sort_by(|a, b| (&a.name, &a.spiffe_id).cmp(&(&b.name, &b.spiffe_id)));
        for (idx, mcp) in sorted_mcps.into_iter().enumerate() {
            builder = builder.add_mcp_tool(Spdx30McpToolElement {
                spdx_id: format!("urn:spdx:ironforge:mcp-tool:{idx}"),
                name: mcp.name.clone(),
                spiffe_id: mcp.spiffe_id.clone(),
                tools_list_merkle_root: mcp.tools_list_merkle_root.clone(),
                allowed_data_taint: mcp.allowed_data_taint.clone(),
            });
        }
        builder
    }

    /// Appends an authorized AI coding model package.
    #[must_use]
    pub fn add_ai_package(mut self, pkg: Spdx30AiPackage) -> Self {
        self.ai_packages.push(pkg);
        self
    }

    /// Appends a pinned MCP tool surface.
    #[must_use]
    pub fn add_mcp_tool(mut self, tool: Spdx30McpToolElement) -> Self {
        self.mcp_tools.push(tool);
        self
    }

    /// Finalizes the [`Spdx30AiBom`] with deterministic element ordering.
    #[must_use]
    pub fn build(mut self) -> Spdx30AiBom {
        self.ai_packages
            .sort_by(|a, b| (&a.model_id, &a.provider).cmp(&(&b.model_id, &b.provider)));
        self.mcp_tools
            .sort_by(|a, b| (&a.name, &a.spiffe_id).cmp(&(&b.name, &b.spiffe_id)));
        Spdx30AiBom {
            context: SPDX_3_0_CONTEXT_URI.to_string(),
            spdx_id: self.spdx_id,
            doc_type: "SpdxDocument".to_string(),
            name: self.name,
            creation_info: Spdx30CreationInfo {
                spec_version: "3.0.1".to_string(),
                created: self.created,
                created_using: vec![format!("ironforge-protocol/{}", env!("CARGO_PKG_VERSION"))],
            },
            context_lock_root: self.context_lock_root,
            tr39_prompt_digest: self.tr39_prompt_digest,
            ai_packages: self.ai_packages,
            mcp_tools: self.mcp_tools,
            regulation: EU_CRA_REGULATION_ID.to_string(),
        }
    }
}

impl Spdx30AiBom {
    /// Serializes this SPDX 3.0 AI-BOM into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes the canonical `EuCra2027Dossier::aibom_ref` URI:
    /// `"spdx-3.0-ai://blake3:<64-lowercase-hex>"`.
    pub fn aibom_ref(&self) -> Result<String, ProtocolError> {
        let jcs = self.to_canonical_jcs()?;
        Ok(format!("spdx-3.0-ai://{}", blake3_digest(jcs.as_bytes())))
    }
}

// ============================================================================
// EU CRA 2027 Dossier & Annex I Compliance Report Evaluator
// ============================================================================

/// Builds a canonical [`EuCra2027Dossier`] directly from a CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM,
/// continuous boundary-delta verdict, and Rekor transparency log UUID.
pub fn build_eu_cra_dossier(
    sbom: &CycloneDx16Sbom,
    aibom: &Spdx30AiBom,
    continuous_boundary_delta: impl Into<String>,
    rekor_uuid: impl Into<String>,
) -> Result<EuCra2027Dossier, ProtocolError> {
    Ok(EuCra2027Dossier {
        regulation: EU_CRA_REGULATION_ID.to_string(),
        sbom_ref: sbom.sbom_ref()?,
        aibom_ref: aibom.aibom_ref()?,
        continuous_boundary_delta: continuous_boundary_delta.into(),
        rekor_uuid: rekor_uuid.into(),
    })
}

/// Deterministic pass/fail audit record for one EU CRA Annex I / Article 13 statutory obligation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCraAnnexICheck {
    /// Statutory clause reference (e.g., `"Annex I, Part I (1)"`).
    pub clause: String,
    /// Concise statutory requirement title.
    pub requirement: String,
    /// Whether the release attestation satisfies this deterministic control.
    pub passed: bool,
    /// Evidence field(s) or diagnostic note backing the verdict.
    pub evidence: String,
}

/// Machine-readable EU CRA Dec 11, 2027 CE-marking readiness report derived from a
/// [`BuildTrustBundleStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCraComplianceReport {
    /// Statutory regulation identifier (`"EU-2024-2847"`).
    pub regulation: String,
    /// Primary subject artifact attested by the bundle.
    pub subject_name: String,
    /// `"blake3:<64-hex>"` digest of the evaluated `BuildTrustBundle/v1` statement.
    pub bundle_digest: String,
    /// `true` iff every deterministic Annex I & Article 13 check passed.
    pub ce_marking_ready: bool,
    /// Individual statutory checks mapped to IRONFORGE Gates 1–3.
    pub checks: Vec<EuCraAnnexICheck>,
}

/// Evaluates a [`BuildTrustBundleStatement`] against every EU CRA 2027 Annex I and Article 13
/// requirement documented in `docs/EU_CRA_COMPLIANCE.md`.
pub fn evaluate_eu_cra_compliance(
    statement: &BuildTrustBundleStatement,
) -> Result<EuCraComplianceReport, ProtocolError> {
    crate::bundle::validate_statement(statement)?;
    let bundle_digest = crate::bundle::compute_bundle_digest(statement)?;
    let pred = &statement.predicate;
    let dossier = &pred.eu_cra_2027_dossier;

    let boundary_ok = matches!(
        dossier.continuous_boundary_delta.as_str(),
        CONTINUOUS_BOUNDARY_DELTA_MONOTONIC | CONTINUOUS_BOUNDARY_DELTA_WAIVED
    );
    let proof_ok = pred
        .proof_lock
        .as_ref()
        .is_some_and(|p| p.verified && is_valid_prefixed_digest(&p.digest, BLAKE3_PREFIX));
    let cleanroom_ok =
        is_valid_prefixed_digest(&pred.cognitive_slsa.context_lock_root, BLAKE3_PREFIX)
            && is_valid_prefixed_digest(&pred.cognitive_slsa.tr39_prompt_digest, BLAKE3_PREFIX)
            && is_valid_prefixed_digest(&pred.cognitive_slsa.plane_a_diff_digest, BLAKE3_PREFIX);
    let attack_surface_ok = !pred.bulkhead_handoff.expected_service_edges.is_empty()
        || !pred.caplock_handoff.tier0_ebdp_sinks.is_empty();
    let sbom_ok = dossier
        .sbom_ref
        .strip_prefix("cyclonedx-1.6://")
        .is_some_and(|d| is_valid_prefixed_digest(d, BLAKE3_PREFIX))
        && dossier
            .aibom_ref
            .strip_prefix("spdx-3.0-ai://")
            .is_some_and(|d| is_valid_prefixed_digest(d, BLAKE3_PREFIX))
        && is_valid_prefixed_digest(&pred.cognitive_slsa.pkggate_lock_digest, BLAKE3_PREFIX);
    let doc_ok = dossier.regulation == EU_CRA_REGULATION_ID && !dossier.rekor_uuid.is_empty();

    let checks = vec![
        EuCraAnnexICheck {
            clause: "Annex I, Part I (1)".to_string(),
            requirement: "Security by Design & Default (Monotonic N-PR Boundary)".to_string(),
            passed: boundary_ok,
            evidence: format!(
                "continuous_boundary_delta={}",
                dossier.continuous_boundary_delta
            ),
        },
        EuCraAnnexICheck {
            clause: "Annex I, Part I (2)(a)".to_string(),
            requirement: "Delivered Without Known Exploitable Vulnerabilities (ProofLock)"
                .to_string(),
            passed: proof_ok,
            evidence: match &pred.proof_lock {
                Some(p) => format!("proof_lock.verified={}, digest={}", p.verified, p.digest),
                None => "proof_lock absent".to_string(),
            },
        },
        EuCraAnnexICheck {
            clause: "Annex I, Part I (2)(c)-(e)".to_string(),
            requirement: "Access Control, Confidentiality & Integrity (Cleanroom + Cognitive-SLSA)"
                .to_string(),
            passed: cleanroom_ok,
            evidence: format!(
                "context_lock_root={}, tr39_prompt_digest={}",
                pred.cognitive_slsa.context_lock_root, pred.cognitive_slsa.tr39_prompt_digest
            ),
        },
        EuCraAnnexICheck {
            clause: "Annex I, Part I (2)(f)".to_string(),
            requirement: "Minimize Attack Surface (Expected Edges & Tier-0 EBDP Sinks)".to_string(),
            passed: attack_surface_ok,
            evidence: format!(
                "expected_service_edges={}, tier0_ebdp_sinks={}",
                pred.bulkhead_handoff.expected_service_edges.len(),
                pred.caplock_handoff.tier0_ebdp_sinks.len()
            ),
        },
        EuCraAnnexICheck {
            clause: "Annex I, Part II (1)".to_string(),
            requirement: "Machine-Readable SBOM (CycloneDX 1.6) & AI-BOM (SPDX 3.0)".to_string(),
            passed: sbom_ok,
            evidence: format!(
                "sbom_ref={}, aibom_ref={}",
                dossier.sbom_ref, dossier.aibom_ref
            ),
        },
        EuCraAnnexICheck {
            clause: "Article 13 & Annex VII".to_string(),
            requirement: "Auditable Technical Documentation & Transparency Log Anchor".to_string(),
            passed: doc_ok,
            evidence: format!(
                "regulation={}, rekor_uuid={}",
                dossier.regulation, dossier.rekor_uuid
            ),
        },
    ];

    let ce_marking_ready = checks.iter().all(|c| c.passed);
    let subject_name = statement
        .subject
        .first()
        .map_or_else(String::new, |s| s.name.clone());

    Ok(EuCraComplianceReport {
        regulation: EU_CRA_REGULATION_ID.to_string(),
        subject_name,
        bundle_digest,
        ce_marking_ready,
        checks,
    })
}
