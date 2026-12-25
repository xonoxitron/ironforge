//! Security-Boundary Manifest (`SBM/v1`) and OCSF `ObservedEdge` (`ocsf.bulkhead.observed_edge/v1`)
//! wire schemas shared between `BULKHEAD` and `IRONFORGE` Gate 2 (`ironforge-ledger`).

use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{blake3_digest, is_valid_lowercase_hex};
use crate::error::ProtocolError;

/// Canonical schema identifier for `SBM/v1` (Security-Boundary Manifest).
pub const SBM_SCHEMA_V1: &str = "ironforge.sbm/v1";

/// Canonical schema identifier for `BULKHEAD` → `IRONFORGE` OCSF `ObservedEdge` telemetry.
pub const OCSF_OBSERVED_EDGE_SCHEMA_V1: &str = "ocsf.bulkhead.observed_edge/v1";

/// Canonical OCSF specification version emitted in `ObservedEdge` records.
pub const OCSF_VERSION_V1_3_0: &str = "1.3.0";

/// OCSF Process Activity class UID.
pub const OCSF_CLASS_PROCESS_ACTIVITY: u32 = 1007;

/// OCSF Detection Finding class UID.
pub const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;

/// OCSF Network Activity class UID.
pub const OCSF_CLASS_NETWORK_ACTIVITY: u32 = 4001;

/// Exact sink classification emitted inside `BULKHEAD` OCSF `ObservedEdge` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedSinkKind {
    /// Outbound or inbound TLS-encrypted network stream.
    #[serde(rename = "NETWORK_TLS")]
    NetworkTls,
    /// Plain TCP network socket.
    #[serde(rename = "NETWORK_TCP")]
    NetworkTcp,
    /// Sensitive file read access.
    #[serde(rename = "FILE_READ")]
    FileRead,
    /// Sensitive file write mutation.
    #[serde(rename = "FILE_WRITE")]
    FileWrite,
    /// Local IPC pipe or Unix domain socket edge.
    #[serde(rename = "IPC_PIPE")]
    IpcPipe,
    /// Anonymous `memfd` execution or fileless JIT code invocation.
    #[serde(rename = "MEMFD_EXEC")]
    MemfdExec,
    /// Cloud control-plane or metadata API invocation.
    #[serde(rename = "CLOUD_API")]
    CloudApi,
    /// Asynchronous message bus (Kafka, Redis, NATS, SQS) edge closing static blind spots.
    #[serde(rename = "ASYNC_BUS")]
    AsyncBus,
}

/// OCSF `ObservedEdge` JSON schema streamed from `BULKHEAD` into `IRONFORGE`'s Datalog ledger.
///
/// Field names and serialization match the canonical OCSF `ObservedEdge` v1 wire contract (`ARCHITECTURE.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEdge {
    /// Must equal [`OCSF_OBSERVED_EDGE_SCHEMA_V1`] (`"ocsf.bulkhead.observed_edge/v1"`).
    pub schema: String,
    /// OCSF schema version (canonical: `"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF event class UID (`4001` Network, `1007` Process, or `2004` Detection Finding).
    pub class_uid: u32,
    /// 32-character lowercase hex OpenTelemetry `trace_id`.
    pub trace_id: String,
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// SPIFFE workload identity of the reporting `BULKHEAD` node.
    pub node_spiffe_id: String,
    /// Source process path or executable name.
    pub source_proc: String,
    /// Optional GNU ELF build ID of the source binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_elf_build_id: Option<String>,
    /// Optional route or entrypoint hint extracted from TLS/HTTP telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry_hint: Option<String>,
    /// Observed destination sink URI (`tls://...`, `file:...`, `kafka://...`, etc.).
    pub sink_uri: String,
    /// Classification of the observed sink.
    pub sink_kind: ObservedSinkKind,
    /// Optional 32-character lowercase hex `X-Caplock-Lineage` tag if observed on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// 32-bit `FIDES` confidentiality compartment bitmask observed on the causal edge.
    pub taint_c: u32,
    /// 16-bit `FIDES` integrity lattice bitmask observed on the causal edge.
    pub taint_i: u16,
    /// Aggregated edge count (enables 60–80% on-node SIEM compression).
    pub count: u64,
    /// First observation timestamp in Unix milliseconds.
    pub first_seen_ms: u64,
    /// Most recent observation timestamp in Unix milliseconds (`>= first_seen_ms`).
    pub last_seen_ms: u64,
    /// Whether this runtime edge matched the `BuildTrustBundle/v1` expected baseline.
    pub matches_bundle_baseline: bool,
    /// Optional sanitized exploit/incident reproducer reference forwarded to Gate 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_ref: Option<String>,
}

/// Type alias matching the versioned wire contract name `ObservedEdgeV1`.
pub type ObservedEdgeV1 = ObservedEdge;

impl ObservedEdge {
    /// Validates required schema, hex formatting (`trace_id`, optional `lineage_hex`),
    /// timestamps, and aggregation counter invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != OCSF_OBSERVED_EDGE_SCHEMA_V1 {
            return Err(ProtocolError::InvalidSchema {
                expected: OCSF_OBSERVED_EDGE_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if !is_valid_lowercase_hex(&self.trace_id, 32) {
            return Err(ProtocolError::InvalidHexField {
                field: "trace_id",
                expected_len: 32,
                actual: self.trace_id.clone(),
            });
        }
        if let Some(ref lineage) = self.lineage_hex {
            if !is_valid_lowercase_hex(lineage, 32) {
                return Err(ProtocolError::InvalidHexField {
                    field: "lineage_hex",
                    expected_len: 32,
                    actual: lineage.clone(),
                });
            }
        }
        if self.source_proc.is_empty() || self.sink_uri.is_empty() {
            return Err(ProtocolError::InvalidObservedEdge(
                "source_proc and sink_uri must be non-empty",
            ));
        }
        if self.count == 0 {
            return Err(ProtocolError::InvalidObservedEdge(
                "aggregated edge count must be >= 1",
            ));
        }
        if self.last_seen_ms < self.first_seen_ms {
            return Err(ProtocolError::InvalidObservedEdge(
                "last_seen_ms must be >= first_seen_ms",
            ));
        }
        Ok(())
    }

    /// Serializes this edge into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }
}

/// Parses either a JSON array or newline-delimited JSON (NDJSON) stream of [`ObservedEdge`] records
/// and validates each record.
pub fn parse_observed_edges(input: &str) -> Result<Vec<ObservedEdge>, ProtocolError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let edges: Vec<ObservedEdge> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed)?
    } else {
        let mut out = Vec::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            out.push(serde_json::from_str::<ObservedEdge>(line)?);
        }
        out
    };
    for edge in &edges {
        edge.validate()?;
    }
    Ok(edges)
}

/// Encodes a slice of [`ObservedEdge`] records into canonical NDJSON (one JCS JSON object per line).
pub fn encode_observed_edges_ndjson(edges: &[ObservedEdge]) -> Result<String, ProtocolError> {
    let mut out = String::new();
    for edge in edges {
        edge.validate()?;
        out.push_str(&edge.to_canonical_jcs()?);
        out.push('\n');
    }
    Ok(out)
}

/// Provenance source of a flow edge inside `SBM/v1` and Soufflé Datalog relations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowSourceKind {
    /// Statically extracted from source AST, OpenAPI/GraphQL/MCP, or IaC manifests.
    #[serde(rename = "static")]
    Static,
    /// Empirically stitched from `BULKHEAD` OCSF `ObservedEdge` runtime telemetry.
    #[serde(rename = "otel_runtime")]
    OtelRuntime,
}

/// Privilege tier of a security-boundary sink in `SBM/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkTier {
    /// Cloud IAM, RBAC, or identity privilege-escalation sink.
    #[serde(rename = "TIER0_IAM")]
    Tier0Iam,
    /// Secret store, KMS, vault, or signing key sink.
    #[serde(rename = "TIER0_SECRET")]
    Tier0Secret,
    /// Arbitrary command, shell, container, or `memfd` execution sink.
    #[serde(rename = "TIER0_EXEC")]
    Tier0Exec,
    /// Financial ledger, refund, payout, or billing mutation sink.
    #[serde(rename = "TIER0_BILLING")]
    Tier0Billing,
    /// Non-Tier-0 standard sink.
    #[serde(rename = "TIER1_STANDARD")]
    Tier1Standard,
}

impl SinkTier {
    /// Returns the canonical Soufflé Datalog symbol string for this sink tier.
    #[must_use]
    pub const fn as_datalog_symbol(self) -> &'static str {
        match self {
            Self::Tier0Iam => "TIER0_IAM",
            Self::Tier0Secret => "TIER0_SECRET",
            Self::Tier0Exec => "TIER0_EXEC",
            Self::Tier0Billing => "TIER0_BILLING",
            Self::Tier1Standard => "TIER1_STANDARD",
        }
    }

    /// Returns `true` if this sink tier requires an out-of-band `IntentSeal/v1` waiver on expansion.
    #[must_use]
    pub const fn is_tier0(self) -> bool {
        !matches!(self, Self::Tier1Standard)
    }
}

/// Entrypoint relation: `entry(id, trust_zone, route, file)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmEntry {
    /// Unique entrypoint identifier.
    pub id: String,
    /// Trust zone (e.g., `"EXTERNAL_OR_MCP"`, `"INTERNAL_MESH"`).
    pub trust_zone: String,
    /// Route, RPC method, or MCP tool name.
    pub route: String,
    /// Repository-relative source file path.
    pub file: String,
}

/// Security barrier relation: `barrier(id, kind, ast_digest, policy_digest)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmBarrier {
    /// Unique barrier identifier (e.g., `"barrier::authz::verify_tenant_scope"`).
    pub id: String,
    /// Barrier kind (e.g., `"AUTHZ_MIDDLEWARE"`, `"TENANT_SCOPE_CHECK"`, `"IAM_CONDITION"`).
    pub kind: String,
    /// `"blake3:<64-hex>"` content-addressed digest of the barrier's normalized AST.
    pub ast_digest: String,
    /// `"blake3:<64-hex>"` digest of any associated policy/config artifact.
    pub policy_digest: String,
}

/// Security sink relation: `sink(id, tier, resource, iac_arn)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmSink {
    /// Unique sink identifier.
    pub id: String,
    /// Sink privilege tier.
    pub tier: SinkTier,
    /// Resource URI or operation name.
    pub resource: String,
    /// Associated IaC ARN, Kubernetes RBAC resource, or empty string if code-only.
    pub iac_arn: String,
}

/// Guarded flow relation: `flows_guarded(entry_id, barrier_id, sink_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmGuardedFlow {
    /// Source entrypoint identifier.
    pub entry_id: String,
    /// Interposed barrier identifier.
    pub barrier_id: String,
    /// Destination sink identifier.
    pub sink_id: String,
    /// Whether extracted statically or stitched from runtime telemetry.
    pub source_kind: FlowSourceKind,
}

/// Unguarded flow relation: `flows_unguarded(entry_id, sink_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmUnguardedFlow {
    /// Source entrypoint identifier.
    pub entry_id: String,
    /// Destination sink identifier.
    pub sink_id: String,
    /// Whether extracted statically or stitched from runtime telemetry.
    pub source_kind: FlowSourceKind,
}

/// Normalized AST clone-family membership: `clone_family(fn_id, family_hash, has_barrier)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmCloneFamily {
    /// Function or handler identifier.
    pub fn_id: String,
    /// Normalized AST MinHash / BLAKE3 family digest.
    pub family_hash: String,
    /// Whether this sibling enforces an authorization barrier.
    pub has_barrier: bool,
}

/// Dynamic reflection or opaque dispatch construct flagged on sensitive paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmOpaqueEscape {
    /// Unique escape identifier.
    pub id: String,
    /// Source file path.
    pub file: String,
    /// 1-indexed line number in `file`.
    pub line: u32,
    /// Dynamic construct snippet (e.g., `"getattr(handler, action)"`, `"eval(...)"`).
    pub expression: String,
    /// Optional inferred target sink hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_hint: Option<String>,
}

/// Complete polyglot Security-Boundary Manifest (`SBM/v1`) emitted by `ironforge-ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbmManifestV1 {
    /// Must equal [`SBM_SCHEMA_V1`] (`"ironforge.sbm/v1"`).
    pub schema: String,
    /// Git commit SHA represented by this manifest.
    pub commit_sha: String,
    /// Discovered trust-zone entrypoints.
    #[serde(default)]
    pub entries: Vec<SbmEntry>,
    /// Content-addressed security barriers.
    #[serde(default)]
    pub barriers: Vec<SbmBarrier>,
    /// Sensitive sinks across application code and IaC.
    #[serde(default)]
    pub sinks: Vec<SbmSink>,
    /// Barrier-protected entry-to-sink flows.
    #[serde(default)]
    pub guarded_flows: Vec<SbmGuardedFlow>,
    /// Direct unguarded entry-to-sink flows.
    #[serde(default)]
    pub unguarded_flows: Vec<SbmUnguardedFlow>,
    /// Normalized AST clone-family records for sibling authz drift detection.
    #[serde(default)]
    pub clone_families: Vec<SbmCloneFamily>,
    /// Flagged dynamic reflection / opaque dispatch sites.
    #[serde(default)]
    pub opaque_escapes: Vec<SbmOpaqueEscape>,
    /// Runtime `BULKHEAD` `ObservedEdge` records ingested to close static blind spots.
    #[serde(default)]
    pub observed_edges: Vec<ObservedEdge>,
}

impl SbmManifestV1 {
    /// Creates an empty `SBM/v1` manifest for `commit_sha`.
    #[must_use]
    pub fn new(commit_sha: impl Into<String>) -> Self {
        Self {
            schema: SBM_SCHEMA_V1.to_string(),
            commit_sha: commit_sha.into(),
            entries: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            guarded_flows: Vec::new(),
            unguarded_flows: Vec::new(),
            clone_families: Vec::new(),
            opaque_escapes: Vec::new(),
            observed_edges: Vec::new(),
        }
    }

    /// Serializes this manifest into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical RFC 8785 JCS bytes of this manifest.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        let jcs = self.to_canonical_jcs()?;
        Ok(blake3_digest(jcs.as_bytes()))
    }
}
