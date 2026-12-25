//! Exact wire types and constants for Protocol #1 (`IntentSeal/v1`).

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

/// Canonical schema identifier for Protocol #1 (`IntentSeal/v1`).
pub const INTENTSEAL_SCHEMA_V1: &str = "intentseal/v1";

/// NUL-terminated ASCII domain separator prepended to JCS bytes before signing (14 bytes).
pub const INTENTSEAL_DOMAIN_SEP: &[u8] = b"intentseal/v1\0";

/// Default maximum permitted clock skew (seconds) when checking `iat`.
pub const DEFAULT_MAX_CLOCK_SKEW_SEC: u64 = 30;

/// Minimum decoded nonce length in bytes (128-bit entropy floor; 32 bytes recommended).
pub const MIN_NONCE_BYTES: usize = 16;

/// Privilege and human-approval tier of an `IntentSeal/v1` action.
///
/// Each variant carries an explicit `#[serde(rename = "...")]` because
/// `rename_all = "SCREAMING_SNAKE_CASE"` omits the underscore before digits (`TIER0_QUORUM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionTier {
    /// Highest privilege tier: requires out-of-band verification, `threshold_m >= 2`,
    /// and a threshold or FROST quorum scheme.
    #[serde(rename = "TIER_0_QUORUM")]
    Tier0Quorum,
    /// Single-approver out-of-band hardware attestation (`oob_verified == true`).
    #[serde(rename = "TIER_0_SINGLE_OOB")]
    Tier0SingleOob,
    /// Standard authorization tier.
    #[serde(rename = "TIER_1_STANDARD")]
    Tier1Standard,
}

/// Canonical action type governed by an `IntentSeal/v1` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionType {
    /// Mint a Hop-0 root agent mandate inside `CAPLOCK`.
    #[serde(rename = "MINT_HOP0_AGENT_MANDATE")]
    MintHop0AgentMandate,
    /// Authorize an out-of-band helpdesk MFA reset.
    #[serde(rename = "HELPDESK_MFA_RESET")]
    HelpdeskMfaReset,
    /// Authorize a backup vault mutation or break-glass recovery operation.
    #[serde(rename = "BACKUP_VAULT_OP")]
    BackupVaultOp,
    /// Ratify a Tier-0 cumulative $N$-PR security-boundary waiver inside `IRONFORGE`.
    #[serde(rename = "IRONFORGE_BOUNDARY_WAIVER")]
    IronforgeBoundaryWaiver,
    /// Authorize a Plane-A edit to locked build/CI control files inside `IRONFORGE`.
    #[serde(rename = "IRONFORGE_BUILD_FILE_EDIT")]
    IronforgeBuildFileEdit,
    /// Lock an externally anchored security acceptance specification inside `IRONFORGE`.
    #[serde(rename = "IRONFORGE_SPEC_LOCK")]
    IronforgeSpecLock,
    /// Authorize a `CAPLOCK` Policy Decision Point policy update.
    #[serde(rename = "CAPLOCK_POLICY_UPDATE")]
    CaplockPolicyUpdate,
}

/// Human or workload principal requesting the out-of-band approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requester {
    /// Decentralized identifier (DID) of the requesting principal.
    pub sub: String,
    /// Hardware device attestation token from the out-of-band signer device.
    pub device_attestation: String,
}

/// Exact relying party, resource, repository, and constraint digest bound by the seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Relying party origin preventing cross-origin seal replay.
    pub relying_party_origin: String,
    /// Target resource URI (e.g., SPIFFE ID, vault URI, or policy identifier).
    pub resource_uri: String,
    /// Optional Git repository URI for `IRONFORGE` build/waiver seals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uri: Option<String>,
    /// Optional ratified base anchor commit SHA ($C_{\text{anchor}}$).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_anchor_sha: Option<String>,
    /// Optional target commit SHA being waived or ratified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit_sha: Option<String>,
    /// Optional `BuildTrustBundle/v1` BLAKE3 digest bound to this seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_trust_bundle_digest: Option<String>,
    /// Canonical `"blake3:<64-hex>"` digest of `JCS(constraints)`.
    ///
    /// Accepts `"constraints_digest"` as a tolerant deserialization alias while always
    /// serializing canonically as `"constraint_digest"`.
    #[serde(alias = "constraints_digest")]
    pub constraint_digest: String,
}

/// WYSIWYS human-readable summary and hard quantitative constraints bound to the seal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraints {
    /// What-You-See-Is-What-You-Sign human summary rendered on the out-of-band hardware device.
    pub delta_summary_wysiwys: String,
    /// Explicit allowlist of tools permitted under this seal.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Explicit denylist of forbidden sinks or capabilities.
    #[serde(default)]
    pub forbidden_sinks: Vec<String>,
    /// Maximum permitted agent delegation depth.
    pub max_delegation_depth: u32,
    /// Maximum permitted spend in USD (must be finite and `>= 0.0`).
    pub max_spend_usd: f64,
    /// Maximum permitted external API/tool invocations.
    pub max_external_calls: u32,
    /// Maximum lifetime in seconds for derived capabilities.
    pub ttl_sec: u64,
}

/// Cryptographic signature scheme used by the `IntentSeal/v1` quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumScheme {
    /// Single Ed25519 signature (`"ed25519:base64url:<86-char>"`).
    #[serde(rename = "ED25519_SINGLE")]
    Ed25519Single,
    /// RFC 9591 FROST Ed25519-SHA512 threshold signature (`"frost-ed25519:base64url:<86-char>"`).
    #[serde(rename = "FROST_ED25519_SHA512")]
    FrostEd25519Sha512,
    /// Comma-separated Ed25519 multisig (`"ed25519-multisig:base64url:<86>,..."`).
    #[serde(rename = "ED25519_THRESHOLD_MULTISIG")]
    Ed25519ThresholdMultisig,
}

/// Quorum configuration and participating signer roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quorum {
    /// Cryptographic signing scheme.
    pub scheme: QuorumScheme,
    /// Minimum required signers (`m`).
    pub threshold_m: u16,
    /// Total eligible quorum participants (`n`).
    pub participants_n: u16,
    /// Ordered list of participating signer DIDs (must be unique, `m <= len <= n`).
    pub signers: Vec<String>,
    /// Whether signing occurred via physically separate out-of-band hardware verification.
    pub oob_verified: bool,
}

/// Complete canonical Protocol #1 (`IntentSeal/v1`) envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentSealV1 {
    /// Must equal [`INTENTSEAL_SCHEMA_V1`] (`"intentseal/v1"`).
    pub schema: String,
    /// Unique identifier for this seal (UUIDv7 recommended).
    pub seal_id: String,
    /// Action approval tier.
    pub action_tier: ActionTier,
    /// Action type authorized by this seal.
    pub action_type: ActionType,
    /// Requesting principal and device attestation.
    pub requester: Requester,
    /// Target relying party, resource, optional repo anchors, and `constraint_digest`.
    pub target: Target,
    /// Quantitative limits and WYSIWYS delta summary.
    pub constraints: Constraints,
    /// Behavioral anomaly flags surfaced on the out-of-band signer device.
    #[serde(default)]
    pub behavioral_deltas: Vec<String>,
    /// Quorum parameters and signer list.
    pub quorum: Quorum,
    /// Replay-prevention nonce (`"base64url:<>=16B unpadded>"`).
    pub nonce: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds (`exp > iat`).
    pub exp: u64,
    /// Detached signature string formatted according to [`Quorum::scheme`].
    pub sig: String,
    /// Optional Sigstore/Rekor transparency log index (excluded from signing payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_log_index: Option<u64>,
}

/// Audited summary returned upon successful [`crate::verify_intent_seal`] verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSeal {
    /// Verified seal identifier.
    pub seal_id: String,
    /// Verified action tier.
    pub action_tier: ActionTier,
    /// Verified action type.
    pub action_type: ActionType,
    /// Cryptographic quorum scheme that was verified.
    pub scheme: QuorumScheme,
    /// Ordered list of verified signer DIDs.
    pub verified_signers: Vec<String>,
    /// Verified `"blake3:<64-hex>"` constraint digest.
    pub constraint_digest: String,
    /// `"blake3:<64-hex>"` digest of `b"intentseal/v1\0" || JCS(seal without sig & rekor_log_index)`.
    pub signing_payload_digest: String,
    /// Verified relying party origin.
    pub relying_party_origin: String,
    /// Verified resource URI.
    pub resource_uri: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// Optional Rekor transparency log index attached to the envelope.
    pub rekor_log_index: Option<u64>,
}
