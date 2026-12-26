//! Error types for `ironforge-ledger` (Gate 2: Cumulative $N$-PR Security-Boundary Ledger).

use thiserror::Error;

/// Errors returned by `ironforge-ledger` extraction, Datalog evaluation, delta computation,
/// `IntentSeal/v1` waiver verification, and behavioral boundary probing.
#[derive(Debug, Error)]
pub enum LedgerError {
    /// Filesystem I/O failure while reading repository files or writing Soufflé exports.
    #[error("I/O error at `{path}`: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Protocol schema, digest, or JCS canonicalization failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ironforge_protocol::ProtocolError),

    /// Underlying `IntentSeal/v1` cryptographic or policy verification failure.
    #[error("IntentSeal/v1 verification error: {0}")]
    IntentSeal(#[from] intentseal_verify::IntentSealError),

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// YAML parsing error on OpenAPI or Kubernetes manifests.
    #[error("YAML parse error in `{path}`: {message}")]
    Yaml {
        /// Repository-relative or absolute path of the YAML file.
        path: String,
        /// Parser diagnostic message.
        message: String,
    },

    /// Repository root path does not exist or is not a directory.
    #[error("invalid repository path `{0}`: path must exist and be readable")]
    InvalidRepoPath(String),

    /// Supplied manifest schema identifier does not equal `ironforge.sbm/v1`.
    #[error("invalid SBM manifest schema: expected `{expected}`, got `{actual}`")]
    InvalidManifestSchema {
        /// Expected canonical schema string.
        expected: &'static str,
        /// Actual schema string found.
        actual: String,
    },

    /// Commit SHA supplied for anchor or candidate is empty or malformed.
    #[error("invalid commit SHA `{0}`")]
    InvalidCommitSha(String),

    /// `IntentSeal/v1` waiver failed binding or policy checks for boundary advancement.
    #[error("invalid boundary waiver: {0}")]
    InvalidWaiver(String),

    /// Auth predicate expression could not be parsed by the behavioral probe evaluator.
    #[error("invalid barrier predicate `{expression}`: {reason}")]
    InvalidPredicate {
        /// Offending predicate source string.
        expression: String,
        /// Specific syntax diagnostic.
        reason: String,
    },

    /// Git history reconstruction or commit-range validation error in `--git-window` scanning.
    #[error("git window error: {0}")]
    GitWindowError(String),
}
