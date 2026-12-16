//! Structured error types for `dvalin-core`.

use thiserror::Error;

/// Canonical result alias for core domain and trait operations.
pub type Result<T> = core::result::Result<T, DvalinError>;

/// Structured domain, validation, storage, and workspace errors across Dvalin.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DvalinError {
    /// A raw digest did not match the expected 32-byte length.
    #[error("invalid digest length: expected 32 bytes, got {actual}")]
    InvalidDigest {
        /// Actual byte length supplied.
        actual: usize,
    },

    /// A hexadecimal digest string could not be parsed as 64 lowercase/uppercase hex chars.
    #[error("invalid hex digest `{input}`: {reason}")]
    InvalidHexDigest {
        /// Supplied digest string.
        input: String,
        /// Reason parsing failed.
        reason: String,
    },

    /// A repository-relative path or entry segment violated canonical path rules.
    #[error("invalid canonical path `{path}`: {reason}")]
    InvalidPath {
        /// Supplied path or segment.
        path: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// A reference name violated canonical `RefName` syntax rules.
    #[error("invalid ref name `{name}`: {reason}")]
    InvalidRefName {
        /// Supplied reference name.
        name: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// A repository identifier violated `RepoId` constraints.
    #[error("invalid repository id `{id}`: {reason}")]
    InvalidRepoId {
        /// Supplied repository identifier.
        id: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// An actor identifier violated `ActorId` constraints.
    #[error("invalid actor id `{id}`: {reason}")]
    InvalidActorId {
        /// Supplied actor identifier.
        id: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// A workspace identifier violated `WorkspaceId` constraints.
    #[error("invalid workspace id `{id}`: {reason}")]
    InvalidWorkspaceId {
        /// Supplied workspace identifier.
        id: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// A `TreeEntry` or `Tree` structure violated canonical tree invariants.
    #[error("invalid tree structure: {0}")]
    InvalidTree(String),

    /// A `Changeset` violated canonical changeset invariants.
    #[error("invalid changeset: {0}")]
    InvalidChangeset(String),

    /// Content read from storage failed BLAKE3 integrity verification.
    #[error("hash mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        /// Expected digest hex string.
        expected: String,
        /// Observed digest hex string.
        actual: String,
    },

    /// Requested object, changeset, ref, or workspace lease was not found.
    #[error("not found: {entity} `{key}`")]
    NotFound {
        /// Entity category (e.g., `blob`, `tree`, `changeset`, `ref`).
        entity: String,
        /// Identifier or lookup key.
        key: String,
    },

    /// Operation conflicted with concurrent state (e.g., optimistic CAS ref mismatch).
    #[error("conflict on {resource}: {detail}")]
    Conflict {
        /// Conflicting resource name.
        resource: String,
        /// Conflict description.
        detail: String,
    },

    /// Caller lacked required capability permission or path scope.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Canonical binary or structured encoding/decoding failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Storage backend error surfaced through `CasStore`, `ColdStore`, or `MetadataStore`.
    #[error("storage error: {0}")]
    Storage(String),

    /// Workspace materialization or status error surfaced through `WorkspaceProvider`.
    #[error("workspace error: {0}")]
    Workspace(String),

    /// Unexpected internal invariant error.
    #[error("internal error: {0}")]
    Internal(String),
}
