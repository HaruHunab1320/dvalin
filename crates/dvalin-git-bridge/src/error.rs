//! Structured error types for `dvalin-git-bridge`.

use dvalin_core::DvalinError;
use thiserror::Error;

/// Canonical result alias for bidirectional Git import and mirror export operations.
pub type Result<T> = std::result::Result<T, GitBridgeError>;

/// Structured errors returned by Git import, mirror export, and watermark operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GitBridgeError {
    /// Core domain validation, path safety, Merkle tree, or storage error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Underlying filesystem or subprocess I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Generic Git-to-Dvalin or Dvalin-to-Git object or ref translation failure.
    #[error("git bridge translation failed: {0}")]
    Translation(String),

    /// Invoked `git` subprocess exited with a non-zero status code.
    #[error("git command `{command}` failed (exit {status:?}): {stderr}")]
    GitCommand {
        /// Invocation summary (command name and key arguments).
        command: String,
        /// Process exit code if terminated normally.
        status: Option<i32>,
        /// Captured standard error output.
        stderr: String,
    },

    /// Malformed or truncated `git fast-export` stream.
    #[error("malformed git fast-export stream at line {line}: {reason}")]
    FastExportParse {
        /// 1-based line number where parsing failed.
        line: usize,
        /// Human-readable parse error explanation.
        reason: String,
    },

    /// Error producing or streaming commands into `git fast-import`.
    #[error("git fast-import error: {0}")]
    FastImport(String),

    /// Watermark persistence or JSON serialization/deserialization error.
    #[error("watermark error for `{path}`: {reason}")]
    Watermark {
        /// Filesystem path of the watermark JSON file.
        path: String,
        /// Failure explanation.
        reason: String,
    },

    /// Caller supplied invalid configuration for import or mirror export.
    #[error("invalid git bridge configuration: {0}")]
    InvalidConfig(String),

    /// Optimistic compare-and-swap update conflicted with a concurrent ref move.
    #[error("compare-and-swap conflict updating ref `{ref_name}`")]
    RefConflict {
        /// Reference name whose CAS check failed.
        ref_name: String,
    },

    /// Referenced Dvalin changeset was absent from `MetadataStore`.
    #[error("missing changeset `{changeset_id}` in metadata store")]
    MissingChangeset {
        /// Missing changeset digest hex string.
        changeset_id: String,
    },

    /// Referenced CAS blob or tree object was absent from `CasStore`.
    #[error("missing CAS object `{object_id}`")]
    MissingObject {
        /// Missing object identifier description.
        object_id: String,
    },

    /// Parent graph cycle detected while walking Dvalin changesets for export.
    #[error("changeset parent cycle detected at `{changeset_id}`")]
    CycleDetected {
        /// Changeset digest hex string participating in the cycle.
        changeset_id: String,
    },

    /// Git entry mode is unsupported by Dvalin canonical trees (e.g., gitlinks `160000`).
    #[error("unsupported git file mode `{mode}` at `{path}`")]
    UnsupportedFileMode {
        /// Raw octal mode token from Git stream.
        mode: String,
        /// Repository-relative file path.
        path: String,
    },

    /// Background mirror worker lifecycle or join failure.
    #[error("mirror worker error: {0}")]
    Worker(String),
}
