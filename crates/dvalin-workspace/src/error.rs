//! Structured error types for `dvalin-workspace`.

use std::path::PathBuf;

use dvalin_core::DvalinError;
use thiserror::Error;

/// Structured errors produced during workspace projection, Copy-on-Write cloning,
/// `OverlayFS` scanning, and dirty-status indexing.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    /// Generic filesystem I/O failure.
    #[error("workspace I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Filesystem I/O failure annotated with the operation and target path.
    #[error("workspace I/O error during {operation} on `{path}`: {source}")]
    IoPath {
        /// Human-readable filesystem operation name.
        operation: &'static str,
        /// Filesystem path involved in the failing operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Core domain validation or CAS error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Symlink target attempted to escape the workspace root or contained forbidden characters.
    #[error("symlink escape rejected at `{path}` -> `{target}`: {reason}")]
    SymlinkEscape {
        /// Workspace-relative symlink path.
        path: String,
        /// Raw symlink target string stored in CAS.
        target: String,
        /// Explanation of the security check failure.
        reason: String,
    },

    /// Requested Copy-on-Write backend is unsupported on the current platform or filesystem.
    #[error("workspace backend unavailable: {0}")]
    Unsupported(String),

    /// Linux `OverlayFS` mount or unmount command failed.
    #[error("overlayfs mount error: {0}")]
    OverlayMountFailed(String),

    /// Referenced workspace does not exist or has already been destroyed.
    #[error("workspace `{0}` not found")]
    WorkspaceNotFound(String),

    /// Workspace destination directory already exists and is non-empty.
    #[error("workspace `{0}` already exists")]
    WorkspaceExists(String),

    /// Persisted projection manifest or baseline metadata index is corrupted.
    #[error("corrupted workspace manifest or index: {0}")]
    ManifestCorrupted(String),

    /// JSON serialization or deserialization failed for persisted workspace metadata.
    #[error("workspace metadata serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl WorkspaceError {
    /// Wraps an [`std::io::Error`] with explicit operation and path context.
    #[must_use]
    pub fn io_path(
        operation: &'static str,
        path: impl Into<PathBuf>,
        source: std::io::Error,
    ) -> Self {
        Self::IoPath {
            operation,
            path: path.into(),
            source,
        }
    }
}

impl From<WorkspaceError> for DvalinError {
    fn from(err: WorkspaceError) -> Self {
        match err {
            WorkspaceError::Core(core_err) => core_err,
            WorkspaceError::WorkspaceNotFound(id) => Self::NotFound {
                entity: "workspace".to_owned(),
                key: id,
            },
            WorkspaceError::WorkspaceExists(detail) => Self::Conflict {
                resource: "workspace".to_owned(),
                detail,
            },
            other => Self::Workspace(other.to_string()),
        }
    }
}
