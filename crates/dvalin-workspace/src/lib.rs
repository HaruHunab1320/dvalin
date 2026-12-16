//! Cross-platform Copy-on-Write workspace management for Dvalin.

use thiserror::Error;

/// Errors returned during workspace materialization or status scanning.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    /// Workspace operation is unsupported on this backend.
    #[error("workspace backend unavailable: {0}")]
    Unsupported(String),
}
