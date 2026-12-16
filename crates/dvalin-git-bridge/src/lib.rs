//! Bidirectional Git import and mirror bridge for Dvalin.

use thiserror::Error;

/// Errors returned by Git import or mirror export pipelines.
#[derive(Debug, Error)]
pub enum GitBridgeError {
    /// Git object or ref translation failed.
    #[error("git bridge translation failed: {0}")]
    Translation(String),
}
