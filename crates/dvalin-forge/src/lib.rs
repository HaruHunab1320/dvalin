//! VCS-native Merkle-cached CI engine (The Forge) for Dvalin.

use thiserror::Error;

/// Errors returned by CI graph pruning, action caching, or worker scheduling.
#[derive(Debug, Error)]
pub enum ForgeError {
    /// Target graph configuration is invalid.
    #[error("invalid target graph: {0}")]
    InvalidGraph(String),
}
