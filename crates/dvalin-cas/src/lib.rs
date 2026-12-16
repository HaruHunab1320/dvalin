//! Content-addressed BLAKE3 + zstd object storage engine for Dvalin.

use thiserror::Error;

/// Errors returned by the local or tiered content-addressed store.
#[derive(Debug, Error)]
pub enum CasError {
    /// Requested object was not found.
    #[error("object not found")]
    NotFound,
}
