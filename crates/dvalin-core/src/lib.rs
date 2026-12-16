//! Pure domain model, canonical Merkle structures, and trait contracts for Dvalin.

use thiserror::Error;

/// Placeholder error type for initial workspace bootstrap.
#[derive(Debug, Error)]
pub enum StubError {
    /// Unimplemented milestone placeholder.
    #[error("not yet implemented")]
    NotImplemented,
}
