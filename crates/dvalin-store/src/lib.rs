//! Embedded SQLite WAL metadata store for Dvalin changesets, refs, leases, and audit logs.

use thiserror::Error;

/// Errors returned by metadata persistence operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Requested metadata entity was not found.
    #[error("metadata entity not found")]
    NotFound,
}
