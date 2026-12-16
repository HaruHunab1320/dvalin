//! Structured error types for `dvalin-store`.

use dvalin_core::DvalinError;
use thiserror::Error;

/// Errors returned by `SQLite` metadata persistence and schema migration operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Requested metadata entity was not found.
    #[error("not found: {entity} `{key}`")]
    NotFound {
        /// Entity category (e.g., `changeset`, `ref`, `workspace`).
        entity: String,
        /// Lookup identifier or key.
        key: String,
    },

    /// Core domain validation or integrity verification failed.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Underlying `SQLite` driver failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// `JSON` serialization or deserialization failure.
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Schema migration failure or unsupported database schema version.
    #[error("schema migration error (version {version}): {reason}")]
    Migration {
        /// Schema version associated with the error.
        version: i64,
        /// Detailed explanation of the migration failure.
        reason: String,
    },

    /// Reader connection pool exhaustion, closure, or lock synchronization error.
    #[error("connection pool error: {0}")]
    Pool(String),

    /// Invalid store configuration supplied by the caller.
    #[error("invalid store configuration: {0}")]
    InvalidConfig(String),

    /// Persisted database row contained invalid or corrupted field values.
    #[error("corrupted metadata record: {0}")]
    CorruptData(String),

    /// Blocking `SQLite` task failed to join on the `Tokio` runtime pool.
    #[error("blocking database task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
}

impl From<StoreError> for DvalinError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound { entity, key } => Self::NotFound { entity, key },
            StoreError::Core(core_err) => core_err,
            StoreError::Json(json_err) => Self::Serialization(json_err.to_string()),
            StoreError::Sqlite(sqlite_err) => Self::Storage(sqlite_err.to_string()),
            StoreError::Migration { .. }
            | StoreError::Pool(_)
            | StoreError::InvalidConfig(_)
            | StoreError::CorruptData(_)
            | StoreError::TaskJoin(_) => Self::Storage(err.to_string()),
        }
    }
}
