//! Structured error types for `dvalin-cas`.

use dvalin_core::DvalinError;
use thiserror::Error;

/// Result alias for local, streaming, and cold-tiered CAS operations.
pub type Result<T> = std::result::Result<T, CasError>;

/// Structured errors returned by local `NVMe`, streaming, and cold-tier CAS operations.
#[derive(Debug, Error)]
pub enum CasError {
    /// Payload exceeds [`LocalCasConfig::max_decompressed_bytes`](crate::LocalCasConfig::max_decompressed_bytes).
    #[error("CAS object payload ({size} bytes) exceeds max_decompressed_bytes ({max_bytes} bytes)")]
    ObjectTooLarge {
        /// Rejected payload size in bytes.
        size: usize,
        /// Configured maximum uncompressed payload size in bytes.
        max_bytes: usize,
    },

    /// Filesystem or stream I/O failure.
    #[error("CAS I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Zstandard (`zstd`) compression failure.
    #[error("zstd compression failed: {0}")]
    Compression(String),

    /// Zstandard (`zstd`) decompression failure.
    #[error("zstd decompression failed: {0}")]
    Decompression(String),

    /// Content digest verification failed due to corruption or tampering.
    #[error("CAS hash mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        /// Expected 64-character lowercase hex digest.
        expected: String,
        /// Observed digest or corruption marker.
        actual: String,
    },

    /// Requested object was not present in the store.
    #[error("CAS object not found: {entity} `{key}`")]
    NotFound {
        /// Object kind (`blob`, `tree`, or `object`).
        entity: String,
        /// Hex digest lookup key.
        key: String,
    },

    /// Invalid chunk framing, sequence ordering, or stream state.
    #[error("invalid CAS stream or chunk: {0}")]
    InvalidStream(String),

    /// HTTP transport failure communicating with a cold object store.
    #[error("cold-tier HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Cold-tier `S3` API or configuration error.
    #[error("cold-tier S3/storage error: {0}")]
    ColdStorage(String),

    /// Propagated core domain, path, or canonical encoding error.
    #[error(transparent)]
    Core(#[from] DvalinError),
}

impl From<CasError> for DvalinError {
    fn from(err: CasError) -> Self {
        match err {
            CasError::NotFound { entity, key } => Self::NotFound { entity, key },
            CasError::HashMismatch { expected, actual } => Self::HashMismatch { expected, actual },
            CasError::Core(core_err) => core_err,
            other => Self::Storage(other.to_string()),
        }
    }
}
