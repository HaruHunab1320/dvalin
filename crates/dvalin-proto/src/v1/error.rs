//! Structured v1 API error payloads returned by `dvalind`.

use serde::{Deserialize, Serialize};

/// Canonical machine-readable error categories for `v1` endpoints.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    /// Request failed schema, path, or invariant validation.
    InvalidRequest,
    /// Missing or invalid authentication signature or capability token.
    Unauthenticated,
    /// Caller authenticated successfully but lacks permission or path scope.
    PermissionDenied,
    /// Requested repository, object, changeset, or ref does not exist.
    NotFound,
    /// Optimistic concurrency or 3-way merge conflict prevented mutation.
    Conflict,
    /// Payload integrity verification failed (e.g., BLAKE3 mismatch).
    HashMismatch,
    /// Server storage or unexpected internal error.
    Internal,
}

/// Wire error payload returned on failed `v1` HTTP/2 calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Machine-readable error category.
    pub code: ApiErrorCode,
    /// Human-readable error summary.
    pub message: String,
    /// Optional structured context JSON or correlation detail.
    pub detail: Option<String>,
    /// Whether retrying the identical request without modification may succeed.
    pub retryable: bool,
}
