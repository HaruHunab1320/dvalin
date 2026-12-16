//! Structured HTTP/2 API and daemon error types for `dvalin-server`.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use dvalin_cas::CasError;
use dvalin_core::DvalinError;
use dvalin_proto::v1::{ApiError, ApiErrorCode};
use dvalin_store::StoreError;
use serde::de::DeserializeOwned;
use thiserror::Error;

/// Errors returned by the `dvalind` control plane server library and HTTP handlers.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Failed to initialize listener, storage, or server state.
    #[error("server initialization failed: {0}")]
    Init(String),

    /// Caller sent an invalid request payload, path, or query parameter.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Caller failed authentication (missing, malformed, expired, or forged token).
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),

    /// Authenticated caller lacked the required capability permission or path prefix scope.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Requested repository, object, changeset, ref, or path was not found.
    #[error("not found: {entity} `{key}`")]
    NotFound {
        /// Entity category (e.g., `blob`, `tree`, `changeset`, `ref`, `path`).
        entity: String,
        /// Identifier or lookup key.
        key: String,
    },

    /// Optimistic concurrency or compare-and-swap conflict prevented mutation.
    #[error("conflict on {resource}: {detail}")]
    Conflict {
        /// Conflicting resource identifier.
        resource: String,
        /// Human-readable explanation of the conflict.
        detail: String,
    },

    /// `BLAKE3` content integrity check failed.
    #[error("hash mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        /// Expected 64-character lowercase hex digest.
        expected: String,
        /// Observed digest or error tag.
        actual: String,
    },

    /// `TLS` certificate generation or `rustls` configuration error.
    #[error("TLS configuration error: {0}")]
    Tls(String),

    /// Filesystem or network I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Unexpected internal or storage backend failure.
    #[error("internal server error: {0}")]
    Internal(String),
}

impl ServerError {
    /// Maps this error into its canonical HTTP status code and wire [`ApiError`] payload.
    #[must_use]
    pub fn to_api_error(&self) -> (StatusCode, ApiError) {
        match self {
            Self::InvalidRequest(msg) => (
                StatusCode::BAD_REQUEST,
                ApiError {
                    code: ApiErrorCode::InvalidRequest,
                    message: msg.clone(),
                    detail: None,
                    retryable: false,
                },
            ),
            Self::Unauthenticated(msg) => (
                StatusCode::UNAUTHORIZED,
                ApiError {
                    code: ApiErrorCode::Unauthenticated,
                    message: msg.clone(),
                    detail: None,
                    retryable: false,
                },
            ),
            Self::PermissionDenied(msg) => (
                StatusCode::FORBIDDEN,
                ApiError {
                    code: ApiErrorCode::PermissionDenied,
                    message: msg.clone(),
                    detail: None,
                    retryable: false,
                },
            ),
            Self::NotFound { entity, key } => (
                StatusCode::NOT_FOUND,
                ApiError {
                    code: ApiErrorCode::NotFound,
                    message: self.to_string(),
                    detail: Some(format!("{entity}:{key}")),
                    retryable: false,
                },
            ),
            Self::Conflict { resource, detail } => (
                StatusCode::CONFLICT,
                ApiError {
                    code: ApiErrorCode::Conflict,
                    message: self.to_string(),
                    detail: Some(format!("{resource}:{detail}")),
                    retryable: true,
                },
            ),
            Self::HashMismatch { expected, actual } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                ApiError {
                    code: ApiErrorCode::HashMismatch,
                    message: self.to_string(),
                    detail: Some(format!("expected={expected},actual={actual}")),
                    retryable: false,
                },
            ),
            Self::Init(_) | Self::Tls(_) | Self::Io(_) | Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiError {
                    code: ApiErrorCode::Internal,
                    message: self.to_string(),
                    detail: None,
                    retryable: false,
                },
            ),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, api_error) = self.to_api_error();
        (status, Json(api_error)).into_response()
    }
}

impl From<DvalinError> for ServerError {
    fn from(err: DvalinError) -> Self {
        match err {
            DvalinError::InvalidDigest { .. }
            | DvalinError::InvalidHexDigest { .. }
            | DvalinError::InvalidPath { .. }
            | DvalinError::InvalidRefName { .. }
            | DvalinError::InvalidRepoId { .. }
            | DvalinError::InvalidActorId { .. }
            | DvalinError::InvalidWorkspaceId { .. }
            | DvalinError::InvalidTree(_)
            | DvalinError::InvalidChangeset(_)
            | DvalinError::Serialization(_) => Self::InvalidRequest(err.to_string()),
            DvalinError::HashMismatch { expected, actual } => {
                Self::HashMismatch { expected, actual }
            }
            DvalinError::NotFound { entity, key } => Self::NotFound { entity, key },
            DvalinError::Conflict { resource, detail } => Self::Conflict { resource, detail },
            DvalinError::PermissionDenied(msg) => Self::PermissionDenied(msg),
            DvalinError::Storage(_) | DvalinError::Workspace(_) | DvalinError::Internal(_) => {
                Self::Internal(err.to_string())
            }
        }
    }
}

impl From<CasError> for ServerError {
    fn from(err: CasError) -> Self {
        Self::from(DvalinError::from(err))
    }
}

impl From<StoreError> for ServerError {
    fn from(err: StoreError) -> Self {
        Self::from(DvalinError::from(err))
    }
}

/// JSON request extractor that translates `axum` deserialization rejections into [`ServerError`].
pub(crate) struct ApiJson<T>(pub(crate) T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ServerError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection: JsonRejection| ServerError::InvalidRequest(rejection.body_text()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::StatusCode;

    type BoxError = Box<dyn std::error::Error>;

    #[tokio::test]
    async fn server_error_maps_all_status_codes_to_api_error_json() -> Result<(), BoxError> {
        let cases = [
            (
                ServerError::InvalidRequest("bad field".to_owned()),
                StatusCode::BAD_REQUEST,
                ApiErrorCode::InvalidRequest,
                false,
            ),
            (
                ServerError::Unauthenticated("expired".to_owned()),
                StatusCode::UNAUTHORIZED,
                ApiErrorCode::Unauthenticated,
                false,
            ),
            (
                ServerError::PermissionDenied("wrong repo".to_owned()),
                StatusCode::FORBIDDEN,
                ApiErrorCode::PermissionDenied,
                false,
            ),
            (
                ServerError::NotFound {
                    entity: "changeset".to_owned(),
                    key: "abc".to_owned(),
                },
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                false,
            ),
            (
                ServerError::Conflict {
                    resource: "ref:main".to_owned(),
                    detail: "cas mismatch".to_owned(),
                },
                StatusCode::CONFLICT,
                ApiErrorCode::Conflict,
                true,
            ),
            (
                ServerError::HashMismatch {
                    expected: "aa".to_owned(),
                    actual: "bb".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                ApiErrorCode::HashMismatch,
                false,
            ),
            (
                ServerError::Internal("disk full".to_owned()),
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                false,
            ),
        ];

        for (err, expected_status, expected_code, expected_retryable) in cases {
            let response = err.into_response();
            assert_eq!(response.status(), expected_status);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
            let parsed: ApiError = serde_json::from_slice(&bytes)?;
            assert_eq!(parsed.code, expected_code);
            assert_eq!(parsed.retryable, expected_retryable);
        }

        Ok(())
    }
}
