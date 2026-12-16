//! Structured error types and exit-code mappings for `dvalin-cli`.

use std::path::PathBuf;

use dvalin_cas::CasError;
use dvalin_core::{ChangesetId, DvalinError, RefName};
use dvalin_proto::ProtoError;
use dvalin_proto::v1::{ApiError, ApiErrorCode, CliExitCode, PathConflict};
use dvalin_workspace::WorkspaceError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical result type returned by `dvalin-cli` library operations.
pub type Result<T> = std::result::Result<T, CliError>;

/// Structured conflict details attached as JSON inside [`ApiError::detail`] when landing or
/// merging encounters conflicts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictDetail {
    /// Target reference when landing onto a ref (if applicable).
    pub target_ref: Option<RefName>,
    /// Observed current head or common ancestor changeset digest.
    pub head: ChangesetId,
    /// Structured per-path conflicts reported by the server.
    pub conflicts: Vec<PathConflict>,
}

/// Structured errors returned by the `dvalin` CLI client and local workspace engine.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid CLI arguments, flags, or local user input.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Missing or invalid `.dvalin` configuration or required option.
    #[error("configuration error: {0}")]
    Config(String),

    /// Authentication or scoped capability authorization failed.
    #[error("authentication or permission denied: {0}")]
    AuthDenied(String),

    /// Requested local workspace, config, ref, or remote entity was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Optimistic ref or local uncommitted edit conflict.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Server-reported merge or land conflicts with structured per-path hunks.
    #[error("conflict landing onto `{target_ref}` (current head {current_head}): {} conflicting path(s)", conflicts.len())]
    LandConflict {
        /// Target reference that rejected the landing.
        target_ref: RefName,
        /// Observed current head changeset of `target_ref`.
        current_head: ChangesetId,
        /// Structured path-level conflicts.
        conflicts: Vec<PathConflict>,
    },

    /// Remote `v1` API returned a structured [`ApiError`].
    #[error("server error ({status}): {}", error.message)]
    Api {
        /// HTTP status code returned by `dvalind`.
        status: u16,
        /// Parsed [`ApiError`] payload.
        error: ApiError,
    },

    /// Propagated core domain, path, or validation error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Propagated wire protocol or cryptographic encoding error.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// Propagated local `NVMe` CAS storage error.
    #[error(transparent)]
    Cas(CasError),

    /// Propagated local `CoW` workspace error.
    #[error(transparent)]
    Workspace(WorkspaceError),

    /// HTTP transport or TLS error communicating with `dvalind`.
    #[error("http client error: {0}")]
    Http(#[from] reqwest::Error),

    /// Local filesystem I/O failure.
    #[error("I/O error on `{path}`: {source}")]
    IoPath {
        /// Filesystem path involved in the failing operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Generic local filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `JSON` serialization or deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Cryptographic key parsing, signing, or TLS certificate error.
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl CliError {
    /// Attaches filesystem path context to an [`std::io::Error`].
    #[must_use]
    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }

    /// Maps this error to its deterministic [`CliExitCode`].
    #[must_use]
    pub const fn exit_code(&self) -> CliExitCode {
        match self {
            Self::InvalidInput(_) | Self::Config(_) | Self::Proto(_) => CliExitCode::InvalidInput,
            Self::AuthDenied(_) => CliExitCode::AuthDenied,
            Self::NotFound(_) => CliExitCode::NotFound,
            Self::Conflict(_) | Self::LandConflict { .. } => CliExitCode::Conflict,
            Self::Api { error, .. } => api_error_code_to_exit_code(error.code),
            Self::Core(err) => core_error_to_exit_code(err),
            Self::Cas(_)
            | Self::Workspace(_)
            | Self::Http(_)
            | Self::IoPath { .. }
            | Self::Io(_)
            | Self::Json(_)
            | Self::Crypto(_) => CliExitCode::RuntimeFailure,
        }
    }

    /// Converts this error into a wire-compatible [`ApiError`] for `--json` and `--ndjson` output.
    #[must_use]
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::Api { error, .. } => error.clone(),
            Self::LandConflict {
                target_ref,
                current_head,
                conflicts,
            } => {
                let detail = serde_json::to_string(&ConflictDetail {
                    target_ref: Some(target_ref.clone()),
                    head: *current_head,
                    conflicts: conflicts.clone(),
                })
                .ok();
                ApiError {
                    code: ApiErrorCode::Conflict,
                    message: self.to_string(),
                    detail,
                    retryable: false,
                }
            }
            Self::InvalidInput(_) | Self::Config(_) | Self::Proto(_) => ApiError {
                code: ApiErrorCode::InvalidRequest,
                message: self.to_string(),
                detail: None,
                retryable: false,
            },
            Self::AuthDenied(_) => ApiError {
                code: ApiErrorCode::PermissionDenied,
                message: self.to_string(),
                detail: None,
                retryable: false,
            },
            Self::NotFound(_) => ApiError {
                code: ApiErrorCode::NotFound,
                message: self.to_string(),
                detail: None,
                retryable: false,
            },
            Self::Conflict(_) => ApiError {
                code: ApiErrorCode::Conflict,
                message: self.to_string(),
                detail: None,
                retryable: true,
            },
            Self::Core(core_err) => core_error_to_api_error(core_err),
            Self::Cas(_)
            | Self::Workspace(_)
            | Self::Http(_)
            | Self::IoPath { .. }
            | Self::Io(_)
            | Self::Json(_)
            | Self::Crypto(_) => ApiError {
                code: ApiErrorCode::Internal,
                message: self.to_string(),
                detail: None,
                retryable: false,
            },
        }
    }
}

/// Maps an [`ApiErrorCode`] to its deterministic [`CliExitCode`].
#[must_use]
pub const fn api_error_code_to_exit_code(code: ApiErrorCode) -> CliExitCode {
    match code {
        ApiErrorCode::InvalidRequest => CliExitCode::InvalidInput,
        ApiErrorCode::Unauthenticated | ApiErrorCode::PermissionDenied => CliExitCode::AuthDenied,
        ApiErrorCode::NotFound => CliExitCode::NotFound,
        ApiErrorCode::Conflict => CliExitCode::Conflict,
        ApiErrorCode::HashMismatch | ApiErrorCode::Internal => CliExitCode::RuntimeFailure,
    }
}

/// Maps an HTTP status code to a fallback [`ApiErrorCode`] when the response body is not a
/// structured [`ApiError`].
#[must_use]
pub const fn http_status_to_api_error_code(status: u16) -> ApiErrorCode {
    match status {
        400 | 422 => ApiErrorCode::InvalidRequest,
        401 => ApiErrorCode::Unauthenticated,
        403 => ApiErrorCode::PermissionDenied,
        404 => ApiErrorCode::NotFound,
        409 => ApiErrorCode::Conflict,
        _ => ApiErrorCode::Internal,
    }
}

const fn core_error_to_exit_code(err: &DvalinError) -> CliExitCode {
    match err {
        DvalinError::InvalidDigest { .. }
        | DvalinError::InvalidHexDigest { .. }
        | DvalinError::InvalidPath { .. }
        | DvalinError::InvalidRefName { .. }
        | DvalinError::InvalidRepoId { .. }
        | DvalinError::InvalidActorId { .. }
        | DvalinError::InvalidWorkspaceId { .. }
        | DvalinError::InvalidTree(_)
        | DvalinError::InvalidChangeset(_) => CliExitCode::InvalidInput,
        DvalinError::NotFound { .. } => CliExitCode::NotFound,
        DvalinError::Conflict { .. } => CliExitCode::Conflict,
        DvalinError::PermissionDenied(_) => CliExitCode::AuthDenied,
        DvalinError::HashMismatch { .. }
        | DvalinError::Serialization(_)
        | DvalinError::Storage(_)
        | DvalinError::Workspace(_)
        | DvalinError::Internal(_) => CliExitCode::RuntimeFailure,
    }
}

fn core_error_to_api_error(err: &DvalinError) -> ApiError {
    let code = match err {
        DvalinError::InvalidDigest { .. }
        | DvalinError::InvalidHexDigest { .. }
        | DvalinError::InvalidPath { .. }
        | DvalinError::InvalidRefName { .. }
        | DvalinError::InvalidRepoId { .. }
        | DvalinError::InvalidActorId { .. }
        | DvalinError::InvalidWorkspaceId { .. }
        | DvalinError::InvalidTree(_)
        | DvalinError::InvalidChangeset(_) => ApiErrorCode::InvalidRequest,
        DvalinError::NotFound { .. } => ApiErrorCode::NotFound,
        DvalinError::Conflict { .. } => ApiErrorCode::Conflict,
        DvalinError::PermissionDenied(_) => ApiErrorCode::PermissionDenied,
        DvalinError::HashMismatch { .. } => ApiErrorCode::HashMismatch,
        DvalinError::Serialization(_)
        | DvalinError::Storage(_)
        | DvalinError::Workspace(_)
        | DvalinError::Internal(_) => ApiErrorCode::Internal,
    };
    ApiError {
        code,
        message: err.to_string(),
        detail: None,
        retryable: matches!(err, DvalinError::Conflict { .. }),
    }
}

impl From<CasError> for CliError {
    fn from(err: CasError) -> Self {
        match err {
            CasError::Core(core_err) => Self::Core(core_err),
            CasError::NotFound { entity, key } => Self::Core(DvalinError::NotFound { entity, key }),
            CasError::HashMismatch { expected, actual } => {
                Self::Core(DvalinError::HashMismatch { expected, actual })
            }
            other => Self::Cas(other),
        }
    }
}

impl From<WorkspaceError> for CliError {
    fn from(err: WorkspaceError) -> Self {
        match err {
            WorkspaceError::Core(core_err) => Self::Core(core_err),
            WorkspaceError::WorkspaceNotFound(id) => Self::Core(DvalinError::NotFound {
                entity: "workspace".to_owned(),
                key: id,
            }),
            WorkspaceError::WorkspaceExists(id) => Self::Core(DvalinError::Conflict {
                resource: "workspace".to_owned(),
                detail: id,
            }),
            other => Self::Workspace(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use dvalin_core::CanonicalPath;
    use dvalin_proto::v1::{PathConflict, PathConflictKind};

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn cli_error_maps_exit_codes_and_api_errors() -> TestResult {
        assert_eq!(
            CliError::InvalidInput("bad".to_owned()).exit_code(),
            CliExitCode::InvalidInput
        );
        assert_eq!(
            CliError::AuthDenied("no".to_owned()).exit_code(),
            CliExitCode::AuthDenied
        );
        assert_eq!(
            CliError::NotFound("missing".to_owned()).exit_code(),
            CliExitCode::NotFound
        );
        assert_eq!(
            CliError::Conflict("race".to_owned()).exit_code(),
            CliExitCode::Conflict
        );

        let land_err = CliError::LandConflict {
            target_ref: RefName::parse("refs/heads/main")?,
            current_head: ChangesetId::hash_canonical(b"head"),
            conflicts: vec![PathConflict {
                path: CanonicalPath::parse("src/lib.rs")?,
                kind: PathConflictKind::TextContent,
                hunks: Vec::new(),
            }],
        };
        assert_eq!(land_err.exit_code(), CliExitCode::Conflict);
        let api_err = land_err.to_api_error();
        assert_eq!(api_err.code, ApiErrorCode::Conflict);
        assert!(api_err.detail.is_some());

        assert_eq!(
            http_status_to_api_error_code(401),
            ApiErrorCode::Unauthenticated
        );
        assert_eq!(
            http_status_to_api_error_code(403),
            ApiErrorCode::PermissionDenied
        );
        assert_eq!(http_status_to_api_error_code(404), ApiErrorCode::NotFound);
        assert_eq!(http_status_to_api_error_code(409), ApiErrorCode::Conflict);
        Ok(())
    }
}
