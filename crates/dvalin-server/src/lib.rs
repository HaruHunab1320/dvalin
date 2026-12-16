//! Authoritative control plane library for the `dvalind` daemon.

use thiserror::Error;

/// Errors returned by the control plane server library.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Failed to bind or start server listener.
    #[error("server initialization failed: {0}")]
    Init(String),
}

/// Returns the canonical daemon component identifier.
#[must_use]
pub const fn daemon_name() -> &'static str {
    "dvalind"
}
