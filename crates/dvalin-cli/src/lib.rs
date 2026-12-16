//! Command-line client library for Dvalin (`dvalin`).

use thiserror::Error;

/// Errors returned by CLI command execution.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid CLI arguments or local configuration.
    #[error("cli error: {0}")]
    InvalidCommand(String),
}

/// Returns the canonical CLI binary identifier.
#[must_use]
pub const fn cli_name() -> &'static str {
    "dvalin"
}
