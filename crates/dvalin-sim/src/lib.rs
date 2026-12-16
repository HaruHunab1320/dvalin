//! Deterministic local chaos and multi-agent load simulation harness for Dvalin.

use thiserror::Error;

/// Errors returned by simulation setup or invariant checks.
#[derive(Debug, Error)]
pub enum SimError {
    /// Simulation invariant check failed.
    #[error("simulation invariant violated: {0}")]
    InvariantViolation(String),
}

/// Returns the canonical simulator identifier.
#[must_use]
pub const fn sim_name() -> &'static str {
    "dvalin-sim"
}
