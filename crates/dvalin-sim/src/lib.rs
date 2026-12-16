//! Deterministic local chaos and multi-agent load simulation harness for Dvalin.

pub mod config;
pub mod report;
pub mod runner;

pub use config::{MAX_AGENT_COUNT, MIN_AGENT_COUNT, SimConfig};
pub use report::{LatencySummary, SimReport};
pub use runner::run_simulation;

use dvalin_cas::CasError;
use dvalin_cli::CliError;
use dvalin_core::DvalinError;
use dvalin_server::ServerError;
use dvalin_store::StoreError;
use dvalin_workspace::WorkspaceError;
use thiserror::Error;

/// Errors returned by simulation setup, execution, or invariant checks.
#[derive(Debug, Error)]
pub enum SimError {
    /// Simulation configuration parameters failed validation.
    #[error("invalid simulation config: {0}")]
    InvalidConfig(String),

    /// Simulation invariant check failed (such as silent overwrite or corrupted state).
    #[error("simulation invariant violated: {0}")]
    InvariantViolation(String),

    /// Core domain, canonical encoding, or Merkle validation error.
    #[error("core error: {0}")]
    Core(#[from] DvalinError),

    /// Local `NVMe` `CAS` storage error.
    #[error("CAS error: {0}")]
    Cas(#[from] CasError),

    /// `SQLite` `WAL` metadata store error.
    #[error("metadata store error: {0}")]
    Store(#[from] StoreError),

    /// In-process `dvalind` control-plane server error.
    #[error("server error: {0}")]
    Server(#[from] ServerError),

    /// `dvalin` HTTP/2 client error.
    #[error("client error: {0}")]
    Client(#[from] CliError),

    /// Local `CoW` workspace provider error.
    #[error("workspace error: {0}")]
    Workspace(#[from] WorkspaceError),

    /// Host filesystem or socket I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `JSON` serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Returns the canonical simulator identifier.
#[must_use]
pub const fn sim_name() -> &'static str {
    "dvalin-sim"
}
