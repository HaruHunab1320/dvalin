//! Deterministic CLI `--json` envelope, streaming `--ndjson` events, and exit codes.

use dvalin_core::{ChangesetId, WalSeq, WorkspaceId};
use serde::{Deserialize, Serialize};

use super::error::ApiError;

/// Deterministic process exit codes emitted by the `dvalin` CLI for human and agent callers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum CliExitCode {
    /// Command completed cleanly.
    Success = 0,
    /// Invalid CLI flags, configuration, or canonical path validation error.
    InvalidInput = 2,
    /// Optimistic ref or 3-way merge conflict encountered.
    Conflict = 3,
    /// Authentication or scoped capability authorization failure.
    AuthDenied = 4,
    /// Requested repository, ref, changeset, or object was not found.
    NotFound = 5,
    /// Storage, workspace, or transport failure.
    RuntimeFailure = 6,
}

impl CliExitCode {
    /// Returns the numeric OS exit code integer.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// Versioned top-level envelope emitted by `dvalin ... --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliJsonEnvelope<T> {
    /// Schema protocol version (`1`).
    pub version: u32,
    /// Invoked subcommand identifier (e.g., `status`, `commit`, `land`, `query.read`).
    pub command: String,
    /// True when the operation succeeded cleanly.
    pub ok: bool,
    /// Structured command payload when `ok == true`.
    pub data: Option<T>,
    /// Structured error payload when `ok == false`.
    pub error: Option<ApiError>,
}

impl<T> CliJsonEnvelope<T> {
    /// Constructs a successful versioned JSON envelope.
    #[must_use]
    pub fn ok(command: impl Into<String>, data: T) -> Self {
        Self {
            version: crate::PROTOCOL_VERSION,
            command: command.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// Constructs an error versioned JSON envelope.
    #[must_use]
    pub fn err(command: impl Into<String>, error: ApiError) -> Self {
        Self {
            version: crate::PROTOCOL_VERSION,
            command: command.into(),
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}

/// Streaming event line emitted by `dvalin ... --ndjson`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NdjsonEvent {
    /// Progress update during CAS upload/download or workspace materialization.
    Progress {
        /// Phase identifier (e.g., `cas_sync`, `workspace_materialize`).
        phase: String,
        /// Completed units in this phase.
        completed: u64,
        /// Total expected units, if known.
        total: Option<u64>,
    },
    /// Workspace was materialized locally.
    WorkspaceMaterialized {
        /// Materialized workspace identifier.
        workspace_id: WorkspaceId,
        /// Base changeset checked out.
        base_changeset: ChangesetId,
        /// Elapsed wall-clock time in milliseconds.
        elapsed_ms: u64,
    },
    /// Changeset was committed or landed on the server.
    ChangesetCommitted {
        /// Committed changeset digest.
        changeset_id: ChangesetId,
        /// Assigned WAL sequence number.
        seq: WalSeq,
    },
    /// Non-fatal diagnostic message emitted during streaming operations.
    Diagnostic {
        /// Severity level (`info`, `warn`).
        level: String,
        /// Diagnostic text.
        message: String,
    },
    /// Terminal event summarizing command completion.
    Finished {
        /// Exit code matching [`CliExitCode::code`].
        exit_code: CliExitCode,
        /// Optional error payload when `exit_code != CliExitCode::Success`.
        error: Option<ApiError>,
    },
}
