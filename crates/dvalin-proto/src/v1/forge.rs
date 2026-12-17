//! Coordinator-to-worker Forge CI job queue wire types (`v1`).

use dvalin_core::{ActorId, BlobId, RefName, RepoId, TreeId};
use serde::{Deserialize, Serialize};

/// Execution trust tier governing Action Cache isolation on `dvalin-worker`.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ForgeTrustTier {
    /// Trusted branch (e.g., post-land `main` builds) permitted to populate shared read-through cache.
    #[default]
    Main,
    /// Untrusted pre-land / pull-request build isolated from writing to `main`'s cache tier.
    Pr,
}

/// Lifecycle state of a coordinator-dispatched Forge job.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeJobStatus {
    /// Waiting in coordinator queue for a worker claim (or re-queued after lease expiry).
    Queued,
    /// Actively leased by a `dvalin-worker` instance.
    Running,
    /// Completed with all selected targets succeeding.
    Passed,
    /// Completed with one or more target failures or execution errors.
    Failed,
    /// Cancelled before completion.
    Cancelled,
}

/// Outcome recorded for a single target inside a claimed [`ForgeJobSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeTargetOutcome {
    /// Target name from `dvalin.toml`.
    pub target_name: String,
    /// Process exit code (`0` indicates success).
    pub exit_code: i32,
    /// `true` when served directly from `ActionCache` without running the sandbox command.
    pub cache_hit: bool,
    /// Wall-clock execution or hydration time in milliseconds.
    pub duration_ms: u64,
    /// CAS digest of captured standard output logs.
    pub stdout_blob: BlobId,
    /// CAS digest of captured standard error logs.
    pub stderr_blob: BlobId,
}

/// Work specification submitted to `POST /v1/forge/jobs` and claimed by `dvalin-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobSpec {
    /// Repository owning `head_tree` and `base_tree`.
    pub repo: RepoId,
    /// Target branch or ref name associated with this run.
    pub target_ref: RefName,
    /// Optional base tree used for Merkle affected-target pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_tree: Option<TreeId>,
    /// Candidate or landed root [`TreeId`] to build/test.
    pub head_tree: TreeId,
    /// Cache trust tier governing `ActionCache` reads and writes.
    #[serde(default)]
    pub trust_tier: ForgeTrustTier,
    /// Actor identity requesting execution.
    pub requested_by: ActorId,
    /// Optional explicit subset of target names (`[]` selects pruned affected targets).
    #[serde(default)]
    pub targets: Vec<String>,
}

/// Full persisted coordinator Forge job record returned by submit/status endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobRecord {
    /// Unique server-assigned job identifier.
    pub job_id: String,
    /// Execution specification.
    pub spec: ForgeJobSpec,
    /// Current lifecycle status.
    pub status: ForgeJobStatus,
    /// Active or last assigned worker identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Active lease token identifying the current attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    /// Lease expiration timestamp in milliseconds since Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<i64>,
    /// Recorded target execution outcomes.
    #[serde(default)]
    pub outcomes: Vec<ForgeTargetOutcome>,
    /// Optional redacted terminal failure message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: i64,
    /// Last update timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
}

/// Request payload for `POST /v1/forge/jobs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobSubmitRequest {
    /// Specification of the Forge job to enqueue.
    pub spec: ForgeJobSpec,
}

/// Response payload for `POST /v1/forge/jobs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobSubmitResponse {
    /// Newly created or updated job record.
    pub job: ForgeJobRecord,
}

/// Request payload for `POST /v1/forge/jobs/claim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobClaimRequest {
    /// Worker daemon identifier.
    pub worker_id: String,
    /// Maximum number of queued jobs to claim in this poll.
    pub max_jobs: usize,
    /// Requested lease TTL in seconds.
    pub lease_secs: u64,
}

/// Single leased Forge job delivered to a worker in [`ForgeJobClaimResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedForgeJob {
    /// Unique job identifier.
    pub job_id: String,
    /// Unique lease identifier required for heartbeats and completion.
    pub lease_id: String,
    /// Lease expiration timestamp in milliseconds since Unix epoch.
    pub lease_expires_at_ms: i64,
    /// Job specification to execute.
    pub spec: ForgeJobSpec,
}

/// Response payload for `POST /v1/forge/jobs/claim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobClaimResponse {
    /// Leased jobs ready for immediate execution.
    pub jobs: Vec<ClaimedForgeJob>,
}

/// Request payload for `POST /v1/forge/jobs/{job_id}/heartbeat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobHeartbeatRequest {
    /// Claiming worker identifier.
    pub worker_id: String,
    /// Active lease identifier from [`ClaimedForgeJob`].
    pub lease_id: String,
    /// Additional lease extension in seconds from server receipt time.
    pub extend_secs: u64,
}

/// Request payload for `POST /v1/forge/jobs/{job_id}/complete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeJobCompleteRequest {
    /// Completing worker identifier.
    pub worker_id: String,
    /// Active lease identifier from [`ClaimedForgeJob`].
    pub lease_id: String,
    /// Final terminal status (`Passed`, `Failed`, or `Cancelled`).
    pub status: ForgeJobStatus,
    /// Target-level execution and Action Cache telemetry.
    #[serde(default)]
    pub outcomes: Vec<ForgeTargetOutcome>,
    /// Optional error description if target execution failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
