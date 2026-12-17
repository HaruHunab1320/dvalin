//! Model-agnostic agent integration hooks for conflict resolution and CI failure triage.
//!
//! [`HookDispatcher`] decouples the Forge engine from any specific model provider or inference
//! runtime. Hook invocations serialize strongly typed, versioned (`schema_version = 1`) JSON
//! payloads and transport them over either:
//!
//! - [`HookTransport::CliSubprocess`]: executed inside [`SandboxRunner`] with `env_clear()`
//!   isolation inside a fresh `0700` ephemeral working directory. Because [`SandboxRunner`]
//!   binds child `stdin` to null (`Stdio::null()`), the JSON payload is written to an ephemeral
//!   `0600` file whose path is exposed strictly via [`PAYLOAD_FILE_ENV_VAR`]
//!   (`DVALIN_HOOK_PAYLOAD_FILE`). An RAII guard removes the temporary file and isolated directory
//!   immediately after the attempt finishes.
//! - [`HookTransport::HttpWebhook`]: delivered over `HTTPS` (or `HTTP` when explicitly permitted
//!   via [`HookPolicy::allow_insecure_http`]) using `reqwest` (`rustls`, redirects disabled, no
//!   proxies) with SSRF IP validation and DNS pinning, bounded streaming response reads, redacted
//!   HTTP error bodies, explicit request timeouts, optional `Bearer` authorization, and bounded
//!   retries for transient `5xx`/transport failures.
//!
//! Every proposed file patch is validated against [`CanonicalPath`] and the payload's
//! least-privilege [`CapabilityScope`] before acceptance; capability violations, malformed JSON,
//! oversized responses, or timeouts safely downgrade to a deterministic [`FallbackDisposition`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dvalin_core::{
    BlobId, CanonicalPath, CapabilityScope, ChangesetId, LineConflictHunk, Permission, RefName,
    RepoId,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sandbox::{
    CancelToken, SandboxCommandSpec, SandboxConfig, SandboxOutput, SandboxRunner, WorkerError,
};

/// Canonical hook wire payload and response schema version (`v1`).
pub const HOOK_SCHEMA_VERSION: u32 = 1;

/// Environment variable carrying the temporary JSON payload file path for CLI subprocess hooks.
pub const PAYLOAD_FILE_ENV_VAR: &str = "DVALIN_HOOK_PAYLOAD_FILE";

/// CLI argument placeholder replaced with the temporary JSON payload file path.
pub const PAYLOAD_FILE_ARG_PLACEHOLDER: &str = "{payload_file}";

/// Default per-attempt wall-clock timeout for hook invocations.
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum retry count after an initial transient hook failure.
pub const DEFAULT_HOOK_MAX_RETRIES: u32 = 2;

/// Default base retry backoff duration between transient hook failures.
pub const DEFAULT_HOOK_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Default maximum hook response payload size in bytes (`1 MiB`).
pub const DEFAULT_MAX_HOOK_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum permitted retry attempts in [`HookPolicy::max_retries`].
pub const MAX_HOOK_RETRIES: u32 = 5;

/// Maximum permitted hook response size in bytes (`4 MiB`).
pub const MAX_HOOK_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_DIAGNOSTIC_EXCERPT_BYTES: usize = 4096;
const MAX_BACKOFF_SHIFT: u32 = 6;
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const TEMP_CREATE_ATTEMPTS: usize = 64;

static PAYLOAD_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Canonical result alias for agent hook configuration, validation, and dispatch operations.
pub type Result<T> = std::result::Result<T, HookError>;

/// Structured errors returned by agent hook configuration, validation, transport, or capability checks.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum HookError {
    /// Hook transport or policy configuration was invalid.
    #[error("invalid hook configuration: {0}")]
    InvalidConfig(String),

    /// Hook input payload failed schema or invariant validation.
    #[error("invalid hook payload: {0}")]
    InvalidPayload(String),

    /// Local filesystem I/O failure (e.g., creating the temporary payload file).
    #[error("hook I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("hook JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// HTTP client construction or transport error.
    #[error("hook HTTP transport error: {0}")]
    HttpClient(#[from] reqwest::Error),

    /// Underlying [`SandboxRunner`] error while launching or managing a CLI hook subprocess.
    #[error("hook sandbox execution error: {0}")]
    Sandbox(#[from] WorkerError),

    /// HTTP webhook returned a non-success status code (response body redacted).
    #[error("hook HTTP endpoint returned status {status}")]
    HttpStatus {
        /// HTTP status code returned by the webhook endpoint.
        status: u16,
        /// Whether this status code is eligible for bounded retries.
        retryable: bool,
    },

    /// Hook response exceeded the configured byte limit.
    #[error("hook response exceeded byte limit ({actual_bytes} > {max_bytes} bytes)")]
    ResponseTooLarge {
        /// Observed byte count when the read aborted.
        actual_bytes: usize,
        /// Configured maximum response size in bytes.
        max_bytes: usize,
    },

    /// CLI hook subprocess exited unsuccessfully, timed out, or was cancelled.
    #[error(
        "hook subprocess failed (exit_code={exit_code:?}, timed_out={timed_out}, cancelled={cancelled}): {stderr_excerpt}"
    )]
    SubprocessFailed {
        /// Process exit status code, or `None` if terminated by signal.
        exit_code: Option<i32>,
        /// `true` if terminated due to timeout.
        timed_out: bool,
        /// `true` if terminated due to cancellation.
        cancelled: bool,
        /// Bounded UTF-8 lossy excerpt of subprocess `stderr`.
        stderr_excerpt: String,
    },

    /// Hook invocation exceeded its configured per-attempt timeout.
    #[error("hook attempt timed out after {timeout_ms} ms")]
    TimedOut {
        /// Configured timeout duration in milliseconds.
        timeout_ms: u64,
    },

    /// Hook invocation was cancelled via [`CancelToken`].
    #[error("hook invocation cancelled: {0}")]
    Cancelled(String),

    /// Hook returned syntactically valid JSON that violated semantic response invariants.
    #[error("invalid hook response: {0}")]
    InvalidResponse(String),

    /// Proposed hook patch violated [`CapabilityScope`] or strict path containment rules.
    #[error("hook capability violation: {reason}")]
    CapabilityViolation {
        /// Explanation of the rejected permission or path violation.
        reason: String,
    },
}

impl HookError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::HttpStatus { retryable, .. } => *retryable,
            Self::HttpClient(_)
            | Self::TimedOut { .. }
            | Self::Sandbox(WorkerError::Spawn { .. } | WorkerError::Io(_)) => true,
            Self::SubprocessFailed { cancelled, .. } => !*cancelled,
            Self::InvalidConfig(_)
            | Self::InvalidPayload(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::Sandbox(_)
            | Self::ResponseTooLarge { .. }
            | Self::Cancelled(_)
            | Self::InvalidResponse(_)
            | Self::CapabilityViolation { .. } => false,
        }
    }
}

/// Discriminant identifying the Forge lifecycle hook being invoked.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    /// Merge or rebase conflict resolution hook.
    ConflictResolution,
    /// Failed CI target triage hook.
    FailureTriage,
}

impl HookKind {
    /// Returns the canonical snake-case wire identifier for this hook kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConflictResolution => "conflict_resolution",
            Self::FailureTriage => "failure_triage",
        }
    }
}

impl fmt::Display for HookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const fn default_conflict_hook_kind() -> HookKind {
    HookKind::ConflictResolution
}

const fn default_triage_hook_kind() -> HookKind {
    HookKind::FailureTriage
}

const fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_HOOK_RESPONSE_BYTES
}

/// Complete replacement contents proposed by a hook for a single canonical repository path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedFilePatch {
    /// Validated repository-relative target path.
    pub path: CanonicalPath,
    /// Replacement UTF-8 file content proposed for `path`.
    pub new_content: String,
}

impl ProposedFilePatch {
    /// Creates a new [`ProposedFilePatch`] targeting `path`.
    #[must_use]
    pub fn new(path: CanonicalPath, new_content: impl Into<String>) -> Self {
        Self {
            path,
            new_content: new_content.into(),
        }
    }
}

/// Per-file conflict details supplied to a conflict-resolution hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictFileDiff {
    /// Repository-relative canonical path of the conflicted file.
    pub path: CanonicalPath,
    /// Structured 3-way conflict hunks (`base`, `ours`, `theirs`) in source order.
    #[serde(default)]
    pub hunks: Vec<LineConflictHunk>,
    /// Optional diff3 conflict-marked text (`<<<<<<< ours`, `||||||| base`, `=======`, `>>>>>>> theirs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_markers: Option<String>,
    /// Optional common ancestor (`base`) content snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snippet: Option<String>,
    /// Optional target (`ours`) content snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ours_snippet: Option<String>,
    /// Optional incoming (`theirs`) content snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theirs_snippet: Option<String>,
}

impl ConflictFileDiff {
    /// Creates an empty [`ConflictFileDiff`] for `path`.
    #[must_use]
    pub const fn new(path: CanonicalPath) -> Self {
        Self {
            path,
            hunks: Vec::new(),
            conflict_markers: None,
            base_snippet: None,
            ours_snippet: None,
            theirs_snippet: None,
        }
    }

    /// Attaches structured 3-way line conflict hunks.
    #[must_use]
    pub fn with_hunks(mut self, hunks: Vec<LineConflictHunk>) -> Self {
        self.hunks = hunks;
        self
    }

    /// Attaches rendered diff3 conflict-marked text.
    #[must_use]
    pub fn with_conflict_markers(mut self, conflict_markers: impl Into<String>) -> Self {
        self.conflict_markers = Some(conflict_markers.into());
        self
    }

    /// Attaches optional `base`, `ours`, and `theirs` text snippets.
    #[must_use]
    pub fn with_snippets(
        mut self,
        base_snippet: Option<String>,
        ours_snippet: Option<String>,
        theirs_snippet: Option<String>,
    ) -> Self {
        self.base_snippet = base_snippet;
        self.ours_snippet = ours_snippet;
        self.theirs_snippet = theirs_snippet;
        self
    }
}

/// Versioned request payload dispatched to a conflict-resolution hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHookPayload {
    /// Wire schema version (must equal [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook discriminant (`conflict_resolution`).
    #[serde(default = "default_conflict_hook_kind")]
    pub hook_kind: HookKind,
    /// Repository identifier where the conflict occurred.
    pub repo_id: RepoId,
    /// Target branch or ref onto which `changeset_id` is landing or rebasing.
    pub target_ref: RefName,
    /// Identifier of the conflicted changeset.
    pub changeset_id: ChangesetId,
    /// Repository-relative canonical paths currently in conflict.
    pub conflicted_paths: Vec<CanonicalPath>,
    /// Per-file conflict hunks, markers, and 3-way snippets.
    #[serde(default)]
    pub conflict_diffs: Vec<ConflictFileDiff>,
    /// Least-privilege [`CapabilityScope`] granted to this hook invocation.
    pub capability_scope: CapabilityScope,
    /// Optional local workspace directory path available to subprocess hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<PathBuf>,
}

impl ConflictHookPayload {
    /// Creates a new [`ConflictHookPayload`] stamped with [`HOOK_SCHEMA_VERSION`].
    #[must_use]
    pub const fn new(
        repo_id: RepoId,
        target_ref: RefName,
        changeset_id: ChangesetId,
        conflicted_paths: Vec<CanonicalPath>,
        capability_scope: CapabilityScope,
    ) -> Self {
        Self {
            schema_version: HOOK_SCHEMA_VERSION,
            hook_kind: HookKind::ConflictResolution,
            repo_id,
            target_ref,
            changeset_id,
            conflicted_paths,
            conflict_diffs: Vec::new(),
            capability_scope,
            working_dir: None,
        }
    }

    /// Attaches per-file conflict diffs/hunks.
    #[must_use]
    pub fn with_conflict_diffs(mut self, conflict_diffs: Vec<ConflictFileDiff>) -> Self {
        self.conflict_diffs = conflict_diffs;
        self
    }

    /// Attaches an optional local workspace directory for subprocess hooks.
    #[must_use]
    pub fn with_working_dir(mut self, working_dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(working_dir.into());
        self
    }
}

/// Decision returned by a conflict-resolution hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConflictResolutionDecision {
    /// Hook proposes replacement contents for conflicted (or scope-authorized) paths.
    ProposePatches {
        /// Validated file patches to apply.
        patches: Vec<ProposedFilePatch>,
        /// Short summary of the resolution.
        summary: String,
    },
    /// Hook explicitly declines resolution and requests rejection fallback.
    FallbackReject {
        /// Explanation for why automatic resolution could not be completed.
        reason: String,
    },
}

/// Versioned response returned by a conflict-resolution hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHookResponse {
    /// Wire schema version (must equal [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Conflict resolution decision proposed by the hook.
    pub decision: ConflictResolutionDecision,
    /// Optional model-agnostic diagnostic key-value metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
}

impl ConflictHookResponse {
    /// Creates a new [`ConflictHookResponse`] stamped with [`HOOK_SCHEMA_VERSION`].
    #[must_use]
    pub const fn new(decision: ConflictResolutionDecision) -> Self {
        Self {
            schema_version: HOOK_SCHEMA_VERSION,
            decision,
            metadata: None,
        }
    }

    /// Attaches optional key-value metadata to this response.
    #[must_use]
    pub fn with_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Versioned request payload dispatched to a CI failure-triage hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureTriageHookPayload {
    /// Wire schema version (must equal [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook discriminant (`failure_triage`).
    #[serde(default = "default_triage_hook_kind")]
    pub hook_kind: HookKind,
    /// Repository identifier owning the failed target.
    pub repo_id: RepoId,
    /// Changeset identifier under test.
    pub changeset_id: ChangesetId,
    /// Target label that failed execution (e.g., `//crates/dvalin-core:test`).
    pub target_name: String,
    /// Process exit code, or `None` if terminated by signal/timeout.
    pub exit_code: Option<i32>,
    /// Bounded UTF-8 excerpt from target `stdout`.
    #[serde(default)]
    pub stdout_excerpt: String,
    /// Bounded UTF-8 excerpt from target `stderr`.
    #[serde(default)]
    pub stderr_excerpt: String,
    /// Optional CAS [`BlobId`] containing full target `stdout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_blob: Option<BlobId>,
    /// Optional CAS [`BlobId`] containing full target `stderr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_blob: Option<BlobId>,
    /// 1-based execution attempt count of the failing target.
    pub attempt: u32,
    /// Least-privilege [`CapabilityScope`] granted to this hook invocation.
    pub capability_scope: CapabilityScope,
}

impl FailureTriageHookPayload {
    /// Creates a new [`FailureTriageHookPayload`] stamped with [`HOOK_SCHEMA_VERSION`].
    #[must_use]
    pub fn new(
        repo_id: RepoId,
        changeset_id: ChangesetId,
        target_name: impl Into<String>,
        exit_code: Option<i32>,
        attempt: u32,
        capability_scope: CapabilityScope,
    ) -> Self {
        Self {
            schema_version: HOOK_SCHEMA_VERSION,
            hook_kind: HookKind::FailureTriage,
            repo_id,
            changeset_id,
            target_name: target_name.into(),
            exit_code,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
            stdout_blob: None,
            stderr_blob: None,
            attempt,
            capability_scope,
        }
    }

    /// Attaches bounded `stdout` and `stderr` excerpts.
    #[must_use]
    pub fn with_excerpts(
        mut self,
        stdout_excerpt: impl Into<String>,
        stderr_excerpt: impl Into<String>,
    ) -> Self {
        self.stdout_excerpt = stdout_excerpt.into();
        self.stderr_excerpt = stderr_excerpt.into();
        self
    }

    /// Attaches optional CAS log [`BlobId`] references for full `stdout` and `stderr`.
    #[must_use]
    pub const fn with_log_blobs(
        mut self,
        stdout_blob: Option<BlobId>,
        stderr_blob: Option<BlobId>,
    ) -> Self {
        self.stdout_blob = stdout_blob;
        self.stderr_blob = stderr_blob;
        self
    }
}

/// Recommended disposition returned by a failure-triage hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriageDisposition {
    /// Failure looks transient; retry the target after an optional delay.
    RetryTarget {
        /// Rationale for retrying the failed target.
        reason: String,
        /// Optional suggested delay before retrying, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backoff_ms: Option<u64>,
    },
    /// Deterministic regression detected; bisect history and revert the culprit changeset.
    BisectAndRevert {
        /// Rationale for triggering bisection and revert.
        reason: String,
    },
    /// Propose bounded fix patches (strictly requires `Permission::Write` in [`CapabilityScope`]).
    ProposeFixPatches {
        /// Validated replacement file patches to apply.
        patches: Vec<ProposedFilePatch>,
        /// Short summary of the proposed fix.
        summary: String,
    },
    /// Escalate the failure for human operator investigation.
    EscalateHuman {
        /// Summary for human operators.
        summary: String,
    },
}

/// Versioned response returned by a failure-triage hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureTriageHookResponse {
    /// Wire schema version (must equal [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Recommended triage disposition.
    pub disposition: TriageDisposition,
    /// Optional model-agnostic diagnostic key-value metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
}

impl FailureTriageHookResponse {
    /// Creates a new [`FailureTriageHookResponse`] stamped with [`HOOK_SCHEMA_VERSION`].
    #[must_use]
    pub const fn new(disposition: TriageDisposition) -> Self {
        Self {
            schema_version: HOOK_SCHEMA_VERSION,
            disposition,
            metadata: None,
        }
    }

    /// Attaches optional key-value metadata to this response.
    #[must_use]
    pub fn with_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Model-agnostic transport backend used by [`HookDispatcher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HookTransport {
    /// Executes a local CLI command inside [`SandboxRunner`] (`env_clear()` + `Stdin::null()`).
    ///
    /// The JSON payload is written to a private `0600` temporary file inside an isolated `0700`
    /// ephemeral working directory and exposed strictly via [`PAYLOAD_FILE_ENV_VAR`]
    /// (`DVALIN_HOOK_PAYLOAD_FILE`). Using [`PAYLOAD_FILE_ARG_PLACEHOLDER`] in `args` is
    /// rejected. An RAII guard deletes the temporary file and directory when the attempt completes.
    CliSubprocess {
        /// Executable program path or name.
        program: String,
        /// Command-line arguments (must not contain `{payload_file}`).
        #[serde(default)]
        args: Vec<String>,
        /// Host environment variable names explicitly allowlisted into the sandboxed child.
        #[serde(default)]
        env_allowlist: Vec<String>,
        /// Explicit environment variables injected into the sandboxed child.
        #[serde(default)]
        extra_env: BTreeMap<String, String>,
    },
    /// Posts the JSON payload to an `HTTPS` (or explicitly permitted `HTTP`) webhook endpoint.
    HttpWebhook {
        /// Webhook endpoint URL (`https://` by default, or `http://` when
        /// [`HookPolicy::allow_insecure_http`] is enabled).
        url: String,
        /// Optional `Bearer` authorization token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_token: Option<String>,
        /// Additional custom HTTP request headers.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Maximum response body size accepted from this endpoint, in bytes.
        #[serde(default = "default_max_response_bytes")]
        max_response_bytes: usize,
    },
}

impl HookTransport {
    /// Constructs a [`HookTransport::CliSubprocess`] with empty environment allowlist and extras.
    #[must_use]
    pub fn cli(program: impl Into<String>, args: Vec<String>) -> Self {
        Self::CliSubprocess {
            program: program.into(),
            args,
            env_allowlist: Vec::new(),
            extra_env: BTreeMap::new(),
        }
    }

    /// Constructs a [`HookTransport::HttpWebhook`] with [`DEFAULT_MAX_HOOK_RESPONSE_BYTES`].
    #[must_use]
    pub fn webhook(url: impl Into<String>) -> Self {
        Self::HttpWebhook {
            url: url.into(),
            bearer_token: None,
            headers: BTreeMap::new(),
            max_response_bytes: DEFAULT_MAX_HOOK_RESPONSE_BYTES,
        }
    }
}

/// Safe fallback action taken when a hook fails, times out, emits malformed output, or violates
/// [`CapabilityScope`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackDisposition {
    /// Reject the operation (default fallback for conflict resolution hooks).
    Reject,
    /// Trigger bisection and revert.
    Revert,
    /// Escalate to human operators (default fallback for failure triage hooks).
    Escalate,
}

/// Timeout, retry, response-size, capability, and fallback policy governing [`HookDispatcher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookPolicy {
    /// Maximum wall-clock duration allowed per attempt.
    pub timeout: Duration,
    /// Maximum number of retry attempts after an initial transient failure (`0` = no retries).
    pub max_retries: u32,
    /// Base backoff duration between retryable attempts (doubled exponentially up to 30s).
    pub retry_backoff: Duration,
    /// Maximum accepted hook response payload size in bytes (`stdout` or HTTP body).
    pub max_response_bytes: usize,
    /// Enforces strict conflict-path containment (patches must target `conflicted_paths` unless
    /// explicitly listed in `capability_scope.path_prefixes`).
    pub strict_capability_check: bool,
    /// Optional explicit fallback disposition overriding the hook-kind default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_disposition: Option<FallbackDisposition>,
    /// Optional `4xx` HTTP status codes treated as retryable (`5xx` is always retryable).
    #[serde(default)]
    pub retryable_http_statuses: Vec<u16>,
    /// Allows plaintext `http://` webhook URLs (`false` by default; requires `https://`).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Allows webhook connections resolving to loopback, private RFC1918, link-local / IMDS,
    /// ULA, multicast, or unspecified IPs (`false` by default).
    #[serde(default)]
    pub allow_private_ips: bool,
}

impl HookPolicy {
    /// Creates a [`HookPolicy`] with the supplied `timeout` and safe production defaults.
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            max_retries: DEFAULT_HOOK_MAX_RETRIES,
            retry_backoff: DEFAULT_HOOK_RETRY_BACKOFF,
            max_response_bytes: DEFAULT_MAX_HOOK_RESPONSE_BYTES,
            strict_capability_check: true,
            fallback_disposition: None,
            retryable_http_statuses: Vec::new(),
            allow_insecure_http: false,
            allow_private_ips: false,
        }
    }

    /// Sets the per-attempt timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the maximum number of retry attempts after an initial transient failure (capped at
    /// [`MAX_HOOK_RETRIES`]).
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Sets the base retry backoff duration.
    #[must_use]
    pub const fn with_retry_backoff(mut self, retry_backoff: Duration) -> Self {
        self.retry_backoff = retry_backoff;
        self
    }

    /// Sets the maximum accepted hook response size in bytes (capped at
    /// [`MAX_HOOK_RESPONSE_BYTES`]).
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Controls strict conflict-path containment checking.
    #[must_use]
    pub const fn with_strict_capability_check(mut self, strict: bool) -> Self {
        self.strict_capability_check = strict;
        self
    }

    /// Overrides the default [`FallbackDisposition`] emitted on hook failure or violation.
    #[must_use]
    pub const fn with_fallback_disposition(mut self, disposition: FallbackDisposition) -> Self {
        self.fallback_disposition = Some(disposition);
        self
    }

    /// Configures specific `4xx` HTTP status codes to treat as retryable.
    #[must_use]
    pub fn with_retryable_http_statuses(mut self, statuses: Vec<u16>) -> Self {
        self.retryable_http_statuses = statuses;
        self
    }

    /// Controls whether plaintext `http://` webhook URLs are permitted (unsafe outside isolated
    /// local tests).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Controls whether private, loopback, or link-local webhook destination IPs are permitted.
    #[must_use]
    pub const fn with_allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    fn effective_fallback(&self, kind: HookKind) -> FallbackDisposition {
        self.fallback_disposition.unwrap_or(match kind {
            HookKind::ConflictResolution => FallbackDisposition::Reject,
            HookKind::FailureTriage => FallbackDisposition::Escalate,
        })
    }
}

impl Default for HookPolicy {
    fn default() -> Self {
        Self::new(DEFAULT_HOOK_TIMEOUT)
    }
}

/// Deterministic outcome returned by [`HookDispatcher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum HookOutcome<R> {
    /// Hook returned a syntactically valid, capability-authorized response.
    Resolved {
        /// Validated hook response.
        response: R,
        /// Total number of transport attempts executed (`1` = succeeded on initial attempt).
        attempts: u32,
        /// Total wall-clock duration across all attempts, in milliseconds.
        duration_ms: u64,
    },
    /// Hook failed, timed out, returned invalid output, or violated [`CapabilityScope`], and was
    /// safely downgraded to a fallback disposition.
    Fallback {
        /// Safe fallback action for the Forge caller.
        disposition: FallbackDisposition,
        /// Human-readable reason describing why fallback occurred.
        reason: String,
        /// Total transport attempts executed before falling back.
        attempts: u32,
    },
}

impl<R> HookOutcome<R> {
    /// Returns `true` when the hook resolved cleanly without falling back.
    #[must_use]
    pub const fn is_resolved(&self) -> bool {
        matches!(self, Self::Resolved { .. })
    }

    /// Returns `true` when the dispatcher downgraded to [`HookOutcome::Fallback`].
    #[must_use]
    pub const fn is_fallback(&self) -> bool {
        matches!(self, Self::Fallback { .. })
    }

    /// Returns the total transport attempts recorded for this outcome.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Resolved { attempts, .. } | Self::Fallback { attempts, .. } => *attempts,
        }
    }

    /// Extracts the validated response if `self` is [`HookOutcome::Resolved`].
    #[must_use]
    pub fn into_response(self) -> Option<R> {
        match self {
            Self::Resolved { response, .. } => Some(response),
            Self::Fallback { .. } => None,
        }
    }
}

/// Model-agnostic hook dispatcher enforcing timeouts, bounded retries, response bounds, and
/// [`CapabilityScope`] path containment.
#[derive(Clone, Debug)]
pub struct HookDispatcher {
    transport: HookTransport,
    policy: HookPolicy,
    sandbox: SandboxRunner,
}

impl HookDispatcher {
    /// Constructs a validated [`HookDispatcher`] for `transport` and `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`HookError::InvalidConfig`] if `policy` bounds (`timeout`, `max_retries`,
    /// `max_response_bytes`) fail validation, if a CLI command/environment specification is
    /// invalid or uses `{payload_file}`, or if a webhook URL/header/token violates SSRF/HTTPS
    /// rules.
    pub fn new(transport: HookTransport, policy: HookPolicy) -> Result<Self> {
        validate_policy(&policy)?;
        validate_transport(&transport, &policy)?;

        let effective_max = match &transport {
            HookTransport::CliSubprocess { .. } => policy.max_response_bytes,
            HookTransport::HttpWebhook {
                max_response_bytes, ..
            } => policy.max_response_bytes.min(*max_response_bytes),
        };
        let sandbox =
            SandboxRunner::new().with_max_output_bytes(Some(effective_max.saturating_add(1)));

        Ok(Self {
            transport,
            policy,
            sandbox,
        })
    }

    /// Returns the configured [`HookTransport`].
    #[must_use]
    pub const fn transport(&self) -> &HookTransport {
        &self.transport
    }

    /// Returns the configured [`HookPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &HookPolicy {
        &self.policy
    }

    /// Dispatches a conflict-resolution hook and validates every proposed patch against
    /// `payload.capability_scope` and `payload.conflicted_paths`.
    ///
    /// # Errors
    ///
    /// Returns [`HookError::InvalidPayload`] if `payload.schema_version != HOOK_SCHEMA_VERSION`,
    /// `payload.hook_kind != HookKind::ConflictResolution`, or a CLI `working_dir` does not exist;
    /// returns [`HookError::Json`] or [`HookError::Io`] only if encoding the request or writing the
    /// local temporary payload file fails. Runtime transport failures, timeouts, invalid responses,
    /// and capability violations are safely downgraded into `Ok(HookOutcome::Fallback { .. })`.
    pub async fn dispatch_conflict_hook(
        &self,
        payload: &ConflictHookPayload,
    ) -> Result<HookOutcome<ConflictHookResponse>> {
        self.dispatch_conflict_hook_cancellable(payload, None).await
    }

    /// Dispatches a conflict-resolution hook with cooperative cancellation via [`CancelToken`].
    ///
    /// # Errors
    ///
    /// Same as [`HookDispatcher::dispatch_conflict_hook`].
    pub async fn dispatch_conflict_hook_cancellable(
        &self,
        payload: &ConflictHookPayload,
        cancel: Option<&CancelToken>,
    ) -> Result<HookOutcome<ConflictHookResponse>> {
        validate_conflict_payload(payload, &self.transport)?;
        let payload_bytes = serde_json::to_vec(payload)?;

        self.dispatch_with_retries(
            HookKind::ConflictResolution,
            &payload_bytes,
            payload.working_dir.as_deref(),
            cancel,
            |response: &ConflictHookResponse| {
                validate_conflict_response(payload, response, self.policy.strict_capability_check)
            },
        )
        .await
    }

    /// Dispatches a CI failure-triage hook and validates any proposed fix patches against
    /// `payload.capability_scope`.
    ///
    /// # Errors
    ///
    /// Returns [`HookError::InvalidPayload`] if `payload.schema_version != HOOK_SCHEMA_VERSION` or
    /// `payload.hook_kind != HookKind::FailureTriage`; returns [`HookError::Json`] or
    /// [`HookError::Io`] only if encoding the request or writing the local temporary payload file
    /// fails. Runtime transport failures, timeouts, invalid responses, and capability violations
    /// are safely downgraded into `Ok(HookOutcome::Fallback { .. })`.
    pub async fn dispatch_triage_hook(
        &self,
        payload: &FailureTriageHookPayload,
    ) -> Result<HookOutcome<FailureTriageHookResponse>> {
        self.dispatch_triage_hook_cancellable(payload, None).await
    }

    /// Dispatches a CI failure-triage hook with cooperative cancellation via [`CancelToken`].
    ///
    /// # Errors
    ///
    /// Same as [`HookDispatcher::dispatch_triage_hook`].
    pub async fn dispatch_triage_hook_cancellable(
        &self,
        payload: &FailureTriageHookPayload,
        cancel: Option<&CancelToken>,
    ) -> Result<HookOutcome<FailureTriageHookResponse>> {
        validate_triage_payload(payload)?;
        let payload_bytes = serde_json::to_vec(payload)?;

        self.dispatch_with_retries(
            HookKind::FailureTriage,
            &payload_bytes,
            None,
            cancel,
            |response: &FailureTriageHookResponse| validate_triage_response(payload, response),
        )
        .await
    }

    async fn dispatch_with_retries<Resp, V>(
        &self,
        kind: HookKind,
        payload_bytes: &[u8],
        working_dir: Option<&Path>,
        cancel: Option<&CancelToken>,
        validate_response: V,
    ) -> Result<HookOutcome<Resp>>
    where
        Resp: serde::de::DeserializeOwned,
        V: Fn(&Resp) -> Result<()>,
    {
        let fallback_disposition = self.policy.effective_fallback(kind);
        let max_attempts = self.policy.max_retries.saturating_add(1);
        let overall_start = Instant::now();

        for attempt in 1..=max_attempts {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Ok(HookOutcome::Fallback {
                    disposition: fallback_disposition,
                    reason: "hook invocation cancelled before attempt".to_owned(),
                    attempts: attempt.saturating_sub(1),
                });
            }

            match self
                .execute_single_attempt(kind, payload_bytes, working_dir, cancel)
                .await
            {
                Ok(raw_bytes) => {
                    return Ok(parse_and_validate_response(
                        &raw_bytes,
                        fallback_disposition,
                        attempt,
                        overall_start,
                        &validate_response,
                    ));
                }
                Err(err) => {
                    if let HookError::Io(io_err) = err {
                        return Err(HookError::Io(io_err));
                    }
                    if !err.is_retryable() || attempt == max_attempts {
                        tracing::warn!(
                            hook_kind = kind.as_str(),
                            attempt,
                            max_attempts,
                            error = %err,
                            "hook invocation downgraded to fallback"
                        );
                        return Ok(HookOutcome::Fallback {
                            disposition: fallback_disposition,
                            reason: err.to_string(),
                            attempts: attempt,
                        });
                    }
                    tracing::debug!(
                        hook_kind = kind.as_str(),
                        attempt,
                        max_attempts,
                        error = %err,
                        "retrying transient hook failure"
                    );
                    if !sleep_with_cancel(backoff_delay(&self.policy, attempt), cancel).await {
                        return Ok(HookOutcome::Fallback {
                            disposition: fallback_disposition,
                            reason: "hook invocation cancelled during retry backoff".to_owned(),
                            attempts: attempt,
                        });
                    }
                }
            }
        }

        Ok(HookOutcome::Fallback {
            disposition: fallback_disposition,
            reason: "hook retry loop exhausted".to_owned(),
            attempts: max_attempts,
        })
    }

    async fn execute_single_attempt(
        &self,
        kind: HookKind,
        payload_bytes: &[u8],
        working_dir: Option<&Path>,
        cancel: Option<&CancelToken>,
    ) -> Result<Vec<u8>> {
        match &self.transport {
            HookTransport::CliSubprocess {
                program,
                args,
                env_allowlist,
                extra_env,
            } => {
                self.execute_cli_attempt(
                    program,
                    args,
                    env_allowlist,
                    extra_env,
                    payload_bytes,
                    working_dir,
                    cancel,
                )
                .await
            }
            HookTransport::HttpWebhook {
                url,
                bearer_token,
                headers,
                max_response_bytes,
            } => {
                let effective_max = self.policy.max_response_bytes.min(*max_response_bytes);
                self.execute_webhook_attempt(
                    kind,
                    url,
                    bearer_token.as_deref(),
                    headers,
                    effective_max,
                    payload_bytes,
                    cancel,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_cli_attempt(
        &self,
        program: &str,
        args: &[String],
        env_allowlist: &[String],
        extra_env: &BTreeMap<String, String>,
        payload_bytes: &[u8],
        _working_dir: Option<&Path>,
        cancel: Option<&CancelToken>,
    ) -> Result<Vec<u8>> {
        // Always isolate CLI hook execution inside an ephemeral `0700` directory cleaned up on
        // drop, passing the payload path strictly via `DVALIN_HOOK_PAYLOAD_FILE`.
        let payload_guard = TempPayloadGuard::create(payload_bytes)?;
        let payload_path_str = payload_guard.payload_path().to_string_lossy().into_owned();

        let mut merged_env = extra_env.clone();
        merged_env.insert(PAYLOAD_FILE_ENV_VAR.to_owned(), payload_path_str);

        let config = SandboxConfig::new(self.policy.timeout)
            .with_env_allowlist(env_allowlist.to_vec())
            .with_extra_env(merged_env);

        let spec = SandboxCommandSpec::new(program, payload_guard.working_dir())
            .with_args(args.to_vec())
            .with_config(config);

        let output = self.sandbox.run_cancellable(&spec, cancel).await?;
        drop(payload_guard);

        interpret_sandbox_output(output, self.policy.max_response_bytes, self.policy.timeout)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_webhook_attempt(
        &self,
        kind: HookKind,
        url: &str,
        bearer_token: Option<&str>,
        headers: &BTreeMap<String, String>,
        max_response_bytes: usize,
        payload_bytes: &[u8],
        cancel: Option<&CancelToken>,
    ) -> Result<Vec<u8>> {
        let client = resolve_and_build_pinned_client(url, &self.policy).await?;
        let header_map = build_webhook_headers(kind, bearer_token, headers)?;
        let request = client
            .post(url)
            .headers(header_map)
            .body(payload_bytes.to_vec());

        let timeout = self.policy.timeout;
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let fut = send_and_read_webhook(
            request,
            max_response_bytes,
            &self.policy.retryable_http_statuses,
            timeout,
        );

        let timed = tokio::time::timeout(timeout, async {
            if let Some(tok) = cancel {
                let mut tok_owned = tok.clone();
                tokio::select! {
                    res = fut => res,
                    () = tok_owned.cancelled() => Err(HookError::Cancelled(
                        "HTTP webhook aborted by cancellation token".to_owned(),
                    )),
                }
            } else {
                fut.await
            }
        })
        .await;

        match timed {
            Ok(inner) => inner,
            Err(_) => Err(HookError::TimedOut { timeout_ms }),
        }
    }
}

fn parse_and_validate_response<Resp, V>(
    raw_bytes: &[u8],
    fallback_disposition: FallbackDisposition,
    attempt: u32,
    overall_start: Instant,
    validate_response: &V,
) -> HookOutcome<Resp>
where
    Resp: serde::de::DeserializeOwned,
    V: Fn(&Resp) -> Result<()>,
{
    let response: Resp = match serde_json::from_slice(raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return HookOutcome::Fallback {
                disposition: fallback_disposition,
                reason: format!("invalid hook JSON response: {err}"),
                attempts: attempt,
            };
        }
    };

    if let Err(err) = validate_response(&response) {
        return HookOutcome::Fallback {
            disposition: fallback_disposition,
            reason: err.to_string(),
            attempts: attempt,
        };
    }

    let duration_ms = u64::try_from(overall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    HookOutcome::Resolved {
        response,
        attempts: attempt,
        duration_ms,
    }
}

fn interpret_sandbox_output(
    output: SandboxOutput,
    max_response_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if output.timed_out {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        return Err(HookError::TimedOut { timeout_ms });
    }
    if output.cancelled {
        return Err(HookError::Cancelled(
            "CLI hook subprocess terminated by cancellation token".to_owned(),
        ));
    }
    if !output.succeeded() {
        return Err(HookError::SubprocessFailed {
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            cancelled: output.cancelled,
            stderr_excerpt: bounded_utf8_excerpt(&output.stderr, MAX_DIAGNOSTIC_EXCERPT_BYTES),
        });
    }
    if output.stdout.len() > max_response_bytes {
        return Err(HookError::ResponseTooLarge {
            actual_bytes: output.stdout.len(),
            max_bytes: max_response_bytes,
        });
    }
    Ok(output.stdout)
}

fn map_reqwest_error(err: reqwest::Error, timeout: Duration) -> HookError {
    if err.is_timeout() {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        HookError::TimedOut { timeout_ms }
    } else {
        HookError::HttpClient(err)
    }
}

async fn send_and_read_webhook(
    request: reqwest::RequestBuilder,
    max_response_bytes: usize,
    retryable_4xx: &[u16],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let response = request
        .send()
        .await
        .map_err(|err| map_reqwest_error(err, timeout))?;
    let status = response.status();
    if status.is_success() {
        return read_bounded_http_body(response, max_response_bytes, timeout).await;
    }

    let status_u16 = status.as_u16();
    let retryable = status.is_server_error()
        || (status.is_client_error() && retryable_4xx.contains(&status_u16));
    drop(response);
    Err(HookError::HttpStatus {
        status: status_u16,
        retryable,
    })
}

async fn read_bounded_http_body(
    mut response: reqwest::Response,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if let Some(content_len) = response.content_length()
        && let Ok(declared) = usize::try_from(content_len)
        && declared > max_bytes
    {
        return Err(HookError::ResponseTooLarge {
            actual_bytes: declared,
            max_bytes,
        });
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| map_reqwest_error(err, timeout))?
    {
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(HookError::ResponseTooLarge {
                actual_bytes: next_len,
                max_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn validate_policy(policy: &HookPolicy) -> Result<()> {
    if policy.timeout.is_zero() {
        return Err(HookError::InvalidConfig(
            "hook policy timeout must be greater than zero".to_owned(),
        ));
    }
    if policy.max_retries > MAX_HOOK_RETRIES {
        return Err(HookError::InvalidConfig(format!(
            "hook policy max_retries ({}) exceeds maximum {MAX_HOOK_RETRIES}",
            policy.max_retries
        )));
    }
    if policy.max_response_bytes == 0 || policy.max_response_bytes > MAX_HOOK_RESPONSE_BYTES {
        return Err(HookError::InvalidConfig(format!(
            "hook policy max_response_bytes ({}) must be in 1..={MAX_HOOK_RESPONSE_BYTES}",
            policy.max_response_bytes
        )));
    }
    Ok(())
}

fn validate_transport(transport: &HookTransport, policy: &HookPolicy) -> Result<()> {
    match transport {
        HookTransport::CliSubprocess {
            program,
            args,
            env_allowlist,
            extra_env,
        } => validate_cli_transport(program, args, env_allowlist, extra_env),
        HookTransport::HttpWebhook {
            url,
            bearer_token,
            headers,
            max_response_bytes,
        } => {
            validate_webhook_transport(
                url,
                bearer_token.as_deref(),
                headers,
                *max_response_bytes,
                policy,
            )?;
            let _client = reqwest::Client::builder()
                .use_rustls_tls()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(policy.timeout)
                .build()?;
            Ok(())
        }
    }
}

fn validate_cli_transport(
    program: &str,
    args: &[String],
    env_allowlist: &[String],
    extra_env: &BTreeMap<String, String>,
) -> Result<()> {
    if program.is_empty() || program.contains('\0') {
        return Err(HookError::InvalidConfig(
            "CLI hook program must be non-empty and must not contain NUL bytes".to_owned(),
        ));
    }
    for arg in args {
        if arg.contains('\0') {
            return Err(HookError::InvalidConfig(
                "CLI hook args must not contain NUL bytes".to_owned(),
            ));
        }
        if arg.contains(PAYLOAD_FILE_ARG_PLACEHOLDER) {
            return Err(HookError::InvalidConfig(format!(
                "CLI hook args must not contain `{PAYLOAD_FILE_ARG_PLACEHOLDER}`; read payload path from `{PAYLOAD_FILE_ENV_VAR}`"
            )));
        }
    }
    for key in env_allowlist {
        validate_env_key(key)?;
    }
    for (key, value) in extra_env {
        validate_env_key(key)?;
        if value.contains('\0') {
            return Err(HookError::InvalidConfig(format!(
                "CLI hook extra_env `{key}` contains NUL byte"
            )));
        }
    }
    Ok(())
}

fn validate_env_key(key: &str) -> Result<()> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(HookError::InvalidConfig(format!(
            "invalid environment variable key `{key}`"
        )));
    }
    Ok(())
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
    let is_ietf_prot = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_test_net_1 = octets[0] == 192 && octets[1] == 0 && octets[2] == 2;
    let is_test_net_2 = octets[0] == 198 && octets[1] == 51 && octets[2] == 100;
    let is_test_net_3 = octets[0] == 203 && octets[1] == 0 && octets[2] == 113;
    let is_reserved = (octets[0] & 0xf0) == 0xf0;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || is_cgnat
        || is_benchmark
        || is_ietf_prot
        || is_test_net_1
        || is_test_net_2
        || is_test_net_3
        || is_reserved
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && (segs[7] == 0 || segs[7] == 1)) {
        let compat_v4 = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
        return is_forbidden_ipv4(compat_v4);
    }
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local
}

fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_localhost_hostname(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
}

async fn resolve_and_build_pinned_client(
    url: &str,
    policy: &HookPolicy,
) -> Result<reqwest::Client> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|err| HookError::InvalidConfig(format!("invalid webhook URL `{url}`: {err}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| HookError::InvalidConfig(format!("webhook URL `{url}` is missing host")))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| HookError::InvalidConfig(format!("webhook URL `{url}` is missing port")))?;
    let lookup_host_str = host.trim_start_matches('[').trim_end_matches(']');

    let resolved: Vec<SocketAddr> = if let Ok(ip) = lookup_host_str.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((lookup_host_str, port))
            .await
            .map_err(|err| {
                HookError::InvalidConfig(format!("failed to resolve webhook host `{host}`: {err}"))
            })?
            .collect()
    };

    if resolved.is_empty() {
        return Err(HookError::InvalidConfig(format!(
            "webhook host `{host}` resolved to no addresses"
        )));
    }

    if !policy.allow_private_ips {
        for addr in &resolved {
            if is_forbidden_ssrf_ip(addr.ip()) {
                return Err(HookError::InvalidConfig(format!(
                    "webhook URL `{url}` resolves to blocked private/reserved IP {}",
                    addr.ip()
                )));
            }
        }
    }

    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(policy.timeout);

    if lookup_host_str.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(lookup_host_str, &resolved);
    }

    Ok(builder.build()?)
}

fn validate_webhook_transport(
    url: &str,
    bearer_token: Option<&str>,
    headers: &BTreeMap<String, String>,
    max_response_bytes: usize,
    policy: &HookPolicy,
) -> Result<()> {
    if max_response_bytes == 0 || max_response_bytes > MAX_HOOK_RESPONSE_BYTES {
        return Err(HookError::InvalidConfig(format!(
            "webhook max_response_bytes ({max_response_bytes}) must be in 1..={MAX_HOOK_RESPONSE_BYTES}"
        )));
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|err| HookError::InvalidConfig(format!("invalid webhook URL `{url}`: {err}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_insecure_http => {}
        "http" => {
            return Err(HookError::InvalidConfig(format!(
                "webhook URL `{url}` requires https:// unless allow_insecure_http is enabled"
            )));
        }
        _ => {
            return Err(HookError::InvalidConfig(format!(
                "webhook URL `{url}` must use https (or http when allow_insecure_http is enabled)"
            )));
        }
    }
    let Some(host) = parsed.host_str() else {
        return Err(HookError::InvalidConfig(format!(
            "webhook URL `{url}` must include a host"
        )));
    };
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if !policy.allow_private_ips {
        if let Ok(ip) = clean_host.parse::<IpAddr>()
            && is_forbidden_ssrf_ip(ip)
        {
            return Err(HookError::InvalidConfig(format!(
                "webhook URL `{url}` targets blocked private/reserved IP {ip}"
            )));
        }
        if is_localhost_hostname(clean_host) {
            return Err(HookError::InvalidConfig(format!(
                "webhook URL `{url}` targets blocked localhost hostname"
            )));
        }
    }
    if let Some(token) = bearer_token {
        if token.is_empty() {
            return Err(HookError::InvalidConfig(
                "webhook bearer_token must not be empty when specified".to_owned(),
            ));
        }
        let header_val = format!("Bearer {token}");
        HeaderValue::from_str(&header_val).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook bearer_token header value: {err}"))
        })?;
    }
    for (name, value) in headers {
        HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook header name `{name}`: {err}"))
        })?;
        HeaderValue::from_str(value).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook header value for `{name}`: {err}"))
        })?;
    }
    Ok(())
}

fn build_webhook_headers(
    kind: HookKind,
    bearer_token: Option<&str>,
    extra_headers: &BTreeMap<String, String>,
) -> Result<HeaderMap> {
    let mut header_map = HeaderMap::new();
    for (name, value) in extra_headers {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook header name `{name}`: {err}"))
        })?;
        let header_val = HeaderValue::from_str(value).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook header value for `{name}`: {err}"))
        })?;
        header_map.insert(header_name, header_val);
    }
    header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    header_map.insert(
        HeaderName::from_static("x-dvalin-hook-kind"),
        HeaderValue::from_static(kind.as_str()),
    );
    if let Some(token) = bearer_token {
        let auth_val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|err| {
            HookError::InvalidConfig(format!("invalid webhook bearer_token: {err}"))
        })?;
        header_map.insert(AUTHORIZATION, auth_val);
    }
    Ok(header_map)
}

fn validate_conflict_payload(
    payload: &ConflictHookPayload,
    transport: &HookTransport,
) -> Result<()> {
    if payload.schema_version != HOOK_SCHEMA_VERSION {
        return Err(HookError::InvalidPayload(format!(
            "unsupported conflict hook payload schema_version {}; expected {HOOK_SCHEMA_VERSION}",
            payload.schema_version
        )));
    }
    if payload.hook_kind != HookKind::ConflictResolution {
        return Err(HookError::InvalidPayload(format!(
            "conflict payload hook_kind mismatch: expected `conflict_resolution`, got `{}`",
            payload.hook_kind
        )));
    }
    if matches!(transport, HookTransport::CliSubprocess { .. })
        && let Some(dir) = &payload.working_dir
        && !dir.is_dir()
    {
        return Err(HookError::InvalidPayload(format!(
            "conflict payload working_dir `{}` does not exist or is not a directory",
            dir.display()
        )));
    }
    Ok(())
}

fn validate_triage_payload(payload: &FailureTriageHookPayload) -> Result<()> {
    if payload.schema_version != HOOK_SCHEMA_VERSION {
        return Err(HookError::InvalidPayload(format!(
            "unsupported triage hook payload schema_version {}; expected {HOOK_SCHEMA_VERSION}",
            payload.schema_version
        )));
    }
    if payload.hook_kind != HookKind::FailureTriage {
        return Err(HookError::InvalidPayload(format!(
            "triage payload hook_kind mismatch: expected `failure_triage`, got `{}`",
            payload.hook_kind
        )));
    }
    if payload.target_name.trim().is_empty() {
        return Err(HookError::InvalidPayload(
            "triage payload target_name must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a [`ConflictHookResponse`] against the request payload's [`CapabilityScope`] and
/// conflicted paths.
///
/// # Errors
///
/// Returns [`HookError::InvalidResponse`] if `response.schema_version` mismatches or
/// `ProposePatches` has empty or duplicate patch paths, or [`HookError::CapabilityViolation`] if
/// any proposed patch is unauthorized by `payload.capability_scope` or escapes conflicted paths
/// when `strict_capability_check` is `true`.
pub fn validate_conflict_response(
    payload: &ConflictHookPayload,
    response: &ConflictHookResponse,
    strict_capability_check: bool,
) -> Result<()> {
    if response.schema_version != HOOK_SCHEMA_VERSION {
        return Err(HookError::InvalidResponse(format!(
            "unsupported conflict hook response schema_version {}; expected {HOOK_SCHEMA_VERSION}",
            response.schema_version
        )));
    }

    if let ConflictResolutionDecision::ProposePatches { patches, .. } = &response.decision {
        let conflicted_set: BTreeSet<&CanonicalPath> = payload.conflicted_paths.iter().collect();
        let strict_allowed = strict_capability_check.then_some(&conflicted_set);
        validate_proposed_patches(
            patches,
            &payload.repo_id,
            &payload.capability_scope,
            strict_allowed,
        )?;
    }

    Ok(())
}

/// Validates a [`FailureTriageHookResponse`] against the request payload's [`CapabilityScope`].
///
/// # Errors
///
/// Returns [`HookError::InvalidResponse`] if `response.schema_version` mismatches or
/// `ProposeFixPatches` has empty or duplicate patch paths, or [`HookError::CapabilityViolation`]
/// if `ProposeFixPatches` is emitted without `Permission::Write` (or `Permission::Admin`) on the
/// target repository and path prefix in `payload.capability_scope`.
pub fn validate_triage_response(
    payload: &FailureTriageHookPayload,
    response: &FailureTriageHookResponse,
) -> Result<()> {
    if response.schema_version != HOOK_SCHEMA_VERSION {
        return Err(HookError::InvalidResponse(format!(
            "unsupported triage hook response schema_version {}; expected {HOOK_SCHEMA_VERSION}",
            response.schema_version
        )));
    }

    if let TriageDisposition::ProposeFixPatches { patches, .. } = &response.disposition {
        validate_proposed_patches(patches, &payload.repo_id, &payload.capability_scope, None)?;
    }

    Ok(())
}

fn validate_proposed_patches(
    patches: &[ProposedFilePatch],
    repo_id: &RepoId,
    scope: &CapabilityScope,
    strict_conflicted_paths: Option<&BTreeSet<&CanonicalPath>>,
) -> Result<()> {
    if patches.is_empty() {
        return Err(HookError::InvalidResponse(
            "hook proposed zero file patches".to_owned(),
        ));
    }

    let mut seen_paths = BTreeSet::new();
    for patch in patches {
        CanonicalPath::parse(patch.path.as_str()).map_err(|err| {
            HookError::InvalidResponse(format!("invalid proposed patch path: {err}"))
        })?;

        if !seen_paths.insert(&patch.path) {
            return Err(HookError::InvalidResponse(format!(
                "duplicate proposed patch for path `{}`",
                patch.path
            )));
        }

        if !scope.allows(repo_id, Permission::Write, Some(&patch.path)) {
            return Err(HookError::CapabilityViolation {
                reason: format!(
                    "capability scope for repo `{}` denies `write` permission on `{}` (target repo `{repo_id}`)",
                    scope.repo, patch.path
                ),
            });
        }

        if let Some(conflicted_set) = strict_conflicted_paths {
            let in_conflicted = conflicted_set.contains(&patch.path);
            let explicitly_listed_in_scope = scope
                .path_prefixes
                .iter()
                .any(|allowed| allowed == &patch.path);
            if !in_conflicted && !explicitly_listed_in_scope {
                return Err(HookError::CapabilityViolation {
                    reason: format!(
                        "proposed conflict patch `{}` is outside conflicted_paths and not explicitly listed in capability_scope.path_prefixes",
                        patch.path
                    ),
                });
            }
        }
    }

    Ok(())
}

fn backoff_delay(policy: &HookPolicy, failed_attempt: u32) -> Duration {
    if policy.retry_backoff.is_zero() {
        return Duration::ZERO;
    }
    let shift = failed_attempt.saturating_sub(1).min(MAX_BACKOFF_SHIFT);
    let factor = 1u32 << shift;
    policy
        .retry_backoff
        .saturating_mul(factor)
        .min(MAX_RETRY_BACKOFF)
}

async fn sleep_with_cancel(duration: Duration, cancel: Option<&CancelToken>) -> bool {
    if duration.is_zero() {
        return !cancel.is_some_and(CancelToken::is_cancelled);
    }
    if let Some(tok) = cancel {
        let mut tok_owned = tok.clone();
        tokio::select! {
            () = tokio::time::sleep(duration) => true,
            () = tok_owned.cancelled() => false,
        }
    } else {
        tokio::time::sleep(duration).await;
        true
    }
}

fn bounded_utf8_excerpt(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).trim().to_owned()
}

struct TempPayloadGuard {
    payload_path: PathBuf,
    working_dir: PathBuf,
}

impl TempPayloadGuard {
    fn create(payload_bytes: &[u8]) -> Result<Self> {
        let base_tmp = std::env::temp_dir();
        let pid = std::process::id();
        let dir = create_unique_ephemeral_dir(&base_tmp, pid)?;
        let mut guard_dir = EphemeralDirGuard {
            path: Some(dir.clone()),
        };
        let payload_path = create_unique_payload_file(&dir, pid, payload_bytes)?;
        let working_dir = guard_dir.disarm().unwrap_or(dir);

        Ok(Self {
            payload_path,
            working_dir,
        })
    }

    fn payload_path(&self) -> &Path {
        &self.payload_path
    }

    fn working_dir(&self) -> &Path {
        &self.working_dir
    }
}

impl Drop for TempPayloadGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.payload_path);
        let _ = fs::remove_dir_all(&self.working_dir);
    }
}

struct EphemeralDirGuard {
    path: Option<PathBuf>,
}

impl EphemeralDirGuard {
    fn disarm(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = &self.path {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn create_unique_ephemeral_dir(base: &Path, pid: u32) -> Result<PathBuf> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let seq = PAYLOAD_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("dvalin-hook-wd-{pid}-{seq}"));
        match fs::create_dir(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700))?;
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(HookError::Io(err)),
        }
    }
    Err(HookError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted attempts creating unique ephemeral hook working directory",
    )))
}

fn create_unique_payload_file(dir: &Path, pid: u32, payload_bytes: &[u8]) -> Result<PathBuf> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let seq = PAYLOAD_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("dvalin-hook-payload-{pid}-{seq}.json"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(payload_bytes).and_then(|()| file.flush()) {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(HookError::Io(err));
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(HookError::Io(err)),
        }
    }

    Err(HookError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted attempts creating unique hook payload file",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample_conflict_payload() -> Result<ConflictHookPayload> {
        let repo = RepoId::parse("dvalin").map_err(|e| HookError::InvalidPayload(e.to_string()))?;
        let target_ref = RefName::parse("refs/heads/main")
            .map_err(|e| HookError::InvalidPayload(e.to_string()))?;
        let cs = ChangesetId::hash_canonical(b"conflict-cs");
        let path = CanonicalPath::parse("src/lib.rs")
            .map_err(|e| HookError::InvalidPayload(e.to_string()))?;
        let scope = CapabilityScope::new(
            repo.clone(),
            vec![path.clone()],
            BTreeSet::from([Permission::Read, Permission::Write]),
        );
        Ok(ConflictHookPayload::new(
            repo,
            target_ref,
            cs,
            vec![path],
            scope,
        ))
    }

    #[test]
    fn schema_round_trip_preserves_version_and_variants() -> TestResult {
        let mut conflict = sample_conflict_payload()?;
        let hunk = LineConflictHunk {
            base_start_line: Some(10),
            base_lines: vec!["let x = 1;".to_owned()],
            ours_lines: vec!["let x = 2;".to_owned()],
            theirs_lines: vec!["let x = 3;".to_owned()],
        };
        let path = CanonicalPath::parse("src/lib.rs")?;
        conflict = conflict.with_conflict_diffs(vec![
            ConflictFileDiff::new(path.clone())
                .with_hunks(vec![hunk])
                .with_conflict_markers(
                    "<<<<<<< ours\nlet x = 2;\n=======\nlet x = 3;\n>>>>>>> theirs\n",
                ),
        ]);

        let encoded = serde_json::to_string(&conflict)?;
        let decoded: ConflictHookPayload = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, conflict);
        assert_eq!(decoded.schema_version, HOOK_SCHEMA_VERSION);
        assert_eq!(decoded.hook_kind, HookKind::ConflictResolution);

        let resp = ConflictHookResponse::new(ConflictResolutionDecision::ProposePatches {
            patches: vec![ProposedFilePatch::new(path, "let x = 4;\n")],
            summary: "combined change".to_owned(),
        })
        .with_metadata(BTreeMap::from([(
            "strategy".to_owned(),
            "merge".to_owned(),
        )]));
        let resp_json = serde_json::to_string(&resp)?;
        let resp_decoded: ConflictHookResponse = serde_json::from_str(&resp_json)?;
        assert_eq!(resp_decoded, resp);

        let repo = RepoId::parse("dvalin")?;
        let triage = FailureTriageHookPayload::new(
            repo.clone(),
            ChangesetId::hash_canonical(b"fail-cs"),
            "//crates/dvalin-forge:test",
            Some(101),
            1,
            CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read])),
        )
        .with_excerpts("running 1 test", "panicked at assertion")
        .with_log_blobs(
            Some(BlobId::hash_bytes(b"stdout")),
            Some(BlobId::hash_bytes(b"stderr")),
        );
        let triage_json = serde_json::to_string(&triage)?;
        let triage_decoded: FailureTriageHookPayload = serde_json::from_str(&triage_json)?;
        assert_eq!(triage_decoded, triage);
        assert_eq!(triage_decoded.hook_kind, HookKind::FailureTriage);

        let triage_resp = FailureTriageHookResponse::new(TriageDisposition::RetryTarget {
            reason: "transient socket reset".to_owned(),
            backoff_ms: Some(500),
        });
        let triage_resp_json = serde_json::to_string(&triage_resp)?;
        let triage_resp_decoded: FailureTriageHookResponse =
            serde_json::from_str(&triage_resp_json)?;
        assert_eq!(triage_resp_decoded, triage_resp);
        Ok(())
    }

    #[test]
    fn dispatcher_rejects_invalid_configs_up_front() {
        assert!(matches!(
            HookDispatcher::new(HookTransport::cli("", Vec::new()), HookPolicy::default()),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::cli("/bin/true", Vec::new()),
                HookPolicy::new(Duration::ZERO),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::cli("/bin/true", Vec::new()),
                HookPolicy::default().with_max_response_bytes(0),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::webhook("ftp://example.invalid/hook"),
                HookPolicy::default(),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::HttpWebhook {
                    url: "https://hooks.example.com/hook".to_owned(),
                    bearer_token: Some(String::new()),
                    headers: BTreeMap::new(),
                    max_response_bytes: 1024,
                },
                HookPolicy::default(),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::HttpWebhook {
                    url: "https://hooks.example.com/hook".to_owned(),
                    bearer_token: None,
                    headers: BTreeMap::from([("bad header".to_owned(), "v".to_owned())]),
                    max_response_bytes: 1024,
                },
                HookPolicy::default(),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::cli("/bin/echo", vec!["{payload_file}".to_owned()]),
                HookPolicy::default(),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::cli("/bin/true", Vec::new()),
                HookPolicy::default().with_max_retries(MAX_HOOK_RETRIES + 1),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        assert!(matches!(
            HookDispatcher::new(
                HookTransport::cli("/bin/true", Vec::new()),
                HookPolicy::default().with_max_response_bytes(MAX_HOOK_RESPONSE_BYTES + 1),
            ),
            Err(HookError::InvalidConfig(_))
        ));
    }

    #[test]
    fn webhook_ssrf_blocks_private_reserved_and_insecure_urls() -> TestResult {
        assert!(matches!(
            HookDispatcher::new(
                HookTransport::webhook("http://hooks.example.com/hook"),
                HookPolicy::default(),
            ),
            Err(HookError::InvalidConfig(_))
        ));

        for blocked_url in [
            "https://127.0.0.1:8080/hook",
            "https://10.1.2.3/hook",
            "https://172.16.5.4/hook",
            "https://192.168.1.50/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]:8443/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://localhost/hook",
        ] {
            assert!(
                matches!(
                    HookDispatcher::new(HookTransport::webhook(blocked_url), HookPolicy::default()),
                    Err(HookError::InvalidConfig(_))
                ),
                "expected SSRF block for {blocked_url}"
            );
        }

        let public_v4: IpAddr = "93.184.216.34".parse()?;
        assert!(!is_forbidden_ssrf_ip(public_v4));
        let redacted_err = HookError::HttpStatus {
            status: 502,
            retryable: true,
        };
        assert_eq!(
            redacted_err.to_string(),
            "hook HTTP endpoint returned status 502"
        );
        Ok(())
    }

    #[test]
    fn validate_conflict_and_triage_responses_enforce_capabilities_and_paths() -> TestResult {
        let payload = sample_conflict_payload()?;
        let valid_path = CanonicalPath::parse("src/lib.rs")?;
        let extra_path = CanonicalPath::parse("src/other.rs")?;

        let ok_resp = ConflictHookResponse::new(ConflictResolutionDecision::ProposePatches {
            patches: vec![ProposedFilePatch::new(valid_path.clone(), "fn ok() {}\n")],
            summary: "ok".to_owned(),
        });
        validate_conflict_response(&payload, &ok_resp, true)?;

        // Empty patches rejected as InvalidResponse.
        let empty_resp = ConflictHookResponse::new(ConflictResolutionDecision::ProposePatches {
            patches: Vec::new(),
            summary: "none".to_owned(),
        });
        assert!(matches!(
            validate_conflict_response(&payload, &empty_resp, true),
            Err(HookError::InvalidResponse(_))
        ));

        // Duplicate paths rejected as InvalidResponse.
        let dup_resp = ConflictHookResponse::new(ConflictResolutionDecision::ProposePatches {
            patches: vec![
                ProposedFilePatch::new(valid_path.clone(), "a"),
                ProposedFilePatch::new(valid_path, "b"),
            ],
            summary: "dup".to_owned(),
        });
        assert!(matches!(
            validate_conflict_response(&payload, &dup_resp, true),
            Err(HookError::InvalidResponse(_))
        ));

        // Path outside conflicted_paths blocked in strict mode even when scope has wildcard prefix.
        let mut wildcard_payload = payload.clone();
        wildcard_payload.capability_scope.path_prefixes.clear();
        let escape_resp = ConflictHookResponse::new(ConflictResolutionDecision::ProposePatches {
            patches: vec![ProposedFilePatch::new(extra_path.clone(), "bad")],
            summary: "touch unrelated".to_owned(),
        });
        assert!(matches!(
            validate_conflict_response(&wildcard_payload, &escape_resp, true),
            Err(HookError::CapabilityViolation { .. })
        ));
        // Non-strict mode allows when CapabilityScope has wildcard prefix and Write permission.
        validate_conflict_response(&wildcard_payload, &escape_resp, false)?;

        // Explicitly listing the extra path in CapabilityScope allows it even in strict mode.
        wildcard_payload
            .capability_scope
            .path_prefixes
            .push(extra_path.clone());
        validate_conflict_response(&wildcard_payload, &escape_resp, true)?;

        // Read-only triage scope rejects ProposeFixPatches.
        let repo = RepoId::parse("dvalin")?;
        let ro_triage = FailureTriageHookPayload::new(
            repo.clone(),
            ChangesetId::hash_canonical(b"triage"),
            "//core:test",
            Some(1),
            1,
            CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read])),
        );
        let patch_triage = FailureTriageHookResponse::new(TriageDisposition::ProposeFixPatches {
            patches: vec![ProposedFilePatch::new(extra_path, "fix")],
            summary: "unauthorized fix".to_owned(),
        });
        assert!(matches!(
            validate_triage_response(&ro_triage, &patch_triage),
            Err(HookError::CapabilityViolation { .. })
        ));

        // Path traversal in JSON fails deserialization before validation.
        let traversal_json = r#"{
            "schema_version": 1,
            "decision": {
                "kind": "propose_patches",
                "patches": [{"path": "../etc/passwd", "new_content": "pwn"}],
                "summary": "bad"
            }
        }"#;
        assert!(serde_json::from_str::<ConflictHookResponse>(traversal_json).is_err());
        Ok(())
    }

    #[test]
    fn temp_payload_guard_writes_and_cleans_up_on_drop() -> TestResult {
        let payload_path;
        let working_dir_path;
        {
            let guard = TempPayloadGuard::create(b"{\"hello\":true}")?;
            payload_path = guard.payload_path().to_path_buf();
            working_dir_path = guard.working_dir().to_path_buf();
            assert!(payload_path.is_file());
            assert!(working_dir_path.is_dir());
            assert_eq!(fs::read(&payload_path)?, b"{\"hello\":true}");
        }
        assert!(!payload_path.exists());
        assert!(!working_dir_path.exists());
        Ok(())
    }
}
