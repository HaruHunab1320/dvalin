//! Warm Copy-on-Write (`CoW`) worker pool executing isolated target jobs and persisting
//! logs into `CasStore`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dvalin_core::{
    ActorId, BlobId, CasStore, ChangesetId, MaterializeRequest, RepoId, TreeId,
    WorkspaceBackendKind, WorkspaceId, WorkspaceProvider,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::action_cache::{ActionCache, ActionKey, ActionResult, CacheTrustTier, ExecutionRecord};
use crate::env_layer::{EnvLayerCache, EnvLayerError};
use crate::graph::EnvLayerSpec;
use crate::sandbox::{
    CancelController, CancelToken, Result, SandboxCommandSpec, SandboxConfig, SandboxOutput,
    SandboxRunner, WorkerError,
};

/// Default maximum number of concurrent sandboxed jobs in [`WorkerPoolConfig::default`].
pub const DEFAULT_WORKER_CONCURRENCY: usize = 4;

/// Default graceful shutdown drain timeout used by [`WorkerPoolConfig::default`].
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

static NEXT_WORKSPACE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`WarmWorkerPool`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPoolConfig {
    /// Maximum number of concurrent worker jobs (and materialized `CoW` workspaces).
    pub concurrency: usize,
    /// Baseline sandbox configuration merged with each [`WorkerJob`].
    pub default_sandbox: SandboxConfig,
    /// Grace period during [`WarmWorkerPool::shutdown`] before cancelling in-flight jobs.
    pub shutdown_drain_timeout: Duration,
}

impl WorkerPoolConfig {
    /// Creates a [`WorkerPoolConfig`] with `concurrency` slots and sensible defaults.
    #[must_use]
    pub fn new(concurrency: usize) -> Self {
        Self {
            concurrency,
            default_sandbox: SandboxConfig::default(),
            shutdown_drain_timeout: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT,
        }
    }

    /// Sets the pool's baseline [`SandboxConfig`].
    #[must_use]
    pub fn with_default_sandbox(mut self, default_sandbox: SandboxConfig) -> Self {
        self.default_sandbox = default_sandbox;
        self
    }

    /// Sets the graceful shutdown drain timeout.
    #[must_use]
    pub const fn with_shutdown_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.shutdown_drain_timeout = drain_timeout;
        self
    }
}

impl Default for WorkerPoolConfig {
    fn default() -> Self {
        Self::new(DEFAULT_WORKER_CONCURRENCY)
    }
}

/// Output-capture hook attached to a [`WorkerJob`] to archive declared workspace outputs and
/// publish an [`ActionResult`] before ephemeral `CoW` workspace destruction.
#[derive(Clone, Debug)]
pub struct WorkerOutputCapture {
    /// Target [`ActionCache`] receiving staged artifacts and cache index publication.
    pub cache: ActionCache,
    /// Deterministic action cache key computed for this job execution.
    pub action_key: ActionKey,
    /// Trust tier (`Main` or `PullRequest`) isolating cache index writes.
    pub trust_tier: CacheTrustTier,
    /// Declared workspace-relative output paths or glob patterns captured prior to cleanup.
    pub declared_outputs: Vec<String>,
}

/// Single CI target execution job submitted to [`WarmWorkerPool`].
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use dvalin_core::{RepoId, TreeId};
/// use dvalin_forge::worker::WorkerJob;
///
/// let repo = RepoId::parse("dvalin")?;
/// let tree = TreeId::hash_canonical(b"empty");
/// let job = WorkerJob::new("job-1", "//core:test", repo, tree, vec!["/bin/true".to_owned()])
///     .with_timeout(Duration::from_secs(30));
/// assert_eq!(job.job_id, "job-1");
/// assert_eq!(job.timeout, Some(Duration::from_secs(30)));
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerJob {
    /// Unique identifier for this job invocation.
    pub job_id: String,
    /// Human-readable target label (e.g., `//crates/dvalin-core:test`).
    pub target_name: String,
    /// Repository checked out into the ephemeral `CoW` workspace.
    pub repo_id: RepoId,
    /// Canonical root [`TreeId`] materialized for this job.
    pub tree_id: TreeId,
    /// Command argv (`command[0]` is executable program, remaining elements are arguments).
    pub command: Vec<String>,
    /// Requested host environment variable names permitted for this job (intersected with operator ceiling).
    pub env_allowlist: Vec<String>,
    /// Explicit environment variables requested for this job (filtered by operator ceiling when configured).
    pub extra_env: BTreeMap<String, String>,
    /// Optional job-specific timeout overriding [`WorkerPoolConfig::default_sandbox`].
    pub timeout: Option<Duration>,
    /// Shared environment layers hydrated via [`EnvLayerCache`] prior to executing `command`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_layers: Vec<EnvLayerSpec>,
    /// Trust tier (`Main` or `PullRequest`) isolating shared [`EnvLayerCache`] reads and writes.
    #[serde(default)]
    pub trust_tier: CacheTrustTier,
    /// Optional output-capture hook archiving declared outputs before workspace destruction.
    #[serde(skip)]
    pub capture_cache: Option<WorkerOutputCapture>,
}

impl PartialEq for WorkerJob {
    fn eq(&self, other: &Self) -> bool {
        self.job_id == other.job_id
            && self.target_name == other.target_name
            && self.repo_id == other.repo_id
            && self.tree_id == other.tree_id
            && self.command == other.command
            && self.env_allowlist == other.env_allowlist
            && self.extra_env == other.extra_env
            && self.timeout == other.timeout
            && self.env_layers == other.env_layers
            && self.trust_tier == other.trust_tier
    }
}

impl Eq for WorkerJob {}

impl WorkerJob {
    /// Constructs a [`WorkerJob`] with empty per-job environment allowlist/overrides and no timeout override.
    #[must_use]
    pub fn new(
        job_id: impl Into<String>,
        target_name: impl Into<String>,
        repo_id: RepoId,
        tree_id: TreeId,
        command: Vec<String>,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            target_name: target_name.into(),
            repo_id,
            tree_id,
            command,
            env_allowlist: Vec::new(),
            extra_env: BTreeMap::new(),
            timeout: None,
            env_layers: Vec::new(),
            trust_tier: CacheTrustTier::Main,
            capture_cache: None,
        }
    }

    /// Appends or sets per-job environment allowlist names.
    #[must_use]
    pub fn with_env_allowlist(mut self, env_allowlist: Vec<String>) -> Self {
        self.env_allowlist = env_allowlist;
        self
    }

    /// Sets explicit per-job environment variable overrides.
    #[must_use]
    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }

    /// Sets a per-job execution timeout override.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets shared environment layers hydrated into the job workspace before execution.
    #[must_use]
    pub fn with_env_layers(mut self, env_layers: Vec<EnvLayerSpec>) -> Self {
        self.env_layers = env_layers;
        self
    }

    /// Sets the cache trust tier (`Main` or `PullRequest`) governing [`EnvLayerCache`] isolation.
    #[must_use]
    pub const fn with_trust_tier(mut self, trust_tier: CacheTrustTier) -> Self {
        self.trust_tier = trust_tier;
        self
    }

    /// Attaches output archiving and trust-tiered [`ActionCache`] publication prior to
    /// workspace destruction.
    #[must_use]
    pub fn with_output_capture(mut self, capture: WorkerOutputCapture) -> Self {
        self.capture_cache = Some(capture);
        self
    }
}

/// Streaming lifecycle events emitted by [`WarmWorkerPool`] over a bounded `mpsc` channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkerEvent {
    /// Job was accepted into the pool queue and awaits a concurrency slot.
    JobQueued {
        /// Unique job identifier.
        job_id: String,
        /// Target name associated with the job.
        target_name: String,
    },
    /// Ephemeral Copy-on-Write workspace was materialized for the job.
    WorkspaceMaterialized {
        /// Unique job identifier.
        job_id: String,
        /// Materialized workspace identifier.
        workspace_id: WorkspaceId,
        /// `CoW` projection backend used by [`WorkspaceProvider`].
        backend: WorkspaceBackendKind,
    },
    /// Sandboxed command execution started inside the materialized workspace.
    JobStarted {
        /// Unique job identifier.
        job_id: String,
        /// Target name associated with the job.
        target_name: String,
        /// Workspace identifier where the command is running.
        workspace_id: WorkspaceId,
    },
    /// Command completed successfully with exit code `0`.
    JobFinished {
        /// Unique job identifier.
        job_id: String,
        /// Target name associated with the job.
        target_name: String,
        /// Process exit code (`0`).
        exit_code: i32,
        /// Wall-clock command duration in milliseconds.
        duration_ms: u64,
    },
    /// Command failed (non-zero exit code, timeout, or spawn failure).
    JobFailed {
        /// Unique job identifier.
        job_id: String,
        /// Target name associated with the job.
        target_name: String,
        /// Exit code if the process exited normally with a non-zero status.
        exit_code: Option<i32>,
        /// `true` if terminated due to timeout.
        timed_out: bool,
        /// Failure summary message.
        reason: String,
        /// Wall-clock duration in milliseconds.
        duration_ms: u64,
    },
    /// Job was cancelled while queued or in-flight.
    JobCancelled {
        /// Unique job identifier.
        job_id: String,
        /// Target name associated with the job.
        target_name: String,
        /// Wall-clock execution duration in milliseconds before cancellation.
        duration_ms: u64,
    },
    /// Ephemeral `CoW` workspace cleanup finished (`cleaned == false` indicates recorded error).
    WorkspaceDestroyed {
        /// Unique job identifier.
        job_id: String,
        /// Workspace identifier that was destroyed.
        workspace_id: WorkspaceId,
        /// `true` if [`WorkspaceProvider::destroy`] succeeded.
        cleaned: bool,
        /// Error detail when `cleaned == false`.
        error: Option<String>,
    },
}

/// Execution result and CAS log digests produced for a completed [`WorkerJob`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerJobResult {
    /// Unique job identifier.
    pub job_id: String,
    /// Target label for the job.
    pub target_name: String,
    /// Process exit code, or `None` if terminated by signal (timeout/cancellation).
    pub exit_code: Option<i32>,
    /// Content-addressed [`BlobId`] storing captured standard output.
    pub stdout_blob: BlobId,
    /// Content-addressed [`BlobId`] storing captured standard error.
    pub stderr_blob: BlobId,
    /// `true` if the command timed out.
    pub timed_out: bool,
    /// `true` if the command was cancelled.
    pub cancelled: bool,
    /// Elapsed command runtime in milliseconds.
    pub duration_ms: u64,
    /// `true` if the ephemeral `CoW` workspace was destroyed cleanly.
    pub workspace_cleaned: bool,
    /// Action cache result archived before workspace destruction when output capture was enabled
    /// and execution + cleanup succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_result: Option<ActionResult>,
}

impl WorkerJobResult {
    /// Returns `true` if the job exited with `0`, was neither timed out nor cancelled, and its
    /// workspace was cleaned up.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        matches!(self.exit_code, Some(0))
            && !self.timed_out
            && !self.cancelled
            && self.workspace_cleaned
    }
}

/// Handle returned by [`WarmWorkerPool::spawn_batch`] allowing callers to cancel or await a batch.
#[derive(Debug)]
pub struct BatchHandle {
    cancel_controller: CancelController,
    join_handle: JoinHandle<Vec<Result<WorkerJobResult>>>,
}

impl BatchHandle {
    /// Signals cooperative cancellation to all queued and in-flight jobs in this batch.
    pub fn cancel(&self) {
        self.cancel_controller.cancel();
    }

    /// Returns a [`CancelToken`] observing this batch's cancellation state.
    #[must_use]
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel_controller.token()
    }

    /// Awaits completion of every job in the batch, preserving input order.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::Channel`] if the batch coordinator task panicked or was aborted.
    pub async fn wait(self) -> Result<Vec<Result<WorkerJobResult>>> {
        self.join_handle
            .await
            .map_err(|err| WorkerError::Channel(format!("batch coordinator task failed: {err}")))
    }
}

struct WarmWorkerPoolInner {
    config: WorkerPoolConfig,
    cas: Arc<dyn CasStore>,
    workspaces: Arc<dyn WorkspaceProvider>,
    env_layer_cache: Option<EnvLayerCache>,
    runner: SandboxRunner,
    semaphore: Arc<Semaphore>,
    event_tx: Mutex<Option<mpsc::Sender<WorkerEvent>>>,
    accepting: AtomicBool,
    shutdown_cancel: CancelController,
    active_jobs_tx: Arc<watch::Sender<usize>>,
}

/// Warm Copy-on-Write worker pool bounding concurrent jobs and ensuring ephemeral workspaces
/// are materialized from `CasStore`, isolated via [`SandboxRunner`], and always destroyed.
#[derive(Clone)]
pub struct WarmWorkerPool {
    inner: Arc<WarmWorkerPoolInner>,
}

impl fmt::Debug for WarmWorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarmWorkerPool")
            .field("config", &self.inner.config)
            .field("accepting", &self.inner.accepting.load(Ordering::Relaxed))
            .field("active_jobs", &self.active_jobs())
            .finish_non_exhaustive()
    }
}

impl WarmWorkerPool {
    /// Creates a new [`WarmWorkerPool`] backed by shared `cas` and `workspaces` providers.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::InvalidConfig`] if `config.concurrency == 0`.
    pub fn new(
        config: WorkerPoolConfig,
        cas: Arc<dyn CasStore>,
        workspaces: Arc<dyn WorkspaceProvider>,
    ) -> Result<Self> {
        if config.concurrency == 0 {
            return Err(WorkerError::InvalidConfig(
                "worker pool concurrency must be at least 1".to_owned(),
            ));
        }

        let semaphore = Arc::new(Semaphore::new(config.concurrency));
        let (active_jobs_tx, _active_rx) = watch::channel(0usize);

        Ok(Self {
            inner: Arc::new(WarmWorkerPoolInner {
                config,
                cas,
                workspaces,
                env_layer_cache: None,
                runner: SandboxRunner::new(),
                semaphore,
                event_tx: Mutex::new(None),
                accepting: AtomicBool::new(true),
                shutdown_cancel: CancelController::new(),
                active_jobs_tx: Arc::new(active_jobs_tx),
            }),
        })
    }

    /// Attaches a bounded [`WorkerEvent`] channel sender to this pool.
    #[must_use]
    pub fn with_event_sender(self, sender: mpsc::Sender<WorkerEvent>) -> Self {
        let mut guard = match self.inner.event_tx.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(sender);
        drop(guard);
        self
    }

    /// Attaches a shared [`EnvLayerCache`] used to hydrate `WorkerJob::env_layers` prior to
    /// running sandboxed job commands.
    #[must_use]
    pub fn with_env_layer_cache(self, cache: EnvLayerCache) -> Self {
        let mut inner =
            Arc::try_unwrap(self.inner).unwrap_or_else(|shared| clone_pool_inner(&shared));
        inner.env_layer_cache = Some(cache);
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Replaces the [`SandboxRunner`] used by this pool (e.g., to customize stream capture caps).
    #[must_use]
    pub fn with_sandbox_runner(self, runner: SandboxRunner) -> Self {
        let mut inner =
            Arc::try_unwrap(self.inner).unwrap_or_else(|shared| clone_pool_inner(&shared));
        inner.runner = runner;
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Returns the attached shared [`EnvLayerCache`], if configured.
    #[must_use]
    pub fn env_layer_cache(&self) -> Option<&EnvLayerCache> {
        self.inner.env_layer_cache.as_ref()
    }

    /// Returns the pool configuration.
    #[must_use]
    pub fn config(&self) -> &WorkerPoolConfig {
        &self.inner.config
    }

    /// Returns the number of currently available concurrency permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.inner.semaphore.available_permits()
    }

    /// Returns the number of queued or currently executing jobs tracked by this pool.
    #[must_use]
    pub fn active_jobs(&self) -> usize {
        *self.inner.active_jobs_tx.borrow()
    }

    /// Executes a single `job` inside an ephemeral Copy-on-Write workspace.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::ShuttingDown`] if the pool is shutting down,
    /// [`WorkerError::InvalidCommand`] / [`WorkerError::InvalidConfig`] on invalid job inputs,
    /// [`WorkerError::WorkspaceLease`] if workspace materialization fails,
    /// [`WorkerError::Spawn`] / [`WorkerError::SandboxSetup`] / [`WorkerError::Io`] on execution
    /// failure, or [`WorkerError::Cas`] if storing `stdout`/`stderr` blobs fails.
    pub async fn execute_job(&self, job: WorkerJob) -> Result<WorkerJobResult> {
        self.execute_job_inner(job, None).await
    }

    /// Executes a single `job` with cooperative cancellation via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::Cancelled`] if cancelled before starting, or the same errors as
    /// [`WarmWorkerPool::execute_job`]. When cancelled mid-execution, returns
    /// `Ok(WorkerJobResult { cancelled: true, .. })` after destroying the workspace.
    pub async fn execute_job_cancellable(
        &self,
        job: WorkerJob,
        cancel: CancelToken,
    ) -> Result<WorkerJobResult> {
        self.execute_job_inner(job, Some(cancel)).await
    }

    /// Executes a batch of `jobs` in parallel (bounded by `config.concurrency`), returning one
    /// result per job in input order.
    pub async fn execute_batch(&self, jobs: Vec<WorkerJob>) -> Vec<Result<WorkerJobResult>> {
        self.execute_batch_impl(jobs, None).await
    }

    /// Executes a batch of `jobs` in parallel with shared cancellation via `cancel`.
    pub async fn execute_batch_cancellable(
        &self,
        jobs: Vec<WorkerJob>,
        cancel: CancelToken,
    ) -> Vec<Result<WorkerJobResult>> {
        self.execute_batch_impl(jobs, Some(cancel)).await
    }

    /// Spawns `jobs` concurrently in the background and returns a [`BatchHandle`] for cancellation
    /// and awaiting results.
    #[must_use]
    pub fn spawn_batch(&self, jobs: Vec<WorkerJob>) -> BatchHandle {
        let (cancel_controller, token) = CancelController::pair();
        let pool = self.clone();
        let join_handle =
            tokio::spawn(async move { pool.execute_batch_cancellable(jobs, token).await });
        BatchHandle {
            cancel_controller,
            join_handle,
        }
    }

    /// Rejects new job submissions, waits up to `config.shutdown_drain_timeout` for active jobs to
    /// finish, cancels any remaining jobs if the drain deadline expires, and closes the semaphore.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::TimedOut`] if active worker tasks fail to clean up even after the
    /// post-timeout cancellation grace period.
    pub async fn shutdown(&self) -> Result<()> {
        self.inner.accepting.store(false, Ordering::SeqCst);
        let mut active_rx = self.inner.active_jobs_tx.subscribe();
        let drain_timeout = self.inner.config.shutdown_drain_timeout;

        let drained = tokio::time::timeout(drain_timeout, async {
            let _ = active_rx.wait_for(|&count| count == 0).await;
        })
        .await;

        if drained.is_err() {
            tracing::warn!(
                drain_timeout_ms = drain_timeout.as_millis(),
                active_jobs = self.active_jobs(),
                "worker pool drain timeout elapsed; cancelling remaining in-flight jobs"
            );
            self.inner.shutdown_cancel.cancel();
            let post_cancel = tokio::time::timeout(Duration::from_secs(5), async {
                let _ = active_rx.wait_for(|&count| count == 0).await;
            })
            .await;
            if post_cancel.is_err() {
                self.inner.semaphore.close();
                return Err(WorkerError::TimedOut {
                    program: "warm-worker-pool-shutdown".to_owned(),
                    timeout_ms: u64::try_from(drain_timeout.as_millis()).unwrap_or(u64::MAX),
                });
            }
        }

        self.inner.semaphore.close();
        Ok(())
    }

    async fn execute_batch_impl(
        &self,
        jobs: Vec<WorkerJob>,
        cancel: Option<CancelToken>,
    ) -> Vec<Result<WorkerJobResult>> {
        if jobs.is_empty() {
            return Vec::new();
        }

        let mut handles = Vec::with_capacity(jobs.len());
        for job in jobs {
            let pool = self.clone();
            let job_cancel = cancel.clone();
            handles.push(tokio::spawn(async move {
                pool.execute_job_inner(job, job_cancel).await
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            match handle.await {
                Ok(res) => results.push(res),
                Err(err) => results.push(Err(WorkerError::Channel(format!(
                    "worker job task failed: {err}"
                )))),
            }
        }
        results
    }

    async fn execute_job_inner(
        &self,
        job: WorkerJob,
        mut job_cancel: Option<CancelToken>,
    ) -> Result<WorkerJobResult> {
        validate_job(&job)?;

        let _active_guard = ActiveJobGuard::acquire(Arc::clone(&self.inner.active_jobs_tx));
        if !self.inner.accepting.load(Ordering::SeqCst) {
            return Err(WorkerError::ShuttingDown);
        }

        self.emit_event(WorkerEvent::JobQueued {
            job_id: job.job_id.clone(),
            target_name: job.target_name.clone(),
        })
        .await;

        let mut pool_cancel = self.inner.shutdown_cancel.token();
        let permit = self
            .acquire_job_permit(&job, job_cancel.as_mut(), &mut pool_cancel)
            .await?;

        let workspace_id = allocate_workspace_id(
            &job.job_id,
            NEXT_WORKSPACE_SEQ.fetch_add(1, Ordering::Relaxed),
        )?;
        let handle = self.materialize_job_workspace(&job, &workspace_id).await?;

        self.emit_event(WorkerEvent::WorkspaceMaterialized {
            job_id: job.job_id.clone(),
            workspace_id: workspace_id.clone(),
            backend: handle.backend,
        })
        .await;

        let mut hydrated_mounts = Vec::new();
        let run_result = match self
            .hydrate_job_env_layers(
                &job,
                Path::new(&handle.root_path),
                job_cancel.as_ref(),
                Some(&pool_cancel),
                &mut hydrated_mounts,
            )
            .await
        {
            Ok(()) => {
                let sandbox_cfg = merge_sandbox_config(&self.inner.config.default_sandbox, &job);
                let cmd_spec = SandboxCommandSpec::from_argv(
                    &job.command,
                    PathBuf::from(&handle.root_path),
                    sandbox_cfg,
                );

                match cmd_spec {
                    Ok(spec) => {
                        self.emit_event(WorkerEvent::JobStarted {
                            job_id: job.job_id.clone(),
                            target_name: job.target_name.clone(),
                            workspace_id: workspace_id.clone(),
                        })
                        .await;
                        self.inner
                            .runner
                            .run_with_cancellations(&spec, job_cancel.as_ref(), Some(&pool_cancel))
                            .await
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        let staged_capture = stage_job_capture(&job, &handle.root_path, &run_result).await;
        let (final_result, staged_opt) = self
            .finalize_run_with_capture(&job, run_result, staged_capture)
            .await;

        if !hydrated_mounts.is_empty() {
            make_mounts_writable_best_effort(&job.job_id, &hydrated_mounts).await;
        }

        let workspace_cleaned = self
            .destroy_workspace_and_emit(&job.job_id, &workspace_id)
            .await;

        drop(permit);

        let mut res = final_result?;
        res.workspace_cleaned = workspace_cleaned;

        if let (Some(capture), Some(staged)) = (job.capture_cache.as_ref(), staged_opt)
            && workspace_cleaned
        {
            capture
                .cache
                .publish_result(&staged, capture.trust_tier)
                .await?;
            res.cached_result = Some(staged);
        }

        Ok(res)
    }

    async fn hydrate_job_env_layers(
        &self,
        job: &WorkerJob,
        job_ws_root: &Path,
        job_cancel: Option<&CancelToken>,
        pool_cancel: Option<&CancelToken>,
        hydrated_mounts: &mut Vec<PathBuf>,
    ) -> Result<()> {
        if job.env_layers.is_empty() {
            return Ok(());
        }
        let Some(cache) = self.inner.env_layer_cache.as_ref() else {
            return Err(WorkerError::SandboxSetup(format!(
                "job `{}` requested {} environment layer(s) but WarmWorkerPool has no EnvLayerCache configured",
                job.job_id,
                job.env_layers.len()
            )));
        };

        for spec in &job.env_layers {
            let stats = cache
                .ensure_and_hydrate_cancellable(
                    spec,
                    &job.repo_id,
                    job.tree_id,
                    job.trust_tier,
                    job_ws_root,
                    &self.inner.config.default_sandbox,
                    job_cancel,
                    pool_cancel,
                )
                .await
                .map_err(map_env_layer_error)?;
            for mount_rel in stats.hydrated_mounts {
                hydrated_mounts.push(job_ws_root.join(mount_rel));
            }
        }
        Ok(())
    }

    async fn finalize_run_with_capture(
        &self,
        job: &WorkerJob,
        run_result: Result<SandboxOutput>,
        staged_capture: Option<Result<ActionResult>>,
    ) -> (Result<WorkerJobResult>, Option<ActionResult>) {
        match staged_capture {
            Some(Ok(staged)) => (
                self.finalize_run_and_emit(job, run_result).await,
                Some(staged),
            ),
            Some(Err(err)) => {
                let duration_ms = run_result.as_ref().map_or(0, |out| out.duration_ms);
                self.emit_event(WorkerEvent::JobFailed {
                    job_id: job.job_id.clone(),
                    target_name: job.target_name.clone(),
                    exit_code: None,
                    timed_out: false,
                    reason: err.to_string(),
                    duration_ms,
                })
                .await;
                (Err(err), None)
            }
            None => (self.finalize_run_and_emit(job, run_result).await, None),
        }
    }

    async fn acquire_job_permit(
        &self,
        job: &WorkerJob,
        job_cancel: Option<&mut CancelToken>,
        pool_cancel: &mut CancelToken,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if job_cancel.as_deref().is_some_and(CancelToken::is_cancelled)
            || pool_cancel.is_cancelled()
        {
            self.emit_event(WorkerEvent::JobCancelled {
                job_id: job.job_id.clone(),
                target_name: job.target_name.clone(),
                duration_ms: 0,
            })
            .await;
            return Err(WorkerError::Cancelled(format!(
                "job `{}` cancelled before starting",
                job.job_id
            )));
        }

        tokio::select! {
            acq = Arc::clone(&self.inner.semaphore).acquire_owned() => {
                acq.map_err(|_| WorkerError::ShuttingDown)
            }
            () = wait_opt_cancel(job_cancel) => {
                self.emit_event(WorkerEvent::JobCancelled {
                    job_id: job.job_id.clone(),
                    target_name: job.target_name.clone(),
                    duration_ms: 0,
                })
                .await;
                Err(WorkerError::Cancelled(format!(
                    "job `{}` cancelled while queued",
                    job.job_id
                )))
            }
            () = pool_cancel.cancelled() => {
                self.emit_event(WorkerEvent::JobCancelled {
                    job_id: job.job_id.clone(),
                    target_name: job.target_name.clone(),
                    duration_ms: 0,
                })
                .await;
                Err(WorkerError::ShuttingDown)
            }
        }
    }

    async fn materialize_job_workspace(
        &self,
        job: &WorkerJob,
        workspace_id: &WorkspaceId,
    ) -> Result<dvalin_core::WorkspaceHandle> {
        let owner = ActorId::parse("forge:worker").map_err(|err| {
            WorkerError::InvalidConfig(format!("invalid default worker actor id: {err}"))
        })?;
        let request = MaterializeRequest {
            workspace_id: workspace_id.clone(),
            repo: job.repo_id.clone(),
            owner,
            changeset: ChangesetId::hash_canonical(job.tree_id.as_bytes()),
            root_tree: job.tree_id,
            sparse_prefixes: Vec::new(),
            destination_hint: None,
        };

        match self
            .inner
            .workspaces
            .materialize(request, self.inner.cas.as_ref())
            .await
        {
            Ok(handle) => Ok(handle),
            Err(source) => {
                if let Err(cleanup_err) = self.inner.workspaces.destroy(workspace_id).await {
                    tracing::warn!(
                        job_id = %job.job_id,
                        workspace_id = %workspace_id,
                        error = %cleanup_err,
                        "best-effort cleanup after failed materialization also failed"
                    );
                }
                Err(WorkerError::WorkspaceLease {
                    workspace_id: workspace_id.to_string(),
                    source,
                })
            }
        }
    }

    async fn finalize_run_and_emit(
        &self,
        job: &WorkerJob,
        run_result: Result<SandboxOutput>,
    ) -> Result<WorkerJobResult> {
        let output = match run_result {
            Ok(output) => output,
            Err(err) => {
                self.emit_event(WorkerEvent::JobFailed {
                    job_id: job.job_id.clone(),
                    target_name: job.target_name.clone(),
                    exit_code: None,
                    timed_out: false,
                    reason: err.to_string(),
                    duration_ms: 0,
                })
                .await;
                return Err(err);
            }
        };

        let stdout_blob = self.inner.cas.put_blob(&output.stdout).await?;
        let stderr_blob = self.inner.cas.put_blob(&output.stderr).await?;

        if output.cancelled {
            self.emit_event(WorkerEvent::JobCancelled {
                job_id: job.job_id.clone(),
                target_name: job.target_name.clone(),
                duration_ms: output.duration_ms,
            })
            .await;
        } else if output.timed_out {
            self.emit_event(WorkerEvent::JobFailed {
                job_id: job.job_id.clone(),
                target_name: job.target_name.clone(),
                exit_code: output.exit_code,
                timed_out: true,
                reason: "command exceeded sandbox timeout".to_owned(),
                duration_ms: output.duration_ms,
            })
            .await;
        } else if output.exit_code == Some(0) {
            self.emit_event(WorkerEvent::JobFinished {
                job_id: job.job_id.clone(),
                target_name: job.target_name.clone(),
                exit_code: 0,
                duration_ms: output.duration_ms,
            })
            .await;
        } else {
            let reason = match output.exit_code {
                Some(code) => format!("command exited with non-zero status {code}"),
                None => "command terminated by signal".to_owned(),
            };
            self.emit_event(WorkerEvent::JobFailed {
                job_id: job.job_id.clone(),
                target_name: job.target_name.clone(),
                exit_code: output.exit_code,
                timed_out: false,
                reason,
                duration_ms: output.duration_ms,
            })
            .await;
        }

        Ok(WorkerJobResult {
            job_id: job.job_id.clone(),
            target_name: job.target_name.clone(),
            exit_code: output.exit_code,
            stdout_blob,
            stderr_blob,
            timed_out: output.timed_out,
            cancelled: output.cancelled,
            duration_ms: output.duration_ms,
            workspace_cleaned: false,
            cached_result: None,
        })
    }

    async fn destroy_workspace_and_emit(&self, job_id: &str, workspace_id: &WorkspaceId) -> bool {
        let (cleaned, error) = match self.inner.workspaces.destroy(workspace_id).await {
            Ok(()) => (true, None),
            Err(err) => {
                tracing::error!(
                    job_id = %job_id,
                    workspace_id = %workspace_id,
                    error = %err,
                    "failed to destroy temporary CoW workspace"
                );
                (false, Some(err.to_string()))
            }
        };

        self.emit_event(WorkerEvent::WorkspaceDestroyed {
            job_id: job_id.to_owned(),
            workspace_id: workspace_id.clone(),
            cleaned,
            error,
        })
        .await;

        cleaned
    }

    async fn emit_event(&self, event: WorkerEvent) {
        let sender = {
            let guard = match self.inner.event_tx.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.clone()
        };

        if let Some(tx) = sender
            && let Err(err) = tx.send(event).await
        {
            tracing::debug!(error = %err, "worker event receiver dropped; dropping event");
        }
    }
}

fn clone_pool_inner(shared: &WarmWorkerPoolInner) -> WarmWorkerPoolInner {
    let existing_tx = match shared.event_tx.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    WarmWorkerPoolInner {
        config: shared.config.clone(),
        cas: Arc::clone(&shared.cas),
        workspaces: Arc::clone(&shared.workspaces),
        env_layer_cache: shared.env_layer_cache.clone(),
        runner: shared.runner.clone(),
        semaphore: Arc::clone(&shared.semaphore),
        event_tx: Mutex::new(existing_tx),
        accepting: AtomicBool::new(shared.accepting.load(Ordering::Acquire)),
        shutdown_cancel: shared.shutdown_cancel.clone(),
        active_jobs_tx: Arc::clone(&shared.active_jobs_tx),
    }
}

fn map_env_layer_error(err: EnvLayerError) -> WorkerError {
    match err {
        EnvLayerError::Worker(worker_err) => worker_err,
        other => WorkerError::SandboxSetup(other.to_string()),
    }
}

async fn make_mounts_writable_best_effort(job_id: &str, mounts: &[PathBuf]) {
    let paths = mounts.to_vec();
    let job_owned = job_id.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        for path in paths {
            if let Err(err) = dvalin_workspace::make_dir_tree_writable(&path) {
                tracing::warn!(
                    job_id = %job_owned,
                    mount = %path.display(),
                    error = %err,
                    "failed restoring write permissions on hydrated env layer mount before cleanup"
                );
            }
        }
    })
    .await;
}

struct ActiveJobGuard {
    tx: Arc<watch::Sender<usize>>,
}

impl ActiveJobGuard {
    fn acquire(tx: Arc<watch::Sender<usize>>) -> Self {
        tx.send_modify(|count| {
            *count = count.saturating_add(1);
        });
        Self { tx }
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        self.tx.send_modify(|count| {
            *count = count.saturating_sub(1);
        });
    }
}

async fn wait_opt_cancel(token: Option<&mut CancelToken>) {
    match token {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

fn validate_job(job: &WorkerJob) -> Result<()> {
    if job.job_id.trim().is_empty() {
        return Err(WorkerError::InvalidConfig(
            "worker job_id must not be empty".to_owned(),
        ));
    }
    let Some(program) = job.command.first() else {
        return Err(WorkerError::InvalidCommand(format!(
            "worker job `{}` has an empty command",
            job.job_id
        )));
    };
    if program.is_empty() {
        return Err(WorkerError::InvalidCommand(format!(
            "worker job `{}` has an empty program name",
            job.job_id
        )));
    }
    Ok(())
}

async fn stage_job_capture(
    job: &WorkerJob,
    workspace_root: &str,
    run_result: &Result<SandboxOutput>,
) -> Option<Result<ActionResult>> {
    let capture = job.capture_cache.as_ref()?;
    let Ok(output) = run_result else {
        return None;
    };
    if output.exit_code != Some(0) || output.timed_out || output.cancelled {
        return None;
    }
    let record = ExecutionRecord::new(
        capture.action_key,
        0,
        &output.stdout,
        &output.stderr,
        Path::new(workspace_root),
        &capture.declared_outputs,
        output.duration_ms,
    );
    Some(
        capture
            .cache
            .stage_execution(record)
            .await
            .map_err(WorkerError::from),
    )
}

fn merge_sandbox_config(base: &SandboxConfig, job: &WorkerJob) -> SandboxConfig {
    let ceiling: &[String] = base
        .env_ceiling_allowlist
        .as_deref()
        .unwrap_or(&base.env_allowlist);
    let ceiling_set: BTreeSet<&str> = ceiling.iter().map(String::as_str).collect();

    let mut allowlist = Vec::with_capacity(job.env_allowlist.len().min(ceiling.len()));
    let mut seen = BTreeSet::new();
    for key in &job.env_allowlist {
        if ceiling_set.contains(key.as_str()) && seen.insert(key.as_str()) {
            allowlist.push(key.clone());
        }
    }

    let mut extra_env = base.extra_env.clone();
    match &base.env_ceiling_allowlist {
        Some(explicit_ceiling) => {
            let explicit_set: BTreeSet<&str> =
                explicit_ceiling.iter().map(String::as_str).collect();
            for (k, v) in &job.extra_env {
                if explicit_set.contains(k.as_str()) {
                    extra_env.insert(k.clone(), v.clone());
                }
            }
        }
        None => {
            for (k, v) in &job.extra_env {
                extra_env.insert(k.clone(), v.clone());
            }
        }
    }

    SandboxConfig {
        timeout: job.timeout.unwrap_or(base.timeout),
        env_allowlist: allowlist,
        extra_env,
        max_memory_bytes: base.max_memory_bytes,
        cpu_quota_percent: base.cpu_quota_percent,
        isolation: base.isolation,
        require_isolation: base.require_isolation,
        env_ceiling_allowlist: base.env_ceiling_allowlist.clone(),
    }
}

fn allocate_workspace_id(job_id: &str, seq: u64) -> Result<WorkspaceId> {
    let pid = std::process::id();
    let mut slug = String::with_capacity(job_id.len().min(48));
    for ch in job_id.chars() {
        if slug.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }

    let trimmed = slug.trim_matches(['-', '_']);
    let raw = if trimmed.is_empty() {
        format!("forge-{pid}-{seq}")
    } else {
        format!("forge-{pid}-{seq}-{trimmed}")
    };

    WorkspaceId::parse(&raw).map_err(|err| {
        WorkerError::InvalidConfig(format!(
            "failed to construct valid workspace id `{raw}`: {err}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn allocate_workspace_id_sanitizes_unusual_job_ids() -> TestResult {
        for raw_job in [
            "job..escape/../../etc",
            "---leading-dash",
            ".hidden",
            "job with spaces & symbols!",
            &"x".repeat(200),
        ] {
            let ws_id = allocate_workspace_id(raw_job, 42)?;
            assert!(ws_id.as_str().starts_with("forge-"));
            assert!(!ws_id.as_str().contains(".."));
            assert!(ws_id.as_str().len() <= 128);
        }
        Ok(())
    }

    #[test]
    fn merge_sandbox_config_intersects_ceiling_and_overrides_env_and_timeout() -> TestResult {
        let base = SandboxConfig::new(Duration::from_secs(30))
            .with_env_allowlist(vec!["PATH".to_owned(), "HOME".to_owned()])
            .with_extra_env(BTreeMap::from([
                ("A".to_owned(), "base".to_owned()),
                ("B".to_owned(), "keep".to_owned()),
            ]))
            .with_max_memory_bytes(Some(1024));

        let job = WorkerJob::new(
            "j1",
            "//t:build",
            RepoId::parse("dvalin")?,
            TreeId::hash_canonical(b"empty"),
            vec!["/bin/true".to_owned()],
        )
        .with_env_allowlist(vec![
            "HOME".to_owned(),
            "USER".to_owned(),
            "AWS_SECRET_ACCESS_KEY".to_owned(),
        ])
        .with_extra_env(BTreeMap::from([("A".to_owned(), "override".to_owned())]))
        .with_timeout(Duration::from_secs(5));

        let merged = merge_sandbox_config(&base, &job);
        assert_eq!(merged.timeout, Duration::from_secs(5));
        assert_eq!(merged.env_allowlist, vec!["HOME"]);
        assert_eq!(
            merged.extra_env.get("A").map(String::as_str),
            Some("override")
        );
        assert_eq!(merged.extra_env.get("B").map(String::as_str), Some("keep"));
        assert_eq!(merged.max_memory_bytes, Some(1024));

        let strict_base = SandboxConfig::new(Duration::from_secs(30))
            .with_env_ceiling_allowlist(Some(vec!["PATH".to_owned(), "HOME".to_owned()]))
            .with_extra_env(BTreeMap::from([(
                "OPERATOR_ONLY".to_owned(),
                "1".to_owned(),
            )]));
        let untrusted_job = WorkerJob::new(
            "j2",
            "//t:untrusted",
            RepoId::parse("dvalin")?,
            TreeId::hash_canonical(b"empty"),
            vec!["/bin/true".to_owned()],
        )
        .with_env_allowlist(vec!["HOME".to_owned(), "DVALIN_TEST_SECRET".to_owned()])
        .with_extra_env(BTreeMap::from([
            ("HOME".to_owned(), "/tmp/ws".to_owned()),
            ("DVALIN_TEST_SECRET".to_owned(), "bypass".to_owned()),
        ]));
        let strict_merged = merge_sandbox_config(&strict_base, &untrusted_job);
        assert_eq!(strict_merged.env_allowlist, vec!["HOME"]);
        assert_eq!(
            strict_merged
                .extra_env
                .get("OPERATOR_ONLY")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            strict_merged.extra_env.get("HOME").map(String::as_str),
            Some("/tmp/ws")
        );
        assert!(!strict_merged.extra_env.contains_key("DVALIN_TEST_SECRET"));
        Ok(())
    }
}
