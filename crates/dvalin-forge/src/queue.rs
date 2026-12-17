//! Optimistic land queue with fast pre-land gating, flaky heavy retries, automated
//! bisection, and 3-way compensating revert recovery (`M4-A1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use dvalin_core::{
    CanonicalPath, CasStore, ChangesetId, DvalinError, RepoId, TreeId, TreeMergeOutcome,
    merge_trees,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex as TokioMutex;

use crate::action_cache::{ActionCache, ActionCacheError, CacheTrustTier};
use crate::bisect::{
    BatchCommit, BisectEngine, BisectError, BisectReport, BisectRequest, CasObjectLookup,
    RevertOutcome, RevertPlan, TargetRunConfig, evaluate_commit_targets, resolve_graph_and_prune,
};
use crate::error::ForgeError;
use crate::graph::{TargetGraph, TargetSpec, TargetTier};
use crate::sandbox::{DEFAULT_SANDBOX_TIMEOUT, WorkerError};
use crate::worker::WarmWorkerPool;

/// Default maximum number of pending optimistic commits per heavy flush batch.
pub const DEFAULT_OPTIMISTIC_BATCH_SIZE: usize = 10;

/// Default maximum retry attempts for flaky `Heavy` targets during batch verification.
pub const DEFAULT_MAX_FLAKY_RETRIES: usize = 2;

/// Structured errors returned by [`OptimisticLandPipeline`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QueueError {
    /// Core domain, Merkle tree, or CAS error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Target graph or Merkle pruning failure.
    #[error(transparent)]
    Forge(#[from] ForgeError),

    /// Action cache lookup or recording error.
    #[error(transparent)]
    ActionCache(#[from] ActionCacheError),

    /// Sandbox execution or worker pool error.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// Automated bisection or compensating revert error.
    #[error(transparent)]
    Bisect(#[from] BisectError),

    /// Queue configuration failed validation.
    #[error("invalid optimistic queue configuration: {0}")]
    InvalidConfig(String),

    /// Candidate commit's parent tree did not match the current optimistic head tree.
    #[error("candidate parent tree mismatch: expected `{expected}`, got `{actual}`")]
    ParentMismatch {
        /// Current optimistic head [`TreeId`] that candidates must build upon.
        expected: TreeId,
        /// `parent_tree` provided by the submitted candidate commit.
        actual: TreeId,
    },
}

/// Configuration for [`OptimisticLandPipeline`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimisticQueueConfig {
    /// Target number of optimistically landed commits per heavy verification batch.
    pub batch_size: usize,
    /// Maximum fresh retry attempts (bypassing cache) for failing `Heavy` targets.
    pub max_flaky_retries: usize,
    /// Optional retry count for `Fast` pre-land gate targets (defaults to `0`).
    pub max_fast_retries: usize,
    /// Explicit environment variables passed to all sandboxed target invocations.
    pub default_env: BTreeMap<String, String>,
    /// Fallback execution timeout for targets that omit `timeout_secs`.
    pub default_timeout: Duration,
    /// Optional Forge manifest path override used by `AffectedPruner`.
    pub config_path: Option<CanonicalPath>,
}

impl OptimisticQueueConfig {
    /// Creates an [`OptimisticQueueConfig`] with `batch_size` and sensible defaults.
    #[must_use]
    pub fn new(batch_size: usize) -> Self {
        Self {
            batch_size,
            max_flaky_retries: DEFAULT_MAX_FLAKY_RETRIES,
            max_fast_retries: 0,
            default_env: BTreeMap::new(),
            default_timeout: DEFAULT_SANDBOX_TIMEOUT,
            config_path: None,
        }
    }

    /// Sets the maximum retry attempts for failing `Heavy` targets.
    #[must_use]
    pub const fn with_max_flaky_retries(mut self, max_flaky_retries: usize) -> Self {
        self.max_flaky_retries = max_flaky_retries;
        self
    }

    /// Sets the optional retry count for `Fast` pre-land gate targets.
    #[must_use]
    pub const fn with_max_fast_retries(mut self, max_fast_retries: usize) -> Self {
        self.max_fast_retries = max_fast_retries;
        self
    }

    /// Sets explicit environment variables forwarded to worker jobs.
    #[must_use]
    pub fn with_default_env(mut self, default_env: BTreeMap<String, String>) -> Self {
        self.default_env = default_env;
        self
    }

    /// Sets the fallback target execution timeout.
    #[must_use]
    pub const fn with_default_timeout(mut self, default_timeout: Duration) -> Self {
        self.default_timeout = default_timeout;
        self
    }

    /// Overrides the Forge manifest path monitored by `AffectedPruner`.
    #[must_use]
    pub fn with_config_path(mut self, config_path: Option<CanonicalPath>) -> Self {
        self.config_path = config_path;
        self
    }
}

impl Default for OptimisticQueueConfig {
    fn default() -> Self {
        Self::new(DEFAULT_OPTIMISTIC_BATCH_SIZE)
    }
}

/// Point-in-time snapshot of the optimistic land queue watermarks and pending commits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimisticQueueState {
    /// Confirmed [`TreeId`] watermark verified by the `Heavy` suite.
    pub confirmed_tree: TreeId,
    /// Current optimistic head [`TreeId`] (including un-flushed pending commits).
    pub optimistic_head_tree: TreeId,
    /// Commits accepted by the `Fast` gate awaiting the next `Heavy` batch flush.
    pub pending_batch: Vec<BatchCommit>,
    /// Monotonically incremented heavy batch counter.
    pub batch_seq: u64,
}

/// Result of submitting a single candidate commit to [`OptimisticLandPipeline::submit_candidate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CandidateGateOutcome {
    /// Candidate passed all affected `Fast` targets and was appended to the optimistic batch.
    OptimisticallyLanded {
        /// Changeset identifier of the landed candidate.
        changeset_id: ChangesetId,
        /// 1-based position inside the current pending batch.
        queue_position: usize,
        /// Affected `Fast` target names evaluated during pre-land gating.
        checked_targets: Vec<String>,
        /// Number of `Fast` target evaluations served from [`ActionCache`].
        cache_hits: usize,
    },
    /// Candidate failed one or more affected `Fast` targets and was rejected before landing.
    RejectedFastGate {
        /// Changeset identifier of the rejected candidate.
        changeset_id: ChangesetId,
        /// Names of `Fast` targets that failed.
        failed_targets: Vec<String>,
        /// All affected `Fast` target names planned for this candidate.
        checked_targets: Vec<String>,
        /// Number of `Fast` target evaluations served from [`ActionCache`].
        cache_hits: usize,
    },
}

/// Detailed verification/recovery status of a [`BatchOutcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BatchStatus {
    /// Pending queue was empty; no heavy targets were executed.
    Empty,
    /// All affected `Heavy` targets passed cleanly on the first attempt (or from cache).
    Passed,
    /// One or more `Heavy` targets initially failed (flaky) and passed after fresh retries.
    FlakyRecovered {
        /// Total fresh retry attempts executed before all `Heavy` targets passed.
        retries_used: usize,
    },
    /// A persistent `Heavy` failure triggered bisection and 3-way compensating revert.
    RevertedCulprit {
        /// Logarithmic binary-search report pinpointing the culprit commit.
        bisect_report: Box<BisectReport>,
        /// 3-way compensating revert result (`Applied` or `Conflict`).
        revert_outcome: RevertOutcome,
        /// `true` if `revert_outcome` applied cleanly and the `Heavy` suite passed on
        /// `revert_tree`.
        clean_post_revert_verified: bool,
    },
}

/// Summary returned by [`OptimisticLandPipeline::flush_heavy_batch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchOutcome {
    /// Batch sequence ordinal (`0` when [`BatchStatus::Empty`]).
    pub batch_seq: u64,
    /// Confirmed [`TreeId`] watermark prior to flushing this batch.
    pub base_tree: TreeId,
    /// Final confirmed [`TreeId`] watermark after flushing (unchanged if unverified or conflicted).
    pub confirmed_tree: TreeId,
    /// Number of optimistically landed commits included in this batch.
    pub commits_flushed: usize,
    /// Affected `Heavy` target names evaluated for the combined batch delta.
    pub checked_targets: Vec<String>,
    /// Number of `Heavy` target evaluations served from [`ActionCache`].
    pub cache_hits: usize,
    /// Final batch verification or recovery status.
    pub status: BatchStatus,
}

struct PipelineState {
    public: OptimisticQueueState,
    confirmed_graph: Arc<TargetGraph>,
    optimistic_graph: Arc<TargetGraph>,
}

/// Optimistic CI landing pipeline coordinating `Fast` pre-land gating, batched `Heavy` verification,
/// flaky retries, automated bisection, and 3-way compensating reverts.
pub struct OptimisticLandPipeline {
    config: OptimisticQueueConfig,
    graph: Arc<TargetGraph>,
    action_cache: ActionCache,
    worker_pool: WarmWorkerPool,
    cas: Arc<dyn CasStore>,
    repo_id: RepoId,
    bisect_engine: BisectEngine,
    state: StdMutex<PipelineState>,
    submit_lock: TokioMutex<()>,
    flush_lock: TokioMutex<()>,
}

impl fmt::Debug for OptimisticLandPipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snapshot = self.state_snapshot();
        f.debug_struct("OptimisticLandPipeline")
            .field("config", &self.config)
            .field("repo_id", &self.repo_id)
            .field("confirmed_tree", &snapshot.confirmed_tree)
            .field("optimistic_head_tree", &snapshot.optimistic_head_tree)
            .field("pending_len", &snapshot.pending_batch.len())
            .field("batch_seq", &snapshot.batch_seq)
            .finish_non_exhaustive()
    }
}

impl OptimisticLandPipeline {
    /// Creates a new [`OptimisticLandPipeline`] starting from `initial_confirmed_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError::InvalidConfig`] if `config.batch_size == 0`.
    pub fn new(
        config: OptimisticQueueConfig,
        graph: Arc<TargetGraph>,
        action_cache: ActionCache,
        worker_pool: WarmWorkerPool,
        cas: Arc<dyn CasStore>,
        repo_id: RepoId,
        initial_confirmed_tree: TreeId,
    ) -> Result<Self, QueueError> {
        if config.batch_size == 0 {
            return Err(QueueError::InvalidConfig(
                "optimistic queue batch_size must be at least 1".to_owned(),
            ));
        }

        let bisect_engine = BisectEngine::new(
            Arc::clone(&graph),
            action_cache.clone(),
            worker_pool.clone(),
            Arc::clone(&cas),
            repo_id.clone(),
        );

        let public = OptimisticQueueState {
            confirmed_tree: initial_confirmed_tree,
            optimistic_head_tree: initial_confirmed_tree,
            pending_batch: Vec::new(),
            batch_seq: 0,
        };
        let state = PipelineState {
            public,
            confirmed_graph: Arc::clone(&graph),
            optimistic_graph: Arc::clone(&graph),
        };

        Ok(Self {
            config,
            graph,
            action_cache,
            worker_pool,
            cas,
            repo_id,
            bisect_engine,
            state: StdMutex::new(state),
            submit_lock: TokioMutex::new(()),
            flush_lock: TokioMutex::new(()),
        })
    }

    /// Returns the initial [`TargetGraph`] supplied at pipeline construction.
    #[must_use]
    pub fn graph(&self) -> &Arc<TargetGraph> {
        &self.graph
    }

    /// Returns the active [`TargetGraph`] at the current `confirmed_tree` watermark (updated
    /// dynamically when batches modify `dvalin.toml`).
    #[must_use]
    pub fn confirmed_graph(&self) -> Arc<TargetGraph> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.confirmed_graph)
    }

    /// Returns the active [`TargetGraph`] at the current `optimistic_head_tree` watermark.
    #[must_use]
    pub fn optimistic_graph(&self) -> Arc<TargetGraph> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.optimistic_graph)
    }

    /// Returns the queue configuration.
    #[must_use]
    pub const fn config(&self) -> &OptimisticQueueConfig {
        &self.config
    }

    /// Returns the backing [`ActionCache`].
    #[must_use]
    pub const fn action_cache(&self) -> &ActionCache {
        &self.action_cache
    }

    /// Returns the backing [`WarmWorkerPool`].
    #[must_use]
    pub const fn worker_pool(&self) -> &WarmWorkerPool {
        &self.worker_pool
    }

    /// Returns the backing [`CasStore`].
    #[must_use]
    pub fn cas(&self) -> &Arc<dyn CasStore> {
        &self.cas
    }

    /// Returns the [`RepoId`] serviced by this pipeline.
    #[must_use]
    pub const fn repo_id(&self) -> &RepoId {
        &self.repo_id
    }

    /// Returns the internal [`BisectEngine`] used for batch failure recovery.
    #[must_use]
    pub const fn bisect_engine(&self) -> &BisectEngine {
        &self.bisect_engine
    }

    /// Returns a point-in-time snapshot of [`OptimisticQueueState`].
    #[must_use]
    pub fn state_snapshot(&self) -> OptimisticQueueState {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.clone()
    }

    /// Returns the latest `Heavy`-confirmed watermark [`TreeId`].
    #[must_use]
    pub fn confirmed_tree(&self) -> TreeId {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.confirmed_tree
    }

    /// Returns the latest optimistic head [`TreeId`].
    #[must_use]
    pub fn optimistic_head_tree(&self) -> TreeId {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.optimistic_head_tree
    }

    /// Returns the number of pending commits awaiting [`OptimisticLandPipeline::flush_heavy_batch`].
    #[must_use]
    pub fn pending_len(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.pending_batch.len()
    }

    /// Returns `true` when the pending batch has reached `config.batch_size`.
    #[must_use]
    pub fn should_flush(&self) -> bool {
        self.pending_len() >= self.config.batch_size
    }

    /// Evaluates `candidate` against all affected [`TargetTier::Fast`] targets and lands it into
    /// the optimistic pending batch if it passes.
    ///
    /// Never blocks behind an in-flight [`OptimisticLandPipeline::flush_heavy_batch`] evaluation.
    ///
    /// Rejects immediately (`CandidateGateOutcome::RejectedFastGate`) if any affected `Fast`
    /// target fails without advancing `optimistic_head_tree` or appending to the pending batch.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError::ParentMismatch`] if `candidate.parent_tree` does not equal
    /// `optimistic_head_tree`, or [`QueueError`] on CAS, pruning, cache, or worker errors.
    pub async fn submit_candidate(
        &self,
        candidate: BatchCommit,
    ) -> Result<CandidateGateOutcome, QueueError> {
        let _submit_guard = self.submit_lock.lock().await;

        let (expected_parent, opt_graph) = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                guard.public.optimistic_head_tree,
                Arc::clone(&guard.optimistic_graph),
            )
        };
        if candidate.parent_tree != expected_parent {
            return Err(QueueError::ParentMismatch {
                expected: expected_parent,
                actual: candidate.parent_tree,
            });
        }

        let mut lookup = CasObjectLookup::new();
        let (effective_graph, plan) = resolve_graph_and_prune(
            self.cas.as_ref(),
            &mut lookup,
            Some(&candidate.parent_tree),
            &candidate.tree_id,
            &opt_graph,
            self.config.config_path.as_ref(),
        )
        .await?;
        let fast_targets: Vec<TargetSpec> = plan
            .targets_for_tier(TargetTier::Fast)
            .into_iter()
            .cloned()
            .collect();
        let checked_targets: Vec<String> = fast_targets.iter().map(|s| s.name.clone()).collect();

        let run_cfg = self.target_run_config(effective_graph.as_ref());
        let eval = evaluate_commit_targets(
            &run_cfg,
            &mut lookup,
            candidate.tree_id,
            &fast_targets,
            self.config.max_fast_retries,
            true,
        )
        .await?;

        if !eval.failed_targets.is_empty() {
            return Ok(CandidateGateOutcome::RejectedFastGate {
                changeset_id: candidate.changeset_id,
                failed_targets: eval.failed_targets,
                checked_targets,
                cache_hits: eval.cache_hits,
            });
        }

        let changeset_id = candidate.changeset_id;
        let queue_position = self.push_optimistic_commit(candidate, effective_graph);

        Ok(CandidateGateOutcome::OptimisticallyLanded {
            changeset_id,
            queue_position,
            checked_targets,
            cache_hits: eval.cache_hits,
        })
    }

    /// Flushes all pending optimistic commits by verifying the combined delta against affected
    /// [`TargetTier::Heavy`] targets, retrying flaky failures, and bisecting + 3-way reverting any
    /// persistent culprit commit.
    ///
    /// Snapshots and drains the pending batch under a short mutex so heavy evaluation and
    /// bisection run unlocked without blocking concurrent
    /// [`OptimisticLandPipeline::submit_candidate`] calls, then reconciles state cleanly under a
    /// short lock.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] on CAS, Merkle pruning, action cache, worker execution, bisection,
    /// or revert persistence failures.
    pub async fn flush_heavy_batch(&self) -> Result<BatchOutcome, QueueError> {
        let _flush_guard = self.flush_lock.lock().await;

        let (batch_seq, base_tree, base_graph, pending, flushed_tail_tree) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.public.pending_batch.is_empty() {
                return Ok(BatchOutcome {
                    batch_seq: 0,
                    base_tree: guard.public.confirmed_tree,
                    confirmed_tree: guard.public.confirmed_tree,
                    commits_flushed: 0,
                    checked_targets: Vec::new(),
                    cache_hits: 0,
                    status: BatchStatus::Empty,
                });
            }
            let next_seq = guard.public.batch_seq.saturating_add(1);
            let confirmed = guard.public.confirmed_tree;
            let confirmed_graph = Arc::clone(&guard.confirmed_graph);
            let drained = std::mem::take(&mut guard.public.pending_batch);
            let tail = drained.last().map_or(confirmed, |c| c.tree_id);
            (next_seq, confirmed, confirmed_graph, drained, tail)
        };

        let result = self
            .run_flushed_batch(
                batch_seq,
                base_tree,
                &base_graph,
                &pending,
                flushed_tail_tree,
            )
            .await;
        if result.is_err() {
            let _submit_guard = self.submit_lock.lock().await;
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let concurrent = std::mem::take(&mut guard.public.pending_batch);
            let mut restored = pending;
            restored.extend(concurrent);
            guard.public.pending_batch = restored;
        }
        result
    }

    async fn run_flushed_batch(
        &self,
        batch_seq: u64,
        base_tree: TreeId,
        base_graph: &Arc<TargetGraph>,
        pending: &[BatchCommit],
        batch_head_tree: TreeId,
    ) -> Result<BatchOutcome, QueueError> {
        let mut lookup = CasObjectLookup::new();
        let (batch_graph, plan) = resolve_graph_and_prune(
            self.cas.as_ref(),
            &mut lookup,
            Some(&base_tree),
            &batch_head_tree,
            base_graph,
            self.config.config_path.as_ref(),
        )
        .await?;
        let heavy_targets: Vec<TargetSpec> = plan
            .targets_for_tier(TargetTier::Heavy)
            .into_iter()
            .cloned()
            .collect();
        let checked_targets: Vec<String> = heavy_targets.iter().map(|s| s.name.clone()).collect();

        let run_cfg = self.target_run_config(batch_graph.as_ref());
        let eval = evaluate_commit_targets(
            &run_cfg,
            &mut lookup,
            batch_head_tree,
            &heavy_targets,
            self.config.max_flaky_retries,
            false,
        )
        .await?;

        if eval.failed_targets.is_empty() {
            self.reconcile_flushed_state(
                batch_seq,
                batch_head_tree,
                batch_head_tree,
                Arc::clone(&batch_graph),
            )
            .await?;
            let status = if eval.retries_used == 0 {
                BatchStatus::Passed
            } else {
                BatchStatus::FlakyRecovered {
                    retries_used: eval.retries_used,
                }
            };
            return Ok(BatchOutcome {
                batch_seq,
                base_tree,
                confirmed_tree: batch_head_tree,
                commits_flushed: pending.len(),
                checked_targets,
                cache_hits: eval.cache_hits,
                status,
            });
        }

        self.recover_failing_batch(
            batch_seq,
            base_tree,
            base_graph,
            &batch_graph,
            batch_head_tree,
            pending,
            checked_targets,
            eval.cache_hits,
            eval.failed_targets,
            &mut lookup,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_failing_batch(
        &self,
        batch_seq: u64,
        base_tree: TreeId,
        base_graph: &Arc<TargetGraph>,
        batch_graph: &Arc<TargetGraph>,
        batch_head_tree: TreeId,
        pending: &[BatchCommit],
        checked_targets: Vec<String>,
        cache_hits: usize,
        failed_targets: Vec<String>,
        lookup: &mut CasObjectLookup,
    ) -> Result<BatchOutcome, QueueError> {
        let bisect_req = BisectRequest::new(base_tree, pending.to_vec())
            .with_failed_targets(failed_targets.clone())
            .with_default_env(self.config.default_env.clone())
            .with_default_timeout(self.config.default_timeout)
            .with_config_path(self.config.config_path.clone())
            .with_head_confirmed_failing(true)
            .with_max_flaky_retries(self.config.max_flaky_retries)
            .with_trust_tier(CacheTrustTier::Main);

        let bisect_report = self
            .bisect_engine
            .bisect_with_graph(&bisect_req, batch_graph)
            .await?;
        let revert_plan =
            RevertPlan::from_batch(pending, bisect_report.culprit_index, batch_head_tree)?;
        let revert_outcome = self.bisect_engine.apply_revert_plan(&revert_plan).await?;

        let (clean_post_revert_verified, new_confirmed, new_confirmed_graph) = match &revert_outcome
        {
            RevertOutcome::Applied { revert_tree, .. } => {
                if let Some(verified_graph) = self
                    .verify_post_revert(
                        base_tree,
                        *revert_tree,
                        base_graph,
                        &failed_targets,
                        lookup,
                    )
                    .await?
                {
                    (true, *revert_tree, verified_graph)
                } else {
                    let (prefix_tree, prefix_graph) = self
                        .find_maximal_passing_prefix(
                            base_tree,
                            base_graph,
                            &pending[..bisect_report.culprit_index],
                            &failed_targets,
                            lookup,
                        )
                        .await?;
                    (false, prefix_tree, prefix_graph)
                }
            }
            RevertOutcome::Conflict { .. } => {
                let (prefix_tree, prefix_graph) = self
                    .find_maximal_passing_prefix(
                        base_tree,
                        base_graph,
                        &pending[..bisect_report.culprit_index],
                        &failed_targets,
                        lookup,
                    )
                    .await?;
                (false, prefix_tree, prefix_graph)
            }
        };

        self.reconcile_flushed_state(
            batch_seq,
            batch_head_tree,
            new_confirmed,
            new_confirmed_graph,
        )
        .await?;

        Ok(BatchOutcome {
            batch_seq,
            base_tree,
            confirmed_tree: new_confirmed,
            commits_flushed: pending.len(),
            checked_targets,
            cache_hits,
            status: BatchStatus::RevertedCulprit {
                bisect_report: Box::new(bisect_report),
                revert_outcome,
                clean_post_revert_verified,
            },
        })
    }

    async fn find_maximal_passing_prefix(
        &self,
        base_tree: TreeId,
        base_graph: &Arc<TargetGraph>,
        prefix_commits: &[BatchCommit],
        previously_failed: &[String],
        lookup: &mut CasObjectLookup,
    ) -> Result<(TreeId, Arc<TargetGraph>), QueueError> {
        if prefix_commits.is_empty() {
            return Ok((base_tree, Arc::clone(base_graph)));
        }

        let full_len = prefix_commits.len();
        if let Some(full_graph) = self
            .verify_post_revert(
                base_tree,
                prefix_commits[full_len - 1].tree_id,
                base_graph,
                previously_failed,
                lookup,
            )
            .await?
        {
            return Ok((prefix_commits[full_len - 1].tree_id, full_graph));
        }

        // At least one commit inside `prefix_commits` failed another target; binary-search
        // `[0..full_len - 1]` to preserve the longest passing prefix.
        let mut lo = 0usize;
        let mut hi = full_len - 1;
        let mut best_graph = Arc::clone(base_graph);

        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if let Some(mid_graph) = self
                .verify_post_revert(
                    base_tree,
                    prefix_commits[mid - 1].tree_id,
                    base_graph,
                    previously_failed,
                    lookup,
                )
                .await?
            {
                lo = mid;
                best_graph = mid_graph;
            } else {
                hi = mid - 1;
            }
        }

        let confirmed = if lo == 0 {
            base_tree
        } else {
            prefix_commits[lo - 1].tree_id
        };
        Ok((confirmed, best_graph))
    }

    async fn verify_post_revert(
        &self,
        base_tree: TreeId,
        revert_tree: TreeId,
        base_graph: &Arc<TargetGraph>,
        previously_failed: &[String],
        lookup: &mut CasObjectLookup,
    ) -> Result<Option<Arc<TargetGraph>>, QueueError> {
        let (post_graph, post_plan) = resolve_graph_and_prune(
            self.cas.as_ref(),
            lookup,
            Some(&base_tree),
            &revert_tree,
            base_graph,
            self.config.config_path.as_ref(),
        )
        .await?;

        let mut target_names: BTreeSet<String> = post_plan
            .affected_targets
            .iter()
            .map(|spec| spec.name.clone())
            .collect();
        for name in previously_failed {
            if post_graph.contains(name) {
                target_names.insert(name.clone());
            }
        }

        let verify_targets: Vec<TargetSpec> = post_graph
            .topo_order()
            .into_iter()
            .filter(|spec| target_names.contains(&spec.name))
            .cloned()
            .collect();

        let run_cfg = self.target_run_config(post_graph.as_ref());
        let eval = evaluate_commit_targets(
            &run_cfg,
            lookup,
            revert_tree,
            &verify_targets,
            self.config.max_flaky_retries,
            true,
        )
        .await?;

        if eval.failed_targets.is_empty() {
            Ok(Some(post_graph))
        } else {
            Ok(None)
        }
    }

    async fn reconcile_flushed_state(
        &self,
        batch_seq: u64,
        flushed_tail_tree: TreeId,
        new_confirmed: TreeId,
        new_confirmed_graph: Arc<TargetGraph>,
    ) -> Result<(), QueueError> {
        let _submit_guard = self.submit_lock.lock().await;

        let concurrent = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.public.batch_seq = batch_seq;
            guard.public.confirmed_tree = new_confirmed;
            guard.confirmed_graph = Arc::clone(&new_confirmed_graph);
            if new_confirmed == flushed_tail_tree {
                return Ok(());
            }
            if guard.public.pending_batch.is_empty() {
                guard.public.optimistic_head_tree = new_confirmed;
                guard.optimistic_graph = new_confirmed_graph;
                return Ok(());
            }
            std::mem::take(&mut guard.public.pending_batch)
        };

        let mut curr_tree = new_confirmed;
        let mut curr_graph = new_confirmed_graph;
        let mut rebased = Vec::with_capacity(concurrent.len());
        let mut lookup = CasObjectLookup::new();

        for mut commit in concurrent {
            let base_snap = lookup
                .load_tree_dag(self.cas.as_ref(), commit.parent_tree)
                .await?;
            let ours_snap = lookup.load_tree_dag(self.cas.as_ref(), curr_tree).await?;
            let theirs_snap = lookup
                .load_tree_dag(self.cas.as_ref(), commit.tree_id)
                .await?;
            lookup
                .load_blobs_for_merge(self.cas.as_ref(), &base_snap, &ours_snap, &theirs_snap)
                .await?;

            let TreeMergeOutcome::Clean {
                snapshot,
                merged_blobs,
            } = merge_trees(&base_snap, &ours_snap, &theirs_snap, &lookup)?
            else {
                break;
            };

            for bytes in merged_blobs.into_values() {
                let _ = self.cas.put_blob(&bytes).await?;
            }
            for tree in snapshot.trees.values() {
                let _ = self.cas.put_tree(tree).await?;
            }

            let rebased_tree = snapshot.root;
            let (next_graph, plan) = resolve_graph_and_prune(
                self.cas.as_ref(),
                &mut lookup,
                Some(&curr_tree),
                &rebased_tree,
                &curr_graph,
                self.config.config_path.as_ref(),
            )
            .await?;
            let fast_targets: Vec<TargetSpec> = plan
                .targets_for_tier(TargetTier::Fast)
                .into_iter()
                .cloned()
                .collect();
            let run_cfg = self.target_run_config(next_graph.as_ref());
            let eval = evaluate_commit_targets(
                &run_cfg,
                &mut lookup,
                rebased_tree,
                &fast_targets,
                self.config.max_fast_retries,
                true,
            )
            .await?;
            if !eval.failed_targets.is_empty() {
                break;
            }

            commit.parent_tree = curr_tree;
            commit.tree_id = rebased_tree;
            curr_tree = rebased_tree;
            curr_graph = next_graph;
            rebased.push(commit);
        }

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.optimistic_head_tree = curr_tree;
        guard.optimistic_graph = curr_graph;
        guard.public.pending_batch = rebased;
        Ok(())
    }

    fn target_run_config<'a>(&'a self, graph: &'a TargetGraph) -> TargetRunConfig<'a> {
        TargetRunConfig {
            graph,
            action_cache: &self.action_cache,
            worker_pool: &self.worker_pool,
            cas: self.cas.as_ref(),
            repo_id: &self.repo_id,
            default_env: &self.config.default_env,
            default_timeout: self.config.default_timeout,
            config_path: self.config.config_path.as_ref(),
            max_flaky_retries: self.config.max_flaky_retries,
            trust_tier: CacheTrustTier::Main,
        }
    }

    fn push_optimistic_commit(
        &self,
        candidate: BatchCommit,
        optimistic_graph: Arc<TargetGraph>,
    ) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.public.optimistic_head_tree = candidate.tree_id;
        guard.optimistic_graph = optimistic_graph;
        guard.public.pending_batch.push(candidate);
        guard.public.pending_batch.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_config_builder_and_validation() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = OptimisticQueueConfig::new(5)
            .with_max_flaky_retries(3)
            .with_max_fast_retries(1)
            .with_default_timeout(Duration::from_secs(12))
            .with_default_env(BTreeMap::from([("KEY".to_owned(), "VAL".to_owned())]))
            .with_config_path(Some(CanonicalPath::parse("ci/dvalin.toml")?));

        assert_eq!(cfg.batch_size, 5);
        assert_eq!(cfg.max_flaky_retries, 3);
        assert_eq!(cfg.max_fast_retries, 1);
        assert_eq!(cfg.default_timeout, Duration::from_secs(12));
        assert_eq!(cfg.default_env.get("KEY").map(String::as_str), Some("VAL"));
        assert_eq!(
            cfg.config_path.as_ref().map(CanonicalPath::as_str),
            Some("ci/dvalin.toml")
        );

        let def = OptimisticQueueConfig::default();
        assert_eq!(def.batch_size, DEFAULT_OPTIMISTIC_BATCH_SIZE);
        assert_eq!(def.max_flaky_retries, DEFAULT_MAX_FLAKY_RETRIES);
        assert_eq!(def.max_fast_retries, 0);
        Ok(())
    }
}
