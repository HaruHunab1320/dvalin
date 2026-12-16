//! Optimistic land queue with fast pre-land gating, flaky heavy retries, automated
//! bisection, and 3-way compensating revert recovery (`M4-A1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use dvalin_core::{CanonicalPath, CasStore, ChangesetId, DvalinError, RepoId, TreeId};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex as TokioMutex;

use crate::action_cache::{ActionCache, ActionCacheError};
use crate::bisect::{
    BatchCommit, BisectEngine, BisectError, BisectReport, BisectRequest, CasObjectLookup,
    RevertOutcome, RevertPlan, TargetRunConfig, evaluate_commit_targets, make_pruner,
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
    state: StdMutex<OptimisticQueueState>,
    op_lock: TokioMutex<()>,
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

        let state = OptimisticQueueState {
            confirmed_tree: initial_confirmed_tree,
            optimistic_head_tree: initial_confirmed_tree,
            pending_batch: Vec::new(),
            batch_seq: 0,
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
            op_lock: TokioMutex::new(()),
        })
    }

    /// Returns the queue configuration.
    #[must_use]
    pub const fn config(&self) -> &OptimisticQueueConfig {
        &self.config
    }

    /// Returns the underlying [`TargetGraph`].
    #[must_use]
    pub fn graph(&self) -> &Arc<TargetGraph> {
        &self.graph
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
        guard.clone()
    }

    /// Returns the latest `Heavy`-confirmed watermark [`TreeId`].
    #[must_use]
    pub fn confirmed_tree(&self) -> TreeId {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.confirmed_tree
    }

    /// Returns the latest optimistic head [`TreeId`].
    #[must_use]
    pub fn optimistic_head_tree(&self) -> TreeId {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.optimistic_head_tree
    }

    /// Returns the number of pending commits awaiting [`OptimisticLandPipeline::flush_heavy_batch`].
    #[must_use]
    pub fn pending_len(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pending_batch.len()
    }

    /// Returns `true` when the pending batch has reached `config.batch_size`.
    #[must_use]
    pub fn should_flush(&self) -> bool {
        self.pending_len() >= self.config.batch_size
    }

    /// Evaluates `candidate` against all affected [`TargetTier::Fast`] targets and lands it into
    /// the optimistic pending batch if it passes.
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
        let _op_guard = self.op_lock.lock().await;

        let expected_parent = self.optimistic_head_tree();
        if candidate.parent_tree != expected_parent {
            return Err(QueueError::ParentMismatch {
                expected: expected_parent,
                actual: candidate.parent_tree,
            });
        }

        let mut lookup = CasObjectLookup::new();
        lookup
            .preload_trees(self.cas.as_ref(), candidate.parent_tree)
            .await?;
        lookup
            .preload_trees(self.cas.as_ref(), candidate.tree_id)
            .await?;

        let pruner = make_pruner(self.graph.as_ref(), self.config.config_path.as_ref());
        let plan = pruner.prune_trees(
            Some(&candidate.parent_tree),
            &candidate.tree_id,
            &lookup,
            &lookup,
        )?;
        let fast_targets: Vec<TargetSpec> = plan
            .targets_for_tier(TargetTier::Fast)
            .into_iter()
            .cloned()
            .collect();
        let checked_targets: Vec<String> = fast_targets.iter().map(|s| s.name.clone()).collect();

        let run_cfg = self.target_run_config();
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
        let queue_position = self.push_optimistic_commit(candidate);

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
    /// # Errors
    ///
    /// Returns [`QueueError`] on CAS, Merkle pruning, action cache, worker execution, bisection,
    /// or revert persistence failures.
    pub async fn flush_heavy_batch(&self) -> Result<BatchOutcome, QueueError> {
        let _op_guard = self.op_lock.lock().await;

        let snapshot = self.state_snapshot();
        if snapshot.pending_batch.is_empty() {
            return Ok(BatchOutcome {
                batch_seq: 0,
                base_tree: snapshot.confirmed_tree,
                confirmed_tree: snapshot.confirmed_tree,
                commits_flushed: 0,
                checked_targets: Vec::new(),
                cache_hits: 0,
                status: BatchStatus::Empty,
            });
        }

        let batch_seq = snapshot.batch_seq.saturating_add(1);
        let base_tree = snapshot.confirmed_tree;
        let pending = snapshot.pending_batch;
        let batch_head_tree = pending.last().map_or(base_tree, |commit| commit.tree_id);

        let mut lookup = CasObjectLookup::new();
        lookup.preload_trees(self.cas.as_ref(), base_tree).await?;
        lookup
            .preload_trees(self.cas.as_ref(), batch_head_tree)
            .await?;

        let pruner = make_pruner(self.graph.as_ref(), self.config.config_path.as_ref());
        let plan = pruner.prune_trees(Some(&base_tree), &batch_head_tree, &lookup, &lookup)?;
        let heavy_targets: Vec<TargetSpec> = plan
            .targets_for_tier(TargetTier::Heavy)
            .into_iter()
            .cloned()
            .collect();
        let checked_targets: Vec<String> = heavy_targets.iter().map(|s| s.name.clone()).collect();

        let run_cfg = self.target_run_config();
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
            self.finish_passing_batch(batch_seq, batch_head_tree);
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
            batch_head_tree,
            &pending,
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
            .with_head_confirmed_failing(true);

        let bisect_report = self.bisect_engine.bisect(&bisect_req).await?;
        let revert_plan =
            RevertPlan::from_batch(pending, bisect_report.culprit_index, batch_head_tree)?;
        let revert_outcome = self.bisect_engine.apply_revert_plan(&revert_plan).await?;

        let (clean_post_revert_verified, new_confirmed) = match &revert_outcome {
            RevertOutcome::Applied { revert_tree, .. } => {
                let verified = self
                    .verify_post_revert(base_tree, *revert_tree, &failed_targets, lookup)
                    .await?;
                let confirmed = if verified { *revert_tree } else { base_tree };
                (verified, confirmed)
            }
            RevertOutcome::Conflict { .. } => (false, base_tree),
        };

        self.finish_reverted_batch(batch_seq, new_confirmed);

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

    async fn verify_post_revert(
        &self,
        base_tree: TreeId,
        revert_tree: TreeId,
        previously_failed: &[String],
        lookup: &mut CasObjectLookup,
    ) -> Result<bool, QueueError> {
        lookup.preload_trees(self.cas.as_ref(), revert_tree).await?;
        let pruner = make_pruner(self.graph.as_ref(), self.config.config_path.as_ref());
        let post_plan = pruner.prune_trees(Some(&base_tree), &revert_tree, lookup, lookup)?;

        let mut target_names: BTreeSet<String> = post_plan
            .targets_for_tier(TargetTier::Heavy)
            .into_iter()
            .map(|spec| spec.name.clone())
            .collect();
        for name in previously_failed {
            target_names.insert(name.clone());
        }

        let verify_targets: Vec<TargetSpec> = self
            .graph
            .topo_order()
            .into_iter()
            .filter(|spec| target_names.contains(&spec.name))
            .cloned()
            .collect();

        let run_cfg = self.target_run_config();
        let eval = evaluate_commit_targets(
            &run_cfg,
            lookup,
            revert_tree,
            &verify_targets,
            self.config.max_flaky_retries,
            true,
        )
        .await?;

        Ok(eval.failed_targets.is_empty())
    }

    fn target_run_config(&self) -> TargetRunConfig<'_> {
        TargetRunConfig {
            graph: self.graph.as_ref(),
            action_cache: &self.action_cache,
            worker_pool: &self.worker_pool,
            cas: self.cas.as_ref(),
            repo_id: &self.repo_id,
            default_env: &self.config.default_env,
            default_timeout: self.config.default_timeout,
            config_path: self.config.config_path.as_ref(),
        }
    }

    fn push_optimistic_commit(&self, candidate: BatchCommit) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.optimistic_head_tree = candidate.tree_id;
        guard.pending_batch.push(candidate);
        guard.pending_batch.len()
    }

    fn finish_passing_batch(&self, batch_seq: u64, confirmed_tree: TreeId) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.batch_seq = batch_seq;
        guard.confirmed_tree = confirmed_tree;
        guard.optimistic_head_tree = confirmed_tree;
        guard.pending_batch.clear();
    }

    fn finish_reverted_batch(&self, batch_seq: u64, confirmed_tree: TreeId) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.batch_seq = batch_seq;
        guard.confirmed_tree = confirmed_tree;
        guard.optimistic_head_tree = confirmed_tree;
        guard.pending_batch.clear();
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
