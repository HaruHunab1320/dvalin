//! Automated Merkle-cached bisection and safe 3-way compensating revert (`M4-A1`).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dvalin_core::{
    BlobId, BlobLookup, CanonicalPath, CasStore, ChangesetId, DvalinError, EntryKind, FileMode,
    LeafKind, MerkleTreeSnapshot, RepoId, Tree, TreeId, TreeLookup, TreeMergeConflict,
    TreeMergeOutcome, merge_trees,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::action_cache::{
    ActionCache, ActionCacheError, ActionKey, ActionKeyInput, CacheTrustTier,
};
use crate::error::ForgeError;
use crate::graph::{DEFAULT_CONFIG_PATH, EnvLayerSpec, TargetGraph, TargetSpec, TargetTier};
use crate::prune::{AffectedPruner, PrunePlan, hash_to_blob_id};
use crate::sandbox::{DEFAULT_SANDBOX_TIMEOUT, WorkerError};
use crate::worker::{WarmWorkerPool, WorkerJob, WorkerJobResult, WorkerOutputCapture};

static NEXT_BISECT_JOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Structured errors returned by [`CasObjectLookup`], [`BisectEngine`], and compensating revert
/// operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BisectError {
    /// Core domain validation, Merkle tree, merge, or CAS error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Target graph or Merkle pruning failure.
    #[error(transparent)]
    Forge(#[from] ForgeError),

    /// Action cache lookup or persistence failure.
    #[error(transparent)]
    ActionCache(#[from] ActionCacheError),

    /// Sandbox or warm worker pool execution failure.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// Caller supplied an invalid or empty bisection request or revert plan.
    #[error("invalid bisect request: {0}")]
    InvalidRequest(String),

    /// Binary search found no commit in the batch reproducing the failure.
    #[error(
        "no failing commit found in batch of {commit_count} commit(s) for target(s): {}",
        .targets.join(", ")
    )]
    NoCulpritFound {
        /// Number of commits examined in the batch.
        commit_count: usize,
        /// Targets evaluated during bisection.
        targets: Vec<String>,
    },

    /// Referenced target does not exist in [`TargetGraph`].
    #[error("unknown target `{0}`")]
    UnknownTarget(String),

    /// Tree DAG cycle detected while hydrating snapshots from [`CasStore`].
    #[error("tree DAG cycle detected at `{0}`")]
    TreeCycle(TreeId),

    /// Target execution failed at the worker infrastructure level.
    #[error("target `{target}` execution failed: {reason}")]
    TargetExecution {
        /// Target name.
        target: String,
        /// Failure detail.
        reason: String,
    },
}

/// In-memory synchronous [`TreeLookup`] and [`BlobLookup`] hydrated asynchronously from
/// [`CasStore`].
///
/// Because [`TreeLookup`] and [`BlobLookup`] in `dvalin-core` are synchronous traits, preloading
/// required Merkle tree nodes and file blobs asynchronously avoids `block_in_place` hazards on
/// single-threaded Tokio runtimes.
#[derive(Clone, Debug, Default)]
pub struct CasObjectLookup {
    trees: BTreeMap<TreeId, Tree>,
    fully_loaded_trees: BTreeSet<TreeId>,
    blobs: BTreeMap<BlobId, Vec<u8>>,
}

impl CasObjectLookup {
    /// Creates an empty [`CasObjectLookup`] cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a pre-decoded directory [`Tree`] into the lookup cache.
    pub fn insert_tree(&mut self, id: TreeId, tree: Tree) {
        self.trees.insert(id, tree);
    }

    /// Inserts raw blob bytes into the lookup cache.
    pub fn insert_blob(&mut self, id: BlobId, bytes: Vec<u8>) {
        self.blobs.insert(id, bytes);
    }

    /// Returns `true` if `id` is cached as a directory [`Tree`].
    #[must_use]
    pub fn contains_tree(&self, id: &TreeId) -> bool {
        self.trees.contains_key(id)
    }

    /// Returns `true` if `id` is cached as raw blob bytes.
    #[must_use]
    pub fn contains_blob(&self, id: &BlobId) -> bool {
        self.blobs.contains_key(id)
    }

    /// Returns the number of cached directory [`Tree`] objects.
    #[must_use]
    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    /// Returns the number of cached blob payloads.
    #[must_use]
    pub fn blob_count(&self) -> usize {
        self.blobs.len()
    }

    /// Asynchronously preloads `root` and all reachable descendant [`Tree`] objects from `cas`.
    ///
    /// Subtrees already loaded in full during earlier calls are skipped in `O(1)`.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::TreeCycle`] if a Merkle cycle is encountered,
    /// [`BisectError::Core`] if CAS reads or canonical tree invariants fail.
    pub async fn preload_trees(
        &mut self,
        cas: &dyn CasStore,
        root: TreeId,
    ) -> Result<(), BisectError> {
        if self.fully_loaded_trees.contains(&root) {
            return Ok(());
        }

        let mut stack: Vec<(TreeId, Vec<TreeId>)> = vec![(root, vec![root])];
        let mut seen_this_pass = BTreeSet::new();

        while let Some((tree_id, ancestors)) = stack.pop() {
            if self.fully_loaded_trees.contains(&tree_id) || !seen_this_pass.insert(tree_id) {
                continue;
            }

            let tree = if let Some(cached) = self.trees.get(&tree_id) {
                cached.clone()
            } else {
                let fetched = cas.get_tree(&tree_id).await?;
                self.trees.insert(tree_id, fetched.clone());
                fetched
            };

            for entry in tree.entries() {
                if let EntryKind::Tree { id } = entry.kind {
                    if entry.mode != FileMode::Directory {
                        return Err(DvalinError::InvalidTree(format!(
                            "directory entry `{}` has non-directory mode {:?}",
                            entry.name, entry.mode
                        ))
                        .into());
                    }
                    if ancestors.contains(&id) {
                        return Err(BisectError::TreeCycle(id));
                    }
                    let mut next_ancestors = ancestors.clone();
                    next_ancestors.push(id);
                    stack.push((id, next_ancestors));
                }
            }
        }

        self.fully_loaded_trees.extend(seen_this_pass);
        Ok(())
    }

    /// Asynchronously preloads all declared lockfile blobs in `graph.lockfiles()` present under
    /// `root` from `cas` into `self.blobs`.
    ///
    /// Skips preloading blobs whose declared size exceeds the lockfile's `max_bytes` ceiling so
    /// oversized payloads cannot cause unbounded memory allocation; downstream lockfile analysis
    /// treats absent oversized blobs identically to fail-closed validation.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::TreeCycle`] or [`BisectError::Core`] if reading Merkle trees or
    /// lockfile blobs from `cas` fails.
    pub async fn preload_lockfiles(
        &mut self,
        cas: &dyn CasStore,
        graph: &TargetGraph,
        root: TreeId,
    ) -> Result<(), BisectError> {
        if graph.lockfiles().is_empty() {
            return Ok(());
        }
        self.preload_trees(cas, root).await?;

        let mut blob_ids = Vec::new();
        for lockfile in graph.lockfiles().values() {
            if let Some((blob_id, size)) = find_blob_in_trees(&self.trees, root, &lockfile.path)
                && usize::try_from(size).is_ok_and(|sz| sz <= lockfile.max_bytes)
            {
                blob_ids.push(blob_id);
            }
        }
        for blob_id in blob_ids {
            let _ = self.load_blob(cas, blob_id).await?;
        }
        Ok(())
    }

    /// Asynchronously loads `root` from `cas` and projects a complete [`MerkleTreeSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::TreeCycle`] on cycles or [`BisectError::Core`] on missing/invalid
    /// CAS tree nodes.
    pub async fn load_tree_dag(
        &mut self,
        cas: &dyn CasStore,
        root: TreeId,
    ) -> Result<MerkleTreeSnapshot, BisectError> {
        self.preload_trees(cas, root).await?;
        build_snapshot_from_cached(&self.trees, root)
    }

    /// Asynchronously fetches raw bytes for `id` from `cas` (if not already cached) and returns a
    /// slice reference.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::Core`] if `cas.get_blob` fails.
    pub async fn load_blob(
        &mut self,
        cas: &dyn CasStore,
        id: BlobId,
    ) -> Result<&[u8], BisectError> {
        if let Entry::Vacant(entry) = self.blobs.entry(id) {
            let bytes = cas.get_blob(&id).await?;
            entry.insert(bytes);
        }
        self.blobs.get(&id).map(Vec::as_slice).ok_or_else(|| {
            DvalinError::NotFound {
                entity: "blob".to_owned(),
                key: id.to_hex(),
            }
            .into()
        })
    }

    /// Preloads all file blobs that a 3-way [`merge_trees`] over `(base, ours, theirs)` may read.
    ///
    /// Only paths where all three snapshots have distinct [`LeafKind::Blob`] entries require byte
    /// inspection; identical-side fast paths are skipped without reading CAS blobs.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::Core`] if snapshot flattening or CAS blob retrieval fails.
    pub async fn load_blobs_for_merge(
        &mut self,
        cas: &dyn CasStore,
        base: &MerkleTreeSnapshot,
        ours: &MerkleTreeSnapshot,
        theirs: &MerkleTreeSnapshot,
    ) -> Result<(), BisectError> {
        if ours.root == theirs.root || base.root == ours.root || base.root == theirs.root {
            return Ok(());
        }

        let base_leaves = base.flatten()?;
        let ours_leaves = ours.flatten()?;
        let theirs_leaves = theirs.flatten()?;

        let mut needed_blobs = BTreeSet::new();
        for (path, base_leaf) in &base_leaves {
            if let (Some(ours_leaf), Some(theirs_leaf)) =
                (ours_leaves.get(path), theirs_leaves.get(path))
                && let (
                    LeafKind::Blob { id: bid, .. },
                    LeafKind::Blob { id: oid, .. },
                    LeafKind::Blob { id: tid, .. },
                ) = (base_leaf.kind, ours_leaf.kind, theirs_leaf.kind)
                && oid != tid
                && bid != tid
                && bid != oid
            {
                needed_blobs.insert(bid);
                needed_blobs.insert(oid);
                needed_blobs.insert(tid);
            }
        }

        for blob_id in needed_blobs {
            if let Entry::Vacant(entry) = self.blobs.entry(blob_id) {
                let bytes = cas.get_blob(&blob_id).await?;
                entry.insert(bytes);
            }
        }

        Ok(())
    }
}

impl TreeLookup for CasObjectLookup {
    fn get_tree(&self, id: &TreeId) -> Option<&Tree> {
        self.trees.get(id)
    }
}

impl BlobLookup for CasObjectLookup {
    fn get_blob(&self, id: &BlobId) -> Option<&[u8]> {
        self.blobs.get(id).map(Vec::as_slice)
    }
}

fn build_snapshot_from_cached(
    trees_map: &BTreeMap<TreeId, Tree>,
    root: TreeId,
) -> Result<MerkleTreeSnapshot, BisectError> {
    let mut snapshot_trees = BTreeMap::new();
    let mut directory_hashes = BTreeMap::new();
    let mut active = BTreeSet::new();
    let mut stack: Vec<(TreeId, Option<CanonicalPath>, bool)> = vec![(root, None, false)];

    while let Some((tree_id, dir_path, exiting)) = stack.pop() {
        if exiting {
            active.remove(&tree_id);
            continue;
        }
        if !active.insert(tree_id) {
            return Err(BisectError::TreeCycle(tree_id));
        }
        stack.push((tree_id, dir_path.clone(), true));

        let tree = trees_map
            .get(&tree_id)
            .ok_or_else(|| DvalinError::NotFound {
                entity: "tree".to_owned(),
                key: tree_id.to_hex(),
            })?;
        snapshot_trees.insert(tree_id, tree.clone());
        directory_hashes.insert(dir_path.clone(), tree_id);

        for entry in tree.entries() {
            if let EntryKind::Tree { id } = entry.kind {
                let child_path = match &dir_path {
                    None => CanonicalPath::parse(&entry.name)?,
                    Some(parent) => parent.join_segment(&entry.name)?,
                };
                stack.push((id, Some(child_path), false));
            }
        }
    }

    Ok(MerkleTreeSnapshot {
        root,
        trees: snapshot_trees,
        directory_hashes,
    })
}

/// Single commit entry in an optimistic land batch or bisection range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCommit {
    /// Immutable content-addressed changeset identifier.
    pub changeset_id: ChangesetId,
    /// Canonical root [`TreeId`] immediately prior to this commit.
    pub parent_tree: TreeId,
    /// Canonical root [`TreeId`] produced by this commit.
    pub tree_id: TreeId,
    /// Canonical repository-relative paths changed by this commit.
    pub changed_paths: Vec<CanonicalPath>,
    /// Commit summary message.
    pub message: String,
}

impl BatchCommit {
    /// Constructs a new [`BatchCommit`] descriptor.
    #[must_use]
    pub fn new(
        changeset_id: ChangesetId,
        parent_tree: TreeId,
        tree_id: TreeId,
        changed_paths: Vec<CanonicalPath>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            changeset_id,
            parent_tree,
            tree_id,
            changed_paths,
            message: message.into(),
        }
    }
}

/// Request parameters passed to [`BisectEngine::bisect`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectRequest {
    /// Confirmed base [`TreeId`] immediately preceding `commits[0]`.
    pub batch_base_tree: TreeId,
    /// Ordered sequence of landed commits to search (oldest at index `0`).
    pub commits: Vec<BatchCommit>,
    /// Specific failing target names to test at each midpoint.
    ///
    /// When empty, affected targets between `batch_base_tree` and `commits.last().tree_id` are
    /// derived automatically (filtered by `tier_filter` if set).
    pub failed_targets: Vec<String>,
    /// Optional [`TargetTier`] filter applied when `failed_targets` is empty.
    pub tier_filter: Option<TargetTier>,
    /// Explicit environment variable overrides passed to worker executions.
    pub default_env: BTreeMap<String, String>,
    /// Default execution timeout for targets that omit `timeout_secs`.
    pub default_timeout: Duration,
    /// Optional Forge manifest path override passed to [`AffectedPruner`].
    pub config_path: Option<CanonicalPath>,
    /// Indicates the caller already observed `commits.last()` failing `failed_targets`.
    pub head_confirmed_failing: bool,
    /// Maximum fresh retry attempts per target probe to suppress flaky failures.
    #[serde(default)]
    pub max_flaky_retries: usize,
    /// Cache trust tier used for reads and any newly captured passing probe results.
    #[serde(default)]
    pub trust_tier: CacheTrustTier,
}

impl BisectRequest {
    /// Constructs a [`BisectRequest`] over `batch_base_tree` and `commits`.
    #[must_use]
    pub fn new(batch_base_tree: TreeId, commits: Vec<BatchCommit>) -> Self {
        Self {
            batch_base_tree,
            commits,
            failed_targets: Vec::new(),
            tier_filter: None,
            default_env: BTreeMap::new(),
            default_timeout: DEFAULT_SANDBOX_TIMEOUT,
            config_path: None,
            head_confirmed_failing: false,
            max_flaky_retries: 0,
            trust_tier: CacheTrustTier::Main,
        }
    }

    /// Restricts bisection to the specified `failed_targets`.
    #[must_use]
    pub fn with_failed_targets(mut self, failed_targets: Vec<String>) -> Self {
        self.failed_targets = failed_targets;
        self
    }

    /// Filters automatically derived targets to `tier` when `failed_targets` is empty.
    #[must_use]
    pub const fn with_tier_filter(mut self, tier: Option<TargetTier>) -> Self {
        self.tier_filter = tier;
        self
    }

    /// Sets explicit environment variables passed to worker runs.
    #[must_use]
    pub fn with_default_env(mut self, default_env: BTreeMap<String, String>) -> Self {
        self.default_env = default_env;
        self
    }

    /// Sets the fallback execution timeout for targets without `timeout_secs`.
    #[must_use]
    pub const fn with_default_timeout(mut self, default_timeout: Duration) -> Self {
        self.default_timeout = default_timeout;
        self
    }

    /// Sets the manifest path monitored by [`AffectedPruner`].
    #[must_use]
    pub fn with_config_path(mut self, config_path: Option<CanonicalPath>) -> Self {
        self.config_path = config_path;
        self
    }

    /// Marks whether `commits.last()` was already confirmed failing by the caller.
    #[must_use]
    pub const fn with_head_confirmed_failing(mut self, confirmed: bool) -> Self {
        self.head_confirmed_failing = confirmed;
        self
    }

    /// Sets the maximum retry attempts per failing target probe during bisection.
    #[must_use]
    pub const fn with_max_flaky_retries(mut self, max_flaky_retries: usize) -> Self {
        self.max_flaky_retries = max_flaky_retries;
        self
    }

    /// Sets the [`CacheTrustTier`] isolating cache reads/writes for bisection probes.
    #[must_use]
    pub const fn with_trust_tier(mut self, trust_tier: CacheTrustTier) -> Self {
        self.trust_tier = trust_tier;
        self
    }
}

/// Telemetry recorded for a single binary-search probe during [`BisectEngine::bisect`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectStep {
    /// 1-based ordinal step number (`1..=steps_taken`).
    pub step: usize,
    /// Zero-based commit index probed in this step.
    pub commit_index: usize,
    /// Changeset identifier of the probed commit.
    pub changeset_id: ChangesetId,
    /// Tree identifier evaluated in this step.
    pub tree_id: TreeId,
    /// `true` if all evaluated targets passed at this commit.
    pub passed: bool,
    /// Target names that failed at this commit (empty when `passed == true`).
    pub failed_targets: Vec<String>,
    /// Number of target evaluations served from [`ActionCache`] in this step.
    pub cache_hits: usize,
    /// Number of target evaluations executed on [`WarmWorkerPool`] in this step.
    pub worker_runs: usize,
}

/// Final report returned by [`BisectEngine::bisect`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectReport {
    /// Zero-based index of the first failing commit in `request.commits`.
    pub culprit_index: usize,
    /// Changeset identifier of the culprit commit.
    pub culprit_changeset: ChangesetId,
    /// Failing target name(s) observed at `culprit_index`.
    pub failed_targets: Vec<String>,
    /// Number of binary-search steps executed (`O(log N)`).
    pub steps_taken: usize,
    /// Total [`ActionCache`] hits across all bisection steps.
    pub cache_hits: usize,
    /// Total target checks performed across all bisection steps (`cache_hits + worker_runs`).
    pub total_runs: usize,
    /// Total uncached [`WarmWorkerPool`] executions across all bisection steps.
    pub worker_runs: usize,
    /// Chronological trace of every bisection probe step.
    pub steps: Vec<BisectStep>,
}

/// Deterministic 3-way compensating revert plan for excising a culprit commit from a batch head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertPlan {
    /// Culprit changeset being reverted.
    pub culprit_changeset: ChangesetId,
    /// Zero-based index of the culprit commit within the batch.
    pub culprit_index: usize,
    /// Culprit's resulting tree (`base` input to `merge_trees`).
    pub base_tree: TreeId,
    /// Current batch head tree (`ours` input to `merge_trees`).
    pub ours_batch_head_tree: TreeId,
    /// Culprit's parent tree (`theirs` input to `merge_trees`).
    pub theirs_parent_tree: TreeId,
    /// Subsequent commits in the batch (`commits[culprit_index + 1..]`) preserved on top of the
    /// reverted state.
    pub preserved_commits: Vec<ChangesetId>,
}

impl RevertPlan {
    /// Constructs a [`RevertPlan`] from `commits` at `culprit_index` against
    /// `current_batch_head_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::InvalidRequest`] if `culprit_index >= commits.len()`.
    pub fn from_batch(
        commits: &[BatchCommit],
        culprit_index: usize,
        current_batch_head_tree: TreeId,
    ) -> Result<Self, BisectError> {
        let culprit = commits.get(culprit_index).ok_or_else(|| {
            BisectError::InvalidRequest(format!(
                "culprit_index {culprit_index} out of bounds for batch of len {}",
                commits.len()
            ))
        })?;

        let preserved_commits = commits[culprit_index + 1..]
            .iter()
            .map(|commit| commit.changeset_id)
            .collect();

        Ok(Self {
            culprit_changeset: culprit.changeset_id,
            culprit_index,
            base_tree: culprit.tree_id,
            ours_batch_head_tree: current_batch_head_tree,
            theirs_parent_tree: culprit.parent_tree,
            preserved_commits,
        })
    }
}

/// Outcome of computing and persisting a 3-way compensating revert via [`BisectEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RevertOutcome {
    /// Clean 3-way compensating revert persisted to `CasStore`.
    Applied {
        /// Culprit changeset removed by the compensating revert.
        culprit_changeset: ChangesetId,
        /// Resulting canonical root [`TreeId`] persisted in `CasStore`.
        revert_tree: TreeId,
        /// Subsequent commits preserved cleanly in `revert_tree`.
        preserved_commits: Vec<ChangesetId>,
        /// Any structured merge conflicts (always empty when `Applied`).
        merge_conflicts_if_any: Vec<TreeMergeConflict>,
    },
    /// Reverting the culprit conflicted with subsequent commits in the batch head.
    Conflict {
        /// Deterministic path-sorted 3-way merge conflicts.
        conflicts: Vec<TreeMergeConflict>,
    },
}

/// Automated Merkle-cached binary-search bisection and 3-way compensating revert engine.
#[derive(Clone)]
pub struct BisectEngine {
    graph: Arc<TargetGraph>,
    action_cache: ActionCache,
    worker_pool: WarmWorkerPool,
    cas: Arc<dyn CasStore>,
    repo_id: RepoId,
}

impl fmt::Debug for BisectEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BisectEngine")
            .field("repo_id", &self.repo_id)
            .field("targets", &self.graph.len())
            .field("action_cache", &self.action_cache)
            .field("worker_pool", &self.worker_pool)
            .finish_non_exhaustive()
    }
}

impl BisectEngine {
    /// Creates a new [`BisectEngine`] wired to the Forge graph, cache, worker pool, and CAS.
    #[must_use]
    pub fn new(
        graph: Arc<TargetGraph>,
        action_cache: ActionCache,
        worker_pool: WarmWorkerPool,
        cas: Arc<dyn CasStore>,
        repo_id: RepoId,
    ) -> Self {
        Self {
            graph,
            action_cache,
            worker_pool,
            cas,
            repo_id,
        }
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

    /// Returns the [`RepoId`] associated with bisected workspaces.
    #[must_use]
    pub const fn repo_id(&self) -> &RepoId {
        &self.repo_id
    }

    /// Binary-searches `request.commits` in `O(log N)` probes to identify the exact first failing
    /// commit.
    ///
    /// Probes check [`ActionCache`] first and fall back to [`WarmWorkerPool`], persisting new
    /// results back into [`ActionCache`] so unchanged target inputs across adjacent commits yield
    /// instant cache hits.
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::InvalidRequest`] if `request.commits` is empty,
    /// [`BisectError::UnknownTarget`] if a requested target name is missing from [`TargetGraph`],
    /// [`BisectError::NoCulpritFound`] if no commit in `request.commits` fails, or
    /// [`BisectError::Core`] / [`BisectError::Forge`] / [`BisectError::ActionCache`] /
    /// [`BisectError::Worker`] on infrastructure errors.
    pub async fn bisect(&self, request: &BisectRequest) -> Result<BisectReport, BisectError> {
        self.bisect_with_graph(request, &self.graph).await
    }

    pub(crate) async fn bisect_with_graph(
        &self,
        request: &BisectRequest,
        graph: &Arc<TargetGraph>,
    ) -> Result<BisectReport, BisectError> {
        if request.commits.is_empty() {
            return Err(BisectError::InvalidRequest(
                "cannot bisect an empty commit batch".to_owned(),
            ));
        }

        let mut lookup = CasObjectLookup::new();
        let (effective_graph, target_specs) = self
            .resolve_bisect_targets(request, graph, &mut lookup)
            .await?;
        if target_specs.is_empty() {
            return Err(BisectError::InvalidRequest(
                "no target selected for bisection".to_owned(),
            ));
        }

        let target_names: Vec<String> = target_specs.iter().map(|s| s.name.clone()).collect();
        let mut steps = Vec::new();
        let mut cache_hits = 0usize;
        let mut worker_runs = 0usize;

        self.verify_base_tree_passes(
            request,
            &effective_graph,
            &target_names,
            &mut lookup,
            &mut cache_hits,
            &mut worker_runs,
        )
        .await?;

        let run_cfg = TargetRunConfig {
            graph: effective_graph.as_ref(),
            action_cache: &self.action_cache,
            worker_pool: &self.worker_pool,
            cas: self.cas.as_ref(),
            repo_id: &self.repo_id,
            default_env: &request.default_env,
            default_timeout: request.default_timeout,
            config_path: request.config_path.as_ref(),
            max_flaky_retries: request.max_flaky_retries,
            trust_tier: request.trust_tier,
        };

        let mut observed_failure: Option<(usize, Vec<String>)> = None;

        let mut lo = 0usize;
        let mut hi = request.commits.len() - 1;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let step = probe_bisect_commit(
                &run_cfg,
                &mut lookup,
                &request.commits[mid],
                mid,
                steps.len() + 1,
                &target_specs,
            )
            .await?;

            cache_hits += step.cache_hits;
            worker_runs += step.worker_runs;
            let passed = step.passed;
            if !passed {
                observed_failure = Some((mid, step.failed_targets.clone()));
            }
            steps.push(step);

            if passed {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        let (culprit_index, failed_targets) = self
            .finalize_culprit(
                request,
                &run_cfg,
                &mut lookup,
                &target_specs,
                &target_names,
                lo,
                observed_failure,
                &mut steps,
                &mut cache_hits,
                &mut worker_runs,
            )
            .await?;

        Ok(BisectReport {
            culprit_index,
            culprit_changeset: request.commits[culprit_index].changeset_id,
            failed_targets,
            steps_taken: steps.len(),
            cache_hits,
            total_runs: cache_hits + worker_runs,
            worker_runs,
            steps,
        })
    }

    async fn verify_base_tree_passes(
        &self,
        request: &BisectRequest,
        effective_graph: &Arc<TargetGraph>,
        target_names: &[String],
        lookup: &mut CasObjectLookup,
        cache_hits: &mut usize,
        worker_runs: &mut usize,
    ) -> Result<(), BisectError> {
        let base_graph_opt = load_target_graph_from_tree(
            self.cas.as_ref(),
            lookup,
            request.batch_base_tree,
            request
                .config_path
                .as_ref()
                .or_else(|| effective_graph.config_path()),
        )
        .await?;
        let base_graph = base_graph_opt.as_ref().unwrap_or(effective_graph.as_ref());
        let base_specs: Vec<TargetSpec> = base_graph
            .topo_order()
            .into_iter()
            .filter(|spec| target_names.contains(&spec.name))
            .cloned()
            .collect();
        if base_specs.is_empty() {
            return Ok(());
        }

        let base_run_cfg = TargetRunConfig {
            graph: base_graph,
            action_cache: &self.action_cache,
            worker_pool: &self.worker_pool,
            cas: self.cas.as_ref(),
            repo_id: &self.repo_id,
            default_env: &request.default_env,
            default_timeout: request.default_timeout,
            config_path: request.config_path.as_ref(),
            max_flaky_retries: request.max_flaky_retries,
            trust_tier: request.trust_tier,
        };
        let base_eval = evaluate_commit_targets(
            &base_run_cfg,
            lookup,
            request.batch_base_tree,
            &base_specs,
            request.max_flaky_retries,
            true,
        )
        .await?;
        *cache_hits += base_eval.cache_hits;
        *worker_runs += base_eval.worker_runs;
        if !base_eval.failed_targets.is_empty() {
            return Err(BisectError::InvalidRequest(format!(
                "batch_base_tree {} already fails targets [{}]; cannot bisect",
                request.batch_base_tree,
                base_eval.failed_targets.join(", ")
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_culprit(
        &self,
        request: &BisectRequest,
        run_cfg: &TargetRunConfig<'_>,
        lookup: &mut CasObjectLookup,
        target_specs: &[TargetSpec],
        target_names: &[String],
        lo: usize,
        observed_failure: Option<(usize, Vec<String>)>,
        steps: &mut Vec<BisectStep>,
        cache_hits: &mut usize,
        worker_runs: &mut usize,
    ) -> Result<(usize, Vec<String>), BisectError> {
        if let Some((idx, failed)) = observed_failure
            && idx == lo
        {
            return Ok((idx, failed));
        }

        if request.head_confirmed_failing
            && lo == request.commits.len() - 1
            && !request.failed_targets.is_empty()
        {
            return Ok((lo, request.failed_targets.clone()));
        }

        let step = probe_bisect_commit(
            run_cfg,
            lookup,
            &request.commits[lo],
            lo,
            steps.len() + 1,
            target_specs,
        )
        .await?;
        *cache_hits += step.cache_hits;
        *worker_runs += step.worker_runs;
        let passed = step.passed;
        let failed = step.failed_targets.clone();
        steps.push(step);

        if passed {
            return Err(BisectError::NoCulpritFound {
                commit_count: request.commits.len(),
                targets: target_names.to_vec(),
            });
        }
        Ok((lo, failed))
    }

    /// Applies a 3-way compensating revert described by `plan` using [`dvalin_core::merge_trees`],
    /// persisting newly produced trees and merged blobs into [`CasStore`].
    ///
    /// # Errors
    ///
    /// Returns [`BisectError::Core`] or [`BisectError::TreeCycle`] if reading source trees/blobs
    /// or persisting merged objects in [`CasStore`] fails.
    pub async fn apply_revert_plan(&self, plan: &RevertPlan) -> Result<RevertOutcome, BisectError> {
        let mut lookup = CasObjectLookup::new();
        let base_snap = lookup
            .load_tree_dag(self.cas.as_ref(), plan.base_tree)
            .await?;
        let ours_snap = lookup
            .load_tree_dag(self.cas.as_ref(), plan.ours_batch_head_tree)
            .await?;
        let theirs_snap = lookup
            .load_tree_dag(self.cas.as_ref(), plan.theirs_parent_tree)
            .await?;

        lookup
            .load_blobs_for_merge(self.cas.as_ref(), &base_snap, &ours_snap, &theirs_snap)
            .await?;

        match merge_trees(&base_snap, &ours_snap, &theirs_snap, &lookup)? {
            TreeMergeOutcome::Clean {
                snapshot,
                merged_blobs,
            } => {
                for bytes in merged_blobs.into_values() {
                    let _ = self.cas.put_blob(&bytes).await?;
                }
                for tree in snapshot.trees.values() {
                    let _ = self.cas.put_tree(tree).await?;
                }
                Ok(RevertOutcome::Applied {
                    culprit_changeset: plan.culprit_changeset,
                    revert_tree: snapshot.root,
                    preserved_commits: plan.preserved_commits.clone(),
                    merge_conflicts_if_any: Vec::new(),
                })
            }
            TreeMergeOutcome::Conflicts(conflicts) => Ok(RevertOutcome::Conflict { conflicts }),
        }
    }

    /// Computes and persists a 3-way compensating revert removing `culprit`'s delta from
    /// `current_batch_head_tree` while preserving `preserved_commits`.
    ///
    /// Merges `(base = culprit.tree_id, ours = current_batch_head_tree, theirs = culprit.parent_tree)`.
    ///
    /// # Errors
    ///
    /// Propagates [`BisectError`] from [`BisectEngine::apply_revert_plan`].
    pub async fn compensating_revert(
        &self,
        culprit: &BatchCommit,
        current_batch_head_tree: TreeId,
        preserved_commits: Vec<ChangesetId>,
    ) -> Result<RevertOutcome, BisectError> {
        let plan = RevertPlan {
            culprit_changeset: culprit.changeset_id,
            culprit_index: 0,
            base_tree: culprit.tree_id,
            ours_batch_head_tree: current_batch_head_tree,
            theirs_parent_tree: culprit.parent_tree,
            preserved_commits,
        };
        self.apply_revert_plan(&plan).await
    }

    async fn resolve_bisect_targets(
        &self,
        request: &BisectRequest,
        graph: &Arc<TargetGraph>,
        lookup: &mut CasObjectLookup,
    ) -> Result<(Arc<TargetGraph>, Vec<TargetSpec>), BisectError> {
        let Some(head_commit) = request.commits.last() else {
            return Ok((Arc::clone(graph), Vec::new()));
        };

        let (effective_graph, plan) = resolve_graph_and_prune(
            self.cas.as_ref(),
            lookup,
            Some(&request.batch_base_tree),
            &head_commit.tree_id,
            graph,
            request.config_path.as_ref(),
        )
        .await?;

        if !request.failed_targets.is_empty() {
            let mut wanted = BTreeSet::new();
            for name in &request.failed_targets {
                if !effective_graph.contains(name) {
                    return Err(BisectError::UnknownTarget(name.clone()));
                }
                wanted.insert(name.as_str());
            }
            let specs = effective_graph
                .topo_order()
                .into_iter()
                .filter(|spec| wanted.contains(spec.name.as_str()))
                .cloned()
                .collect();
            return Ok((effective_graph, specs));
        }

        let specs = match request.tier_filter {
            Some(tier) => plan.targets_for_tier(tier).into_iter().cloned().collect(),
            None => plan.affected_targets,
        };
        Ok((effective_graph, specs))
    }
}

pub(crate) async fn load_target_graph_from_tree(
    cas: &dyn CasStore,
    lookup: &mut CasObjectLookup,
    root: TreeId,
    config_path: Option<&CanonicalPath>,
) -> Result<Option<TargetGraph>, BisectError> {
    let effective_path = match config_path {
        Some(path) => path.clone(),
        None => CanonicalPath::parse(DEFAULT_CONFIG_PATH)?,
    };
    lookup.preload_trees(cas, root).await?;

    let Some((blob_id, _)) = find_blob_in_trees(&lookup.trees, root, &effective_path) else {
        return Ok(None);
    };

    let bytes = lookup.load_blob(cas, blob_id).await?;
    let toml_text = std::str::from_utf8(bytes).map_err(|err| {
        BisectError::InvalidRequest(format!(
            "manifest `{effective_path}` is not valid UTF-8: {err}"
        ))
    })?;
    let graph = TargetGraph::from_toml_str(toml_text)?;
    Ok(Some(graph))
}

fn find_blob_in_trees(
    trees: &BTreeMap<TreeId, Tree>,
    root: TreeId,
    path: &CanonicalPath,
) -> Option<(BlobId, u64)> {
    let segments: Vec<&str> = path.as_str().split('/').collect();
    if segments.is_empty() {
        return None;
    }

    let mut curr_id = root;
    for &seg in &segments[..segments.len() - 1] {
        let tree = trees.get(&curr_id)?;
        let next_id =
            tree.entries()
                .find(|entry| entry.name == seg)
                .and_then(|entry| match entry.kind {
                    EntryKind::Tree { id } => Some(id),
                    EntryKind::Blob { .. } | EntryKind::Symlink { .. } => None,
                })?;
        curr_id = next_id;
    }

    let leaf_tree = trees.get(&curr_id)?;
    leaf_tree
        .entries()
        .find(|entry| entry.name == segments[segments.len() - 1])
        .and_then(|entry| match entry.kind {
            EntryKind::Blob { id, size } => Some((id, size)),
            EntryKind::Tree { .. } | EntryKind::Symlink { .. } => None,
        })
}

pub(crate) async fn resolve_graph_and_prune(
    cas: &dyn CasStore,
    lookup: &mut CasObjectLookup,
    base_tree: Option<&TreeId>,
    head_tree: &TreeId,
    fallback_graph: &Arc<TargetGraph>,
    config_path: Option<&CanonicalPath>,
) -> Result<(Arc<TargetGraph>, PrunePlan), BisectError> {
    if let Some(base) = base_tree {
        lookup.preload_trees(cas, *base).await?;
    }
    lookup.preload_trees(cas, *head_tree).await?;

    let effective_cfg_path = config_path.or_else(|| fallback_graph.config_path());
    let plan = prune_trees_for_graph(
        cas,
        lookup,
        base_tree,
        head_tree,
        fallback_graph,
        effective_cfg_path,
    )
    .await?;

    if plan.config_changed
        && let Some(reloaded) =
            load_target_graph_from_tree(cas, lookup, *head_tree, effective_cfg_path).await?
    {
        let reloaded_arc = Arc::new(reloaded);
        let reloaded_plan = prune_trees_for_graph(
            cas,
            lookup,
            base_tree,
            head_tree,
            &reloaded_arc,
            effective_cfg_path,
        )
        .await?;
        return Ok((reloaded_arc, reloaded_plan));
    }

    Ok((Arc::clone(fallback_graph), plan))
}

async fn prune_trees_for_graph(
    cas: &dyn CasStore,
    lookup: &mut CasObjectLookup,
    base_tree: Option<&TreeId>,
    head_tree: &TreeId,
    graph: &TargetGraph,
    config_path: Option<&CanonicalPath>,
) -> Result<PrunePlan, BisectError> {
    let pruner = make_pruner(graph, config_path);
    if graph.lockfiles().is_empty() {
        return Ok(pruner.prune_trees(base_tree, head_tree, lookup, lookup)?);
    }
    if let Some(base) = base_tree {
        lookup.preload_lockfiles(cas, graph, *base).await?;
    }
    lookup.preload_lockfiles(cas, graph, *head_tree).await?;
    Ok(pruner.prune_trees_with_blobs(base_tree, head_tree, lookup, lookup, lookup, lookup)?)
}

async fn probe_bisect_commit(
    run_cfg: &TargetRunConfig<'_>,
    lookup: &mut CasObjectLookup,
    commit: &BatchCommit,
    commit_index: usize,
    step: usize,
    target_specs: &[TargetSpec],
) -> Result<BisectStep, BisectError> {
    let outcome = evaluate_commit_targets(
        run_cfg,
        lookup,
        commit.tree_id,
        target_specs,
        run_cfg.max_flaky_retries,
        true,
    )
    .await?;
    let passed = outcome.failed_targets.is_empty();
    Ok(BisectStep {
        step,
        commit_index,
        changeset_id: commit.changeset_id,
        tree_id: commit.tree_id,
        passed,
        failed_targets: outcome.failed_targets,
        cache_hits: outcome.cache_hits,
        worker_runs: outcome.worker_runs,
    })
}

pub(crate) struct TargetRunConfig<'a> {
    pub graph: &'a TargetGraph,
    pub action_cache: &'a ActionCache,
    pub worker_pool: &'a WarmWorkerPool,
    pub cas: &'a dyn CasStore,
    pub repo_id: &'a RepoId,
    pub default_env: &'a BTreeMap<String, String>,
    pub default_timeout: Duration,
    pub config_path: Option<&'a CanonicalPath>,
    pub max_flaky_retries: usize,
    pub trust_tier: CacheTrustTier,
}

pub(crate) struct BatchTargetEvalOutcome {
    pub failed_targets: Vec<String>,
    pub cache_hits: usize,
    pub worker_runs: usize,
    pub retries_used: usize,
}

#[derive(Copy, Clone)]
struct SingleTargetOutcome {
    passed: bool,
    cache_hit: bool,
    worker_runs: usize,
    retries_used: usize,
}

pub(crate) fn make_pruner<'a>(
    graph: &'a TargetGraph,
    config_path: Option<&CanonicalPath>,
) -> AffectedPruner<'a> {
    let pruner = AffectedPruner::new(graph);
    if let Some(path) = config_path {
        pruner.with_config_path(Some(path.clone()))
    } else {
        let fallback = graph
            .config_path()
            .cloned()
            .or_else(|| CanonicalPath::parse(DEFAULT_CONFIG_PATH).ok());
        pruner.with_config_path(fallback)
    }
}

pub(crate) fn resolve_target_env_layers(
    graph: &TargetGraph,
    spec: &TargetSpec,
) -> Result<Vec<EnvLayerSpec>, BisectError> {
    let mut resolved = Vec::with_capacity(spec.env_layers.len());
    for layer_name in &spec.env_layers {
        let layer_spec = graph.env_layer(layer_name).ok_or_else(|| {
            BisectError::InvalidRequest(format!(
                "target `{}` references unknown env_layer `{layer_name}`",
                spec.name
            ))
        })?;
        resolved.push(layer_spec.clone());
    }
    Ok(resolved)
}

pub(crate) async fn compute_tree_action_keys(
    graph: &TargetGraph,
    tree_id: TreeId,
    lookup: &CasObjectLookup,
    pool: &WarmWorkerPool,
    default_env: &BTreeMap<String, String>,
    config_path: Option<&CanonicalPath>,
) -> Result<BTreeMap<String, ActionKey>, BisectError> {
    let pruner = make_pruner(graph, config_path);
    let digests = pruner.all_target_input_digests_from_tree(&tree_id, lookup)?;
    let lockfile_digests = if graph.lockfiles().is_empty() {
        BTreeMap::new()
    } else {
        pruner.resolve_lockfile_digests_from_tree(&tree_id, lookup, lookup)?
    };
    let pool_sandbox = &pool.config().default_sandbox;

    let mut computed_layer_keys: BTreeMap<String, BlobId> = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for spec in graph.topo_order() {
        let digest = digests.get(&spec.name).copied().ok_or_else(|| {
            BisectError::InvalidRequest(format!("missing input digest for target `{}`", spec.name))
        })?;
        let ceiling = pool_sandbox
            .env_ceiling_allowlist
            .as_deref()
            .unwrap_or(&pool_sandbox.env_allowlist);
        let env = build_effective_env(
            ceiling,
            &spec.env_allowlist,
            &pool_sandbox.extra_env,
            default_env,
            pool_sandbox.env_ceiling_allowlist.as_deref(),
        );
        let allowlist: Vec<String> = env.keys().cloned().collect();
        let deps: Vec<(String, ActionKey)> = spec
            .deps
            .iter()
            .filter_map(|dep_name| keys.get(dep_name).map(|&key| (dep_name.clone(), key)))
            .collect();
        let importer_dep_digest = lockfile_digests.get(&spec.name).copied().flatten();
        let mut env_layer_keys = Vec::with_capacity(spec.env_layers.len());
        if !spec.env_layers.is_empty() {
            let layer_cache = pool.env_layer_cache().ok_or_else(|| {
                WorkerError::SandboxSetup(format!(
                    "target `{}` references {} env_layer(s) but WarmWorkerPool has no EnvLayerCache configured",
                    spec.name,
                    spec.env_layers.len()
                ))
            })?;
            for layer_name in &spec.env_layers {
                let layer_blob = if let Some(&cached) = computed_layer_keys.get(layer_name) {
                    cached
                } else {
                    let layer_spec = graph.env_layer(layer_name).ok_or_else(|| {
                        BisectError::InvalidRequest(format!(
                            "target `{}` references unknown env_layer `{layer_name}`",
                            spec.name
                        ))
                    })?;
                    let key = layer_cache
                        .compute_key_for_tree(layer_spec, tree_id, pool_sandbox)
                        .await
                        .map_err(ForgeError::from)?;
                    let blob = key.as_blob_id();
                    computed_layer_keys.insert(layer_name.clone(), blob);
                    blob
                };
                env_layer_keys.push((layer_name.clone(), layer_blob));
            }
        }

        let key = ActionKeyInput::new(
            &spec.name,
            hash_to_blob_id(digest),
            &spec.toolchain_hash,
            spec.command.iter().map(String::as_str),
        )
        .with_deps(deps)
        .with_outputs(spec.outputs.iter().map(String::as_str))
        .with_env_allowlist(allowlist)
        .with_env(env)
        .with_importer_dep_digest(importer_dep_digest)
        .with_env_layer_keys(env_layer_keys)
        .compute_key()?;

        keys.insert(spec.name.clone(), key);
    }

    Ok(keys)
}

fn build_effective_env(
    ceiling_allowlist: &[String],
    target_allowlist: &[String],
    pool_extra: &BTreeMap<String, String>,
    default_env: &BTreeMap<String, String>,
    explicit_ceiling: Option<&[String]>,
) -> BTreeMap<String, String> {
    let ceiling_set: BTreeSet<&str> = ceiling_allowlist.iter().map(String::as_str).collect();
    let mut env = BTreeMap::new();
    for key in target_allowlist {
        if ceiling_set.contains(key.as_str())
            && let Some(val) = std::env::var_os(key)
        {
            let lossy = val.to_string_lossy().into_owned();
            env.insert(key.clone(), lossy);
        }
    }
    for (k, v) in pool_extra {
        env.insert(k.clone(), v.clone());
    }
    match explicit_ceiling {
        Some(ceiling) => {
            let allowed: BTreeSet<&str> = ceiling.iter().map(String::as_str).collect();
            for (k, v) in default_env {
                if allowed.contains(k.as_str()) {
                    env.insert(k.clone(), v.clone());
                }
            }
        }
        None => {
            for (k, v) in default_env {
                env.insert(k.clone(), v.clone());
            }
        }
    }
    env
}

pub(crate) async fn evaluate_commit_targets(
    cfg: &TargetRunConfig<'_>,
    lookup: &mut CasObjectLookup,
    tree_id: TreeId,
    targets: &[TargetSpec],
    max_retries: usize,
    stop_on_first_failure: bool,
) -> Result<BatchTargetEvalOutcome, BisectError> {
    if targets.is_empty() {
        return Ok(BatchTargetEvalOutcome {
            failed_targets: Vec::new(),
            cache_hits: 0,
            worker_runs: 0,
            retries_used: 0,
        });
    }

    lookup.preload_trees(cfg.cas, tree_id).await?;
    lookup
        .preload_lockfiles(cfg.cas, cfg.graph, tree_id)
        .await?;
    let action_keys = compute_tree_action_keys(
        cfg.graph,
        tree_id,
        lookup,
        cfg.worker_pool,
        cfg.default_env,
        cfg.config_path,
    )
    .await?;

    let mut failed_targets = Vec::new();
    let mut failed_set = BTreeSet::new();
    let mut cache_hits = 0usize;
    let mut worker_runs = 0usize;
    let mut retries_used = 0usize;

    for spec in targets {
        if spec
            .deps
            .iter()
            .any(|dep| failed_set.contains(dep.as_str()))
        {
            continue;
        }
        let action_key = *action_keys.get(&spec.name).ok_or_else(|| {
            BisectError::InvalidRequest(format!("missing action key for target `{}`", spec.name))
        })?;
        let outcome = evaluate_single_target(cfg, spec, tree_id, action_key, max_retries).await?;

        cache_hits += usize::from(outcome.cache_hit);
        worker_runs += outcome.worker_runs;
        retries_used += outcome.retries_used;

        if !outcome.passed {
            failed_set.insert(spec.name.clone());
            failed_targets.push(spec.name.clone());
            if stop_on_first_failure {
                break;
            }
        }
    }

    Ok(BatchTargetEvalOutcome {
        failed_targets,
        cache_hits,
        worker_runs,
        retries_used,
    })
}

async fn evaluate_single_target(
    cfg: &TargetRunConfig<'_>,
    spec: &TargetSpec,
    tree_id: TreeId,
    action_key: ActionKey,
    max_retries: usize,
) -> Result<SingleTargetOutcome, BisectError> {
    if let Some(cached) = cfg
        .action_cache
        .get_for_tier(&action_key, cfg.trust_tier)
        .await?
        && cached.exit_code == 0
    {
        return Ok(SingleTargetOutcome {
            passed: true,
            cache_hit: true,
            worker_runs: 0,
            retries_used: 0,
        });
    }

    let mut worker_runs = 1usize;
    let first_res = run_worker_job(cfg, spec, tree_id, action_key).await?;
    if first_res.succeeded() {
        return Ok(SingleTargetOutcome {
            passed: true,
            cache_hit: false,
            worker_runs,
            retries_used: 0,
        });
    }

    let mut retries_used = 0usize;
    for _ in 0..max_retries {
        retries_used += 1;
        worker_runs += 1;
        let retry_res = run_worker_job(cfg, spec, tree_id, action_key).await?;
        if retry_res.succeeded() {
            return Ok(SingleTargetOutcome {
                passed: true,
                cache_hit: false,
                worker_runs,
                retries_used,
            });
        }
    }

    // Do NOT cache non-zero exit codes or runs where `!res.workspace_cleaned`:
    // `WarmWorkerPool` stages declared outputs before workspace destruction and publishes to the
    // cache index strictly on `exit_code == Some(0)` and `workspace_cleaned == true`.
    Ok(SingleTargetOutcome {
        passed: false,
        cache_hit: false,
        worker_runs,
        retries_used,
    })
}

async fn run_worker_job(
    cfg: &TargetRunConfig<'_>,
    spec: &TargetSpec,
    tree_id: TreeId,
    action_key: ActionKey,
) -> Result<WorkerJobResult, BisectError> {
    let seq = NEXT_BISECT_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_id = format!("forge-{}-{seq}", sanitize_job_slug(&spec.name));
    let timeout = spec
        .timeout_secs
        .map_or(cfg.default_timeout, Duration::from_secs);

    let capture = WorkerOutputCapture {
        cache: cfg.action_cache.clone(),
        action_key,
        trust_tier: cfg.trust_tier,
        declared_outputs: spec.outputs.clone(),
    };

    let env_layers = resolve_target_env_layers(cfg.graph, spec)?;
    let job = WorkerJob::new(
        job_id,
        spec.name.clone(),
        cfg.repo_id.clone(),
        tree_id,
        spec.command.clone(),
    )
    .with_env_allowlist(spec.env_allowlist.clone())
    .with_extra_env(cfg.default_env.clone())
    .with_env_layers(env_layers)
    .with_trust_tier(cfg.trust_tier)
    .with_timeout(timeout)
    .with_output_capture(capture);

    let res = cfg.worker_pool.execute_job(job).await?;
    if res.cancelled {
        return Err(WorkerError::Cancelled(format!(
            "target `{}` job `{}` was cancelled",
            spec.name, res.job_id
        ))
        .into());
    }
    Ok(res)
}

fn sanitize_job_slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(32));
    for ch in name.chars() {
        if out.len() >= 32 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['-', '_']);
    if trimmed.is_empty() {
        "target".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvalin_core::build_merkle_tree;

    #[test]
    fn revert_plan_extracts_subsequent_preserved_commits() -> Result<(), Box<dyn std::error::Error>>
    {
        let base_id = TreeId::hash_canonical(b"base");
        let mut commits = Vec::new();
        let mut prev = base_id;
        for i in 0..5u64 {
            let next = TreeId::hash_canonical(format!("tree-{i}").as_bytes());
            let cs = ChangesetId::hash_canonical(format!("cs-{i}").as_bytes());
            commits.push(BatchCommit::new(
                cs,
                prev,
                next,
                vec![CanonicalPath::parse(&format!("pkg/file_{i}.rs"))?],
                format!("commit {i}"),
            ));
            prev = next;
        }

        let head = prev;
        let plan = RevertPlan::from_batch(&commits, 2, head)?;
        assert_eq!(plan.culprit_index, 2);
        assert_eq!(plan.culprit_changeset, commits[2].changeset_id);
        assert_eq!(plan.base_tree, commits[2].tree_id);
        assert_eq!(plan.ours_batch_head_tree, head);
        assert_eq!(plan.theirs_parent_tree, commits[2].parent_tree);
        assert_eq!(
            plan.preserved_commits,
            vec![commits[3].changeset_id, commits[4].changeset_id]
        );

        assert!(matches!(
            RevertPlan::from_batch(&commits, 5, head),
            Err(BisectError::InvalidRequest(_))
        ));
        Ok(())
    }

    #[test]
    fn cas_object_lookup_serves_inserted_trees_and_blobs() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut lookup = CasObjectLookup::new();
        let data = b"hello lookup";
        let blob_id = BlobId::hash_bytes(data);
        let snap = build_merkle_tree([dvalin_core::LeafEntry::new(
            CanonicalPath::parse("src/lib.rs")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: blob_id,
                size: u64::try_from(data.len())?,
            },
        )?])?;

        for (id, tree) in &snap.trees {
            lookup.insert_tree(*id, tree.clone());
        }
        lookup.insert_blob(blob_id, data.to_vec());

        assert!(lookup.contains_tree(&snap.root));
        assert!(lookup.contains_blob(&blob_id));
        assert_eq!(lookup.get_blob(&blob_id), Some(data.as_slice()));
        assert!(lookup.get_tree(&snap.root).is_some());
        assert_eq!(lookup.tree_count(), snap.trees.len());
        assert_eq!(lookup.blob_count(), 1);
        Ok(())
    }
}
