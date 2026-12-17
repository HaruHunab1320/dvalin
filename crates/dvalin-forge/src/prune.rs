//! Merkle-pruned target invalidation (`AffectedPruner`) and deterministic input digests.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use dvalin_core::{
    ACTION_DOMAIN_PREFIX, BlobId, BlobLookup, CanonicalPath, DvalinError, EntryKind, LeafEntry,
    LeafKind, MerkleTreeSnapshot, PathDelta, Tree, TreeEntry, TreeId, TreeLookup,
    build_merkle_tree,
};
use serde::{Deserialize, Serialize};

use crate::error::{ForgeError, Result};
use crate::graph::{
    DEFAULT_CONFIG_PATH, LockfileSpec, TargetGraph, TargetSpec, TargetTier, normalize_repo_path,
};
use crate::lockfile::{LOCKFILE_IMPORTER_DOMAIN, LockfileDigestMap, LockfileRegistry};

const TARGET_INPUT_SUBDOMAIN: &[u8] = b"target-input:v1\0";

/// Deterministic affected-target execution plan produced by [`AffectedPruner`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunePlan {
    /// Target names whose `sources` globs directly matched one or more changed paths,
    /// ordered deterministically in topological order.
    pub direct_targets: Vec<String>,
    /// Full transitive closure of affected targets (direct matches plus reverse dependents),
    /// ordered deterministically dependencies-first (`topo_order`).
    pub affected_targets: Vec<TargetSpec>,
    /// Sorted, deduplicated canonical repository paths that triggered this prune.
    pub changed_paths: Vec<CanonicalPath>,
    /// `true` when the Forge manifest (`dvalin.toml`) itself changed, invalidating all targets.
    pub config_changed: bool,
    /// Wall-clock duration of the prune calculation in microseconds.
    pub elapsed_micros: u64,
    /// Number of identical directory Merkle subtrees short-circuited in `O(1)` without descent.
    pub subtrees_skipped: usize,
}

impl PrunePlan {
    /// Returns all affected targets matching `tier` in deterministic topological order.
    #[must_use]
    pub fn targets_for_tier(&self, tier: TargetTier) -> Vec<&TargetSpec> {
        self.affected_targets
            .iter()
            .filter(|spec| spec.tier == tier)
            .collect()
    }

    /// Returns affected target names in deterministic topological order.
    #[must_use]
    pub fn affected_names(&self) -> Vec<&str> {
        self.affected_targets
            .iter()
            .map(|spec| spec.name.as_str())
            .collect()
    }

    /// Returns the number of directly matched targets.
    #[must_use]
    pub const fn direct_target_count(&self) -> usize {
        self.direct_targets.len()
    }

    /// Returns the total number of affected targets in the transitive closure.
    #[must_use]
    pub const fn affected_target_count(&self) -> usize {
        self.affected_targets.len()
    }

    /// Returns `true` if `name` is included in `affected_targets`.
    #[must_use]
    pub fn contains_target(&self, name: &str) -> bool {
        self.affected_targets.iter().any(|spec| spec.name == name)
    }

    /// Returns `true` if zero targets are affected.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.affected_targets.is_empty()
    }
}

/// Merkle-aware target pruner computing minimal transitive CI rebuild sets over a [`TargetGraph`].
///
/// # Examples
///
/// ```
/// use dvalin_core::CanonicalPath;
/// use dvalin_forge::graph::TargetGraph;
/// use dvalin_forge::prune::AffectedPruner;
///
/// let toml = r#"
/// [targets.core]
/// sources = ["crates/core/**/*.rs"]
/// command = ["cargo", "test", "-p", "core"]
///
/// [targets.app]
/// deps = ["core"]
/// sources = ["crates/app/**/*.rs"]
/// command = ["cargo", "test", "-p", "app"]
///
/// [targets.docs]
/// sources = ["docs/**/*.md"]
/// command = ["echo", "docs"]
/// "#;
///
/// let graph = TargetGraph::from_toml_str(toml)?;
/// let pruner = AffectedPruner::new(&graph);
/// let plan = pruner.prune_paths(&[CanonicalPath::parse("crates/core/src/lib.rs")?]);
/// assert_eq!(plan.affected_names(), vec!["core", "app"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct AffectedPruner<'a> {
    graph: &'a TargetGraph,
    config_path: Option<CanonicalPath>,
}

impl<'a> AffectedPruner<'a> {
    /// Constructs an [`AffectedPruner`] backed by `graph`'s precompiled source glob index.
    ///
    /// Defaults `config_path` to `[forge].config_path` if configured, or `dvalin.toml`.
    #[must_use]
    pub fn new(graph: &'a TargetGraph) -> Self {
        let config_path = graph
            .config_path()
            .cloned()
            .or_else(|| CanonicalPath::parse(DEFAULT_CONFIG_PATH).ok());
        Self { graph, config_path }
    }

    /// Overrides (or disables via `None`) the Forge manifest path that triggers full-graph
    /// invalidation when modified.
    #[must_use]
    pub fn with_config_path(mut self, path: Option<CanonicalPath>) -> Self {
        self.config_path = path;
        self
    }

    /// Returns the underlying [`TargetGraph`].
    #[must_use]
    pub const fn graph(&self) -> &'a TargetGraph {
        self.graph
    }

    /// Returns the manifest path monitored for full-graph invalidation, if enabled.
    #[must_use]
    pub const fn config_path(&self) -> Option<&CanonicalPath> {
        self.config_path.as_ref()
    }

    /// Computes the minimal [`PrunePlan`] from an explicit slice of changed [`CanonicalPath`]s.
    #[must_use]
    pub fn prune_paths(&self, changed_paths: &[CanonicalPath]) -> PrunePlan {
        let start = Instant::now();
        let mut sorted_paths = changed_paths.to_vec();
        sorted_paths.sort();
        sorted_paths.dedup();
        self.plan_from_sorted_paths(sorted_paths, 0, start)
    }

    /// Computes the minimal [`PrunePlan`] from `dvalin-core` [`PathDelta`] records.
    #[must_use]
    pub fn prune_deltas(&self, deltas: &[PathDelta]) -> PrunePlan {
        let start = Instant::now();
        let mut paths: Vec<CanonicalPath> = deltas.iter().map(|delta| delta.path.clone()).collect();
        paths.sort();
        paths.dedup();
        self.plan_from_sorted_paths(paths, 0, start)
    }

    /// Normalizes raw repository-relative path strings and computes the [`PrunePlan`].
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::InvalidPath`] if any path violates [`CanonicalPath`] constraints.
    pub fn prune_raw_paths<S: AsRef<str>>(&self, paths: &[S]) -> Result<PrunePlan> {
        let start = Instant::now();
        let mut canonical = Vec::with_capacity(paths.len());
        for raw in paths {
            canonical.push(normalize_repo_path(raw.as_ref())?);
        }
        canonical.sort();
        canonical.dedup();
        Ok(self.plan_from_sorted_paths(canonical, 0, start))
    }

    /// Computes the minimal [`PrunePlan`] by diffing two Merkle tree roots using `dvalin-core`'s
    /// [`TreeLookup`] Merkle DAG, pruning identical subtrees in `O(1)` without descending into
    /// them.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::Core`] if any differing [`TreeId`] is absent from `base_store` or
    /// `head_store`, or if tree nodes are malformed.
    pub fn prune_trees(
        &self,
        base_root: Option<&TreeId>,
        head_root: &TreeId,
        base_store: &dyn TreeLookup,
        head_store: &dyn TreeLookup,
    ) -> Result<PrunePlan> {
        let start = Instant::now();
        if base_root == Some(head_root) {
            return Ok(PrunePlan {
                direct_targets: Vec::new(),
                affected_targets: Vec::new(),
                changed_paths: Vec::new(),
                config_changed: false,
                elapsed_micros: elapsed_micros_since(start),
                subtrees_skipped: 1,
            });
        }

        let mut walker = MerklePruneWalker::new(base_store, head_store);
        walker.walk(base_root.copied(), Some(*head_root), None)?;
        walker.changed_paths.sort();
        walker.changed_paths.dedup();

        Ok(self.plan_from_sorted_paths(walker.changed_paths, walker.subtrees_skipped, start))
    }

    /// Convenience wrapper over [`AffectedPruner::prune_trees`] when both `base_tree` and
    /// `head_tree` reside in the same [`TreeLookup`] store.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError`] from [`AffectedPruner::prune_trees`].
    pub fn prune_tree(
        &self,
        base_tree: Option<TreeId>,
        head_tree: TreeId,
        store: &dyn TreeLookup,
    ) -> Result<PrunePlan> {
        self.prune_trees(base_tree.as_ref(), &head_tree, store, store)
    }

    /// Computes the minimal [`PrunePlan`] between an optional `base` [`MerkleTreeSnapshot`] and
    /// `head` [`MerkleTreeSnapshot`], short-circuiting unchanged subtrees in `O(1)`.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError`] if either snapshot contains missing or malformed tree nodes.
    pub fn prune_snapshots(
        &self,
        base: Option<&MerkleTreeSnapshot>,
        head: &MerkleTreeSnapshot,
    ) -> Result<PrunePlan> {
        let base_store: &dyn TreeLookup = base.unwrap_or(head);
        self.prune_trees(base.map(|snap| &snap.root), &head.root, base_store, head)
    }

    /// Computes a lockfile-aware [`PrunePlan`] by diffing two Merkle tree roots with access to
    /// base and head file blobs via [`BlobLookup`].
    ///
    /// When a declared `[forge.lockfiles]` file changes, per-importer dependency digests are
    /// compared via [`LockfileRegistry`]; only bound targets whose importer digest changed (or where
    /// analysis failed closed) are marked directly affected before propagating dependents.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::Core`] if any differing [`TreeId`] is absent from `base_trees` or
    /// `head_trees`, or if tree nodes are malformed.
    pub fn prune_trees_with_blobs(
        &self,
        base_root: Option<&TreeId>,
        head_root: &TreeId,
        base_trees: &dyn TreeLookup,
        head_trees: &dyn TreeLookup,
        base_blobs: &dyn BlobLookup,
        head_blobs: &dyn BlobLookup,
    ) -> Result<PrunePlan> {
        let start = Instant::now();
        if base_root == Some(head_root) {
            return Ok(PrunePlan {
                direct_targets: Vec::new(),
                affected_targets: Vec::new(),
                changed_paths: Vec::new(),
                config_changed: false,
                elapsed_micros: elapsed_micros_since(start),
                subtrees_skipped: 1,
            });
        }

        let mut walker = MerklePruneWalker::new(base_trees, head_trees);
        walker.walk(base_root.copied(), Some(*head_root), None)?;
        walker.changed_paths.sort();
        walker.changed_paths.dedup();

        let config_changed = self
            .config_path
            .as_ref()
            .is_some_and(|cfg| walker.changed_paths.binary_search(cfg).is_ok());
        if config_changed {
            return Ok(self.prune_all(walker.changed_paths, walker.subtrees_skipped));
        }

        let n = self.graph.len();
        let mut direct_flags = vec![false; n];
        let mut glob_matches = Vec::new();
        let registry = LockfileRegistry::new();

        for path in &walker.changed_paths {
            self.graph
                .match_path_into(path, &mut glob_matches, &mut direct_flags);
            if let Some(lockfile) = self.graph.lockfile_by_path(path) {
                self.apply_lockfile_change_flags(
                    lockfile,
                    base_root,
                    head_root,
                    base_trees,
                    head_trees,
                    base_blobs,
                    head_blobs,
                    &registry,
                    &mut direct_flags,
                )?;
            }
        }

        let mut affected_flags = direct_flags.clone();
        self.graph.propagate_dependents(&mut affected_flags);

        Ok(build_prune_plan(
            self.graph,
            walker.changed_paths,
            &direct_flags,
            &affected_flags,
            false,
            walker.subtrees_skipped,
            start,
        ))
    }

    /// Computes a lockfile-aware [`PrunePlan`] between an optional `base` [`MerkleTreeSnapshot`]
    /// and `head` [`MerkleTreeSnapshot`] with access to base and head file blobs.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError`] if either snapshot contains missing or malformed tree nodes.
    pub fn prune_snapshots_with_blobs(
        &self,
        base: Option<&MerkleTreeSnapshot>,
        head: &MerkleTreeSnapshot,
        base_blobs: &dyn BlobLookup,
        head_blobs: &dyn BlobLookup,
    ) -> Result<PrunePlan> {
        let base_store: &dyn TreeLookup = base.unwrap_or(head);
        self.prune_trees_with_blobs(
            base.map(|snap| &snap.root),
            &head.root,
            base_store,
            head,
            base_blobs,
            head_blobs,
        )
    }

    /// Marks every target in the graph affected in deterministic topological order.
    #[must_use]
    pub fn prune_all(
        &self,
        changed_paths: Vec<CanonicalPath>,
        subtrees_skipped: usize,
    ) -> PrunePlan {
        let start = Instant::now();
        let mut sorted_paths = changed_paths;
        sorted_paths.sort();
        sorted_paths.dedup();

        let n = self.graph.len();
        let mut direct_flags = vec![false; n];
        let mut glob_matches = Vec::new();
        for path in &sorted_paths {
            self.graph
                .match_path_into(path, &mut glob_matches, &mut direct_flags);
            if let Some(lockfile) = self.graph.lockfile_by_path(path) {
                for &target_idx in self.graph.targets_for_lockfile(&lockfile.alias) {
                    direct_flags[target_idx] = true;
                }
            }
        }

        let affected_flags = vec![true; n];
        build_prune_plan(
            self.graph,
            sorted_paths,
            &direct_flags,
            &affected_flags,
            true,
            subtrees_skipped,
            start,
        )
    }

    /// Filters `leaves` to those matching `target_name`'s `sources` globs, sorted canonically by
    /// [`CanonicalPath`].
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target_name` is absent, or [`ForgeError::InvalidGraph`]
    /// if `leaves` contains conflicting entries at the same path.
    pub fn target_matched_leaves<'b>(
        &self,
        target_name: &str,
        leaves: impl IntoIterator<Item = &'b LeafEntry>,
    ) -> Result<Vec<LeafEntry>> {
        let target_idx = self
            .graph
            .target_index(target_name)
            .ok_or_else(|| ForgeError::UnknownTarget(target_name.to_owned()))?;

        let mut matched: BTreeMap<CanonicalPath, LeafEntry> = BTreeMap::new();
        let mut glob_matches = Vec::new();
        let mut matched_targets = Vec::new();

        for leaf in leaves {
            self.graph
                .match_path_collect(&leaf.path, &mut glob_matches, &mut matched_targets);
            if matched_targets.binary_search(&target_idx).is_ok()
                && let Some(prev) = matched.insert(leaf.path.clone(), leaf.clone())
                && prev != *leaf
            {
                return Err(ForgeError::MerklePrune(format!(
                    "conflicting leaf entries at `{}`",
                    leaf.path
                )));
            }
        }

        Ok(matched.into_values().collect())
    }

    /// Computes the canonical [`TreeId`] of the Merkle subtree formed exclusively by leaf entries
    /// matching `target_name`'s `sources` globs.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target_name` is absent or [`ForgeError::Core`] if
    /// matched leaves violate Merkle tree invariants.
    pub fn target_subtree_id<'b>(
        &self,
        target_name: &str,
        leaves: impl IntoIterator<Item = &'b LeafEntry>,
    ) -> Result<TreeId> {
        let matched = self.target_matched_leaves(target_name, leaves)?;
        Ok(build_merkle_tree(matched)?.root)
    }

    /// Computes the deterministic transitive input Merkle digest (`blake3::Hash`) for `target_name`
    /// over `snapshot`, incorporating matched leaf structures, target execution settings, and
    /// upstream dependency input digests.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target_name` is absent or [`ForgeError::Core`] if
    /// `snapshot` has missing or invalid tree nodes.
    pub fn target_input_digest(
        &self,
        target_name: &str,
        snapshot: &MerkleTreeSnapshot,
    ) -> Result<blake3::Hash> {
        self.target_input_digest_from_tree(target_name, &snapshot.root, snapshot)
    }

    /// Computes the deterministic transitive input Merkle digest (`blake3::Hash`) for `target_name`
    /// from an arbitrary `root` [`TreeId`] and [`TreeLookup`].
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target_name` is absent or [`ForgeError::Core`] if
    /// any tree node is missing or malformed.
    pub fn target_input_digest_from_tree(
        &self,
        target_name: &str,
        root: &TreeId,
        store: &dyn TreeLookup,
    ) -> Result<blake3::Hash> {
        let root_idx = self
            .graph
            .target_index(target_name)
            .ok_or_else(|| ForgeError::UnknownTarget(target_name.to_owned()))?;

        let mut needed = vec![false; self.graph.len()];
        mark_transitive_deps(self.graph, root_idx, &mut needed);

        let leaves = collect_leaves_from_tree(*root, store)?;
        let digests = self.compute_selected_digests(&leaves, &needed)?;
        digests
            .get(target_name)
            .copied()
            .ok_or_else(|| ForgeError::UnknownTarget(target_name.to_owned()))
    }

    /// Computes deterministic transitive input Merkle digests for every target in the graph over
    /// `snapshot` in a single pass.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError::Core`] if `snapshot` flattening or subtree construction fails.
    pub fn all_target_input_digests(
        &self,
        snapshot: &MerkleTreeSnapshot,
    ) -> Result<BTreeMap<String, blake3::Hash>> {
        self.all_target_input_digests_from_tree(&snapshot.root, snapshot)
    }

    /// Computes deterministic transitive input Merkle digests for every target in the graph from
    /// `root` and `store` in a single pass.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError`] if tree traversal or subtree construction fails.
    pub fn all_target_input_digests_from_tree(
        &self,
        root: &TreeId,
        store: &dyn TreeLookup,
    ) -> Result<BTreeMap<String, blake3::Hash>> {
        let leaves = collect_leaves_from_tree(*root, store)?;
        let needed = vec![true; self.graph.len()];
        self.compute_selected_digests(&leaves, &needed)
    }

    /// Resolves per-target lockfile importer digests from `root` using `trees` and `blobs`.
    ///
    /// Targets without a `[targets.<name>.lockfile]` binding map to `None`. When a declared
    /// lockfile is present in `root` as a blob but cannot be parsed, is absent from `blobs`, or
    /// omits the bound importer, this method fails closed by returning the lockfile's whole-file
    /// [`BlobId`] so bound targets never receive false cache hits while unrelated targets remain
    /// unaffected.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError::Core`] if traversing `trees` encounters missing or malformed tree
    /// nodes.
    pub fn resolve_lockfile_digests_from_tree(
        &self,
        root: &TreeId,
        trees: &dyn TreeLookup,
        blobs: &dyn BlobLookup,
    ) -> Result<BTreeMap<String, Option<BlobId>>> {
        enum ResolvedLockfileState {
            Missing,
            WholeFileFallback(BlobId),
            Parsed {
                blob_id: BlobId,
                map: LockfileDigestMap,
            },
        }

        let mut out = BTreeMap::new();
        if self.graph.lockfiles().is_empty() {
            for spec in self.graph.targets() {
                out.insert(spec.name.clone(), None);
            }
            return Ok(out);
        }

        let registry = LockfileRegistry::new();
        let mut resolved_by_alias = BTreeMap::new();
        for (alias, spec) in self.graph.lockfiles() {
            let state = match lookup_blob_in_tree(trees, root, &spec.path)? {
                None => ResolvedLockfileState::Missing,
                Some(blob_id) => match blobs.get_blob(&blob_id) {
                    None => ResolvedLockfileState::WholeFileFallback(blob_id),
                    Some(bytes) => {
                        match registry.analyze(spec.kind, bytes, spec.max_bytes, spec.path.as_str())
                        {
                            Ok(map) => ResolvedLockfileState::Parsed { blob_id, map },
                            Err(_) => ResolvedLockfileState::WholeFileFallback(blob_id),
                        }
                    }
                },
            };
            resolved_by_alias.insert(alias.as_str(), (spec.kind, state));
        }

        for spec in self.graph.targets() {
            let digest = match &spec.lockfile {
                None => None,
                Some(binding) => match resolved_by_alias.get(binding.name.as_str()) {
                    Some((_, ResolvedLockfileState::Missing)) | None => None,
                    Some((_, ResolvedLockfileState::WholeFileFallback(blob_id))) => Some(*blob_id),
                    Some((kind, ResolvedLockfileState::Parsed { blob_id, map })) => {
                        Some(map.digest_for(*kind, &binding.importer).unwrap_or(*blob_id))
                    }
                },
            };
            out.insert(spec.name.clone(), digest);
        }

        Ok(out)
    }

    /// Computes deterministic transitive input Merkle digests for every target in the graph from
    /// `root`, mixing resolved per-importer lockfile digests from `blobs`.
    ///
    /// # Errors
    ///
    /// Propagates [`ForgeError`] if tree traversal or subtree construction fails.
    pub fn all_target_input_digests_with_blobs(
        &self,
        root: &TreeId,
        trees: &dyn TreeLookup,
        blobs: &dyn BlobLookup,
    ) -> Result<BTreeMap<String, blake3::Hash>> {
        let leaves = collect_leaves_from_tree(*root, trees)?;
        let lockfile_digests = self.resolve_lockfile_digests_from_tree(root, trees, blobs)?;
        let needed = vec![true; self.graph.len()];
        self.compute_selected_digests_with_lockfiles(&leaves, &needed, &lockfile_digests)
    }

    /// Computes the deterministic transitive input Merkle digest (`blake3::Hash`) for `target_name`
    /// from `root` and `trees`, mixing resolved per-importer lockfile digests from `blobs`.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target_name` is absent or [`ForgeError::Core`] if
    /// any tree node is missing or malformed.
    pub fn target_input_digest_with_blobs(
        &self,
        target_name: &str,
        root: &TreeId,
        trees: &dyn TreeLookup,
        blobs: &dyn BlobLookup,
    ) -> Result<blake3::Hash> {
        let root_idx = self
            .graph
            .target_index(target_name)
            .ok_or_else(|| ForgeError::UnknownTarget(target_name.to_owned()))?;

        let mut needed = vec![false; self.graph.len()];
        mark_transitive_deps(self.graph, root_idx, &mut needed);

        let leaves = collect_leaves_from_tree(*root, trees)?;
        let lockfile_digests = self.resolve_lockfile_digests_from_tree(root, trees, blobs)?;
        let digests =
            self.compute_selected_digests_with_lockfiles(&leaves, &needed, &lockfile_digests)?;
        digests
            .get(target_name)
            .copied()
            .ok_or_else(|| ForgeError::UnknownTarget(target_name.to_owned()))
    }

    /// Computes deterministic input digests for the targets flagged in `needed` using `leaves` and
    /// pre-resolved `lockfile_digests`.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::MerklePrune`] if `needed.len() != self.graph().len()` or leaf entries
    /// conflict, or [`ForgeError::Core`] if subtree construction fails.
    pub fn compute_selected_digests_with_lockfiles(
        &self,
        leaves: &BTreeMap<CanonicalPath, LeafEntry>,
        needed: &[bool],
        lockfile_digests: &BTreeMap<String, Option<BlobId>>,
    ) -> Result<BTreeMap<String, blake3::Hash>> {
        let n = self.graph.len();
        if needed.len() != n {
            return Err(ForgeError::MerklePrune(format!(
                "target mask length mismatch: expected {n}, got {}",
                needed.len()
            )));
        }

        let mut buckets: Vec<Vec<&LeafEntry>> = vec![Vec::new(); n];
        let mut glob_matches = Vec::new();
        let mut matched_targets = Vec::new();

        for leaf in leaves.values() {
            self.graph
                .match_path_collect(&leaf.path, &mut glob_matches, &mut matched_targets);
            for &target_idx in &matched_targets {
                if needed[target_idx] {
                    buckets[target_idx].push(leaf);
                }
            }
        }

        let targets = self.graph.targets();
        let mut out = BTreeMap::new();
        for &target_idx in self.graph.topo_indices() {
            if !needed[target_idx] {
                continue;
            }
            let spec = &targets[target_idx];
            let importer_digest = lockfile_digests.get(&spec.name).copied().flatten();
            let digest =
                compute_target_digest_refs(spec, &buckets[target_idx], &out, importer_digest)?;
            out.insert(spec.name.clone(), digest);
        }
        Ok(out)
    }

    fn compute_selected_digests(
        &self,
        leaves: &BTreeMap<CanonicalPath, LeafEntry>,
        needed: &[bool],
    ) -> Result<BTreeMap<String, blake3::Hash>> {
        self.compute_selected_digests_with_lockfiles(leaves, needed, &BTreeMap::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_lockfile_change_flags(
        &self,
        lockfile: &LockfileSpec,
        base_root: Option<&TreeId>,
        head_root: &TreeId,
        base_trees: &dyn TreeLookup,
        head_trees: &dyn TreeLookup,
        base_blobs: &dyn BlobLookup,
        head_blobs: &dyn BlobLookup,
        registry: &LockfileRegistry,
        direct_flags: &mut [bool],
    ) -> Result<()> {
        let bound_targets = self.graph.targets_for_lockfile(&lockfile.alias);
        if bound_targets.is_empty() {
            return Ok(());
        }

        let mark_all_bound = |flags: &mut [bool]| {
            for &target_idx in bound_targets {
                flags[target_idx] = true;
            }
        };

        let Some(head_map) =
            analyze_lockfile_at_tree(head_root, lockfile, head_trees, head_blobs, registry)?
                .and_then(std::result::Result::ok)
        else {
            mark_all_bound(direct_flags);
            return Ok(());
        };

        let Some(b_root) = base_root else {
            mark_all_bound(direct_flags);
            return Ok(());
        };

        let Some(base_map) =
            analyze_lockfile_at_tree(b_root, lockfile, base_trees, base_blobs, registry)?
                .and_then(std::result::Result::ok)
        else {
            mark_all_bound(direct_flags);
            return Ok(());
        };

        let targets = self.graph.targets();
        for &target_idx in bound_targets {
            let Some(binding) = targets[target_idx].lockfile.as_ref() else {
                direct_flags[target_idx] = true;
                continue;
            };
            let unchanged = matches!(
                (
                    base_map.digest_for(lockfile.kind, &binding.importer),
                    head_map.digest_for(lockfile.kind, &binding.importer),
                ),
                (Ok(base_digest), Ok(head_digest)) if base_digest == head_digest
            );
            if !unchanged {
                direct_flags[target_idx] = true;
            }
        }
        Ok(())
    }

    fn plan_from_sorted_paths(
        &self,
        changed_paths: Vec<CanonicalPath>,
        subtrees_skipped: usize,
        start: Instant,
    ) -> PrunePlan {
        let n = self.graph.len();
        let config_changed = self
            .config_path
            .as_ref()
            .is_some_and(|cfg| changed_paths.binary_search(cfg).is_ok());

        let mut direct_flags = vec![false; n];
        let mut glob_matches = Vec::new();
        for path in &changed_paths {
            self.graph
                .match_path_into(path, &mut glob_matches, &mut direct_flags);
            if let Some(lockfile) = self.graph.lockfile_by_path(path) {
                for &target_idx in self.graph.targets_for_lockfile(&lockfile.alias) {
                    direct_flags[target_idx] = true;
                }
            }
        }

        let affected_flags = if config_changed {
            vec![true; n]
        } else {
            let mut flags = direct_flags.clone();
            self.graph.propagate_dependents(&mut flags);
            flags
        };

        build_prune_plan(
            self.graph,
            changed_paths,
            &direct_flags,
            &affected_flags,
            config_changed,
            subtrees_skipped,
            start,
        )
    }
}

/// Computes a deterministic domain-separated BLAKE3 input digest for `target` over its matched
/// [`LeafEntry`] items, canonical subtree structure, execution specification, and `dep_digests`.
///
/// # Errors
///
/// Returns [`ForgeError::MerklePrune`] if `matched_leaves` contains conflicting entries at the same
/// path or [`ForgeError::Core`] if the matched leaf subtree violates canonical tree invariants.
pub fn compute_target_digest(
    target: &TargetSpec,
    matched_leaves: &[LeafEntry],
    dep_digests: &BTreeMap<String, blake3::Hash>,
) -> Result<blake3::Hash> {
    let refs: Vec<&LeafEntry> = matched_leaves.iter().collect();
    compute_target_digest_refs(target, &refs, dep_digests, None)
}

/// Computes a deterministic domain-separated BLAKE3 input digest for `target` including an
/// optional resolved per-importer lockfile dependency digest.
///
/// When `importer_dep_digest` is `None`, the digest matches [`compute_target_digest`] byte-for-byte.
///
/// # Errors
///
/// Returns [`ForgeError::MerklePrune`] if `matched_leaves` contains conflicting entries at the same
/// path or [`ForgeError::Core`] if the matched leaf subtree violates canonical tree invariants.
pub fn compute_target_digest_with_lockfile(
    target: &TargetSpec,
    matched_leaves: &[LeafEntry],
    dep_digests: &BTreeMap<String, blake3::Hash>,
    importer_dep_digest: Option<BlobId>,
) -> Result<blake3::Hash> {
    let refs: Vec<&LeafEntry> = matched_leaves.iter().collect();
    compute_target_digest_refs(target, &refs, dep_digests, importer_dep_digest)
}

/// Converts a 32-byte `blake3::Hash` target input digest into a `dvalin-core` [`BlobId`].
#[must_use]
pub fn hash_to_blob_id(hash: blake3::Hash) -> BlobId {
    BlobId::from_bytes(*hash.as_bytes())
}

fn compute_target_digest_refs(
    target: &TargetSpec,
    matched_leaves: &[&LeafEntry],
    dep_digests: &BTreeMap<String, blake3::Hash>,
    importer_dep_digest: Option<BlobId>,
) -> Result<blake3::Hash> {
    let mut unique_leaves: BTreeMap<&CanonicalPath, &LeafEntry> = BTreeMap::new();
    for &leaf in matched_leaves {
        if let Some(&prev) = unique_leaves.get(&leaf.path)
            && prev != leaf
        {
            return Err(ForgeError::MerklePrune(format!(
                "conflicting leaf entries for target `{}` at `{}`",
                target.name, leaf.path
            )));
        }
        unique_leaves.insert(&leaf.path, leaf);
    }

    let subtree_id = build_merkle_tree(unique_leaves.values().map(|&leaf| (*leaf).clone()))?.root;

    let mut hasher = blake3::Hasher::new();
    hasher.update(ACTION_DOMAIN_PREFIX);
    hasher.update(TARGET_INPUT_SUBDOMAIN);

    push_len_prefixed(&mut hasher, target.name.as_bytes());
    push_len_prefixed(&mut hasher, target.toolchain_hash.as_bytes());

    push_len_prefixed_slice(&mut hasher, &target.command);
    push_len_prefixed_slice(&mut hasher, &target.env_allowlist);
    push_len_prefixed_slice(&mut hasher, &target.outputs);

    match target.timeout_secs {
        None => {
            hasher.update(&[0x00]);
        }
        Some(secs) => {
            hasher.update(&[0x01]);
            hasher.update(&secs.to_be_bytes());
        }
    }

    // Bind canonical Merkle subtree root AND each sorted leaf entry.
    hasher.update(subtree_id.as_bytes());
    hasher.update(&(unique_leaves.len() as u64).to_be_bytes());
    for leaf in unique_leaves.values() {
        push_len_prefixed(&mut hasher, leaf.path.as_str().as_bytes());
        hasher.update(&leaf.mode.as_u32().to_be_bytes());
        match leaf.kind {
            LeafKind::Blob { id, size } => {
                hasher.update(&[0x01]);
                hasher.update(id.as_bytes());
                hasher.update(&size.to_be_bytes());
            }
            LeafKind::Symlink { target: sym_target } => {
                hasher.update(&[0x02]);
                hasher.update(sym_target.as_bytes());
            }
        }
    }

    // Bind sorted upstream dependency identifiers and their transitive input digests.
    hasher.update(&(target.deps.len() as u64).to_be_bytes());
    for dep_name in &target.deps {
        push_len_prefixed(&mut hasher, dep_name.as_bytes());
        if let Some(dep_hash) = dep_digests.get(dep_name) {
            hasher.update(&[0x01]);
            hasher.update(dep_hash.as_bytes());
        } else {
            hasher.update(&[0x00]);
        }
    }

    if let Some(lock_digest) = importer_dep_digest {
        hasher.update(LOCKFILE_IMPORTER_DOMAIN);
        hasher.update(lock_digest.as_bytes());
    }

    Ok(hasher.finalize())
}

fn build_prune_plan(
    graph: &TargetGraph,
    changed_paths: Vec<CanonicalPath>,
    direct_flags: &[bool],
    affected_flags: &[bool],
    config_changed: bool,
    subtrees_skipped: usize,
    start: Instant,
) -> PrunePlan {
    let targets = graph.targets();
    let topo = graph.topo_indices();
    let direct_targets = topo
        .iter()
        .copied()
        .filter(|&idx| direct_flags[idx])
        .map(|idx| targets[idx].name.clone())
        .collect();

    let affected_targets = topo
        .iter()
        .copied()
        .filter(|&idx| affected_flags[idx])
        .map(|idx| targets[idx].clone())
        .collect();

    PrunePlan {
        direct_targets,
        affected_targets,
        changed_paths,
        config_changed,
        elapsed_micros: elapsed_micros_since(start),
        subtrees_skipped,
    }
}

fn analyze_lockfile_at_tree(
    root: &TreeId,
    lockfile: &LockfileSpec,
    trees: &dyn TreeLookup,
    blobs: &dyn BlobLookup,
    registry: &LockfileRegistry,
) -> Result<Option<std::result::Result<LockfileDigestMap, crate::lockfile::LockfileError>>> {
    let Some(blob_id) = lookup_blob_in_tree(trees, root, &lockfile.path)? else {
        return Ok(None);
    };
    let Some(bytes) = blobs.get_blob(&blob_id) else {
        return Ok(None);
    };
    Ok(Some(registry.analyze(
        lockfile.kind,
        bytes,
        lockfile.max_bytes,
        lockfile.path.as_str(),
    )))
}

fn lookup_blob_in_tree(
    trees: &dyn TreeLookup,
    root: &TreeId,
    path: &CanonicalPath,
) -> Result<Option<BlobId>> {
    let segments: Vec<&str> = path.as_str().split('/').collect();
    if segments.is_empty() {
        return Ok(None);
    }

    let mut curr_id = *root;
    for &seg in &segments[..segments.len() - 1] {
        let tree = fetch_tree(trees, &curr_id)?;
        let Some(entry) = tree.entries().find(|entry| entry.name == seg) else {
            return Ok(None);
        };
        match entry.kind {
            EntryKind::Tree { id } => curr_id = id,
            EntryKind::Blob { .. } | EntryKind::Symlink { .. } => return Ok(None),
        }
    }

    let leaf_tree = fetch_tree(trees, &curr_id)?;
    let Some(entry) = leaf_tree
        .entries()
        .find(|entry| entry.name == segments[segments.len() - 1])
    else {
        return Ok(None);
    };
    match entry.kind {
        EntryKind::Blob { id, .. } => Ok(Some(id)),
        EntryKind::Tree { .. } | EntryKind::Symlink { .. } => Ok(None),
    }
}

fn push_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

fn push_len_prefixed_slice(hasher: &mut blake3::Hasher, items: &[String]) {
    let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_be_bytes());
    for item in items {
        push_len_prefixed(hasher, item.as_bytes());
    }
}

fn mark_transitive_deps(graph: &TargetGraph, idx: usize, needed: &mut [bool]) {
    if needed[idx] {
        return;
    }
    needed[idx] = true;
    for &dep_idx in graph.dependencies_indices(idx) {
        mark_transitive_deps(graph, dep_idx, needed);
    }
}

fn collect_leaves_from_tree(
    root: TreeId,
    store: &dyn TreeLookup,
) -> Result<BTreeMap<CanonicalPath, LeafEntry>> {
    let mut leaves = BTreeMap::new();
    let mut active = BTreeSet::new();
    collect_leaves_dir(root, None, store, &mut active, &mut leaves)?;
    Ok(leaves)
}

fn collect_leaves_dir(
    tree_id: TreeId,
    prefix: Option<&CanonicalPath>,
    store: &dyn TreeLookup,
    active: &mut BTreeSet<TreeId>,
    out: &mut BTreeMap<CanonicalPath, LeafEntry>,
) -> Result<()> {
    if !active.insert(tree_id) {
        return Err(DvalinError::InvalidTree(format!(
            "cycle detected in Merkle tree at `{tree_id}`"
        ))
        .into());
    }

    let tree = fetch_tree(store, &tree_id)?;
    for entry in tree.entries() {
        let child_path = match prefix {
            None => CanonicalPath::parse(&entry.name)?,
            Some(parent) => parent.join_segment(&entry.name)?,
        };

        match entry.kind {
            EntryKind::Blob { id, size } => {
                let leaf =
                    LeafEntry::new(child_path.clone(), entry.mode, LeafKind::Blob { id, size })?;
                out.insert(child_path, leaf);
            }
            EntryKind::Symlink { target } => {
                let leaf =
                    LeafEntry::new(child_path.clone(), entry.mode, LeafKind::Symlink { target })?;
                out.insert(child_path, leaf);
            }
            EntryKind::Tree { id } => {
                collect_leaves_dir(id, Some(&child_path), store, active, out)?;
            }
        }
    }

    active.remove(&tree_id);
    Ok(())
}

struct MerklePruneWalker<'a> {
    old_store: &'a dyn TreeLookup,
    new_store: &'a dyn TreeLookup,
    old_active: BTreeSet<TreeId>,
    new_active: BTreeSet<TreeId>,
    changed_paths: Vec<CanonicalPath>,
    subtrees_skipped: usize,
}

impl<'a> MerklePruneWalker<'a> {
    fn new(old_store: &'a dyn TreeLookup, new_store: &'a dyn TreeLookup) -> Self {
        Self {
            old_store,
            new_store,
            old_active: BTreeSet::new(),
            new_active: BTreeSet::new(),
            changed_paths: Vec::new(),
            subtrees_skipped: 0,
        }
    }

    fn collect_side(
        &mut self,
        tree_id: TreeId,
        prefix: Option<&CanonicalPath>,
        is_new_side: bool,
    ) -> Result<()> {
        let active = if is_new_side {
            &mut self.new_active
        } else {
            &mut self.old_active
        };
        if !active.insert(tree_id) {
            return Err(DvalinError::InvalidTree(format!(
                "cycle detected in Merkle tree at `{tree_id}`"
            ))
            .into());
        }

        let store = if is_new_side {
            self.new_store
        } else {
            self.old_store
        };
        let tree = fetch_tree(store, &tree_id)?;
        for entry in tree.entries() {
            let child_path = join_child_path(prefix, &entry.name)?;
            match entry.kind {
                EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                    self.changed_paths.push(child_path);
                }
                EntryKind::Tree { id } => {
                    self.collect_side(id, Some(&child_path), is_new_side)?;
                }
            }
        }

        let active = if is_new_side {
            &mut self.new_active
        } else {
            &mut self.old_active
        };
        active.remove(&tree_id);
        Ok(())
    }

    fn handle_single_side(
        &mut self,
        entry: &TreeEntry,
        prefix: Option<&CanonicalPath>,
        is_new_side: bool,
    ) -> Result<()> {
        let child_path = join_child_path(prefix, &entry.name)?;
        match entry.kind {
            EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                self.changed_paths.push(child_path);
                Ok(())
            }
            EntryKind::Tree { id } => self.collect_side(id, Some(&child_path), is_new_side),
        }
    }

    fn handle_both(
        &mut self,
        old_entry: &TreeEntry,
        new_entry: &TreeEntry,
        prefix: Option<&CanonicalPath>,
    ) -> Result<()> {
        match (old_entry.kind, new_entry.kind) {
            (EntryKind::Tree { id: osub }, EntryKind::Tree { id: nsub }) => {
                if osub == nsub {
                    self.subtrees_skipped += 1;
                } else {
                    let child_path = join_child_path(prefix, &old_entry.name)?;
                    self.walk(Some(osub), Some(nsub), Some(&child_path))?;
                }
                Ok(())
            }
            (
                EntryKind::Blob { .. } | EntryKind::Symlink { .. },
                EntryKind::Blob { .. } | EntryKind::Symlink { .. },
            ) => {
                if old_entry.kind != new_entry.kind || old_entry.mode != new_entry.mode {
                    self.changed_paths
                        .push(join_child_path(prefix, &old_entry.name)?);
                }
                Ok(())
            }
            (EntryKind::Blob { .. } | EntryKind::Symlink { .. }, EntryKind::Tree { id: nsub }) => {
                let child_path = join_child_path(prefix, &old_entry.name)?;
                self.changed_paths.push(child_path.clone());
                self.collect_side(nsub, Some(&child_path), true)
            }
            (EntryKind::Tree { id: osub }, EntryKind::Blob { .. } | EntryKind::Symlink { .. }) => {
                let child_path = join_child_path(prefix, &old_entry.name)?;
                self.collect_side(osub, Some(&child_path), false)?;
                self.changed_paths.push(child_path);
                Ok(())
            }
        }
    }

    fn walk(
        &mut self,
        old_id: Option<TreeId>,
        new_id: Option<TreeId>,
        prefix: Option<&CanonicalPath>,
    ) -> Result<()> {
        match (old_id, new_id) {
            (None, None) => Ok(()),
            (Some(oid), Some(nid)) if oid == nid => {
                self.subtrees_skipped += 1;
                Ok(())
            }
            (None, Some(nid)) => self.collect_side(nid, prefix, true),
            (Some(oid), None) => self.collect_side(oid, prefix, false),
            (Some(oid), Some(nid)) => {
                if !self.old_active.insert(oid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in old Merkle tree at `{oid}`"
                    ))
                    .into());
                }
                if !self.new_active.insert(nid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in new Merkle tree at `{nid}`"
                    ))
                    .into());
                }

                let old_tree = fetch_tree(self.old_store, &oid)?;
                let new_tree = fetch_tree(self.new_store, &nid)?;
                let mut old_iter = old_tree.entries().peekable();
                let mut new_iter = new_tree.entries().peekable();

                loop {
                    match (old_iter.peek(), new_iter.peek()) {
                        (None, None) => break,
                        (Some(&old_entry), None) => {
                            self.handle_single_side(old_entry, prefix, false)?;
                            old_iter.next();
                        }
                        (None, Some(&new_entry)) => {
                            self.handle_single_side(new_entry, prefix, true)?;
                            new_iter.next();
                        }
                        (Some(&old_entry), Some(&new_entry)) => {
                            match old_entry.name.cmp(&new_entry.name) {
                                Ordering::Less => {
                                    self.handle_single_side(old_entry, prefix, false)?;
                                    old_iter.next();
                                }
                                Ordering::Greater => {
                                    self.handle_single_side(new_entry, prefix, true)?;
                                    new_iter.next();
                                }
                                Ordering::Equal => {
                                    self.handle_both(old_entry, new_entry, prefix)?;
                                    old_iter.next();
                                    new_iter.next();
                                }
                            }
                        }
                    }
                }

                self.old_active.remove(&oid);
                self.new_active.remove(&nid);
                Ok(())
            }
        }
    }
}

fn join_child_path(prefix: Option<&CanonicalPath>, name: &str) -> Result<CanonicalPath> {
    match prefix {
        None => Ok(CanonicalPath::parse(name)?),
        Some(parent) => Ok(parent.join_segment(name)?),
    }
}

fn fetch_tree<'a>(store: &'a dyn TreeLookup, id: &TreeId) -> Result<&'a Tree> {
    store
        .get_tree(id)
        .ok_or_else(|| DvalinError::NotFound {
            entity: "tree".to_owned(),
            key: id.to_hex(),
        })
        .map_err(ForgeError::from)
}

fn elapsed_micros_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}
