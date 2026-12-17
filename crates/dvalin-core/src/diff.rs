//! Canonical Merkle tree diffing, affected-subtree pruning, and reversible patches.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::changeset::{DeltaKind, PathDelta};
use crate::error::{DvalinError, Result};
use crate::hash::TreeId;
use crate::merkle::{LeafEntry, LeafKind, MerkleTreeSnapshot, build_merkle_tree};
use crate::path::CanonicalPath;
use crate::tree::{EntryKind, Tree, TreeEntry};

/// Maximum directory tree depth tolerated during Merkle diff/subtree walks.
pub const MAX_MERKLE_WALK_DEPTH: usize = 256;

/// Maximum tree node expansions tolerated during a single Merkle walk (guards against diamond-DAG bombs).
pub const MAX_MERKLE_WALK_NODES: usize = 500_000;

/// Maximum deltas or subtree entries emitted during a single Merkle walk.
pub const MAX_MERKLE_WALK_ENTRIES: usize = 1_000_000;

/// Synchronous read-only lookup interface for canonical directory [`Tree`] nodes.
pub trait TreeLookup {
    /// Looks up a directory [`Tree`] by its canonical [`TreeId`].
    fn get_tree(&self, id: &TreeId) -> Option<&Tree>;
}

impl TreeLookup for MerkleTreeSnapshot {
    fn get_tree(&self, id: &TreeId) -> Option<&Tree> {
        self.trees.get(id)
    }
}

impl TreeLookup for BTreeMap<TreeId, Tree> {
    fn get_tree(&self, id: &TreeId) -> Option<&Tree> {
        self.get(id)
    }
}

/// Changed directory subtree Merkle digest used for CI target pruning (`affected_subtrees`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubtreeHashDelta {
    /// Directory path (`None` denotes the repository root).
    pub directory: Option<CanonicalPath>,
    /// Previous directory [`TreeId`] (`None` if directory did not exist as a tree).
    pub old_tree: Option<TreeId>,
    /// New directory [`TreeId`] (`None` if directory was deleted or replaced by a leaf).
    pub new_tree: Option<TreeId>,
}

/// Single leaf-level operation inside a [`TreePatch`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TreePatchOp {
    /// Adds a new leaf entry that did not exist in the base snapshot.
    Add(LeafEntry),
    /// Replaces the mode or content of an existing leaf entry.
    Modify(LeafEntry),
    /// Deletes an existing leaf entry at `path`.
    Delete {
        /// Repository-relative path to remove.
        path: CanonicalPath,
    },
}

impl TreePatchOp {
    /// Returns the canonical path targeted by this patch operation.
    #[must_use]
    pub const fn path(&self) -> &CanonicalPath {
        match self {
            Self::Add(entry) | Self::Modify(entry) => &entry.path,
            Self::Delete { path } => path,
        }
    }

    /// Converts this operation to a [`PathDelta`] summary.
    #[must_use]
    pub fn to_path_delta(&self) -> PathDelta {
        let kind = match self {
            Self::Add(_) => DeltaKind::Added,
            Self::Modify(_) => DeltaKind::Modified,
            Self::Delete { .. } => DeltaKind::Deleted,
        };
        PathDelta {
            path: self.path().clone(),
            kind,
        }
    }
}

/// Deterministic patch transforming one [`MerkleTreeSnapshot`] into another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreePatch {
    /// Expected root [`TreeId`] of the source snapshot.
    pub base_root: TreeId,
    /// Expected root [`TreeId`] after applying `ops`.
    pub target_root: TreeId,
    /// Canonical path-sorted leaf operations.
    pub ops: Vec<TreePatchOp>,
}

impl TreePatch {
    /// Returns `true` if `ops` contains zero operations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Returns the number of leaf operations in this patch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Projects this patch into sorted [`PathDelta`] records.
    #[must_use]
    pub fn path_deltas(&self) -> Vec<PathDelta> {
        self.ops.iter().map(TreePatchOp::to_path_delta).collect()
    }
}

fn fetch_tree<'a>(store: &'a dyn TreeLookup, id: &TreeId) -> Result<&'a Tree> {
    store.get_tree(id).ok_or_else(|| DvalinError::NotFound {
        entity: "tree".to_owned(),
        key: id.to_hex(),
    })
}

fn join_child_path(prefix: Option<&CanonicalPath>, name: &str) -> Result<CanonicalPath> {
    match prefix {
        None => CanonicalPath::parse(name),
        Some(parent) => parent.join_segment(name),
    }
}

fn leaf_from_entry(path: CanonicalPath, entry: &TreeEntry) -> Result<LeafEntry> {
    let kind = match entry.kind {
        EntryKind::Blob { id, size } => LeafKind::Blob { id, size },
        EntryKind::Symlink { target } => LeafKind::Symlink { target },
        EntryKind::Tree { .. } => {
            return Err(DvalinError::InvalidTree(format!(
                "expected leaf entry at `{path}`, found directory tree"
            )));
        }
    };
    LeafEntry::new(path, entry.mode, kind)
}

struct DiffWalker<'a> {
    old_store: &'a dyn TreeLookup,
    new_store: &'a dyn TreeLookup,
    old_active: BTreeSet<TreeId>,
    new_active: BTreeSet<TreeId>,
    nodes_visited: usize,
    deltas: Vec<PathDelta>,
    patch_ops: Option<Vec<TreePatchOp>>,
}

impl<'a> DiffWalker<'a> {
    fn new(
        old_store: &'a dyn TreeLookup,
        new_store: &'a dyn TreeLookup,
        collect_patch: bool,
    ) -> Self {
        Self {
            old_store,
            new_store,
            old_active: BTreeSet::new(),
            new_active: BTreeSet::new(),
            nodes_visited: 0,
            deltas: Vec::new(),
            patch_ops: collect_patch.then(Vec::new),
        }
    }

    fn record_visit(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_MERKLE_WALK_DEPTH {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle tree walk depth {depth} exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})"
            )));
        }
        self.nodes_visited = self.nodes_visited.saturating_add(1);
        if self.nodes_visited > MAX_MERKLE_WALK_NODES {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle tree walk exceeded MAX_MERKLE_WALK_NODES ({MAX_MERKLE_WALK_NODES})"
            )));
        }
        Ok(())
    }

    fn push_leaf_delta(
        &mut self,
        path: CanonicalPath,
        kind: DeltaKind,
        entry: Option<&TreeEntry>,
    ) -> Result<()> {
        if self.deltas.len() >= MAX_MERKLE_WALK_ENTRIES {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle tree diff exceeded MAX_MERKLE_WALK_ENTRIES ({MAX_MERKLE_WALK_ENTRIES})"
            )));
        }
        self.deltas.push(PathDelta {
            path: path.clone(),
            kind,
        });
        if let Some(ops) = &mut self.patch_ops {
            let op = match (kind, entry) {
                (DeltaKind::Added, Some(e)) => TreePatchOp::Add(leaf_from_entry(path, e)?),
                (DeltaKind::Modified, Some(e)) => TreePatchOp::Modify(leaf_from_entry(path, e)?),
                (DeltaKind::Deleted, _) => TreePatchOp::Delete { path },
                _ => {
                    return Err(DvalinError::Internal(
                        "missing tree entry for non-delete patch op".to_owned(),
                    ));
                }
            };
            ops.push(op);
        }
        Ok(())
    }

    fn collect_side(
        &mut self,
        tree_id: TreeId,
        prefix: Option<&CanonicalPath>,
        is_new_side: bool,
        depth: usize,
    ) -> Result<()> {
        self.record_visit(depth)?;
        let active = if is_new_side {
            &mut self.new_active
        } else {
            &mut self.old_active
        };
        if !active.insert(tree_id) {
            return Err(DvalinError::InvalidTree(format!(
                "cycle detected in Merkle tree at `{tree_id}`"
            )));
        }

        let store = if is_new_side {
            self.new_store
        } else {
            self.old_store
        };
        let tree = fetch_tree(store, &tree_id)?;
        let delta_kind = if is_new_side {
            DeltaKind::Added
        } else {
            DeltaKind::Deleted
        };

        for entry in tree.entries() {
            let child_path = join_child_path(prefix, &entry.name)?;
            match entry.kind {
                EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                    self.push_leaf_delta(child_path, delta_kind, Some(entry))?;
                }
                EntryKind::Tree { id } => {
                    self.collect_side(id, Some(&child_path), is_new_side, depth + 1)?;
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
        depth: usize,
    ) -> Result<()> {
        let child_path = join_child_path(prefix, &entry.name)?;
        let delta_kind = if is_new_side {
            DeltaKind::Added
        } else {
            DeltaKind::Deleted
        };
        match entry.kind {
            EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                self.push_leaf_delta(child_path, delta_kind, Some(entry))
            }
            EntryKind::Tree { id } => {
                self.collect_side(id, Some(&child_path), is_new_side, depth + 1)
            }
        }
    }

    fn handle_both(
        &mut self,
        old_entry: &TreeEntry,
        new_entry: &TreeEntry,
        prefix: Option<&CanonicalPath>,
        depth: usize,
    ) -> Result<()> {
        let child_path = join_child_path(prefix, &old_entry.name)?;
        match (old_entry.kind, new_entry.kind) {
            (EntryKind::Tree { id: osub }, EntryKind::Tree { id: nsub }) => {
                if osub != nsub {
                    self.diff(Some(osub), Some(nsub), Some(&child_path), depth + 1)?;
                }
                Ok(())
            }
            (
                EntryKind::Blob { .. } | EntryKind::Symlink { .. },
                EntryKind::Blob { .. } | EntryKind::Symlink { .. },
            ) => {
                if old_entry.kind != new_entry.kind || old_entry.mode != new_entry.mode {
                    self.push_leaf_delta(child_path, DeltaKind::Modified, Some(new_entry))?;
                }
                Ok(())
            }
            (EntryKind::Blob { .. } | EntryKind::Symlink { .. }, EntryKind::Tree { id: nsub }) => {
                self.push_leaf_delta(child_path.clone(), DeltaKind::Deleted, None)?;
                self.collect_side(nsub, Some(&child_path), true, depth + 1)
            }
            (EntryKind::Tree { id: osub }, EntryKind::Blob { .. } | EntryKind::Symlink { .. }) => {
                self.collect_side(osub, Some(&child_path), false, depth + 1)?;
                self.push_leaf_delta(child_path, DeltaKind::Added, Some(new_entry))
            }
        }
    }

    fn diff(
        &mut self,
        old_id: Option<TreeId>,
        new_id: Option<TreeId>,
        prefix: Option<&CanonicalPath>,
        depth: usize,
    ) -> Result<()> {
        match (old_id, new_id) {
            (None, None) => Ok(()),
            (Some(oid), Some(nid)) if oid == nid => Ok(()),
            (None, Some(nid)) => self.collect_side(nid, prefix, true, depth),
            (Some(oid), None) => self.collect_side(oid, prefix, false, depth),
            (Some(oid), Some(nid)) => {
                self.record_visit(depth)?;
                if !self.old_active.insert(oid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in old Merkle tree at `{oid}`"
                    )));
                }
                if !self.new_active.insert(nid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in new Merkle tree at `{nid}`"
                    )));
                }

                let old_tree = fetch_tree(self.old_store, &oid)?;
                let new_tree = fetch_tree(self.new_store, &nid)?;
                let mut old_iter = old_tree.entries().peekable();
                let mut new_iter = new_tree.entries().peekable();

                loop {
                    match (old_iter.peek(), new_iter.peek()) {
                        (None, None) => break,
                        (Some(&old_entry), None) => {
                            self.handle_single_side(old_entry, prefix, false, depth)?;
                            old_iter.next();
                        }
                        (None, Some(&new_entry)) => {
                            self.handle_single_side(new_entry, prefix, true, depth)?;
                            new_iter.next();
                        }
                        (Some(&old_entry), Some(&new_entry)) => {
                            match old_entry.name.cmp(&new_entry.name) {
                                Ordering::Less => {
                                    self.handle_single_side(old_entry, prefix, false, depth)?;
                                    old_iter.next();
                                }
                                Ordering::Greater => {
                                    self.handle_single_side(new_entry, prefix, true, depth)?;
                                    new_iter.next();
                                }
                                Ordering::Equal => {
                                    self.handle_both(old_entry, new_entry, prefix, depth)?;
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

/// Computes sorted [`PathDelta`] entries between `old_root` and `new_root`.
///
/// Short-circuits in `O(1)` whenever any subtree shares an identical [`TreeId`] across both trees.
///
/// # Examples
///
/// ```
/// use dvalin_core::{
///     BlobId, CanonicalPath, DeltaKind, FileMode, LeafEntry, LeafKind, build_merkle_tree,
///     diff_trees,
/// };
///
/// let old_snap = build_merkle_tree([LeafEntry {
///     path: CanonicalPath::parse("a.txt")?,
///     mode: FileMode::Regular,
///     kind: LeafKind::Blob { id: BlobId::hash_bytes(b"v1"), size: 2 },
/// }])?;
/// let new_snap = build_merkle_tree([
///     LeafEntry {
///         path: CanonicalPath::parse("a.txt")?,
///         mode: FileMode::Regular,
///         kind: LeafKind::Blob { id: BlobId::hash_bytes(b"v2"), size: 2 },
///     },
///     LeafEntry {
///         path: CanonicalPath::parse("b.txt")?,
///         mode: FileMode::Regular,
///         kind: LeafKind::Blob { id: BlobId::hash_bytes(b"new"), size: 3 },
///     },
/// ])?;
///
/// let deltas = diff_trees(Some(&old_snap.root), Some(&new_snap.root), &old_snap, &new_snap)?;
/// assert_eq!(deltas.len(), 2);
/// assert_eq!(deltas[0].kind, DeltaKind::Modified);
/// assert_eq!(deltas[1].kind, DeltaKind::Added);
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
///
/// # Errors
///
/// Returns [`DvalinError::NotFound`] if a differing [`TreeId`] is absent from its store, or
/// [`DvalinError::InvalidTree`] / [`DvalinError::InvalidPath`] on malformed tree nodes.
pub fn diff_trees(
    old_root: Option<&TreeId>,
    new_root: Option<&TreeId>,
    old_store: &dyn TreeLookup,
    new_store: &dyn TreeLookup,
) -> Result<Vec<PathDelta>> {
    let mut walker = DiffWalker::new(old_store, new_store, false);
    walker.diff(old_root.copied(), new_root.copied(), None, 0)?;
    walker.deltas.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(walker.deltas)
}

struct SubtreeWalker<'a> {
    old_store: &'a dyn TreeLookup,
    new_store: &'a dyn TreeLookup,
    old_active: BTreeSet<TreeId>,
    new_active: BTreeSet<TreeId>,
    nodes_visited: usize,
    out: Vec<SubtreeHashDelta>,
}

impl<'a> SubtreeWalker<'a> {
    fn new(old_store: &'a dyn TreeLookup, new_store: &'a dyn TreeLookup) -> Self {
        Self {
            old_store,
            new_store,
            old_active: BTreeSet::new(),
            new_active: BTreeSet::new(),
            nodes_visited: 0,
            out: Vec::new(),
        }
    }

    fn record_visit(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_MERKLE_WALK_DEPTH {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle subtree walk depth {depth} exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})"
            )));
        }
        self.nodes_visited = self.nodes_visited.saturating_add(1);
        if self.nodes_visited > MAX_MERKLE_WALK_NODES {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle subtree walk exceeded MAX_MERKLE_WALK_NODES ({MAX_MERKLE_WALK_NODES})"
            )));
        }
        Ok(())
    }

    fn push_delta(&mut self, delta: SubtreeHashDelta) -> Result<()> {
        if self.out.len() >= MAX_MERKLE_WALK_ENTRIES {
            return Err(DvalinError::InvalidTree(format!(
                "Merkle subtree walk exceeded MAX_MERKLE_WALK_ENTRIES ({MAX_MERKLE_WALK_ENTRIES})"
            )));
        }
        self.out.push(delta);
        Ok(())
    }

    fn collect_side(
        &mut self,
        tree_id: TreeId,
        prefix: Option<&CanonicalPath>,
        is_new_side: bool,
        depth: usize,
    ) -> Result<()> {
        self.record_visit(depth)?;
        let active = if is_new_side {
            &mut self.new_active
        } else {
            &mut self.old_active
        };
        if !active.insert(tree_id) {
            return Err(DvalinError::InvalidTree(format!(
                "cycle detected in Merkle tree at `{tree_id}`"
            )));
        }

        let store = if is_new_side {
            self.new_store
        } else {
            self.old_store
        };
        let tree = fetch_tree(store, &tree_id)?;
        for entry in tree.entries() {
            if let EntryKind::Tree { id } = entry.kind {
                let child_dir = join_child_path(prefix, &entry.name)?;
                let (old_tree, new_tree) = if is_new_side {
                    (None, Some(id))
                } else {
                    (Some(id), None)
                };
                self.push_delta(SubtreeHashDelta {
                    directory: Some(child_dir.clone()),
                    old_tree,
                    new_tree,
                })?;
                self.collect_side(id, Some(&child_dir), is_new_side, depth + 1)?;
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
        depth: usize,
    ) -> Result<()> {
        if let EntryKind::Tree { id } = entry.kind {
            let child_dir = join_child_path(prefix, &entry.name)?;
            if is_new_side {
                self.walk(None, Some(id), Some(&child_dir), depth + 1)?;
            } else {
                self.walk(Some(id), None, Some(&child_dir), depth + 1)?;
            }
        }
        Ok(())
    }

    fn handle_both(
        &mut self,
        old_entry: &TreeEntry,
        new_entry: &TreeEntry,
        prefix: Option<&CanonicalPath>,
        depth: usize,
    ) -> Result<()> {
        let child_dir = join_child_path(prefix, &old_entry.name)?;
        match (old_entry.kind, new_entry.kind) {
            (EntryKind::Tree { id: osub }, EntryKind::Tree { id: nsub }) => {
                if osub != nsub {
                    self.walk(Some(osub), Some(nsub), Some(&child_dir), depth + 1)?;
                }
                Ok(())
            }
            (EntryKind::Tree { id: osub }, _) => {
                self.walk(Some(osub), None, Some(&child_dir), depth + 1)
            }
            (_, EntryKind::Tree { id: nsub }) => {
                self.walk(None, Some(nsub), Some(&child_dir), depth + 1)
            }
            _ => Ok(()),
        }
    }

    fn walk(
        &mut self,
        old_id: Option<TreeId>,
        new_id: Option<TreeId>,
        prefix: Option<&CanonicalPath>,
        depth: usize,
    ) -> Result<()> {
        match (old_id, new_id) {
            (None, None) => Ok(()),
            (Some(oid), Some(nid)) if oid == nid => Ok(()),
            (None, Some(nid)) => {
                self.push_delta(SubtreeHashDelta {
                    directory: prefix.cloned(),
                    old_tree: None,
                    new_tree: Some(nid),
                })?;
                self.collect_side(nid, prefix, true, depth)
            }
            (Some(oid), None) => {
                self.push_delta(SubtreeHashDelta {
                    directory: prefix.cloned(),
                    old_tree: Some(oid),
                    new_tree: None,
                })?;
                self.collect_side(oid, prefix, false, depth)
            }
            (Some(oid), Some(nid)) => {
                self.record_visit(depth)?;
                self.push_delta(SubtreeHashDelta {
                    directory: prefix.cloned(),
                    old_tree: Some(oid),
                    new_tree: Some(nid),
                })?;
                if !self.old_active.insert(oid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in old Merkle tree at `{oid}`"
                    )));
                }
                if !self.new_active.insert(nid) {
                    return Err(DvalinError::InvalidTree(format!(
                        "cycle detected in new Merkle tree at `{nid}`"
                    )));
                }

                let old_tree = fetch_tree(self.old_store, &oid)?;
                let new_tree = fetch_tree(self.new_store, &nid)?;
                let mut old_iter = old_tree.entries().peekable();
                let mut new_iter = new_tree.entries().peekable();

                loop {
                    match (old_iter.peek(), new_iter.peek()) {
                        (None, None) => break,
                        (Some(&old_entry), None) => {
                            self.handle_single_side(old_entry, prefix, false, depth)?;
                            old_iter.next();
                        }
                        (None, Some(&new_entry)) => {
                            self.handle_single_side(new_entry, prefix, true, depth)?;
                            new_iter.next();
                        }
                        (Some(&old_entry), Some(&new_entry)) => {
                            match old_entry.name.cmp(&new_entry.name) {
                                Ordering::Less => {
                                    self.handle_single_side(old_entry, prefix, false, depth)?;
                                    old_iter.next();
                                }
                                Ordering::Greater => {
                                    self.handle_single_side(new_entry, prefix, true, depth)?;
                                    new_iter.next();
                                }
                                Ordering::Equal => {
                                    self.handle_both(old_entry, new_entry, prefix, depth)?;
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

/// Computes changed directory subtrees and their before/after [`TreeId`]s for CI target pruning.
///
/// Unchanged subtrees are short-circuited in `O(1)` by [`TreeId`] equality. Output is sorted
/// deterministically by directory path (`None` root first, then ascending [`CanonicalPath`]).
///
/// # Errors
///
/// Returns [`DvalinError::NotFound`] if a differing [`TreeId`] is absent from its store, or
/// [`DvalinError::InvalidTree`] / [`DvalinError::InvalidPath`] on malformed tree nodes.
pub fn affected_subtrees(
    old_root: Option<&TreeId>,
    new_root: Option<&TreeId>,
    old_store: &dyn TreeLookup,
    new_store: &dyn TreeLookup,
) -> Result<Vec<SubtreeHashDelta>> {
    let mut walker = SubtreeWalker::new(old_store, new_store);
    walker.walk(old_root.copied(), new_root.copied(), None, 0)?;
    walker.out.sort_by(|a, b| a.directory.cmp(&b.directory));
    Ok(walker.out)
}

/// Computes a reversible [`TreePatch`] transforming `old` into `new`.
///
/// Short-circuits identical subtrees in `O(1)` by [`TreeId`].
///
/// # Errors
///
/// Returns [`DvalinError::NotFound`] or [`DvalinError::InvalidTree`] if either snapshot has
/// missing or malformed tree nodes.
pub fn diff_snapshots(old: &MerkleTreeSnapshot, new: &MerkleTreeSnapshot) -> Result<TreePatch> {
    let mut walker = DiffWalker::new(old, new, true);
    walker.diff(Some(old.root), Some(new.root), None, 0)?;
    let mut ops = walker.patch_ops.unwrap_or_default();
    ops.sort_by(|a, b| a.path().cmp(b.path()));
    Ok(TreePatch {
        base_root: old.root,
        target_root: new.root,
        ops,
    })
}

/// Applies a [`TreePatch`] to `base`, returning the resulting canonical [`MerkleTreeSnapshot`].
///
/// Verifies both `base.root == patch.base_root` and `result.root == patch.target_root`.
///
/// # Errors
///
/// Returns [`DvalinError::HashMismatch`] if `base.root` or the resulting root differs from the
/// patch's expected digests, [`DvalinError::InvalidTree`] on duplicate/conflicting operations,
/// or [`DvalinError::NotFound`] if a modified or deleted path does not exist in `base`.
pub fn apply_patch(base: &MerkleTreeSnapshot, patch: &TreePatch) -> Result<MerkleTreeSnapshot> {
    if base.root != patch.base_root {
        return Err(DvalinError::HashMismatch {
            expected: patch.base_root.to_hex(),
            actual: base.root.to_hex(),
        });
    }

    let mut seen_paths = BTreeSet::new();
    for op in &patch.ops {
        if !seen_paths.insert(op.path().clone()) {
            return Err(DvalinError::InvalidTree(format!(
                "duplicate patch operation for `{}`",
                op.path()
            )));
        }
    }

    let mut leaves = base.flatten()?;

    for op in &patch.ops {
        match op {
            TreePatchOp::Add(entry) => {
                if leaves.contains_key(&entry.path) {
                    return Err(DvalinError::InvalidTree(format!(
                        "patch add path `{}` already exists in base snapshot",
                        entry.path
                    )));
                }
            }
            TreePatchOp::Modify(entry) => {
                if !leaves.contains_key(&entry.path) {
                    return Err(DvalinError::NotFound {
                        entity: "path".to_owned(),
                        key: entry.path.to_string(),
                    });
                }
            }
            TreePatchOp::Delete { path } => {
                if !leaves.contains_key(path) {
                    return Err(DvalinError::NotFound {
                        entity: "path".to_owned(),
                        key: path.to_string(),
                    });
                }
            }
        }
    }

    for op in &patch.ops {
        if let TreePatchOp::Delete { path } = op {
            leaves.remove(path);
        }
    }

    for op in &patch.ops {
        match op {
            TreePatchOp::Add(entry) | TreePatchOp::Modify(entry) => {
                leaves.insert(entry.path.clone(), entry.clone());
            }
            TreePatchOp::Delete { .. } => {}
        }
    }

    let result = build_merkle_tree(leaves.into_values())?;
    if result.root != patch.target_root {
        return Err(DvalinError::HashMismatch {
            expected: patch.target_root.to_hex(),
            actual: result.root.to_hex(),
        });
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::BlobId;
    use crate::tree::FileMode;

    fn file_leaf(path: &str, bytes: &[u8], mode: FileMode) -> Result<LeafEntry> {
        Ok(LeafEntry {
            path: CanonicalPath::parse(path)?,
            mode,
            kind: LeafKind::Blob {
                id: BlobId::hash_bytes(bytes),
                size: u64::try_from(bytes.len())
                    .map_err(|_| DvalinError::Internal("len overflow".to_owned()))?,
            },
        })
    }

    #[test]
    fn diff_trees_short_circuits_identical_subtrees_and_orders_paths() -> Result<()> {
        let shared = file_leaf("unchanged/mod.rs", b"keep", FileMode::Regular)?;
        let old_snap = build_merkle_tree([
            shared.clone(),
            file_leaf("a/file", b"old-file", FileMode::Regular)?,
            file_leaf("a-b", b"dash-old", FileMode::Regular)?,
        ])?;
        let new_snap = build_merkle_tree([
            shared,
            file_leaf("a/file/nested.txt", b"nested", FileMode::Regular)?,
            file_leaf("a-b", b"dash-new", FileMode::Regular)?,
        ])?;

        let unchanged_dir = CanonicalPath::parse("unchanged")?;
        let unchanged_id = old_snap
            .subtree_hash(Some(&unchanged_dir))
            .ok_or_else(|| DvalinError::Internal("missing unchanged subtree".to_owned()))?;
        let mut trimmed_old = old_snap.trees.clone();
        let mut trimmed_new = new_snap.trees.clone();
        trimmed_old.remove(&unchanged_id);
        trimmed_new.remove(&unchanged_id);

        let deltas = diff_trees(
            Some(&old_snap.root),
            Some(&new_snap.root),
            &trimmed_old,
            &trimmed_new,
        )?;
        assert_eq!(
            deltas,
            vec![
                PathDelta {
                    path: CanonicalPath::parse("a-b")?,
                    kind: DeltaKind::Modified,
                },
                PathDelta {
                    path: CanonicalPath::parse("a/file")?,
                    kind: DeltaKind::Deleted,
                },
                PathDelta {
                    path: CanonicalPath::parse("a/file/nested.txt")?,
                    kind: DeltaKind::Added,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn affected_subtrees_prunes_untouched_directories() -> Result<()> {
        let old_snap = build_merkle_tree([
            file_leaf("crates/core/src/lib.rs", b"v1", FileMode::Regular)?,
            file_leaf("crates/cas/src/lib.rs", b"cas", FileMode::Regular)?,
        ])?;
        let new_snap = build_merkle_tree([
            file_leaf("crates/core/src/lib.rs", b"v2", FileMode::Regular)?,
            file_leaf("crates/cas/src/lib.rs", b"cas", FileMode::Regular)?,
            file_leaf("crates/newpkg/src/lib.rs", b"new", FileMode::Regular)?,
        ])?;

        let subtrees = affected_subtrees(
            Some(&old_snap.root),
            Some(&new_snap.root),
            &old_snap,
            &new_snap,
        )?;
        let dirs: Vec<Option<CanonicalPath>> = subtrees
            .iter()
            .map(|delta| delta.directory.clone())
            .collect();
        assert_eq!(
            dirs,
            vec![
                None,
                Some(CanonicalPath::parse("crates")?),
                Some(CanonicalPath::parse("crates/core")?),
                Some(CanonicalPath::parse("crates/core/src")?),
                Some(CanonicalPath::parse("crates/newpkg")?),
                Some(CanonicalPath::parse("crates/newpkg/src")?),
            ]
        );
        Ok(())
    }

    #[test]
    fn diff_snapshots_and_apply_patch_round_trips_file_dir_and_mode_changes() -> Result<()> {
        let old_snap = build_merkle_tree([
            file_leaf("bin/tool", b"#!/bin/sh", FileMode::Regular)?,
            file_leaf("replace_me", b"old-file", FileMode::Regular)?,
            file_leaf("dir_to_file/a.txt", b"a", FileMode::Regular)?,
            file_leaf("dir_to_file/b.txt", b"b", FileMode::Regular)?,
            file_leaf("keep.txt", b"same", FileMode::Regular)?,
        ])?;
        let new_snap = build_merkle_tree([
            file_leaf("bin/tool", b"#!/bin/sh", FileMode::Executable)?,
            file_leaf("replace_me/sub.txt", b"new-sub", FileMode::Regular)?,
            file_leaf("dir_to_file", b"now-a-file", FileMode::Regular)?,
            file_leaf("keep.txt", b"same", FileMode::Regular)?,
            LeafEntry {
                path: CanonicalPath::parse("link")?,
                mode: FileMode::Symlink,
                kind: LeafKind::Symlink {
                    target: BlobId::hash_bytes(b"keep.txt"),
                },
            },
        ])?;

        let patch = diff_snapshots(&old_snap, &new_snap)?;
        let applied = apply_patch(&old_snap, &patch)?;
        assert_eq!(applied, new_snap);
        assert_eq!(patch.path_deltas().len(), patch.len());
        assert!(!patch.is_empty());

        assert!(apply_patch(&new_snap, &patch).is_err());
        Ok(())
    }

    #[test]
    fn diamond_dag_bomb_is_bounded_by_walk_limits() -> Result<()> {
        use crate::FileMode;
        let mut leaf = Tree::new();
        leaf.insert(TreeEntry {
            name: "f".to_owned(),
            mode: FileMode::Regular,
            kind: EntryKind::Blob {
                id: BlobId::hash_bytes(b"leaf"),
                size: 4,
            },
        })?;
        let mut store = BTreeMap::new();
        let mut child_id = leaf.compute_id()?;
        store.insert(child_id, leaf);

        for _level in 0..22 {
            let mut parent = Tree::new();
            parent.insert(TreeEntry {
                name: "a".to_owned(),
                mode: FileMode::Directory,
                kind: EntryKind::Tree { id: child_id },
            })?;
            parent.insert(TreeEntry {
                name: "b".to_owned(),
                mode: FileMode::Directory,
                kind: EntryKind::Tree { id: child_id },
            })?;
            child_id = parent.compute_id()?;
            store.insert(child_id, parent);
        }

        let empty_store = BTreeMap::new();
        assert!(matches!(
            diff_trees(None, Some(&child_id), &empty_store, &store),
            Err(DvalinError::InvalidTree(_))
        ));
        assert!(matches!(
            affected_subtrees(None, Some(&child_id), &empty_store, &store),
            Err(DvalinError::InvalidTree(_))
        ));
        Ok(())
    }
}
