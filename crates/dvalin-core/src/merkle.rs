//! Snapshot-level canonical Merkle tree builder, validation, and flattening.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DvalinError, Result};
use crate::hash::{BlobId, TreeId};
use crate::path::CanonicalPath;
use crate::tree::{EntryKind, FileMode, Tree, TreeEntry};

/// Leaf payload kind stored at a repository path inside [`LeafEntry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LeafKind {
    /// Regular or executable file blob digest and uncompressed byte size.
    Blob {
        /// Content digest of the file payload.
        id: BlobId,
        /// Uncompressed byte length of the file payload.
        size: u64,
    },
    /// Symbolic link whose relative target path is stored in a UTF-8 blob.
    Symlink {
        /// Content digest of the symlink target string blob.
        target: BlobId,
    },
}

/// Canonical leaf entry (`Blob` or `Symlink`) at a validated [`CanonicalPath`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LeafEntry {
    /// Repository-relative canonical path of this leaf.
    pub path: CanonicalPath,
    /// POSIX-compatible file mode matching `kind`.
    pub mode: FileMode,
    /// Leaf object kind and digest.
    pub kind: LeafKind,
}

impl LeafEntry {
    /// Constructs a validated [`LeafEntry`], checking that `mode` matches `kind`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidTree`] if `mode` is incompatible with `kind` (for example,
    /// [`FileMode::Directory`] or [`FileMode::Symlink`] on a [`LeafKind::Blob`]).
    pub fn new(path: CanonicalPath, mode: FileMode, kind: LeafKind) -> Result<Self> {
        validate_leaf_mode(&path, mode, kind)?;
        Ok(Self { path, mode, kind })
    }
}

fn validate_leaf_mode(path: &CanonicalPath, mode: FileMode, kind: LeafKind) -> Result<()> {
    let valid = match kind {
        LeafKind::Blob { .. } => matches!(mode, FileMode::Regular | FileMode::Executable),
        LeafKind::Symlink { .. } => matches!(mode, FileMode::Symlink),
    };
    if !valid {
        return Err(DvalinError::InvalidTree(format!(
            "leaf `{path}` has incompatible mode {mode:?} for kind {kind:?}"
        )));
    }
    Ok(())
}

/// Complete canonical Merkle tree DAG snapshot built from a set of [`LeafEntry`] items.
///
/// Every directory node reachable from `root` is indexed in `trees`, and every directory path
/// (`None` for the repository root) maps to its canonical [`TreeId`] in `directory_hashes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleTreeSnapshot {
    /// Content-addressed [`TreeId`] of the root directory.
    pub root: TreeId,
    /// All canonical [`Tree`] nodes reachable from `root`, keyed by [`TreeId`].
    pub trees: BTreeMap<TreeId, Tree>,
    /// Canonical [`TreeId`] for each directory (`None` for root, `Some(path)` for subdirectories).
    pub directory_hashes: BTreeMap<Option<CanonicalPath>, TreeId>,
}

impl MerkleTreeSnapshot {
    /// Returns the canonical [`TreeId`] for `dir` (`None` for root), or `None` if absent.
    #[must_use]
    pub fn subtree_hash(&self, dir: Option<&CanonicalPath>) -> Option<TreeId> {
        let key = dir.cloned();
        self.directory_hashes.get(&key).copied()
    }

    /// Walks the Merkle DAG from `self.root` and returns all leaves keyed by [`CanonicalPath`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::NotFound`] if any referenced [`TreeId`] is missing from `self.trees`,
    /// [`DvalinError::InvalidTree`] if a cycle or mode mismatch exists, or
    /// [`DvalinError::InvalidPath`] if an entry name is invalid.
    pub fn flatten(&self) -> Result<BTreeMap<CanonicalPath, LeafEntry>> {
        let mut out = BTreeMap::new();
        let mut active = BTreeSet::new();
        self.flatten_dir(self.root, None, &mut active, &mut out)?;
        Ok(out)
    }

    fn flatten_dir(
        &self,
        tree_id: TreeId,
        prefix: Option<&CanonicalPath>,
        active: &mut BTreeSet<TreeId>,
        out: &mut BTreeMap<CanonicalPath, LeafEntry>,
    ) -> Result<()> {
        if !active.insert(tree_id) {
            return Err(DvalinError::InvalidTree(format!(
                "cycle detected in Merkle tree at `{tree_id}`"
            )));
        }

        let tree = self
            .trees
            .get(&tree_id)
            .ok_or_else(|| DvalinError::NotFound {
                entity: "tree".to_owned(),
                key: tree_id.to_hex(),
            })?;

        for entry in tree.entries() {
            let child_path = match prefix {
                None => CanonicalPath::parse(&entry.name)?,
                Some(parent) => parent.join_segment(&entry.name)?,
            };

            match entry.kind {
                EntryKind::Blob { id, size } => {
                    let kind = LeafKind::Blob { id, size };
                    validate_leaf_mode(&child_path, entry.mode, kind)?;
                    out.insert(
                        child_path.clone(),
                        LeafEntry {
                            path: child_path,
                            mode: entry.mode,
                            kind,
                        },
                    );
                }
                EntryKind::Symlink { target } => {
                    let kind = LeafKind::Symlink { target };
                    validate_leaf_mode(&child_path, entry.mode, kind)?;
                    out.insert(
                        child_path.clone(),
                        LeafEntry {
                            path: child_path,
                            mode: entry.mode,
                            kind,
                        },
                    );
                }
                EntryKind::Tree { id } => {
                    if entry.mode != FileMode::Directory {
                        return Err(DvalinError::InvalidTree(format!(
                            "directory entry `{child_path}` has non-directory mode {:?}",
                            entry.mode
                        )));
                    }
                    self.flatten_dir(id, Some(&child_path), active, out)?;
                }
            }
        }

        active.remove(&tree_id);
        Ok(())
    }
}

enum PendingChild {
    Leaf(LeafEntry),
    Dir,
}

fn dir_depth(dir: Option<&CanonicalPath>) -> usize {
    dir.map_or(0, |path| path.segments().count())
}

fn collect_directory_buckets(
    leaves: BTreeMap<CanonicalPath, LeafEntry>,
) -> Result<BTreeMap<Option<CanonicalPath>, BTreeMap<String, PendingChild>>> {
    let mut dirs: BTreeMap<Option<CanonicalPath>, BTreeMap<String, PendingChild>> = BTreeMap::new();
    dirs.entry(None).or_default();

    for (path, leaf) in leaves {
        let parent = path.parent();
        let name = path.file_name().to_owned();
        let parent_children = dirs.entry(parent.clone()).or_default();
        if let Some(existing) = parent_children.get(&name) {
            return match existing {
                PendingChild::Dir => Err(DvalinError::InvalidTree(format!(
                    "file-vs-directory conflict at `{path}`"
                ))),
                PendingChild::Leaf(_) => Err(DvalinError::InvalidTree(format!(
                    "duplicate path `{path}` in Merkle tree input"
                ))),
            };
        }
        parent_children.insert(name, PendingChild::Leaf(leaf));

        let mut anc_opt = parent;
        while let Some(anc) = anc_opt {
            dirs.entry(Some(anc.clone())).or_default();
            let anc_parent = anc.parent();
            let anc_name = anc.file_name().to_owned();
            let anc_parent_children = dirs.entry(anc_parent.clone()).or_default();
            match anc_parent_children.get(&anc_name) {
                Some(PendingChild::Leaf(_)) => {
                    return Err(DvalinError::InvalidTree(format!(
                        "file-vs-directory conflict at `{anc}`"
                    )));
                }
                Some(PendingChild::Dir) => {}
                None => {
                    anc_parent_children.insert(anc_name, PendingChild::Dir);
                }
            }
            anc_opt = anc_parent;
        }
    }

    Ok(dirs)
}

fn check_case_collisions(
    dirs: &BTreeMap<Option<CanonicalPath>, BTreeMap<String, PendingChild>>,
) -> Result<()> {
    for (dir_opt, children) in dirs {
        let mut folded_names: BTreeMap<String, &str> = BTreeMap::new();
        for name in children.keys() {
            let folded = name.to_ascii_lowercase();
            if let Some(prev) = folded_names.insert(folded, name.as_str()) {
                let location = dir_opt
                    .as_ref()
                    .map_or_else(|| "<root>".to_owned(), ToString::to_string);
                return Err(DvalinError::InvalidTree(format!(
                    "case-collision ambiguity in `{location}`: `{prev}` vs `{name}`"
                )));
            }
        }
    }
    Ok(())
}

fn build_snapshot_bottom_up(
    dirs: &BTreeMap<Option<CanonicalPath>, BTreeMap<String, PendingChild>>,
) -> Result<MerkleTreeSnapshot> {
    let mut ordered_dirs: Vec<Option<CanonicalPath>> = dirs.keys().cloned().collect();
    ordered_dirs.sort_by(|a, b| {
        dir_depth(b.as_ref())
            .cmp(&dir_depth(a.as_ref()))
            .then_with(|| a.cmp(b))
    });

    let mut trees = BTreeMap::new();
    let mut directory_hashes = BTreeMap::new();

    for dir_opt in ordered_dirs {
        let children = dirs
            .get(&dir_opt)
            .ok_or_else(|| DvalinError::Internal("missing directory bucket".to_owned()))?;
        let mut tree = Tree::new();

        for (name, child) in children {
            match child {
                PendingChild::Leaf(leaf) => {
                    let kind = match leaf.kind {
                        LeafKind::Blob { id, size } => EntryKind::Blob { id, size },
                        LeafKind::Symlink { target } => EntryKind::Symlink { target },
                    };
                    tree.insert(TreeEntry::new(name, kind, leaf.mode)?)?;
                }
                PendingChild::Dir => {
                    let child_dir = match &dir_opt {
                        None => CanonicalPath::parse(name)?,
                        Some(parent) => parent.join_segment(name)?,
                    };
                    let child_id = directory_hashes
                        .get(&Some(child_dir.clone()))
                        .copied()
                        .ok_or_else(|| {
                            DvalinError::Internal(format!(
                                "missing child subtree hash for `{child_dir}`"
                            ))
                        })?;
                    tree.insert(TreeEntry::new(
                        name,
                        EntryKind::Tree { id: child_id },
                        FileMode::Directory,
                    )?)?;
                }
            }
        }

        let tree_id = tree.compute_id()?;
        trees.insert(tree_id, tree);
        directory_hashes.insert(dir_opt, tree_id);
    }

    let root = directory_hashes
        .get(&None)
        .copied()
        .ok_or_else(|| DvalinError::Internal("missing root subtree hash".to_owned()))?;

    Ok(MerkleTreeSnapshot {
        root,
        trees,
        directory_hashes,
    })
}

/// Builds a canonical bottom-up Merkle tree DAG from an arbitrary-order iterator of [`LeafEntry`].
///
/// Validates:
/// - `mode` and `kind` compatibility on every leaf,
/// - no duplicate leaf paths,
/// - no file-vs-directory path conflicts (e.g., `a` and `a/b`),
/// - no ASCII case-collision ambiguity within any directory (`to_ascii_lowercase()`).
///
/// Both `root` and every subtree [`TreeId`] are strictly independent of input iteration order.
///
/// # Examples
///
/// ```
/// use dvalin_core::{
///     BlobId, CanonicalPath, FileMode, LeafEntry, LeafKind, build_merkle_tree,
/// };
///
/// let a = LeafEntry {
///     path: CanonicalPath::parse("src/lib.rs")?,
///     mode: FileMode::Regular,
///     kind: LeafKind::Blob { id: BlobId::hash_bytes(b"lib"), size: 3 },
/// };
/// let b = LeafEntry {
///     path: CanonicalPath::parse("README.md")?,
///     mode: FileMode::Regular,
///     kind: LeafKind::Blob { id: BlobId::hash_bytes(b"readme"), size: 6 },
/// };
///
/// let snap_ab = build_merkle_tree([a.clone(), b.clone()])?;
/// let snap_ba = build_merkle_tree([b, a])?;
/// assert_eq!(snap_ab.root, snap_ba.root);
/// assert_eq!(snap_ab.flatten()?.len(), 2);
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
///
/// # Errors
///
/// Returns [`DvalinError::InvalidTree`] if any entry has an incompatible mode, duplicate path,
/// file-vs-directory conflict, or case-collision ambiguity within a directory.
pub fn build_merkle_tree(
    entries: impl IntoIterator<Item = LeafEntry>,
) -> Result<MerkleTreeSnapshot> {
    let mut leaves: BTreeMap<CanonicalPath, LeafEntry> = BTreeMap::new();
    for entry in entries {
        validate_leaf_mode(&entry.path, entry.mode, entry.kind)?;
        if leaves.contains_key(&entry.path) {
            return Err(DvalinError::InvalidTree(format!(
                "duplicate path `{}` in Merkle tree input",
                entry.path
            )));
        }
        leaves.insert(entry.path.clone(), entry);
    }

    let dirs = collect_directory_buckets(leaves)?;
    check_case_collisions(&dirs)?;
    build_snapshot_bottom_up(&dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_leaf(path: &str, data: &[u8], mode: FileMode) -> Result<LeafEntry> {
        let kind = match mode {
            FileMode::Regular | FileMode::Executable => LeafKind::Blob {
                id: BlobId::hash_bytes(data),
                size: u64::try_from(data.len())
                    .map_err(|_| DvalinError::Internal("len overflow".to_owned()))?,
            },
            FileMode::Symlink => LeafKind::Symlink {
                target: BlobId::hash_bytes(data),
            },
            FileMode::Directory => LeafKind::Blob {
                id: BlobId::hash_bytes(data),
                size: 0,
            },
        };
        Ok(LeafEntry {
            path: CanonicalPath::parse(path)?,
            mode,
            kind,
        })
    }

    #[test]
    fn empty_merkle_tree_builds_canonical_empty_root() -> Result<()> {
        let snap = build_merkle_tree(Vec::<LeafEntry>::new())?;
        assert_eq!(snap.root, Tree::new().compute_id()?);
        assert_eq!(snap.subtree_hash(None), Some(snap.root));
        assert!(
            snap.subtree_hash(Some(&CanonicalPath::parse("src")?))
                .is_none()
        );
        assert!(snap.flatten()?.is_empty());
        Ok(())
    }

    #[test]
    fn merkle_tree_rejects_incompatible_modes_duplicates_conflicts_and_case_clashes() -> Result<()>
    {
        // Incompatible mode/kind
        let bad_dir_mode = LeafEntry {
            path: CanonicalPath::parse("a.txt")?,
            mode: FileMode::Directory,
            kind: LeafKind::Blob {
                id: BlobId::hash_bytes(b"a"),
                size: 1,
            },
        };
        assert!(build_merkle_tree([bad_dir_mode]).is_err());

        let bad_sym_mode = LeafEntry {
            path: CanonicalPath::parse("link")?,
            mode: FileMode::Regular,
            kind: LeafKind::Symlink {
                target: BlobId::hash_bytes(b"target"),
            },
        };
        assert!(build_merkle_tree([bad_sym_mode]).is_err());

        // Duplicate paths
        let e1 = sample_leaf("src/lib.rs", b"v1", FileMode::Regular)?;
        let e2 = sample_leaf("src/lib.rs", b"v2", FileMode::Regular)?;
        assert!(build_merkle_tree([e1, e2]).is_err());

        // File vs directory conflict (both orders)
        let f_a = sample_leaf("a", b"file", FileMode::Regular)?;
        let f_ab = sample_leaf("a/b", b"nested", FileMode::Regular)?;
        assert!(build_merkle_tree([f_a.clone(), f_ab.clone()]).is_err());
        assert!(build_merkle_tree([f_ab, f_a]).is_err());

        // Case collision in leaf names
        let upper = sample_leaf("docs/README.md", b"1", FileMode::Regular)?;
        let lower = sample_leaf("docs/readme.md", b"2", FileMode::Regular)?;
        assert!(build_merkle_tree([upper, lower]).is_err());

        // Case collision between directory and file/directory
        let dir_upper = sample_leaf("Src/main.rs", b"1", FileMode::Regular)?;
        let dir_lower = sample_leaf("src/lib.rs", b"2", FileMode::Regular)?;
        assert!(build_merkle_tree([dir_upper.clone(), dir_lower]).is_err());

        let file_lower = sample_leaf("src", b"2", FileMode::Regular)?;
        assert!(build_merkle_tree([dir_upper, file_lower]).is_err());

        Ok(())
    }

    #[test]
    fn merkle_tree_deduplicates_identical_subtrees_and_roundtrips_flatten() -> Result<()> {
        let entries = vec![
            sample_leaf("a/same.txt", b"identical", FileMode::Regular)?,
            sample_leaf("b/same.txt", b"identical", FileMode::Regular)?,
            sample_leaf("c/exec.sh", b"#!/bin/sh", FileMode::Executable)?,
            sample_leaf("c/link", b"../a/same.txt", FileMode::Symlink)?,
        ];
        let snap = build_merkle_tree(entries.clone())?;
        let dir_a = CanonicalPath::parse("a")?;
        let dir_b = CanonicalPath::parse("b")?;
        assert_eq!(
            snap.subtree_hash(Some(&dir_a)),
            snap.subtree_hash(Some(&dir_b))
        );

        let flattened = snap.flatten()?;
        assert_eq!(flattened.len(), 4);
        for entry in entries {
            assert_eq!(flattened.get(&entry.path), Some(&entry));
        }
        Ok(())
    }
}
