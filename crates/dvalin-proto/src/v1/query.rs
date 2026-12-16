//! Checkout-free API-first query request and response schemas (`v1`).

use dvalin_core::{
    BlameEntry, BlobId, CanonicalPath, ChangesetId, EntryKind, FileMode, PathDelta, RepoId,
    StoredChangeset, TreeId,
};
use serde::{Deserialize, Serialize};

/// Request to read a file directly at a changeset without a local checkout (`GET /v1/query/read`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Changeset snapshot to read from.
    pub changeset: ChangesetId,
    /// Repository-relative canonical path.
    pub path: CanonicalPath,
    /// Optional byte offset for partial reads.
    pub offset: Option<u64>,
    /// Optional maximum bytes to return.
    pub limit_bytes: Option<u64>,
}

/// File contents and metadata returned by `read_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileResponse {
    /// Resolved path.
    pub path: CanonicalPath,
    /// Content digest of the file blob.
    pub blob_id: BlobId,
    /// File mode (`Regular`, `Executable`, or `Symlink`).
    pub mode: FileMode,
    /// Total uncompressed size in bytes.
    pub total_size: u64,
    /// Returned file payload bytes (UTF-8 or binary).
    pub data: Vec<u8>,
    /// True if `data` was truncated by `limit_bytes`.
    pub truncated: bool,
}

/// Request to list a directory tree at a changeset (`GET /v1/query/tree`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTreeRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Changeset snapshot.
    pub changeset: ChangesetId,
    /// Optional directory path (`None` lists repository root).
    pub directory: Option<CanonicalPath>,
    /// Whether to recurse into subdirectories.
    pub recursive: bool,
}

/// Single entry returned by `list_tree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeListingItem {
    /// Canonical relative path from repository root.
    pub path: CanonicalPath,
    /// Entry mode.
    pub mode: FileMode,
    /// Entry kind and digest.
    pub kind: EntryKind,
}

/// Directory listing response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTreeResponse {
    /// Tree digest of the listed directory.
    pub tree_id: TreeId,
    /// Entries sorted deterministically by canonical path.
    pub entries: Vec<TreeListingItem>,
}

/// Request to diff two changesets server-side (`GET /v1/query/diff`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffChangesetsRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Base changeset.
    pub base: ChangesetId,
    /// Target changeset.
    pub target: ChangesetId,
    /// Optional path prefix filter.
    pub path_prefix: Option<CanonicalPath>,
}

/// Diff summary between two changesets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffChangesetsResponse {
    /// Base root tree digest.
    pub base_tree: TreeId,
    /// Target root tree digest.
    pub target_tree: TreeId,
    /// Sorted list of changed paths between `base` and `target`.
    pub deltas: Vec<PathDelta>,
}

/// Request to walk changeset history (`GET /v1/query/history`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHistoryRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Starting changeset head.
    pub head: ChangesetId,
    /// Maximum number of entries to return.
    pub limit: usize,
}

/// Changeset history response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHistoryResponse {
    /// Ordered changesets starting from `head`.
    pub changesets: Vec<StoredChangeset>,
}

/// Request path-level attribution without walking full working trees (`GET /v1/query/blame`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlamePathRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Starting changeset head.
    pub head: ChangesetId,
    /// Target file path.
    pub path: CanonicalPath,
    /// Maximum number of entries to return.
    pub limit: usize,
}

/// Path attribution response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlamePathResponse {
    /// Attribution entries in reverse chronological order.
    pub entries: Vec<BlameEntry>,
}

/// Request affected paths and directory Merkle hashes between two changesets (`GET /v1/query/affected`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedPathsRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Base changeset (`None` compares against empty tree).
    pub base: Option<ChangesetId>,
    /// Candidate changeset.
    pub candidate: ChangesetId,
}

/// Changed directory subtree Merkle digest used by The Forge for target pruning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedSubtree {
    /// Directory path (`None` indicates root tree).
    pub directory: Option<CanonicalPath>,
    /// Directory Merkle digest in `base` (`None` if newly created).
    pub old_tree: Option<TreeId>,
    /// Directory Merkle digest in `candidate` (`None` if deleted).
    pub new_tree: Option<TreeId>,
}

/// Affected paths and changed directory Merkle hashes response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedPathsResponse {
    /// Path deltas between `base` and `candidate`.
    pub deltas: Vec<PathDelta>,
    /// Changed directory subtrees with before/after Merkle digests.
    pub subtrees: Vec<AffectedSubtree>,
}
