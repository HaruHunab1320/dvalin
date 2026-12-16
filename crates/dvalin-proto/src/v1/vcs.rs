//! Server-side commit, 3-way merge, rebase, optimistic land, and structured conflict payloads.

use dvalin_core::{
    ActorId, CanonicalPath, Changeset, ChangesetId, PathDelta, RefName, RepoId, TreeId, WalSeq,
};
use serde::{Deserialize, Serialize};

/// Request to create a new immutable changeset on the server (`POST /v1/vcs/commit`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Ordered parent changesets.
    pub parents: Vec<ChangesetId>,
    /// Resulting canonical root [`TreeId`] (whose objects must already exist in CAS).
    pub tree: TreeId,
    /// Authoring human or agent identity.
    pub author: ActorId,
    /// Commit message.
    pub message: String,
    /// Path deltas relative to the primary parent.
    pub deltas: Vec<PathDelta>,
    /// Optional reference to advance atomically alongside commit creation.
    pub update_ref: Option<RefName>,
    /// Expected prior ref target when `update_ref` is supplied (`None` requires new ref).
    pub expected_ref_target: Option<ChangesetId>,
}

/// Response returned after storing a new changeset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResponse {
    /// Newly created changeset.
    pub changeset: Changeset,
    /// Assigned append-only WAL sequence number.
    pub seq: WalSeq,
    /// Updated reference version if `update_ref` was requested and succeeded.
    pub ref_version: Option<u64>,
}

/// Line-level 3-way conflict hunk suitable for both human markers and agent resolution hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflictHunk {
    /// Inclusive 1-based starting line in common ancestor (`None` if added on both sides).
    pub base_start_line: Option<u32>,
    /// Common ancestor lines.
    pub base_lines: Vec<String>,
    /// Lines from the target/ours side.
    pub ours_lines: Vec<String>,
    /// Lines from the incoming/theirs side.
    pub theirs_lines: Vec<String>,
}

/// Classification of a tree/file-level 3-way merge conflict.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathConflictKind {
    /// Both sides modified overlapping lines in a text file.
    TextContent,
    /// Both sides added or modified a binary file differently.
    BinaryContent,
    /// Both sides added incompatible entries at the same path.
    AddAdd,
    /// One side modified a path that the other side deleted.
    ModifyDelete,
    /// One side created a directory where the other side created a file or symlink.
    FileDirectory,
}

/// Structured per-path merge conflict descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathConflict {
    /// Conflicting repository-relative path.
    pub path: CanonicalPath,
    /// Conflict classification.
    pub kind: PathConflictKind,
    /// Optional line-level hunks (`empty` for binary or structural path conflicts).
    pub hunks: Vec<MergeConflictHunk>,
}

/// Request to perform a server-side 3-way merge (`POST /v1/vcs/merge`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Common ancestor changeset (`None` triggers automatic LCA selection on server).
    pub base: Option<ChangesetId>,
    /// Target/ours changeset.
    pub ours: ChangesetId,
    /// Incoming/theirs changeset.
    pub theirs: ChangesetId,
    /// Author recorded on the resulting merge changeset.
    pub author: ActorId,
    /// Merge commit message.
    pub message: String,
    /// Optional reference to advance atomically if merge is conflict-free.
    pub target_ref: Option<RefName>,
}

/// Result of a server-side 3-way merge attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MergeResponse {
    /// Merge succeeded cleanly with zero conflicts.
    Clean {
        /// Newly created merge changeset.
        changeset: Changeset,
        /// Assigned WAL sequence number.
        seq: WalSeq,
        /// Resulting root tree digest.
        merged_tree: TreeId,
    },
    /// Merge encountered one or more path/line conflicts; no changeset was committed.
    Conflicts {
        /// Base ancestor used for the 3-way merge.
        base: ChangesetId,
        /// Structured conflict descriptors sorted by path.
        conflicts: Vec<PathConflict>,
    },
}

/// Request to rebase a changeset onto a new base changeset (`POST /v1/vcs/rebase`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebaseRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Source changeset (or stack tip) to replay.
    pub source: ChangesetId,
    /// New upstream base changeset.
    pub onto: ChangesetId,
    /// Author recorded on rebased changesets.
    pub author: ActorId,
}

/// Request to optimistically land a candidate changeset onto a target ref (`POST /v1/vcs/land`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandRequest {
    /// Target repository.
    pub repo: RepoId,
    /// Candidate changeset to land onto `target_ref`.
    pub changeset: ChangesetId,
    /// Target reference (e.g., `refs/heads/main`).
    pub target_ref: RefName,
    /// Authorizing actor identity.
    pub author: ActorId,
    /// Optional expected head for strict CAS landing (`None` allows clean server rebase).
    pub expected_head: Option<ChangesetId>,
}

/// Outcome of an optimistic landing request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LandResponse {
    /// Changeset landed cleanly onto `target_ref`.
    Landed {
        /// Resulting head changeset (either original or server-merged).
        head: ChangesetId,
        /// New optimistic reference version.
        ref_version: u64,
        /// WAL sequence number of the landed changeset.
        seq: WalSeq,
    },
    /// Landing collided with concurrent edits on `target_ref`.
    Conflicts {
        /// Observed current head changeset of `target_ref`.
        current_head: ChangesetId,
        /// Structured conflicts requiring resolution.
        conflicts: Vec<PathConflict>,
    },
}
