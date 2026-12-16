//! Immutable changeset models, WAL records, optimistic ref outcomes, and audit events.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DvalinError, Result};
use crate::hash::{ChangesetId, TreeId};
use crate::id::{ActorId, RefName, RepoId, WalSeq, WorkspaceId};
use crate::path::CanonicalPath;

const CHANGESET_CANONICAL_MAGIC: &[u8; 6] = b"DVCS\x00\x01";

/// Classification of a single path mutation recorded in a [`Changeset`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    /// Path was newly created in this changeset.
    Added,
    /// Existing path content or mode changed in this changeset.
    Modified,
    /// Path existed in the parent tree and was removed in this changeset.
    Deleted,
}

impl DeltaKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0x01,
            Self::Modified => 0x02,
            Self::Deleted => 0x03,
        }
    }
}

/// Single changed path recorded inside a [`Changeset`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PathDelta {
    /// Validated repository-relative path affected by this delta.
    pub path: CanonicalPath,
    /// Mutation kind (`Added`, `Modified`, or `Deleted`).
    pub kind: DeltaKind,
}

/// Unsigned canonical payload used to construct and hash a [`Changeset`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangesetBody {
    /// Repository owning this changeset.
    pub repo: RepoId,
    /// Parent changesets (`0` for root commit, `1` for normal commit, `>= 2` for merges).
    pub parents: Vec<ChangesetId>,
    /// Resulting canonical root directory [`TreeId`].
    pub tree: TreeId,
    /// Authoring human or agent identity.
    pub author: ActorId,
    /// Authoring timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
    /// Human/agent commit message.
    pub message: String,
    /// Canonical sorted list of path deltas relative to the primary parent.
    pub deltas: Vec<PathDelta>,
    /// Arbitrary deterministic key-value trailers (e.g., agent run ID, hook source).
    pub metadata: BTreeMap<String, String>,
}

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DvalinError::Serialization("changeset field exceeds u32::MAX".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

impl ChangesetBody {
    /// Encodes the body into canonical big-endian bytes for deterministic [`ChangesetId`] hashing.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidChangeset`] if `deltas` contains duplicate paths, or
    /// [`DvalinError::Serialization`] if counts or strings exceed `u32::MAX`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut sorted_deltas = self.deltas.clone();
        sorted_deltas.sort_by(|a, b| a.path.cmp(&b.path));

        let mut seen = BTreeSet::new();
        for delta in &sorted_deltas {
            if !seen.insert(delta.path.clone()) {
                return Err(DvalinError::InvalidChangeset(format!(
                    "duplicate path delta for `{}`",
                    delta.path
                )));
            }
        }

        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(CHANGESET_CANONICAL_MAGIC);
        push_len_prefixed_bytes(&mut buf, self.repo.as_str().as_bytes())?;

        let parent_count = u32::try_from(self.parents.len()).map_err(|_| {
            DvalinError::Serialization("changeset parent count exceeds u32::MAX".to_owned())
        })?;
        buf.extend_from_slice(&parent_count.to_be_bytes());
        for parent in &self.parents {
            buf.extend_from_slice(parent.as_bytes());
        }

        buf.extend_from_slice(self.tree.as_bytes());
        push_len_prefixed_bytes(&mut buf, self.author.as_str().as_bytes())?;
        buf.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        push_len_prefixed_bytes(&mut buf, self.message.as_bytes())?;

        let delta_count = u32::try_from(sorted_deltas.len()).map_err(|_| {
            DvalinError::Serialization("changeset delta count exceeds u32::MAX".to_owned())
        })?;
        buf.extend_from_slice(&delta_count.to_be_bytes());
        for delta in &sorted_deltas {
            buf.push(delta.kind.tag());
            push_len_prefixed_bytes(&mut buf, delta.path.as_str().as_bytes())?;
        }

        let meta_count = u32::try_from(self.metadata.len()).map_err(|_| {
            DvalinError::Serialization("changeset metadata count exceeds u32::MAX".to_owned())
        })?;
        buf.extend_from_slice(&meta_count.to_be_bytes());
        for (key, value) in &self.metadata {
            push_len_prefixed_bytes(&mut buf, key.as_bytes())?;
            push_len_prefixed_bytes(&mut buf, value.as_bytes())?;
        }

        Ok(buf)
    }
}

/// Content-addressed immutable changeset stored in the server WAL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changeset {
    /// Deterministic BLAKE3 digest computed from the canonical body.
    pub id: ChangesetId,
    /// Repository owning this changeset.
    pub repo: RepoId,
    /// Ordered parent changeset identifiers.
    pub parents: Vec<ChangesetId>,
    /// Resulting canonical root [`TreeId`].
    pub tree: TreeId,
    /// Authoring human or agent identity.
    pub author: ActorId,
    /// Authoring timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
    /// Commit message.
    pub message: String,
    /// Canonical path-sorted deltas relative to the primary parent.
    pub deltas: Vec<PathDelta>,
    /// Deterministic key-value metadata map.
    pub metadata: BTreeMap<String, String>,
}

impl Changeset {
    /// Constructs a [`Changeset`], sorting `deltas` canonically and computing its [`ChangesetId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidChangeset`] if duplicate path deltas exist, or
    /// [`DvalinError::Serialization`] if field lengths exceed canonical bounds.
    pub fn from_body(mut body: ChangesetBody) -> Result<Self> {
        body.deltas.sort_by(|a, b| a.path.cmp(&b.path));
        let canonical = body.canonical_bytes()?;
        let id = ChangesetId::hash_canonical(&canonical);
        Ok(Self {
            id,
            repo: body.repo,
            parents: body.parents,
            tree: body.tree,
            author: body.author,
            timestamp_ms: body.timestamp_ms,
            message: body.message,
            deltas: body.deltas,
            metadata: body.metadata,
        })
    }

    /// Recomputes the canonical [`ChangesetId`] and verifies it matches `self.id`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::HashMismatch`] if `self.id` does not match the canonical hash,
    /// or [`DvalinError::InvalidChangeset`] / [`DvalinError::Serialization`] on invalid fields.
    pub fn verify_id(&self) -> Result<()> {
        let body = ChangesetBody {
            repo: self.repo.clone(),
            parents: self.parents.clone(),
            tree: self.tree,
            author: self.author.clone(),
            timestamp_ms: self.timestamp_ms,
            message: self.message.clone(),
            deltas: self.deltas.clone(),
            metadata: self.metadata.clone(),
        };
        let expected = ChangesetId::hash_canonical(&body.canonical_bytes()?);
        if expected != self.id {
            return Err(DvalinError::HashMismatch {
                expected: expected.to_hex(),
                actual: self.id.to_hex(),
            });
        }
        Ok(())
    }
}

/// A persisted [`Changeset`] paired with its monotonically assigned WAL sequence number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredChangeset {
    /// Append-only WAL sequence number assigned by `MetadataStore`.
    pub seq: WalSeq,
    /// Persisted changeset record.
    pub changeset: Changeset,
}

/// Mutable branch/ref head pointer stored with an optimistic concurrency version counter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefRecord {
    /// Repository owning this reference.
    pub repo: RepoId,
    /// Validated reference name (e.g., `refs/heads/main`).
    pub name: RefName,
    /// Target changeset head pointed to by this reference.
    pub target: ChangesetId,
    /// Monotonically incremented optimistic concurrency version.
    pub version: u64,
    /// Last update timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
}

/// Outcome of an optimistic compare-and-swap reference update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CasRefOutcome {
    /// Reference transitioned atomically to the new target changeset.
    Updated {
        /// Resulting reference record after the atomic update.
        record: RefRecord,
    },
    /// Compare-and-swap precondition failed because another writer moved the reference.
    Conflict {
        /// Current observed reference state, or `None` if the ref did not exist.
        current: Option<RefRecord>,
    },
}

/// Single changeset attribution entry returned by path blame/history queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameEntry {
    /// WAL sequence number of the touching changeset.
    pub seq: WalSeq,
    /// Changeset digest.
    pub changeset_id: ChangesetId,
    /// Authoring human or agent identity.
    pub author: ActorId,
    /// Timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
    /// Path delta kind at that changeset.
    pub kind: DeltaKind,
    /// Commit message summary.
    pub message: String,
}

/// Lease record tracking an active Copy-on-Write workspace on a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceLease {
    /// Unique workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Repository identifier checked out into this workspace.
    pub repo: RepoId,
    /// Owning human or agent identity.
    pub owner: ActorId,
    /// Base changeset checked out when the workspace was materialized.
    pub base_changeset: ChangesetId,
    /// Sparse path prefixes restricting materialized subtrees (empty means full tree).
    pub sparse_prefixes: Vec<CanonicalPath>,
    /// Host-local root directory path for this workspace.
    pub root_path: String,
    /// Lease creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: i64,
    /// Most recent heartbeat/activity timestamp in milliseconds since Unix epoch.
    pub last_seen_ms: i64,
}

/// Unsequenced security or ref-mutation audit event submitted to `MetadataStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditEvent {
    /// Optional repository associated with the event.
    pub repo: Option<RepoId>,
    /// Authenticated actor identity performing the action.
    pub actor: ActorId,
    /// Canonical action name (e.g., `ref.cas`, `token.issue`, `forge.revert`).
    pub action: String,
    /// Structured JSON payload describing event parameters and outcome.
    pub detail_json: String,
    /// Event timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
}

/// Append-only tamper-evident audit log entry returned by `MetadataStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Monotonically increasing WAL sequence number.
    pub seq: WalSeq,
    /// Optional repository associated with the event.
    pub repo: Option<RepoId>,
    /// Authenticated actor identity.
    pub actor: ActorId,
    /// Canonical action name.
    pub action: String,
    /// Structured JSON details.
    pub detail_json: String,
    /// Event timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
}
