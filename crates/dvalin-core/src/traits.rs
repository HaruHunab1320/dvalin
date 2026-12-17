//! Frozen dyn-compatible trait boundaries for CAS, cold storage, metadata WAL, and Copy-on-Write workspaces.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::changeset::{
    AuditEvent, BlameEntry, CasRefOutcome, Changeset, NewAuditEvent, RefRecord, StoredChangeset,
    WorkspaceLease,
};
use crate::error::Result;
use crate::hash::{BlobId, ChangesetId, ObjectId, TreeId};
use crate::id::{ActorId, RefName, RepoId, WalSeq, WorkspaceId};
use crate::path::CanonicalPath;
use crate::tree::Tree;

/// Host Copy-on-Write / projection backend used by [`WorkspaceProvider`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceBackendKind {
    /// `macOS` APFS `clonefile()` Copy-on-Write reflinks.
    MacOsClonefile,
    /// Linux `FICLONE` ioctl reflinks (XFS / Btrfs).
    LinuxFiclone,
    /// Linux `OverlayFS` (`lowerdir` + writable `upperdir`).
    LinuxOverlayFs,
    /// Portable recursive file copy fallback for unsupported filesystems.
    FallbackCopy,
}

/// Request parameters passed to [`WorkspaceProvider::materialize`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializeRequest {
    /// Unique identifier for the materialized workspace.
    pub workspace_id: WorkspaceId,
    /// Repository checked out into the workspace.
    pub repo: RepoId,
    /// Requesting human or agent identity.
    pub owner: ActorId,
    /// Base changeset being checked out.
    pub changeset: ChangesetId,
    /// Canonical root tree identifier corresponding to `changeset`.
    pub root_tree: TreeId,
    /// Optional sparse path-prefix filter restricting materialized files.
    pub sparse_prefixes: Vec<CanonicalPath>,
    /// Optional host-local destination directory hint.
    pub destination_hint: Option<String>,
}

/// Handle representing an active materialized workspace on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceHandle {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Backend that materialized this workspace.
    pub backend: WorkspaceBackendKind,
    /// Absolute or provider-scoped root path of the writable workspace tree.
    pub root_path: String,
    /// Base changeset checked out when the workspace was created.
    pub base_changeset: ChangesetId,
}

/// Classification of a local uncommitted file edit in a workspace.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyEntryKind {
    /// New file created in the writable workspace.
    Added,
    /// Existing tracked file modified in the writable workspace.
    Modified,
    /// Tracked file deleted or whiteout-marked in the writable workspace.
    Deleted,
}

/// Single dirty entry detected by `O(edited)` [`WorkspaceProvider::status`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DirtyEntry {
    /// Validated repository-relative path of the edited file.
    pub path: CanonicalPath,
    /// Edit classification (`Added`, `Modified`, or `Deleted`).
    pub kind: DirtyEntryKind,
}

/// Dirty working-tree summary returned by [`WorkspaceProvider::status`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceStatus {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Base changeset the workspace was materialized from.
    pub base_changeset: ChangesetId,
    /// Dirty entries sorted deterministically by path.
    pub dirty: Vec<DirtyEntry>,
}

/// Immutable content-addressed object store interface (`dvalin-cas`).
#[async_trait]
pub trait CasStore: Send + Sync {
    /// Stores raw file bytes after computing and verifying their [`BlobId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on I/O failure.
    async fn put_blob(&self, data: &[u8]) -> Result<BlobId>;

    /// Stores multiple raw blobs, returning matching positional [`BlobId`] digests.
    ///
    /// Implementations may execute writes concurrently and deduplicate parent-directory
    /// durability flushes while preserving strict crash safety. Default implementation falls back
    /// sequentially to [`CasStore::put_blob`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on size limit violations or
    /// I/O failures.
    async fn put_blobs_batch(&self, blobs: &[Vec<u8>]) -> Result<Vec<BlobId>> {
        let mut ids = Vec::with_capacity(blobs.len());
        for blob in blobs {
            ids.push(self.put_blob(blob).await?);
        }
        Ok(ids)
    }

    /// Reads and verifies raw file bytes for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::NotFound`](crate::DvalinError::NotFound) if missing,
    /// [`DvalinError::HashMismatch`](crate::DvalinError::HashMismatch) on corruption, or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on I/O failure.
    async fn get_blob(&self, id: &BlobId) -> Result<Vec<u8>>;

    /// Returns `true` if the blob `id` exists in the store.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn has_blob(&self, id: &BlobId) -> Result<bool>;

    /// Encodes and stores a canonical directory [`Tree`], returning its [`TreeId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Serialization`](crate::DvalinError::Serialization) or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on failure.
    async fn put_tree(&self, tree: &Tree) -> Result<TreeId>;

    /// Encodes and stores multiple canonical [`Tree`] objects, returning matching positional
    /// [`TreeId`] digests.
    ///
    /// Implementations may execute writes concurrently and deduplicate parent-directory
    /// durability flushes while preserving strict crash safety. Default implementation falls back
    /// sequentially to [`CasStore::put_tree`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Serialization`](crate::DvalinError::Serialization) or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on failure.
    async fn put_trees_batch(&self, trees: &[Tree]) -> Result<Vec<TreeId>> {
        let mut ids = Vec::with_capacity(trees.len());
        for tree in trees {
            ids.push(self.put_tree(tree).await?);
        }
        Ok(ids)
    }

    /// Fetches and decodes a canonical directory [`Tree`] by [`TreeId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::NotFound`](crate::DvalinError::NotFound),
    /// [`DvalinError::HashMismatch`](crate::DvalinError::HashMismatch), or
    /// [`DvalinError::Serialization`](crate::DvalinError::Serialization) on failure.
    async fn get_tree(&self, id: &TreeId) -> Result<Tree>;

    /// Returns `true` if `id` (blob or tree) is present in the store.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn has_object(&self, id: &ObjectId) -> Result<bool>;

    /// Checks existence for a batch of [`ObjectId`] values in matching positional order.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn has_many(&self, ids: &[ObjectId]) -> Result<Vec<bool>>;
}

/// Optional cold object-storage tier (`S3` / `R2` / `MinIO` / local mock) for [`CasStore`].
#[async_trait]
pub trait ColdStore: Send + Sync {
    /// Uploads pre-compressed zstd object bytes keyed by [`ObjectId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on upload failure.
    async fn put_object(&self, id: &ObjectId, compressed_bytes: &[u8]) -> Result<()>;

    /// Downloads pre-compressed zstd object bytes keyed by [`ObjectId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::NotFound`](crate::DvalinError::NotFound) if absent or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn get_object(&self, id: &ObjectId) -> Result<Vec<u8>>;

    /// Checks whether `id` exists in the cold tier without downloading its payload.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn head_object(&self, id: &ObjectId) -> Result<bool>;

    /// Deletes an object from the cold tier (used by reachability garbage collection).
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn delete_object(&self, id: &ObjectId) -> Result<()>;
}

/// Authoritative metadata persistence interface (`dvalin-store`, e.g., `SQLite` WAL).
#[async_trait]
pub trait MetadataStore: Send + Sync {
    /// Appends a verified [`Changeset`] to the WAL, returning its assigned [`WalSeq`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidChangeset`](crate::DvalinError::InvalidChangeset),
    /// [`DvalinError::HashMismatch`](crate::DvalinError::HashMismatch), or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on failure.
    async fn append_changeset(&self, changeset: &Changeset) -> Result<StoredChangeset>;

    /// Retrieves a stored changeset by repository and [`ChangesetId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn get_changeset(
        &self,
        repo: &RepoId,
        id: &ChangesetId,
    ) -> Result<Option<StoredChangeset>>;

    /// Walks first-parent history starting from `head`, returning up to `limit` changesets.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::NotFound`](crate::DvalinError::NotFound) or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on failure.
    async fn log_history(
        &self,
        repo: &RepoId,
        head: &ChangesetId,
        limit: usize,
    ) -> Result<Vec<StoredChangeset>>;

    /// Returns up to `limit` recent changesets touching `path` reachable from `head`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn blame_path(
        &self,
        repo: &RepoId,
        head: &ChangesetId,
        path: &CanonicalPath,
        limit: usize,
    ) -> Result<Vec<BlameEntry>>;

    /// Reads the current [`RefRecord`] for `(repo, name)`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn get_ref(&self, repo: &RepoId, name: &RefName) -> Result<Option<RefRecord>>;

    /// Lists all references in `repo` sorted by [`RefName`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn list_refs(&self, repo: &RepoId) -> Result<Vec<RefRecord>>;

    /// Atomically updates `name` from `expected` to `new_target`.
    ///
    /// Pass `expected = None` to create a new reference only if it does not yet exist.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn compare_and_swap_ref(
        &self,
        repo: &RepoId,
        name: &RefName,
        expected: Option<&ChangesetId>,
        new_target: &ChangesetId,
        updated_at_ms: i64,
    ) -> Result<CasRefOutcome>;

    /// Creates or refreshes an active [`WorkspaceLease`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn upsert_workspace_lease(&self, lease: &WorkspaceLease) -> Result<()>;

    /// Fetches a [`WorkspaceLease`] by [`WorkspaceId`].
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn get_workspace_lease(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<WorkspaceLease>>;

    /// Lists active [`WorkspaceLease`] entries for `repo`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn list_workspace_leases(&self, repo: &RepoId) -> Result<Vec<WorkspaceLease>>;

    /// Deletes a workspace lease, returning `true` if a row existed.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn delete_workspace_lease(&self, workspace_id: &WorkspaceId) -> Result<bool>;

    /// Appends a tamper-evident [`NewAuditEvent`] to the audit log.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn append_audit_event(&self, event: &NewAuditEvent) -> Result<AuditEvent>;

    /// Reads ordered [`AuditEvent`] records optionally filtered by `repo` and `after_seq`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn list_audit_events(
        &self,
        repo: Option<&RepoId>,
        after_seq: Option<WalSeq>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>>;

    /// Records ownership of `object_ids` under `repo` for per-repository `CAS` isolation.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn record_repo_objects(
        &self,
        repo: &RepoId,
        object_ids: &[ObjectId],
        recorded_at_ms: i64,
    ) -> Result<()>;

    /// Returns positional ownership flags indicating whether each object in `object_ids` belongs
    /// to `repo`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn repo_owns_objects(&self, repo: &RepoId, object_ids: &[ObjectId]) -> Result<Vec<bool>>;

    /// Marks `token_id` as revoked starting at `revoked_at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn revoke_token(
        &self,
        token_id: &str,
        revoked_at_ms: i64,
        reason: Option<&str>,
    ) -> Result<()>;

    /// Returns `true` if `token_id` has been revoked.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Storage`](crate::DvalinError::Storage) on backend failure.
    async fn is_token_revoked(&self, token_id: &str) -> Result<bool>;
}

/// Instant Copy-on-Write workspace materializer and dirty scanner (`dvalin-workspace`).
#[async_trait]
pub trait WorkspaceProvider: Send + Sync {
    /// Materializes a writable Copy-on-Write workspace tree from `cas` according to `request`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Workspace`](crate::DvalinError::Workspace),
    /// [`DvalinError::NotFound`](crate::DvalinError::NotFound), or
    /// [`DvalinError::Storage`](crate::DvalinError::Storage) on failure.
    async fn materialize(
        &self,
        request: MaterializeRequest,
        cas: &dyn CasStore,
    ) -> Result<WorkspaceHandle>;

    /// Scans edited files in `handle` in `O(edited files)` time without walking untouched subtrees.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Workspace`](crate::DvalinError::Workspace) or
    /// [`DvalinError::NotFound`](crate::DvalinError::NotFound) on failure.
    async fn status(&self, handle: &WorkspaceHandle, cas: &dyn CasStore)
    -> Result<WorkspaceStatus>;

    /// Destroys a materialized workspace and reclaims its writable overlay/clone storage.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Workspace`](crate::DvalinError::Workspace) on cleanup failure.
    async fn destroy(&self, workspace_id: &WorkspaceId) -> Result<()>;

    /// Reports the underlying OS CoW/projection strategy implemented by this provider.
    fn backend_kind(&self) -> WorkspaceBackendKind;
}
