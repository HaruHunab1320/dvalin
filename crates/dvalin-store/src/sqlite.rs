//! Embedded `SQLite` WAL implementation of [`dvalin_core::MetadataStore`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use dvalin_core::{
    ActorId, AuditEvent, BlameEntry, CanonicalPath, CasRefOutcome, Changeset, ChangesetId,
    DeltaKind, DvalinError, MetadataStore, NewAuditEvent, PathDelta, RefName, RefRecord, RepoId,
    StoredChangeset, TreeId, WalSeq, WorkspaceId, WorkspaceLease,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

use crate::error::StoreError;
use crate::migrations::{run_migrations, schema_version};

const DEFAULT_READER_POOL_SIZE: usize = 8;
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Configuration for [`SqliteMetadataStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliteStoreConfig {
    /// Filesystem path to the `SQLite` database file.
    pub path: PathBuf,
    /// Maximum number of concurrent read connections maintained in the reader pool.
    pub reader_pool_size: usize,
    /// Per-connection `SQLite` busy timeout in milliseconds.
    pub busy_timeout_ms: u64,
}

impl SqliteStoreConfig {
    /// Creates a [`SqliteStoreConfig`] for `path` with defaults (`reader_pool_size = 8`,
    /// `busy_timeout_ms = 5000`).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            reader_pool_size: DEFAULT_READER_POOL_SIZE,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
        }
    }

    /// Overrides the bounded concurrent reader pool size.
    #[must_use]
    pub const fn with_reader_pool_size(mut self, reader_pool_size: usize) -> Self {
        self.reader_pool_size = reader_pool_size;
        self
    }

    /// Overrides the per-connection `SQLite` `busy_timeout` in milliseconds.
    #[must_use]
    pub const fn with_busy_timeout_ms(mut self, busy_timeout_ms: u64) -> Self {
        self.busy_timeout_ms = busy_timeout_ms;
        self
    }
}

struct PooledReader {
    conn: Option<Connection>,
    pool: Arc<StdMutex<Vec<Connection>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for PooledReader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take()
            && let Ok(mut guard) = self.pool.lock()
        {
            guard.push(conn);
        }
    }
}

/// Embedded `SQLite` WAL implementation of [`MetadataStore`].
///
/// Uses one serialized writer connection alongside a bounded pool of concurrent WAL readers
/// executed on `Tokio`'s blocking thread pool.
#[derive(Clone, Debug)]
pub struct SqliteMetadataStore {
    config: SqliteStoreConfig,
    writer: Arc<AsyncMutex<Connection>>,
    reader_permits: Arc<Semaphore>,
    readers: Arc<StdMutex<Vec<Connection>>>,
}

impl SqliteMetadataStore {
    /// Opens (or creates) a `SQLite` WAL metadata database, applies pragmas and schema migrations,
    /// and initializes the concurrent reader pool asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidConfig`] if `config` is invalid, [`StoreError::Sqlite`] or
    /// [`StoreError::Migration`] if opening or migrating the database fails, or
    /// [`StoreError::TaskJoin`] if the blocking initialization task fails.
    pub async fn open(config: SqliteStoreConfig) -> Result<Self, StoreError> {
        tokio::task::spawn_blocking(move || Self::open_blocking(config)).await?
    }

    /// Synchronously opens (or creates) a `SQLite` WAL metadata database and runs migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidConfig`] if `config` is invalid, or [`StoreError::Sqlite`] /
    /// [`StoreError::Migration`] if opening or migrating the database fails.
    pub fn open_blocking(config: SqliteStoreConfig) -> Result<Self, StoreError> {
        if config.reader_pool_size == 0 {
            return Err(StoreError::InvalidConfig(
                "reader_pool_size must be at least 1".to_owned(),
            ));
        }
        if config.path == Path::new(":memory:") {
            return Err(StoreError::InvalidConfig(
                "`:memory:` databases cannot share a WAL reader pool; provide a file path"
                    .to_owned(),
            ));
        }

        if let Some(parent) = config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                StoreError::InvalidConfig(format!(
                    "failed to create database directory `{}`: {err}",
                    parent.display()
                ))
            })?;
        }

        let writer_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut writer = Connection::open_with_flags(&config.path, writer_flags)?;
        configure_connection(&writer, config.busy_timeout_ms, false)?;
        run_migrations(&mut writer)?;

        let reader_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut readers = Vec::with_capacity(config.reader_pool_size);
        for _ in 0..config.reader_pool_size {
            let reader = Connection::open_with_flags(&config.path, reader_flags)?;
            configure_connection(&reader, config.busy_timeout_ms, true)?;
            readers.push(reader);
        }

        let permits = Arc::new(Semaphore::new(config.reader_pool_size));
        Ok(Self {
            config,
            writer: Arc::new(AsyncMutex::new(writer)),
            reader_permits: permits,
            readers: Arc::new(StdMutex::new(readers)),
        })
    }

    /// Returns the configuration used to open this store.
    #[must_use]
    pub const fn config(&self) -> &SqliteStoreConfig {
        &self.config
    }

    /// Queries the currently applied schema migration version using a pooled reader connection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if acquiring a reader or querying `schema_migrations` fails.
    pub async fn schema_version(&self) -> Result<i64, StoreError> {
        self.with_reader(schema_version).await
    }

    /// Queries the active `SQLite` `journal_mode` pragma using a pooled reader connection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if acquiring a reader or querying `PRAGMA journal_mode` fails.
    pub async fn journal_mode(&self) -> Result<String, StoreError> {
        self.with_reader(|conn| {
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            Ok(mode)
        })
        .await
    }

    async fn acquire_reader(&self) -> Result<PooledReader, StoreError> {
        let permit = Arc::clone(&self.reader_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Pool("reader pool semaphore closed".to_owned()))?;

        let conn = {
            let mut guard = self
                .readers
                .lock()
                .map_err(|_| StoreError::Pool("reader pool mutex poisoned".to_owned()))?;
            guard.pop().ok_or_else(|| {
                StoreError::Pool("reader pool empty despite acquired semaphore permit".to_owned())
            })?
        };

        Ok(PooledReader {
            conn: Some(conn),
            pool: Arc::clone(&self.readers),
            _permit: permit,
        })
    }

    async fn with_reader<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let reader = self.acquire_reader().await?;
        tokio::task::spawn_blocking(move || {
            let conn = reader
                .conn
                .as_ref()
                .ok_or_else(|| StoreError::Pool("missing connection in reader guard".to_owned()))?;
            op(conn)
        })
        .await?
    }

    async fn with_writer<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let mut guard = Arc::clone(&self.writer).lock_owned().await;
        tokio::task::spawn_blocking(move || op(&mut guard)).await?
    }
}

#[async_trait]
impl MetadataStore for SqliteMetadataStore {
    async fn append_changeset(
        &self,
        changeset: &Changeset,
    ) -> dvalin_core::Result<StoredChangeset> {
        changeset.verify_id()?;
        let cs = changeset.clone();
        self.with_writer(move |conn| append_changeset_sync(conn, &cs))
            .await
            .map_err(DvalinError::from)
    }

    async fn get_changeset(
        &self,
        repo: &RepoId,
        id: &ChangesetId,
    ) -> dvalin_core::Result<Option<StoredChangeset>> {
        let repo = repo.clone();
        let id = *id;
        self.with_reader(move |conn| get_changeset_sync(conn, &repo, &id))
            .await
            .map_err(DvalinError::from)
    }

    async fn log_history(
        &self,
        repo: &RepoId,
        head: &ChangesetId,
        limit: usize,
    ) -> dvalin_core::Result<Vec<StoredChangeset>> {
        let repo = repo.clone();
        let head = *head;
        self.with_reader(move |conn| log_history_sync(conn, &repo, &head, limit))
            .await
            .map_err(DvalinError::from)
    }

    async fn blame_path(
        &self,
        repo: &RepoId,
        head: &ChangesetId,
        path: &CanonicalPath,
        limit: usize,
    ) -> dvalin_core::Result<Vec<BlameEntry>> {
        let repo = repo.clone();
        let head = *head;
        let path = path.clone();
        self.with_reader(move |conn| blame_path_sync(conn, &repo, &head, &path, limit))
            .await
            .map_err(DvalinError::from)
    }

    async fn get_ref(
        &self,
        repo: &RepoId,
        name: &RefName,
    ) -> dvalin_core::Result<Option<RefRecord>> {
        let repo = repo.clone();
        let name = name.clone();
        self.with_reader(move |conn| get_ref_sync(conn, &repo, &name))
            .await
            .map_err(DvalinError::from)
    }

    async fn list_refs(&self, repo: &RepoId) -> dvalin_core::Result<Vec<RefRecord>> {
        let repo = repo.clone();
        self.with_reader(move |conn| list_refs_sync(conn, &repo))
            .await
            .map_err(DvalinError::from)
    }

    async fn compare_and_swap_ref(
        &self,
        repo: &RepoId,
        name: &RefName,
        expected: Option<&ChangesetId>,
        new_target: &ChangesetId,
        updated_at_ms: i64,
    ) -> dvalin_core::Result<CasRefOutcome> {
        let repo = repo.clone();
        let name = name.clone();
        let expected = expected.copied();
        let new_target = *new_target;
        self.with_writer(move |conn| {
            compare_and_swap_ref_sync(
                conn,
                &repo,
                &name,
                expected.as_ref(),
                &new_target,
                updated_at_ms,
            )
        })
        .await
        .map_err(DvalinError::from)
    }

    async fn upsert_workspace_lease(&self, lease: &WorkspaceLease) -> dvalin_core::Result<()> {
        let lease = lease.clone();
        self.with_writer(move |conn| upsert_workspace_lease_sync(conn, &lease))
            .await
            .map_err(DvalinError::from)
    }

    async fn get_workspace_lease(
        &self,
        workspace_id: &WorkspaceId,
    ) -> dvalin_core::Result<Option<WorkspaceLease>> {
        let workspace_id = workspace_id.clone();
        self.with_reader(move |conn| get_workspace_lease_sync(conn, &workspace_id))
            .await
            .map_err(DvalinError::from)
    }

    async fn list_workspace_leases(
        &self,
        repo: &RepoId,
    ) -> dvalin_core::Result<Vec<WorkspaceLease>> {
        let repo = repo.clone();
        self.with_reader(move |conn| list_workspace_leases_sync(conn, &repo))
            .await
            .map_err(DvalinError::from)
    }

    async fn delete_workspace_lease(
        &self,
        workspace_id: &WorkspaceId,
    ) -> dvalin_core::Result<bool> {
        let workspace_id = workspace_id.clone();
        self.with_writer(move |conn| delete_workspace_lease_sync(conn, &workspace_id))
            .await
            .map_err(DvalinError::from)
    }

    async fn append_audit_event(&self, event: &NewAuditEvent) -> dvalin_core::Result<AuditEvent> {
        let event = event.clone();
        self.with_writer(move |conn| append_audit_event_sync(conn, &event))
            .await
            .map_err(DvalinError::from)
    }

    async fn list_audit_events(
        &self,
        repo: Option<&RepoId>,
        after_seq: Option<WalSeq>,
        limit: usize,
    ) -> dvalin_core::Result<Vec<AuditEvent>> {
        let repo = repo.cloned();
        self.with_reader(move |conn| list_audit_events_sync(conn, repo.as_ref(), after_seq, limit))
            .await
            .map_err(DvalinError::from)
    }
}

fn configure_connection(
    conn: &Connection,
    busy_timeout_ms: u64,
    read_only: bool,
) -> Result<(), StoreError> {
    let pragmas = format!(
        "PRAGMA busy_timeout = {busy_timeout_ms};
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;"
    );
    conn.execute_batch(&pragmas)?;
    if read_only {
        conn.execute_batch("PRAGMA query_only = ON;")?;
    }
    Ok(())
}

const SELECT_CHANGESET_SQL: &str = "
SELECT seq, repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json
FROM changesets
WHERE repo = ?1 AND changeset_id = ?2";

struct RawChangesetRow {
    seq: i64,
    repo: String,
    changeset_id: String,
    parents_json: String,
    tree_id: String,
    author: String,
    timestamp_ms: i64,
    message: String,
    deltas_json: String,
    metadata_json: String,
}

impl RawChangesetRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            repo: row.get(1)?,
            changeset_id: row.get(2)?,
            parents_json: row.get(3)?,
            tree_id: row.get(4)?,
            author: row.get(5)?,
            timestamp_ms: row.get(6)?,
            message: row.get(7)?,
            deltas_json: row.get(8)?,
            metadata_json: row.get(9)?,
        })
    }

    fn into_stored(self) -> Result<StoredChangeset, StoreError> {
        let seq = seq_to_wal_seq(self.seq)?;
        let repo = RepoId::parse(&self.repo)?;
        let id = ChangesetId::from_hex(&self.changeset_id)?;
        let parents: Vec<ChangesetId> = serde_json::from_str(&self.parents_json)?;
        let tree = TreeId::from_hex(&self.tree_id)?;
        let author = ActorId::parse(&self.author)?;
        let deltas: Vec<PathDelta> = serde_json::from_str(&self.deltas_json)?;
        let metadata: BTreeMap<String, String> = serde_json::from_str(&self.metadata_json)?;

        Ok(StoredChangeset {
            seq,
            changeset: Changeset {
                id,
                repo,
                parents,
                tree,
                author,
                timestamp_ms: self.timestamp_ms,
                message: self.message,
                deltas,
                metadata,
            },
        })
    }
}

fn seq_to_wal_seq(raw_seq: i64) -> Result<WalSeq, StoreError> {
    if raw_seq <= 0 {
        return Err(StoreError::CorruptData(format!(
            "WAL sequence must be positive, got {raw_seq}"
        )));
    }
    let seq = u64::try_from(raw_seq)
        .map_err(|_| StoreError::CorruptData(format!("invalid WAL sequence {raw_seq}")))?;
    Ok(WalSeq(seq))
}

const fn delta_kind_to_str(kind: DeltaKind) -> &'static str {
    match kind {
        DeltaKind::Added => "added",
        DeltaKind::Modified => "modified",
        DeltaKind::Deleted => "deleted",
    }
}

fn parse_delta_kind(raw: &str) -> Result<DeltaKind, StoreError> {
    match raw {
        "added" => Ok(DeltaKind::Added),
        "modified" => Ok(DeltaKind::Modified),
        "deleted" => Ok(DeltaKind::Deleted),
        _ => Err(StoreError::CorruptData(format!(
            "invalid delta kind `{raw}`"
        ))),
    }
}

fn append_changeset_sync(
    conn: &mut Connection,
    changeset: &Changeset,
) -> Result<StoredChangeset, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let repo_str = changeset.repo.as_str();
    let cs_hex = changeset.id.to_hex();

    if let Some(existing) = tx
        .query_row(
            SELECT_CHANGESET_SQL,
            params![repo_str, &cs_hex],
            RawChangesetRow::from_row,
        )
        .optional()?
    {
        let stored = existing.into_stored()?;
        tx.commit()?;
        return Ok(stored);
    }

    let parents_json = serde_json::to_string(&changeset.parents)?;
    let tree_hex = changeset.tree.to_hex();
    let deltas_json = serde_json::to_string(&changeset.deltas)?;
    let metadata_json = serde_json::to_string(&changeset.metadata)?;

    tx.execute(
        "INSERT INTO changesets (
            repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            repo_str,
            &cs_hex,
            &parents_json,
            &tree_hex,
            changeset.author.as_str(),
            changeset.timestamp_ms,
            &changeset.message,
            &deltas_json,
            &metadata_json,
        ],
    )?;

    let raw_seq = tx.last_insert_rowid();
    let wal_seq = seq_to_wal_seq(raw_seq)?;

    if !changeset.deltas.is_empty() {
        let mut path_stmt = tx.prepare_cached(
            "INSERT INTO changeset_paths (seq, repo, path, kind) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for delta in &changeset.deltas {
            path_stmt.execute(params![
                raw_seq,
                repo_str,
                delta.path.as_str(),
                delta_kind_to_str(delta.kind),
            ])?;
        }
    }

    tx.commit()?;
    Ok(StoredChangeset {
        seq: wal_seq,
        changeset: changeset.clone(),
    })
}

fn get_changeset_sync(
    conn: &Connection,
    repo: &RepoId,
    id: &ChangesetId,
) -> Result<Option<StoredChangeset>, StoreError> {
    let mut stmt = conn.prepare_cached(SELECT_CHANGESET_SQL)?;
    let raw = stmt
        .query_row(
            params![repo.as_str(), id.to_hex()],
            RawChangesetRow::from_row,
        )
        .optional()?;
    raw.map(RawChangesetRow::into_stored).transpose()
}

fn log_history_sync(
    conn: &Connection,
    repo: &RepoId,
    head: &ChangesetId,
    limit: usize,
) -> Result<Vec<StoredChangeset>, StoreError> {
    let mut stmt = conn.prepare_cached(SELECT_CHANGESET_SQL)?;

    if limit == 0 {
        let head_row = stmt
            .query_row(
                params![repo.as_str(), head.to_hex()],
                RawChangesetRow::from_row,
            )
            .optional()?;
        match head_row {
            Some(row) => {
                let _ = row.into_stored()?;
                return Ok(Vec::new());
            }
            None => {
                return Err(StoreError::NotFound {
                    entity: "changeset".to_owned(),
                    key: head.to_hex(),
                });
            }
        }
    }

    let mut out = Vec::with_capacity(limit.min(1024));
    let mut visited = HashSet::new();
    let mut current = *head;

    while out.len() < limit {
        if !visited.insert(current) {
            break;
        }

        let raw = stmt
            .query_row(
                params![repo.as_str(), current.to_hex()],
                RawChangesetRow::from_row,
            )
            .optional()?;

        let Some(row) = raw else {
            if out.is_empty() {
                return Err(StoreError::NotFound {
                    entity: "changeset".to_owned(),
                    key: head.to_hex(),
                });
            }
            break;
        };

        let stored = row.into_stored()?;
        let next_parent = stored.changeset.parents.first().copied();
        out.push(stored);

        match next_parent {
            Some(parent_id) => current = parent_id,
            None => break,
        }
    }

    Ok(out)
}

#[derive(Clone, Debug)]
struct AncestorNode {
    seq: i64,
    changeset_id: ChangesetId,
    parents: Vec<ChangesetId>,
    author: ActorId,
    timestamp_ms: i64,
    message: String,
}

impl PartialEq for AncestorNode {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq
            && self.timestamp_ms == other.timestamp_ms
            && self.changeset_id == other.changeset_id
    }
}

impl Eq for AncestorNode {}

impl PartialOrd for AncestorNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AncestorNode {
    fn cmp(&self, other: &Self) -> Ordering {
        self.seq
            .cmp(&other.seq)
            .then_with(|| self.timestamp_ms.cmp(&other.timestamp_ms))
            .then_with(|| self.changeset_id.cmp(&other.changeset_id))
    }
}

fn fetch_ancestor_node(
    stmt: &mut rusqlite::Statement<'_>,
    repo: &RepoId,
    id: &ChangesetId,
) -> Result<Option<AncestorNode>, StoreError> {
    let raw = stmt
        .query_row(params![repo.as_str(), id.to_hex()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .optional()?;

    let Some((seq, parents_json, author_raw, timestamp_ms, message)) = raw else {
        return Ok(None);
    };

    let parents: Vec<ChangesetId> = serde_json::from_str(&parents_json)?;
    let author = ActorId::parse(&author_raw)?;

    Ok(Some(AncestorNode {
        seq,
        changeset_id: *id,
        parents,
        author,
        timestamp_ms,
        message,
    }))
}

fn blame_path_sync(
    conn: &Connection,
    repo: &RepoId,
    head: &ChangesetId,
    path: &CanonicalPath,
    limit: usize,
) -> Result<Vec<BlameEntry>, StoreError> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut candidates: HashMap<i64, DeltaKind> = HashMap::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT seq, kind FROM changeset_paths WHERE repo = ?1 AND path = ?2",
        )?;
        let mut rows = stmt.query(params![repo.as_str(), path.as_str()])?;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let kind_raw: String = row.get(1)?;
            candidates.insert(seq, parse_delta_kind(&kind_raw)?);
        }
    }

    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mut lookup_stmt = conn.prepare_cached(
        "SELECT seq, parents_json, author, timestamp_ms, message
         FROM changesets
         WHERE repo = ?1 AND changeset_id = ?2",
    )?;

    let Some(head_node) = fetch_ancestor_node(&mut lookup_stmt, repo, head)? else {
        return Ok(Vec::new());
    };

    let mut visited = HashSet::new();
    visited.insert(*head);

    let mut frontier = BinaryHeap::new();
    frontier.push(head_node);

    let mut entries = Vec::with_capacity(limit.min(candidates.len()));

    while let Some(node) = frontier.pop() {
        if let Some(&kind) = candidates.get(&node.seq) {
            entries.push(BlameEntry {
                seq: seq_to_wal_seq(node.seq)?,
                changeset_id: node.changeset_id,
                author: node.author,
                timestamp_ms: node.timestamp_ms,
                kind,
                message: node.message,
            });
            if entries.len() >= limit || entries.len() >= candidates.len() {
                break;
            }
        }

        for parent_id in node.parents {
            if visited.insert(parent_id)
                && let Some(parent_node) = fetch_ancestor_node(&mut lookup_stmt, repo, &parent_id)?
            {
                frontier.push(parent_node);
            }
        }
    }

    Ok(entries)
}

struct RawRefRow {
    repo: String,
    name: String,
    target: String,
    version: i64,
    updated_at_ms: i64,
}

impl RawRefRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            repo: row.get(0)?,
            name: row.get(1)?,
            target: row.get(2)?,
            version: row.get(3)?,
            updated_at_ms: row.get(4)?,
        })
    }

    fn into_record(self) -> Result<RefRecord, StoreError> {
        let version = u64::try_from(self.version).map_err(|_| {
            StoreError::CorruptData(format!(
                "ref version must be non-negative: {}",
                self.version
            ))
        })?;
        Ok(RefRecord {
            repo: RepoId::parse(&self.repo)?,
            name: RefName::parse(&self.name)?,
            target: ChangesetId::from_hex(&self.target)?,
            version,
            updated_at_ms: self.updated_at_ms,
        })
    }
}

const SELECT_REF_SQL: &str = "
SELECT repo, name, target, version, updated_at_ms
FROM refs
WHERE repo = ?1 AND name = ?2";

fn get_ref_sync(
    conn: &Connection,
    repo: &RepoId,
    name: &RefName,
) -> Result<Option<RefRecord>, StoreError> {
    let mut stmt = conn.prepare_cached(SELECT_REF_SQL)?;
    let raw = stmt
        .query_row(params![repo.as_str(), name.as_str()], RawRefRow::from_row)
        .optional()?;
    raw.map(RawRefRow::into_record).transpose()
}

fn list_refs_sync(conn: &Connection, repo: &RepoId) -> Result<Vec<RefRecord>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT repo, name, target, version, updated_at_ms
         FROM refs
         WHERE repo = ?1
         ORDER BY name ASC",
    )?;
    let mut rows = stmt.query(params![repo.as_str()])?;
    let mut refs = Vec::new();
    while let Some(row) = rows.next()? {
        refs.push(RawRefRow::from_row(row)?.into_record()?);
    }
    Ok(refs)
}

fn compare_and_swap_ref_sync(
    conn: &mut Connection,
    repo: &RepoId,
    name: &RefName,
    expected: Option<&ChangesetId>,
    new_target: &ChangesetId,
    updated_at_ms: i64,
) -> Result<CasRefOutcome, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = tx
        .query_row(
            SELECT_REF_SQL,
            params![repo.as_str(), name.as_str()],
            RawRefRow::from_row,
        )
        .optional()?
        .map(RawRefRow::into_record)
        .transpose()?;

    match (expected, current) {
        (None, None) => {
            tx.execute(
                "INSERT INTO refs (repo, name, target, version, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    repo.as_str(),
                    name.as_str(),
                    new_target.to_hex(),
                    1_i64,
                    updated_at_ms,
                ],
            )?;
            tx.commit()?;
            Ok(CasRefOutcome::Updated {
                record: RefRecord {
                    repo: repo.clone(),
                    name: name.clone(),
                    target: *new_target,
                    version: 1,
                    updated_at_ms,
                },
            })
        }
        (None, Some(existing)) => {
            tx.commit()?;
            Ok(CasRefOutcome::Conflict {
                current: Some(existing),
            })
        }
        (Some(expected_id), Some(existing)) if existing.target == *expected_id => {
            let next_version = existing
                .version
                .checked_add(1)
                .ok_or_else(|| StoreError::CorruptData("ref version overflow".to_owned()))?;
            let next_version_i64 = i64::try_from(next_version).map_err(|_| {
                StoreError::CorruptData("ref version exceeds SQLite integer bounds".to_owned())
            })?;
            tx.execute(
                "UPDATE refs
                 SET target = ?1, version = ?2, updated_at_ms = ?3
                 WHERE repo = ?4 AND name = ?5",
                params![
                    new_target.to_hex(),
                    next_version_i64,
                    updated_at_ms,
                    repo.as_str(),
                    name.as_str(),
                ],
            )?;
            tx.commit()?;
            Ok(CasRefOutcome::Updated {
                record: RefRecord {
                    repo: repo.clone(),
                    name: name.clone(),
                    target: *new_target,
                    version: next_version,
                    updated_at_ms,
                },
            })
        }
        (Some(_), current) => {
            tx.commit()?;
            Ok(CasRefOutcome::Conflict { current })
        }
    }
}

struct RawWorkspaceRow {
    workspace_id: String,
    repo: String,
    owner: String,
    base_changeset: String,
    sparse_prefixes_json: String,
    root_path: String,
    created_at_ms: i64,
    last_seen_ms: i64,
}

impl RawWorkspaceRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            workspace_id: row.get(0)?,
            repo: row.get(1)?,
            owner: row.get(2)?,
            base_changeset: row.get(3)?,
            sparse_prefixes_json: row.get(4)?,
            root_path: row.get(5)?,
            created_at_ms: row.get(6)?,
            last_seen_ms: row.get(7)?,
        })
    }

    fn into_lease(self) -> Result<WorkspaceLease, StoreError> {
        let sparse_prefixes: Vec<CanonicalPath> = serde_json::from_str(&self.sparse_prefixes_json)?;
        Ok(WorkspaceLease {
            workspace_id: WorkspaceId::parse(&self.workspace_id)?,
            repo: RepoId::parse(&self.repo)?,
            owner: ActorId::parse(&self.owner)?,
            base_changeset: ChangesetId::from_hex(&self.base_changeset)?,
            sparse_prefixes,
            root_path: self.root_path,
            created_at_ms: self.created_at_ms,
            last_seen_ms: self.last_seen_ms,
        })
    }
}

fn upsert_workspace_lease_sync(
    conn: &mut Connection,
    lease: &WorkspaceLease,
) -> Result<(), StoreError> {
    let sparse_prefixes_json = serde_json::to_string(&lease.sparse_prefixes)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO workspaces (
            workspace_id, repo, owner, base_changeset, sparse_prefixes_json, root_path, created_at_ms, last_seen_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ON CONFLICT(workspace_id) DO UPDATE SET
            repo = excluded.repo,
            owner = excluded.owner,
            base_changeset = excluded.base_changeset,
            sparse_prefixes_json = excluded.sparse_prefixes_json,
            root_path = excluded.root_path,
            created_at_ms = excluded.created_at_ms,
            last_seen_ms = excluded.last_seen_ms",
        params![
            lease.workspace_id.as_str(),
            lease.repo.as_str(),
            lease.owner.as_str(),
            lease.base_changeset.to_hex(),
            &sparse_prefixes_json,
            &lease.root_path,
            lease.created_at_ms,
            lease.last_seen_ms,
        ],
    )?;
    tx.commit()?;
    Ok(())
}

fn get_workspace_lease_sync(
    conn: &Connection,
    workspace_id: &WorkspaceId,
) -> Result<Option<WorkspaceLease>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT workspace_id, repo, owner, base_changeset, sparse_prefixes_json, root_path, created_at_ms, last_seen_ms
         FROM workspaces
         WHERE workspace_id = ?1",
    )?;
    let raw = stmt
        .query_row(params![workspace_id.as_str()], RawWorkspaceRow::from_row)
        .optional()?;
    raw.map(RawWorkspaceRow::into_lease).transpose()
}

fn list_workspace_leases_sync(
    conn: &Connection,
    repo: &RepoId,
) -> Result<Vec<WorkspaceLease>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT workspace_id, repo, owner, base_changeset, sparse_prefixes_json, root_path, created_at_ms, last_seen_ms
         FROM workspaces
         WHERE repo = ?1
         ORDER BY workspace_id ASC",
    )?;
    let mut rows = stmt.query(params![repo.as_str()])?;
    let mut leases = Vec::new();
    while let Some(row) = rows.next()? {
        leases.push(RawWorkspaceRow::from_row(row)?.into_lease()?);
    }
    Ok(leases)
}

fn delete_workspace_lease_sync(
    conn: &mut Connection,
    workspace_id: &WorkspaceId,
) -> Result<bool, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "DELETE FROM workspaces WHERE workspace_id = ?1",
        params![workspace_id.as_str()],
    )?;
    tx.commit()?;
    Ok(changed > 0)
}

struct RawAuditRow {
    seq: i64,
    repo: Option<String>,
    actor: String,
    action: String,
    detail_json: String,
    timestamp_ms: i64,
}

impl RawAuditRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            repo: row.get(1)?,
            actor: row.get(2)?,
            action: row.get(3)?,
            detail_json: row.get(4)?,
            timestamp_ms: row.get(5)?,
        })
    }

    fn into_event(self) -> Result<AuditEvent, StoreError> {
        let repo = self.repo.as_deref().map(RepoId::parse).transpose()?;
        Ok(AuditEvent {
            seq: seq_to_wal_seq(self.seq)?,
            repo,
            actor: ActorId::parse(&self.actor)?,
            action: self.action,
            detail_json: self.detail_json,
            timestamp_ms: self.timestamp_ms,
        })
    }
}

fn append_audit_event_sync(
    conn: &mut Connection,
    event: &NewAuditEvent,
) -> Result<AuditEvent, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO audit_log (repo, actor, action, detail_json, timestamp_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            event.repo.as_ref().map(RepoId::as_str),
            event.actor.as_str(),
            &event.action,
            &event.detail_json,
            event.timestamp_ms,
        ],
    )?;
    let raw_seq = tx.last_insert_rowid();
    let seq = seq_to_wal_seq(raw_seq)?;
    tx.commit()?;

    Ok(AuditEvent {
        seq,
        repo: event.repo.clone(),
        actor: event.actor.clone(),
        action: event.action.clone(),
        detail_json: event.detail_json.clone(),
        timestamp_ms: event.timestamp_ms,
    })
}

fn collect_audit_rows(mut rows: rusqlite::Rows<'_>) -> Result<Vec<AuditEvent>, StoreError> {
    let mut events = Vec::new();
    while let Some(row) = rows.next()? {
        events.push(RawAuditRow::from_row(row)?.into_event()?);
    }
    Ok(events)
}

fn list_audit_events_sync(
    conn: &Connection,
    repo: Option<&RepoId>,
    after_seq: Option<WalSeq>,
    limit: usize,
) -> Result<Vec<AuditEvent>, StoreError> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let after_seq_i64 = match after_seq {
        Some(WalSeq(seq)) => match i64::try_from(seq) {
            Ok(val) => Some(val),
            Err(_) => return Ok(Vec::new()),
        },
        None => None,
    };

    match (repo, after_seq_i64) {
        (None, None) => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, repo, actor, action, detail_json, timestamp_ms
                 FROM audit_log
                 ORDER BY seq ASC
                 LIMIT ?1",
            )?;
            let rows = stmt.query(params![sql_limit])?;
            collect_audit_rows(rows)
        }
        (None, Some(after)) => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, repo, actor, action, detail_json, timestamp_ms
                 FROM audit_log
                 WHERE seq > ?1
                 ORDER BY seq ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query(params![after, sql_limit])?;
            collect_audit_rows(rows)
        }
        (Some(repo_id), None) => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, repo, actor, action, detail_json, timestamp_ms
                 FROM audit_log
                 WHERE repo = ?1
                 ORDER BY seq ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query(params![repo_id.as_str(), sql_limit])?;
            collect_audit_rows(rows)
        }
        (Some(repo_id), Some(after)) => {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, repo, actor, action, detail_json, timestamp_ms
                 FROM audit_log
                 WHERE repo = ?1 AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query(params![repo_id.as_str(), after, sql_limit])?;
            collect_audit_rows(rows)
        }
    }
}
