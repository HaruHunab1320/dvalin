//! Hot online `SQLite` WAL backup, verification, atomic restore, and repository discovery.
//!
//! Uses `SQLite`'s online backup API (`rusqlite::backup::Backup`) to snapshot a live WAL-mode
//! [`SqliteMetadataStore`] without blocking concurrent readers or writers, verifies snapshot
//! integrity via `PRAGMA integrity_check`, and atomically swaps staged backups onto targets.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use dvalin_core::{
    ActorId, Changeset, ChangesetId, DvalinError, PathDelta, RepoId, StoredChangeset, TreeId,
    WalSeq,
};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::migrations::schema_version;
use crate::sqlite::{SqliteMetadataStore, SqliteStoreConfig};

const BACKUP_PAGES_PER_STEP: i32 = 256;
const BACKUP_STEP_PAUSE: Duration = Duration::from_millis(1);
const BACKUP_BUSY_PAUSE: Duration = Duration::from_millis(5);
const MAX_BACKUP_BUSY_RETRIES: usize = 2_000;
const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Summary returned by [`backup_sqlite_hot`], [`backup_sqlite_path`], and [`verify_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReport {
    /// Path to the `SQLite` database that was backed up (or verified).
    pub source_path: PathBuf,
    /// Path to the verified `SQLite` backup file.
    pub backup_path: PathBuf,
    /// On-disk byte size of the backup file.
    pub bytes: u64,
    /// Highest applied schema migration version recorded in the backup.
    pub schema_version: i64,
    /// `true` when `PRAGMA integrity_check` returned `"ok"`.
    pub integrity_ok: bool,
}

/// Summary returned by [`restore_sqlite_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Verified backup file path restored from.
    pub backup_path: PathBuf,
    /// Restored target database path.
    pub target_path: PathBuf,
    /// Schema migration version observed after reopening the restored WAL store.
    pub schema_version: i64,
    /// `true` when backup verification and WAL reopen succeeded.
    pub integrity_ok: bool,
}

struct TempPathGuard {
    path: PathBuf,
    armed: bool,
}

impl TempPathGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(sidecar_path(&self.path, "-wal"));
            let _ = fs::remove_file(sidecar_path(&self.path, "-shm"));
            let _ = fs::remove_file(sidecar_path(&self.path, "-journal"));
        }
    }
}

fn storage_io_err(context: &str, path: &Path, err: &io::Error) -> StoreError {
    StoreError::Core(DvalinError::Storage(format!(
        "{context} `{}`: {err}",
        path.display()
    )))
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn ensure_parent_dir(path: &Path) -> Result<&Path, StoreError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| storage_io_err("create parent dir", parent, &err))?;
    Ok(parent)
}

fn create_staged_temp_file(dest_path: &Path) -> Result<TempPathGuard, StoreError> {
    let parent = ensure_parent_dir(dest_path)?;
    let stem = dest_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sqlite");
    let pid = std::process::id();

    for _ in 0..32 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{stem}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_file) => return Ok(TempPathGuard::new(candidate)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(storage_io_err("create staged temp file", &candidate, &err)),
        }
    }

    Err(StoreError::Core(DvalinError::Storage(format!(
        "exhausted unique temp filenames next to `{}`",
        dest_path.display()
    ))))
}

fn sync_file_and_parent(file_path: &Path) -> Result<(), StoreError> {
    let file = File::open(file_path)
        .map_err(|err| storage_io_err("open file for sync", file_path, &err))?;
    file.sync_all()
        .map_err(|err| storage_io_err("sync file", file_path, &err))?;
    if let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir_handle) = File::open(parent)
    {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

fn remove_sidecar_if_exists(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(storage_io_err("remove stale SQLite sidecar", path, &err)),
    }
}

fn check_integrity(conn: &Connection, db_path: &Path) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let mut rows = stmt.query([])?;
    let mut messages = Vec::new();
    while let Some(row) = rows.next()? {
        let msg: String = row.get(0)?;
        messages.push(msg);
    }

    if messages.len() == 1 && messages[0].eq_ignore_ascii_case("ok") {
        return Ok(());
    }

    Err(StoreError::CorruptData(format!(
        "SQLite integrity check failed for `{}`: {}",
        db_path.display(),
        messages.join("; ")
    )))
}

fn open_source_reader(db_path: &Path) -> Result<Connection, StoreError> {
    let read_write_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(db_path, read_write_flags) {
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};
             PRAGMA query_only = ON;"
        ))?;
        Ok(conn)
    } else {
        let read_only_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, read_only_flags)?;
        conn.execute_batch(&format!("PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};"))?;
        Ok(conn)
    }
}

fn run_online_backup_loop(
    src_conn: &Connection,
    dst_conn: &mut Connection,
) -> Result<(), StoreError> {
    let backup = Backup::new(src_conn, dst_conn)?;
    let mut busy_retries = 0usize;

    loop {
        match backup.step(BACKUP_PAGES_PER_STEP)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {
                busy_retries = 0;
                thread::sleep(BACKUP_STEP_PAUSE);
            }
            StepResult::Busy | StepResult::Locked => {
                busy_retries += 1;
                if busy_retries > MAX_BACKUP_BUSY_RETRIES {
                    return Err(StoreError::Pool(
                        "SQLite hot backup exceeded busy/locked retry budget".to_owned(),
                    ));
                }
                thread::sleep(BACKUP_BUSY_PAUSE);
            }
            _ => {
                thread::sleep(BACKUP_STEP_PAUSE);
            }
        }
    }
}

fn backup_sqlite_path_blocking(
    db_path: &Path,
    dest_path: &Path,
) -> Result<BackupReport, StoreError> {
    if db_path == Path::new(":memory:") || dest_path == Path::new(":memory:") {
        return Err(StoreError::InvalidConfig(
            "`:memory:` paths cannot be used for filesystem backups".to_owned(),
        ));
    }
    if !db_path.is_file() {
        return Err(StoreError::NotFound {
            entity: "sqlite_db".to_owned(),
            key: db_path.display().to_string(),
        });
    }

    let mut tmp_guard = create_staged_temp_file(dest_path)?;
    let version = {
        let src_conn = open_source_reader(db_path)?;
        let dst_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut dst_conn = Connection::open_with_flags(tmp_guard.path(), dst_flags)?;
        dst_conn.execute_batch(&format!("PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};"))?;

        run_online_backup_loop(&src_conn, &mut dst_conn)?;
        check_integrity(&dst_conn, tmp_guard.path())?;
        schema_version(&dst_conn)?
    };

    remove_sidecar_if_exists(&sidecar_path(tmp_guard.path(), "-wal"))?;
    remove_sidecar_if_exists(&sidecar_path(tmp_guard.path(), "-shm"))?;
    remove_sidecar_if_exists(&sidecar_path(tmp_guard.path(), "-journal"))?;

    sync_file_and_parent(tmp_guard.path())?;
    fs::rename(tmp_guard.path(), dest_path)
        .map_err(|err| storage_io_err("rename verified backup into place", dest_path, &err))?;
    tmp_guard.disarm();

    if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir_handle) = File::open(parent)
    {
        let _ = dir_handle.sync_all();
    }

    let bytes = fs::metadata(dest_path)
        .map_err(|err| storage_io_err("stat backup file", dest_path, &err))?
        .len();

    Ok(BackupReport {
        source_path: db_path.to_path_buf(),
        backup_path: dest_path.to_path_buf(),
        bytes,
        schema_version: version,
        integrity_ok: true,
    })
}

fn verify_backup_blocking(backup_path: &Path) -> Result<BackupReport, StoreError> {
    if backup_path == Path::new(":memory:") {
        return Err(StoreError::InvalidConfig(
            "`:memory:` cannot be verified as a backup file".to_owned(),
        ));
    }
    if !backup_path.is_file() {
        return Err(StoreError::NotFound {
            entity: "sqlite_backup".to_owned(),
            key: backup_path.display().to_string(),
        });
    }

    let bytes = fs::metadata(backup_path)
        .map_err(|err| storage_io_err("stat backup file", backup_path, &err))?
        .len();
    if bytes == 0 {
        return Err(StoreError::CorruptData(format!(
            "SQLite backup `{}` is empty (0 bytes)",
            backup_path.display()
        )));
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(backup_path, flags)?;
    conn.execute_batch(&format!("PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};"))?;
    check_integrity(&conn, backup_path)?;
    let version = schema_version(&conn)?;

    Ok(BackupReport {
        source_path: backup_path.to_path_buf(),
        backup_path: backup_path.to_path_buf(),
        bytes,
        schema_version: version,
        integrity_ok: true,
    })
}

fn stage_restore_blocking(backup_path: &Path, target_db_path: &Path) -> Result<(), StoreError> {
    let mut tmp_guard = create_staged_temp_file(target_db_path)?;
    fs::copy(backup_path, tmp_guard.path())
        .map_err(|err| storage_io_err("stage backup copy", tmp_guard.path(), &err))?;
    sync_file_and_parent(tmp_guard.path())?;

    remove_sidecar_if_exists(&sidecar_path(target_db_path, "-wal"))?;
    remove_sidecar_if_exists(&sidecar_path(target_db_path, "-shm"))?;
    remove_sidecar_if_exists(&sidecar_path(target_db_path, "-journal"))?;

    fs::rename(tmp_guard.path(), target_db_path)
        .map_err(|err| storage_io_err("atomically replace target DB", target_db_path, &err))?;
    tmp_guard.disarm();

    if let Some(parent) = target_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir_handle) = File::open(parent)
    {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// Performs an online hot snapshot backup of a live WAL-mode [`SqliteMetadataStore`] to `dest_path`.
///
/// Opens an independent WAL reader connection against `store.config().path`, copies pages using
/// `SQLite`'s online backup API (`rusqlite::backup::Backup`), runs `PRAGMA integrity_check` on
/// the staged snapshot, calls `sync_all`, and atomically renames into `dest_path`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the source DB file does not exist, [`StoreError::CorruptData`]
/// if `PRAGMA integrity_check` fails, or [`StoreError::Sqlite`] / [`StoreError::TaskJoin`] on
/// database or runtime failures.
pub async fn backup_sqlite_hot(
    store: &SqliteMetadataStore,
    dest_path: &Path,
) -> Result<BackupReport, StoreError> {
    backup_sqlite_path(&store.config().path, dest_path).await
}

/// Performs an online hot snapshot backup of the `SQLite` database at `db_path` to `dest_path`.
///
/// Safe to invoke concurrently against a running WAL-mode `dvalind` database.
///
/// # Errors
///
/// Returns [`StoreError::InvalidConfig`] for `:memory:` paths, [`StoreError::NotFound`] if
/// `db_path` is missing, [`StoreError::CorruptData`] if snapshot verification fails, or
/// [`StoreError::Sqlite`] on database errors.
pub async fn backup_sqlite_path(
    db_path: &Path,
    dest_path: &Path,
) -> Result<BackupReport, StoreError> {
    let src = db_path.to_path_buf();
    let dst = dest_path.to_path_buf();
    tokio::task::spawn_blocking(move || backup_sqlite_path_blocking(&src, &dst)).await?
}

/// Opens `backup_path` read-only, runs `PRAGMA integrity_check`, and reads its schema version.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if `backup_path` does not exist, [`StoreError::CorruptData`] if
/// the file is empty or `PRAGMA integrity_check` does not return `"ok"`, or [`StoreError::Sqlite`]
/// on SQLite open/query errors.
pub async fn verify_backup(backup_path: &Path) -> Result<BackupReport, StoreError> {
    let path = backup_path.to_path_buf();
    tokio::task::spawn_blocking(move || verify_backup_blocking(&path)).await?
}

/// Restores `target_db_path` from a verified `SQLite` backup at `backup_path`.
///
/// Verifies `backup_path` integrity first, stages a verified copy in a temp file next to
/// `target_db_path`, removes stale `-wal`/`-shm`/`-journal` sidecars if present, atomically
/// renames onto `target_db_path`, and verifies reopening via [`SqliteMetadataStore::open`] succeeds
/// in `WAL` mode.
///
/// # Errors
///
/// Returns [`StoreError::CorruptData`] if `backup_path` fails verification or restored journal mode
/// is not `WAL`, [`StoreError::NotFound`] if `backup_path` is missing, or propagates storage and
/// migration errors.
pub async fn restore_sqlite_backup(
    backup_path: &Path,
    target_db_path: &Path,
) -> Result<RestoreReport, StoreError> {
    if target_db_path == Path::new(":memory:") {
        return Err(StoreError::InvalidConfig(
            "cannot restore into `:memory:` database".to_owned(),
        ));
    }

    let verified = verify_backup(backup_path).await?;
    if !verified.integrity_ok {
        return Err(StoreError::CorruptData(format!(
            "backup `{}` failed integrity verification",
            backup_path.display()
        )));
    }

    let src = backup_path.to_path_buf();
    let dst = target_db_path.to_path_buf();
    tokio::task::spawn_blocking(move || stage_restore_blocking(&src, &dst)).await??;

    let reopened = SqliteMetadataStore::open(SqliteStoreConfig::new(target_db_path)).await?;
    let schema_version = reopened.schema_version().await?;
    let journal_mode = reopened.journal_mode().await?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::CorruptData(format!(
            "restored database `{}` did not reopen in WAL mode (got `{journal_mode}`)",
            target_db_path.display()
        )));
    }

    Ok(RestoreReport {
        backup_path: backup_path.to_path_buf(),
        target_path: target_db_path.to_path_buf(),
        schema_version,
        integrity_ok: true,
    })
}

/// Lists all distinct [`RepoId`] values present in `refs`, `changesets`, or `workspaces` in `db_path`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if `db_path` does not exist or [`StoreError::Sqlite`] /
/// [`StoreError::Core`] on database or identifier parse errors.
pub async fn list_repos_at_path(db_path: &Path) -> Result<Vec<RepoId>, StoreError> {
    let path = db_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if !path.is_file() {
            return Err(StoreError::NotFound {
                entity: "sqlite_db".to_owned(),
                key: path.display().to_string(),
            });
        }
        let conn = open_source_reader(&path)?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT repo FROM (
                SELECT repo FROM refs
                UNION
                SELECT repo FROM changesets
                UNION
                SELECT repo FROM workspaces
            )
            ORDER BY repo ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut repos = Vec::new();
        while let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            repos.push(RepoId::parse(&raw)?);
        }
        Ok(repos)
    })
    .await?
}

struct RawChangesetRecord {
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

impl RawChangesetRecord {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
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
        if self.seq <= 0 {
            return Err(StoreError::CorruptData(format!(
                "WAL sequence must be positive, got {}",
                self.seq
            )));
        }
        let seq =
            WalSeq(u64::try_from(self.seq).map_err(|_| {
                StoreError::CorruptData(format!("invalid WAL sequence {}", self.seq))
            })?);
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

impl SqliteMetadataStore {
    /// Lists all distinct [`RepoId`] values present across `refs`, `changesets`, and `workspaces`.
    ///
    /// # Errors
    ///
    /// Propagates [`StoreError`] from [`list_repos_at_path`].
    pub async fn list_repos(&self) -> Result<Vec<RepoId>, StoreError> {
        list_repos_at_path(&self.config().path).await
    }

    /// Returns up to `limit` most recent [`StoredChangeset`] entries ordered by descending WAL `seq`.
    ///
    /// Used by online GC root discovery to preserve recently appended changesets within the WAL
    /// grace window even if they have not yet been attached to a branch ref.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`], [`StoreError::Json`], or [`StoreError::CorruptData`] on
    /// query or decoding failures.
    pub async fn recent_changesets(
        &self,
        repo: Option<&RepoId>,
        limit: usize,
    ) -> Result<Vec<StoredChangeset>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let db_path = self.config().path.clone();
        let repo_owned = repo.cloned();
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);

        tokio::task::spawn_blocking(move || {
            let conn = open_source_reader(&db_path)?;
            let mut out = Vec::new();
            if let Some(repo_id) = repo_owned {
                let mut stmt = conn.prepare(
                    "SELECT seq, repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json
                     FROM changesets
                     WHERE repo = ?1
                     ORDER BY seq DESC
                     LIMIT ?2",
                )?;
                let mut rows = stmt.query(params![repo_id.as_str(), sql_limit])?;
                while let Some(row) = rows.next()? {
                    out.push(RawChangesetRecord::from_row(row)?.into_stored()?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT seq, repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json
                     FROM changesets
                     ORDER BY seq DESC
                     LIMIT ?1",
                )?;
                let mut rows = stmt.query(params![sql_limit])?;
                while let Some(row) = rows.next()? {
                    out.push(RawChangesetRecord::from_row(row)?.into_stored()?);
                }
            }
            Ok(out)
        })
        .await?
    }

    /// Performs a hot online `SQLite` WAL backup of this store to `dest_path`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`backup_sqlite_hot`].
    pub async fn backup_hot(&self, dest_path: &Path) -> Result<BackupReport, StoreError> {
        backup_sqlite_hot(self, dest_path).await
    }
}
