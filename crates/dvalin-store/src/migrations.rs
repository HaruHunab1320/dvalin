//! Idempotent versioned `SQLite` schema migration runner for `dvalin-store`.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, TransactionBehavior, params};

use crate::error::StoreError;

/// Highest schema migration version known to this build of `dvalin-store`.
pub const LATEST_SCHEMA_VERSION: i64 = 2;

struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const V001_INITIAL_SQL: &str = r"
CREATE TABLE IF NOT EXISTS changesets (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL,
    changeset_id TEXT NOT NULL,
    parents_json TEXT NOT NULL,
    tree_id TEXT NOT NULL,
    author TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    message TEXT NOT NULL,
    deltas_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    UNIQUE(repo, changeset_id)
);

CREATE TABLE IF NOT EXISTS changeset_paths (
    seq INTEGER NOT NULL REFERENCES changesets(seq) ON DELETE CASCADE,
    repo TEXT NOT NULL,
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    PRIMARY KEY (seq, path)
);

CREATE INDEX IF NOT EXISTS idx_changeset_paths_lookup
    ON changeset_paths(repo, path, seq DESC);

CREATE TABLE IF NOT EXISTS refs (
    repo TEXT NOT NULL,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo, name)
);

CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    owner TEXT NOT NULL,
    base_changeset TEXT NOT NULL,
    sparse_prefixes_json TEXT NOT NULL,
    root_path TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workspaces_repo
    ON workspaces(repo, owner);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_repo
    ON audit_log(repo, seq);
";

const V002_SECURITY_AND_FORGE_SQL: &str = r"
CREATE TABLE IF NOT EXISTS repo_objects (
    repo TEXT NOT NULL,
    object_id TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo, object_id)
);

CREATE INDEX IF NOT EXISTS idx_repo_objects_object
    ON repo_objects(object_id, repo);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_id TEXT PRIMARY KEY,
    revoked_at_ms INTEGER NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS forge_jobs (
    job_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    status TEXT NOT NULL,
    worker_id TEXT,
    lease_id TEXT,
    lease_expires_at_ms INTEGER,
    result_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_forge_jobs_claim
    ON forge_jobs(status, lease_expires_at_ms, created_at_ms);

CREATE INDEX IF NOT EXISTS idx_forge_jobs_repo
    ON forge_jobs(repo, created_at_ms DESC);
";

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "v001_initial",
        sql: V001_INITIAL_SQL,
    },
    Migration {
        version: 2,
        name: "v002_security_and_forge",
        sql: V002_SECURITY_AND_FORGE_SQL,
    },
];

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Returns the highest applied schema migration version, or `0` if uninitialized.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if querying `SQLite` system catalogs fails, or
/// [`StoreError::Migration`] if the stored migration version is negative.
pub fn schema_version(conn: &Connection) -> Result<i64, StoreError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'
        )",
        [],
        |row| row.get(0),
    )?;
    if !table_exists {
        return Ok(0);
    }

    let version: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 0 {
        return Err(StoreError::Migration {
            version,
            reason: "recorded schema migration version must be non-negative".to_owned(),
        });
    }

    Ok(version)
}

/// Applies any unapplied schema migrations idempotently inside an `IMMEDIATE` transaction.
///
/// Returns the resulting schema version after all migrations complete.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] on `SQLite` errors, or [`StoreError::Migration`] if the
/// database contains an unrecognized version or a migration script fails.
pub fn run_migrations(conn: &mut Connection) -> Result<i64, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );",
    )?;

    let mut applied = BTreeSet::new();
    {
        let mut stmt = tx.prepare("SELECT version FROM schema_migrations ORDER BY version ASC")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let version: i64 = row.get(0)?;
            if !(1..=LATEST_SCHEMA_VERSION).contains(&version) {
                return Err(StoreError::Migration {
                    version,
                    reason: format!(
                        "applied schema version {version} is outside supported range 1..={LATEST_SCHEMA_VERSION}"
                    ),
                });
            }
            applied.insert(version);
        }
    }

    let applied_at_ms = current_epoch_ms();
    for migration in MIGRATIONS {
        if !applied.contains(&migration.version) {
            tx.execute_batch(migration.sql)
                .map_err(|err| StoreError::Migration {
                    version: migration.version,
                    reason: format!("migration `{}` failed: {err}", migration.name),
                })?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![migration.version, applied_at_ms],
            )?;
        }
    }

    tx.commit()?;
    schema_version(conn)
}
