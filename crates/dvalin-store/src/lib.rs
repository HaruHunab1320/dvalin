//! Embedded `SQLite` WAL metadata store for Dvalin changesets, refs, leases, and audit logs.
//!
//! # Examples
//!
//! ```
//! use dvalin_core::{CasRefOutcome, ChangesetId, MetadataStore, RefName, RepoId};
//! use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
//!
//! let dir = tempfile::tempdir()?;
//! let db_path = dir.path().join("meta.db");
//! let rt = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()?;
//!
//! rt.block_on(async move {
//!     let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
//!     let repo = RepoId::parse("dvalin")?;
//!     let main = RefName::parse("refs/heads/main")?;
//!     let head = ChangesetId::hash_canonical(b"example-root");
//!
//!     let outcome = store
//!         .compare_and_swap_ref(&repo, &main, None, &head, 1_700_000_000_000)
//!         .await?;
//!     assert!(matches!(outcome, CasRefOutcome::Updated { .. }));
//!     Ok::<(), Box<dyn std::error::Error>>(())
//! })?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod backup;
pub mod error;
pub mod migrations;
pub mod sqlite;

pub use backup::{
    BackupReport, RestoreReport, backup_sqlite_hot, backup_sqlite_path, list_repos_at_path,
    restore_sqlite_backup, verify_backup,
};
pub use error::StoreError;
pub use migrations::{LATEST_SCHEMA_VERSION, run_migrations, schema_version};
pub use sqlite::{NewForgeJob, SqliteMetadataStore, SqliteStoreConfig, StoredForgeJob};
