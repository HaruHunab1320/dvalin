//! Integration tests for hot online `SQLite` WAL backup, verification, and restore (`M5-B1`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dvalin_core::{
    ActorId, CanonicalPath, CasRefOutcome, Changeset, ChangesetBody, ChangesetId, DeltaKind,
    MetadataStore, PathDelta, RefName, RepoId, Tree,
};
use dvalin_store::{
    LATEST_SCHEMA_VERSION, SqliteMetadataStore, SqliteStoreConfig, StoreError, backup_sqlite_hot,
    backup_sqlite_path, list_repos_at_path, restore_sqlite_backup, verify_backup,
};
use tokio::sync::Barrier;

type TestResult = Result<(), Box<dyn Error>>;

fn make_changeset(
    repo: &RepoId,
    parents: Vec<ChangesetId>,
    author: &str,
    timestamp_ms: i64,
    message: &str,
    path: &str,
) -> Result<Changeset, Box<dyn Error>> {
    let tree = Tree::new().compute_id()?;
    let cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents,
        tree,
        author: ActorId::parse(author)?,
        timestamp_ms,
        message: message.to_owned(),
        deltas: vec![PathDelta {
            path: CanonicalPath::parse(path)?,
            kind: DeltaKind::Added,
        }],
        metadata: BTreeMap::new(),
    })?;
    Ok(cs)
}

fn spawn_concurrent_writers(
    store: &SqliteMetadataStore,
    stop: &Arc<AtomicBool>,
    start_barrier: &Arc<Barrier>,
) -> Vec<tokio::task::JoinHandle<Result<usize, dvalin_core::DvalinError>>> {
    let mut handles = Vec::new();
    for worker_idx in 0..4_usize {
        let store = store.clone();
        let stop = Arc::clone(stop);
        let barrier = Arc::clone(start_barrier);
        handles.push(tokio::spawn(async move {
            let repo = RepoId::parse(&format!("repo-w{worker_idx}"))?;
            let ref_name = RefName::parse("refs/heads/main")?;
            let mut prev: Option<ChangesetId> = None;
            let mut count = 0_usize;

            barrier.wait().await;
            while !stop.load(Ordering::Acquire) && count < 40 {
                let tree = Tree::new().compute_id()?;
                let cs = Changeset::from_body(ChangesetBody {
                    repo: repo.clone(),
                    parents: prev.into_iter().collect(),
                    tree,
                    author: ActorId::parse(&format!("agent:writer-{worker_idx}"))?,
                    timestamp_ms: 1_700_000_000_000 + i64::try_from(count).unwrap_or(0),
                    message: format!("concurrent commit {count}"),
                    deltas: vec![PathDelta {
                        path: CanonicalPath::parse(&format!("dir/f_{count}.txt"))?,
                        kind: DeltaKind::Added,
                    }],
                    metadata: BTreeMap::new(),
                })?;
                let stored = store.append_changeset(&cs).await?;
                let outcome = store
                    .compare_and_swap_ref(
                        &repo,
                        &ref_name,
                        prev.as_ref(),
                        &stored.changeset.id,
                        stored.changeset.timestamp_ms,
                    )
                    .await?;
                if matches!(outcome, CasRefOutcome::Updated { .. }) {
                    prev = Some(stored.changeset.id);
                }
                count += 1;
                tokio::task::yield_now().await;
            }
            Ok(count)
        }));
    }
    handles
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hot_backup_under_concurrent_wal_writes_verifies_and_restores_cleanly() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("live/meta.db");
    let backup_path = dir.path().join("backups/meta-hot.db");
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;

    let seed_repo = RepoId::parse("dvalin-seed")?;
    let main_ref = RefName::parse("refs/heads/main")?;
    let seed_cs = make_changeset(
        &seed_repo,
        Vec::new(),
        "agent:seeder",
        1_700_000_000_000,
        "seed commit",
        "README.md",
    )?;
    store.append_changeset(&seed_cs).await?;
    store
        .compare_and_swap_ref(&seed_repo, &main_ref, None, &seed_cs.id, 1_700_000_000_000)
        .await?;

    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(5));
    let writer_handles = spawn_concurrent_writers(&store, &stop, &barrier);

    barrier.wait().await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let backup_report = backup_sqlite_hot(&store, &backup_path).await?;
    stop.store(true, Ordering::Release);

    let mut total_written = 0usize;
    for handle in writer_handles {
        total_written += handle.await??;
    }
    assert!(total_written >= 4);

    assert!(backup_report.integrity_ok);
    assert_eq!(backup_report.schema_version, LATEST_SCHEMA_VERSION);
    assert!(backup_report.bytes > 0);
    assert!(backup_path.is_file());

    let verified = verify_backup(&backup_path).await?;
    assert_eq!(verified.schema_version, LATEST_SCHEMA_VERSION);
    assert!(verified.integrity_ok);

    let repos_in_backup = list_repos_at_path(&backup_path).await?;
    assert!(repos_in_backup.contains(&seed_repo));
    assert!(store.list_repos().await?.contains(&seed_repo));
    assert!(
        store
            .recent_changesets(Some(&seed_repo), 16)
            .await?
            .iter()
            .any(|cs| cs.changeset.id == seed_cs.id)
    );
    assert!(store.recent_changesets(None, 16).await?.len() <= 16);

    // Simulate catastrophic corruption of the live DB + stale WAL sidecars.
    drop(store);
    fs::write(&db_path, b"corrupted-sqlite-header-bytes")?;
    let wal_sidecar = dir.path().join("live/meta.db-wal");
    let shm_sidecar = dir.path().join("live/meta.db-shm");
    fs::write(&wal_sidecar, b"stale-wal-junk")?;
    fs::write(&shm_sidecar, b"stale-shm-junk")?;

    assert!(verify_backup(&db_path).await.is_err());

    let restore_report = restore_sqlite_backup(&backup_path, &db_path).await?;
    assert!(restore_report.integrity_ok);
    assert_eq!(restore_report.schema_version, LATEST_SCHEMA_VERSION);

    let reopened = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
    assert_eq!(reopened.journal_mode().await?.to_lowercase(), "wal");
    assert_eq!(reopened.schema_version().await?, LATEST_SCHEMA_VERSION);

    let restored_ref = reopened
        .get_ref(&seed_repo, &main_ref)
        .await?
        .ok_or("seed ref missing after restore")?;
    assert_eq!(restored_ref.target, seed_cs.id);
    let restored_cs = reopened
        .get_changeset(&seed_repo, &seed_cs.id)
        .await?
        .ok_or("seed changeset missing after restore")?;
    assert_eq!(restored_cs.changeset.id, seed_cs.id);

    // Confirm restored store remains writable with consistent WAL state.
    let follow_up = make_changeset(
        &seed_repo,
        vec![seed_cs.id],
        "agent:post-restore",
        1_700_000_001_000,
        "post restore commit",
        "CHANGELOG.md",
    )?;
    let appended = reopened.append_changeset(&follow_up).await?;
    let cas = reopened
        .compare_and_swap_ref(
            &seed_repo,
            &main_ref,
            Some(&seed_cs.id),
            &appended.changeset.id,
            1_700_000_001_000,
        )
        .await?;
    assert!(matches!(cas, CasRefOutcome::Updated { .. }));

    Ok(())
}

#[tokio::test]
async fn verify_and_restore_reject_corrupt_missing_or_memory_paths() -> TestResult {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("does-not-exist.db");
    let err_missing = verify_backup(&missing)
        .await
        .err()
        .ok_or("expected missing backup error")?;
    assert!(matches!(err_missing, StoreError::NotFound { .. }));

    let mem_err = backup_sqlite_path(Path::new(":memory:"), &dir.path().join("out.db"))
        .await
        .err()
        .ok_or("expected :memory: rejection")?;
    assert!(matches!(mem_err, StoreError::InvalidConfig(_)));

    let target_db = dir.path().join("target/meta.db");
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&target_db)).await?;
    let repo = RepoId::parse("dvalin-keep")?;
    let cs = make_changeset(
        &repo,
        Vec::new(),
        "agent:tester",
        1_700_000_000_000,
        "keep intact",
        "keep.txt",
    )?;
    store.append_changeset(&cs).await?;
    drop(store);

    let corrupt_backup = dir.path().join("corrupt.db");
    fs::write(&corrupt_backup, b"not a valid sqlite database")?;
    assert!(verify_backup(&corrupt_backup).await.is_err());

    // Restore must reject the corrupt backup without overwriting the healthy target DB.
    assert!(
        restore_sqlite_backup(&corrupt_backup, &target_db)
            .await
            .is_err()
    );
    let reopened = SqliteMetadataStore::open(SqliteStoreConfig::new(&target_db)).await?;
    assert!(reopened.get_changeset(&repo, &cs.id).await?.is_some());

    Ok(())
}
