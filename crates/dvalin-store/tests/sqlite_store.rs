//! Integration tests for `SqliteMetadataStore`, schema migrations, blame, and CAS refs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dvalin_core::{
    ActorId, AuditEvent, BlameEntry, CanonicalPath, CasRefOutcome, Changeset, ChangesetBody,
    ChangesetId, DeltaKind, DvalinError, MetadataStore, NewAuditEvent, PathDelta, RefName, RepoId,
    StoredChangeset, Tree, WalSeq, WorkspaceId, WorkspaceLease,
};
use dvalin_store::{
    LATEST_SCHEMA_VERSION, SqliteMetadataStore, SqliteStoreConfig, StoreError, run_migrations,
    schema_version,
};
use rusqlite::{Connection, params};
use tempfile::TempDir;
use tokio::sync::Barrier;

type BoxError = Box<dyn std::error::Error>;

fn make_changeset(
    repo: &RepoId,
    parents: Vec<ChangesetId>,
    author: &str,
    timestamp_ms: i64,
    message: &str,
    touches: &[(&str, DeltaKind)],
) -> Result<Changeset, BoxError> {
    let mut deltas = Vec::with_capacity(touches.len());
    for &(path, kind) in touches {
        deltas.push(PathDelta {
            path: CanonicalPath::parse(path)?,
            kind,
        });
    }
    let tree = Tree::new().compute_id()?;
    let cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents,
        tree,
        author: ActorId::parse(author)?,
        timestamp_ms,
        message: message.to_owned(),
        deltas,
        metadata: BTreeMap::from([("suite".to_owned(), "m1-c1".to_owned())]),
    })?;
    Ok(cs)
}

async fn open_test_store(dir: &TempDir) -> Result<SqliteMetadataStore, BoxError> {
    let db_path = dir.path().join("nested/metadata.db");
    let config = SqliteStoreConfig::new(&db_path)
        .with_reader_pool_size(8)
        .with_busy_timeout_ms(5_000);
    let store = SqliteMetadataStore::open(config).await?;
    Ok(store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn cas_ref_single_winner_among_100_racing_tasks() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("dvalin-race-a")?;
    let ref_name = RefName::parse("refs/heads/main")?;
    let initial_target = ChangesetId::hash_canonical(b"initial-head");

    let created = store
        .compare_and_swap_ref(&repo, &ref_name, None, &initial_target, 1_000)
        .await?;
    assert!(matches!(
        created,
        CasRefOutcome::Updated { ref record } if record.version == 1 && record.target == initial_target
    ));

    // Part A1: 100 tasks race from the exact same `Some(initial_target)` precondition.
    let racers = 100usize;
    let barrier = Arc::new(Barrier::new(racers));
    let mut handles = Vec::with_capacity(racers);

    for idx in 0..racers {
        let store_cloned = store.clone();
        let repo_cloned = repo.clone();
        let ref_cloned = ref_name.clone();
        let barrier_cloned = Arc::clone(&barrier);
        let candidate_target = ChangesetId::hash_canonical(format!("candidate-{idx}").as_bytes());

        handles.push(tokio::spawn(async move {
            barrier_cloned.wait().await;
            let outcome = store_cloned
                .compare_and_swap_ref(
                    &repo_cloned,
                    &ref_cloned,
                    Some(&initial_target),
                    &candidate_target,
                    2_000 + i64::try_from(idx).unwrap_or(0),
                )
                .await?;
            Ok::<_, DvalinError>((candidate_target, outcome))
        }));
    }

    let mut updated_winners = Vec::new();
    let mut conflict_count = 0usize;

    for handle in handles {
        let (candidate, outcome) = handle.await??;
        match outcome {
            CasRefOutcome::Updated { record } => {
                assert_eq!(record.version, 2);
                assert_eq!(record.target, candidate);
                updated_winners.push(candidate);
            }
            CasRefOutcome::Conflict { current } => {
                let current_record = current.ok_or("expected current record on conflict")?;
                assert!(current_record.version == 1 || current_record.version == 2);
                conflict_count += 1;
            }
        }
    }

    assert_eq!(updated_winners.len(), 1);
    assert_eq!(conflict_count, 99);

    let observed = store
        .get_ref(&repo, &ref_name)
        .await?
        .ok_or("missing ref after race")?;
    assert_eq!(observed.version, 2);
    assert_eq!(observed.target, updated_winners[0]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn cas_ref_create_race_among_100_tasks_has_single_winner() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("dvalin-race-create")?;
    let create_ref = RefName::parse("refs/heads/create-race")?;
    let racers = 100usize;
    let barrier = Arc::new(Barrier::new(racers));
    let mut handles = Vec::with_capacity(racers);

    for idx in 0..racers {
        let store_cloned = store.clone();
        let repo_cloned = repo.clone();
        let ref_cloned = create_ref.clone();
        let barrier_cloned = Arc::clone(&barrier);
        let candidate_target = ChangesetId::hash_canonical(format!("create-{idx}").as_bytes());
        handles.push(tokio::spawn(async move {
            barrier_cloned.wait().await;
            store_cloned
                .compare_and_swap_ref(&repo_cloned, &ref_cloned, None, &candidate_target, 3_000)
                .await
        }));
    }

    let mut winners = 0usize;
    let mut conflicts = 0usize;
    for handle in handles {
        match handle.await?? {
            CasRefOutcome::Updated { record } => {
                assert_eq!(record.version, 1);
                winners += 1;
            }
            CasRefOutcome::Conflict { current } => {
                let record = current.ok_or("expected existing winner on create conflict")?;
                assert_eq!(record.version, 1);
                conflicts += 1;
            }
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(conflicts, 99);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn cas_ref_retry_loops_among_100_racing_tasks_lose_zero_writes() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("dvalin-race-b")?;
    let ref_name = RefName::parse("refs/heads/main")?;
    let seed_target = ChangesetId::hash_canonical(b"seed-v1");

    let initial = store
        .compare_and_swap_ref(&repo, &ref_name, None, &seed_target, 1_000)
        .await?;
    assert!(matches!(
        initial,
        CasRefOutcome::Updated { ref record } if record.version == 1
    ));

    let racers = 100usize;
    let barrier = Arc::new(Barrier::new(racers));
    let mut handles = Vec::with_capacity(racers);

    for idx in 0..racers {
        let store_cloned = store.clone();
        let repo_cloned = repo.clone();
        let ref_cloned = ref_name.clone();
        let barrier_cloned = Arc::clone(&barrier);
        let desired_target = ChangesetId::hash_canonical(format!("retry-target-{idx}").as_bytes());

        handles.push(tokio::spawn(async move {
            barrier_cloned.wait().await;
            let mut expected = store_cloned
                .get_ref(&repo_cloned, &ref_cloned)
                .await?
                .map(|r| r.target);

            loop {
                match store_cloned
                    .compare_and_swap_ref(
                        &repo_cloned,
                        &ref_cloned,
                        expected.as_ref(),
                        &desired_target,
                        5_000 + i64::try_from(idx).unwrap_or(0),
                    )
                    .await?
                {
                    CasRefOutcome::Updated { record } => {
                        return Ok::<_, DvalinError>((record.version, desired_target));
                    }
                    CasRefOutcome::Conflict { current } => {
                        expected = current.map(|r| r.target);
                    }
                }
            }
        }));
    }

    let mut observed_versions = BTreeSet::new();
    let mut observed_targets = BTreeSet::new();

    for handle in handles {
        let (version, target) = handle.await??;
        assert!(
            observed_versions.insert(version),
            "duplicate version {version}"
        );
        assert!(observed_targets.insert(target));
    }

    assert_eq!(observed_versions.len(), 100);
    assert_eq!(observed_versions.first().copied(), Some(2));
    assert_eq!(observed_versions.last().copied(), Some(101));

    let final_ref = store
        .get_ref(&repo, &ref_name)
        .await?
        .ok_or("missing ref after 100 retries")?;
    assert_eq!(final_ref.version, 101);
    assert!(observed_targets.contains(&final_ref.target));

    Ok(())
}

#[tokio::test]
async fn wal_persistence_reopen_and_migration_idempotence() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("wal-persist.db");

    {
        let mut raw = Connection::open(&db_path)?;
        assert_eq!(schema_version(&raw)?, 0);
        assert_eq!(run_migrations(&mut raw)?, LATEST_SCHEMA_VERSION);
        assert_eq!(run_migrations(&mut raw)?, LATEST_SCHEMA_VERSION);
        assert_eq!(schema_version(&raw)?, LATEST_SCHEMA_VERSION);
        let migration_rows: i64 =
            raw.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))?;
        assert_eq!(migration_rows, LATEST_SCHEMA_VERSION);
    }

    let repo = RepoId::parse("persist-repo")?;
    let ref_main = RefName::parse("refs/heads/main")?;
    let root_cs = make_changeset(
        &repo,
        Vec::new(),
        "alice",
        10_000,
        "initial commit",
        &[("src/lib.rs", DeltaKind::Added)],
    )?;
    let lease = WorkspaceLease {
        workspace_id: WorkspaceId::parse("ws-persist-1")?,
        repo: repo.clone(),
        owner: ActorId::parse("agent:c1")?,
        base_changeset: root_cs.id,
        sparse_prefixes: vec![CanonicalPath::parse("crates/dvalin-store")?],
        root_path: "/tmp/ws-persist-1".to_owned(),
        created_at_ms: 10_000,
        last_seen_ms: 10_500,
    };

    {
        let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
        assert!(store.journal_mode().await?.eq_ignore_ascii_case("wal"));
        assert_eq!(store.schema_version().await?, LATEST_SCHEMA_VERSION);

        let stored = store.append_changeset(&root_cs).await?;
        assert_eq!(stored.seq, WalSeq(1));
        store
            .compare_and_swap_ref(&repo, &ref_main, None, &root_cs.id, 10_100)
            .await?;
        store.upsert_workspace_lease(&lease).await?;
        store
            .append_audit_event(&NewAuditEvent {
                repo: Some(repo.clone()),
                actor: ActorId::parse("agent:c1")?,
                action: "changeset.append".to_owned(),
                detail_json: r#"{"ok":true}"#.to_owned(),
                timestamp_ms: 10_200,
            })
            .await?;
    }

    let reopened = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
    assert!(reopened.journal_mode().await?.eq_ignore_ascii_case("wal"));
    assert_eq!(reopened.schema_version().await?, LATEST_SCHEMA_VERSION);

    let loaded_cs = reopened
        .get_changeset(&repo, &root_cs.id)
        .await?
        .ok_or("missing changeset after reopen")?;
    assert_eq!(loaded_cs.seq, WalSeq(1));
    assert_eq!(loaded_cs.changeset, root_cs);

    let loaded_ref = reopened
        .get_ref(&repo, &ref_main)
        .await?
        .ok_or("missing ref after reopen")?;
    assert_eq!(loaded_ref.target, root_cs.id);
    assert_eq!(loaded_ref.version, 1);

    let loaded_lease = reopened
        .get_workspace_lease(&lease.workspace_id)
        .await?
        .ok_or("missing workspace lease after reopen")?;
    assert_eq!(loaded_lease, lease);

    let events = reopened.list_audit_events(Some(&repo), None, 10).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].seq, WalSeq(1));

    let raw = Connection::open(&db_path)?;
    let migration_rows: i64 =
        raw.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))?;
    assert_eq!(migration_rows, LATEST_SCHEMA_VERSION);

    Ok(())
}

#[tokio::test]
async fn changeset_idempotence_verification_and_refs_sorting() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo_a = RepoId::parse("repo-alpha")?;
    let repo_b = RepoId::parse("repo-beta")?;

    let cs1 = make_changeset(
        &repo_a,
        Vec::new(),
        "alice",
        1_000,
        "first",
        &[("a.txt", DeltaKind::Added)],
    )?;
    let first_store = store.append_changeset(&cs1).await?;
    let second_store = store.append_changeset(&cs1).await?;
    assert_eq!(first_store, second_store);
    assert_eq!(first_store.seq, WalSeq(1));

    let cs2 = make_changeset(
        &repo_a,
        vec![cs1.id],
        "bob",
        2_000,
        "second",
        &[("a.txt", DeltaKind::Modified)],
    )?;
    let stored_cs2 = store.append_changeset(&cs2).await?;
    assert_eq!(stored_cs2.seq, WalSeq(2));

    let mut tampered = cs2.clone();
    tampered.message.push_str(" tampered");
    let err = store
        .append_changeset(&tampered)
        .await
        .err()
        .ok_or("expected HashMismatch for tampered changeset")?;
    assert!(matches!(err, DvalinError::HashMismatch { .. }));

    assert!(store.get_changeset(&repo_b, &cs1.id).await?.is_none());

    let ref_z = RefName::parse("refs/tags/v1.0")?;
    let ref_m = RefName::parse("refs/heads/main")?;
    let ref_a = RefName::parse("refs/heads/agent-1")?;
    let ref_other_repo = RefName::parse("refs/heads/other")?;

    store
        .compare_and_swap_ref(&repo_a, &ref_z, None, &cs1.id, 100)
        .await?;
    store
        .compare_and_swap_ref(&repo_a, &ref_m, None, &cs2.id, 200)
        .await?;
    store
        .compare_and_swap_ref(&repo_a, &ref_a, None, &cs2.id, 300)
        .await?;
    store
        .compare_and_swap_ref(&repo_b, &ref_other_repo, None, &cs1.id, 400)
        .await?;

    let listed = store.list_refs(&repo_a).await?;
    let names: Vec<&str> = listed.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["refs/heads/agent-1", "refs/heads/main", "refs/tags/v1.0"]
    );

    Ok(())
}

#[tokio::test]
async fn log_history_walks_first_parent_and_guards_cycles() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("history-repo")?;

    let c0 = make_changeset(
        &repo,
        Vec::new(),
        "alice",
        100,
        "c0 root",
        &[("README.md", DeltaKind::Added)],
    )?;
    let c1 = make_changeset(
        &repo,
        vec![c0.id],
        "alice",
        200,
        "c1 main",
        &[("src/lib.rs", DeltaKind::Added)],
    )?;
    let side = make_changeset(
        &repo,
        vec![c0.id],
        "bob",
        250,
        "side branch",
        &[("side.txt", DeltaKind::Added)],
    )?;
    let merge = make_changeset(
        &repo,
        vec![c1.id, side.id],
        "alice",
        300,
        "merge side into main",
        &[("side.txt", DeltaKind::Added)],
    )?;

    for cs in [&c0, &c1, &side, &merge] {
        store.append_changeset(cs).await?;
    }

    let full = store.log_history(&repo, &merge.id, 10).await?;
    let ids: Vec<ChangesetId> = full.iter().map(|s| s.changeset.id).collect();
    assert_eq!(ids, vec![merge.id, c1.id, c0.id]);

    let limited = store.log_history(&repo, &merge.id, 2).await?;
    let limited_ids: Vec<ChangesetId> = limited.iter().map(|s| s.changeset.id).collect();
    assert_eq!(limited_ids, vec![merge.id, c1.id]);

    let empty_log: Vec<StoredChangeset> = store.log_history(&repo, &merge.id, 0).await?;
    assert_eq!(empty_log, Vec::new());

    let missing_head = ChangesetId::hash_canonical(b"missing-head");
    assert!(matches!(
        store.log_history(&repo, &missing_head, 10).await,
        Err(DvalinError::NotFound { .. })
    ));
    assert!(matches!(
        store.log_history(&repo, &missing_head, 0).await,
        Err(DvalinError::NotFound { .. })
    ));

    let cyc_a = ChangesetId::hash_canonical(b"cycle-a");
    let cyc_b = ChangesetId::hash_canonical(b"cycle-b");
    let tree_hex = Tree::new().compute_id()?.to_hex();
    let raw = Connection::open(&store.config().path)?;
    raw.execute(
        "INSERT INTO changesets (repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json)
         VALUES (?1, ?2, ?3, ?4, 'cyc', 1, 'cyc-a', '[]', '{}')",
        params![repo.as_str(), cyc_a.to_hex(), serde_json::to_string(&vec![cyc_b])?, &tree_hex],
    )?;
    raw.execute(
        "INSERT INTO changesets (repo, changeset_id, parents_json, tree_id, author, timestamp_ms, message, deltas_json, metadata_json)
         VALUES (?1, ?2, ?3, ?4, 'cyc', 2, 'cyc-b', '[]', '{}')",
        params![repo.as_str(), cyc_b.to_hex(), serde_json::to_string(&vec![cyc_a])?, &tree_hex],
    )?;

    let cyclic = store.log_history(&repo, &cyc_a, 100).await?;
    let cyclic_ids: Vec<ChangesetId> = cyclic.iter().map(|s| s.changeset.id).collect();
    assert_eq!(cyclic_ids, vec![cyc_a, cyc_b]);

    Ok(())
}

#[tokio::test]
async fn blame_path_excludes_unrelated_branches() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("blame-repo")?;
    let other_repo = RepoId::parse("other-repo")?;
    let target_path = CanonicalPath::parse("crates/core/lib.rs")?;

    let c0 = make_changeset(
        &repo,
        Vec::new(),
        "alice",
        100,
        "c0 init",
        &[("README.md", DeltaKind::Added)],
    )?;
    let m1 = make_changeset(
        &repo,
        vec![c0.id],
        "alice",
        200,
        "m1 add",
        &[("crates/core/lib.rs", DeltaKind::Added)],
    )?;
    let m2 = make_changeset(
        &repo,
        vec![m1.id],
        "alice",
        300,
        "m2 other",
        &[("crates/core/other.rs", DeltaKind::Added)],
    )?;
    let m3 = make_changeset(
        &repo,
        vec![m2.id],
        "alice",
        400,
        "m3 delete",
        &[("crates/core/lib.rs", DeltaKind::Deleted)],
    )?;
    let f1 = make_changeset(
        &repo,
        vec![c0.id],
        "bob",
        500,
        "f1 feature",
        &[("crates/core/lib.rs", DeltaKind::Added)],
    )?;
    let f2 = make_changeset(
        &repo,
        vec![f1.id],
        "bob",
        600,
        "f2 feature",
        &[("crates/core/lib.rs", DeltaKind::Modified)],
    )?;
    let other_cs = make_changeset(
        &other_repo,
        Vec::new(),
        "dave",
        700,
        "other repo",
        &[("crates/core/lib.rs", DeltaKind::Added)],
    )?;

    for cs in [&c0, &m1, &m2, &m3, &f1, &f2, &other_cs] {
        store.append_changeset(cs).await?;
    }

    let main_blame = store.blame_path(&repo, &m3.id, &target_path, 10).await?;
    let main_ids: Vec<ChangesetId> = main_blame.iter().map(|b| b.changeset_id).collect();
    assert_eq!(main_ids, vec![m3.id, m1.id]);
    assert_eq!(main_blame[0].kind, DeltaKind::Deleted);
    assert_eq!(main_blame[1].kind, DeltaKind::Added);

    let top_one = store.blame_path(&repo, &m3.id, &target_path, 1).await?;
    assert_eq!(top_one.len(), 1);
    assert_eq!(top_one[0].changeset_id, m3.id);

    Ok(())
}

#[tokio::test]
async fn blame_path_includes_merged_parents_and_handles_empty_cases() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("blame-merge-repo")?;
    let target_path = CanonicalPath::parse("crates/core/lib.rs")?;

    let c0 = make_changeset(
        &repo,
        Vec::new(),
        "alice",
        100,
        "c0",
        &[("README.md", DeltaKind::Added)],
    )?;
    let m1 = make_changeset(
        &repo,
        vec![c0.id],
        "alice",
        200,
        "m1",
        &[("crates/core/lib.rs", DeltaKind::Added)],
    )?;
    let f1 = make_changeset(
        &repo,
        vec![c0.id],
        "bob",
        300,
        "f1",
        &[("crates/core/lib.rs", DeltaKind::Modified)],
    )?;
    let u1 = make_changeset(
        &repo,
        vec![c0.id],
        "carol",
        400,
        "u1 unmerged",
        &[("crates/core/lib.rs", DeltaKind::Modified)],
    )?;
    let merge = make_changeset(
        &repo,
        vec![m1.id, f1.id],
        "alice",
        500,
        "merge",
        &[("MERGE_OK", DeltaKind::Added)],
    )?;

    for cs in [&c0, &m1, &f1, &u1, &merge] {
        store.append_changeset(cs).await?;
    }

    let merged_blame = store.blame_path(&repo, &merge.id, &target_path, 10).await?;
    let merged_ids: Vec<ChangesetId> = merged_blame.iter().map(|b| b.changeset_id).collect();
    assert_eq!(merged_ids, vec![f1.id, m1.id]);

    let untouched = CanonicalPath::parse("never/touched.rs")?;
    let empty_untouched: Vec<BlameEntry> =
        store.blame_path(&repo, &merge.id, &untouched, 10).await?;
    assert_eq!(empty_untouched, Vec::new());

    let empty_zero_limit: Vec<BlameEntry> =
        store.blame_path(&repo, &merge.id, &target_path, 0).await?;
    assert_eq!(empty_zero_limit, Vec::new());

    let missing_head = ChangesetId::hash_canonical(b"missing");
    let empty_missing: Vec<BlameEntry> = store
        .blame_path(&repo, &missing_head, &target_path, 10)
        .await?;
    assert_eq!(empty_missing, Vec::new());

    Ok(())
}

#[tokio::test]
async fn workspace_lease_crud() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo_a = RepoId::parse("repo-a")?;
    let repo_b = RepoId::parse("repo-b")?;
    let base_a = ChangesetId::hash_canonical(b"base-a");
    let base_b = ChangesetId::hash_canonical(b"base-b");

    let lease_2 = WorkspaceLease {
        workspace_id: WorkspaceId::parse("ws-2")?,
        repo: repo_a.clone(),
        owner: ActorId::parse("agent:b")?,
        base_changeset: base_a,
        sparse_prefixes: vec![CanonicalPath::parse("crates/dvalin-store")?],
        root_path: "/tmp/ws-2".to_owned(),
        created_at_ms: 1_000,
        last_seen_ms: 1_000,
    };
    let lease_1 = WorkspaceLease {
        workspace_id: WorkspaceId::parse("ws-1")?,
        repo: repo_a.clone(),
        owner: ActorId::parse("agent:a")?,
        base_changeset: base_a,
        sparse_prefixes: Vec::new(),
        root_path: "/tmp/ws-1".to_owned(),
        created_at_ms: 900,
        last_seen_ms: 950,
    };
    let lease_other = WorkspaceLease {
        workspace_id: WorkspaceId::parse("ws-other")?,
        repo: repo_b,
        owner: ActorId::parse("agent:c")?,
        base_changeset: base_b,
        sparse_prefixes: Vec::new(),
        root_path: "/tmp/ws-other".to_owned(),
        created_at_ms: 1_100,
        last_seen_ms: 1_100,
    };

    store.upsert_workspace_lease(&lease_2).await?;
    store.upsert_workspace_lease(&lease_1).await?;
    store.upsert_workspace_lease(&lease_other).await?;

    assert_eq!(
        store.get_workspace_lease(&lease_1.workspace_id).await?,
        Some(lease_1.clone())
    );
    assert!(
        store
            .get_workspace_lease(&WorkspaceId::parse("ws-missing")?)
            .await?
            .is_none()
    );

    let updated_lease_1 = WorkspaceLease {
        base_changeset: base_b,
        sparse_prefixes: vec![CanonicalPath::parse("crates/dvalin-core")?],
        last_seen_ms: 2_000,
        ..lease_1
    };
    store.upsert_workspace_lease(&updated_lease_1).await?;

    let listed_a = store.list_workspace_leases(&repo_a).await?;
    assert_eq!(listed_a, vec![updated_lease_1.clone(), lease_2.clone()]);

    assert!(store.delete_workspace_lease(&lease_2.workspace_id).await?);
    assert!(!store.delete_workspace_lease(&lease_2.workspace_id).await?);
    assert_eq!(
        store.list_workspace_leases(&repo_a).await?,
        vec![updated_lease_1]
    );

    Ok(())
}

#[tokio::test]
async fn audit_log_filtering_and_cursor_pagination() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo_a = RepoId::parse("repo-a")?;
    let repo_b = RepoId::parse("repo-b")?;

    let mut seqs = Vec::new();
    for (idx, repo_opt) in [
        Some(repo_a.clone()),
        None,
        Some(repo_b),
        Some(repo_a.clone()),
        Some(repo_a.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        let ev = store
            .append_audit_event(&NewAuditEvent {
                repo: repo_opt,
                actor: ActorId::parse("agent:auditor")?,
                action: format!("op.{idx}"),
                detail_json: format!(r#"{{"idx":{idx}}}"#),
                timestamp_ms: 10_000 + i64::try_from(idx).unwrap_or(0),
            })
            .await?;
        seqs.push(ev.seq);
    }
    assert_eq!(
        seqs,
        vec![WalSeq(1), WalSeq(2), WalSeq(3), WalSeq(4), WalSeq(5)]
    );

    let all_page1 = store.list_audit_events(None, None, 2).await?;
    assert_eq!(all_page1.len(), 2);
    assert_eq!(all_page1[0].seq, WalSeq(1));
    assert_eq!(all_page1[1].seq, WalSeq(2));

    let all_page2 = store
        .list_audit_events(None, Some(all_page1[1].seq), 2)
        .await?;
    assert_eq!(all_page2.len(), 2);
    assert_eq!(all_page2[0].seq, WalSeq(3));
    assert_eq!(all_page2[1].seq, WalSeq(4));

    let all_page3 = store
        .list_audit_events(None, Some(all_page2[1].seq), 2)
        .await?;
    assert_eq!(all_page3.len(), 1);
    assert_eq!(all_page3[0].seq, WalSeq(5));
    assert_eq!(all_page3[0].repo, Some(repo_a.clone()));

    let repo_a_page1 = store.list_audit_events(Some(&repo_a), None, 2).await?;
    let repo_a_seqs1: Vec<WalSeq> = repo_a_page1.iter().map(|e| e.seq).collect();
    assert_eq!(repo_a_seqs1, vec![WalSeq(1), WalSeq(4)]);

    let repo_a_page2 = store
        .list_audit_events(Some(&repo_a), Some(WalSeq(4)), 2)
        .await?;
    let repo_a_seqs2: Vec<WalSeq> = repo_a_page2.iter().map(|e| e.seq).collect();
    assert_eq!(repo_a_seqs2, vec![WalSeq(5)]);

    let empty_zero: Vec<AuditEvent> = store.list_audit_events(None, None, 0).await?;
    assert_eq!(empty_zero, Vec::new());
    let empty_after_max: Vec<AuditEvent> = store
        .list_audit_events(None, Some(WalSeq(u64::MAX)), 10)
        .await?;
    assert_eq!(empty_after_max, Vec::new());

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_validation_bounded_reader_pool_and_error_mapping() -> Result<(), BoxError> {
    let dir = TempDir::new()?;

    let zero_pool = SqliteStoreConfig::new(dir.path().join("bad.db")).with_reader_pool_size(0);
    assert!(matches!(
        SqliteMetadataStore::open(zero_pool).await,
        Err(StoreError::InvalidConfig(_))
    ));
    let memory_cfg = SqliteStoreConfig::new(":memory:");
    assert!(matches!(
        SqliteMetadataStore::open(memory_cfg).await,
        Err(StoreError::InvalidConfig(_))
    ));

    let db_path = dir.path().join("bounded.db");
    let store =
        SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path).with_reader_pool_size(2))
            .await?;
    let repo = RepoId::parse("pool-repo")?;
    let ref_name = RefName::parse("refs/heads/main")?;
    let target = ChangesetId::hash_canonical(b"pool-target");
    store
        .compare_and_swap_ref(&repo, &ref_name, None, &target, 1_000)
        .await?;

    let mut readers = Vec::with_capacity(32);
    for _ in 0..32 {
        let store_cloned = store.clone();
        let repo_cloned = repo.clone();
        let ref_cloned = ref_name.clone();
        readers.push(tokio::spawn(async move {
            let rec = store_cloned.get_ref(&repo_cloned, &ref_cloned).await?;
            Ok::<_, DvalinError>(rec)
        }));
    }
    for handle in readers {
        let rec = handle.await??.ok_or("expected ref")?;
        assert_eq!(rec.target, target);
    }

    let raw = Connection::open(&db_path)?;
    raw.execute(
        "INSERT INTO refs (repo, name, target, version, updated_at_ms)
         VALUES (?1, 'refs/heads/corrupt', 'not-hex', 1, 100)",
        params![repo.as_str()],
    )?;
    let bad_ref_name = RefName::parse("refs/heads/corrupt")?;
    let err = store
        .get_ref(&repo, &bad_ref_name)
        .await
        .err()
        .ok_or("expected InvalidHexDigest error")?;
    assert!(matches!(err, DvalinError::InvalidHexDigest { .. }));

    raw.execute(
        "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (999, 100)",
        [],
    )?;
    let reopen_err = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path))
        .await
        .err()
        .ok_or("expected Migration error on unsupported schema version")?;
    assert!(matches!(
        reopen_err,
        StoreError::Migration { version: 999, .. }
    ));

    assert!(matches!(
        DvalinError::from(StoreError::NotFound {
            entity: "changeset".to_owned(),
            key: "abc".to_owned(),
        }),
        DvalinError::NotFound { .. }
    ));
    assert!(matches!(
        DvalinError::from(StoreError::Pool("exhausted".to_owned())),
        DvalinError::Storage(_)
    ));

    Ok(())
}

#[tokio::test]
async fn cas_ref_missing_expected_conflict_and_foreign_key_cascade() -> Result<(), BoxError> {
    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo = RepoId::parse("fk-repo")?;
    let missing_ref = RefName::parse("refs/heads/missing")?;
    let expected = ChangesetId::hash_canonical(b"expected");
    let target = ChangesetId::hash_canonical(b"target");

    let outcome = store
        .compare_and_swap_ref(&repo, &missing_ref, Some(&expected), &target, 1_000)
        .await?;
    assert_eq!(outcome, CasRefOutcome::Conflict { current: None });

    let cs = make_changeset(
        &repo,
        Vec::new(),
        "alice",
        100,
        "cascade check",
        &[("src/main.rs", DeltaKind::Added)],
    )?;
    let stored = store.append_changeset(&cs).await?;

    let raw = Connection::open(&store.config().path)?;
    raw.execute_batch("PRAGMA foreign_keys = ON;")?;
    let before_paths: i64 =
        raw.query_row("SELECT COUNT(*) FROM changeset_paths", [], |r| r.get(0))?;
    assert_eq!(before_paths, 1);

    raw.execute(
        "DELETE FROM changesets WHERE seq = ?1",
        params![i64::try_from(stored.seq.0)?],
    )?;
    let after_paths: i64 =
        raw.query_row("SELECT COUNT(*) FROM changeset_paths", [], |r| r.get(0))?;
    assert_eq!(after_paths, 0);

    Ok(())
}

#[tokio::test]
async fn v2_repo_object_ownership_token_revocation_and_forge_job_leases() -> Result<(), BoxError> {
    use dvalin_core::{BlobId, ObjectId, TreeId};
    use dvalin_store::NewForgeJob;

    let dir = TempDir::new()?;
    let store = open_test_store(&dir).await?;
    let repo_a = RepoId::parse("repo-a")?;
    let repo_b = RepoId::parse("repo-b")?;

    let blob_a = ObjectId::Blob(BlobId::hash_bytes(b"secret-a"));
    let tree_a = ObjectId::Tree(TreeId::hash_canonical(b"tree-a"));
    let blob_b = ObjectId::Blob(BlobId::hash_bytes(b"secret-b"));

    store
        .record_repo_objects(&repo_a, &[blob_a, tree_a], 10_000)
        .await?;
    store
        .record_repo_objects(&repo_b, &[blob_b], 10_001)
        .await?;

    assert_eq!(
        store
            .repo_owns_objects(&repo_a, &[blob_a, tree_a, blob_b])
            .await?,
        vec![true, true, false]
    );
    assert_eq!(
        store.repo_owns_objects(&repo_b, &[blob_a, blob_b]).await?,
        vec![false, true]
    );

    assert!(!store.is_token_revoked("tok-abc").await?);
    store
        .revoke_token("tok-abc", 20_000, Some("compromised"))
        .await?;
    assert!(store.is_token_revoked("tok-abc").await?);

    let enqueued = store
        .enqueue_forge_job(NewForgeJob {
            job_id: "job-1".to_owned(),
            repo: repo_a.clone(),
            spec_json: r#"{"head":"abc"}"#.to_owned(),
            created_at_ms: 1_000,
        })
        .await?;
    assert_eq!(enqueued.status, "queued");

    let claimed1 = store.claim_forge_jobs("worker-1", 4, 5_000, 1_100).await?;
    assert_eq!(claimed1.len(), 1);
    let lease1 = claimed1[0].lease_id.clone().ok_or("missing lease_id")?;
    assert_eq!(
        store.claim_forge_jobs("worker-2", 4, 5_000, 1_200).await?,
        Vec::new()
    );

    // Heartbeat extends lease beyond original 6_100 expiry.
    let hb = store
        .heartbeat_forge_job("job-1", "worker-1", &lease1, 10_000, 2_000)
        .await?
        .ok_or("expected heartbeat match")?;
    assert_eq!(hb.lease_expires_at_ms, Some(10_000));

    // Once expired at 10_001, worker-2 can reclaim cleanly.
    let claimed2 = store.claim_forge_jobs("worker-2", 4, 5_000, 10_001).await?;
    assert_eq!(claimed2.len(), 1);
    let lease2 = claimed2[0].lease_id.clone().ok_or("missing lease_id")?;
    assert_ne!(lease1, lease2);

    // Stale lease1 completion is rejected; active lease2 completes cleanly.
    assert!(
        store
            .complete_forge_job("job-1", "worker-1", &lease1, "passed", None, 10_500)
            .await?
            .is_none()
    );
    let done = store
        .complete_forge_job(
            "job-1",
            "worker-2",
            &lease2,
            "passed",
            Some(r#"{"ok":true}"#),
            10_600,
        )
        .await?
        .ok_or("expected lease2 completion")?;
    assert_eq!(done.status, "passed");

    Ok(())
}
