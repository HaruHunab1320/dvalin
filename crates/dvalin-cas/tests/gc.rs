//! Integration tests for online mark-and-sweep CAS garbage collection (`M5-B1`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use dvalin_cas::{GcConfig, GcRoots, LocalCasConfig, LocalNvmeCas, collect_garbage};
use dvalin_core::{
    BlobId, CasStore, DvalinError, EntryKind, FileMode, ObjectId, Tree, TreeEntry, TreeId,
};
use tokio::sync::Barrier;

type TestResult = Result<(), Box<dyn Error>>;

struct SeededGcFixture {
    live_blob: BlobId,
    sym_blob: BlobId,
    root_tree_id: TreeId,
    pinned_blob: BlobId,
    pinned_leaf: BlobId,
    pinned_tree_id: TreeId,
    stale_blob: BlobId,
    stale_tree_id: TreeId,
    recent_blob: BlobId,
}

async fn seed_gc_fixture(cas: &LocalNvmeCas) -> Result<SeededGcFixture, Box<dyn Error>> {
    let live_blob_data = b"live-blob-content";
    let live_blob = cas.put_blob(live_blob_data).await?;
    let sym_blob = cas.put_blob(b"../live.txt").await?;
    let mut sub_tree = Tree::new();
    sub_tree.insert(TreeEntry::new(
        "nested.bin",
        EntryKind::Blob {
            id: live_blob,
            size: u64::try_from(live_blob_data.len())?,
        },
        FileMode::Regular,
    )?)?;
    let sub_tree_id = cas.put_tree(&sub_tree).await?;

    let mut root_tree = Tree::new();
    root_tree.insert(TreeEntry::new(
        "sub_a",
        EntryKind::Tree { id: sub_tree_id },
        FileMode::Directory,
    )?)?;
    root_tree.insert(TreeEntry::new(
        "sub_b",
        EntryKind::Tree { id: sub_tree_id },
        FileMode::Directory,
    )?)?;
    root_tree.insert(TreeEntry::new(
        "link",
        EntryKind::Symlink { target: sym_blob },
        FileMode::Symlink,
    )?)?;
    let root_tree_id = cas.put_tree(&root_tree).await?;

    let pinned_blob = cas.put_blob(b"pinned-stdout-log").await?;
    let pinned_leaf = cas.put_blob(b"pinned-artifact").await?;
    let mut pinned_tree = Tree::new();
    pinned_tree.insert(TreeEntry::new(
        "artifact.txt",
        EntryKind::Blob {
            id: pinned_leaf,
            size: 15,
        },
        FileMode::Regular,
    )?)?;
    let pinned_tree_id = cas.put_tree(&pinned_tree).await?;

    let stale_blob = cas.put_blob(b"stale-unreferenced-blob").await?;
    let mut stale_tree = Tree::new();
    stale_tree.insert(TreeEntry::new(
        "orphan.txt",
        EntryKind::Blob {
            id: stale_blob,
            size: 23,
        },
        FileMode::Regular,
    )?)?;
    let stale_tree_id = cas.put_tree(&stale_tree).await?;
    let recent_blob = cas.put_blob(b"recent-uncommitted-blob").await?;

    let two_hours = Duration::from_secs(7200);
    for id in [
        ObjectId::Blob(live_blob),
        ObjectId::Blob(sym_blob),
        ObjectId::Tree(sub_tree_id),
        ObjectId::Tree(root_tree_id),
        ObjectId::Blob(pinned_blob),
        ObjectId::Blob(pinned_leaf),
        ObjectId::Tree(pinned_tree_id),
        ObjectId::Blob(stale_blob),
        ObjectId::Tree(stale_tree_id),
    ] {
        backdate_shard(cas, &id, two_hours)?;
    }

    Ok(SeededGcFixture {
        live_blob,
        sym_blob,
        root_tree_id,
        pinned_blob,
        pinned_leaf,
        pinned_tree_id,
        stale_blob,
        stale_tree_id,
        recent_blob,
    })
}

fn backdate_shard(cas: &LocalNvmeCas, id: &ObjectId, age: Duration) -> Result<(), Box<dyn Error>> {
    let path = cas.shard_path(id);
    let target_time = SystemTime::now()
        .checked_sub(age)
        .ok_or("system clock before requested age")?;
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_modified(target_time)?;
    Ok(())
}

#[tokio::test]
async fn dry_run_and_live_gc_reclaim_only_aged_unreachable_objects() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;
    let seeded = seed_gc_fixture(&cas).await?;

    // Create stray files in tmp/ and malformed filenames in blobs/ and trees/ to ensure they are ignored.
    let tmp_stray = cas.tmp_dir().join("in-flight-upload.tmp");
    fs::write(&tmp_stray, b"temp-payload")?;
    let malformed_blob = dir.path().join("blobs").join("not-a-valid-hex.zst");
    fs::write(&malformed_blob, b"stray")?;
    let malformed_tree = dir.path().join("trees").join(".DS_Store");
    fs::write(&malformed_tree, b"stray")?;

    let roots = GcRoots {
        root_trees: vec![seeded.root_tree_id],
        pinned_objects: vec![
            ObjectId::Blob(seeded.pinned_blob),
            ObjectId::Tree(seeded.pinned_tree_id),
        ],
    };

    // Dry run reports eligible stale objects without deleting anything.
    let dry_report = collect_garbage(
        &cas,
        &roots,
        &GcConfig::new(Duration::from_secs(3600), true),
    )
    .await?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.reachable_objects, 7);
    assert_eq!(dry_report.scanned_objects, 10);
    assert_eq!(dry_report.deleted_objects, 2);
    assert_eq!(dry_report.skipped_recent_objects, 1);
    assert!(dry_report.reclaimed_bytes > 0);
    // Check shard presence on disk directly without probing `has_blob`/`has_object`,
    // which refreshes shard mtimes to prevent online-GC ABA races.
    assert!(cas.shard_path(&ObjectId::Blob(seeded.stale_blob)).is_file());
    assert!(
        cas.shard_path(&ObjectId::Tree(seeded.stale_tree_id))
            .is_file()
    );

    // Live run deletes aged unreachable objects and clears hot cache.
    let live_report = collect_garbage(
        &cas,
        &roots,
        &GcConfig::new(Duration::from_secs(3600), false),
    )
    .await?;
    assert!(!live_report.dry_run);
    assert_eq!(live_report.reachable_objects, 7);
    assert_eq!(live_report.scanned_objects, 10);
    assert_eq!(live_report.deleted_objects, 2);
    assert_eq!(live_report.skipped_recent_objects, 1);
    assert_eq!(live_report.reclaimed_bytes, dry_report.reclaimed_bytes);

    assert!(!cas.has_blob(&seeded.stale_blob).await?);
    assert!(
        !cas.has_object(&ObjectId::Tree(seeded.stale_tree_id))
            .await?
    );
    assert!(matches!(
        cas.get_blob(&seeded.stale_blob).await,
        Err(DvalinError::NotFound { .. })
    ));

    // Live, pinned, recent, tmp/, and stray malformed files remain untouched.
    assert_eq!(cas.get_blob(&seeded.live_blob).await?, b"live-blob-content");
    assert_eq!(cas.get_blob(&seeded.sym_blob).await?, b"../live.txt");
    assert_eq!(cas.get_tree(&seeded.root_tree_id).await?.len(), 3);
    assert_eq!(
        cas.get_blob(&seeded.pinned_blob).await?,
        b"pinned-stdout-log"
    );
    assert_eq!(cas.get_blob(&seeded.pinned_leaf).await?, b"pinned-artifact");
    assert_eq!(
        cas.get_blob(&seeded.recent_blob).await?,
        b"recent-uncommitted-blob"
    );
    assert!(tmp_stray.is_file());
    assert!(malformed_blob.is_file());
    assert!(malformed_tree.is_file());

    // Subsequent live run with nothing aged left to sweep deletes 0 objects.
    let second_report = collect_garbage(
        &cas,
        &roots,
        &GcConfig::new(Duration::from_secs(3600), false),
    )
    .await?;
    assert_eq!(second_report.deleted_objects, 0);
    assert_eq!(second_report.reclaimed_bytes, 0);
    assert_eq!(second_report.skipped_recent_objects, 1);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_gc_preserves_concurrent_writers_while_reclaiming_aged_garbage() -> TestResult {
    const WRITER_TASKS: usize = 6;
    const WRITES_PER_TASK: usize = 20;
    const STALE_COUNT: usize = 8;

    let dir = tempfile::tempdir()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?);

    // Seed one reachable root tree and several aged unreferenced blobs.
    let reachable_blob = cas.put_blob(b"anchored-by-ref").await?;
    let mut anchored_tree = Tree::new();
    anchored_tree.insert(TreeEntry::new(
        "anchored.txt",
        EntryKind::Blob {
            id: reachable_blob,
            size: 15,
        },
        FileMode::Regular,
    )?)?;
    let anchored_tree_id = cas.put_tree(&anchored_tree).await?;
    backdate_shard(
        &cas,
        &ObjectId::Blob(reachable_blob),
        Duration::from_secs(7200),
    )?;
    backdate_shard(
        &cas,
        &ObjectId::Tree(anchored_tree_id),
        Duration::from_secs(7200),
    )?;

    let mut stale_ids = Vec::with_capacity(STALE_COUNT);
    for idx in 0..STALE_COUNT {
        let id = cas
            .put_blob(format!("aged-stale-payload-{idx}").as_bytes())
            .await?;
        backdate_shard(&cas, &ObjectId::Blob(id), Duration::from_secs(7200))?;
        stale_ids.push(id);
    }

    let barrier = Arc::new(Barrier::new(WRITER_TASKS + 1));
    let done = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(WRITER_TASKS);

    for task_idx in 0..WRITER_TASKS {
        let cas = Arc::clone(&cas);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut written = Vec::with_capacity(WRITES_PER_TASK);
            for iter in 0..WRITES_PER_TASK {
                let payload = format!("concurrent-writer-{task_idx}-item-{iter}").into_bytes();
                let id = cas.put_blob(&payload).await?;
                written.push((id, payload));
                tokio::task::yield_now().await;
            }
            Ok::<_, DvalinError>(written)
        }));
    }

    let roots = GcRoots {
        root_trees: vec![anchored_tree_id],
        pinned_objects: Vec::new(),
    };
    let gc_cfg = GcConfig::new(Duration::from_secs(600), false);

    barrier.wait().await;
    let report = collect_garbage(&cas, &roots, &gc_cfg).await?;
    done.store(true, Ordering::Release);

    assert_eq!(report.deleted_objects, u64::try_from(STALE_COUNT)?);
    assert!(report.reclaimed_bytes > 0);

    for stale in &stale_ids {
        assert!(!cas.has_blob(stale).await?);
    }
    assert_eq!(cas.get_blob(&reachable_blob).await?, b"anchored-by-ref");

    for handle in handles {
        let written = handle.await??;
        for (id, payload) in written {
            assert!(cas.has_blob(&id).await?);
            assert_eq!(cas.get_blob(&id).await?, payload);
        }
    }

    Ok(())
}

#[tokio::test]
async fn missing_reachable_tree_returns_not_found_without_sweeping() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;
    let blob = cas.put_blob(b"keep-me").await?;
    backdate_shard(&cas, &ObjectId::Blob(blob), Duration::from_secs(7200))?;

    let missing_tree = TreeId::hash_canonical(b"nonexistent-tree");
    let roots = GcRoots {
        root_trees: vec![missing_tree],
        pinned_objects: Vec::new(),
    };

    let err = collect_garbage(&cas, &roots, &GcConfig::new(Duration::ZERO, false))
        .await
        .err()
        .ok_or("expected NotFound when reachable root tree is missing")?;
    assert!(matches!(err, dvalin_cas::CasError::NotFound { .. }));
    assert!(cas.has_blob(&blob).await?);
    Ok(())
}

#[tokio::test]
async fn aged_blobs_touched_via_has_many_or_put_reuse_survive_gc_grace_window() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    let payload_has_many = b"aged-blob-touched-by-has-many";
    let payload_has_obj = b"aged-blob-touched-by-has-object";
    let payload_put_reuse = b"aged-blob-reused-by-put-blob";
    let payload_compressed_reuse = b"aged-blob-reused-by-put-compressed";
    let payload_untouched = b"aged-blob-never-touched-should-sweep";

    let id_has_many = cas.put_blob(payload_has_many).await?;
    let id_has_obj = cas.put_blob(payload_has_obj).await?;
    let id_put_reuse = cas.put_blob(payload_put_reuse).await?;
    let id_compressed_reuse = cas.put_blob(payload_compressed_reuse).await?;
    let id_untouched = cas.put_blob(payload_untouched).await?;

    let compressed_reuse_bytes = cas
        .get_compressed_object(&ObjectId::Blob(id_compressed_reuse))
        .await?;

    // Backdate every unreferenced shard beyond min_age (1 hour).
    let two_hours = Duration::from_secs(7200);
    for id in [
        id_has_many,
        id_has_obj,
        id_put_reuse,
        id_compressed_reuse,
        id_untouched,
    ] {
        backdate_shard(&cas, &ObjectId::Blob(id), two_hours)?;
    }

    // Touch four of the aged blobs through dedup probes and puts (simulating pre-commit reuse).
    let presence = cas
        .has_many(&[
            ObjectId::Blob(id_has_many),
            ObjectId::Blob(BlobId::hash_bytes(b"nonexistent-probe")),
        ])
        .await?;
    assert_eq!(presence, vec![true, false]);
    assert!(cas.has_object(&ObjectId::Blob(id_has_obj)).await?);
    assert_eq!(cas.put_blob(payload_put_reuse).await?, id_put_reuse);
    cas.put_compressed_object(
        &ObjectId::Blob(id_compressed_reuse),
        &compressed_reuse_bytes,
    )
    .await?;

    // Online GC with 1-hour grace window sweeps ONLY the untouched aged blob.
    let report = collect_garbage(
        &cas,
        &GcRoots::new(),
        &GcConfig::new(Duration::from_secs(3600), false),
    )
    .await?;
    assert_eq!(report.scanned_objects, 5);
    assert_eq!(report.deleted_objects, 1);
    assert_eq!(report.skipped_recent_objects, 4);

    assert!(!cas.has_blob(&id_untouched).await?);
    assert_eq!(cas.get_blob(&id_has_many).await?, payload_has_many);
    assert_eq!(cas.get_blob(&id_has_obj).await?, payload_has_obj);
    assert_eq!(cas.get_blob(&id_put_reuse).await?, payload_put_reuse);
    assert_eq!(
        cas.get_blob(&id_compressed_reuse).await?,
        payload_compressed_reuse
    );
    Ok(())
}
