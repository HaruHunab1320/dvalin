//! Integration and property tests for `LocalNvmeCas` (`SIXDEV-304` / `M1-B1`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dvalin_cas::{CasError, LocalCasConfig, LocalNvmeCas};
use dvalin_core::{BlobId, CasStore, DvalinError, EntryKind, FileMode, ObjectId, Tree, TreeEntry};
use proptest::prelude::*;
use tokio::sync::Barrier;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_tree(seed: &[u8]) -> dvalin_core::Result<Tree> {
    let mut tree = Tree::new();
    let blob_id = BlobId::hash_bytes(seed);
    let size = u64::try_from(seed.len()).map_err(|err| DvalinError::Internal(err.to_string()))?;
    tree.insert(TreeEntry::new(
        "payload.bin",
        EntryKind::Blob { id: blob_id, size },
        FileMode::Regular,
    )?)?;
    tree.insert(TreeEntry::new(
        "run.sh",
        EntryKind::Blob { id: blob_id, size },
        FileMode::Executable,
    )?)?;
    Ok(tree)
}

#[tokio::test]
async fn sharded_layout_round_trip_and_has_many() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    assert!(dir.path().join("blobs").is_dir());
    assert!(dir.path().join("trees").is_dir());
    assert!(dir.path().join("tmp").is_dir());

    let data = b"sharded-cas-payload-for-dvalin";
    let blob_id = cas.put_blob(data).await?;
    let blob_hex = blob_id.to_hex();
    let expected_blob_path = dir
        .path()
        .join("blobs")
        .join(&blob_hex[..2])
        .join(&blob_hex[2..4])
        .join(format!("{blob_hex}.zst"));
    assert_eq!(cas.shard_path(&ObjectId::Blob(blob_id)), expected_blob_path);
    assert!(expected_blob_path.is_file());

    let tree = sample_tree(data)?;
    let tree_id = cas.put_tree(&tree).await?;
    let tree_hex = tree_id.to_hex();
    let expected_tree_path = dir
        .path()
        .join("trees")
        .join(&tree_hex[..2])
        .join(&tree_hex[2..4])
        .join(format!("{tree_hex}.zst"));
    assert_eq!(cas.shard_path(&ObjectId::Tree(tree_id)), expected_tree_path);
    assert!(expected_tree_path.is_file());

    assert!(cas.has_blob(&blob_id).await?);
    assert!(cas.has_object(&ObjectId::Blob(blob_id)).await?);
    assert!(cas.has_object(&ObjectId::Tree(tree_id)).await?);

    let missing_blob = BlobId::hash_bytes(b"definitely-missing");
    let presence = cas
        .has_many(&[
            ObjectId::Blob(blob_id),
            ObjectId::Blob(missing_blob),
            ObjectId::Tree(tree_id),
        ])
        .await?;
    assert_eq!(presence, vec![true, false, true]);

    assert_eq!(cas.get_blob(&blob_id).await?, data);
    assert_eq!(cas.get_tree(&tree_id).await?, tree);

    let missing_err = cas
        .get_blob(&missing_blob)
        .await
        .err()
        .ok_or("expected NotFound for missing blob")?;
    assert!(matches!(missing_err, DvalinError::NotFound { .. }));

    let compressed = cas.get_compressed_object(&ObjectId::Blob(blob_id)).await?;
    let dir2 = tempfile::tempdir()?;
    let cas2 = LocalNvmeCas::new(LocalCasConfig::new(dir2.path()))?;
    cas2.put_compressed_object(&ObjectId::Blob(blob_id), &compressed)
        .await?;
    assert_eq!(cas2.get_blob(&blob_id).await?, data);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn fifty_task_concurrency_stress_identical_and_distinct() -> TestResult {
    const TASKS: usize = 50;

    let dir = tempfile::tempdir()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?);
    let barrier = Arc::new(Barrier::new(TASKS));

    let shared_blob = vec![0x5Au8; 64 * 1024];
    let expected_shared_id = BlobId::hash_bytes(&shared_blob);
    let shared_tree = sample_tree(b"shared-tree-seed")?;
    let expected_shared_tree_id = shared_tree.compute_id()?;

    let mut handles = Vec::with_capacity(TASKS);
    for idx in 0..TASKS {
        let cas = Arc::clone(&cas);
        let barrier = Arc::clone(&barrier);
        let shared_blob = shared_blob.clone();
        let shared_tree = shared_tree.clone();

        handles.push(tokio::spawn(async move {
            barrier.wait().await;

            // Race all 50 tasks to put the identical blob and identical tree simultaneously.
            let got_shared_id = cas.put_blob(&shared_blob).await?;
            if got_shared_id != expected_shared_id {
                return Err(format!("shared blob id mismatch: {got_shared_id}").into());
            }

            let got_shared_tree_id = cas.put_tree(&shared_tree).await?;
            if got_shared_tree_id != expected_shared_tree_id {
                return Err(format!("shared tree id mismatch: {got_shared_tree_id}").into());
            }

            // Also put & get task-distinct blobs and trees.
            let distinct_payload =
                format!("worker-{idx}-payload-{}", "x".repeat(1024)).into_bytes();
            let distinct_id = cas.put_blob(&distinct_payload).await?;
            let distinct_tree = sample_tree(&distinct_payload)?;
            let distinct_tree_id = cas.put_tree(&distinct_tree).await?;

            let read_shared = cas.get_blob(&expected_shared_id).await?;
            if read_shared != shared_blob {
                return Err("shared blob payload mismatch".into());
            }

            let read_distinct = cas.get_blob(&distinct_id).await?;
            if read_distinct != distinct_payload {
                return Err("distinct blob payload mismatch".into());
            }

            let read_shared_tree = cas.get_tree(&expected_shared_tree_id).await?;
            if read_shared_tree != shared_tree {
                return Err("shared tree mismatch".into());
            }

            let read_distinct_tree = cas.get_tree(&distinct_tree_id).await?;
            if read_distinct_tree != distinct_tree {
                return Err("distinct tree mismatch".into());
            }

            Ok::<(), Box<dyn Error + Send + Sync>>(())
        }));
    }

    for handle in handles {
        handle
            .await
            .map_err(|err| format!("spawned task failed: {err}"))?
            .map_err(|err| -> Box<dyn Error> { err })?;
    }

    // Ensure no orphaned temp files remain in `<root>/tmp`.
    let tmp_entries = fs::read_dir(cas.tmp_dir())?.count();
    assert_eq!(tmp_entries, 0);
    Ok(())
}

#[tokio::test]
async fn bit_flip_and_truncation_corruption_return_hash_mismatch() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    // 1. Bit-flip in compressed blob payload on disk.
    let payload = b"integrity-critical-blob-content-1234567890".repeat(32);
    let blob_id = cas.put_blob(&payload).await?;
    let blob_path = cas.shard_path(&ObjectId::Blob(blob_id));

    cas.clear_cache();
    let mut file = OpenOptions::new().read(true).write(true).open(&blob_path)?;
    let len = file.metadata()?.len();
    let flip_pos = len / 2;
    file.seek(SeekFrom::Start(flip_pos))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)?;
    byte[0] ^= 0xFF;
    file.seek(SeekFrom::Start(flip_pos))?;
    file.write_all(&byte)?;
    file.sync_all()?;
    drop(file);

    let err = cas
        .get_blob(&blob_id)
        .await
        .err()
        .ok_or("expected HashMismatch after bit flip")?;
    assert!(
        matches!(err, DvalinError::HashMismatch { .. }),
        "expected HashMismatch, got {err:?}"
    );

    // 2. Half-truncation of compressed tree file on disk.
    let tree = sample_tree(b"tree-corruption-seed")?;
    let tree_id = cas.put_tree(&tree).await?;
    let tree_path = cas.shard_path(&ObjectId::Tree(tree_id));

    cas.clear_cache();
    let tree_len = fs::metadata(&tree_path)?.len();
    let tree_file = OpenOptions::new().write(true).open(&tree_path)?;
    tree_file.set_len(tree_len / 2)?;
    tree_file.sync_all()?;
    drop(tree_file);

    let tree_err = cas
        .get_tree(&tree_id)
        .await
        .err()
        .ok_or("expected HashMismatch after tree truncation")?;
    assert!(
        matches!(tree_err, DvalinError::HashMismatch { .. }),
        "expected HashMismatch, got {tree_err:?}"
    );

    // 3. Zero-byte truncation even on empty blob b"".
    let empty_id = cas.put_blob(b"").await?;
    let empty_path = cas.shard_path(&ObjectId::Blob(empty_id));
    cas.clear_cache();
    let empty_file = OpenOptions::new().write(true).open(&empty_path)?;
    empty_file.set_len(0)?;
    empty_file.sync_all()?;
    drop(empty_file);

    let empty_err = cas
        .get_blob(&empty_id)
        .await
        .err()
        .ok_or("expected HashMismatch after zero-byte truncation")?;
    assert!(matches!(empty_err, DvalinError::HashMismatch { .. }));

    // 4. Valid zstd frame containing wrong plaintext (tampered payload replacement).
    let tampered_zst = zstd::encode_all(&b"evil-tampered-bytes"[..], 3)?;
    let victim_id = cas.put_blob(b"authentic-bytes").await?;
    let victim_path = cas.shard_path(&ObjectId::Blob(victim_id));
    cas.clear_cache();
    fs::write(&victim_path, &tampered_zst)?;

    let tampered_err = cas
        .get_blob(&victim_id)
        .await
        .err()
        .ok_or("expected HashMismatch on tampered zstd replacement")?;
    assert!(matches!(tampered_err, DvalinError::HashMismatch { .. }));

    // 5. put_compressed_object must reject mismatched compressed bytes before persisting.
    let missing_id = BlobId::hash_bytes(b"unwritten-object");
    let put_err = cas
        .put_compressed_object(&ObjectId::Blob(missing_id), &tampered_zst)
        .await
        .err()
        .ok_or("expected HashMismatch from put_compressed_object")?;
    assert!(matches!(put_err, CasError::HashMismatch { .. }));
    assert!(!cas.has_blob(&missing_id).await?);
    Ok(())
}

#[tokio::test]
async fn bounded_lru_byte_budget_eviction_and_cache_stats() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut cfg = LocalCasConfig::new(dir.path());
    cfg.max_cache_bytes = 100;
    cfg.max_cache_entry_bytes = 60;
    let cas = LocalNvmeCas::new(cfg)?;

    let b1 = vec![1u8; 40];
    let b2 = vec![2u8; 40];
    let b3 = vec![3u8; 40];
    let big = vec![4u8; 80]; // Exceeds max_cache_entry_bytes (60)

    let id1 = cas.put_blob(&b1).await?;
    let id2 = cas.put_blob(&b2).await?;

    let s1 = cas.stats();
    assert_eq!(s1.entries, 2);
    assert_eq!(s1.bytes_used, 80);
    assert_eq!(s1.hits, 0);
    assert_eq!(s1.misses, 0);

    // Touch id1 so id2 becomes LRU, then insert id3 (40 bytes) -> evicts id2 (40 bytes).
    assert_eq!(cas.get_blob(&id1).await?, b1);
    let s2 = cas.stats();
    assert_eq!(s2.hits, 1);
    assert_eq!(s2.misses, 0);

    let id3 = cas.put_blob(&b3).await?;
    let s3 = cas.stats();
    assert_eq!(s3.entries, 2);
    assert_eq!(s3.bytes_used, 80);

    // id1 and id3 must be hits; id2 was evicted so it must be a miss (and re-loaded from disk).
    assert_eq!(cas.get_blob(&id1).await?, b1);
    assert_eq!(cas.get_blob(&id3).await?, b3);
    assert_eq!(cas.stats().hits, 3);
    assert_eq!(cas.stats().misses, 0);

    assert_eq!(cas.get_blob(&id2).await?, b2);
    let s4 = cas.stats();
    assert_eq!(s4.hits, 3);
    assert_eq!(s4.misses, 1);
    assert!(s4.bytes_used <= 100);

    // Oversized entry (> max_cache_entry_bytes) must NOT be cached or evict existing entries.
    let big_id = cas.put_blob(&big).await?;
    let s5 = cas.stats();
    assert_eq!(s5.entries, 2);
    assert_eq!(s5.bytes_used, 80);

    assert_eq!(cas.get_blob(&big_id).await?, big);
    let s6 = cas.stats();
    assert_eq!(s6.misses, 2);
    assert_eq!(s6.entries, 2);
    assert_eq!(s6.bytes_used, 80);

    // max_cache_bytes == 0 disables caching completely (even for 0-byte blobs).
    let dir_zero = tempfile::tempdir()?;
    let mut cfg_zero = LocalCasConfig::new(dir_zero.path());
    cfg_zero.max_cache_bytes = 0;
    let cas_zero = LocalNvmeCas::new(cfg_zero)?;
    let empty_id = cas_zero.put_blob(b"").await?;
    assert_eq!(cas_zero.get_blob(&empty_id).await?, b"");
    let sz = cas_zero.stats();
    assert_eq!(sz.entries, 0);
    assert_eq!(sz.bytes_used, 0);
    assert_eq!(sz.hits, 0);
    assert_eq!(sz.misses, 1);
    Ok(())
}

#[test]
fn proptest_zstd_roundtrip_and_blake3_integrity() -> TestResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 64,
        ..ProptestConfig::default()
    });

    runner.run(
        &(proptest::collection::vec(any::<u8>(), 0..16384), 1..=5_i32),
        |(payload, level)| {
            let mut cfg = LocalCasConfig::new(dir.path());
            cfg.zstd_level = level;
            let level_cas = LocalNvmeCas::new(cfg)
                .map_err(|err| TestCaseError::fail(format!("init cas failed: {err}")))?;

            rt.block_on(async {
                let expected_id = BlobId::hash_bytes(&payload);
                let stored_id = level_cas
                    .put_blob(&payload)
                    .await
                    .map_err(|err| TestCaseError::fail(format!("put_blob failed: {err}")))?;
                prop_assert_eq!(stored_id, expected_id);

                let present = level_cas
                    .has_blob(&stored_id)
                    .await
                    .map_err(|err| TestCaseError::fail(format!("has_blob failed: {err}")))?;
                prop_assert!(present);

                // Clear cache before reading back to force zstd decompression + BLAKE3 check.
                cas.clear_cache();
                level_cas.clear_cache();

                let round_trip = level_cas
                    .get_blob(&stored_id)
                    .await
                    .map_err(|err| TestCaseError::fail(format!("get_blob failed: {err}")))?;
                prop_assert_eq!(round_trip, payload);
                Ok(())
            })
        },
    )?;
    Ok(())
}

#[tokio::test]
async fn zstd_decompression_bomb_exceeding_max_decompressed_bytes_is_rejected() -> TestResult {
    const MAX_BYTES: usize = 32 * 1024;

    let dir = tempfile::tempdir()?;
    let mut cfg = LocalCasConfig::new(dir.path());
    cfg.max_decompressed_bytes = MAX_BYTES;
    let cas = LocalNvmeCas::new(cfg)?;

    // Exact boundary succeeds cleanly on both ingestion and disk read-back.
    let exact_payload = vec![0xA5u8; MAX_BYTES];
    let exact_id = BlobId::hash_bytes(&exact_payload);
    let exact_zst = zstd::encode_all(exact_payload.as_slice(), 3)?;
    cas.put_compressed_object(&ObjectId::Blob(exact_id), &exact_zst)
        .await?;
    cas.clear_cache();
    assert_eq!(cas.get_blob(&exact_id).await?, exact_payload);

    // Crafted highly-compressible zstd bomb (4 MiB zeros -> tiny compressed frame) aborts cleanly.
    let bomb_payload = vec![0u8; 4 * 1024 * 1024];
    let bomb_id = BlobId::hash_bytes(&bomb_payload);
    let bomb_zst = zstd::encode_all(bomb_payload.as_slice(), 3)?;
    assert!(bomb_zst.len() < 4096);

    let put_err = cas
        .put_compressed_object(&ObjectId::Blob(bomb_id), &bomb_zst)
        .await
        .err()
        .ok_or("expected Decompression error on zstd bomb ingestion")?;
    assert!(
        matches!(put_err, CasError::Decompression(_)),
        "expected CasError::Decompression, got {put_err:?}"
    );
    assert!(!cas.has_blob(&bomb_id).await?);

    // Just-over-limit payload (+1 byte) also rejected cleanly on put_compressed_object and get_blob.
    let over_payload = vec![0x5Au8; MAX_BYTES + 1];
    let over_id = BlobId::hash_bytes(&over_payload);
    let over_zst = zstd::encode_all(over_payload.as_slice(), 3)?;
    let over_err = cas
        .put_compressed_object(&ObjectId::Blob(over_id), &over_zst)
        .await
        .err()
        .ok_or("expected Decompression error at MAX_BYTES + 1")?;
    assert!(matches!(over_err, CasError::Decompression(_)));

    // Simulate a pre-existing bomb shard on disk; get_blob must abort cleanly without OOM.
    let bomb_path = cas.shard_path(&ObjectId::Blob(bomb_id));
    if let Some(parent) = bomb_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&bomb_path, &bomb_zst)?;
    cas.clear_cache();

    let read_err = cas
        .get_blob(&bomb_id)
        .await
        .err()
        .ok_or("expected error reading zstd bomb from disk")?;
    assert!(
        matches!(read_err, DvalinError::Storage(ref msg) if msg.contains("decompression") || msg.contains("max_decompressed_bytes")),
        "expected DvalinError::Storage decompression failure, got {read_err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn put_blobs_batch_and_put_trees_batch_dedup_lru_mtime_and_size_limit() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut cfg = LocalCasConfig::new(dir.path());
    cfg.max_decompressed_bytes = 2048;
    let cas = LocalNvmeCas::new(cfg)?;

    assert_eq!(cas.put_blobs_batch(&[]).await?, Vec::new());
    assert_eq!(cas.put_trees_batch(&[]).await?, Vec::new());

    // Pre-existing blob with an old mtime must keep puts unchanged while refreshing its mtime.
    let existing_payload = b"already-on-disk-blob".to_vec();
    let existing_id = cas.put_blob(&existing_payload).await?;
    let existing_path = cas.shard_path(&ObjectId::Blob(existing_id));
    let old_timestamp = SystemTime::now()
        .checked_sub(Duration::from_secs(3600))
        .ok_or("clock underflow")?;
    OpenOptions::new()
        .write(true)
        .open(&existing_path)?
        .set_modified(old_timestamp)?;
    let prior_mtime = fs::metadata(&existing_path)?.modified()?;
    cas.clear_cache();

    let b1 = b"batch-blob-alpha".to_vec();
    let b2 = b"batch-blob-beta".to_vec();
    let before_stats = cas.stats();
    assert_eq!(before_stats.puts, 1);

    let batch_blobs = vec![existing_payload.clone(), b1.clone(), b2.clone(), b1.clone()];
    let blob_ids = cas.put_blobs_batch(&batch_blobs).await?;
    assert_eq!(blob_ids.len(), 4);
    assert_eq!(blob_ids[0], existing_id);
    assert_eq!(blob_ids[1], BlobId::hash_bytes(&b1));
    assert_eq!(blob_ids[2], BlobId::hash_bytes(&b2));
    assert_eq!(blob_ids[3], blob_ids[1]);

    let after_blobs = cas.stats();
    assert_eq!(after_blobs.puts, 3);
    assert_eq!(
        after_blobs.put_bytes,
        u64::try_from(existing_payload.len() + b1.len() + b2.len())?
    );
    let refreshed_mtime = fs::metadata(&existing_path)?.modified()?;
    assert!(refreshed_mtime > prior_mtime);

    // Newly written batch items serve immediate RAM LRU hits.
    assert_eq!(cas.get_blob(&blob_ids[1]).await?, b1);
    assert_eq!(cas.get_blob(&blob_ids[2]).await?, b2);
    assert_eq!(cas.stats().hits, after_blobs.hits + 2);
    assert_eq!(cas.stats().misses, after_blobs.misses);

    cas.clear_cache();
    assert_eq!(cas.get_blob(&blob_ids[1]).await?, b1);
    assert_eq!(cas.get_blob(&blob_ids[2]).await?, b2);

    // Test put_trees_batch with duplicates, LRU hit, and disk read-back.
    let t1 = sample_tree(b"tree-batch-one")?;
    let t2 = sample_tree(b"tree-batch-two")?;
    let tree_ids = cas
        .put_trees_batch(&[t1.clone(), t2.clone(), t1.clone()])
        .await?;
    assert_eq!(tree_ids.len(), 3);
    assert_eq!(tree_ids[0], t1.compute_id()?);
    assert_eq!(tree_ids[1], t2.compute_id()?);
    assert_eq!(tree_ids[2], tree_ids[0]);
    assert_eq!(cas.stats().puts, 5);

    let hits_before_trees = cas.stats().hits;
    assert_eq!(cas.get_tree(&tree_ids[0]).await?, t1);
    assert_eq!(cas.get_tree(&tree_ids[1]).await?, t2);
    assert_eq!(cas.stats().hits, hits_before_trees + 2);

    cas.clear_cache();
    assert_eq!(cas.get_tree(&tree_ids[0]).await?, t1);
    assert_eq!(cas.get_tree(&tree_ids[1]).await?, t2);

    // Atomic max_decompressed_bytes enforcement: rejects batch upfront before writing siblings.
    let small_unwritten = b"never-persisted-sibling".to_vec();
    let small_unwritten_id = BlobId::hash_bytes(&small_unwritten);
    let oversized = vec![0x7Au8; 4096];
    let oversized_err = cas
        .put_blobs_batch(&[small_unwritten, oversized])
        .await
        .err()
        .ok_or("expected ObjectTooLarge failure for oversized batch item")?;
    assert!(matches!(oversized_err, DvalinError::Storage(_)));
    assert!(!cas.has_blob(&small_unwritten_id).await?);
    assert_eq!(fs::read_dir(cas.tmp_dir())?.count(), 0);
    Ok(())
}
