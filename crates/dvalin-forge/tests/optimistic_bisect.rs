//! Integration tests for `OptimisticLandPipeline`, `BisectEngine`, and 3-way compensating
//! revert (`M4-A1` / `SIXDEV-316`).

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    CanonicalPath, CasStore, ChangesetId, FileMode, LeafEntry, LeafKind, RepoId, TreeId,
    TreeMergeConflictKind, build_merkle_tree,
};
use dvalin_forge::action_cache::{ActionCache, CacheTrustTier};
use dvalin_forge::bisect::{
    BatchCommit, BisectEngine, BisectError, BisectRequest, CasObjectLookup, RevertOutcome,
};
use dvalin_forge::graph::{TargetGraph, TargetTier};
use dvalin_forge::queue::{
    BatchStatus, CandidateGateOutcome, OptimisticLandPipeline, OptimisticQueueConfig, QueueError,
};
use dvalin_forge::sandbox::{SandboxConfig, SandboxIsolation};
use dvalin_forge::worker::{WarmWorkerPool, WorkerPoolConfig};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

struct ForgeHarness {
    _temp: TempDir,
    cas: Arc<LocalNvmeCas>,
    action_cache: ActionCache,
    pool: WarmWorkerPool,
    repo_id: RepoId,
}

fn setup_harness(temp: TempDir, repo_name: &str) -> Result<ForgeHarness, Box<dyn Error>> {
    setup_harness_with_sandbox(temp, repo_name, SandboxConfig::new(Duration::from_secs(15)))
}

fn setup_harness_with_sandbox(
    temp: TempDir,
    repo_name: &str,
    sandbox: SandboxConfig,
) -> Result<ForgeHarness, Box<dyn Error>> {
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        temp.path().join("cas"),
    ))?);
    let action_cache = ActionCache::new(
        temp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;
    let workspaces = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("ws-cache"),
        temp.path().join("ws-roots"),
    )));
    let pool_cfg = WorkerPoolConfig::new(2).with_default_sandbox(sandbox);
    let pool = WarmWorkerPool::new(pool_cfg, Arc::clone(&cas) as Arc<dyn CasStore>, workspaces)?;
    let repo_id = RepoId::parse(repo_name)?;

    Ok(ForgeHarness {
        _temp: temp,
        cas,
        action_cache,
        pool,
        repo_id,
    })
}

async fn commit_tree(
    cas: &dyn CasStore,
    files: &BTreeMap<CanonicalPath, Vec<u8>>,
) -> Result<TreeId, Box<dyn Error>> {
    let mut leaves = Vec::with_capacity(files.len());
    for (path, bytes) in files {
        let blob_id = cas.put_blob(bytes).await?;
        let size = u64::try_from(bytes.len())?;
        leaves.push(LeafEntry::new(
            path.clone(),
            FileMode::Regular,
            LeafKind::Blob { id: blob_id, size },
        )?);
    }

    let snapshot = build_merkle_tree(leaves)?;
    for tree in snapshot.trees.values() {
        let _ = cas.put_tree(tree).await?;
    }
    Ok(snapshot.root)
}

async fn read_tree_files(
    cas: &dyn CasStore,
    root: TreeId,
) -> Result<BTreeMap<CanonicalPath, Vec<u8>>, Box<dyn Error>> {
    let mut lookup = CasObjectLookup::new();
    let snap = lookup.load_tree_dag(cas, root).await?;
    let leaves = snap.flatten()?;
    let mut out = BTreeMap::new();
    for (path, entry) in leaves {
        if let LeafKind::Blob { id, .. } = entry.kind {
            out.insert(path, cas.get_blob(&id).await?);
        }
    }
    Ok(out)
}

fn make_commit_id(label: &str) -> ChangesetId {
    ChangesetId::hash_canonical(label.as_bytes())
}

fn standard_manifest() -> &'static str {
    r#"
[targets.fast_bad]
tier = "fast"
sources = ["crates/bad/**/*.rs"]
command = [
  "/bin/sh",
  "-c",
  "while IFS= read -r line; do case \"$line\" in *SYNTAX_ERROR*) exit 1;; esac; done < crates/bad/src/lib.rs"
]

[targets.fast_other]
tier = "fast"
sources = ["crates/other/**/*.txt"]
command = [
  "/bin/sh",
  "-c",
  "for f in crates/other/*.txt; do while IFS= read -r line; do case \"$line\" in *SYNTAX_ERROR*) exit 1;; esac; done < \"$f\"; done"
]

[targets.heavy_bad]
tier = "heavy"
sources = ["crates/bad/**/*.rs"]
command = [
  "/bin/sh",
  "-c",
  "while IFS= read -r line; do case \"$line\" in *SUBTLE_BUG*) exit 1;; esac; done < crates/bad/src/lib.rs"
]

[targets.heavy_other]
tier = "heavy"
sources = ["crates/other/**/*.txt"]
command = [
  "/bin/sh",
  "-c",
  "for f in crates/other/*.txt; do while IFS= read -r line; do case \"$line\" in *CORRUPT*) exit 1;; esac; done < \"$f\"; done"
]
"#
}

async fn build_ten_commit_batch(
    cas: &dyn CasStore,
    initial_tree: TreeId,
    mut files: BTreeMap<CanonicalPath, Vec<u8>>,
    bad_path: &CanonicalPath,
) -> Result<Vec<BatchCommit>, Box<dyn Error>> {
    let mut commits = Vec::with_capacity(10);
    let mut prev_tree = initial_tree;
    for idx in 0..10usize {
        let changed_path = if idx == 4 {
            files.insert(
                bad_path.clone(),
                b"pub fn calc() -> i32 {\n    // SUBTLE_BUG: broken logic\n    0\n}\n".to_vec(),
            );
            bad_path.clone()
        } else {
            let p = CanonicalPath::parse(&format!("crates/other/file_{idx}.txt"))?;
            files.insert(p.clone(), format!("valid-{idx}\n").into_bytes());
            p
        };

        let next_tree = commit_tree(cas, &files).await?;
        commits.push(BatchCommit::new(
            make_commit_id(&format!("commit-{idx}")),
            prev_tree,
            next_tree,
            vec![changed_path],
            format!("commit #{idx}"),
        ));
        prev_tree = next_tree;
    }
    Ok(commits)
}

async fn verify_reverted_ten_commit_tree(
    cas: &dyn CasStore,
    revert_tree: TreeId,
    bad_path: &CanonicalPath,
    clean_bad_bytes: &[u8],
) -> TestResult {
    let reverted_files = read_tree_files(cas, revert_tree).await?;
    assert_eq!(
        reverted_files.get(bad_path),
        Some(&clean_bad_bytes.to_vec())
    );
    for idx in (0..10usize).filter(|&i| i != 4) {
        let p = CanonicalPath::parse(&format!("crates/other/file_{idx}.txt"))?;
        assert_eq!(
            reverted_files.get(&p),
            Some(&format!("valid-{idx}\n").into_bytes()),
            "expected preserved file `{p}` in reverted tree"
        );
    }
    Ok(())
}

#[tokio::test]
async fn ten_commit_batch_bisects_culprit_and_preserves_subsequent_commits() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-m4-bisect")?;
    let graph = Arc::new(TargetGraph::from_toml_str(standard_manifest())?);

    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;
    let readme_path = CanonicalPath::parse("crates/other/README.txt")?;
    let clean_bad_bytes = b"pub fn calc() -> i32 {\n    42\n}\n".to_vec();

    let mut files = BTreeMap::new();
    files.insert(bad_path.clone(), clean_bad_bytes.clone());
    files.insert(readme_path, b"other crate\n".to_vec());
    let initial_tree = commit_tree(harness.cas.as_ref(), &files).await?;

    let config = OptimisticQueueConfig::new(10)
        .with_max_flaky_retries(0)
        .with_default_timeout(Duration::from_secs(10));
    let pipeline = OptimisticLandPipeline::new(
        config,
        Arc::clone(&graph),
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        initial_tree,
    )?;

    let commits =
        build_ten_commit_batch(harness.cas.as_ref(), initial_tree, files, &bad_path).await?;
    for (idx, commit) in commits.iter().enumerate() {
        let gate = pipeline.submit_candidate(commit.clone()).await?;
        match gate {
            CandidateGateOutcome::OptimisticallyLanded { queue_position, .. } => {
                assert_eq!(queue_position, idx + 1);
            }
            CandidateGateOutcome::RejectedFastGate { failed_targets, .. } => {
                return Err(format!(
                    "expected commit {idx} to pass Fast gate, rejected: {failed_targets:?}"
                )
                .into());
            }
        }
    }

    assert_eq!(pipeline.pending_len(), 10);
    assert!(pipeline.should_flush());

    let outcome = pipeline.flush_heavy_batch().await?;
    assert_eq!(outcome.commits_flushed, 10);
    assert_eq!(outcome.base_tree, initial_tree);

    let BatchStatus::RevertedCulprit {
        bisect_report,
        revert_outcome,
        clean_post_revert_verified,
    } = outcome.status
    else {
        return Err(format!(
            "expected BatchStatus::RevertedCulprit, got {:?}",
            outcome.status
        )
        .into());
    };

    assert_eq!(bisect_report.culprit_index, 4);
    assert_eq!(bisect_report.culprit_changeset, commits[4].changeset_id);
    assert_eq!(bisect_report.failed_targets, vec!["heavy_bad".to_owned()]);
    assert!(bisect_report.steps_taken <= 4);
    assert!(bisect_report.cache_hits >= 1);
    assert_eq!(
        bisect_report.total_runs,
        bisect_report.cache_hits + bisect_report.worker_runs
    );
    assert!(clean_post_revert_verified);

    let RevertOutcome::Applied {
        culprit_changeset,
        revert_tree,
        preserved_commits,
        merge_conflicts_if_any,
    } = revert_outcome
    else {
        return Err(format!("expected clean compensating revert, got {revert_outcome:?}").into());
    };

    assert_eq!(culprit_changeset, commits[4].changeset_id);
    assert_eq!(merge_conflicts_if_any.len(), 0);
    let expected_preserved: Vec<ChangesetId> =
        commits[5..].iter().map(|c| c.changeset_id).collect();
    assert_eq!(preserved_commits, expected_preserved);
    assert_eq!(outcome.confirmed_tree, revert_tree);
    assert_eq!(pipeline.confirmed_tree(), revert_tree);
    assert_eq!(pipeline.optimistic_head_tree(), revert_tree);
    assert_eq!(pipeline.pending_len(), 0);

    verify_reverted_ten_commit_tree(
        harness.cas.as_ref(),
        revert_tree,
        &bad_path,
        &clean_bad_bytes,
    )
    .await?;

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn flaky_heavy_test_recovers_without_bisection() -> TestResult {
    let temp = TempDir::new()?;
    let marker_path = temp.path().join("flaky-attempt-1.marker");
    let harness = setup_harness_with_sandbox(
        temp,
        "dvalin-m4-flaky",
        SandboxConfig::new(Duration::from_secs(15)).with_isolation(SandboxIsolation::HostProcess),
    )?;

    let manifest = r#"
[targets.fast_lint]
tier = "fast"
sources = ["crates/app/**/*.rs"]
command = ["/bin/sh", "-c", "test -f crates/app/src/lib.rs"]

[targets.heavy_flaky]
tier = "heavy"
sources = ["crates/app/**/*.rs"]
command = [
  "/bin/sh",
  "-c",
  "if [ ! -f \"$FLAKY_MARKER_PATH\" ]; then : > \"$FLAKY_MARKER_PATH\"; exit 1; fi"
]
"#;
    let graph = Arc::new(TargetGraph::from_toml_str(manifest)?);
    let app_path = CanonicalPath::parse("crates/app/src/lib.rs")?;

    let mut base_files = BTreeMap::new();
    base_files.insert(app_path.clone(), b"pub fn init() {}\n".to_vec());
    let base_tree = commit_tree(harness.cas.as_ref(), &base_files).await?;

    let mut next_files = base_files;
    next_files.insert(app_path.clone(), b"pub fn init() { let _ = 1; }\n".to_vec());
    let head_tree = commit_tree(harness.cas.as_ref(), &next_files).await?;

    let default_env = BTreeMap::from([(
        "FLAKY_MARKER_PATH".to_owned(),
        marker_path.to_string_lossy().into_owned(),
    )]);
    let config = OptimisticQueueConfig::new(4)
        .with_max_flaky_retries(2)
        .with_default_env(default_env)
        .with_default_timeout(Duration::from_secs(10));
    let pipeline = OptimisticLandPipeline::new(
        config,
        graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        base_tree,
    )?;

    let candidate = BatchCommit::new(
        make_commit_id("flaky-cs-1"),
        base_tree,
        head_tree,
        vec![app_path],
        "trigger flaky heavy check",
    );
    assert!(matches!(
        pipeline.submit_candidate(candidate).await?,
        CandidateGateOutcome::OptimisticallyLanded {
            queue_position: 1,
            ..
        }
    ));

    let outcome = pipeline.flush_heavy_batch().await?;
    assert!(marker_path.is_file());
    assert_eq!(outcome.commits_flushed, 1);
    assert_eq!(outcome.confirmed_tree, head_tree);
    assert_eq!(pipeline.confirmed_tree(), head_tree);
    assert_eq!(pipeline.pending_len(), 0);
    assert_eq!(
        outcome.status,
        BatchStatus::FlakyRecovered { retries_used: 1 }
    );

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn fast_pre_land_gate_rejects_bad_commit_before_queue() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-m4-fast-gate")?;
    let graph = Arc::new(TargetGraph::from_toml_str(standard_manifest())?);

    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;
    let mut files = BTreeMap::new();
    files.insert(bad_path.clone(), b"pub fn ok() -> i32 { 1 }\n".to_vec());
    let base_tree = commit_tree(harness.cas.as_ref(), &files).await?;

    let mut bad_files = files.clone();
    bad_files.insert(
        bad_path.clone(),
        b"// SYNTAX_ERROR\npub fn broken() {}\n".to_vec(),
    );
    let bad_tree = commit_tree(harness.cas.as_ref(), &bad_files).await?;

    let pipeline = OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(5).with_max_flaky_retries(0),
        graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        base_tree,
    )?;

    let bad_commit = BatchCommit::new(
        make_commit_id("bad-fast-cs"),
        base_tree,
        bad_tree,
        vec![bad_path.clone()],
        "bad syntax commit",
    );

    match pipeline.submit_candidate(bad_commit.clone()).await? {
        CandidateGateOutcome::RejectedFastGate {
            changeset_id,
            failed_targets,
            checked_targets,
            cache_hits,
        } => {
            assert_eq!(changeset_id, bad_commit.changeset_id);
            assert_eq!(failed_targets, vec!["fast_bad".to_owned()]);
            assert_eq!(checked_targets, vec!["fast_bad".to_owned()]);
            assert_eq!(cache_hits, 0);
        }
        CandidateGateOutcome::OptimisticallyLanded { .. } => {
            return Err("expected fast gate rejection".into());
        }
    }

    assert_eq!(pipeline.pending_len(), 0);
    assert_eq!(pipeline.optimistic_head_tree(), base_tree);
    assert_eq!(pipeline.confirmed_tree(), base_tree);

    // Re-submitting the exact failing commit does NOT hit ActionCache (`P0-4` forbids caching
    // non-zero exit codes) and re-evaluates cleanly to rejection.
    match pipeline.submit_candidate(bad_commit).await? {
        CandidateGateOutcome::RejectedFastGate {
            failed_targets,
            cache_hits,
            ..
        } => {
            assert_eq!(failed_targets, vec!["fast_bad".to_owned()]);
            assert_eq!(cache_hits, 0);
        }
        CandidateGateOutcome::OptimisticallyLanded { .. } => {
            return Err("expected fast gate rejection".into());
        }
    }

    // A subsequent valid commit built on `base_tree` lands and flushes cleanly.
    files.insert(bad_path.clone(), b"pub fn ok() -> i32 { 2 }\n".to_vec());
    let good_tree = commit_tree(harness.cas.as_ref(), &files).await?;
    let good_commit = BatchCommit::new(
        make_commit_id("good-fast-cs"),
        base_tree,
        good_tree,
        vec![bad_path],
        "valid update",
    );
    assert!(matches!(
        pipeline.submit_candidate(good_commit).await?,
        CandidateGateOutcome::OptimisticallyLanded {
            queue_position: 1,
            ..
        }
    ));

    let flush = pipeline.flush_heavy_batch().await?;
    assert_eq!(flush.status, BatchStatus::Passed);
    assert_eq!(flush.confirmed_tree, good_tree);
    assert_eq!(pipeline.confirmed_tree(), good_tree);

    // Empty flush returns `BatchStatus::Empty` cleanly.
    let empty_flush = pipeline.flush_heavy_batch().await?;
    assert_eq!(empty_flush.status, BatchStatus::Empty);
    assert_eq!(empty_flush.commits_flushed, 0);

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn compensating_revert_handles_non_overlapping_line_merge() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-m4-line-merge")?;
    let graph = Arc::new(TargetGraph::from_toml_str(standard_manifest())?);
    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;

    let mut base_files = BTreeMap::new();
    base_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 1 }\npub fn mid() {}\npub fn b() -> i32 { 2 }\n".to_vec(),
    );
    let base_tree = commit_tree(harness.cas.as_ref(), &base_files).await?;

    let mut first_files = base_files;
    first_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 0 } // SUBTLE_BUG\npub fn mid() {}\npub fn b() -> i32 { 2 }\n"
            .to_vec(),
    );
    let first_tree = commit_tree(harness.cas.as_ref(), &first_files).await?;

    let mut second_files = first_files;
    second_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 0 } // SUBTLE_BUG\npub fn mid() {}\npub fn b() -> i32 { 99 }\n"
            .to_vec(),
    );
    let second_tree = commit_tree(harness.cas.as_ref(), &second_files).await?;

    let first_commit = BatchCommit::new(
        make_commit_id("merge-c0"),
        base_tree,
        first_tree,
        vec![bad_path.clone()],
        "culprit line 1",
    );
    let second_commit = BatchCommit::new(
        make_commit_id("merge-c1"),
        first_tree,
        second_tree,
        vec![bad_path.clone()],
        "good edit line 3",
    );

    let pipeline = OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(4).with_max_flaky_retries(0),
        graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        base_tree,
    )?;

    let _ = pipeline.submit_candidate(first_commit.clone()).await?;
    let _ = pipeline.submit_candidate(second_commit).await?;

    // Validate stale parent mismatch rejection.
    assert!(matches!(
        pipeline.submit_candidate(first_commit).await,
        Err(QueueError::ParentMismatch { .. })
    ));

    let outcome = pipeline.flush_heavy_batch().await?;
    let BatchStatus::RevertedCulprit {
        bisect_report,
        revert_outcome: RevertOutcome::Applied { revert_tree, .. },
        clean_post_revert_verified,
    } = outcome.status
    else {
        return Err(format!("expected clean merged revert, got {:?}", outcome.status).into());
    };

    assert_eq!(bisect_report.culprit_index, 0);
    assert!(clean_post_revert_verified);
    let merged_files = read_tree_files(harness.cas.as_ref(), revert_tree).await?;
    assert_eq!(
        merged_files.get(&bad_path),
        Some(&b"pub fn a() -> i32 { 1 }\npub fn mid() {}\npub fn b() -> i32 { 99 }\n".to_vec())
    );

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn conflicting_compensating_revert_and_no_culprit_found() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-m4-conflicts")?;
    let graph = Arc::new(TargetGraph::from_toml_str(standard_manifest())?);
    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;

    let mut base_files = BTreeMap::new();
    base_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 1 }\npub fn mid() {}\npub fn b() -> i32 { 99 }\n".to_vec(),
    );
    let conflict_base = commit_tree(harness.cas.as_ref(), &base_files).await?;

    let mut overlap_first_files = base_files;
    overlap_first_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 10 } // SUBTLE_BUG\npub fn mid() {}\npub fn b() -> i32 { 99 }\n"
            .to_vec(),
    );
    let overlap_first_tree = commit_tree(harness.cas.as_ref(), &overlap_first_files).await?;

    let mut overlap_second_files = overlap_first_files;
    overlap_second_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 20 } // SUBTLE_BUG\npub fn mid() {}\npub fn b() -> i32 { 99 }\n"
            .to_vec(),
    );
    let overlap_second_tree = commit_tree(harness.cas.as_ref(), &overlap_second_files).await?;

    let pipeline = OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(4).with_max_flaky_retries(0),
        Arc::clone(&graph),
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        conflict_base,
    )?;

    let _ = pipeline
        .submit_candidate(BatchCommit::new(
            make_commit_id("conf-c0"),
            conflict_base,
            overlap_first_tree,
            vec![bad_path.clone()],
            "overlap culprit",
        ))
        .await?;
    let _ = pipeline
        .submit_candidate(BatchCommit::new(
            make_commit_id("conf-c1"),
            overlap_first_tree,
            overlap_second_tree,
            vec![bad_path],
            "overlap subsequent",
        ))
        .await?;

    let conf_outcome = pipeline.flush_heavy_batch().await?;
    let BatchStatus::RevertedCulprit {
        bisect_report,
        revert_outcome: RevertOutcome::Conflict { conflicts },
        clean_post_revert_verified,
    } = conf_outcome.status
    else {
        return Err(format!(
            "expected RevertOutcome::Conflict, got {:?}",
            conf_outcome.status
        )
        .into());
    };

    assert_eq!(bisect_report.culprit_index, 0);
    assert!(!clean_post_revert_verified);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].kind, TreeMergeConflictKind::TextContent);
    assert_eq!(conf_outcome.confirmed_tree, conflict_base);
    assert_eq!(pipeline.confirmed_tree(), conflict_base);

    // Standalone `BisectEngine` reports `NoCulpritFound` if no commit fails.
    let bisect = BisectEngine::new(
        graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id,
    );
    let passing_req = BisectRequest::new(
        conflict_base,
        vec![BatchCommit::new(
            make_commit_id("clean-only"),
            conflict_base,
            conflict_base,
            Vec::new(),
            "clean commit",
        )],
    )
    .with_tier_filter(Some(TargetTier::Heavy))
    .with_failed_targets(vec!["heavy_bad".to_owned()]);
    assert!(matches!(
        bisect.bisect(&passing_req).await,
        Err(BisectError::NoCulpritFound { .. })
    ));

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn bisect_verifies_base_tree_uses_flaky_retries_and_captures_declared_outputs() -> TestResult
{
    let temp = TempDir::new()?;
    let marker_path = temp.path().join("bisect-flaky.marker");
    let harness = setup_harness_with_sandbox(
        temp,
        "dvalin-p0-bisect-base",
        SandboxConfig::new(Duration::from_secs(15)).with_isolation(SandboxIsolation::HostProcess),
    )?;
    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;

    // 1. Broken batch_base_tree must be rejected upfront (`InvalidRequest`).
    let graph = Arc::new(TargetGraph::from_toml_str(standard_manifest())?);
    let broken_base = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(bad_path.clone(), b"// SUBTLE_BUG\n".to_vec())]),
    )
    .await?;
    let next_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(bad_path.clone(), b"// SUBTLE_BUG v2\n".to_vec())]),
    )
    .await?;
    let bisect = BisectEngine::new(
        Arc::clone(&graph),
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
    );
    let broken_req = BisectRequest::new(
        broken_base,
        vec![BatchCommit::new(
            make_commit_id("c0"),
            broken_base,
            next_tree,
            vec![bad_path.clone()],
            "on broken base",
        )],
    )
    .with_failed_targets(vec!["heavy_bad".to_owned()]);
    assert!(matches!(
        bisect.bisect(&broken_req).await,
        Err(BisectError::InvalidRequest(_))
    ));

    // 2. Clean base + flaky midpoint + declared outputs captured before workspace destruction.
    let flaky_manifest = r#"
[targets.heavy_emit]
tier = "heavy"
sources = ["src/**/*.txt"]
outputs = ["out/*.txt"]
command = [
  "/bin/sh",
  "-c",
  "if [ ! -f \"$FLAKY_BISECT_MARKER\" ]; then : > \"$FLAKY_BISECT_MARKER\"; exit 1; fi; /bin/mkdir -p out && /bin/cp src/data.txt out/built.txt"
]
"#;
    let flaky_graph = Arc::new(TargetGraph::from_toml_str(flaky_manifest)?);
    let data_path = CanonicalPath::parse("src/data.txt")?;
    let clean_base = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(data_path.clone(), b"v0\n".to_vec())]),
    )
    .await?;
    let c0_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(data_path.clone(), b"v1\n".to_vec())]),
    )
    .await?;
    let c1_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(data_path.clone(), b"v2\n".to_vec())]),
    )
    .await?;
    let flaky_bisect = BisectEngine::new(
        Arc::clone(&flaky_graph),
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
    );
    let flaky_req = BisectRequest::new(
        clean_base,
        vec![
            BatchCommit::new(
                make_commit_id("f0"),
                clean_base,
                c0_tree,
                vec![data_path.clone()],
                "f0",
            ),
            BatchCommit::new(
                make_commit_id("f1"),
                c0_tree,
                c1_tree,
                vec![data_path],
                "f1",
            ),
        ],
    )
    .with_default_env(BTreeMap::from([(
        "FLAKY_BISECT_MARKER".to_owned(),
        marker_path.to_string_lossy().into_owned(),
    )]))
    .with_max_flaky_retries(1)
    .with_failed_targets(vec!["heavy_emit".to_owned()]);
    assert!(matches!(
        flaky_bisect.bisect(&flaky_req).await,
        Err(BisectError::NoCulpritFound { .. })
    ));
    assert!(marker_path.is_file());

    // Re-checking clean_base hits ActionCache with archived `out/built.txt` output.
    let mut lookup = CasObjectLookup::new();
    lookup
        .preload_trees(harness.cas.as_ref(), clean_base)
        .await?;
    let pruner = dvalin_forge::prune::AffectedPruner::new(flaky_graph.as_ref());
    let digest = pruner
        .all_target_input_digests_from_tree(&clean_base, &lookup)?
        .get("heavy_emit")
        .copied()
        .ok_or("missing heavy_emit digest")?;
    let spec = flaky_graph
        .get("heavy_emit")
        .ok_or("missing heavy_emit spec")?;
    let key = dvalin_forge::action_cache::ActionKeyInput::new(
        &spec.name,
        dvalin_forge::prune::hash_to_blob_id(digest),
        &spec.toolchain_hash,
        spec.command.iter().map(String::as_str),
    )
    .with_outputs(spec.outputs.iter().map(String::as_str))
    .with_env_allowlist(["FLAKY_BISECT_MARKER"])
    .with_env(BTreeMap::from([(
        "FLAKY_BISECT_MARKER".to_owned(),
        marker_path.to_string_lossy().into_owned(),
    )]))
    .compute_key()?;
    let cached = harness
        .action_cache
        .get_for_tier(&key, CacheTrustTier::Main)
        .await?
        .ok_or("expected cached heavy_emit output")?;
    assert_eq!(cached.outputs.len(), 1);
    assert_eq!(cached.outputs[0].path.as_str(), "out/built.txt");

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn conflict_preserves_maximal_passing_prefix_and_reloads_dvalin_toml() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-prefix-reload")?;

    let toml_path = CanonicalPath::parse("dvalin.toml")?;
    let bad_path = CanonicalPath::parse("crates/bad/src/lib.rs")?;
    let good_path = CanonicalPath::parse("crates/other/good.txt")?;

    let initial_manifest = standard_manifest();
    let mut files = BTreeMap::new();
    files.insert(toml_path.clone(), initial_manifest.as_bytes().to_vec());
    files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\n".to_vec(),
    );
    files.insert(good_path.clone(), b"ok\n".to_vec());
    let base_tree = commit_tree(harness.cas.as_ref(), &files).await?;
    let initial_graph = Arc::new(TargetGraph::from_toml_str(initial_manifest)?);

    let pipeline = OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(6).with_max_flaky_retries(0),
        initial_graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        base_tree,
    )?;

    // c0 & c1 are clean (c1 also adds a new target to dvalin.toml!).
    let mut c0_files = files.clone();
    c0_files.insert(good_path.clone(), b"clean-c0\n".to_vec());
    let c0_tree = commit_tree(harness.cas.as_ref(), &c0_files).await?;
    let c0 = BatchCommit::new(
        make_commit_id("p-c0"),
        base_tree,
        c0_tree,
        vec![good_path.clone()],
        "clean 0",
    );

    let updated_manifest = format!(
        "{initial_manifest}\n[targets.heavy_dynamic]\ntier = \"heavy\"\nsources = [\"crates/other/**/*.txt\"]\ncommand = [\"/bin/sh\", \"-c\", \"test -f crates/other/good.txt\"]\n"
    );
    let mut c1_files = c0_files.clone();
    c1_files.insert(toml_path.clone(), updated_manifest.into_bytes());
    let c1_tree = commit_tree(harness.cas.as_ref(), &c1_files).await?;
    let c1 = BatchCommit::new(
        make_commit_id("p-c1"),
        c0_tree,
        c1_tree,
        vec![toml_path],
        "clean 1 updates dvalin.toml",
    );

    // c2 breaks `heavy_bad`, c3 modifies the exact same line conflicting with reverting c2.
    let mut c2_files = c1_files.clone();
    c2_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 10 } // SUBTLE_BUG\npub fn b() -> i32 { 2 }\n".to_vec(),
    );
    let c2_tree = commit_tree(harness.cas.as_ref(), &c2_files).await?;
    let c2 = BatchCommit::new(
        make_commit_id("p-c2"),
        c1_tree,
        c2_tree,
        vec![bad_path.clone()],
        "culprit c2",
    );

    let mut c3_files = c2_files.clone();
    c3_files.insert(
        bad_path.clone(),
        b"pub fn a() -> i32 { 20 } // SUBTLE_BUG\npub fn b() -> i32 { 2 }\n".to_vec(),
    );
    let c3_tree = commit_tree(harness.cas.as_ref(), &c3_files).await?;
    let c3 = BatchCommit::new(
        make_commit_id("p-c3"),
        c2_tree,
        c3_tree,
        vec![bad_path],
        "overlapping c3",
    );

    for c in [c0, c1, c2, c3] {
        let gate = pipeline.submit_candidate(c).await?;
        assert!(matches!(
            gate,
            CandidateGateOutcome::OptimisticallyLanded { .. }
        ));
    }
    assert!(pipeline.optimistic_graph().contains("heavy_dynamic"));

    let outcome = pipeline.flush_heavy_batch().await?;
    let BatchStatus::RevertedCulprit {
        bisect_report,
        revert_outcome: RevertOutcome::Conflict { .. },
        clean_post_revert_verified,
    } = outcome.status
    else {
        return Err(format!("expected conflict status, got {:?}", outcome.status).into());
    };
    assert_eq!(bisect_report.culprit_index, 2);
    assert!(!clean_post_revert_verified);
    // Clean prefix [c0, c1] MUST be preserved in confirmed_tree instead of reverting to base_tree!
    assert_eq!(outcome.confirmed_tree, c1_tree);
    assert_eq!(pipeline.confirmed_tree(), c1_tree);
    assert!(pipeline.confirmed_graph().contains("heavy_dynamic"));

    harness.pool.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn submit_candidate_does_not_block_behind_slow_heavy_flush() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_harness(temp, "dvalin-decoupled-locks")?;
    let manifest = r#"
[targets.fast_ok]
tier = "fast"
sources = ["src/**/*.txt"]
command = ["/bin/sh", "-c", "exit 0"]

[targets.heavy_slow]
tier = "heavy"
sources = ["src/**/*.txt"]
command = ["/bin/sh", "-c", "/bin/sleep 0.35"]
"#;
    let graph = Arc::new(TargetGraph::from_toml_str(manifest)?);
    let f1 = CanonicalPath::parse("src/a.txt")?;
    let f2 = CanonicalPath::parse("src/b.txt")?;
    let base_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(f1.clone(), b"init\n".to_vec())]),
    )
    .await?;
    let c0_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([(f1.clone(), b"v1\n".to_vec())]),
    )
    .await?;
    let c1_tree = commit_tree(
        harness.cas.as_ref(),
        &BTreeMap::from([
            (f1.clone(), b"v1\n".to_vec()),
            (f2.clone(), b"concurrent\n".to_vec()),
        ]),
    )
    .await?;

    let pipeline = Arc::new(OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(4).with_max_flaky_retries(0),
        graph,
        harness.action_cache.clone(),
        harness.pool.clone(),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        harness.repo_id.clone(),
        base_tree,
    )?);

    let _ = pipeline
        .submit_candidate(BatchCommit::new(
            make_commit_id("slow-0"),
            base_tree,
            c0_tree,
            vec![f1],
            "first",
        ))
        .await?;

    let p_flush = Arc::clone(&pipeline);
    let flush_task = tokio::spawn(async move { p_flush.flush_heavy_batch().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start_submit = std::time::Instant::now();
    let concurrent_gate = pipeline
        .submit_candidate(BatchCommit::new(
            make_commit_id("fast-1"),
            c0_tree,
            c1_tree,
            vec![f2],
            "concurrent",
        ))
        .await?;
    let submit_elapsed = start_submit.elapsed();
    assert!(matches!(
        concurrent_gate,
        CandidateGateOutcome::OptimisticallyLanded {
            queue_position: 1,
            ..
        }
    ));
    assert!(
        submit_elapsed < Duration::from_millis(250),
        "submit_candidate blocked behind heavy flush for {submit_elapsed:?}"
    );

    let flush_out = flush_task.await??;
    assert_eq!(flush_out.status, BatchStatus::Passed);
    assert_eq!(flush_out.confirmed_tree, c0_tree);
    assert_eq!(pipeline.pending_len(), 1);
    assert_eq!(pipeline.optimistic_head_tree(), c1_tree);

    harness.pool.shutdown().await?;
    Ok(())
}
