//! End-to-end bidirectional Git import, Dvalin landing, and async mirror export tests.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasRefOutcome, CasStore, Changeset, ChangesetBody, ChangesetId,
    EntryKind, FileMode, LeafEntry, LeafKind, MetadataStore, ObjectId, RefName, RepoId, Tree,
    TreeId, build_merkle_tree, diff_trees,
};
use dvalin_git_bridge::{
    GitBridgeError, GitImportConfig, GitImporter, GitMirrorConfig, GitMirrorExporter,
    MirrorWatermark, MirrorWorker, MirrorWorkerConfig, MirroredRef, SubmodulePolicy,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use tempfile::TempDir;

type BoxError = Box<dyn std::error::Error>;

struct TestDvalinRepo {
    cas: Arc<LocalNvmeCas>,
    store: Arc<SqliteMetadataStore>,
    repo: RepoId,
    main_ref: RefName,
}

struct LandParams<'a> {
    author: &'a str,
    timestamp_ms: i64,
    message: &'a str,
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, BoxError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed (status {:?}): {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn init_git_repo_with_identity(repo: &Path) -> Result<(), BoxError> {
    fs::create_dir_all(repo)?;
    run_git(repo, &["init", "-b", "main"])?;
    run_git(repo, &["config", "user.name", "Alice Dev"])?;
    run_git(repo, &["config", "user.email", "alice@example.org"])?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), BoxError> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn build_source_git_history(repo: &Path) -> Result<Vec<String>, BoxError> {
    init_git_repo_with_identity(repo)?;

    // Commit 1: regular files, executable script, relative symlink, nested subdir, spaced path
    fs::write(repo.join("README.md"), b"# Dvalin Bridge Test\nline 2\n")?;
    fs::create_dir_all(repo.join("bin"))?;
    let script_path = repo.join("bin/deploy.sh");
    fs::write(&script_path, b"#!/bin/sh\necho deploy\n")?;
    set_mode(&script_path, 0o755)?;

    fs::write(repo.join("bin/toggle.sh"), b"#!/bin/sh\necho toggled\n")?;
    set_mode(&repo.join("bin/toggle.sh"), 0o644)?;

    fs::create_dir_all(repo.join("nested/dir"))?;
    fs::write(repo.join("nested/dir/config.toml"), b"mode = \"strict\"\n")?;
    fs::write(
        repo.join("nested/dir/drop_from_dvalin.txt"),
        b"imported then deleted in dvalin\n",
    )?;
    symlink("../README.md", repo.join("nested/readme_link"))?;

    fs::create_dir_all(repo.join("docs with space"))?;
    fs::write(repo.join("docs with space/guide.txt"), b"spaced path\n")?;
    fs::write(repo.join("obsolete.txt"), b"remove me later\n")?;

    run_git(repo, &["add", "-A"])?;
    run_git(repo, &["commit", "-m", "initial git commit"])?;
    let c1 = run_git(repo, &["rev-parse", "HEAD"])?;

    // Commit 2: edit regular file and delete obsolete file
    fs::write(
        repo.join("README.md"),
        b"# Dvalin Bridge Test\nupdated in git commit 2\n",
    )?;
    fs::remove_file(repo.join("obsolete.txt"))?;
    run_git(repo, &["add", "-A"])?;
    run_git(repo, &["commit", "-m", "update readme and drop obsolete"])?;
    let c2 = run_git(repo, &["rev-parse", "HEAD"])?;

    // Commit 3: add binary fixture
    fs::write(repo.join("nested/dir/data.bin"), b"\x00\x01\x02\xfe\xff")?;
    run_git(repo, &["add", "-A"])?;
    run_git(repo, &["commit", "-m", "add binary fixture"])?;
    let c3 = run_git(repo, &["rev-parse", "HEAD"])?;

    Ok(vec![c1, c2, c3])
}

async fn open_test_stores(
    root: &Path,
) -> Result<(Arc<LocalNvmeCas>, Arc<SqliteMetadataStore>), BoxError> {
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(root.join("cas")))?);
    let store =
        Arc::new(SqliteMetadataStore::open(SqliteStoreConfig::new(root.join("meta.db"))).await?);
    Ok((cas, store))
}

async fn load_leaves_from_cas(
    cas: &dyn CasStore,
    root_tree: TreeId,
) -> Result<BTreeMap<CanonicalPath, LeafEntry>, BoxError> {
    let mut leaves = BTreeMap::new();
    let mut stack: Vec<(TreeId, Option<CanonicalPath>)> = vec![(root_tree, None)];

    while let Some((tree_id, prefix)) = stack.pop() {
        let tree: Tree = cas.get_tree(&tree_id).await?;
        for entry in tree.entries() {
            let path = match &prefix {
                None => CanonicalPath::parse(&entry.name)?,
                Some(parent) => parent.join_segment(&entry.name)?,
            };
            match entry.kind {
                EntryKind::Tree { id } => stack.push((id, Some(path))),
                EntryKind::Blob { id, size } => {
                    leaves.insert(
                        path.clone(),
                        LeafEntry::new(path, entry.mode, LeafKind::Blob { id, size })?,
                    );
                }
                EntryKind::Symlink { target } => {
                    leaves.insert(
                        path.clone(),
                        LeafEntry::new(path, FileMode::Symlink, LeafKind::Symlink { target })?,
                    );
                }
            }
        }
    }

    Ok(leaves)
}

async fn land_dvalin_changeset<F>(
    ctx: &TestDvalinRepo,
    params: LandParams<'_>,
    mutate: F,
) -> Result<ChangesetId, BoxError>
where
    F: FnOnce(&mut BTreeMap<CanonicalPath, LeafEntry>, &mut HashMap<CanonicalPath, Vec<u8>>),
{
    let current_ref = ctx
        .store
        .get_ref(&ctx.repo, &ctx.main_ref)
        .await?
        .ok_or("missing expected ref before landing changeset")?;
    let parent_cs = ctx
        .store
        .get_changeset(&ctx.repo, &current_ref.target)
        .await?
        .ok_or("missing parent changeset")?;

    let parent_leaves = load_leaves_from_cas(ctx.cas.as_ref(), parent_cs.changeset.tree).await?;
    let mut next_leaves = parent_leaves.clone();
    let mut new_blobs: HashMap<CanonicalPath, Vec<u8>> = HashMap::new();
    mutate(&mut next_leaves, &mut new_blobs);

    for (path, bytes) in new_blobs {
        let blob_id = ctx.cas.put_blob(&bytes).await?;
        let leaf = next_leaves
            .get_mut(&path)
            .ok_or("mutated blob path missing from next_leaves")?;
        leaf.kind = match leaf.mode {
            FileMode::Symlink => LeafKind::Symlink { target: blob_id },
            FileMode::Regular | FileMode::Executable => LeafKind::Blob {
                id: blob_id,
                size: u64::try_from(bytes.len())?,
            },
            FileMode::Directory => return Err("unexpected directory leaf".into()),
        };
    }

    let parent_snap = build_merkle_tree(parent_leaves.into_values())?;
    let next_snap = build_merkle_tree(next_leaves.into_values())?;
    for tree in next_snap.trees.values() {
        ctx.cas.put_tree(tree).await?;
    }

    let deltas = diff_trees(
        Some(&parent_snap.root),
        Some(&next_snap.root),
        &parent_snap,
        &next_snap,
    )?;

    let cs = Changeset::from_body(ChangesetBody {
        repo: ctx.repo.clone(),
        parents: vec![current_ref.target],
        tree: next_snap.root,
        author: ActorId::parse(params.author)?,
        timestamp_ms: params.timestamp_ms,
        message: params.message.to_owned(),
        deltas,
        metadata: BTreeMap::new(),
    })?;
    ctx.store.append_changeset(&cs).await?;

    let outcome = ctx
        .store
        .compare_and_swap_ref(
            &ctx.repo,
            &ctx.main_ref,
            Some(&current_ref.target),
            &cs.id,
            params.timestamp_ms,
        )
        .await?;
    assert!(matches!(outcome, CasRefOutcome::Updated { .. }));
    Ok(cs.id)
}

fn put_placeholder_blob_leaf(
    leaves: &mut BTreeMap<CanonicalPath, LeafEntry>,
    blobs: &mut HashMap<CanonicalPath, Vec<u8>>,
    raw_path: &str,
    mode: FileMode,
    content: &[u8],
) -> Result<(), BoxError> {
    let path = CanonicalPath::parse(raw_path)?;
    let placeholder = BlobId::hash_bytes(content);
    let kind = match mode {
        FileMode::Symlink => LeafKind::Symlink {
            target: placeholder,
        },
        FileMode::Regular | FileMode::Executable => LeafKind::Blob {
            id: placeholder,
            size: u64::try_from(content.len())?,
        },
        FileMode::Directory => return Err("directory leaf unsupported".into()),
    };
    leaves.insert(path.clone(), LeafEntry::new(path.clone(), mode, kind)?);
    blobs.insert(path, content.to_vec());
    Ok(())
}

async fn land_follow_up_dvalin_commits(
    ctx: &TestDvalinRepo,
    base_ts: i64,
) -> Result<ChangesetId, BoxError> {
    let _c4 = land_dvalin_changeset(
        ctx,
        LandParams {
            author: "agent:lane-a",
            timestamp_ms: base_ts + 10_000,
            message: "dvalin c4: add script, symlink, and modify readme",
        },
        |leaves, blobs| {
            let _ = put_placeholder_blob_leaf(
                leaves,
                blobs,
                "bin/dvalin-tool.sh",
                FileMode::Executable,
                b"#!/bin/sh\necho dvalin\n",
            );
            let _ = put_placeholder_blob_leaf(
                leaves,
                blobs,
                "nested/dir/config_link",
                FileMode::Symlink,
                b"config.toml",
            );
            let _ = put_placeholder_blob_leaf(
                leaves,
                blobs,
                "README.md",
                FileMode::Regular,
                b"# Dvalin Bridge Test\nupdated in dvalin\n",
            );
        },
    )
    .await?;

    let _c5 = land_dvalin_changeset(
        ctx,
        LandParams {
            author: "agent:lane-b",
            timestamp_ms: base_ts + 20_000,
            message: "dvalin c5: chmod toggle.sh to executable",
        },
        |leaves, _blobs| {
            if let Ok(p) = CanonicalPath::parse("bin/toggle.sh")
                && let Some(entry) = leaves.get_mut(&p)
            {
                entry.mode = FileMode::Executable;
            }
        },
    )
    .await?;

    land_dvalin_changeset(
        ctx,
        LandParams {
            author: "agent:lane-b",
            timestamp_ms: base_ts + 30_000,
            message: "dvalin c6: delete imported drop_from_dvalin.txt",
        },
        |leaves, _blobs| {
            if let Ok(p) = CanonicalPath::parse("nested/dir/drop_from_dvalin.txt") {
                leaves.remove(&p);
            }
        },
    )
    .await
}

async fn wait_for_worker_target(
    worker: &MirrorWorker,
    target: ChangesetId,
) -> Result<(), BoxError> {
    let mut status_rx = worker.subscribe_status();
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let current = status_rx.borrow().clone();
            if current
                .last_watermark
                .as_ref()
                .and_then(|wm| wm.last_mirrored_changeset)
                == Some(target)
            {
                break;
            }
            if status_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await;
    if result.is_err() {
        return Err(format!(
            "mirror worker timed out waiting for {target}; status={:?}",
            worker.status()
        )
        .into());
    }
    Ok(())
}

fn verify_checked_out_tree(checkout: &Path) -> Result<(), BoxError> {
    assert_eq!(
        fs::read(checkout.join("README.md"))?,
        b"# Dvalin Bridge Test\nupdated in dvalin\n"
    );

    // Executable mode 0o755 preserved on original, added, and chmodded scripts
    for rel in ["bin/deploy.sh", "bin/dvalin-tool.sh", "bin/toggle.sh"] {
        let mode = fs::metadata(checkout.join(rel))?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "expected 0o755 for {rel}");
    }
    assert_eq!(
        fs::read(checkout.join("bin/dvalin-tool.sh"))?,
        b"#!/bin/sh\necho dvalin\n"
    );

    // Symlink targets preserved on both Git-imported and Dvalin-landed symlinks
    assert_eq!(
        fs::read_link(checkout.join("nested/readme_link"))?,
        Path::new("../README.md")
    );
    assert_eq!(
        fs::read_link(checkout.join("nested/dir/config_link"))?,
        Path::new("config.toml")
    );

    // Binary content and space-containing paths bit-identical
    assert_eq!(
        fs::read(checkout.join("nested/dir/data.bin"))?,
        b"\x00\x01\x02\xfe\xff"
    );
    assert_eq!(
        fs::read(checkout.join("docs with space/guide.txt"))?,
        b"spaced path\n"
    );

    // Deleted files from both Git and Dvalin are absent
    assert!(!checkout.join("obsolete.txt").exists());
    assert!(!checkout.join("nested/dir/drop_from_dvalin.txt").exists());
    Ok(())
}

#[tokio::test]
async fn git_bridge_roundtrip_and_async_mirror_worker() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("src_git");
    let git_shas = build_source_git_history(&src_git)?;

    let (cas, store) = open_test_stores(tmp.path()).await?;
    let ctx = TestDvalinRepo {
        cas: cas.clone(),
        store: store.clone(),
        repo: RepoId::parse("dvalin-bridge-repo")?,
        main_ref: RefName::parse("refs/heads/main")?,
    };

    // 1. Import multi-commit Git history into Dvalin CAS + MetadataStore
    let importer = GitImporter::new(cas.clone(), store.clone());
    let import_report = importer
        .import(&GitImportConfig::new(ctx.repo.clone(), &src_git))
        .await?;

    assert_eq!(import_report.commits_imported, 3);
    assert!(import_report.blobs_stored >= 8);
    assert!(import_report.trees_stored >= 4);
    assert_eq!(import_report.git_commit_map.len(), 3);

    let head_id = import_report
        .head_changeset
        .ok_or("expected imported head_changeset")?;
    assert_eq!(import_report.changeset_for_git(&git_shas[2]), Some(head_id));
    assert_eq!(
        import_report.git_for_changeset(&head_id),
        Some(git_shas[2].as_str())
    );

    let history = store.log_history(&ctx.repo, &head_id, 10).await?;
    assert_eq!(history.len(), 3);
    assert_eq!(
        store
            .repo_owns_objects(&ctx.repo, &[ObjectId::Tree(history[0].changeset.tree)])
            .await?,
        vec![true]
    );
    assert_eq!(history[0].changeset.message.trim(), "add binary fixture");
    assert_eq!(history[2].changeset.message.trim(), "initial git commit");
    assert_eq!(
        history[2].changeset.author.as_str(),
        "Alice Dev <alice@example.org>"
    );

    // 2. Initial mirror export to bare remote + idempotent second run
    let staging_git = tmp.path().join("staging.git");
    let bare_remote = tmp.path().join("remote.git");
    let init_bare = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&bare_remote)
        .output()?;
    assert!(init_bare.status.success());

    let watermark_path = tmp.path().join("state/mirror_watermark.json");
    let mirror_cfg = GitMirrorConfig::new(ctx.repo.clone(), &staging_git, &watermark_path)
        .with_refs(vec![ctx.main_ref.clone()])
        .with_remote(Some(bare_remote.display().to_string()));

    let exporter = Arc::new(GitMirrorExporter::new(cas.clone(), store.clone()));
    let export_1 = exporter.export(&mirror_cfg).await?;
    assert_eq!(export_1.commits_exported, 3);
    assert!(export_1.pushed);
    assert_eq!(export_1.watermark.last_mirrored_changeset, Some(head_id));

    let export_2 = exporter.export(&mirror_cfg).await?;
    assert_eq!(export_2.commits_exported, 0);
    assert!(!export_2.pushed);

    // 3. Land Dvalin changesets (add, modify, chmod, symlink, delete) & mirror via MirrorWorker
    let dvalin_tip = land_follow_up_dvalin_commits(&ctx, history[0].changeset.timestamp_ms).await?;

    let worker = MirrorWorker::spawn(
        exporter.clone(),
        MirrorWorkerConfig::new(mirror_cfg.clone(), Duration::from_millis(25)),
    );
    wait_for_worker_target(&worker, dvalin_tip).await?;
    assert_eq!(worker.status().total_commits_exported, 3);
    assert_eq!(worker.status().last_error, None);

    let idle_tick = worker.tick_once().await?;
    assert_eq!(idle_tick.commits_exported, 0);
    worker.shutdown().await?;

    let export_3 = exporter.export(&mirror_cfg).await?;
    assert_eq!(export_3.commits_exported, 0);
    assert!(!export_3.pushed);

    // 4. Clone bare remote into fresh checkout and verify bit-identical contents & history
    let fresh_checkout = tmp.path().join("fresh_clone");
    let clone_out = Command::new("git")
        .args(["clone", "-b", "main"])
        .arg(&bare_remote)
        .arg(&fresh_checkout)
        .output()?;
    assert!(
        clone_out.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );

    verify_checked_out_tree(&fresh_checkout)?;

    let log_subjects = run_git(&fresh_checkout, &["log", "--format=%s"])?;
    let subjects: Vec<&str> = log_subjects.lines().collect();
    assert_eq!(
        subjects,
        vec![
            "dvalin c6: delete imported drop_from_dvalin.txt",
            "dvalin c5: chmod toggle.sh to executable",
            "dvalin c4: add script, symlink, and modify readme",
            "add binary fixture",
            "update readme and drop obsolete",
            "initial git commit",
        ]
    );

    Ok(())
}

#[tokio::test]
async fn bounded_history_and_branch_selection_import() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("src_bounded");
    let shas = build_source_git_history(&src_git)?;

    run_git(&src_git, &["checkout", "-b", "side", &shas[1]])?;
    fs::write(src_git.join("side.txt"), b"side branch only\n")?;
    run_git(&src_git, &["add", "side.txt"])?;
    run_git(&src_git, &["commit", "-m", "side commit"])?;
    run_git(&src_git, &["checkout", "main"])?;

    let (cas, store) = open_test_stores(tmp.path()).await?;
    let repo = RepoId::parse("bounded-repo")?;
    let importer = GitImporter::new(cas.clone(), store.clone());

    let cfg = GitImportConfig::new(repo.clone(), &src_git)
        .with_refs(vec!["refs/heads/main".to_owned()])
        .with_max_commits(Some(2));
    let report = importer.import(&cfg).await?;

    assert_eq!(report.commits_imported, 2);
    assert_eq!(report.imported_refs.len(), 1);
    let main_ref = RefName::parse("refs/heads/main")?;
    let side_ref = RefName::parse("refs/heads/side")?;
    assert!(report.imported_refs.contains_key(&main_ref));
    assert!(store.get_ref(&repo, &side_ref).await?.is_none());

    let head = report.head_changeset.ok_or("missing bounded head")?;
    let history = store.log_history(&repo, &head, 10).await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].changeset.parents, []);

    let bounded_root_leaves = load_leaves_from_cas(cas.as_ref(), history[1].changeset.tree).await?;
    assert!(bounded_root_leaves.contains_key(&CanonicalPath::parse("bin/deploy.sh")?));
    assert!(bounded_root_leaves.contains_key(&CanonicalPath::parse("nested/readme_link")?));
    assert!(!bounded_root_leaves.contains_key(&CanonicalPath::parse("obsolete.txt")?));
    assert!(!bounded_root_leaves.contains_key(&CanonicalPath::parse("side.txt")?));

    Ok(())
}

#[tokio::test]
async fn multi_branch_merge_commit_roundtrip() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("src_merge");
    init_git_repo_with_identity(&src_git)?;

    fs::write(src_git.join("base.txt"), b"base\n")?;
    run_git(&src_git, &["add", "base.txt"])?;
    run_git(&src_git, &["commit", "-m", "root"])?;

    run_git(&src_git, &["checkout", "-b", "feat"])?;
    fs::write(src_git.join("feat.txt"), b"feature\n")?;
    run_git(&src_git, &["add", "feat.txt"])?;
    run_git(&src_git, &["commit", "-m", "feat work"])?;

    run_git(&src_git, &["checkout", "main"])?;
    fs::write(src_git.join("main.txt"), b"main\n")?;
    run_git(&src_git, &["add", "main.txt"])?;
    run_git(&src_git, &["commit", "-m", "main work"])?;
    run_git(&src_git, &["merge", "--no-ff", "feat", "-m", "merge feat"])?;

    let (cas, store) = open_test_stores(tmp.path()).await?;
    let repo = RepoId::parse("merge-repo")?;
    let importer = GitImporter::new(cas.clone(), store.clone());
    let import_report = importer
        .import(&GitImportConfig::new(repo.clone(), &src_git))
        .await?;
    assert_eq!(import_report.commits_imported, 4);

    let main_ref = RefName::parse("refs/heads/main")?;
    let feat_ref = RefName::parse("refs/heads/feat")?;
    let main_head = *import_report
        .imported_refs
        .get(&main_ref)
        .ok_or("missing main ref")?;
    let merge_cs = store
        .get_changeset(&repo, &main_head)
        .await?
        .ok_or("missing merge changeset")?;
    assert_eq!(merge_cs.changeset.parents.len(), 2);

    let mirror_git = tmp.path().join("mirror_merge.git");
    let wm_path = tmp.path().join("merge_wm.json");
    let exporter = GitMirrorExporter::new(cas, store);
    let export_report = exporter
        .export(&GitMirrorConfig::new(repo, &mirror_git, &wm_path))
        .await?;
    assert_eq!(export_report.commits_exported, 4);
    assert!(export_report.updated_refs.contains_key(&main_ref));
    assert!(export_report.updated_refs.contains_key(&feat_ref));

    let parents_line = run_git(
        &mirror_git,
        &["rev-list", "--parents", "-n", "1", "refs/heads/main"],
    )?;
    assert_eq!(parents_line.split_whitespace().count(), 3);
    let ls_main = run_git(&mirror_git, &["ls-tree", "--name-only", "refs/heads/main"])?;
    assert!(ls_main.contains("feat.txt"));
    assert!(ls_main.contains("main.txt"));

    Ok(())
}

#[tokio::test]
async fn importer_rejects_escaping_symlinks_and_supports_incremental_inline_streams()
-> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let (cas, store) = open_test_stores(tmp.path()).await?;
    let repo = RepoId::parse("stream-tests")?;
    let importer = GitImporter::new(cas.clone(), store.clone());
    let cfg = GitImportConfig::new(repo.clone(), tmp.path());

    let escape_stream = b"\
blob
mark :1
data 10
../outside
commit refs/heads/main
mark :2
author Alice <alice@example.org> 1700000000 +0000
committer Alice <alice@example.org> 1700000000 +0000
data 8
bad link
M 120000 :1 escape
";
    let err = importer
        .import_stream(&cfg, escape_stream)
        .await
        .err()
        .ok_or("expected escaping symlink to be rejected")?;
    assert!(matches!(err, GitBridgeError::Core(_)));

    let valid_stream = b"\
commit refs/heads/main
mark :1
original-oid aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
author Alice <alice@example.org> 1700000000 +0000
committer Bob <bob@example.org> 1700000005 +0000
data 5
no-nlM 100644 inline \"dir with space/hello.txt\"
data 5
hello
commit refs/heads/main
mark :2
original-oid bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
author Alice <alice@example.org> 1700000010 +0000
committer Bob <bob@example.org> 1700000010 +0000
data 10
make emptyfrom :1
deleteall
";
    let report = importer.import_stream(&cfg, valid_stream).await?;
    assert_eq!(report.commits_imported, 2);

    let head = report.head_changeset.ok_or("missing head")?;
    let history = store.log_history(&repo, &head, 5).await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].changeset.message, "make empty");
    assert_eq!(history[1].changeset.message, "no-nl");
    assert_eq!(
        history[1]
            .changeset
            .metadata
            .get("git.committer")
            .map(String::as_str),
        Some("Bob <bob@example.org>")
    );

    let root_tree = cas.get_tree(&history[0].changeset.tree).await?;
    assert!(root_tree.is_empty());

    let mirror_repo = tmp.path().join("empty_mirror.git");
    let wm_path = tmp.path().join("empty_wm.json");
    let exporter = GitMirrorExporter::new(cas, store);
    let export_report = exporter
        .export(&GitMirrorConfig::new(repo, &mirror_repo, &wm_path))
        .await?;
    assert_eq!(export_report.commits_exported, 2);

    let ls_tree = run_git(&mirror_repo, &["ls-tree", "-r", "refs/heads/main"])?;
    assert_eq!(ls_tree, "");
    let parent_ls = run_git(&mirror_repo, &["ls-tree", "-r", "refs/heads/main^"])?;
    assert!(parent_ls.contains("dir with space/hello.txt"));

    Ok(())
}

#[test]
fn mirror_watermark_atomic_json_roundtrip_and_rejects_corrupt_json() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let wm_path = tmp.path().join("nested/watermark.json");
    let cs_id = ChangesetId::hash_canonical(b"cs-tip");
    let mut watermark = MirrorWatermark {
        last_mirrored_changeset: Some(cs_id),
        ref_map: BTreeMap::new(),
        exported_commits: BTreeMap::new(),
        updated_at_ms: 1_700_000_123_456,
    };
    let main_ref = RefName::parse("refs/heads/main")?;
    watermark.ref_map.insert(
        main_ref,
        MirroredRef {
            changeset_id: cs_id,
            git_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        },
    );
    watermark
        .exported_commits
        .insert(cs_id, "0123456789abcdef0123456789abcdef01234567".to_owned());

    watermark.save_atomic(&wm_path)?;
    let loaded = MirrorWatermark::load(&wm_path)?.ok_or("expected saved watermark")?;
    assert_eq!(loaded, watermark);

    let bad_path = tmp.path().join("corrupt.json");
    fs::write(&bad_path, "{ not valid json")?;
    let err = MirrorWatermark::load(&bad_path)
        .err()
        .ok_or("expected corrupt JSON error")?;
    assert!(matches!(err, GitBridgeError::Watermark { .. }));
    Ok(())
}

fn deterministic_payload(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(1);
    for idx in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let hi = u8::try_from((state >> 16) & 0xff).unwrap_or(0);
        let lo = u8::try_from(idx & 0xff).unwrap_or(0);
        out.push(hi ^ lo);
    }
    out
}

fn build_submodule_test_repo(root: &Path) -> Result<(std::path::PathBuf, String), BoxError> {
    let sub_repo = root.join("sub_repo");
    init_git_repo_with_identity(&sub_repo)?;
    fs::write(sub_repo.join("sub.txt"), b"inside submodule\n")?;
    run_git(&sub_repo, &["add", "sub.txt"])?;
    run_git(&sub_repo, &["commit", "-m", "initial submodule commit"])?;
    let sub_oid = run_git(&sub_repo, &["rev-parse", "HEAD"])?;

    let parent_repo = root.join("parent_repo");
    init_git_repo_with_identity(&parent_repo)?;
    fs::write(parent_repo.join("README.md"), b"parent v1\n")?;
    fs::create_dir_all(parent_repo.join("vendor"))?;
    fs::write(
        parent_repo.join("vendor/mod_a"),
        b"regular file before submodule\n",
    )?;
    run_git(&parent_repo, &["add", "-A"])?;
    run_git(
        &parent_repo,
        &["commit", "-m", "commit 1: regular file at vendor/mod_a"],
    )?;

    fs::write(parent_repo.join("README.md"), b"parent v2\n")?;
    run_git(&parent_repo, &["rm", "-f", "vendor/mod_a"])?;
    let cacheinfo = format!("160000,{sub_oid},vendor/mod_a");
    run_git(
        &parent_repo,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    )?;
    let sub_url = sub_repo.to_str().ok_or("non-UTF-8 sub_repo path")?;
    run_git(
        &parent_repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_url,
            "deps/sub_b",
        ],
    )?;
    run_git(
        &parent_repo,
        &[
            "commit",
            "-m",
            "commit 2: replace file with gitlink and add submodule",
        ],
    )?;

    Ok((parent_repo, sub_oid))
}

#[tokio::test]
async fn streamed_multi_commit_import_exceeding_one_mib() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("src_large_stream");
    init_git_repo_with_identity(&src_git)?;

    let chunk_size = 460 * 1024;
    let p1_v1 = deterministic_payload(1, chunk_size);
    let p2 = deterministic_payload(2, chunk_size);
    let p3 = deterministic_payload(3, chunk_size);
    let p1_v2 = deterministic_payload(4, chunk_size);
    let p4 = deterministic_payload(5, chunk_size);

    fs::create_dir_all(src_git.join("assets"))?;
    fs::write(src_git.join("assets/part1.bin"), &p1_v1)?;
    run_git(&src_git, &["add", "-A"])?;
    run_git(&src_git, &["commit", "-m", "large commit 1"])?;

    fs::write(src_git.join("assets/part2.bin"), &p2)?;
    run_git(&src_git, &["add", "-A"])?;
    run_git(&src_git, &["commit", "-m", "large commit 2"])?;

    fs::write(src_git.join("assets/part3.bin"), &p3)?;
    fs::write(src_git.join("assets/part1.bin"), &p1_v2)?;
    run_git(&src_git, &["add", "-A"])?;
    run_git(&src_git, &["commit", "-m", "large commit 3"])?;

    fs::write(src_git.join("assets/part4.bin"), &p4)?;
    fs::write(src_git.join("README.md"), b"streamed > 1 MiB repo\n")?;
    run_git(&src_git, &["add", "-A"])?;
    run_git(&src_git, &["commit", "-m", "large commit 4"])?;

    let (cas, store) = open_test_stores(tmp.path()).await?;
    let repo = RepoId::parse("large-stream-repo")?;
    let importer = GitImporter::new(cas.clone(), store.clone());
    let report = importer
        .import(&GitImportConfig::new(repo.clone(), &src_git))
        .await?;

    assert_eq!(report.commits_imported, 4);
    assert!(report.blobs_stored >= 6);

    let head = report.head_changeset.ok_or("missing streamed head")?;
    let history = store.log_history(&repo, &head, 10).await?;
    assert_eq!(history.len(), 4);

    let head_leaves = load_leaves_from_cas(cas.as_ref(), history[0].changeset.tree).await?;
    let expected_files = [
        ("assets/part1.bin", p1_v2.as_slice()),
        ("assets/part2.bin", p2.as_slice()),
        ("assets/part3.bin", p3.as_slice()),
        ("assets/part4.bin", p4.as_slice()),
        ("README.md", b"streamed > 1 MiB repo\n".as_slice()),
    ];
    for (raw_path, expected_bytes) in expected_files {
        let path = CanonicalPath::parse(raw_path)?;
        let leaf = head_leaves.get(&path).ok_or("missing streamed leaf")?;
        let LeafKind::Blob { id, size } = leaf.kind else {
            return Err("expected blob leaf".into());
        };
        assert_eq!(size, u64::try_from(expected_bytes.len())?);
        assert_eq!(cas.get_blob(&id).await?, expected_bytes);
    }

    let c1_leaves = load_leaves_from_cas(cas.as_ref(), history[3].changeset.tree).await?;
    let c1_part1 = c1_leaves
        .get(&CanonicalPath::parse("assets/part1.bin")?)
        .ok_or("missing commit 1 part1.bin")?;
    let LeafKind::Blob { id: c1_id, .. } = c1_part1.kind else {
        return Err("expected blob in commit 1".into());
    };
    assert_eq!(cas.get_blob(&c1_id).await?, p1_v1);

    Ok(())
}

#[tokio::test]
async fn submodule_gitlink_policy_reject_skip_and_record_marker() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let (parent_repo, sub_oid) = build_submodule_test_repo(tmp.path())?;

    // 1. Default Reject policy fails cleanly with UnsupportedFileMode("160000")
    let (cas_rej, store_rej) = open_test_stores(&tmp.path().join("rej")).await?;
    let repo_rej = RepoId::parse("submodule-reject")?;
    let cfg_rej = GitImportConfig::new(repo_rej.clone(), &parent_repo);
    assert_eq!(cfg_rej.submodule_policy, SubmodulePolicy::Reject);
    let err = GitImporter::new(cas_rej, store_rej)
        .import(&cfg_rej)
        .await
        .err()
        .ok_or("expected Reject policy to fail on 160000 gitlink")?;
    assert!(
        matches!(err, GitBridgeError::UnsupportedFileMode { ref mode, .. } if mode == "160000"),
        "unexpected error for Reject policy: {err:?}"
    );

    // 2. Skip policy drops prior regular file replaced by submodule and skips gitlinks
    let (cas_skip, store_skip) = open_test_stores(&tmp.path().join("skip")).await?;
    let repo_skip = RepoId::parse("submodule-skip")?;
    let cfg_skip = GitImportConfig::new(repo_skip.clone(), &parent_repo)
        .with_submodule_policy(SubmodulePolicy::Skip);
    let skip_report = GitImporter::new(cas_skip.clone(), store_skip.clone())
        .import(&cfg_skip)
        .await?;
    assert_eq!(skip_report.commits_imported, 2);
    let skip_head = skip_report.head_changeset.ok_or("missing skip head")?;
    let skip_hist = store_skip.log_history(&repo_skip, &skip_head, 5).await?;
    assert_eq!(skip_hist.len(), 2);

    let c1_leaves = load_leaves_from_cas(cas_skip.as_ref(), skip_hist[1].changeset.tree).await?;
    assert!(c1_leaves.contains_key(&CanonicalPath::parse("vendor/mod_a")?));

    let c2_leaves = load_leaves_from_cas(cas_skip.as_ref(), skip_hist[0].changeset.tree).await?;
    assert!(c2_leaves.contains_key(&CanonicalPath::parse("README.md")?));
    assert!(c2_leaves.contains_key(&CanonicalPath::parse(".gitmodules")?));
    assert!(
        !c2_leaves.contains_key(&CanonicalPath::parse("vendor/mod_a")?),
        "prior file replaced by skipped submodule must be removed"
    );
    assert!(!c2_leaves.contains_key(&CanonicalPath::parse("deps/sub_b")?));

    // 3. RecordMarker policy stores canonical regular-file submodule-commit markers
    let (cas_mark, store_mark) = open_test_stores(&tmp.path().join("mark")).await?;
    let repo_mark = RepoId::parse("submodule-marker")?;
    let cfg_mark = GitImportConfig::new(repo_mark.clone(), &parent_repo)
        .with_submodule_policy(SubmodulePolicy::RecordMarker);
    let mark_report = GitImporter::new(cas_mark.clone(), store_mark.clone())
        .import(&cfg_mark)
        .await?;
    assert_eq!(mark_report.commits_imported, 2);
    let mark_head = mark_report.head_changeset.ok_or("missing marker head")?;
    let mark_cs = store_mark
        .get_changeset(&repo_mark, &mark_head)
        .await?
        .ok_or("missing marker changeset")?;
    let mark_leaves = load_leaves_from_cas(cas_mark.as_ref(), mark_cs.changeset.tree).await?;
    let expected_marker = format!("submodule-commit:{sub_oid}\n").into_bytes();

    for sub_path in ["vendor/mod_a", "deps/sub_b"] {
        let leaf = mark_leaves
            .get(&CanonicalPath::parse(sub_path)?)
            .ok_or("missing submodule marker leaf")?;
        assert_eq!(leaf.mode, FileMode::Regular);
        let LeafKind::Blob { id, size } = leaf.kind else {
            return Err("expected regular marker blob".into());
        };
        assert_eq!(size, u64::try_from(expected_marker.len())?);
        assert_eq!(cas_mark.get_blob(&id).await?, expected_marker);
    }

    // 4. Streamed rename/delete of a skipped submodule works cleanly under Skip policy
    let (cas_stream, store_stream) = open_test_stores(&tmp.path().join("stream_skip")).await?;
    let repo_stream = RepoId::parse("submodule-stream-skip")?;
    let stream_cfg =
        GitImportConfig::new(repo_stream, tmp.path()).with_submodule_policy(SubmodulePolicy::Skip);
    let stream_payload = format!(
        "commit refs/heads/main\n\
         mark :1\n\
         author Alice <alice@example.org> 1700000000 +0000\n\
         committer Alice <alice@example.org> 1700000000 +0000\n\
         data 13\n\
         add submodule\n\
         M 160000 {sub_oid} deps/sub_old\n\
         M 100644 inline keep.txt\n\
         data 5\n\
         keep\n\
         \n\
         commit refs/heads/main\n\
         mark :2\n\
         author Alice <alice@example.org> 1700000010 +0000\n\
         committer Alice <alice@example.org> 1700000010 +0000\n\
         data 16\n\
         rename submodule\n\
         from :1\n\
         R deps/sub_old deps/sub_new\n"
    );
    let stream_report = GitImporter::new(cas_stream.clone(), store_stream)
        .import_stream(&stream_cfg, stream_payload.as_bytes())
        .await?;
    assert_eq!(stream_report.commits_imported, 2);
    let _ = stream_report.head_changeset.ok_or("missing stream head")?;

    Ok(())
}

fn build_hundred_file_multi_commit_repo(repo: &Path) -> Result<Vec<String>, BoxError> {
    init_git_repo_with_identity(repo)?;
    let mut paths = Vec::with_capacity(100);
    for idx in 0..100 {
        let dir = repo.join(format!("pkg_{:02}", idx / 10));
        fs::create_dir_all(&dir)?;
        let rel = format!("pkg_{:02}/file_{:02}.bin", idx / 10, idx % 10);
        let payload = deterministic_payload(u8::try_from(idx).unwrap_or(0), 2048);
        fs::write(repo.join(&rel), payload)?;
        paths.push(rel);
    }
    run_git(repo, &["add", "-A"])?;
    run_git(repo, &["commit", "-m", "commit 1: seed 100 files"])?;
    run_git(repo, &["branch", "legacy-base", "HEAD"])?;
    run_git(repo, &["tag", "v0.1", "HEAD"])?;

    for step in 2..=25 {
        let idx = (step * 7) % 100;
        let rel = &paths[idx];
        let payload = deterministic_payload(u8::try_from(step + 100).unwrap_or(0), 2048);
        fs::write(repo.join(rel), payload)?;
        run_git(repo, &["add", rel])?;
        run_git(
            repo,
            &["commit", "-m", &format!("commit {step}: update {rel}")],
        )?;
    }

    Ok(paths)
}

async fn run_import_timed(
    root: &Path,
    repo: &RepoId,
    src_git: &Path,
    full_tree: bool,
    max_commits: Option<usize>,
    refs: Vec<String>,
) -> Result<
    (
        dvalin_git_bridge::ImportReport,
        Arc<SqliteMetadataStore>,
        Duration,
    ),
    BoxError,
> {
    let (cas, store) = open_test_stores(root).await?;
    let mut cfg = GitImportConfig::new(repo.clone(), src_git)
        .with_full_tree(full_tree)
        .with_max_commits(max_commits);
    if !refs.is_empty() {
        cfg = cfg.with_refs(refs);
    }
    let importer = GitImporter::new(cas, store.clone());
    let start = std::time::Instant::now();
    let report = importer.import(&cfg).await?;
    let elapsed = start.elapsed();
    Ok((report, store, elapsed))
}

#[tokio::test]
async fn delta_import_matches_full_tree_and_handles_bounded_window() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("bench_100_files");
    let _paths = build_hundred_file_multi_commit_repo(&src_git)?;
    let repo = RepoId::parse("delta-parity-100")?;

    let (delta_rep, delta_store, delta_dur) = run_import_timed(
        &tmp.path().join("delta"),
        &repo,
        &src_git,
        false,
        None,
        Vec::new(),
    )
    .await?;
    let (full_rep, full_store, full_dur) = run_import_timed(
        &tmp.path().join("full"),
        &repo,
        &src_git,
        true,
        None,
        Vec::new(),
    )
    .await?;

    assert_eq!(delta_rep.commits_imported, 25);
    assert_eq!(full_rep.commits_imported, 25);
    assert_eq!(delta_rep.blobs_stored, full_rep.blobs_stored);
    assert_eq!(delta_rep.trees_stored, full_rep.trees_stored);
    assert_eq!(delta_rep.head_changeset, full_rep.head_changeset);
    assert_eq!(delta_rep.imported_refs, full_rep.imported_refs);

    let head = delta_rep.head_changeset.ok_or("missing head changeset")?;
    let delta_hist = delta_store.log_history(&repo, &head, 30).await?;
    let full_hist = full_store.log_history(&repo, &head, 30).await?;
    assert_eq!(delta_hist.len(), 25);
    assert_eq!(full_hist.len(), 25);
    for (d_item, f_item) in delta_hist.iter().zip(full_hist.iter()) {
        assert_eq!(d_item.changeset.tree, f_item.changeset.tree);
        assert_eq!(d_item.changeset.id, f_item.changeset.id);
    }
    assert_eq!(
        delta_store
            .repo_owns_objects(&repo, &[ObjectId::Tree(delta_hist[0].changeset.tree)])
            .await?,
        vec![true]
    );

    // Bounded `--max-commits 5` (including older branch/tag outside the window)
    let (b_delta_rep, b_delta_store, _) = run_import_timed(
        &tmp.path().join("b_delta"),
        &repo,
        &src_git,
        false,
        Some(5),
        Vec::new(),
    )
    .await?;
    let (b_full_rep, b_full_store, _) = run_import_timed(
        &tmp.path().join("b_full"),
        &repo,
        &src_git,
        true,
        Some(5),
        Vec::new(),
    )
    .await?;

    assert_eq!(b_delta_rep.commits_imported, 5);
    assert_eq!(b_full_rep.commits_imported, 5);
    let b_delta_head = b_delta_rep
        .head_changeset
        .ok_or("missing bounded delta head")?;
    let b_full_head = b_full_rep
        .head_changeset
        .ok_or("missing bounded full head")?;
    let b_delta_hist = b_delta_store.log_history(&repo, &b_delta_head, 10).await?;
    let b_full_hist = b_full_store.log_history(&repo, &b_full_head, 10).await?;
    assert_eq!(b_delta_hist.len(), 5);
    assert_eq!(b_full_hist.len(), 5);
    assert_eq!(b_delta_hist[0].changeset.tree, full_hist[0].changeset.tree);
    for (d_item, f_item) in b_delta_hist.iter().zip(b_full_hist.iter()) {
        assert_eq!(d_item.changeset.tree, f_item.changeset.tree);
        assert_eq!(d_item.changeset.id, f_item.changeset.id);
    }

    println!(
        "[bench-git-import] commits={} files=100 delta_ms={:.2} full_tree_ms={:.2} speedup={:.2}x",
        delta_rep.commits_imported,
        delta_dur.as_secs_f64() * 1000.0,
        full_dur.as_secs_f64() * 1000.0,
        full_dur.as_secs_f64() / delta_dur.as_secs_f64().max(1e-9),
    );

    Ok(())
}

#[tokio::test]
async fn delta_import_preserves_incremental_ops_merges_and_submodules() -> Result<(), BoxError> {
    let tmp = TempDir::new()?;
    let src_git = tmp.path().join("delta_ops");
    let _shas = build_source_git_history(&src_git)?;

    // Exercise rename, chmod, branch, merge, and delete under delta mode
    run_git(&src_git, &["checkout", "-b", "feat"])?;
    fs::write(src_git.join("feat.txt"), b"feature work\n")?;
    run_git(&src_git, &["add", "feat.txt"])?;
    run_git(&src_git, &["commit", "-m", "feat commit"])?;

    run_git(&src_git, &["checkout", "main"])?;
    set_mode(&src_git.join("bin/toggle.sh"), 0o755)?;
    run_git(
        &src_git,
        &["mv", "nested/dir/config.toml", "nested/dir/moved.toml"],
    )?;
    run_git(&src_git, &["add", "-A"])?;
    run_git(&src_git, &["commit", "-m", "chmod and rename"])?;
    run_git(&src_git, &["merge", "--no-ff", "feat", "-m", "merge feat"])?;

    let repo = RepoId::parse("delta-ops-repo")?;
    let (delta_rep, delta_store, _) = run_import_timed(
        &tmp.path().join("ops_d"),
        &repo,
        &src_git,
        false,
        None,
        Vec::new(),
    )
    .await?;
    let (full_rep, full_store, _) = run_import_timed(
        &tmp.path().join("ops_f"),
        &repo,
        &src_git,
        true,
        None,
        Vec::new(),
    )
    .await?;
    assert_eq!(delta_rep.commits_imported, full_rep.commits_imported);
    assert_eq!(delta_rep.blobs_stored, full_rep.blobs_stored);
    assert_eq!(delta_rep.head_changeset, full_rep.head_changeset);
    let head = delta_rep.head_changeset.ok_or("missing ops head")?;
    let delta_hist = delta_store.log_history(&repo, &head, 15).await?;
    let full_hist = full_store.log_history(&repo, &head, 15).await?;
    assert_eq!(delta_hist.len(), full_hist.len());
    for (d_item, f_item) in delta_hist.iter().zip(full_hist.iter()) {
        assert_eq!(d_item.changeset.tree, f_item.changeset.tree);
        assert_eq!(d_item.changeset.id, f_item.changeset.id);
    }

    let (sub_repo, _) = build_submodule_test_repo(&tmp.path().join("sub_src"))?;
    let sub_id = RepoId::parse("delta-sub-repo")?;
    for (label, policy) in [
        ("skip", SubmodulePolicy::Skip),
        ("marker", SubmodulePolicy::RecordMarker),
    ] {
        let (d_cas, d_store) = open_test_stores(&tmp.path().join(format!("{label}_d"))).await?;
        let (f_cas, f_store) = open_test_stores(&tmp.path().join(format!("{label}_f"))).await?;
        let d_rep = GitImporter::new(d_cas, d_store.clone())
            .import(
                &GitImportConfig::new(sub_id.clone(), &sub_repo)
                    .with_full_tree(false)
                    .with_submodule_policy(policy),
            )
            .await?;
        let f_rep = GitImporter::new(f_cas, f_store.clone())
            .import(
                &GitImportConfig::new(sub_id.clone(), &sub_repo)
                    .with_full_tree(true)
                    .with_submodule_policy(policy),
            )
            .await?;
        assert_eq!(d_rep.head_changeset, f_rep.head_changeset);
        assert_eq!(d_rep.blobs_stored, f_rep.blobs_stored);
    }

    Ok(())
}
