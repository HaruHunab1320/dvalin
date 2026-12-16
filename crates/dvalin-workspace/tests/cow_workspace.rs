//! Integration tests and 10,000-file benchmark for `dvalin-workspace`.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasStore, ChangesetId, DirtyEntry, DirtyEntryKind, DvalinError,
    EntryKind, FileMode, MaterializeRequest, ObjectId, RepoId, Result as CoreResult, Tree,
    TreeEntry, TreeId, WorkspaceBackendKind, WorkspaceId, WorkspaceProvider,
};
use dvalin_workspace::{
    BaselineIndex, CowBackendPreference, DirtyJournal, LocalWorkspaceConfig,
    LocalWorkspaceProvider, WorkspaceError, clone_dir_cow, scan_overlay_upperdir,
    validate_symlink_target,
};
use tempfile::TempDir;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

#[derive(Default)]
struct MemoryCasStore {
    blobs: RwLock<HashMap<BlobId, Vec<u8>>>,
    trees: RwLock<HashMap<TreeId, Tree>>,
    get_tree_calls: AtomicUsize,
    get_blob_calls: AtomicUsize,
}

impl MemoryCasStore {
    fn reset_counts(&self) {
        self.get_tree_calls.store(0, Ordering::Relaxed);
        self.get_blob_calls.store(0, Ordering::Relaxed);
    }

    fn tree_gets(&self) -> usize {
        self.get_tree_calls.load(Ordering::Relaxed)
    }

    fn blob_gets(&self) -> usize {
        self.get_blob_calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl CasStore for MemoryCasStore {
    async fn put_blob(&self, data: &[u8]) -> CoreResult<BlobId> {
        let id = BlobId::hash_bytes(data);
        let mut blobs = self
            .blobs
            .write()
            .map_err(|_| DvalinError::Internal("poisoned blob lock".to_owned()))?;
        blobs.insert(id, data.to_vec());
        Ok(id)
    }

    async fn get_blob(&self, id: &BlobId) -> CoreResult<Vec<u8>> {
        self.get_blob_calls.fetch_add(1, Ordering::Relaxed);
        let blobs = self
            .blobs
            .read()
            .map_err(|_| DvalinError::Internal("poisoned blob lock".to_owned()))?;
        blobs.get(id).cloned().ok_or_else(|| DvalinError::NotFound {
            entity: "blob".to_owned(),
            key: id.to_hex(),
        })
    }

    async fn has_blob(&self, id: &BlobId) -> CoreResult<bool> {
        let blobs = self
            .blobs
            .read()
            .map_err(|_| DvalinError::Internal("poisoned blob lock".to_owned()))?;
        Ok(blobs.contains_key(id))
    }

    async fn put_tree(&self, tree: &Tree) -> CoreResult<TreeId> {
        let id = tree.compute_id()?;
        let mut trees = self
            .trees
            .write()
            .map_err(|_| DvalinError::Internal("poisoned tree lock".to_owned()))?;
        trees.insert(id, tree.clone());
        Ok(id)
    }

    async fn get_tree(&self, id: &TreeId) -> CoreResult<Tree> {
        self.get_tree_calls.fetch_add(1, Ordering::Relaxed);
        let trees = self
            .trees
            .read()
            .map_err(|_| DvalinError::Internal("poisoned tree lock".to_owned()))?;
        trees.get(id).cloned().ok_or_else(|| DvalinError::NotFound {
            entity: "tree".to_owned(),
            key: id.to_hex(),
        })
    }

    async fn has_object(&self, id: &ObjectId) -> CoreResult<bool> {
        match id {
            ObjectId::Blob(blob_id) => self.has_blob(blob_id).await,
            ObjectId::Tree(tree_id) => {
                let trees = self
                    .trees
                    .read()
                    .map_err(|_| DvalinError::Internal("poisoned tree lock".to_owned()))?;
                Ok(trees.contains_key(tree_id))
            }
        }
    }

    async fn has_many(&self, ids: &[ObjectId]) -> CoreResult<Vec<bool>> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.has_object(id).await?);
        }
        Ok(out)
    }
}

async fn insert_blob(cas: &MemoryCasStore, data: &[u8]) -> CoreResult<(BlobId, u64)> {
    let id = cas.put_blob(data).await?;
    let len = u64::try_from(data.len())
        .map_err(|_| DvalinError::Internal("blob len overflow".to_owned()))?;
    Ok((id, len))
}

async fn build_sample_tree(cas: &MemoryCasStore) -> CoreResult<TreeId> {
    let (readme_id, readme_size) = insert_blob(cas, b"# Dvalin\ninitial readme\n").await?;
    let (lib_id, lib_size) = insert_blob(cas, b"pub fn answer() -> u32 { 42 }\n").await?;
    let (script_id, script_size) = insert_blob(cas, b"#!/bin/sh\necho ok\n").await?;
    let (doc_id, doc_size) = insert_blob(cas, b"architecture notes\n").await?;
    let link_target_id = cas.put_blob(b"../README.md").await?;

    let mut src_tree = Tree::new();
    src_tree.insert(TreeEntry::new(
        "lib.rs",
        EntryKind::Blob {
            id: lib_id,
            size: lib_size,
        },
        FileMode::Regular,
    )?)?;
    src_tree.insert(TreeEntry::new(
        "readme_link",
        EntryKind::Symlink {
            target: link_target_id,
        },
        FileMode::Symlink,
    )?)?;
    let src_tree_id = cas.put_tree(&src_tree).await?;

    let mut core_tree = Tree::new();
    core_tree.insert(TreeEntry::new(
        "src",
        EntryKind::Tree { id: src_tree_id },
        FileMode::Directory,
    )?)?;
    let core_tree_id = cas.put_tree(&core_tree).await?;

    let mut crates_tree = Tree::new();
    crates_tree.insert(TreeEntry::new(
        "dvalin-core",
        EntryKind::Tree { id: core_tree_id },
        FileMode::Directory,
    )?)?;
    let crates_tree_id = cas.put_tree(&crates_tree).await?;

    let mut docs_tree = Tree::new();
    docs_tree.insert(TreeEntry::new(
        "guide.md",
        EntryKind::Blob {
            id: doc_id,
            size: doc_size,
        },
        FileMode::Regular,
    )?)?;
    let docs_tree_id = cas.put_tree(&docs_tree).await?;

    let mut root_tree = Tree::new();
    root_tree.insert(TreeEntry::new(
        "README.md",
        EntryKind::Blob {
            id: readme_id,
            size: readme_size,
        },
        FileMode::Regular,
    )?)?;
    root_tree.insert(TreeEntry::new(
        "run.sh",
        EntryKind::Blob {
            id: script_id,
            size: script_size,
        },
        FileMode::Executable,
    )?)?;
    root_tree.insert(TreeEntry::new(
        "crates",
        EntryKind::Tree { id: crates_tree_id },
        FileMode::Directory,
    )?)?;
    root_tree.insert(TreeEntry::new(
        "docs",
        EntryKind::Tree { id: docs_tree_id },
        FileMode::Directory,
    )?)?;

    cas.put_tree(&root_tree).await
}

fn make_request(
    ws_id: &str,
    root_tree: TreeId,
    sparse_prefixes: Vec<CanonicalPath>,
) -> CoreResult<MaterializeRequest> {
    Ok(MaterializeRequest {
        workspace_id: WorkspaceId::parse(ws_id)?,
        repo: RepoId::parse("dvalin")?,
        owner: ActorId::parse("agent:lane-d")?,
        changeset: ChangesetId::hash_canonical(b"test-changeset"),
        root_tree,
        sparse_prefixes,
        destination_hint: None,
    })
}

#[tokio::test]
async fn cow_isolation_and_shared_projection_cache_reuse() -> TestResult {
    let temp = TempDir::new()?;
    let cache_root = temp.path().join("cache");
    let workspaces_root = temp.path().join("workspaces");
    let cas = Arc::new(MemoryCasStore::default());
    let root_tree = build_sample_tree(&cas).await?;

    let provider = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        &cache_root,
        &workspaces_root,
    )));

    // Concurrent checkouts of the identical root tree must share one projection and traverse CAS once.
    cas.reset_counts();
    let req_a = make_request("ws-a", root_tree, Vec::new())?;
    let req_b = make_request("ws-b", root_tree, Vec::new())?;
    let (out_a, out_b) = tokio::join!(
        provider.materialize(req_a, cas.as_ref()),
        provider.materialize(req_b, cas.as_ref())
    );
    let handle_a = out_a?;
    let handle_b = out_b?;

    // Only one tree traversal should occur across both concurrent materializations (5 Tree nodes, 5 blobs).
    assert_eq!(cas.tree_gets(), 5);
    assert_eq!(cas.blob_gets(), 5);

    // Edit file in workspace A and verify workspace B AND shared projection stay pristine.
    let file_a = Path::new(&handle_a.root_path).join("crates/dvalin-core/src/lib.rs");
    let file_b = Path::new(&handle_b.root_path).join("crates/dvalin-core/src/lib.rs");
    let file_proj = provider
        .projection_cache()
        .projection_dir(&root_tree)
        .join("crates/dvalin-core/src/lib.rs");

    fs::write(&file_a, b"pub fn answer() -> u32 { 999 }\n")?;

    assert_eq!(
        fs::read_to_string(&file_a)?,
        "pub fn answer() -> u32 { 999 }\n"
    );
    assert_eq!(
        fs::read_to_string(&file_b)?,
        "pub fn answer() -> u32 { 42 }\n"
    );
    assert_eq!(
        fs::read_to_string(&file_proj)?,
        "pub fn answer() -> u32 { 42 }\n"
    );

    let status_a = provider.status(&handle_a, cas.as_ref()).await?;
    let status_b = provider.status(&handle_b, cas.as_ref()).await?;
    assert_eq!(
        status_a.dirty,
        vec![DirtyEntry {
            path: CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?,
            kind: DirtyEntryKind::Modified,
        }]
    );
    assert_eq!(status_b.dirty, []);

    // Subsequent checkout of the same tree skips CAS completely.
    cas.reset_counts();
    let req_c = make_request("ws-c", root_tree, Vec::new())?;
    let _handle_c = provider.materialize(req_c, cas.as_ref()).await?;
    assert_eq!(cas.tree_gets(), 0);
    assert_eq!(cas.blob_gets(), 0);

    Ok(())
}

#[tokio::test]
async fn preserves_executable_modes_and_rejects_symlink_escapes() -> TestResult {
    let temp = TempDir::new()?;
    let cas = MemoryCasStore::default();
    let root_tree = build_sample_tree(&cas).await?;

    let provider = LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("cache"),
        temp.path().join("workspaces"),
    ));

    let handle = provider
        .materialize(make_request("ws-modes", root_tree, Vec::new())?, &cas)
        .await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_meta = fs::symlink_metadata(Path::new(&handle.root_path).join("run.sh"))?;
        let readme_meta = fs::symlink_metadata(Path::new(&handle.root_path).join("README.md"))?;
        let link_meta = fs::symlink_metadata(
            Path::new(&handle.root_path).join("crates/dvalin-core/src/readme_link"),
        )?;

        assert_eq!(script_meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(readme_meta.permissions().mode() & 0o777, 0o644);
        assert!(link_meta.file_type().is_symlink());
    }

    // Direct symlink validation cases.
    let nested_link = CanonicalPath::parse("a/b/link")?;
    assert!(validate_symlink_target(&nested_link, "../../file.txt").is_ok());
    assert!(validate_symlink_target(&nested_link, "../../../outside").is_err());

    let root_link = CanonicalPath::parse("evil_link")?;
    assert!(validate_symlink_target(&root_link, "../outside").is_err());

    let escaping_targets = [
        "",
        "/etc/passwd",
        "../../etc/passwd",
        "../../../outside",
        "\\\\server\\share\\secret",
        "..\\..\\etc\\passwd",
        "C:/Windows/System32",
        "bad\0target",
        "a/../../../escape",
    ];
    for bad in escaping_targets {
        let top_link = CanonicalPath::parse("sub/evil_link")?;
        let err = validate_symlink_target(&top_link, bad)
            .err()
            .ok_or_else(|| format!("expected symlink `{bad:?}` to fail"))?;
        assert!(matches!(err, WorkspaceError::SymlinkEscape { .. }));
    }

    // End-to-end CAS tree containing a symlink escaping above the workspace root.
    let evil_target = cas.put_blob(b"../../etc/passwd").await?;
    let mut sub_tree = Tree::new();
    sub_tree.insert(TreeEntry::new(
        "escape",
        EntryKind::Symlink {
            target: evil_target,
        },
        FileMode::Symlink,
    )?)?;
    let sub_id = cas.put_tree(&sub_tree).await?;

    let mut evil_root = Tree::new();
    evil_root.insert(TreeEntry::new(
        "nested",
        EntryKind::Tree { id: sub_id },
        FileMode::Directory,
    )?)?;
    let evil_root_id = cas.put_tree(&evil_root).await?;

    let err = provider
        .materialize(make_request("ws-evil", evil_root_id, Vec::new())?, &cas)
        .await
        .err()
        .ok_or("expected symlink escape error during materialize")?;
    assert!(matches!(err, DvalinError::Workspace(msg) if msg.contains("symlink escape")));

    Ok(())
}

#[tokio::test]
async fn sparse_prefix_materialization_and_status() -> TestResult {
    let temp = TempDir::new()?;
    let cas = MemoryCasStore::default();
    let root_tree = build_sample_tree(&cas).await?;

    let provider = LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("cache"),
        temp.path().join("workspaces"),
    ));

    let sparse_prefixes = vec![
        CanonicalPath::parse("crates/dvalin-core")?,
        CanonicalPath::parse("README.md")?,
    ];
    let handle = provider
        .materialize(make_request("ws-sparse", root_tree, sparse_prefixes)?, &cas)
        .await?;

    let ws_root = Path::new(&handle.root_path);
    assert!(ws_root.join("crates/dvalin-core/src/lib.rs").is_file());
    assert!(ws_root.join("README.md").is_file());
    assert!(!ws_root.join("docs").exists());
    assert!(!ws_root.join("run.sh").exists());

    // Initially clean inside sparse slice (unmaterialized paths must NOT show as Deleted).
    let clean = provider.status(&handle, &cas).await?;
    assert_eq!(clean.dirty, []);

    // Edit inside sparse slice, add new file, and delete README.md.
    fs::write(
        ws_root.join("crates/dvalin-core/src/lib.rs"),
        b"pub fn answer() -> u32 { 7 }\n",
    )?;
    fs::write(ws_root.join("crates/dvalin-core/src/extra.rs"), b"// new\n")?;
    fs::remove_file(ws_root.join("README.md"))?;

    let status = provider.status(&handle, &cas).await?;
    assert_eq!(
        status.dirty,
        vec![
            DirtyEntry {
                path: CanonicalPath::parse("README.md")?,
                kind: DirtyEntryKind::Deleted,
            },
            DirtyEntry {
                path: CanonicalPath::parse("crates/dvalin-core/src/extra.rs")?,
                kind: DirtyEntryKind::Added,
            },
            DirtyEntry {
                path: CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?,
                kind: DirtyEntryKind::Modified,
            },
        ]
    );

    Ok(())
}

#[tokio::test]
async fn detects_added_modified_deleted_diff_journal_and_destroy() -> TestResult {
    let temp = TempDir::new()?;
    let cache_root = temp.path().join("cache");
    let workspaces_root = temp.path().join("workspaces");
    let cas = MemoryCasStore::default();
    let root_tree = build_sample_tree(&cas).await?;

    let config = LocalWorkspaceConfig::new(&cache_root, &workspaces_root)
        .with_backend_preference(CowBackendPreference::FallbackCopy);
    let provider = LocalWorkspaceProvider::new(config.clone());
    assert_eq!(provider.backend_kind(), WorkspaceBackendKind::FallbackCopy);

    let handle = provider
        .materialize(make_request("ws-crud", root_tree, Vec::new())?, &cas)
        .await?;
    assert_eq!(handle.backend, WorkspaceBackendKind::FallbackCopy);

    let ws_root = Path::new(&handle.root_path);
    fs::write(ws_root.join("added.txt"), b"hello world")?;
    fs::write(ws_root.join("README.md"), b"# Modified README\nmore text\n")?;
    fs::remove_file(ws_root.join("docs/guide.md"))?;

    // Fresh provider instance must load persisted `.idx` and detect identical dirty set.
    let restarted_provider = LocalWorkspaceProvider::new(config);
    let status = restarted_provider.status(&handle, &cas).await?;
    assert_eq!(
        status.dirty,
        vec![
            DirtyEntry {
                path: CanonicalPath::parse("README.md")?,
                kind: DirtyEntryKind::Modified,
            },
            DirtyEntry {
                path: CanonicalPath::parse("added.txt")?,
                kind: DirtyEntryKind::Added,
            },
            DirtyEntry {
                path: CanonicalPath::parse("docs/guide.md")?,
                kind: DirtyEntryKind::Deleted,
            },
        ]
    );

    // Check edited-only file diffs.
    let diffs = provider.diff_workspace(&handle)?;
    assert_eq!(diffs.len(), 3);
    assert_eq!(diffs[0].path, CanonicalPath::parse("README.md")?);
    assert_eq!(diffs[0].before_size, Some(24));
    assert_eq!(diffs[0].after_size, Some(28));
    assert_eq!(
        diffs[0].after_blob_id,
        Some(BlobId::hash_bytes(b"# Modified README\nmore text\n"))
    );
    assert_eq!(diffs[1].path, CanonicalPath::parse("added.txt")?);
    assert_eq!(diffs[1].before_size, None);
    assert_eq!(diffs[1].after_size, Some(11));
    assert_eq!(diffs[2].path, CanonicalPath::parse("docs/guide.md")?);
    assert_eq!(diffs[2].after_size, None);
    assert_eq!(diffs[2].after_blob_id, None);

    // Verify DirtyJournal state transitions.
    let journal = DirtyJournal::new();
    let p_added = CanonicalPath::parse("temp_new.rs")?;
    let p_mod = CanonicalPath::parse("README.md")?;
    journal.record_edit(p_added.clone(), DirtyEntryKind::Added);
    journal.record_edit(p_added.clone(), DirtyEntryKind::Modified);
    assert_eq!(
        journal.entries(),
        vec![DirtyEntry {
            path: p_added.clone(),
            kind: DirtyEntryKind::Added,
        }]
    );
    journal.record_edit(p_added, DirtyEntryKind::Deleted);
    assert!(journal.is_empty());
    journal.record_edit(p_mod.clone(), DirtyEntryKind::Deleted);
    journal.record_edit(p_mod.clone(), DirtyEntryKind::Added);
    assert_eq!(
        journal.entries(),
        vec![DirtyEntry {
            path: p_mod,
            kind: DirtyEntryKind::Modified,
        }]
    );
    journal.clear();
    assert!(journal.is_empty());

    // Destroy removes workspace and `.idx`, preserves shared CAS projection, and is idempotent.
    let proj_dir = provider.projection_cache().projection_dir(&root_tree);
    restarted_provider.destroy(&handle.workspace_id).await?;
    assert!(!ws_root.exists());
    assert!(!restarted_provider.index_path(&handle.workspace_id).exists());
    assert!(proj_dir.is_dir());

    let missing_err = restarted_provider
        .status(&handle, &cas)
        .await
        .err()
        .ok_or("expected WorkspaceNotFound after destroy")?;
    assert!(matches!(missing_err, DvalinError::NotFound { .. }));

    restarted_provider.destroy(&handle.workspace_id).await?;
    Ok(())
}

#[test]
fn portable_overlay_upperdir_and_whiteout_scanner() -> TestResult {
    let temp = TempDir::new()?;
    let upper = temp.path().join("upper");
    fs::create_dir_all(upper.join("src"))?;
    fs::create_dir_all(upper.join("removed_dir"))?;
    fs::create_dir_all(upper.join("opaque_dir"))?;

    let tracked = BTreeSet::from([
        CanonicalPath::parse("README.md")?,
        CanonicalPath::parse("src/lib.rs")?,
        CanonicalPath::parse("src/old.rs")?,
        CanonicalPath::parse("removed_dir/a.txt")?,
        CanonicalPath::parse("removed_dir/b.txt")?,
        CanonicalPath::parse("opaque_dir/gone.txt")?,
        CanonicalPath::parse("opaque_dir/recreated.txt")?,
    ]);

    // Added file + Modified file
    fs::write(upper.join("new_file.txt"), b"added")?;
    fs::write(upper.join("src/lib.rs"), b"modified")?;

    // Single file whiteout `.wh.<name>`
    fs::write(upper.join("src/.wh.old.rs"), b"")?;

    // Directory whiteout `.wh.<dir>`
    fs::write(upper.join(".wh.removed_dir"), b"")?;

    // Opaque directory `.wh..wh..opq` + one recreated tracked file
    fs::write(upper.join("opaque_dir/.wh..wh..opq"), b"")?;
    fs::write(upper.join("opaque_dir/recreated.txt"), b"reborn")?;

    // Untracked whiteout must be ignored
    fs::write(upper.join(".wh.never_existed.txt"), b"")?;

    let dirty = scan_overlay_upperdir(&upper, &tracked)?;
    assert_eq!(
        dirty,
        vec![
            DirtyEntry {
                path: CanonicalPath::parse("new_file.txt")?,
                kind: DirtyEntryKind::Added,
            },
            DirtyEntry {
                path: CanonicalPath::parse("opaque_dir/gone.txt")?,
                kind: DirtyEntryKind::Deleted,
            },
            DirtyEntry {
                path: CanonicalPath::parse("opaque_dir/recreated.txt")?,
                kind: DirtyEntryKind::Modified,
            },
            DirtyEntry {
                path: CanonicalPath::parse("removed_dir/a.txt")?,
                kind: DirtyEntryKind::Deleted,
            },
            DirtyEntry {
                path: CanonicalPath::parse("removed_dir/b.txt")?,
                kind: DirtyEntryKind::Deleted,
            },
            DirtyEntry {
                path: CanonicalPath::parse("src/lib.rs")?,
                kind: DirtyEntryKind::Modified,
            },
            DirtyEntry {
                path: CanonicalPath::parse("src/old.rs")?,
                kind: DirtyEntryKind::Deleted,
            },
        ]
    );

    Ok(())
}

#[test]
fn baseline_index_detects_corruption_and_clone_dir_cow_works() -> TestResult {
    let temp = TempDir::new()?;
    let idx_path = temp.path().join("bad.idx");
    fs::write(&idx_path, "CORRUPT_HEADER\t1\t0\n")?;
    let err = BaselineIndex::load_from_path(&idx_path)
        .err()
        .ok_or("expected ManifestCorrupted on invalid index header")?;
    assert!(matches!(err, WorkspaceError::ManifestCorrupted(_)));

    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    fs::create_dir_all(src.join("nested"))?;
    fs::write(src.join("nested/hello.txt"), b"hello cow")?;
    let kind = clone_dir_cow(&src, &dst, CowBackendPreference::Auto)?;
    assert_eq!(
        fs::read_to_string(dst.join("nested/hello.txt"))?,
        "hello cow"
    );

    #[cfg(target_os = "macos")]
    {
        use dvalin_workspace::capture_baseline_from_dir;
        assert_eq!(kind, WorkspaceBackendKind::MacOsClonefile);
        assert_eq!(
            capture_baseline_from_dir(&src)?,
            capture_baseline_from_dir(&dst)?
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = kind;

    Ok(())
}

#[tokio::test]
async fn error_conversions_manifest_corruption_and_destination_hints() -> TestResult {
    let temp = TempDir::new()?;
    let cas = MemoryCasStore::default();
    let root_tree = build_sample_tree(&cas).await?;

    // Error conversion checks.
    let core_err = DvalinError::from(WorkspaceError::WorkspaceNotFound("ws-missing".to_owned()));
    assert!(matches!(core_err, DvalinError::NotFound { .. }));
    let conflict_err = DvalinError::from(WorkspaceError::WorkspaceExists("ws-dup".to_owned()));
    assert!(matches!(conflict_err, DvalinError::Conflict { .. }));
    let ovl_err = DvalinError::from(WorkspaceError::OverlayMountFailed(
        "mount denied".to_owned(),
    ));
    assert!(matches!(ovl_err, DvalinError::Workspace(_)));

    // Truncated / duplicate `.idx` checks.
    let truncated_idx = temp.path().join("truncated.idx");
    fs::write(&truncated_idx, "DVWSIDX\t1\t2\n5\t100\t0\ta.txt\n")?;
    assert!(matches!(
        BaselineIndex::load_from_path(&truncated_idx),
        Err(WorkspaceError::ManifestCorrupted(_))
    ));

    let dup_idx = temp.path().join("dup.idx");
    fs::write(
        &dup_idx,
        "DVWSIDX\t1\t2\n5\t100\t0\ta.txt\n5\t100\t0\ta.txt\n",
    )?;
    assert!(matches!(
        BaselineIndex::load_from_path(&dup_idx),
        Err(WorkspaceError::ManifestCorrupted(_))
    ));

    // Destination hint: empty existing dir succeeds; non-empty dir fails; duplicate id fails.
    let cache_root = temp.path().join("cache");
    let workspaces_root = temp.path().join("workspaces");
    let provider =
        LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(&cache_root, &workspaces_root));

    let empty_hint_dir = temp.path().join("custom-empty-ws");
    fs::create_dir_all(&empty_hint_dir)?;
    let mut req = make_request("ws-hint", root_tree, Vec::new())?;
    req.destination_hint = Some(empty_hint_dir.to_string_lossy().into_owned());
    let handle = provider.materialize(req, &cas).await?;
    assert_eq!(Path::new(&handle.root_path), empty_hint_dir);

    // Duplicate WorkspaceId rejected.
    let dup_req = make_request("ws-hint", root_tree, Vec::new())?;
    let dup_outcome = provider.materialize(dup_req, &cas).await;
    assert!(matches!(dup_outcome, Err(DvalinError::Conflict { .. })));

    // Non-empty destination_hint rejected.
    let non_empty_hint = temp.path().join("non-empty");
    fs::create_dir_all(&non_empty_hint)?;
    fs::write(non_empty_hint.join("blocker.txt"), b"busy")?;
    let mut bad_hint_req = make_request("ws-bad-hint", root_tree, Vec::new())?;
    bad_hint_req.destination_hint = Some(non_empty_hint.to_string_lossy().into_owned());
    let bad_hint_outcome = provider.materialize(bad_hint_req, &cas).await;
    assert!(matches!(
        bad_hint_outcome,
        Err(DvalinError::Conflict { .. })
    ));

    // Provider journal helpers work end-to-end.
    provider.record_edit(
        &handle.workspace_id,
        CanonicalPath::parse("README.md")?,
        DirtyEntryKind::Modified,
    )?;
    let j_status = provider.journal_status(&handle)?;
    assert_eq!(
        j_status.dirty,
        vec![DirtyEntry {
            path: CanonicalPath::parse("README.md")?,
            kind: DirtyEntryKind::Modified,
        }]
    );
    provider.clear_journal(&handle.workspace_id)?;
    assert_eq!(provider.journal_status(&handle)?.dirty, []);

    // Destroy cleans up custom `destination_hint` workspace too.
    provider.destroy(&handle.workspace_id).await?;
    assert!(!empty_hint_dir.exists());

    // Corrupted persisted projection manifest on disk is caught cleanly.
    let manifest_file = provider.projection_cache().manifest_path(&root_tree);
    fs::write(&manifest_file, b"{corrupted json")?;
    let fresh_provider =
        LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(&cache_root, &workspaces_root));
    let corrupt_res = fresh_provider
        .materialize(
            make_request("ws-corrupt-manifest", root_tree, Vec::new())?,
            &cas,
        )
        .await;
    assert!(matches!(corrupt_res, Err(DvalinError::Workspace(_))));

    Ok(())
}

#[tokio::test]
async fn detects_file_dir_replacement_symlink_edits_and_platform_overlay_policy() -> TestResult {
    let temp = TempDir::new()?;
    let cas = MemoryCasStore::default();
    let root_tree = build_sample_tree(&cas).await?;

    let provider = LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("cache"),
        temp.path().join("workspaces"),
    ));
    let handle = provider
        .materialize(make_request("ws-replace", root_tree, Vec::new())?, &cas)
        .await?;
    let ws_root = Path::new(&handle.root_path);

    // Replace tracked file `README.md` with a directory containing `README.md/nested.txt`.
    fs::remove_file(ws_root.join("README.md"))?;
    fs::create_dir_all(ws_root.join("README.md"))?;
    fs::write(ws_root.join("README.md/nested.txt"), b"inside dir")?;

    // Retarget tracked symlink `crates/dvalin-core/src/readme_link`.
    #[cfg(unix)]
    {
        let link_path = ws_root.join("crates/dvalin-core/src/readme_link");
        fs::remove_file(&link_path)?;
        std::os::unix::fs::symlink("lib.rs", &link_path)?;
    }

    let status = provider.status(&handle, &cas).await?;
    assert!(status.dirty.contains(&DirtyEntry {
        path: CanonicalPath::parse("README.md")?,
        kind: DirtyEntryKind::Deleted,
    }));
    assert!(status.dirty.contains(&DirtyEntry {
        path: CanonicalPath::parse("README.md/nested.txt")?,
        kind: DirtyEntryKind::Added,
    }));
    #[cfg(unix)]
    assert!(status.dirty.contains(&DirtyEntry {
        path: CanonicalPath::parse("crates/dvalin-core/src/readme_link")?,
        kind: DirtyEntryKind::Modified,
    }));

    let diffs = provider.diff_workspace(&handle)?;
    #[cfg(unix)]
    {
        let sym_diff = diffs
            .iter()
            .find(|entry| entry.path.as_str() == "crates/dvalin-core/src/readme_link")
            .ok_or("missing symlink diff entry")?;
        assert_eq!(sym_diff.after_blob_id, Some(BlobId::hash_bytes(b"lib.rs")));
    }

    // Platform policy: `LinuxOverlayFs` returns `Unsupported` on non-Linux and succeeds (or falls
    // back cleanly to `LinuxFiclone` / `FallbackCopy`) on Linux.
    let ovl_provider = LocalWorkspaceProvider::new(
        LocalWorkspaceConfig::new(temp.path().join("cache2"), temp.path().join("ws2"))
            .with_backend_preference(CowBackendPreference::LinuxOverlayFs),
    );
    let ovl_res = ovl_provider
        .materialize(make_request("ws-ovl", root_tree, Vec::new())?, &cas)
        .await;
    #[cfg(target_os = "linux")]
    assert!(ovl_res.is_ok());
    #[cfg(not(target_os = "linux"))]
    assert!(matches!(ovl_res, Err(DvalinError::Workspace(_))));

    Ok(())
}

#[tokio::test]
async fn benchmark_10000_files_materialize_and_status() -> TestResult {
    let temp = TempDir::new()?;
    let cas = MemoryCasStore::default();

    // Build 100 dirs x 100 files = 10,000 synthetic files.
    let mut root_tree = Tree::new();
    for dir_idx in 0..100usize {
        let mut sub_tree = Tree::new();
        for file_idx in 0..100usize {
            let payload = format!("dir={dir_idx:03};file={file_idx:03};payload=dvalin-bench");
            let (blob_id, size) = insert_blob(&cas, payload.as_bytes()).await?;
            sub_tree.insert(TreeEntry::new(
                format!("file_{file_idx:03}.txt"),
                EntryKind::Blob { id: blob_id, size },
                FileMode::Regular,
            )?)?;
        }
        let sub_id = cas.put_tree(&sub_tree).await?;
        root_tree.insert(TreeEntry::new(
            format!("dir_{dir_idx:03}"),
            EntryKind::Tree { id: sub_id },
            FileMode::Directory,
        )?)?;
    }
    let root_tree_id = cas.put_tree(&root_tree).await?;

    let provider = LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("cache"),
        temp.path().join("workspaces"),
    ));

    // Warm the shared CAS projection once before benchmarking CoW workspace checkout.
    let (_proj_dir, manifest) = provider
        .projection_cache()
        .ensure_projected(&root_tree_id, &cas)
        .await?;
    assert_eq!(manifest.len(), 10_000);

    let req = make_request("bench-10k", root_tree_id, Vec::new())?;
    let mat_start = Instant::now();
    let handle = provider.materialize(req, &cas).await?;
    let mat_elapsed = mat_start.elapsed();
    let mat_ms = mat_elapsed.as_secs_f64() * 1000.0;
    println!(
        "[bench-10k] materialize() elapsed = {mat_ms:.2} ms (backend={:?})",
        handle.backend
    );
    assert!(
        mat_ms < 200.0,
        "materialize() on warm 10k-file projection took {mat_ms:.2} ms (limit: 200 ms)"
    );

    // Edit exactly 5 files on disk.
    let ws_root = Path::new(&handle.root_path);
    let edited_rel_paths = [
        "dir_003/file_017.txt",
        "dir_024/file_088.txt",
        "dir_050/file_000.txt",
        "dir_077/file_042.txt",
        "dir_099/file_099.txt",
    ];
    for rel in edited_rel_paths {
        let p = ws_root.join(rel);
        fs::write(&p, format!("edited::{rel}::new-content-extra-bytes"))?;
    }

    let status_start = Instant::now();
    let status = provider.status(&handle, &cas).await?;
    let status_elapsed = status_start.elapsed();
    let status_ms = status_elapsed.as_secs_f64() * 1000.0;
    println!(
        "[bench-10k] status() elapsed = {status_ms:.2} ms (dirty_count={})",
        status.dirty.len()
    );

    assert!(
        status_ms < 20.0,
        "status() on 10k-file workspace took {status_ms:.2} ms (limit: 20 ms)"
    );

    let expected: Vec<DirtyEntry> = edited_rel_paths
        .iter()
        .map(|rel| {
            Ok(DirtyEntry {
                path: CanonicalPath::parse(rel)?,
                kind: DirtyEntryKind::Modified,
            })
        })
        .collect::<CoreResult<Vec<_>>>()?;
    assert_eq!(status.dirty, expected);

    Ok(())
}
