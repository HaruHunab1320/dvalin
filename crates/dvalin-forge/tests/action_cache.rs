//! Integration tests for deterministic `BLAKE3` Action Cache and `CoW` workspace hydration (`M3-B1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CasStore, ChangesetId, EntryKind, FileMode, MaterializeRequest, ObjectId,
    RepoId, Tree, TreeEntry, WorkspaceId, WorkspaceProvider,
};
use dvalin_forge::action_cache::{
    ActionCache, ActionCacheError, ActionCacheStats, ActionKey, ActionKeyInput, ActionResult,
    CacheTrustTier, ExecutionRecord, HydrationStats,
};
use dvalin_workspace::{CowBackendPreference, LocalWorkspaceConfig, LocalWorkspaceProvider};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_key_input() -> ActionKeyInput {
    let mut env = BTreeMap::new();
    env.insert("RUSTFLAGS".to_owned(), "-C target-cpu=native".to_owned());
    env.insert("CARGO_INCREMENTAL".to_owned(), "0".to_owned());
    env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin".to_owned());
    env.insert("HOME".to_owned(), "/Users/alice".to_owned());
    env.insert("USER".to_owned(), "alice".to_owned());
    env.insert("RANDOM_VAR".to_owned(), "987654321".to_owned());

    ActionKeyInput::new(
        "//crates/dvalin-core:test",
        BlobId::hash_bytes(b"core-merkle-v1"),
        "rustc-1.100.1-aarch64",
        ["cargo", "nextest", "run", "-p", "dvalin-core"],
    )
    .with_deps([
        (
            "dep-b",
            ActionKey::from_bytes(*BlobId::hash_bytes(b"b").as_bytes()),
        ),
        (
            "dep-a",
            ActionKey::from_bytes(*BlobId::hash_bytes(b"a").as_bytes()),
        ),
    ])
    .with_env_allowlist(["RUSTFLAGS", "CARGO_INCREMENTAL"])
    .with_env(env)
}

#[test]
fn action_key_is_deterministic_strips_non_allowlisted_env_and_is_sensitive_to_inputs() -> TestResult
{
    let base = sample_key_input();
    let base_key = base.compute_key()?;

    // Hex and JSON serialization round-trip.
    let parsed: ActionKey = base_key.to_hex().parse()?;
    assert_eq!(parsed, base_key);
    let encoded_json = serde_json::to_string(&base_key)?;
    let decoded_json: ActionKey = serde_json::from_str(&encoded_json)?;
    assert_eq!(decoded_json, base_key);

    // Varying non-allowlisted environment variables must yield the exact same ActionKey.
    let mut noisy = base.clone();
    noisy
        .env
        .insert("PATH".to_owned(), "/totally/different/path".to_owned());
    noisy.env.insert("HOME".to_owned(), "/home/bob".to_owned());
    noisy.env.insert("USER".to_owned(), "bob".to_owned());
    noisy.env.insert(
        "RANDOM_VAR".to_owned(),
        "completely-random-entropy".to_owned(),
    );
    noisy.env.insert(
        "AWS_SECRET_ACCESS_KEY".to_owned(),
        "should-never-hash".to_owned(),
    );
    assert_eq!(noisy.compute_key()?, base_key);

    let filtered = noisy.filtered_env();
    let filtered_keys: Vec<&String> = filtered.keys().collect();
    assert_eq!(
        filtered_keys,
        vec!["CARGO_INCREMENTAL", "RUSTFLAGS"],
        "filtered env must strictly strip non-allowlisted keys and keep lexicographic order"
    );

    // Reordering dependencies or env_allowlist must produce the exact same ActionKey.
    let mut reordered = base.clone();
    reordered.deps.reverse();
    reordered.env_allowlist.reverse();
    assert_eq!(reordered.compute_key()?, base_key);

    // Varying allowlisted env value must change the ActionKey.
    let mut changed_allowlisted_env = base.clone();
    changed_allowlisted_env
        .env
        .insert("RUSTFLAGS".to_owned(), "-C opt-level=3".to_owned());
    assert_ne!(changed_allowlisted_env.compute_key()?, base_key);

    // Removing an allowlisted env var from env must change the ActionKey.
    let mut missing_allowlisted_env = base.clone();
    missing_allowlisted_env.env.remove("CARGO_INCREMENTAL");
    assert_ne!(missing_allowlisted_env.compute_key()?, base_key);

    // Varying target_name, target_merkle, toolchain_hash, deps, or command must change ActionKey.
    let mut changed_target = base.clone();
    changed_target.target_name = "//crates/dvalin-cas:test".to_owned();
    assert_ne!(changed_target.compute_key()?, base_key);

    let mut changed_merkle = base.clone();
    changed_merkle.target_merkle = BlobId::hash_bytes(b"core-merkle-v2");
    assert_ne!(changed_merkle.compute_key()?, base_key);

    let mut changed_toolchain = base.clone();
    changed_toolchain.toolchain_hash = "rustc-1.101.0".to_owned();
    assert_ne!(changed_toolchain.compute_key()?, base_key);

    let mut changed_dep = base.clone();
    changed_dep.deps[0].1 = ActionKey::from_bytes(*BlobId::hash_bytes(b"other").as_bytes());
    assert_ne!(changed_dep.compute_key()?, base_key);

    let mut changed_cmd = base;
    changed_cmd.command.push("--nocapture".to_owned());
    assert_ne!(changed_cmd.compute_key()?, base_key);

    // Canonical length-prefix framing prevents boundary collisions (`["a", "bc"]` != `["ab", "c"]`).
    let split_a = ActionKeyInput::new("target", BlobId::hash_bytes(b"src"), "tc", ["a", "bc"])
        .compute_key()?;
    let split_b = ActionKeyInput::new("target", BlobId::hash_bytes(b"src"), "tc", ["ab", "c"])
        .compute_key()?;
    assert_ne!(split_a, split_b);

    Ok(())
}

async fn seed_source_tree(
    cas: &LocalNvmeCas,
) -> Result<dvalin_core::TreeId, Box<dyn std::error::Error>> {
    let main_src = b"fn main() { println!(\"hello forge\"); }\n";
    let main_id = cas.put_blob(main_src).await?;
    let main_size = u64::try_from(main_src.len())?;

    let mut src_tree = Tree::new();
    src_tree.insert(TreeEntry::new(
        "main.rs",
        EntryKind::Blob {
            id: main_id,
            size: main_size,
        },
        FileMode::Regular,
    )?)?;
    let src_tree_id = cas.put_tree(&src_tree).await?;

    let manifest = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    let manifest_id = cas.put_blob(manifest).await?;
    let manifest_size = u64::try_from(manifest.len())?;

    let mut root = Tree::new();
    root.insert(TreeEntry::new(
        "Cargo.toml",
        EntryKind::Blob {
            id: manifest_id,
            size: manifest_size,
        },
        FileMode::Regular,
    )?)?;
    root.insert(TreeEntry::new(
        "src",
        EntryKind::Tree { id: src_tree_id },
        FileMode::Directory,
    )?)?;

    Ok(cas.put_tree(&root).await?)
}

fn write_executable_file(path: &Path, bytes: &[u8]) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[tokio::test]
async fn end_to_end_cow_workspace_cache_hit_and_artifact_hydration() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let provider = LocalWorkspaceProvider::new(
        LocalWorkspaceConfig::new(tmp.path().join("ws-cache"), tmp.path().join("workspaces"))
            .with_backend_preference(CowBackendPreference::Auto),
    );
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let root_tree = seed_source_tree(&cas).await?;
    let repo = RepoId::parse("forge-demo")?;
    let owner = ActorId::parse("agent:forge-b1")?;
    let changeset = ChangesetId::hash_canonical(b"base-cs");

    let key = ActionKeyInput::new(
        "//demo:build",
        BlobId::from_bytes(*root_tree.as_bytes()),
        "rustc-1.100.1",
        ["cargo", "build", "--release"],
    )
    .with_env_allowlist(["RUSTC_WRAPPER"])
    .with_env([("RUSTC_WRAPPER", "none"), ("HOME", "/Users/worker1")])
    .compute_key()?;

    // Materialize first CoW workspace.
    let ws1 = provider
        .materialize(
            MaterializeRequest {
                workspace_id: WorkspaceId::parse("ws-run-1")?,
                repo: repo.clone(),
                owner: owner.clone(),
                changeset,
                root_tree,
                sparse_prefixes: Vec::new(),
                destination_hint: None,
            },
            cas.as_ref(),
        )
        .await?;

    // Initial cache lookup must miss cleanly.
    assert!(cache.get(&key).await?.is_none());

    let executions = AtomicUsize::new(0);
    let stdout_bytes = b"Compiling demo v0.1.0\nFinished release target\n";
    let stderr_bytes = b"warning: unused helper\n";
    let tool_bytes = b"#!/bin/sh\necho dvalin-tool-v1\n";
    let report_bytes = br#"{"status":"ok","target":"//demo:build"}"#;

    let ws1_root = Path::new(&ws1.root_path);
    if cache.get(&key).await?.is_none() {
        executions.fetch_add(1, Ordering::SeqCst);
        write_executable_file(&ws1_root.join("dist/bin/dvalin-tool"), tool_bytes)?;
        fs::create_dir_all(ws1_root.join("dist/meta"))?;
        fs::write(ws1_root.join("dist/meta/report.json"), report_bytes)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("bin/dvalin-tool", ws1_root.join("dist/latest"))?;
    }

    let declared_outputs = vec![
        "dist/bin/dvalin-tool".to_owned(),
        "dist/meta/*.json".to_owned(),
        "dist/latest".to_owned(),
    ];
    let recorded = cache
        .record_execution(
            ExecutionRecord::new(
                key,
                0,
                stdout_bytes,
                stderr_bytes,
                ws1_root,
                &declared_outputs,
                142,
            )
            .with_created_at_ms(1_700_000_000_500),
        )
        .await?;

    assert_eq!(recorded.key, key);
    assert_eq!(recorded.exit_code, 0);
    assert_eq!(recorded.duration_ms, 142);
    assert_eq!(recorded.created_at_ms, 1_700_000_000_500);
    assert!(recorded.artifact_tree.is_some());

    #[cfg(unix)]
    assert_eq!(recorded.outputs.len(), 3);
    #[cfg(not(unix))]
    assert_eq!(recorded.outputs.len(), 2);

    // Verify canonical Merkle tree was actually persisted in CAS.
    let tree_id = recorded
        .artifact_tree
        .ok_or("expected artifact_tree to be populated")?;
    let root_artifact_tree = cas.get_tree(&tree_id).await?;
    assert!(root_artifact_tree.get("dist").is_some());

    // Second run in a brand-new CoW workspace with differing non-allowlisted env vars.
    let key_run2 = ActionKeyInput::new(
        "//demo:build",
        BlobId::from_bytes(*root_tree.as_bytes()),
        "rustc-1.100.1",
        ["cargo", "build", "--release"],
    )
    .with_env_allowlist(["RUSTC_WRAPPER"])
    .with_env([
        ("RUSTC_WRAPPER", "none"),
        ("HOME", "/Users/worker2"),
        ("USER", "ci-bot-2"),
        ("PATH", "/custom/bin"),
    ])
    .compute_key()?;
    assert_eq!(key_run2, key);

    let ws2 = provider
        .materialize(
            MaterializeRequest {
                workspace_id: WorkspaceId::parse("ws-run-2")?,
                repo,
                owner,
                changeset,
                root_tree,
                sparse_prefixes: Vec::new(),
                destination_hint: None,
            },
            cas.as_ref(),
        )
        .await?;
    let ws2_root = Path::new(&ws2.root_path);
    assert!(!ws2_root.join("dist").exists());

    let cached = cache
        .get(&key_run2)
        .await?
        .ok_or("expected 100% cache hit in second workspace")?;
    assert_eq!(cached.exit_code, 0);
    assert_eq!(cas.get_blob(&cached.stdout_blob).await?, stdout_bytes);
    assert_eq!(cas.get_blob(&cached.stderr_blob).await?, stderr_bytes);

    // Zero command re-executions on cache hit.
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    // Hydrate cached outputs directly into the brand-new CoW workspace.
    let hydrated: HydrationStats = cache.hydrate_artifacts(&cached, ws2_root).await?;

    #[cfg(unix)]
    let expected_files = 3u64;
    #[cfg(not(unix))]
    let expected_files = 2u64;
    #[cfg(unix)]
    let expected_bytes =
        u64::try_from(tool_bytes.len() + report_bytes.len() + "bin/dvalin-tool".len())?;
    #[cfg(not(unix))]
    let expected_bytes = u64::try_from(tool_bytes.len() + report_bytes.len())?;

    assert_eq!(hydrated.files, expected_files);
    assert_eq!(hydrated.bytes, expected_bytes);

    // Verify hydrated output bytes and permissions in ws2.
    assert_eq!(fs::read(ws2_root.join("dist/bin/dvalin-tool"))?, tool_bytes);
    assert_eq!(
        fs::read(ws2_root.join("dist/meta/report.json"))?,
        report_bytes
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tool_mode = fs::metadata(ws2_root.join("dist/bin/dvalin-tool"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tool_mode, 0o755);

        let report_mode = fs::metadata(ws2_root.join("dist/meta/report.json"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(report_mode, 0o644);

        let link_meta = fs::symlink_metadata(ws2_root.join("dist/latest"))?;
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(ws2_root.join("dist/latest"))?,
            Path::new("bin/dvalin-tool")
        );
        assert_eq!(fs::read(ws2_root.join("dist/latest"))?, tool_bytes);
    }

    // Source tree files remain intact in ws2.
    assert!(ws2_root.join("src/main.rs").is_file());

    let stats: ActionCacheStats = cache.stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 2); // Two misses before recording.
    assert_eq!(stats.hydrated_files, expected_files);
    assert_eq!(stats.hydrated_bytes, expected_bytes);

    Ok(())
}

#[tokio::test]
async fn missing_cas_objects_fall_back_to_cache_miss() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let ws_a = tmp.path().join("ws-a");
    fs::create_dir_all(ws_a.join("out/nested"))?;
    fs::write(ws_a.join("out/nested/artifact.bin"), b"artifact-payload-a")?;

    let key_a = ActionKeyInput::new("//pkg:a", BlobId::hash_bytes(b"a"), "tc-1", ["build-a"])
        .compute_key()?;
    let outputs = vec!["out/nested/artifact.bin".to_owned()];
    let res_a = cache
        .record_execution(ExecutionRecord::new(
            key_a,
            0,
            b"stdout-a",
            b"stderr-a",
            &ws_a,
            &outputs,
            10,
        ))
        .await?;
    assert!(cache.get(&key_a).await?.is_some());

    // Evict stdout blob from CAS on disk -> lookup must gracefully report miss.
    fs::remove_file(cas.shard_path(&ObjectId::Blob(res_a.stdout_blob)))?;
    assert!(cache.get(&key_a).await?.is_none());

    // Second action: evict an output artifact blob -> must also report miss cleanly.
    let ws_b = tmp.path().join("ws-b");
    fs::create_dir_all(ws_b.join("out/nested"))?;
    fs::write(ws_b.join("out/nested/artifact.bin"), b"artifact-payload-b")?;

    let key_b = ActionKeyInput::new("//pkg:b", BlobId::hash_bytes(b"b"), "tc-1", ["build-b"])
        .compute_key()?;
    let res_b = cache
        .record_execution(ExecutionRecord::new(
            key_b,
            0,
            b"stdout-b",
            b"stderr-b",
            &ws_b,
            &outputs,
            15,
        ))
        .await?;
    assert!(cache.get(&key_b).await?.is_some());

    let artifact_blob = res_b
        .outputs
        .first()
        .ok_or("expected recorded artifact")?
        .blob;
    fs::remove_file(cas.shard_path(&ObjectId::Blob(artifact_blob)))?;
    assert!(cache.get(&key_b).await?.is_none());

    // Third action: evict a nested subtree object -> must also report miss cleanly.
    let ws_c = tmp.path().join("ws-c");
    fs::create_dir_all(ws_c.join("out/nested"))?;
    fs::write(ws_c.join("out/nested/artifact.bin"), b"artifact-payload-c")?;

    let key_c = ActionKeyInput::new("//pkg:c", BlobId::hash_bytes(b"c"), "tc-1", ["build-c"])
        .compute_key()?;
    let res_c = cache
        .record_execution(ExecutionRecord::new(
            key_c,
            0,
            b"stdout-c",
            b"stderr-c",
            &ws_c,
            &outputs,
            20,
        ))
        .await?;
    let root_tree_id = res_c
        .artifact_tree
        .ok_or("expected artifact tree for pkg:c")?;
    let root_tree = cas.get_tree(&root_tree_id).await?;
    let EntryKind::Tree { id: out_subtree_id } =
        root_tree.get("out").ok_or("missing `out` tree entry")?.kind
    else {
        return Err("expected `out` to be a directory tree".into());
    };
    fs::remove_file(cas.shard_path(&ObjectId::Tree(out_subtree_id)))?;
    assert!(cache.get(&key_c).await?.is_none());

    let stats = cache.stats();
    assert_eq!(stats.hits, 2);
    assert_eq!(stats.misses, 3);

    Ok(())
}

#[tokio::test]
async fn empty_outputs_cache_and_hydrate_cleanly() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws)?;

    let key = ActionKeyInput::new(
        "//pkg:unit-test",
        BlobId::hash_bytes(b"unit-test"),
        "tc-1",
        ["cargo", "test"],
    )
    .compute_key()?;

    let recorded = cache
        .record_execution(ExecutionRecord::new(
            key,
            0,
            b"test result: ok. 12 passed\n",
            b"",
            &ws,
            &[],
            55,
        ))
        .await?;
    assert!(recorded.artifact_tree.is_none());
    assert_eq!(recorded.outputs, Vec::new());

    let hit = cache.get(&key).await?.ok_or("expected cache hit")?;
    let hydration = cache
        .hydrate_artifacts(&hit, &tmp.path().join("ws-empty-target"))
        .await?;
    assert_eq!(hydration, HydrationStats { files: 0, bytes: 0 });
    Ok(())
}

#[tokio::test]
async fn rejects_path_traversal_and_escaping_symlinks_on_record() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("dist"))?;
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    fs::write(outside.join("secret.txt"), b"top-secret")?;

    let key = ActionKeyInput::new(
        "//pkg:unsafe",
        BlobId::hash_bytes(b"unsafe"),
        "tc-1",
        ["sh", "-c", "true"],
    )
    .compute_key()?;

    for bad_pattern in [
        "../outside/secret.txt",
        "dist/../../outside/secret.txt",
        "dist/../file.txt",
        "/etc/passwd",
        "dist\\..\\secret.txt",
        "C:\\Windows\\win.ini",
        "./dist/out.txt",
    ] {
        let outputs = vec![bad_pattern.to_owned()];
        let err = cache
            .record_execution(ExecutionRecord::new(key, 0, b"", b"", &ws, &outputs, 1))
            .await
            .err()
            .ok_or_else(|| format!("expected `{bad_pattern}` to be rejected"))?;
        assert!(
            matches!(err, ActionCacheError::PathTraversal { .. }),
            "expected PathTraversal for `{bad_pattern}`, got {err:?}"
        );
    }

    #[cfg(unix)]
    {
        // Reject reading through a symlinked directory inside workspace.
        std::os::unix::fs::symlink(&outside, ws.join("linked_dir"))?;
        let dir_escape = vec!["linked_dir/secret.txt".to_owned()];
        let err = cache
            .record_execution(ExecutionRecord::new(key, 0, b"", b"", &ws, &dir_escape, 1))
            .await
            .err()
            .ok_or("expected symlinked directory output to be rejected")?;
        assert!(matches!(err, ActionCacheError::PathTraversal { .. }));

        // Reject archiving a workspace-escaping symlink.
        std::os::unix::fs::symlink("../../outside/secret.txt", ws.join("dist/escape_link"))?;
        let link_escape = vec!["dist/escape_link".to_owned()];
        let err = cache
            .record_execution(ExecutionRecord::new(key, 0, b"", b"", &ws, &link_escape, 1))
            .await
            .err()
            .ok_or("expected escaping symlink output to be rejected")?;
        assert!(matches!(err, ActionCacheError::PathTraversal { .. }));
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlink_escapes_on_hydrate() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    let key = ActionKeyInput::new(
        "//pkg:unsafe-hydrate",
        BlobId::hash_bytes(b"unsafe-hydrate"),
        "tc-1",
        ["true"],
    )
    .compute_key()?;

    // Reject hydrating a malicious CAS tree containing an escaping symlink.
    let evil_target_blob = cas.put_blob(b"../../../etc/passwd").await?;
    let mut evil_tree = Tree::new();
    evil_tree.insert(TreeEntry::new(
        "evil",
        EntryKind::Symlink {
            target: evil_target_blob,
        },
        FileMode::Symlink,
    )?)?;
    let evil_tree_id = cas.put_tree(&evil_tree).await?;
    let empty_blob = cas.put_blob(b"").await?;
    let tampered_result = ActionResult {
        key,
        exit_code: 0,
        stdout_blob: empty_blob,
        stderr_blob: empty_blob,
        artifact_tree: Some(evil_tree_id),
        outputs: Vec::new(),
        duration_ms: 0,
        created_at_ms: 0,
    };
    let hydrate_dst = tmp.path().join("hydrate-evil");
    let err = cache
        .hydrate_artifacts(&tampered_result, &hydrate_dst)
        .await
        .err()
        .ok_or("expected escaping CAS symlink to fail hydration")?;
    assert!(matches!(err, ActionCacheError::PathTraversal { .. }));

    // Reject hydrating into a workspace whose subdirectory is an existing symlink.
    let safe_blob = cas.put_blob(b"payload").await?;
    let mut sub_tree = Tree::new();
    sub_tree.insert(TreeEntry::new(
        "file.txt",
        EntryKind::Blob {
            id: safe_blob,
            size: 7,
        },
        FileMode::Regular,
    )?)?;
    let sub_tree_id = cas.put_tree(&sub_tree).await?;
    let mut root_tree = Tree::new();
    root_tree.insert(TreeEntry::new(
        "dist",
        EntryKind::Tree { id: sub_tree_id },
        FileMode::Directory,
    )?)?;
    let root_tree_id = cas.put_tree(&root_tree).await?;
    let safe_result = ActionResult {
        key,
        exit_code: 0,
        stdout_blob: empty_blob,
        stderr_blob: empty_blob,
        artifact_tree: Some(root_tree_id),
        outputs: Vec::new(),
        duration_ms: 0,
        created_at_ms: 0,
    };

    let symlinked_ws = tmp.path().join("hydrate-symlink-dir");
    fs::create_dir_all(&symlinked_ws)?;
    std::os::unix::fs::symlink(&outside, symlinked_ws.join("dist"))?;
    let err = cache
        .hydrate_artifacts(&safe_result, &symlinked_ws)
        .await
        .err()
        .ok_or("expected hydration through symlink dir to fail")?;
    assert!(matches!(err, ActionCacheError::PathTraversal { .. }));

    Ok(())
}

#[test]
fn process_env_stripping_keeps_only_allowlisted_variables() -> TestResult {
    let process_input = ActionKeyInput::new(
        "//pkg:env-check",
        BlobId::hash_bytes(b"env-check"),
        "tc-1",
        ["rustc", "--version"],
    )
    .with_env_allowlist(["DVALIN_TEST_NONEXISTENT_VAR_XYZ"])
    .with_process_env();

    let empty_env_input = ActionKeyInput::new(
        "//pkg:env-check",
        BlobId::hash_bytes(b"env-check"),
        "tc-1",
        ["rustc", "--version"],
    )
    .with_env_allowlist(["DVALIN_TEST_NONEXISTENT_VAR_XYZ"]);

    assert_eq!(process_input.filtered_env(), BTreeMap::new());
    assert_eq!(process_input.compute_key()?, empty_env_input.compute_key()?);
    Ok(())
}

#[tokio::test]
async fn glob_matching_and_hydration_over_existing_readonly_files() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;

    let ws1 = tmp.path().join("ws1");
    fs::create_dir_all(ws1.join("dist/sub/deep"))?;
    fs::write(ws1.join("dist/top.txt"), b"top")?;
    fs::write(ws1.join("dist/sub/deep/nested.txt"), b"nested")?;
    fs::write(ws1.join("dist/sub/deep/ignore.log"), b"ignored")?;
    write_executable_file(&ws1.join("dist/run.sh"), b"#!/bin/sh\necho hi\n")?;

    let key = ActionKeyInput::new(
        "//pkg:glob",
        BlobId::hash_bytes(b"glob"),
        "tc-1",
        ["gen-glob"],
    )
    .compute_key()?;

    let outputs = vec!["dist/**/*.txt".to_owned(), "dist/*.sh".to_owned()];
    let res = cache
        .record_execution(ExecutionRecord::new(key, 0, b"", b"", &ws1, &outputs, 8))
        .await?;
    let recorded_paths: Vec<&str> = res.outputs.iter().map(|o| o.path.as_str()).collect();
    assert_eq!(
        recorded_paths,
        vec!["dist/run.sh", "dist/sub/deep/nested.txt", "dist/top.txt",]
    );

    // Pre-populate ws2 with stale read-only files; hydration must replace them atomically.
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(ws2.join("dist/sub/deep"))?;
    fs::write(ws2.join("dist/top.txt"), b"stale-top")?;
    fs::write(ws2.join("dist/run.sh"), b"stale-sh")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ws2.join("dist/top.txt"), fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(ws2.join("dist/run.sh"), fs::Permissions::from_mode(0o444))?;
    }

    let hit = cache.get(&key).await?.ok_or("expected glob cache hit")?;
    let stats = cache.hydrate_artifacts(&hit, &ws2).await?;
    assert_eq!(stats.files, 3);
    assert_eq!(fs::read(ws2.join("dist/top.txt"))?, b"top");
    assert_eq!(fs::read(ws2.join("dist/sub/deep/nested.txt"))?, b"nested");
    assert_eq!(fs::read(ws2.join("dist/run.sh"))?, b"#!/bin/sh\necho hi\n");
    assert!(!ws2.join("dist/sub/deep/ignore.log").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(ws2.join("dist/run.sh"))?.permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(ws2.join("dist/top.txt"))?.permissions().mode() & 0o777,
            0o644
        );
    }

    Ok(())
}

#[test]
fn action_key_rejects_malformed_hex_and_slice() {
    assert!(ActionKey::from_hex("abcd").is_err());
    assert!(ActionKey::from_hex(&"z".repeat(64)).is_err());
    assert!(ActionKey::try_from_slice(&[0u8; 31]).is_err());
    assert!(ActionKey::try_from_slice(&[0u8; 32]).is_ok());
}

#[test]
fn action_key_sensitive_to_target_platform_and_declared_outputs() -> TestResult {
    let base = sample_key_input().with_outputs(["target/out.bin"]);
    let base_key = base.compute_key()?;

    let diff_os = base
        .clone()
        .with_target_platform("freebsd", std::env::consts::ARCH, "gnu");
    assert_ne!(diff_os.compute_key()?, base_key);

    let diff_arch = base
        .clone()
        .with_target_platform(std::env::consts::OS, "riscv64", "gnu");
    assert_ne!(diff_arch.compute_key()?, base_key);

    let diff_abi = base.clone().with_target_platform(
        std::env::consts::OS,
        std::env::consts::ARCH,
        "customabi",
    );
    assert_ne!(diff_abi.compute_key()?, base_key);

    let diff_outputs = sample_key_input().with_outputs(["target/other.bin"]);
    assert_ne!(diff_outputs.compute_key()?, base_key);

    Ok(())
}

#[tokio::test]
async fn trust_tier_isolates_pr_writes_from_main_with_readonly_main_fallback() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache_dir = tmp.path().join("action-cache");
    let cache = ActionCache::new(&cache_dir, Arc::clone(&cas) as Arc<dyn CasStore>)?;

    let pr_ws = tmp.path().join("ws-pr");
    fs::create_dir_all(pr_ws.join("out"))?;
    fs::write(pr_ws.join("out/pr.txt"), b"untrusted-pr-output")?;

    let main_ws = tmp.path().join("ws-main");
    fs::create_dir_all(main_ws.join("out"))?;
    fs::write(main_ws.join("out/main.txt"), b"trusted-main-output")?;

    let pr_key = ActionKeyInput::new(
        "//pkg:pr-only",
        BlobId::hash_bytes(b"pr-src"),
        "tc-1",
        ["build-pr"],
    )
    .with_outputs(["out/*.txt"])
    .compute_key()?;

    let main_key = ActionKeyInput::new(
        "//pkg:main-shared",
        BlobId::hash_bytes(b"main-src"),
        "tc-1",
        ["build-main"],
    )
    .with_outputs(["out/*.txt"])
    .compute_key()?;

    let pr_res = cache
        .record_for_tier(
            ExecutionRecord::new(
                pr_key,
                0,
                b"pr-stdout",
                b"",
                &pr_ws,
                &["out/*.txt".to_owned()],
                12,
            ),
            CacheTrustTier::PullRequest,
        )
        .await?;
    assert_eq!(pr_res.outputs.len(), 1);

    // PR write must live strictly under actions/pr/, invisible to Main readers.
    assert!(
        cache
            .get_for_tier(&pr_key, CacheTrustTier::PullRequest)
            .await?
            .is_some()
    );
    assert!(
        cache
            .get_for_tier(&pr_key, CacheTrustTier::Main)
            .await?
            .is_none()
    );
    assert!(
        cache_dir
            .join("actions/pr")
            .join(&pr_key.to_hex()[..2])
            .join(&pr_key.to_hex()[2..4])
            .join(format!("{}.json", pr_key.to_hex()))
            .is_file()
    );
    assert!(
        !cache_dir
            .join("actions/main")
            .join(&pr_key.to_hex()[..2])
            .join(&pr_key.to_hex()[2..4])
            .join(format!("{}.json", pr_key.to_hex()))
            .exists()
    );

    // Main write lives under actions/main/ and is readable read-only by PR lookups.
    let _ = cache
        .record_for_tier(
            ExecutionRecord::new(
                main_key,
                0,
                b"main-stdout",
                b"",
                &main_ws,
                &["out/*.txt".to_owned()],
                15,
            ),
            CacheTrustTier::Main,
        )
        .await?;
    assert!(
        cache
            .get_for_tier(&main_key, CacheTrustTier::Main)
            .await?
            .is_some()
    );
    let pr_fallback_hit = cache
        .get_for_tier(&main_key, CacheTrustTier::PullRequest)
        .await?
        .ok_or("PR lookup should fall back read-only to Main")?;
    assert_eq!(pr_fallback_hit.key, main_key);
    assert!(
        !cache_dir
            .join("actions/pr")
            .join(&main_key.to_hex()[..2])
            .join(&main_key.to_hex()[2..4])
            .join(format!("{}.json", main_key.to_hex()))
            .exists()
    );

    Ok(())
}

#[tokio::test]
async fn hydrate_rejects_case_collisions_before_writing() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;
    let empty_blob = cas.put_blob(b"").await?;

    let key_collide = ActionKeyInput::new(
        "//pkg:collide",
        BlobId::hash_bytes(b"collide"),
        "tc-1",
        ["gen"],
    )
    .compute_key()?;
    let file_a = cas.put_blob(b"upper").await?;
    let file_b = cas.put_blob(b"lower").await?;
    let mut collide_tree = Tree::new();
    collide_tree.insert(TreeEntry::new(
        "Foo.txt",
        EntryKind::Blob {
            id: file_a,
            size: 5,
        },
        FileMode::Regular,
    )?)?;
    collide_tree.insert(TreeEntry::new(
        "foo.txt",
        EntryKind::Blob {
            id: file_b,
            size: 5,
        },
        FileMode::Regular,
    )?)?;
    let collide_tree_id = cas.put_tree(&collide_tree).await?;
    let collide_result = ActionResult {
        key: key_collide,
        exit_code: 0,
        stdout_blob: empty_blob,
        stderr_blob: empty_blob,
        artifact_tree: Some(collide_tree_id),
        outputs: Vec::new(),
        duration_ms: 0,
        created_at_ms: 0,
    };
    let ws_collide = tmp.path().join("ws-collide");
    fs::create_dir_all(&ws_collide)?;
    let err = cache
        .hydrate_artifacts(&collide_result, &ws_collide)
        .await
        .err()
        .ok_or("expected case-collision rejection")?;
    assert!(
        matches!(err, ActionCacheError::PathTraversal { .. }),
        "unexpected err: {err}"
    );
    assert!(fs::read_dir(&ws_collide)?.next().is_none());
    Ok(())
}

#[tokio::test]
async fn hydrate_rejects_symlink_chains_before_writing() -> TestResult {
    let tmp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("cas"),
    ))?);
    let cache = ActionCache::new(
        tmp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;
    let empty_blob = cas.put_blob(b"").await?;

    let key_chain =
        ActionKeyInput::new("//pkg:chain", BlobId::hash_bytes(b"chain"), "tc-1", ["gen"])
            .compute_key()?;
    let marker_blob = cas.put_blob(b"clean-file").await?;
    let to_b = cas.put_blob(b"link_b").await?;
    let to_a = cas.put_blob(b"link_a").await?;

    let mut root = Tree::new();
    root.insert(TreeEntry::new(
        "aaa_marker.txt",
        EntryKind::Blob {
            id: marker_blob,
            size: 10,
        },
        FileMode::Regular,
    )?)?;
    root.insert(TreeEntry::new(
        "link_a",
        EntryKind::Symlink { target: to_b },
        FileMode::Symlink,
    )?)?;
    root.insert(TreeEntry::new(
        "link_b",
        EntryKind::Symlink { target: to_a },
        FileMode::Symlink,
    )?)?;
    let root_id = cas.put_tree(&root).await?;
    let chain_result = ActionResult {
        key: key_chain,
        exit_code: 0,
        stdout_blob: empty_blob,
        stderr_blob: empty_blob,
        artifact_tree: Some(root_id),
        outputs: Vec::new(),
        duration_ms: 0,
        created_at_ms: 0,
    };

    let ws_chain = tmp.path().join("ws-chain");
    fs::create_dir_all(&ws_chain)?;
    let chain_err = cache
        .hydrate_artifacts(&chain_result, &ws_chain)
        .await
        .err()
        .ok_or("expected symlink chain cycle rejection")?;
    assert!(
        matches!(chain_err, ActionCacheError::PathTraversal { .. }),
        "unexpected err: {chain_err}"
    );
    // Rejecting before materialization means even `aaa_marker.txt` was never written.
    assert!(fs::read_dir(&ws_chain)?.next().is_none());
    Ok(())
}
