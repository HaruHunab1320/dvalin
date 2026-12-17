//! Integration tests for shared trust-tiered [`EnvLayerCache`] and `CoW` hydration (`M7` Lane B).

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    CanonicalPath, CasStore, FileMode, LeafEntry, LeafKind, RepoId, TreeId, build_merkle_tree,
};
use dvalin_forge::action_cache::{ActionCache, ActionKeyInput, CacheTrustTier};
use dvalin_forge::env_layer::{
    EnvLayerCache, EnvLayerCacheConfig, EnvLayerError, EnvLayerHydrationStats,
};
use dvalin_forge::graph::{EnvLayerMode, EnvLayerSpec};
use dvalin_forge::sandbox::{SandboxConfig, WorkerError};
use dvalin_forge::worker::{WarmWorkerPool, WorkerJob, WorkerOutputCapture, WorkerPoolConfig};
use dvalin_workspace::{
    CowBackendPreference, LocalWorkspaceConfig, LocalWorkspaceProvider, make_dir_tree_writable,
};
use tempfile::TempDir;
use tokio::sync::Barrier;

type TestResult = Result<(), Box<dyn Error>>;

struct TestEnv {
    cas: Arc<LocalNvmeCas>,
    workspaces: Arc<LocalWorkspaceProvider>,
    workspaces_root: PathBuf,
    cache_dir: PathBuf,
    cache: EnvLayerCache,
}

fn setup_env(temp: &TempDir, max_env_layer_bytes: u64) -> Result<TestEnv, Box<dyn Error>> {
    let cas_root = temp.path().join("cas");
    let cache_dir = temp.path().join("cache");
    let workspaces_root = temp.path().join("workspaces");

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(cas_root))?);
    let ws_cfg = LocalWorkspaceConfig::new(&cache_dir, &workspaces_root)
        .with_backend_preference(CowBackendPreference::Auto);
    let workspaces = Arc::new(LocalWorkspaceProvider::new(ws_cfg));

    let layer_cfg = EnvLayerCacheConfig::new(&cache_dir)
        .with_max_env_layer_bytes(max_env_layer_bytes)
        .with_cow_preference(CowBackendPreference::Auto);
    let cache = EnvLayerCache::new(
        layer_cfg,
        Arc::clone(&cas) as Arc<dyn CasStore>,
        Arc::clone(&workspaces) as Arc<dyn dvalin_core::WorkspaceProvider>,
    )?;

    Ok(TestEnv {
        cas,
        workspaces,
        workspaces_root,
        cache_dir,
        cache,
    })
}

async fn seed_tree(
    cas: &dyn CasStore,
    files: &[(&str, &[u8], FileMode)],
) -> Result<TreeId, Box<dyn Error>> {
    let mut leaves = Vec::with_capacity(files.len());
    for &(rel, contents, mode) in files {
        let blob_id = cas.put_blob(contents).await?;
        let size = u64::try_from(contents.len())?;
        leaves.push(LeafEntry::new(
            CanonicalPath::parse(rel)?,
            mode,
            LeafKind::Blob { id: blob_id, size },
        )?);
    }
    let snapshot = build_merkle_tree(leaves)?;
    for tree in snapshot.trees.values() {
        let _ = cas.put_tree(tree).await?;
    }
    Ok(snapshot.root)
}

fn assert_no_leftover_workspaces(workspaces_root: &Path) -> TestResult {
    if !workspaces_root.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(workspaces_root)? {
        let entry = entry?;
        if entry.file_name() == ".dvalin-state" {
            if let Some(state_entry) = fs::read_dir(entry.path())?.next() {
                let state_entry = state_entry?;
                return Err(format!(
                    "leftover workspace state entry: {}",
                    state_entry.path().display()
                )
                .into());
            }
        } else {
            return Err(format!("leftover workspace directory: {}", entry.path().display()).into());
        }
    }
    Ok(())
}

fn count_layer_dirs(tier_root: &Path) -> Result<usize, Box<dyn Error>> {
    if !tier_root.exists() {
        return Ok(0);
    }
    let mut count = 0usize;
    for ab in fs::read_dir(tier_root)? {
        let ab = ab?;
        if !ab.file_type()?.is_dir() {
            continue;
        }
        for cd in fs::read_dir(ab.path())? {
            let cd = cd?;
            if !cd.file_type()?.is_dir() {
                continue;
            }
            for key_dir in fs::read_dir(cd.path())? {
                let key_dir = key_dir?;
                if key_dir.file_type()?.is_dir() {
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

fn base_path_sandbox() -> SandboxConfig {
    SandboxConfig::new(Duration::from_secs(15)).with_env_allowlist(vec!["PATH".to_owned()])
}

fn make_sh_layer_spec(
    name: &str,
    script: String,
    mount_paths: Vec<String>,
    mode: EnvLayerMode,
) -> EnvLayerSpec {
    EnvLayerSpec {
        name: name.to_owned(),
        key_files: vec!["package.json".to_owned(), "pnpm-lock.yaml".to_owned()],
        install_command: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
        mount_paths,
        mode,
        env_allowlist: vec!["PATH".to_owned()],
        timeout_secs: Some(15),
        toolchain_hash: "node-22-test".to_owned(),
    }
}

#[tokio::test]
async fn single_flight_deduplicates_eight_concurrent_installs_and_isolates_cow_hydrations()
-> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-sf-test")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[
            ("package.json", b"{\"name\":\"app\"}\n", FileMode::Regular),
            (
                "pnpm-lock.yaml",
                b"lockfileVersion: '9.0'\n",
                FileMode::Regular,
            ),
        ],
    )
    .await?;

    let counter_file = temp.path().join("install_count.log");
    let script = format!(
        "echo run >> '{}' && sleep 0.08 && mkdir -p node_modules/pkg && printf 'v1' > node_modules/pkg/index.txt",
        counter_file.display()
    );
    let spec = make_sh_layer_spec(
        "deps",
        script,
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    );

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for idx in 0..8usize {
        let cache = env.cache.clone();
        let spec_c = spec.clone();
        let repo_c = repo_id.clone();
        let job_ws = temp.path().join(format!("job-ws-{idx}"));
        fs::create_dir_all(&job_ws)?;
        let barrier_c = Arc::clone(&barrier);

        handles.push(tokio::spawn(async move {
            barrier_c.wait().await;
            cache
                .ensure_and_hydrate(
                    &spec_c,
                    &repo_c,
                    tree_id,
                    CacheTrustTier::Main,
                    &job_ws,
                    &base_path_sandbox(),
                )
                .await
        }));
    }

    let mut stats_list: Vec<EnvLayerHydrationStats> = Vec::with_capacity(8);
    for handle in handles {
        stats_list.push(handle.await??);
    }

    let fresh_count = stats_list.iter().filter(|s| s.built_fresh).count();
    let hit_count = stats_list.iter().filter(|s| s.cache_hit).count();
    assert_eq!(
        fresh_count, 1,
        "expected exactly 1 fresh build: {stats_list:?}"
    );
    assert_eq!(hit_count, 7, "expected 7 cache hits: {stats_list:?}");

    let install_invocations = fs::read_to_string(&counter_file)?.lines().count();
    assert_eq!(install_invocations, 1);

    for idx in 0..8usize {
        let data = fs::read_to_string(
            temp.path()
                .join(format!("job-ws-{idx}/node_modules/pkg/index.txt")),
        )?;
        assert_eq!(data, "v1");
    }

    // Mutating job-ws-0's CoW mount must not alter job-ws-1 or cached layer.
    let ws0_file = temp.path().join("job-ws-0/node_modules/pkg/index.txt");
    fs::write(&ws0_file, b"mutated-only-in-ws0")?;
    assert_eq!(
        fs::read_to_string(temp.path().join("job-ws-1/node_modules/pkg/index.txt"))?,
        "v1"
    );

    assert_no_leftover_workspaces(&env.workspaces_root)?;
    Ok(())
}

async fn hydrate_into_temp_subdir(
    env: &TestEnv,
    spec: &EnvLayerSpec,
    repo_id: &RepoId,
    tree_id: TreeId,
    tier: CacheTrustTier,
    ws_dir: &Path,
) -> Result<EnvLayerHydrationStats, Box<dyn Error>> {
    fs::create_dir_all(ws_dir)?;
    Ok(env
        .cache
        .ensure_and_hydrate(spec, repo_id, tree_id, tier, ws_dir, &base_path_sandbox())
        .await?)
}

#[tokio::test]
async fn trust_tier_isolation_partitions_pr_and_reuses_main_readonly() -> TestResult {
    verify_pr_miss_does_not_populate_main().await?;
    verify_pr_reuses_main_readonly().await
}

async fn verify_pr_miss_does_not_populate_main() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-tier-test")?;
    let main_root = env.cache_dir.join("env-layers/main");
    let pr_root = env.cache_dir.join("env-layers/pr");

    let tree_pr = seed_tree(
        env.cas.as_ref(),
        &[(
            "package.json",
            b"{\"name\":\"pr-first\"}\n",
            FileMode::Regular,
        )],
    )
    .await?;
    let counter_a = temp.path().join("count_a.log");
    let spec_a = make_sh_layer_spec(
        "node",
        format!(
            "echo run >> '{}' && mkdir -p node_modules && printf 'a' > node_modules/a.txt",
            counter_a.display()
        ),
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    );

    let pr_stats = hydrate_into_temp_subdir(
        &env,
        &spec_a,
        &repo_id,
        tree_pr,
        CacheTrustTier::PullRequest,
        &temp.path().join("ws-pr-miss"),
    )
    .await?;
    assert!(pr_stats.built_fresh && !pr_stats.cache_hit);
    assert_eq!(pr_stats.served_tier, CacheTrustTier::PullRequest);
    assert_eq!(count_layer_dirs(&pr_root)?, 1);
    assert_eq!(count_layer_dirs(&main_root)?, 0);

    // Main must miss and build independently even for the same key.
    let main_stats = hydrate_into_temp_subdir(
        &env,
        &spec_a,
        &repo_id,
        tree_pr,
        CacheTrustTier::Main,
        &temp.path().join("ws-main-after-pr"),
    )
    .await?;
    assert!(main_stats.built_fresh && !main_stats.cache_hit);
    assert_eq!(main_stats.served_tier, CacheTrustTier::Main);
    assert_eq!(count_layer_dirs(&main_root)?, 1);
    assert_eq!(fs::read_to_string(&counter_a)?.lines().count(), 2);
    assert_no_leftover_workspaces(&env.workspaces_root)
}

async fn verify_pr_reuses_main_readonly() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-tier-test")?;
    let main_root = env.cache_dir.join("env-layers/main");
    let pr_root = env.cache_dir.join("env-layers/pr");

    let tree_main = seed_tree(
        env.cas.as_ref(),
        &[(
            "package.json",
            b"{\"name\":\"main-first\"}\n",
            FileMode::Regular,
        )],
    )
    .await?;
    let counter_b = temp.path().join("count_b.log");
    let spec_b = make_sh_layer_spec(
        "node",
        format!(
            "echo run >> '{}' && mkdir -p node_modules && printf 'b' > node_modules/b.txt",
            counter_b.display()
        ),
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    );

    let s1 = hydrate_into_temp_subdir(
        &env,
        &spec_b,
        &repo_id,
        tree_main,
        CacheTrustTier::Main,
        &temp.path().join("ws-b-main"),
    )
    .await?;
    assert!(s1.built_fresh);
    assert_eq!(count_layer_dirs(&main_root)?, 1);
    assert_eq!(count_layer_dirs(&pr_root)?, 0);

    let main_meta_path = env
        .cache
        .layer_dir_for_tier(&s1.key, CacheTrustTier::Main)
        .join("meta.json");
    let meta_before = fs::read(&main_meta_path)?;

    let ws_pr = temp.path().join("ws-b-pr");
    let s2 = hydrate_into_temp_subdir(
        &env,
        &spec_b,
        &repo_id,
        tree_main,
        CacheTrustTier::PullRequest,
        &ws_pr,
    )
    .await?;
    assert!(s2.cache_hit && !s2.built_fresh);
    assert_eq!(s2.served_tier, CacheTrustTier::Main);
    assert_eq!(count_layer_dirs(&pr_root)?, 0);
    assert_eq!(fs::read_to_string(&counter_b)?.lines().count(), 1);
    assert_eq!(fs::read(&main_meta_path)?, meta_before);
    assert_eq!(fs::read_to_string(ws_pr.join("node_modules/b.txt"))?, "b");
    assert_no_leftover_workspaces(&env.workspaces_root)
}

#[cfg(unix)]
#[tokio::test]
async fn cow_hydration_preserves_pnpm_relative_symlinks_and_readonly_mode() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-pnpm-test")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[(
            "pnpm-lock.yaml",
            b"lockfileVersion: '9.0'\n",
            FileMode::Regular,
        )],
    )
    .await?;

    let script = r"
set -eu
mkdir -p node_modules/.pnpm/pkg@1.0/node_modules/pkg
mkdir -p node_modules/.bin
mkdir -p packages/web/node_modules/.bin
printf '#!/bin/sh\necho pnpm-tool-ok\n' > node_modules/.pnpm/pkg@1.0/node_modules/pkg/tool.sh
chmod 0755 node_modules/.pnpm/pkg@1.0/node_modules/pkg/tool.sh
ln -s ../.pnpm/pkg@1.0/node_modules/pkg/tool.sh node_modules/.bin/tool
ln -s ../../../node_modules/.pnpm/pkg@1.0/node_modules/pkg packages/web/node_modules/pkg
ln -s ../pkg/tool.sh packages/web/node_modules/.bin/tool
"
    .to_owned();

    let spec = make_sh_layer_spec(
        "pnpm",
        script,
        vec![
            "node_modules".to_owned(),
            "packages/*/node_modules".to_owned(),
        ],
        EnvLayerMode::ReadOnly,
    );

    let job_ws = temp.path().join("job-pnpm");
    fs::create_dir_all(&job_ws)?;

    let stats = env
        .cache
        .ensure_and_hydrate(
            &spec,
            &repo_id,
            tree_id,
            CacheTrustTier::Main,
            &job_ws,
            &base_path_sandbox(),
        )
        .await?;

    assert_eq!(
        stats.hydrated_mounts,
        vec!["node_modules", "packages/web/node_modules"]
    );

    let root_bin = job_ws.join("node_modules/.bin/tool");
    let pkg_link = job_ws.join("packages/web/node_modules/pkg");
    let pkg_bin = job_ws.join("packages/web/node_modules/.bin/tool");

    assert!(fs::symlink_metadata(&root_bin)?.file_type().is_symlink());
    assert!(fs::symlink_metadata(&pkg_link)?.file_type().is_symlink());
    assert!(fs::symlink_metadata(&pkg_bin)?.file_type().is_symlink());
    assert_eq!(
        fs::read_link(&root_bin)?,
        Path::new("../.pnpm/pkg@1.0/node_modules/pkg/tool.sh")
    );
    assert_eq!(
        fs::read_link(&pkg_link)?,
        Path::new("../../../node_modules/.pnpm/pkg@1.0/node_modules/pkg")
    );
    assert_eq!(fs::read_link(&pkg_bin)?, Path::new("../pkg/tool.sh"));

    let out = StdCommand::new(&pkg_bin).output()?;
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "pnpm-tool-ok");

    // Verify ReadOnly mode applied 0o555 to directories and removed write bits from files.
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::symlink_metadata(job_ws.join("node_modules"))?
            .permissions()
            .mode();
        let file_mode = fs::symlink_metadata(
            job_ws.join("node_modules/.pnpm/pkg@1.0/node_modules/pkg/tool.sh"),
        )?
        .permissions()
        .mode();
        assert_eq!(dir_mode & 0o777, 0o555);
        assert_eq!(file_mode & 0o222, 0);
    }

    // Best-effort non-root write check (skip only if running as uid 0).
    let write_attempt = fs::write(job_ws.join("node_modules/should-fail"), b"x");
    if let Err(err) = write_attempt {
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    // Cleanup helper restores write bits so `job_ws` removes cleanly.
    make_dir_tree_writable(&job_ws)?;
    fs::remove_dir_all(&job_ws)?;
    assert_no_leftover_workspaces(&env.workspaces_root)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn security_containment_rejects_escaping_and_cyclic_symlinks_before_caching() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-sec-test")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[("package.json", b"{}\n", FileMode::Regular)],
    )
    .await?;

    let main_root = env.cache_dir.join("env-layers/main");

    let cases = [
        (
            "abs",
            "mkdir -p node_modules && ln -s /etc/passwd node_modules/evil",
        ),
        (
            "rel",
            "mkdir -p node_modules && ln -s ../../outside node_modules/evil",
        ),
        (
            "multihop",
            "mkdir -p node_modules/a/b && ln -s ../../.. node_modules/a/b/up && ln -s a/b/up/../outside node_modules/evil",
        ),
        (
            "cycle",
            "mkdir -p node_modules && ln -s s2 node_modules/s1 && ln -s s1 node_modules/s2",
        ),
    ];

    for (tag, script) in cases {
        let job_ws = temp.path().join(format!("ws-{tag}"));
        fs::create_dir_all(&job_ws)?;
        let spec = make_sh_layer_spec(
            &format!("layer-{tag}"),
            script.to_owned(),
            vec!["node_modules".to_owned()],
            EnvLayerMode::Cow,
        );
        let err = env
            .cache
            .ensure_and_hydrate(
                &spec,
                &repo_id,
                tree_id,
                CacheTrustTier::Main,
                &job_ws,
                &base_path_sandbox(),
            )
            .await
            .err()
            .ok_or_else(|| format!("expected symlink escape error for `{tag}`"))?;
        assert!(
            matches!(err, EnvLayerError::SymlinkEscape { .. }),
            "expected SymlinkEscape for `{tag}`, got {err:?}"
        );
        assert_eq!(count_layer_dirs(&main_root)?, 0);
        assert_no_leftover_workspaces(&env.workspaces_root)?;
    }

    Ok(())
}

#[tokio::test]
async fn env_ceiling_and_secret_stripping_child_probe() -> TestResult {
    if std::env::var_os("DVALIN_ENV_LAYER_SECRET_PROBE").is_none() {
        return Ok(());
    }

    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-env-audit")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[("package.json", b"{}\n", FileMode::Regular)],
    )
    .await?;

    let mut spec = make_sh_layer_spec(
        "audit",
        "mkdir -p node_modules && /usr/bin/env > node_modules/env_dump.txt".to_owned(),
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    );
    spec.env_allowlist = vec![
        "PATH".to_owned(),
        "SAFE_ALLOWED_VAR".to_owned(),
        "AWS_SECRET_ACCESS_KEY".to_owned(),
        "DVALIN_TOKEN".to_owned(),
        "NON_CEILING_VAR".to_owned(),
    ];

    // Even if an operator misconfigures AWS_SECRET_ACCESS_KEY into ceiling, dangerous keys are stripped.
    let base_sandbox =
        SandboxConfig::new(Duration::from_secs(15)).with_env_ceiling_allowlist(Some(vec![
            "PATH".to_owned(),
            "SAFE_ALLOWED_VAR".to_owned(),
            "AWS_SECRET_ACCESS_KEY".to_owned(),
        ]));

    let job_ws = temp.path().join("job-audit");
    fs::create_dir_all(&job_ws)?;

    let _ = env
        .cache
        .ensure_and_hydrate(
            &spec,
            &repo_id,
            tree_id,
            CacheTrustTier::Main,
            &job_ws,
            &base_sandbox,
        )
        .await?;

    let dump = fs::read_to_string(job_ws.join("node_modules/env_dump.txt"))?;
    assert!(dump.contains("SAFE_ALLOWED_VAR=allowed-value"), "{dump}");
    assert!(dump.contains("PATH="), "{dump}");
    for forbidden in ["AWS_SECRET_ACCESS_KEY", "DVALIN_TOKEN", "NON_CEILING_VAR"] {
        assert!(!dump.contains(forbidden), "`{forbidden}` leaked: {dump}");
    }

    assert_no_leftover_workspaces(&env.workspaces_root)?;
    Ok(())
}

#[test]
fn operator_env_ceiling_and_secret_stripping_blocks_leaked_secrets() -> TestResult {
    let exe = std::env::current_exe()?;
    let output = StdCommand::new(exe)
        .args([
            "--exact",
            "env_ceiling_and_secret_stripping_child_probe",
            "--nocapture",
        ])
        .env("DVALIN_ENV_LAYER_SECRET_PROBE", "1")
        .env("SAFE_ALLOWED_VAR", "allowed-value")
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret-value")
        .env("DVALIN_TOKEN", "dvalin-secret-token")
        .env("NON_CEILING_VAR", "non-ceiling-secret")
        .output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "secret probe failed ({}):\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    assert!(
        stdout.contains("env_ceiling_and_secret_stripping_child_probe ... ok")
            && stdout.contains("1 passed"),
        "expected child probe to run, got:\n{stdout}"
    );
    Ok(())
}

fn make_sized_layer(tag: &str, bytes_len: usize) -> EnvLayerSpec {
    let script = format!(
        "mkdir -p node_modules && dd if=/dev/zero of=node_modules/blob.bin bs=1 count={bytes_len} 2>/dev/null"
    );
    make_sh_layer_spec(
        &format!("layer-{tag}"),
        script,
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    )
}

#[tokio::test]
async fn bounded_lru_quota_evicts_oldest_unused_layer_and_rejects_oversized_layer() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 3200)?;
    let repo_id = RepoId::parse("dvalin-lru-test")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[("package.json", b"{}\n", FileMode::Regular)],
    )
    .await?;

    let spec_a = make_sized_layer("a", 1024);
    let spec_b = make_sized_layer("b", 1024);
    let spec_c = make_sized_layer("c", 1024);
    let spec_d = make_sized_layer("d", 1024);

    let sa = hydrate_into_temp_subdir(
        &env,
        &spec_a,
        &repo_id,
        tree_id,
        CacheTrustTier::Main,
        &temp.path().join("ws-a"),
    )
    .await?;
    let sb = hydrate_into_temp_subdir(
        &env,
        &spec_b,
        &repo_id,
        tree_id,
        CacheTrustTier::Main,
        &temp.path().join("ws-b"),
    )
    .await?;
    let sc = hydrate_into_temp_subdir(
        &env,
        &spec_c,
        &repo_id,
        tree_id,
        CacheTrustTier::Main,
        &temp.path().join("ws-c"),
    )
    .await?;
    assert_eq!(env.cache.total_cached_bytes()?, 3072);

    // Touch A so B becomes the least-recently-used layer.
    let sa_hit = hydrate_into_temp_subdir(
        &env,
        &spec_a,
        &repo_id,
        tree_id,
        CacheTrustTier::Main,
        &temp.path().join("ws-a2"),
    )
    .await?;
    assert!(sa_hit.cache_hit);

    // Adding D (total 4096 > 3200) must evict B while retaining A, C, and D.
    let sd = hydrate_into_temp_subdir(
        &env,
        &spec_d,
        &repo_id,
        tree_id,
        CacheTrustTier::Main,
        &temp.path().join("ws-d"),
    )
    .await?;

    assert_eq!(env.cache.total_cached_bytes()?, 3072);
    assert!(
        !env.cache
            .layer_dir_for_tier(&sb.key, CacheTrustTier::Main)
            .exists(),
        "expected LRU layer B to be evicted"
    );
    for stats in [&sa, &sc, &sd] {
        assert!(
            env.cache
                .layer_dir_for_tier(&stats.key, CacheTrustTier::Main)
                .exists()
        );
    }

    // Oversized single layer (> max_env_layer_bytes) fails cleanly with QuotaExceeded.
    let ws_huge = temp.path().join("ws-huge");
    fs::create_dir_all(&ws_huge)?;
    let err = env
        .cache
        .ensure_and_hydrate(
            &make_sized_layer("huge", 4096),
            &repo_id,
            tree_id,
            CacheTrustTier::Main,
            &ws_huge,
            &base_path_sandbox(),
        )
        .await
        .err()
        .ok_or("expected QuotaExceeded for oversized layer")?;
    assert!(matches!(err, EnvLayerError::QuotaExceeded { .. }));
    assert_eq!(env.cache.total_cached_bytes()?, 3072);
    assert_no_leftover_workspaces(&env.workspaces_root)
}

#[tokio::test]
async fn warm_worker_pool_end_to_end_env_layer_hydration_and_cleanup() -> TestResult {
    let temp = TempDir::new()?;
    let env = setup_env(&temp, 64 * 1024 * 1024)?;
    let repo_id = RepoId::parse("dvalin-pool-layer")?;
    let tree_id = seed_tree(
        env.cas.as_ref(),
        &[
            ("package.json", b"{\"name\":\"app\"}\n", FileMode::Regular),
            ("src/app.txt", b"hello\n", FileMode::Regular),
        ],
    )
    .await?;

    let counter = temp.path().join("pool_install_count.log");
    let cow_spec = make_sh_layer_spec(
        "runtime",
        format!(
            "echo installed >> '{}' && mkdir -p node_modules/.bin && printf '#!/bin/sh\necho tool-ready\n' > node_modules/.bin/greet.sh && chmod 0755 node_modules/.bin/greet.sh",
            counter.display()
        ),
        vec!["node_modules".to_owned()],
        EnvLayerMode::Cow,
    );
    let ro_spec = make_sh_layer_spec(
        "ro-runtime",
        "mkdir -p ro_deps && printf 'immutable' > ro_deps/lock.txt".to_owned(),
        vec!["ro_deps".to_owned()],
        EnvLayerMode::ReadOnly,
    );

    let pool_cfg = WorkerPoolConfig::new(2).with_default_sandbox(base_path_sandbox());
    let pool = WarmWorkerPool::new(
        pool_cfg.clone(),
        Arc::clone(&env.cas) as Arc<dyn CasStore>,
        Arc::clone(&env.workspaces) as Arc<dyn dvalin_core::WorkspaceProvider>,
    )?
    .with_env_layer_cache(env.cache.clone());

    verify_pool_cow_and_pr_reuse(&temp, &env, &pool, &repo_id, tree_id, &cow_spec, &counter)
        .await?;
    verify_pool_readonly_and_missing_cache(
        &env, &pool, &pool_cfg, &repo_id, tree_id, cow_spec, ro_spec,
    )
    .await?;

    pool.shutdown().await?;
    assert_no_leftover_workspaces(&env.workspaces_root)
}

async fn verify_pool_cow_and_pr_reuse(
    temp: &TempDir,
    env: &TestEnv,
    pool: &WarmWorkerPool,
    repo_id: &RepoId,
    tree_id: TreeId,
    cow_spec: &EnvLayerSpec,
    counter: &Path,
) -> TestResult {
    let ac = ActionCache::new(
        temp.path().join("action-cache"),
        Arc::clone(&env.cas) as Arc<dyn CasStore>,
    )?;
    let action_key = ActionKeyInput::new(
        "//app:test",
        dvalin_core::BlobId::hash_bytes(b"src"),
        "node-22",
        ["sh"],
    )
    .compute_key()?;

    let job_main = WorkerJob::new(
        "job-main",
        "//app:test",
        repo_id.clone(),
        tree_id,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "node_modules/.bin/greet.sh > out.txt && echo local-edit > node_modules/local.txt"
                .to_owned(),
        ],
    )
    .with_env_allowlist(vec!["PATH".to_owned()])
    .with_env_layers(vec![cow_spec.clone()])
    .with_trust_tier(CacheTrustTier::Main)
    .with_output_capture(WorkerOutputCapture {
        cache: ac,
        action_key,
        trust_tier: CacheTrustTier::Main,
        declared_outputs: vec!["out.txt".to_owned()],
    });

    let res_main = pool.execute_job(job_main).await?;
    assert!(res_main.succeeded() && res_main.workspace_cleaned && res_main.cached_result.is_some());
    assert_eq!(fs::read_to_string(counter)?.lines().count(), 1);

    let job_pr = WorkerJob::new(
        "job-pr",
        "//app:test",
        repo_id.clone(),
        tree_id,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "test ! -e node_modules/local.txt && node_modules/.bin/greet.sh".to_owned(),
        ],
    )
    .with_env_allowlist(vec!["PATH".to_owned()])
    .with_env_layers(vec![cow_spec.clone()])
    .with_trust_tier(CacheTrustTier::PullRequest);

    let res_pr = pool.execute_job(job_pr).await?;
    assert!(res_pr.succeeded() && res_pr.workspace_cleaned);
    assert_eq!(
        String::from_utf8(env.cas.get_blob(&res_pr.stdout_blob).await?)?.trim(),
        "tool-ready"
    );
    assert_eq!(fs::read_to_string(counter)?.lines().count(), 1);
    Ok(())
}

async fn verify_pool_readonly_and_missing_cache(
    env: &TestEnv,
    pool: &WarmWorkerPool,
    pool_cfg: &WorkerPoolConfig,
    repo_id: &RepoId,
    tree_id: TreeId,
    cow_spec: EnvLayerSpec,
    ro_spec: EnvLayerSpec,
) -> TestResult {
    let job_ro = WorkerJob::new(
        "job-ro",
        "//app:ro",
        repo_id.clone(),
        tree_id,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "cat ro_deps/lock.txt".to_owned(),
        ],
    )
    .with_env_allowlist(vec!["PATH".to_owned()])
    .with_env_layers(vec![ro_spec])
    .with_trust_tier(CacheTrustTier::Main);

    let res_ro = pool.execute_job(job_ro).await?;
    assert!(res_ro.succeeded() && res_ro.workspace_cleaned);
    assert_eq!(
        String::from_utf8(env.cas.get_blob(&res_ro.stdout_blob).await?)?.trim(),
        "immutable"
    );

    let pool_no_cache = WarmWorkerPool::new(
        pool_cfg.clone(),
        Arc::clone(&env.cas) as Arc<dyn CasStore>,
        Arc::clone(&env.workspaces) as Arc<dyn dvalin_core::WorkspaceProvider>,
    )?;
    let job_no_cache = WorkerJob::new(
        "job-no-cache",
        "//app:fail",
        repo_id.clone(),
        tree_id,
        vec!["/bin/true".to_owned()],
    )
    .with_env_layers(vec![cow_spec]);

    let missing_err = pool_no_cache
        .execute_job(job_no_cache)
        .await
        .err()
        .ok_or("expected SandboxSetup error when EnvLayerCache is unconfigured")?;
    assert!(matches!(missing_err, WorkerError::SandboxSetup(_)));
    pool_no_cache.shutdown().await?;
    Ok(())
}

#[test]
fn dvalin_worker_cli_reports_max_env_layer_bytes_in_json() -> TestResult {
    let temp = TempDir::new()?;
    let worker_bin = env!("CARGO_BIN_EXE_dvalin-worker");
    let output = StdCommand::new(worker_bin)
        .args([
            "--cas-dir",
            &temp.path().join("cas").display().to_string(),
            "--cache-dir",
            &temp.path().join("cache").display().to_string(),
            "--workspaces-dir",
            &temp.path().join("ws").display().to_string(),
            "--max-env-layer-bytes",
            "1048576",
            "--once",
            "--json",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "dvalin-worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report
            .get("max_env_layer_bytes")
            .and_then(serde_json::Value::as_u64),
        Some(1_048_576)
    );
    Ok(())
}
