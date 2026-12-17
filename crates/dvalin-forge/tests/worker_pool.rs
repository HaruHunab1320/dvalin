//! Integration tests for `SandboxRunner` and `WarmWorkerPool` backed by `LocalNvmeCas`,
//! `LocalWorkspaceProvider`, and canonical Merkle trees (`M3-C1` / `SIXDEV-313`).

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    CanonicalPath, CasStore, DvalinError, FileMode, LeafEntry, LeafKind, MaterializeRequest,
    RepoId, Result as CoreResult, TreeId, WorkspaceBackendKind, WorkspaceHandle, WorkspaceId,
    WorkspaceProvider, WorkspaceStatus, build_merkle_tree,
};
use dvalin_forge::action_cache::{ActionCache, ActionKeyInput, CacheTrustTier};
use dvalin_forge::sandbox::{CancelController, SandboxConfig, WorkerError};
use dvalin_forge::worker::{
    WarmWorkerPool, WorkerEvent, WorkerJob, WorkerJobResult, WorkerOutputCapture, WorkerPoolConfig,
};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use tempfile::TempDir;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn Error>>;

async fn seed_sample_workspace_tree(cas: &dyn CasStore) -> Result<TreeId, Box<dyn Error>> {
    let files: &[(&str, &[u8], FileMode)] = &[
        ("README.md", b"dvalin-forge-test-repo\n", FileMode::Regular),
        (
            "src/hello.txt",
            b"hello from cow workspace\n",
            FileMode::Regular,
        ),
        (
            "bin/check.sh",
            b"#!/bin/sh\necho check-ok\n",
            FileMode::Executable,
        ),
    ];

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
        let name = entry.file_name();
        if name == ".dvalin-state" {
            if let Some(state_entry) = fs::read_dir(entry.path())?.next() {
                let state_entry = state_entry?;
                return Err(format!(
                    "leftover workspace state entry found: {}",
                    state_entry.path().display()
                )
                .into());
            }
        } else {
            return Err(format!(
                "leftover workspace directory/file found: {}",
                entry.path().display()
            )
            .into());
        }
    }
    Ok(())
}

struct TestHarness {
    cas: Arc<LocalNvmeCas>,
    cache_root: PathBuf,
    workspaces_root: PathBuf,
    pool: WarmWorkerPool,
    rx: mpsc::Receiver<WorkerEvent>,
}

fn setup_pool(
    temp: &TempDir,
    concurrency: usize,
    default_sandbox: SandboxConfig,
    drain_timeout: Duration,
) -> Result<TestHarness, Box<dyn Error>> {
    let cas_root = temp.path().join("cas");
    let cache_root = temp.path().join("ws-cache");
    let workspaces_root = temp.path().join("ws-roots");

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(cas_root))?);
    let workspaces = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        &cache_root,
        &workspaces_root,
    )));

    let (tx, rx) = mpsc::channel(256);
    let cfg = WorkerPoolConfig::new(concurrency)
        .with_default_sandbox(default_sandbox)
        .with_shutdown_drain_timeout(drain_timeout);
    let pool = WarmWorkerPool::new(cfg, cas.clone(), workspaces)?.with_event_sender(tx);

    Ok(TestHarness {
        cas,
        cache_root,
        workspaces_root,
        pool,
        rx,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LifecycleStage {
    Queued,
    Materialized,
    Started,
    Terminal,
    Destroyed,
}

fn assert_event_stream_ordering(
    events: &[WorkerEvent],
    expected_jobs: usize,
    concurrency_cap: usize,
) {
    let mut stages: HashMap<String, Vec<LifecycleStage>> = HashMap::new();
    let mut in_flight = 0usize;
    let mut max_in_flight = 0usize;

    for event in events {
        match event {
            WorkerEvent::JobQueued { job_id, .. } => {
                stages
                    .entry(job_id.clone())
                    .or_default()
                    .push(LifecycleStage::Queued);
            }
            WorkerEvent::WorkspaceMaterialized { job_id, .. } => {
                stages
                    .entry(job_id.clone())
                    .or_default()
                    .push(LifecycleStage::Materialized);
            }
            WorkerEvent::JobStarted { job_id, .. } => {
                in_flight += 1;
                max_in_flight = max_in_flight.max(in_flight);
                stages
                    .entry(job_id.clone())
                    .or_default()
                    .push(LifecycleStage::Started);
            }
            WorkerEvent::JobFinished { job_id, .. }
            | WorkerEvent::JobFailed { job_id, .. }
            | WorkerEvent::JobCancelled { job_id, .. } => {
                in_flight = in_flight.saturating_sub(1);
                stages
                    .entry(job_id.clone())
                    .or_default()
                    .push(LifecycleStage::Terminal);
            }
            WorkerEvent::WorkspaceDestroyed {
                job_id, cleaned, ..
            } => {
                assert!(*cleaned);
                stages
                    .entry(job_id.clone())
                    .or_default()
                    .push(LifecycleStage::Destroyed);
            }
        }
    }

    assert!(
        max_in_flight <= concurrency_cap,
        "observed {max_in_flight} concurrent jobs exceeding cap {concurrency_cap}"
    );
    assert_eq!(in_flight, 0);
    assert_eq!(stages.len(), expected_jobs);
    for (job_id, seq) in &stages {
        assert_eq!(
            seq.as_slice(),
            &[
                LifecycleStage::Queued,
                LifecycleStage::Materialized,
                LifecycleStage::Started,
                LifecycleStage::Terminal,
                LifecycleStage::Destroyed,
            ],
            "unexpected event lifecycle order for `{job_id}`: {seq:?}"
        );
    }
}

#[tokio::test]
async fn parallel_cow_worker_pool_isolation_env_events_and_cleanup() -> TestResult {
    let temp = TempDir::new()?;
    let default_sandbox =
        SandboxConfig::new(Duration::from_secs(15)).with_env_allowlist(vec!["PATH".to_owned()]);
    let mut harness = setup_pool(&temp, 2, default_sandbox, Duration::from_secs(5))?;

    let root_tree = seed_sample_workspace_tree(harness.cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-forge-test")?;

    // 4 parallel jobs competing for concurrency=2, mutating files in their own CoW workspace
    // while reading immutable CAS-projected files, plus 1 strict env-isolation probe job.
    let mut jobs = Vec::new();
    for idx in 0..4 {
        let script = format!(
            "/bin/cat src/hello.txt && echo worker-{idx} > local_marker_{idx}.txt && /bin/ls local_marker_*.txt && /bin/sleep 0.08"
        );
        let mut job = WorkerJob::new(
            format!("job-{idx}"),
            format!("//targets:t{idx}"),
            repo_id.clone(),
            root_tree,
            vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
        )
        .with_env_allowlist(vec!["PATH".to_owned()]);
        job.extra_env
            .insert("WORKER_INDEX".to_owned(), idx.to_string());
        jobs.push(job);
    }

    jobs.push(
        WorkerJob::new(
            "job-env-strict",
            "//targets:env_strict",
            repo_id,
            root_tree,
            vec!["/usr/bin/env".to_owned()],
        )
        .with_extra_env(BTreeMap::from([(
            "EXPLICIT_SAFE_KEY".to_owned(),
            "explicit_value".to_owned(),
        )])),
    );

    let results = harness.pool.execute_batch(jobs).await;
    drop(harness.pool);

    let mut events = Vec::new();
    while let Some(ev) = harness.rx.recv().await {
        events.push(ev);
    }

    assert_eq!(results.len(), 5);
    for (idx, res) in results[..4].iter().enumerate() {
        let res = res
            .as_ref()
            .map_err(|err| format!("job-{idx} failed: {err}"))?;
        assert!(res.succeeded(), "expected job-{idx} to succeed: {res:?}");
        assert!(res.workspace_cleaned);
        let stdout = String::from_utf8(harness.cas.get_blob(&res.stdout_blob).await?)?;
        assert!(stdout.contains("hello from cow workspace"));
        assert!(stdout.contains(&format!("local_marker_{idx}.txt")));
        for other in 0..4 {
            if other != idx {
                assert!(!stdout.contains(&format!("local_marker_{other}.txt")));
            }
        }
    }

    let env_res = results[4]
        .as_ref()
        .map_err(|err| format!("env probe failed: {err}"))?;
    assert!(env_res.succeeded());
    let env_stdout = String::from_utf8(harness.cas.get_blob(&env_res.stdout_blob).await?)?;
    assert_eq!(env_stdout.trim(), "EXPLICIT_SAFE_KEY=explicit_value");
    assert!(!env_stdout.contains("PATH="));
    assert!(!env_stdout.contains("HOME="));

    let proj_dir = harness
        .cache_root
        .join("projections")
        .join(root_tree.to_hex());
    assert!(proj_dir.join("src/hello.txt").is_file());
    for idx in 0..4 {
        assert!(!proj_dir.join(format!("local_marker_{idx}.txt")).exists());
    }

    assert_event_stream_ordering(&events, 5, 2);
    assert_no_leftover_workspaces(&harness.workspaces_root)?;
    Ok(())
}

#[tokio::test]
async fn secret_env_child_probe() -> TestResult {
    // Only executes full probe when spawned by `env_isolation_blocks_dvalin_secret_unless_allowlisted`
    // so we test real process-level `DVALIN_SECRET_TEST_VAR` inheritance without `unsafe set_var`.
    if std::env::var_os("DVALIN_ENV_CHILD_PROBE").is_none() {
        return Ok(());
    }

    let temp = TempDir::new()?;
    let harness = setup_pool(
        &temp,
        2,
        SandboxConfig::new(Duration::from_secs(10)),
        Duration::from_secs(2),
    )?;
    let cas = &harness.cas;
    let pool = &harness.pool;
    let workspaces_root = &harness.workspaces_root;
    let root_tree = seed_sample_workspace_tree(cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-env-probe")?;

    // 1. Default/empty allowlist must block DVALIN_SECRET_TEST_VAR and PATH.
    let blocked_job = WorkerJob::new(
        "env-blocked",
        "//env:blocked",
        repo_id.clone(),
        root_tree,
        vec!["/usr/bin/env".to_owned()],
    );
    let blocked_res = pool.execute_job(blocked_job).await?;
    assert!(blocked_res.succeeded());
    let blocked_env = String::from_utf8(cas.get_blob(&blocked_res.stdout_blob).await?)?;
    assert!(
        !blocked_env.contains("DVALIN_SECRET_TEST_VAR"),
        "secret host env leaked without allowlist: {blocked_env}"
    );
    assert!(
        !blocked_env.contains("PATH="),
        "PATH leaked without allowlist: {blocked_env}"
    );

    // 2. Operator ceiling permits DVALIN_SECRET_TEST_VAR + PATH so job request succeeds.
    let op_temp = TempDir::new()?;
    let operator_harness = setup_pool(
        &op_temp,
        2,
        SandboxConfig::new(Duration::from_secs(10)).with_env_ceiling_allowlist(Some(vec![
            "DVALIN_SECRET_TEST_VAR".to_owned(),
            "PATH".to_owned(),
        ])),
        Duration::from_secs(2),
    )?;
    let op_tree = seed_sample_workspace_tree(operator_harness.cas.as_ref()).await?;
    let allowlisted_job = WorkerJob::new(
        "env-allowed",
        "//env:allowed",
        repo_id.clone(),
        op_tree,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec!["DVALIN_SECRET_TEST_VAR".to_owned(), "PATH".to_owned()]);
    let allowed_res = operator_harness.pool.execute_job(allowlisted_job).await?;
    assert!(allowed_res.succeeded());
    let allowed_env = String::from_utf8(
        operator_harness
            .cas
            .get_blob(&allowed_res.stdout_blob)
            .await?,
    )?;
    assert!(
        allowed_env.contains("DVALIN_SECRET_TEST_VAR=dvalin-top-secret-999"),
        "allowlisted secret env missing: {allowed_env}"
    );
    assert!(
        allowed_env.contains("PATH="),
        "allowlisted PATH missing: {allowed_env}"
    );
    assert_no_leftover_workspaces(&operator_harness.workspaces_root)?;

    // 3. Explicit extra_env overrides allowlisted host value when allowed by ceiling.
    let override_job = WorkerJob::new(
        "env-override",
        "//env:override",
        repo_id,
        op_tree,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec!["DVALIN_SECRET_TEST_VAR".to_owned()])
    .with_extra_env(BTreeMap::from([(
        "DVALIN_SECRET_TEST_VAR".to_owned(),
        "overridden-explicitly".to_owned(),
    )]));
    let override_res = operator_harness.pool.execute_job(override_job).await?;
    assert!(override_res.succeeded());
    let override_env = String::from_utf8(
        operator_harness
            .cas
            .get_blob(&override_res.stdout_blob)
            .await?,
    )?;
    assert!(override_env.contains("DVALIN_SECRET_TEST_VAR=overridden-explicitly"));

    assert_no_leftover_workspaces(workspaces_root)?;
    Ok(())
}

#[test]
fn env_isolation_blocks_dvalin_secret_unless_allowlisted() -> TestResult {
    let exe = std::env::current_exe()?;
    let output = StdCommand::new(exe)
        .args(["--exact", "secret_env_child_probe", "--nocapture"])
        .env("DVALIN_ENV_CHILD_PROBE", "1")
        .env("DVALIN_SECRET_TEST_VAR", "dvalin-top-secret-999")
        .output()?;

    let child_stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "secret_env_child_probe failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            child_stdout,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    assert!(
        child_stdout.contains("secret_env_child_probe ... ok") && child_stdout.contains("1 passed"),
        "expected child probe test to actually execute, got:\n{child_stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn timeout_kills_sleep_promptly_and_cleans_workspace() -> TestResult {
    let temp = TempDir::new()?;
    let mut harness = setup_pool(
        &temp,
        2,
        SandboxConfig::new(Duration::from_secs(10)),
        Duration::from_secs(2),
    )?;

    let root_tree = seed_sample_workspace_tree(harness.cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-timeout-test")?;

    let job = WorkerJob::new(
        "job-timeout",
        "//targets:slow",
        repo_id,
        root_tree,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo started; /bin/sleep 30".to_owned(),
        ],
    )
    .with_timeout(Duration::from_millis(150));

    let started_at = Instant::now();
    let res = harness.pool.execute_job(job).await?;
    let elapsed = started_at.elapsed();
    drop(harness.pool);

    assert!(res.timed_out);
    assert!(!res.cancelled);
    assert!(!res.succeeded());
    assert!(res.workspace_cleaned);
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took too long: {elapsed:?}"
    );

    let mut saw_failed_timeout = false;
    let mut saw_destroyed = false;
    while let Some(ev) = harness.rx.recv().await {
        match ev {
            WorkerEvent::JobFailed { timed_out, .. } => {
                saw_failed_timeout = timed_out;
            }
            WorkerEvent::WorkspaceDestroyed { cleaned, .. } => {
                saw_destroyed = cleaned;
            }
            _ => {}
        }
    }
    assert!(saw_failed_timeout);
    assert!(saw_destroyed);
    assert_no_leftover_workspaces(&harness.workspaces_root)?;
    Ok(())
}

#[tokio::test]
async fn cancellation_terminates_inflight_job_and_cleans_workspace() -> TestResult {
    let temp = TempDir::new()?;
    let mut harness = setup_pool(
        &temp,
        1,
        SandboxConfig::new(Duration::from_secs(30)),
        Duration::from_secs(2),
    )?;

    let root_tree = seed_sample_workspace_tree(harness.cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-cancel-test")?;

    let job_inflight = WorkerJob::new(
        "job-inflight",
        "//targets:long",
        repo_id.clone(),
        root_tree,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo running; /bin/sleep 30".to_owned(),
        ],
    );
    let job_queued = WorkerJob::new(
        "job-queued",
        "//targets:queued",
        repo_id,
        root_tree,
        vec!["/bin/echo".to_owned(), "should-not-run".to_owned()],
    );

    let started_at = Instant::now();
    let batch = harness.pool.spawn_batch(vec![job_inflight, job_queued]);

    // Deterministically wait until the first job has materialized its workspace and started.
    let mut observed_events = Vec::new();
    while let Some(ev) = harness.rx.recv().await {
        let started = matches!(
            &ev,
            WorkerEvent::JobStarted { job_id, .. } if job_id == "job-inflight"
        );
        observed_events.push(ev);
        if started {
            batch.cancel();
            break;
        }
    }

    let results = batch.wait().await?;
    let elapsed = started_at.elapsed();
    drop(harness.pool);

    while let Some(ev) = harness.rx.recv().await {
        observed_events.push(ev);
    }

    assert!(
        elapsed < Duration::from_secs(5),
        "cancellation took too long: {elapsed:?}"
    );
    assert_eq!(results.len(), 2);

    let first: &WorkerJobResult = results[0]
        .as_ref()
        .map_err(|err| format!("expected cancelled WorkerJobResult, got {err}"))?;
    assert!(first.cancelled);
    assert!(!first.timed_out);
    assert!(first.workspace_cleaned);

    assert!(
        matches!(results[1], Err(WorkerError::Cancelled(_))),
        "expected queued job to return Cancelled, got {:?}",
        results[1]
    );

    assert!(observed_events.iter().any(|ev| matches!(
        ev,
        WorkerEvent::JobCancelled { job_id, .. } if job_id == "job-inflight"
    )));
    assert!(observed_events.iter().any(|ev| matches!(
        ev,
        WorkerEvent::WorkspaceDestroyed { job_id, cleaned: true, .. } if job_id == "job-inflight"
    )));

    assert_no_leftover_workspaces(&harness.workspaces_root)?;
    Ok(())
}

#[tokio::test]
async fn nonzero_exit_and_graceful_shutdown_drain_clean_workspaces() -> TestResult {
    let temp = TempDir::new()?;
    let mut harness = setup_pool(
        &temp,
        2,
        SandboxConfig::new(Duration::from_secs(10)),
        Duration::from_millis(120),
    )?;

    let root_tree = seed_sample_workspace_tree(harness.cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-exit-test")?;

    let failing_job = WorkerJob::new(
        "job-nonzero",
        "//targets:fail",
        repo_id.clone(),
        root_tree,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo out-line; echo err-line >&2; exit 42".to_owned(),
        ],
    );

    let res = harness.pool.execute_job(failing_job).await?;
    assert_eq!(res.exit_code, Some(42));
    assert!(!res.timed_out);
    assert!(!res.cancelled);
    assert!(!res.succeeded());
    assert!(res.workspace_cleaned);
    assert_eq!(harness.cas.get_blob(&res.stdout_blob).await?, b"out-line\n");
    assert_eq!(harness.cas.get_blob(&res.stderr_blob).await?, b"err-line\n");

    // Verify shutdown drains and forces cancellation after `shutdown_drain_timeout` when stuck.
    let stuck_pool = harness.pool.clone();
    let stuck_repo = repo_id.clone();
    let (cancel_ctrl, cancel_tok) = CancelController::pair();
    let stuck_handle = tokio::spawn(async move {
        let job = WorkerJob::new(
            "job-stuck",
            "//targets:stuck",
            stuck_repo,
            root_tree,
            vec!["/bin/sleep".to_owned(), "30".to_owned()],
        );
        stuck_pool.execute_job_cancellable(job, cancel_tok).await
    });

    while let Some(ev) = harness.rx.recv().await {
        if matches!(
            &ev,
            WorkerEvent::JobStarted { job_id, .. } if job_id == "job-stuck"
        ) {
            break;
        }
    }

    harness.pool.shutdown().await?;
    drop(cancel_ctrl);

    let stuck_res = stuck_handle.await??;
    assert!(stuck_res.cancelled);
    assert!(stuck_res.workspace_cleaned);

    let rejected = harness
        .pool
        .execute_job(WorkerJob::new(
            "job-after-shutdown",
            "//targets:late",
            repo_id,
            root_tree,
            vec!["/bin/true".to_owned()],
        ))
        .await;
    assert!(matches!(rejected, Err(WorkerError::ShuttingDown)));

    drop(harness.pool);
    while harness.rx.recv().await.is_some() {}
    assert_no_leftover_workspaces(&harness.workspaces_root)?;
    Ok(())
}

struct FailingDestroyWorkspaceProvider {
    inner: Arc<LocalWorkspaceProvider>,
}

#[async_trait]
impl WorkspaceProvider for FailingDestroyWorkspaceProvider {
    async fn materialize(
        &self,
        request: MaterializeRequest,
        cas: &dyn CasStore,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.materialize(request, cas).await
    }

    async fn status(
        &self,
        handle: &WorkspaceHandle,
        cas: &dyn CasStore,
    ) -> CoreResult<WorkspaceStatus> {
        self.inner.status(handle, cas).await
    }

    async fn destroy(&self, _workspace_id: &WorkspaceId) -> CoreResult<()> {
        Err(DvalinError::Workspace(
            "simulated workspace destroy failure".to_owned(),
        ))
    }

    fn backend_kind(&self) -> WorkspaceBackendKind {
        self.inner.backend_kind()
    }
}

#[tokio::test]
async fn cleanup_failure_is_recorded_in_result_and_event() -> TestResult {
    let temp = TempDir::new()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        temp.path().join("cas"),
    ))?);
    let inner_ws = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("ws-cache"),
        temp.path().join("ws-roots"),
    )));
    let failing_ws = Arc::new(FailingDestroyWorkspaceProvider { inner: inner_ws });

    let (tx, mut rx) = mpsc::channel(32);
    let pool = WarmWorkerPool::new(WorkerPoolConfig::new(1), cas.clone(), failing_ws)?
        .with_event_sender(tx);

    let root_tree = seed_sample_workspace_tree(cas.as_ref()).await?;
    let job = WorkerJob::new(
        "job-cleanup-err",
        "//targets:ok",
        RepoId::parse("dvalin-cleanup")?,
        root_tree,
        vec!["/bin/echo".to_owned(), "done".to_owned()],
    );

    let res = pool.execute_job(job).await?;
    assert_eq!(res.exit_code, Some(0));
    assert!(!res.workspace_cleaned);
    assert!(!res.succeeded());

    drop(pool);
    let mut recorded_err = None;
    while let Some(ev) = rx.recv().await {
        if let WorkerEvent::WorkspaceDestroyed { cleaned, error, .. } = ev {
            assert!(!cleaned);
            recorded_err = error;
        }
    }

    let err_msg = recorded_err.ok_or("expected recorded workspace cleanup error")?;
    assert!(
        err_msg.contains("simulated workspace destroy failure"),
        "unexpected cleanup error: {err_msg}"
    );
    Ok(())
}

#[tokio::test]
async fn p0_3_secret_ceiling_child_probe() -> TestResult {
    if std::env::var_os("DVALIN_P0_3_PROBE").is_none() {
        return Ok(());
    }

    let repo_id = RepoId::parse("dvalin-p0-3")?;

    // Case A: default SandboxConfig (empty operator ceiling) + job requesting secret keys.
    let temp_a = TempDir::new()?;
    let harness_a = setup_pool(
        &temp_a,
        1,
        SandboxConfig::new(Duration::from_secs(10)),
        Duration::from_secs(2),
    )?;
    let tree_a = seed_sample_workspace_tree(harness_a.cas.as_ref()).await?;
    let rogue_job_a = WorkerJob::new(
        "rogue-no-ceiling",
        "//rogue:aws",
        repo_id.clone(),
        tree_a,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec![
        "AWS_SECRET_ACCESS_KEY".to_owned(),
        "DVALIN_TEST_SECRET".to_owned(),
        "PATH".to_owned(),
    ]);
    let res_a = harness_a.pool.execute_job(rogue_job_a).await?;
    assert!(res_a.succeeded());
    let env_a = String::from_utf8(harness_a.cas.get_blob(&res_a.stdout_blob).await?)?;
    assert!(
        !env_a.contains("AWS_SECRET_ACCESS_KEY"),
        "AWS secret leaked without operator ceiling: {env_a}"
    );
    assert!(
        !env_a.contains("DVALIN_TEST_SECRET"),
        "DVALIN secret leaked without operator ceiling: {env_a}"
    );
    assert!(
        !env_a.contains("PATH="),
        "PATH leaked without ceiling: {env_a}"
    );

    // Case B: explicit operator ceiling (`PATH` only) blocks rogue secret allowlist + extra_env.
    let temp_b = TempDir::new()?;
    let harness_b = setup_pool(
        &temp_b,
        1,
        SandboxConfig::new(Duration::from_secs(10))
            .with_env_ceiling_allowlist(Some(vec!["PATH".to_owned()])),
        Duration::from_secs(2),
    )?;
    let tree_b = seed_sample_workspace_tree(harness_b.cas.as_ref()).await?;
    let rogue_job_b = WorkerJob::new(
        "rogue-strict-ceiling",
        "//rogue:restricted",
        repo_id,
        tree_b,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec![
        "AWS_SECRET_ACCESS_KEY".to_owned(),
        "DVALIN_TEST_SECRET".to_owned(),
        "PATH".to_owned(),
    ])
    .with_extra_env(BTreeMap::from([(
        "DVALIN_TEST_SECRET".to_owned(),
        "injected-override".to_owned(),
    )]));
    let res_b = harness_b.pool.execute_job(rogue_job_b).await?;
    assert!(res_b.succeeded());
    let env_b = String::from_utf8(harness_b.cas.get_blob(&res_b.stdout_blob).await?)?;
    assert!(!env_b.contains("AWS_SECRET_ACCESS_KEY"));
    assert!(!env_b.contains("DVALIN_TEST_SECRET"));
    assert!(env_b.contains("PATH="));

    Ok(())
}

#[test]
fn p0_3_unallowlisted_job_requesting_aws_or_dvalin_secret_gets_zero_value() -> TestResult {
    let exe = std::env::current_exe()?;
    let output = StdCommand::new(exe)
        .args(["--exact", "p0_3_secret_ceiling_child_probe", "--nocapture"])
        .env("DVALIN_P0_3_PROBE", "1")
        .env("AWS_SECRET_ACCESS_KEY", "aws-live-secret-12345")
        .env("DVALIN_TEST_SECRET", "dvalin-live-secret-67890")
        .output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "p0_3_secret_ceiling_child_probe failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    assert!(
        stdout.contains("p0_3_secret_ceiling_child_probe ... ok") && stdout.contains("1 passed"),
        "expected child probe test to execute, got:\n{stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn worker_output_capture_archives_before_destroy_and_skips_dirty_cleanup() -> TestResult {
    let temp = TempDir::new()?;
    let harness = setup_pool(
        &temp,
        1,
        SandboxConfig::new(Duration::from_secs(10)),
        Duration::from_secs(2),
    )?;
    let root_tree = seed_sample_workspace_tree(harness.cas.as_ref()).await?;
    let repo_id = RepoId::parse("dvalin-capture")?;
    let action_cache = ActionCache::new(
        temp.path().join("action-cache"),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
    )?;

    let key = ActionKeyInput::new(
        "//targets:emit",
        dvalin_core::BlobId::hash_bytes(b"emit"),
        "tc-1",
        [
            "/bin/sh",
            "-c",
            "mkdir -p dist && printf 'built' > dist/out.txt",
        ],
    )
    .with_outputs(["dist/*.txt"])
    .compute_key()?;

    let job = WorkerJob::new(
        "job-capture-pr",
        "//targets:emit",
        repo_id.clone(),
        root_tree,
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "/bin/mkdir -p dist && printf 'built' > dist/out.txt".to_owned(),
        ],
    )
    .with_output_capture(WorkerOutputCapture {
        cache: action_cache.clone(),
        action_key: key,
        trust_tier: CacheTrustTier::PullRequest,
        declared_outputs: vec!["dist/*.txt".to_owned()],
    });

    let res = harness.pool.execute_job(job).await?;
    assert!(res.succeeded());
    assert!(res.cached_result.is_some());
    assert!(
        action_cache
            .get_for_tier(&key, CacheTrustTier::Main)
            .await?
            .is_none()
    );
    let cached = action_cache
        .get_for_tier(&key, CacheTrustTier::PullRequest)
        .await?
        .ok_or("expected PR cache entry")?;
    assert_eq!(cached.outputs.len(), 1);
    assert_eq!(cached.outputs[0].path.as_str(), "dist/out.txt");

    let hydrate_ws = temp.path().join("hydrate-captured");
    fs::create_dir_all(&hydrate_ws)?;
    let stats = action_cache.hydrate_artifacts(&cached, &hydrate_ws).await?;
    assert_eq!(stats.files, 1);
    assert_eq!(fs::read(hydrate_ws.join("dist/out.txt"))?, b"built");

    // Failed cleanup must NOT publish to ActionCache.
    let dirty_ws = Arc::new(FailingDestroyWorkspaceProvider {
        inner: Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
            temp.path().join("dirty-ws-cache"),
            temp.path().join("dirty-ws-roots"),
        ))),
    });
    let dirty_pool = WarmWorkerPool::new(
        WorkerPoolConfig::new(1),
        Arc::clone(&harness.cas) as Arc<dyn CasStore>,
        dirty_ws,
    )?;
    let uncached_key = ActionKeyInput::new(
        "//targets:dirty",
        dvalin_core::BlobId::hash_bytes(b"dirty"),
        "tc-1",
        ["true"],
    )
    .compute_key()?;
    let dirty_job = WorkerJob::new(
        "job-dirty-cleanup",
        "//targets:dirty",
        repo_id,
        root_tree,
        vec!["/bin/echo".to_owned(), "ok".to_owned()],
    )
    .with_output_capture(WorkerOutputCapture {
        cache: action_cache.clone(),
        action_key: uncached_key,
        trust_tier: CacheTrustTier::Main,
        declared_outputs: Vec::new(),
    });
    let dirty_res = dirty_pool.execute_job(dirty_job).await?;
    assert!(!dirty_res.workspace_cleaned);
    assert!(dirty_res.cached_result.is_none());
    assert!(
        action_cache
            .get_for_tier(&uncached_key, CacheTrustTier::Main)
            .await?
            .is_none()
    );
    Ok(())
}
