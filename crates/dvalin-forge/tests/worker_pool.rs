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
use dvalin_forge::sandbox::{CancelController, SandboxConfig, WorkerError};
use dvalin_forge::worker::{
    WarmWorkerPool, WorkerEvent, WorkerJob, WorkerJobResult, WorkerPoolConfig,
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
    let default_sandbox = SandboxConfig::new(Duration::from_secs(15));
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

    // 2. Allowlisted DVALIN_SECRET_TEST_VAR + PATH must be forwarded accurately.
    let allowlisted_job = WorkerJob::new(
        "env-allowed",
        "//env:allowed",
        repo_id.clone(),
        root_tree,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec!["DVALIN_SECRET_TEST_VAR".to_owned(), "PATH".to_owned()]);
    let allowed_res = pool.execute_job(allowlisted_job).await?;
    assert!(allowed_res.succeeded());
    let allowed_env = String::from_utf8(cas.get_blob(&allowed_res.stdout_blob).await?)?;
    assert!(
        allowed_env.contains("DVALIN_SECRET_TEST_VAR=dvalin-top-secret-999"),
        "allowlisted secret env missing: {allowed_env}"
    );
    assert!(
        allowed_env.contains("PATH="),
        "allowlisted PATH missing: {allowed_env}"
    );

    // 3. Explicit extra_env overrides allowlisted host value.
    let override_job = WorkerJob::new(
        "env-override",
        "//env:override",
        repo_id,
        root_tree,
        vec!["/usr/bin/env".to_owned()],
    )
    .with_env_allowlist(vec!["DVALIN_SECRET_TEST_VAR".to_owned()])
    .with_extra_env(BTreeMap::from([(
        "DVALIN_SECRET_TEST_VAR".to_owned(),
        "overridden-explicitly".to_owned(),
    )]));
    let override_res = pool.execute_job(override_job).await?;
    assert!(override_res.succeeded());
    let override_env = String::from_utf8(cas.get_blob(&override_res.stdout_blob).await?)?;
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
